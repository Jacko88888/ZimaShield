"""Single-owner, local-only account lifecycle. Never stores plaintext passwords or recovery codes."""
import hashlib, hmac, secrets, sqlite3, time, os, re, json, logging, ctypes, ctypes.util, threading
from pathlib import Path
from contextlib import contextmanager
from flask import request, redirect, render_template, make_response, jsonify, g, url_for, abort
from werkzeug.exceptions import HTTPException
LOG=logging.getLogger('zimashield.security')
COOKIE='__Host-zimashield_session'
PRE='__Host-zimashield_form'
ROUNDS=600_000
IDLE=1800
LIFETIME=43200
TOKEN=re.compile(r'^[A-Za-z0-9_-]{43}$')
USER=re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.-]{2,31}$')
GROUPS={'fast':('downloads','incoming'),'night':('construction','documents'),'week':('gallery','media','photos','additional_photos')}
LABELS={'downloads':'Downloads folder','incoming':'Incoming folder','construction':'Nightly folder 1','documents':'Nightly folder 2','gallery':'Weekly folder 1','media':'Weekly folder 2','photos':'Weekly folder 3','additional_photos':'Weekly folder 4'}
DASH='/static/zimashield/index.html'
LOCK=threading.Lock()
DUMMY=hashlib.pbkdf2_hmac('sha256',b'not-a-password',b'\x00'*16,ROUNDS).hex()
def storage_labels(catalog,pinfile=None):
    labels={s:LABELS[s] for s in catalog}
    if not pinfile:return labels
    try:
        pins=json.loads(Path(pinfile).read_text())
        if set(pins)!=set(catalog):raise ValueError('Mount catalogue changed')
        chosen={}
        for s in catalog:
            source=pins[s]['host_source']
            if not isinstance(source,str) or not source.startswith('/'):raise ValueError('Invalid mount source')
            name=Path(source).name
            if not name or len(name)>100 or any(ord(c)<32 or ord(c)==127 for c in name):raise ValueError('Invalid folder display name')
            chosen[s]=name
        counts={v:list(chosen.values()).count(v) for v in chosen.values()}
        return {s:v if counts[v]==1 else v+' ('+labels[s]+')' for s,v in chosen.items()}
    except (OSError,ValueError,TypeError,KeyError):return labels
def digest(x):return hashlib.sha256(x.encode()).hexdigest()
def token():return secrets.token_urlsafe(32)
def validtoken(s):return isinstance(s,str) and bool(TOKEN.fullmatch(s))
def pw_bytes(value):
    if not isinstance(value,str) or len(value)>128 or len(value.encode('utf8'))>512 or any(ord(c)<32 or ord(c)==127 for c in value): raise ValueError('Use a password between 8 and 128 characters, without control characters.')
    return value.encode('utf8')
def new_password(value,confirmation):
    b=pw_bytes(value)
    if len(value)<8 or value!=confirmation:raise ValueError('Enter matching passwords of at least 8 characters.')
    if value.casefold() in {'password','password123','12345678','qwertyui','admin123','zimashield'}:raise ValueError('Choose a less predictable password.')
    salt=secrets.token_hex(16);return salt,hashlib.pbkdf2_hmac('sha256',b,bytes.fromhex(salt),ROUNDS).hex()
def verify(value,salt,expected):
    try:b=pw_bytes(value)
    except ValueError:b=b''
    actual=hashlib.pbkdf2_hmac('sha256',b,bytes.fromhex(salt),ROUNDS).hex()
    return hmac.compare_digest(actual,expected)
def legacy_matches(value,encoded):
    # Linux libcrypt verifies existing SHA-512 crypt without plaintext export or subprocess arguments.
    if not re.fullmatch(r'\$6\$(?:rounds=(?:[1-9][0-9]{3,5})\$)?[A-Za-z0-9./]{1,16}\$[A-Za-z0-9./]{86}',encoded):return False
    try:
        b=pw_bytes(value)
        lib=ctypes.CDLL(ctypes.util.find_library('crypt') or 'libcrypt.so.1')
        lib.crypt.argtypes=[ctypes.c_char_p,ctypes.c_char_p];lib.crypt.restype=ctypes.c_char_p
        with LOCK:
            got=lib.crypt(b,encoded.encode())
            return got is not None and hmac.compare_digest(got,encoded.encode())
    except (ValueError,OSError):return False
def encode_policy(selected,fast,night,weekday,weekly,phone,catalog,zone=None):
    selected=list(dict.fromkeys(selected))
    if len(selected)>len(catalog) or not {'downloads','incoming'}<=set(selected)<=set(catalog):raise ValueError('Downloads and incoming are required; choose only approved storage folders.')
    if int(fast) not in (15,30,60) or int(weekday) not in range(7):raise ValueError('Choose a supported schedule.')
    if not all(re.fullmatch(r'(?:[01][0-9]|2[0-3]):[0-5][0-9]',v or '') for v in (night,weekly)):raise ValueError('Enter a valid schedule time.')
    p={'folders':selected,'fast_minutes':int(fast),'night_time':night,'weekly_day':int(weekday),'weekly_time':weekly,'phone_requested':bool(phone)}
    if zone is not None:
        from zoneinfo import ZoneInfo,ZoneInfoNotFoundError
        try:
            if not isinstance(zone,str) or len(zone)>100 or zone.startswith('/') or '..' in zone.split('/'):raise ValueError()
            ZoneInfo(zone)
        except (ValueError,ZoneInfoNotFoundError):raise ValueError('Choose a valid IANA timezone.')
        p['timezone']=zone
    return p
class Store:
    def __init__(self,db,bootstrap,profiles,internal_key,clock=time.time):
        self.path=Path(db);self.bootstrap=Path(bootstrap);self.profiles=Path(profiles);self.key=Path(internal_key);self.clock=clock
        self.path.parent.mkdir(parents=True,exist_ok=True)
        fd=os.open(self.path,os.O_CREAT|os.O_NOFOLLOW|os.O_RDWR,0o600);os.close(fd)
        if self.path.stat().st_mode&0o077:raise RuntimeError('Account database permissions unsafe')
        with self.conn() as c:
            c.executescript("""CREATE TABLE IF NOT EXISTS owner(id INTEGER PRIMARY KEY CHECK(id=1),username TEXT NOT NULL,salt TEXT NOT NULL,pw TEXT NOT NULL,recovery TEXT NOT NULL,policy TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS sessions(id TEXT PRIMARY KEY,csrf TEXT NOT NULL,created INTEGER NOT NULL,last INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS attempts(bucket TEXT PRIMARY KEY,failures INTEGER NOT NULL,start INTEGER NOT NULL,blocked INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY,at INTEGER NOT NULL,event TEXT NOT NULL);
            """)
    @contextmanager
    def conn(self):
        c=sqlite3.connect(self.path,timeout=8);c.row_factory=sqlite3.Row
        try:
            with c:yield c
        finally:c.close()
    def now(self):return int(self.clock())
    def boot(self):
        # Explicit host provisioning only; missing or malformed configuration fails closed.
        try:
            if self.bootstrap.stat().st_mode&0o077:raise ValueError()
            v=json.loads(self.bootstrap.read_text())
            if v['mode']=='fresh' and re.fullmatch('[0-9a-f]{64}',v['claim_sha256']):return v
            if v['mode']=='migration' and USER.fullmatch(v['legacy_username']) and isinstance(v['legacy_hash'],str):return v
        except (OSError,ValueError,KeyError,TypeError):pass
        return None
    def catalog(self):
        p=json.loads(self.profiles.read_text())
        roots=[]
        for k,items in p.items():
            if k not in GROUPS:raise ValueError('Unknown installed schedule')
            for x in items:
                slug=x['slug']
                if slug not in GROUPS[k] or slug in roots:raise ValueError('Invalid installed folder')
                roots.append(slug)
        if not {'downloads','incoming'}<=set(roots):raise ValueError('Required watcher roots unavailable')
        return roots
    def labels(self):return storage_labels(self.catalog(),os.getenv('ZIMASHIELD_NATIVE_PINS'))
    def phone_ready(self):
        marker=os.getenv('ZIMASHIELD_NATIVE_NTFY_READY')
        if marker:
            try:
                v=json.loads(Path(marker).read_text());return v.get('acl_verified') is True and type(v.get('ts'))==int and 0<=int(time.time())-v['ts']<=40
            except (OSError,ValueError):return False
        return bool((self.boot() or {}).get('phone_preconfigured'))
    def defaults(self):
        b=self.boot() or {}
        return encode_policy(self.catalog(),30,'01:15',6,'03:15',b.get('mode')=='migration' and b.get('phone_preconfigured',False),self.catalog(),b.get('timezone',os.getenv('TZ','UTC')) if os.getenv('ZIMASHIELD_NATIVE_PINS') else None)
    def owner(self):
        with self.conn() as c:return c.execute('SELECT * FROM owner WHERE id=1').fetchone()
    def policy(self):
        row=self.owner()
        if row:return json.loads(row['policy'])
        b=self.boot()
        if b and b['mode']=='migration' and not os.getenv('ZIMASHIELD_NATIVE_PINS'):return self.defaults()
        return None
    def audit(self,c,event):c.execute('INSERT INTO audit(at,event) VALUES(?,?)',(self.now(),event))
    def throttle(self,c,bucket):
        row=c.execute('SELECT * FROM attempts WHERE bucket=?',(bucket,)).fetchone()
        return bool(row and row['blocked']>self.now())
    def failed(self,c,bucket):
        now=self.now()
        row=c.execute('SELECT * FROM attempts WHERE bucket=?',(bucket,)).fetchone()
        count=(row['failures']+1) if row and now-row['start']<900 else 1
        start=row['start'] if row and now-row['start']<900 else now
        c.execute('INSERT OR REPLACE INTO attempts VALUES(?,?,?,?)',(bucket,count,start,now+min(900,30*2**min(count-5,5)) if count>=5 else 0))
        self.audit(c,'authentication failed')
        LOG.warning('ZIMASHIELD_AUTH_FAILURE')
    def cleared(self,c,bucket):c.execute('DELETE FROM attempts WHERE bucket=?',(bucket,))
    def session(self,c):
        s=token();csrf=token();now=self.now()
        c.execute('DELETE FROM sessions WHERE last<? OR created<?',(now-IDLE,now-LIFETIME))
        c.execute('INSERT INTO sessions VALUES(?,?,?,?)',(digest(s),csrf,now,now))
        return s,csrf
    def lookup(self,s,refresh=True):
        if not validtoken(s):return None
        now=self.now()
        with self.conn() as c:
            row=c.execute('SELECT * FROM sessions WHERE id=?',(digest(s),)).fetchone()
            if not row:return None
            if now-row['last']>=IDLE or now-row['created']>=LIFETIME or now<row['created']:
                c.execute('DELETE FROM sessions WHERE id=?',(digest(s),));return None
            if refresh and now-row['last']>=30:c.execute('UPDATE sessions SET last=? WHERE id=?',(now,digest(s)))
            return row
    def internal(self):
        supplied=request.headers.get('X-ZimaShield-Internal','')
        if not supplied or len(supplied)>128:return False
        try: key=self.key.read_text().strip()
        except OSError:return False
        return len(key)>=32 and hmac.compare_digest(supplied,key)
    def correct(self,c,username,password,bucket):
        if self.throttle(c,bucket):return False,'Too many attempts. Wait before retrying.'
        row=c.execute('SELECT * FROM owner WHERE id=1').fetchone()
        ok=verify(password,row['salt'] if row else '00'*16,row['pw'] if row else DUMMY)
        if not row or not hmac.compare_digest(str(username).encode('utf-8'),row['username'].encode('utf-8')) or not ok:
            self.failed(c,bucket);return False,'Incorrect username or password.'
        self.cleared(c,bucket);return True,''
    def bootstrap_available(self,b):
        if not b:return False
        if b['mode']=='fresh' and 'claim_expires_at' in b:
            expires=b['claim_expires_at']
            if type(expires) is not int or self.now()>=expires:return False
        return not (self.path.parent/'account-setup-consumed').exists()
    def verify_bootstrap(self,proof,old_user,old_pw):
        b=self.boot()
        if not self.bootstrap_available(b):return False,'Owner setup is unavailable, consumed or expired.'
        with self.conn() as c:
            c.execute('BEGIN IMMEDIATE')
            if c.execute('SELECT 1 FROM owner').fetchone():return False,'Owner already registered.'
            if self.throttle(c,'setup'):return False,'Too many attempts. Wait before retrying.'
            ok=(validtoken(proof) and hmac.compare_digest(digest(proof),b['claim_sha256'])) if b['mode']=='fresh' else (old_user==b['legacy_username'] and legacy_matches(old_pw,b['legacy_hash']))
            if not ok:self.failed(c,'setup');return False,'Owner verification failed.'
            return True,''
    def create(self,proof,old_user,old_pw,new_user,password,confirm,policy):
        if not USER.fullmatch(new_user or ''):raise ValueError('Choose a username of 3–32 letters, numbers, dots, underscores or hyphens.')
        recovery=token()
        b=self.boot()
        if not self.bootstrap_available(b):raise ValueError('Owner setup is not provisioned, has expired or been consumed. Contact the installation owner.')
        with self.conn() as c:
            c.execute('BEGIN IMMEDIATE')
            if c.execute('SELECT 1 FROM owner').fetchone():raise ValueError('An owner already exists.')
            if self.throttle(c,'setup'):raise ValueError('Too many attempts. Wait before retrying.')
            ok=(validtoken(proof) and hmac.compare_digest(digest(proof),b['claim_sha256'])) if b['mode']=='fresh' else (old_user==b['legacy_username'] and legacy_matches(old_pw,b['legacy_hash']))
            if not ok:self.failed(c,'setup');return None,None,'Owner verification failed.'
            salt,pw=new_password(password,confirm)
            c.execute('INSERT INTO owner VALUES(1,?,?,?,?,?)',(new_user,salt,pw,digest(recovery),json.dumps(policy)))
            self.audit(c,'owner setup '+b['mode']);self.cleared(c,'setup')
            session,_=self.session(c)
        marker=self.path.parent/'account-setup-consumed'
        fd=os.open(marker,os.O_CREAT|os.O_WRONLY|os.O_NOFOLLOW,0o600);os.close(fd)
        return session,recovery,None
    def reset(self,username,code,password,confirm):
        replacement=token()
        with self.conn() as c:
            c.execute('BEGIN IMMEDIATE')
            if self.throttle(c,'recover'):return None,'Too many attempts. Wait before retrying.'
            row=c.execute('SELECT * FROM owner WHERE id=1').fetchone()
            matched=validtoken(code) and row and hmac.compare_digest(digest(code),row['recovery']) and hmac.compare_digest(username.encode('utf-8'),row['username'].encode('utf-8'))
            if not matched:self.failed(c,'recover');return None,'Recovery verification failed.'
            salt,pw=new_password(password,confirm)
            c.execute('UPDATE owner SET salt=?,pw=?,recovery=? WHERE id=1',(salt,pw,digest(replacement)))
            c.execute('DELETE FROM sessions');self.cleared(c,'recover');self.cleared(c,'login');self.audit(c,'password recovered; sessions revoked')
        return replacement,None
def install(app,store,after_setup=lambda:None):
    app.extensions['zimashield_account']=store
    app.config['MAX_CONTENT_LENGTH']=32768
    def secure_cookie(r,name,value,age):r.set_cookie(name,value,max_age=age,secure=True,httponly=True,samesite='Strict',path='/')
    def clear_cookie(r,name):r.delete_cookie(name,secure=True,httponly=True,samesite='Strict',path='/')
    def preauth():
        p=request.cookies.get(PRE,'')
        return p if validtoken(p) else token()
    def form_check(auth=False):
        if request.headers.get('Sec-Fetch-Site')=='cross-site':abort(403)
        origin=request.headers.get('Origin')
        if origin and origin!='https://'+request.host:abort(403)
        csrf=request.form.get('csrf','')
        expected=g.zs_session['csrf'] if auth else request.cookies.get(PRE,'')
        if not validtoken(expected) or not validtoken(csrf) or not hmac.compare_digest(csrf,expected):abort(403)
        if auth:store.lookup(request.cookies.get(COOKIE,''),refresh=True)
    def page(screen,**kw):
        kw.setdefault('native_phone',bool(os.getenv('ZIMASHIELD_NATIVE_ENROLMENT')))
        public_form=screen in ('setup','login','recover','unavailable')
        logged=getattr(g,'zs_session',None) is not None and not public_form
        csrf=g.zs_session['csrf'] if logged else preauth()
        r=make_response(render_template('account.html',screen=screen,csrf=csrf,**kw))
        r.headers['Cache-Control']='no-store'
        if not logged:secure_cookie(r,PRE,csrf,900)
        return r
    def issue(r,session):
        secure_cookie(r,COOKIE,session,LIFETIME);clear_cookie(r,PRE);return r
    def success(code,title,session=None,login_required=False,protection_warning=False):
        r=page('recovery_code',code=code,title=title,login_required=login_required,protection_warning=protection_warning)
        if session:issue(r,session)
        elif login_required:clear_cookie(r,COOKIE)
        return r
    public={'/account/login','/account/setup','/account/verify-owner','/account/recover','/account/assets/account.css','/account/assets/account.js','/account/assets/brand.png'}
    internal_paths={'/','/health','/api/status','/api/scans','/internal/policy'}
    @app.before_request
    def account_guard():
        g.zs_session=store.lookup(request.cookies.get(COOKIE,''),refresh=False)
        if request.path in internal_paths and store.internal() and (request.method=='GET' or request.path=='/api/scans'):
            g.zs_internal=True;return None
        if request.path.startswith('/internal/'):return jsonify(error='Not available'),403
        if request.path in public:return None
        if request.path=='/_native/ntfy-ready' and os.getenv('ZIMASHIELD_NATIVE_NTFY_READY'):return None
        if not g.zs_session:
            if request.path.startswith('/api/') or request.path in ('/account/session-check','/account/activity-token','/account/activity'):return jsonify(error='Authentication required'),401
            return redirect('/account/login' if store.owner() else '/account/setup',303)
    @app.after_request
    def auth_headers(r):
        r.headers['Cache-Control']='no-store'
        r.headers['Pragma']='no-cache'
        r.headers['Referrer-Policy']='same-origin'
        if request.path.startswith('/account/'):
            r.headers['Content-Security-Policy']="default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
            r.headers['X-Frame-Options']='DENY'
        return r
    from flask import send_from_directory
    @app.get('/account/assets/<name>')
    def asset(name):
        if name not in ('account.css','account.js','brand.png'):abort(404)
        return send_from_directory(Path(__file__).parent/'account_assets',name)
    @app.post('/account/verify-owner')
    def verify_owner():
        form_check()
        ok,error=store.verify_bootstrap(request.form.get('claim',''),request.form.get('legacy_user',''),request.form.get('legacy_password',''))
        return jsonify(ok=ok,error=error),200 if ok else 403
    @app.route('/account/setup',methods=['GET','POST'])
    def setup_page():
        if store.owner():return redirect('/account/login',303)
        b=store.boot()
        if not b or (store.path.parent/'account-setup-consumed').exists():return page('unavailable'),503
        defaults=store.defaults(); error=None
        if request.method=='POST':
            form_check()
            try:
                policy=encode_policy(request.form.getlist('folders'),request.form.get('fast'),request.form.get('night'),request.form.get('weekday'),request.form.get('weekly'),request.form.get('phone')=='on',store.catalog(),request.form.get('timezone',store.defaults().get('timezone','UTC')) if os.getenv('ZIMASHIELD_NATIVE_PINS') else None)
                s,code,error=store.create(request.form.get('claim',''),request.form.get('legacy_user',''),request.form.get('legacy_password',''),request.form.get('username',''),request.form.get('password',''),request.form.get('confirm',''),policy)
                if s:
                    warning=False
                    try:after_setup()
                    except Exception:LOG.error('Protection worker failed to start after setup');warning=True
                    return success(code,'Save your recovery code',s,protection_warning=warning)
            except (ValueError,TypeError,KeyError) as e:error=str(e)
        return page('setup',mode=b['mode'],labels=store.labels(),policy=defaults,catalog=store.catalog(),phone_ready=store.phone_ready(),error=error)
    @app.route('/account/login',methods=['GET','POST'])
    def login():
        if not store.owner():return redirect('/account/setup',303)
        if request.method=='GET' and g.zs_session:return redirect(DASH,303)
        error=None
        if request.method=='POST':
            form_check()
            with store.conn() as c:
                c.execute('BEGIN IMMEDIATE')
                ok,error=store.correct(c,request.form.get('username',''),request.form.get('password',''),'login')
                if ok:
                    s,_=store.session(c);store.audit(c,'login')
            if ok:return issue(redirect(DASH,303),s)
        return page('login',error=error)
    @app.route('/account/recover',methods=['GET','POST'])
    def recover():
        if not store.owner():return redirect('/account/setup',303)
        error=None
        if request.method=='POST':
            form_check()
            try:
                code,error=store.reset(request.form.get('username',''),request.form.get('code',''),request.form.get('password',''),request.form.get('confirm',''))
                if code:return success(code,'Password reset — save the replacement code',login_required=True)
            except ValueError as e:error=str(e)
        return page('recover',error=error)
    @app.get('/account/security')
    def security():
        return page('security',username=store.owner()['username'],policy=store.policy(),catalog=store.catalog(),labels=store.labels(),phone_ready=store.phone_ready(),notice=request.args.get('saved')=='1')
    @app.post('/account/security')
    def change():
        form_check(True);row=store.owner();action=request.form.get('action','');error=None;notice=False;code=None;session=None
        try:
            with store.conn() as c:
                c.execute('BEGIN IMMEDIATE')
                # Re-read the account in the write transaction; stale concurrent forms cannot act after session revocation.
                if not c.execute('SELECT 1 FROM sessions WHERE id=?',(g.zs_session['id'],)).fetchone():abort(401)
                ok,error=store.correct(c,row['username'],request.form.get('current',''),'sensitive')
                if not ok:pass
                elif action=='credentials':
                    user=request.form.get('username','')
                    if not USER.fullmatch(user):raise ValueError('Choose a valid username.')
                    new=request.form.get('password','')
                    if not new and request.form.get('confirm',''):raise ValueError('Enter and confirm the new password, or leave both fields blank.')
                    salt,pw=new_password(new,request.form.get('confirm','')) if new else (row['salt'],row['pw'])
                    c.execute('UPDATE owner SET username=?,salt=?,pw=?',(user,salt,pw))
                    c.execute('DELETE FROM sessions');session,_=store.session(c);store.audit(c,'credentials changed')
                    notice=True
                elif action=='recovery':
                    code=token();c.execute('UPDATE owner SET recovery=?',(digest(code),));store.audit(c,'recovery regenerated')
                elif action=='phone':
                    path=os.getenv('ZIMASHIELD_NATIVE_ENROLMENT')
                    if not path or not store.phone_ready():raise ValueError('Private ntfy not verified yet.')
                    p=Path(path);st=p.lstat()
                    if not p.is_file() or p.is_symlink() or st.st_mode&0o077:raise ValueError('Private enrollment unavailable.')
                    info=json.loads(p.read_text())
                    if info.get('username')!='subscriber' or info.get('topic')!='zimashield-alerts':raise ValueError('Unverified private enrollment.')
                    store.audit(c,'phone enrollment viewed')
                    return page('phone_enrolment',phone=info)
                elif action=='all':
                    c.execute('DELETE FROM sessions');store.audit(c,'all sessions signed out')
                    r=redirect('/account/login',303);clear_cookie(r,COOKIE);return r
                elif action=='schedule':
                    policy=encode_policy(request.form.getlist('folders'),request.form.get('fast'),request.form.get('night'),request.form.get('weekday'),request.form.get('weekly'),request.form.get('phone')=='on',store.catalog(),request.form.get('timezone',store.defaults().get('timezone','UTC')) if os.getenv('ZIMASHIELD_NATIVE_PINS') else None)
                    c.execute('UPDATE owner SET policy=?',(json.dumps(policy),));store.audit(c,'protection schedule updated');notice=True
                else:raise ValueError('Unknown account action.')
        except ValueError as e:error=str(e)
        if code:return success(code,'Save your replacement recovery code')
        if notice:
            r=redirect('/account/security?saved=1',303)
            return issue(r,session) if session else r
        return page('security',username=store.owner()['username'],policy=store.policy(),catalog=store.catalog(),labels=store.labels(),phone_ready=store.phone_ready(),error=error)
    @app.post('/account/logout')
    def logout():
        form_check(True)
        with store.conn() as c:c.execute('DELETE FROM sessions WHERE id=?',(g.zs_session['id'],));store.audit(c,'logout')
        r=redirect('/account/login',303);clear_cookie(r,COOKIE);return r
    @app.get('/account/activity-token')
    def activity_token():return jsonify(csrf=g.zs_session['csrf'])
    @app.post('/account/activity')
    def activity():
        if request.headers.get('Origin')!='https://'+request.host or request.headers.get('Sec-Fetch-Site')=='cross-site' or not validtoken(request.headers.get('X-Account-CSRF','')) or not hmac.compare_digest(request.headers.get('X-Account-CSRF',''),g.zs_session['csrf']):abort(403)
        store.lookup(request.cookies.get(COOKIE,''),refresh=True);return '',204
    @app.get('/_native/ntfy-ready')
    def ntfy_ready():return ('',204) if store.phone_ready() else ('',403)
    @app.get('/account/session-check')
    def check():return '',204
    @app.get('/internal/policy')
    def policy():return jsonify(policy=store.policy())
    return store
