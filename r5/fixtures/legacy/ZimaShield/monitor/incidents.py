"""ZimaShield incident alerts: durable, private, and limited to new security incidents."""
import os,sys,time,sqlite3,json,hashlib,re,stat,socket,http.client,struct,contextlib
from pathlib import Path,PurePosixPath
DB=Path(os.environ.get('ZIMASHIELD_DB','/var/lib/zimashield/data/clamav-dashboard.db'))
DASHBOARD=os.environ.get('ZIMASHIELD_DASHBOARD_SOCKET','/var/lib/zimashield/app-io/dashboard.sock')
NTFY=os.environ.get('ZIMASHIELD_NTFY_SOCKET','/var/lib/zimashield/ntfy-io/ntfy.sock')
GATEWAYS=tuple(os.environ.get('ZIMASHIELD_GATEWAYS','zimashield-gateway').split(','))
EXPECTED=os.environ.get('ZIMASHIELD_ALERT_URL','https://example.invalid/zimashield-alerts')
TOKEN=re.compile(r'tk_[a-zA-Z0-9_-]{12,256}')
AUTH_FAILURE=re.compile(rb'password mismatch|user "[^"\r\n]+" was not found',re.I)
SCOPES={'downloads','incoming','construction','documents','gallery','media','photos'}
class RetryBeforeSend(Exception):pass
class DeliveryUncertain(Exception):pass

def ident(path,signature):
    # Store only a digest. Never send private paths, source addresses or signatures.
    if not isinstance(path,str) or not isinstance(signature,str) or not path or not signature:raise ValueError('Invalid finding identity')
    return hashlib.sha256((path+'\0'+signature).encode('utf-8','surrogatepass')).hexdigest()

def signature(s):
    if not isinstance(s,str):raise ValueError('Invalid detection signature')
    s=s.strip()
    if s.startswith('stream: ') and s.endswith(' FOUND'):s=s[8:-6].strip()
    return s

def canonical_incoming(folder,encoded):
    parts=json.loads(encoded)
    if folder not in SCOPES or not isinstance(parts,list) or not parts or any(not isinstance(x,str) or x in ('','.','..') or '/' in x or '\0' in x for x in parts):raise ValueError('Invalid incoming path')
    return '/scheduled-scan/'+folder+'/'+ '/'.join(parts)

class U(http.client.HTTPConnection):
    def __init__(self,path,timeout=6):super().__init__('localhost',timeout=timeout);self.path=str(path)
    def connect(self):
        self.sock=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)

def get_unix(path,uri,limit=2*1024*1024):
    c=U(path,timeout=4)
    try:
        c.request('GET',uri);r=c.getresponse()
        if r.status!=200:raise RuntimeError('Read-only source rejected')
        b=r.read(limit+1)
        if len(b)>limit:raise ValueError('Source response exceeds bound')
        return b
    finally:c.close()

def docker_lines(raw):
    # Non-TTY Docker logs are 8-byte stdcopy header + payload.
    # Accept plain text only when no stdcopy header is present.
    if not raw:return b''
    if len(raw)>=8 and raw[0] in (0,1,2) and raw[1:4]==b'\0\0\0':
        out=[];p=0
        while p<len(raw):
            if len(raw)-p<8 or raw[p] not in (0,1,2) or raw[p+1:p+4]!=b'\0\0\0':raise ValueError('Truncated Docker log stream')
            n=struct.unpack('>I',raw[p+4:p+8])[0];p+=8
            if n>len(raw)-p:raise ValueError('Truncated Docker log frame')
            out.append(raw[p:p+n]);p+=n
        return b''.join(out)
    return raw

def count_bad_gateway(raw):
    return sum(bool(AUTH_FAILURE.search(line)) for line in docker_lines(raw).splitlines())

def gateway_failures(name,now):
    if name not in GATEWAYS:raise ValueError('Unexpected gateway')
    raw=get_unix('/var/run/docker.sock',f'/containers/{name}/logs?stdout=1&stderr=1&timestamps=1&since={max(0,now-300)}&tail=500',1024*1024)
    lines=docker_lines(raw).splitlines()
    # A full tail means absence cannot reliably establish recovery.
    if len(lines)>=500 and not any(AUTH_FAILURE.search(x) for x in lines):raise ValueError('Gateway log window truncated')
    return sum(bool(AUTH_FAILURE.search(x)) for x in lines)

def publish(url,token,title,body,priority,socket_path=NTFY):
    if url!=EXPECTED or not isinstance(token,str) or not TOKEN.fullmatch(token):raise RetryBeforeSend('Publisher scope mismatch')
    if not title.startswith('ZimaShield ') or priority not in ('high','default') or len(body)>500:raise RetryBeforeSend('Alert payload invalid')
    c=U(socket_path)
    try:
        try:c.connect()
        except (OSError,TimeoutError) as e:raise RetryBeforeSend('Private notifier unavailable before send') from e
        try:
            c.request('POST','/zimashield-alerts',body.encode(),{'Authorization':'Bearer '+token,'Title':title,'Priority':priority})
            r=c.getresponse()
            if 400<=r.status<500:raise RetryBeforeSend('Private notifier explicitly rejected delivery')
            if r.status!=200:raise DeliveryUncertain('Private notifier response uncertain')
            b=r.read(4097)
            j=json.loads(b)
            if len(b)>4096 or not isinstance(j.get('id'),str) or not j['id']:raise DeliveryUncertain('Missing acceptance receipt')
            return j['id']
        except RetryBeforeSend:raise
        except DeliveryUncertain:raise
        except Exception as e:raise DeliveryUncertain('Delivery after request is uncertain') from e
    finally:c.close()

class Ledger:
    def __init__(self,p):
        self.path=Path(p)
        parent=self.path.parent.stat()
        if parent.st_uid!=os.geteuid() or parent.st_mode&0o022:raise ValueError('Private alert state directory required')
        if self.path.exists():
            s=self.path.lstat()
            if not stat.S_ISREG(s.st_mode) or s.st_uid!=os.geteuid() or s.st_mode&0o077 or s.st_nlink!=1:raise ValueError('Unsafe alert ledger')
        self.c=sqlite3.connect(self.path,timeout=3);os.chmod(self.path,0o600)
        self.c.row_factory=sqlite3.Row
        self.c.executescript("""
        PRAGMA journal_mode=DELETE;
        PRAGMA synchronous=FULL;
        CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY,value INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS cases(id INTEGER PRIMARY KEY,kind TEXT NOT NULL,key TEXT NOT NULL,opened INTEGER NOT NULL,closed INTEGER);
        CREATE UNIQUE INDEX IF NOT EXISTS active_case ON cases(kind,key) WHERE closed IS NULL;
        CREATE TABLE IF NOT EXISTS refs(source TEXT NOT NULL,ref TEXT NOT NULL,case_id INTEGER NOT NULL,resolved INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(source,ref));
        CREATE TABLE IF NOT EXISTS outbox(id INTEGER PRIMARY KEY,case_id INTEGER NOT NULL,phase TEXT NOT NULL,state TEXT NOT NULL DEFAULT 'pending',attempts INTEGER NOT NULL DEFAULT 0,retry_at INTEGER NOT NULL DEFAULT 0,receipt TEXT,UNIQUE(case_id,phase));
        """)
        # If a process stopped while a POST was in flight, never automatically resend it.
        with self.c:self.c.execute("UPDATE outbox SET state='uncertain' WHERE state='sending'")
    def close(self):self.c.close()
    def get(self,k):
        row=self.c.execute('SELECT value FROM meta WHERE key=?',(k,)).fetchone()
        return row[0] if row else None
    def set(self,k,v):self.c.execute('INSERT INTO meta VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value',(k,v))
    def open(self,kind,key,now):
        row=self.c.execute('SELECT id FROM cases WHERE kind=? AND key=? AND closed IS NULL',(kind,key)).fetchone()
        if row:return row[0]
        cid=self.c.execute('INSERT INTO cases(kind,key,opened) VALUES(?,?,?)',(kind,key,now)).lastrowid
        self.c.execute("INSERT INTO outbox(case_id,phase) VALUES(?,'open')",(cid,))
        return cid
    def close_case(self,cid,now):
        cur=self.c.execute('UPDATE cases SET closed=? WHERE id=? AND closed IS NULL',(now,cid))
        if cur.rowcount:self.c.execute("INSERT OR IGNORE INTO outbox(case_id,phase) VALUES(?,'recovery')",(cid,))
    def episode(self,kind,key,active,now):
        # Unknown/stale sources never resolve an incident.
        if active is None:return
        with self.c:
            if active:self.open(kind,key,now)
            else:
                row=self.c.execute('SELECT id FROM cases WHERE kind=? AND key=? AND closed IS NULL',(kind,key)).fetchone()
                if row:self.close_case(row[0],now)
    def malware(self,key,source,ref,now):
        if self.c.execute('SELECT 1 FROM refs WHERE source=? AND ref=?',(source,ref)).fetchone():return
        cid=self.open('malware',key,now)
        self.c.execute('INSERT INTO refs(source,ref,case_id) VALUES(?,?,?)',(source,ref,cid))
    def resolved(self,source,ref,now):
        self.c.execute('UPDATE refs SET resolved=1 WHERE source=? AND ref=?',(source,ref))
        row=self.c.execute('SELECT case_id FROM refs WHERE source=? AND ref=?',(source,ref)).fetchone()
        if row:
            cid=row[0]
            if not self.c.execute('SELECT 1 FROM refs WHERE case_id=? AND resolved=0',(cid,)).fetchone():self.close_case(cid,now)
    def unresolved_refs(self,source):
        return [r[0] for r in self.c.execute('SELECT r.ref FROM refs r JOIN cases i ON r.case_id=i.id WHERE r.source=? AND r.resolved=0 AND i.closed IS NULL',(source,))]
    def state(self):
        return dict(self.c.execute('SELECT state,count(*) FROM outbox GROUP BY state').fetchall())
    def drain(self,now,send):
        # One POST per category/phase per poll; simultaneous new findings are grouped.
        # Recovery is eligible only after the corresponding open notification was accepted.
        rows=self.c.execute("""SELECT o.id,o.case_id,o.phase,i.kind FROM outbox o JOIN cases i ON i.id=o.case_id
        WHERE o.state='pending' AND o.retry_at<=? AND (o.phase='open' OR EXISTS(SELECT 1 FROM outbox a WHERE a.case_id=o.case_id AND a.phase='open' AND a.state='sent'))
        ORDER BY CASE o.phase WHEN 'open' THEN 0 ELSE 1 END,o.id LIMIT 1000""",(now,)).fetchall()
        groups={}
        for r in rows:groups.setdefault((r['kind'],r['phase']),[]).append(r)
        for (kind,phase),batch in groups.items():
            ids=[r['id'] for r in batch];q=','.join('?' for _ in ids)
            title,body=message(kind,phase,len(batch))
            # Persist sending before network activity; survives power loss.
            with self.c:self.c.execute(f"UPDATE outbox SET state='sending',attempts=attempts+1 WHERE id IN ({q})",ids)
            try:receipt=send(title,body,'high' if phase=='open' else 'default')
            except RetryBeforeSend:
                with self.c:self.c.execute(f"UPDATE outbox SET state='pending',retry_at=? WHERE id IN ({q})",[now+60,*ids])
            except Exception:
                with self.c:self.c.execute(f"UPDATE outbox SET state='uncertain' WHERE id IN ({q})",ids)
            else:
                with self.c:self.c.execute(f"UPDATE outbox SET state='sent',receipt=? WHERE id IN ({q})",[receipt,*ids])

def message(kind,phase,n):
    names={'malware':'malware','ransomware':'suspected ransomware','ssh':'SSH authentication','gateway':'dashboard authentication','coverage':'protection telemetry'}
    name=names[kind]
    if phase=='open':
        bodies={'malware':f'{n} new malware finding(s). Review the private dashboard; no automatic deletion.',
                'ransomware':'Rapid distinct file changes crossed the watcher threshold. Suspected ransomware; investigate in the dashboard.',
                'ssh':'New failed SSH authentication activity. Review access; this is not proof of a successful intrusion.',
                'gateway':'New rejected dashboard credentials. Review private access; this is not proof of a successful intrusion.',
                'coverage':'Protection telemetry has been unavailable or incomplete for two minutes. Review the dashboard.'}
        return 'ZimaShield '+name+' alert',bodies[kind]
    bodies={'malware':f'{n} alerted malware finding(s) have documented resolution.',
            'ransomware':'The rapid-change signal has cleared. This is not proof that ransomware was removed.',
            'ssh':'The observed failed SSH authentication episode has cleared; no new failures in the latest five-minute window.',
            'gateway':'The observed rejected dashboard-authentication episode has cleared; no new failures in the latest five-minute window.',
            'coverage':'Protection telemetry is reporting again. Check the dashboard for historical gaps.'}
    return 'ZimaShield '+name+' recovery',bodies[kind]

def open_db():
    if not DB.is_file():raise OSError('Scan history unavailable')
    c=sqlite3.connect(DB.as_uri()+'?mode=ro',uri=True,timeout=2)
    c.row_factory=sqlite3.Row;c.execute('PRAGMA query_only=ON')
    return c

def scan_observations(l,row,now):
    ident_id=row.get('id');n=row.get('infected')
    if type(ident_id)!=int or type(n)!=int or n<0:raise ValueError('Invalid scan observation')
    if n==0:return
    ds=row.get('detections',[])
    if isinstance(ds,str):ds=json.loads(ds)
    if not isinstance(ds,list):raise ValueError('Invalid scan detections')
    represented=0;limited=0
    for item in ds:
        if not isinstance(item,dict):continue
        f=item.get('file');raw=item.get('signature')
        if not isinstance(raw,str) or not raw:continue
        sig=signature(raw)
        if sig.startswith('Heuristics.Limits.Exceeded'):limited+=1;continue
        if not isinstance(f,str) or not f:continue
        key=ident(f,sig);represented+=1
        l.malware(key,'scan',str(ident_id)+':'+key,now)
    if represented+limited<n:
        # A genuine recorded detection exists but detail was unavailable. Stable per scan.
        key=ident('scan:'+str(ident_id),'recorded detection with details unavailable')
        l.malware(key,'scan',str(ident_id)+':'+key,now)

def collect_db(l,now,cfg,db_factory=open_db):
    with contextlib.closing(db_factory()) as db, l.c:
        if l.get('incoming_cursor') is None:
            l.set('incoming_cursor',int(db.execute("SELECT coalesce(max(id),0) FROM shield_events_v1 WHERE kind='detection'").fetchone()[0]))
        if l.get('scan_cursor') is None:
            l.set('scan_cursor',int(db.execute('SELECT coalesce(max(id),0) FROM scans WHERE finished_at IS NOT NULL').fetchone()[0]))
        for r in db.execute("SELECT id,folder,path,detail,resolved_at FROM shield_events_v1 WHERE kind='detection' AND id>? ORDER BY id LIMIT 1000",(l.get('incoming_cursor'),)):
            sig=signature(r['detail'])
            if not sig.startswith('Heuristics.Limits.Exceeded'):
                try:key=ident(canonical_incoming(r['folder'],r['path']),sig)
                except (ValueError,TypeError):key=ident('incoming-event:'+str(r['id']),sig)
                ref=str(r['id']);l.malware(key,'incoming',ref,now)
                if r['resolved_at'] is not None:l.resolved('incoming',ref,now)
            l.set('incoming_cursor',r['id'])
        for r in db.execute("SELECT id,infected,status,finished_at,CASE WHEN infected>0 THEN detections_json ELSE '[]' END AS detections FROM scans WHERE id>? AND finished_at IS NOT NULL ORDER BY id LIMIT 100",(l.get('scan_cursor'),)):
            scan_observations(l,dict(r),now);l.set('scan_cursor',r['id'])
        # Query only still-open references. Never assume absence is resolution.
        for ref in l.unresolved_refs('incoming'):
            r=db.execute("SELECT resolved_at FROM shield_events_v1 WHERE id=? AND kind='detection'",(int(ref),)).fetchone()
            if r is not None and r[0] is not None:l.resolved('incoming',ref,now)
        reviewed=cfg.get('resolved',[])
        if isinstance(reviewed,list):
            for ref in l.unresolved_refs('scan'):
                sid=int(ref.split(':',1)[0])
                r=db.execute("SELECT id,finished_at,infected,errors,skipped FROM scans WHERE id=?",(sid,)).fetchone()
                if r and r['finished_at'] and any(isinstance(a,dict) and all(a.get(k)==r[k] for k in ('id','finished_at','infected','errors','skipped')) for a in reviewed):l.resolved('scan',ref,now)

def collect_active(l,now,reader=get_unix):
    status=json.loads(reader(DASHBOARD,'/api/status'))
    if 'active' not in status:raise ValueError('Missing active scan observation')
    r=status['active']
    if r is not None:
        if not isinstance(r,dict):raise ValueError('Invalid active scan')
        with l.c:scan_observations(l,r,now)

def tick(l,cfg,now,load_feed,journal,send,db_factory=open_db,active_reader=get_unix,gateway_reader=gateway_failures):
    coverage=[];checks=[]
    try:collect_db(l,now,cfg,db_factory);checks.append('scan and incoming journal')
    except Exception:coverage.append('scan and incoming detection journal')
    try:collect_active(l,now,active_reader);checks.append('live scan')
    except Exception:coverage.append('live scan detections')
    try:
        v=load_feed(cfg['feed'])
        if type(v['ts'])!=int or abs(now-v['ts'])>120 or type(v['burst'])!=bool or type(v['gap'])!=bool:raise ValueError()
        l.episode('ransomware','rapid-file-change',v['burst'],now)
        if v['gap']:coverage.append('incoming watcher gap')
        elif not v['gap']:checks.append('file watcher')
    except Exception:coverage.append('fresh file watcher')
    try:
        n=journal()
        if type(n)!=int or n<0:raise ValueError()
        l.episode('ssh','ssh-failed-auth',n>0,now);checks.append('SSH authentication')
    except Exception:coverage.append('SSH authentication journal')
    for name in GATEWAYS:
        try:
            n=gateway_reader(name,now)
            if type(n)!=int or n<0:raise ValueError()
            l.episode('gateway',name,n>0,now);checks.append(name+' authentication')
        except Exception:
            if name==GATEWAYS[0]:coverage.append('LAN dashboard authentication log')
            elif l.c.execute("SELECT 1 FROM cases WHERE kind='gateway' AND key=? AND closed IS NULL",(name,)).fetchone():coverage.append('tunnel authentication log')
            # Optional tunnel listener being unavailable alone is dashboard-only.
    # A sustained genuine protection-source failure, not ordinary skip/scan results.
    with l.c:
        if coverage:
            since=l.get('coverage_since')
            if since is None or now<since:l.set('coverage_since',now);since=now
            if now-since>=120:l.open('coverage','critical-sources',now)
        else:
            l.c.execute("DELETE FROM meta WHERE key='coverage_since'")
            r=l.c.execute("SELECT id FROM cases WHERE kind='coverage' AND key='critical-sources' AND closed IS NULL").fetchone()
            if r:l.close_case(r[0],now)
    if send is not None:l.drain(now,send)
    return coverage,checks,l.state()
