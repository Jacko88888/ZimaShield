"""Account, session and migration regressions. Uses synthetic credentials only; no existing installation."""
import hashlib, json, os, re, secrets, sqlite3, tempfile, unittest
from pathlib import Path
from flask import Flask, jsonify
from account import Store, install, COOKIE, TOKEN, encode_policy, legacy_matches, DASH
BASE='https://127.0.0.1:8099'
ROOT=Path(__file__).resolve().parents[1]
PASSWORD='A synthetic passphrase 17!'
NEW='Second synthetic passphrase 29!'
USER='fixture-owner'
def csrf(r):
 m=re.search(rb'name="csrf" value="([A-Za-z0-9_-]{43})"',r.data)
 if not m:raise AssertionError('Form CSRF missing: '+str(r.status_code))
 return m.group(1).decode()
def recovery(r):
 m=re.search(rb'id="recovery-code" class="recovery-code">([A-Za-z0-9_-]{43})<',r.data)
 if not m:raise AssertionError('Recovery code missing '+str(r.status_code))
 return m.group(1).decode()
def testapp(store,onstart=lambda:None):
 app=Flask(__name__,template_folder=str(ROOT/'dashboard/templates'),static_folder=str(ROOT/'dashboard/static'))
 app.config['TESTING']=True
 @app.get('/')
 def home():return 'private dashboard'
 @app.get('/health')
 def health():return jsonify(ok=True,clamav='PONG')
 @app.get('/api/status')
 def st():return jsonify(active=None)
 @app.get('/shield-state.json')
 def mon():return jsonify(dockerOK=True)
 install(app,store,onstart)
 return app
class Accounts(unittest.TestCase):
 def setUp(self):
  self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.root=Path(self.temp.name);self.now=1_800_000_000
  self.claim=secrets.token_urlsafe(32)
  self.key=secrets.token_hex(32)
  self.write('bootstrap.json',{'mode':'fresh','claim_sha256':hashlib.sha256(self.claim.encode()).hexdigest(),'phone_preconfigured':False})
  self.write('profiles.json',{'fast':[{'slug':'downloads'},{'slug':'incoming'}],'night':[{'slug':'documents'}],'week':[{'slug':'media'},{'slug':'photos'}]})
  p=self.root/'key';p.write_text(self.key);p.chmod(0o600)
  self.started=[]
  self.store=Store(self.root/'account.sqlite3',self.root/'bootstrap.json',self.root/'profiles.json',p,clock=lambda:self.now)
  self.app=testapp(self.store,lambda:self.started.append(True));self.c=self.app.test_client()
 def write(self,name,obj):
  p=self.root/name;p.write_text(json.dumps(obj));p.chmod(0o600)
 def get(self,path,c=None,**kw):return (c or self.c).get(path,base_url=BASE,**kw)
 def post(self,path,data,c=None,**kw):return (c or self.c).post(path,base_url=BASE,data=data,headers={'Origin':BASE,**kw.pop('headers',{})},**kw)
 def data(self,**over):
  return dict(claim=self.claim,username=USER,password=PASSWORD,confirm=PASSWORD,folders=['downloads','incoming','documents','media'],fast='30',night='01:15',weekday='6',weekly='03:15',**over)
 def setup(self):
  d=self.data();d['csrf']=csrf(self.get('/account/setup'));r=self.post('/account/setup',d);self.assertEqual(r.status_code,200);return recovery(r)
 def login(self,c=None,username=USER,password=PASSWORD):
  c=c or self.app.test_client();r=self.get('/account/login',c);r=self.post('/account/login',dict(csrf=csrf(r),username=username,password=password),c);return c,r
 def test_setup_requires_proof_and_no_default_user(self):
  self.assertIsNone(self.store.owner());self.assertIsNone(self.store.policy())
  self.assertEqual(self.get('/api/status').status_code,401);self.assertEqual(self.get(DASH).status_code,303);self.assertEqual(self.get('/account/setup').status_code,200)
  d=self.data();d.update(claim='bad',csrf=csrf(self.get('/account/setup')));r=self.post('/account/setup',d)
  self.assertIn(b'Owner verification failed',r.data);self.assertIsNone(self.store.owner());self.assertEqual(self.started,[])
  recovery(self.post('/account/setup',{**self.data(),'csrf':csrf(self.get('/account/setup'))}))
  self.assertEqual(self.started,[True]);self.assertEqual(self.get('/account/setup').status_code,303)
 def test_verified_first_step_never_registers_owner(self):
  d=dict(csrf=csrf(self.get('/account/setup')),claim='bad')
  self.assertEqual(self.post('/account/verify-owner',d).status_code,403)
  self.assertIsNone(self.store.owner())
  d['claim']=self.claim
  self.assertEqual(self.post('/account/verify-owner',d).status_code,200)
  self.assertIsNone(self.store.owner())
  self.assertIsNone(self.store.policy())
 def test_unauthenticated_access_and_machine_key(self):
  for path in ['/','/api/status','/shield-state.json','/account/security','/static/zimashield/shield.js']:
   self.assertIn(self.get(path).status_code,(303,401),path)
  self.assertEqual(self.get('/internal/policy').status_code,403)
  self.assertEqual(self.get('/api/status',headers={'X-ZimaShield-Internal':'bad'}).status_code,401)
  self.assertEqual(self.get('/internal/policy',headers={'X-ZimaShield-Internal':self.key}).json,{'policy':None})
  self.assertEqual(self.get('/api/status',headers={'X-ZimaShield-Internal':self.key}).status_code,200)
  self.assertIn(self.get('/account/security',headers={'X-ZimaShield-Internal':self.key}).status_code,(303,401))
 def test_setup_csrf_and_unapproved_paths(self):
  self.assertEqual(self.post('/account/setup',self.data()).status_code,403)
  d=self.data();d['csrf']=csrf(self.get('/account/setup'));d['folders'].append('construction')
  r=self.post('/account/setup',d);self.assertIn(b'approved storage',r.data);self.assertIsNone(self.store.owner())
  d=self.data();d['csrf']=csrf(self.get('/account/setup'));self.assertEqual(self.post('/account/setup',d,headers={'Origin':'https://outside.invalid'}).status_code,403)
 def test_setup_password_has_no_plaintext_and_cookie_secure(self):
  d=self.data();d['csrf']=csrf(self.get('/account/setup'));r=self.post('/account/setup',d);code=recovery(r)
  self.assertTrue(TOKEN.fullmatch(code));self.assertNotIn(PASSWORD.encode(),self.store.path.read_bytes());self.assertNotIn(code.encode(),self.store.path.read_bytes());self.assertNotIn(self.claim.encode(),self.store.path.read_bytes())
  hdr=' '.join(r.headers.getlist('Set-Cookie'));self.assertIn('Secure',hdr);self.assertIn('HttpOnly',hdr);self.assertIn('SameSite=Strict',hdr);self.assertIn(COOKIE,hdr);self.assertIn('Path=/',hdr)
  self.assertEqual(self.get('/api/status').status_code,200);self.assertIn('no-store',r.headers['Cache-Control'])
 def test_login_and_persistence(self):
  self.setup();client,r=self.login();self.assertEqual(r.status_code,303);self.assertEqual(self.get('/api/status',client).status_code,200)
  restart=Store(self.store.path,self.store.bootstrap,self.store.profiles,self.store.key,clock=lambda:self.now)
  self.assertIsNotNone(restart.lookup(client.get_cookie(COOKIE,domain='127.0.0.1').value));self.assertEqual(restart.owner()['username'],USER)
 def test_rate_limit_and_recovery_separate(self):
  code=self.setup();c=self.app.test_client()
  for i in range(5):
   _,r=self.login(c,password='bad');self.assertIn(b'Incorrect',r.data)
  _,r=self.login(c);self.assertIn(b'Too many attempts',r.data)
  r=self.post('/account/recover',dict(csrf=csrf(self.get('/account/recover',c)),username=USER,code=code,password=NEW,confirm=NEW),c)
  self.assertTrue(recovery(r));_,r=self.login(c,password=NEW);self.assertEqual(r.status_code,303)
 def test_password_change_revokes_all_other_sessions(self):
  old_code=self.setup();other,r=self.login();self.assertEqual(r.status_code,303)
  page=self.get('/account/security');d=dict(csrf=csrf(page),action='credentials',username='new-owner',current=PASSWORD,password=NEW,confirm=NEW)
  bad=self.post('/account/security',{**d,'current':'wrong'});self.assertIn(b'Incorrect',bad.data)
  r=self.post('/account/security',d);self.assertEqual(r.status_code,303)
  self.assertEqual(self.get('/api/status',other).status_code,401);self.assertEqual(self.get('/api/status').status_code,200)
  _,r=self.login(username='new-owner',password=NEW);self.assertEqual(r.status_code,303)
  _,r=self.login(username=USER,password=PASSWORD);self.assertIn(b'Incorrect',r.data)
  self.assertEqual(self.store.owner()['recovery'],hashlib.sha256(old_code.encode()).hexdigest())
 def test_single_use_recovery_revokes_both_hosts(self):
  code=self.setup();other,r=self.login();self.assertEqual(r.status_code,303)
  c=self.app.test_client();d=dict(csrf=csrf(self.get('/account/recover',c)),username=USER,code=code,password=NEW,confirm=NEW)
  r=self.post('/account/recover',d,c);new_code=recovery(r);self.assertNotEqual(code,new_code)
  self.assertEqual(self.get('/api/status').status_code,401);self.assertEqual(self.get('/api/status',other).status_code,401)
  d['csrf']=csrf(self.get('/account/recover',c));r=self.post('/account/recover',d,c);self.assertIn(b'Recovery verification failed',r.data)
  _,r=self.login(password=NEW);self.assertEqual(r.status_code,303)
 def test_regenerate_code_and_logout_all(self):
  old=self.setup();other,r=self.login();r=self.post('/account/security',dict(csrf=csrf(self.get('/account/security')),action='recovery',current=PASSWORD));new=recovery(r)
  self.assertNotEqual(old,new);self.assertEqual(self.store.owner()['recovery'],hashlib.sha256(new.encode()).hexdigest())
  r=self.post('/account/security',dict(csrf=csrf(self.get('/account/security')),action='all',current=PASSWORD));self.assertEqual(r.status_code,303)
  self.assertEqual(self.get('/api/status',other).status_code,401);self.assertEqual(self.get('/api/status').status_code,401)
 def test_idle_absolute_and_poll_not_activity(self):
  self.setup();self.now+=1790;self.assertEqual(self.get('/api/status').status_code,200);self.now+=10;self.assertEqual(self.get('/api/status').status_code,401)
  c,r=self.login();self.assertEqual(r.status_code,303);self.now+=1000
  a=self.get('/account/activity-token',c).json['csrf']
  r=c.post('/account/activity',base_url=BASE,headers={'Origin':BASE,'X-Account-CSRF':a});self.assertEqual(r.status_code,204)
  self.now+=1000;self.assertEqual(self.get('/api/status',c).status_code,200)
  self.now+=43200;self.assertEqual(self.get('/api/status',c).status_code,401)
 def test_setup_consumed_marker_failclosed_after_account_loss(self):
  self.setup()
  with self.store.conn() as c:c.execute('DELETE FROM owner');c.execute('DELETE FROM sessions')
  r=self.get('/account/setup');self.assertEqual(r.status_code,503);self.assertIn(b'Setup not available',r.data)
 def test_protection_preferences_and_required_incoming(self):
  self.setup();d=dict(csrf=csrf(self.get('/account/security')),action='schedule',current=PASSWORD,folders=['downloads','incoming','media'],fast='60',night='05:00',weekday='1',weekly='06:15',phone='on')
  r=self.post('/account/security',d);self.assertEqual(r.status_code,303)
  self.assertEqual(self.store.policy()['fast_minutes'],60);self.assertTrue(self.store.policy()['phone_requested']);self.assertNotIn('documents',self.store.policy()['folders'])
  d['folders']=['media'];r=self.post('/account/security',d);self.assertIn(b'required',r.data);self.assertIn('downloads',self.store.policy()['folders'])
 def test_migrate_existing_owner_short_password_and_paused_root(self):
  import subprocess
  legacy=subprocess.check_output(['openssl','passwd','-6','-salt','syntheticsalt','-stdin'],input=b'oldpass8\n').decode().strip()
  self.assertTrue(legacy_matches('oldpass8',legacy))
  self.write('bootstrap.json',{'mode':'migration','legacy_username':'operator','legacy_hash':legacy,'phone_preconfigured':True})
  self.assertNotIn('construction',self.store.policy()['folders']);self.assertTrue(self.store.policy()['phone_requested'])
  d=self.data();d.update(legacy_user='operator',legacy_password='wrong',phone='on',csrf=csrf(self.get('/account/setup')));r=self.post('/account/setup',d);self.assertIn(b'Owner verification failed',r.data)
  d.update(legacy_password='oldpass8',csrf=csrf(self.get('/account/setup')));r=self.post('/account/setup',d);self.assertTrue(recovery(r));self.assertNotIn('construction',self.store.policy()['folders'])
  self.assertTrue(self.store.policy()['phone_requested']);self.assertEqual(self.get('/account/setup').status_code,303)
if __name__=='__main__':unittest.main()
