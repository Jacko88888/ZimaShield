"""Real Chromium + isolated local HTTPS using a private, test-only CA trust store.
Native review: actual application routes and JS; mount, ntfy, scanner/watch dependencies are synthetic fixtures (not a real Docker/ClamAV run).
Set CHROMIUM_PATH to a vetted local browser executable; run with playwright installed in test Python.
"""
import os,sys,pathlib,tempfile,json,hashlib,secrets,ssl,socket,threading,subprocess,re,time,urllib.request,shutil
from pathlib import Path
from werkzeug.serving import make_server, WSGIRequestHandler
from playwright.sync_api import sync_playwright
ROOT=Path(__file__).resolve().parents[1]
class Quiet(WSGIRequestHandler):
 def log(self,*args):pass
def run(*a):subprocess.run(a,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
def cert_setup(root):
 ca=root/'ca.crt';key=root/'ca.key';leaf=root/'server.crt';lk=root/'server.key';csr=root/'server.csr';ext=root/'san.cnf'
 run('openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','2','-subj','/CN=ZimaShield browser fixture CA','-keyout',str(key),'-out',str(ca))
 run('openssl','req','-new','-newkey','rsa:2048','-nodes','-subj','/CN=127.0.0.1','-keyout',str(lk),'-out',str(csr))
 ext.write_text('subjectAltName=IP:127.0.0.1,IP:127.0.0.2\nextendedKeyUsage=serverAuth\n')
 run('openssl','x509','-req','-days','2','-in',str(csr),'-CA',str(ca),'-CAkey',str(key),'-CAcreateserial','-out',str(leaf),'-extfile',str(ext))
 home=root/'browser-home';nss=home/'.pki/nssdb';nss.mkdir(parents=True)
 run('certutil','-N','--empty-password','-d','sql:'+str(nss))
 run('certutil','-A','-d','sql:'+str(nss),'-n','isolated ZimaShield test CA','-t','C,,','-i',str(ca))
 return ca,leaf,lk,home
def main():
 out=Path(sys.argv[1]).resolve();out.mkdir(parents=True,exist_ok=False)
 root=Path(tempfile.mkdtemp(prefix='zs-browser-fixture-'));root.chmod(0o700)
 data=root/'data';data.mkdir();media=root/'media';media.mkdir();host=root/'host-data';host.mkdir()
 cfg=root/'bootstrap.json';profiles=root/'profiles.json';key=root/'key';claim=secrets.token_urlsafe(32)
 cfg.write_text(json.dumps({'mode':'fresh','claim_sha256':hashlib.sha256(claim.encode()).hexdigest(),'phone_preconfigured':False}));cfg.chmod(0o600)
 groups={'fast':['downloads','incoming'],'night':['construction','documents'],'week':['gallery','media','photos']}
 profiles.write_text(json.dumps({k:[{'slug':x,'inode':1} for x in v] for k,v in groups.items()}));key.write_text(secrets.token_hex(32));key.chmod(0o600)
 for x in sum(groups.values(),[]):(host/x).mkdir()
 (data/'config.json').write_text(json.dumps({'approved':['Approved folders/'+x for x in sum(groups.values(),[])]}))
 os.environ.update(DATA_DIR=str(data),MEDIA_ROOT=str(media),HOST_DATA_ROOT=str(host),SHIELD_CONFIG=str(root/'fixture.json'),ZIMASHIELD_BOOTSTRAP=str(cfg),ZIMASHIELD_PROFILES=str(profiles),ZIMASHIELD_INTERNAL_KEY=str(key))
 marker=root/'ntfy-ready.json';marker.write_text(json.dumps({'ts':int(time.time()),'acl_verified':True}));enrol=root/'enrol.json';enrol.write_text(json.dumps({'username':'subscriber','password':'Synthetic subscriber only!','topic':'zimashield-alerts','url':'https://127.0.0.1:8099/zimashield-alerts'}));enrol.chmod(0o600)
 os.environ.update(ZIMASHIELD_NATIVE_PINS=str(root/'fixture-pins.json'),ZIMASHIELD_NATIVE_NTFY_READY=str(marker),ZIMASHIELD_NATIVE_ENROLMENT=str(enrol))
 sys.path.insert(0,str(ROOT/'native'));sys.path.insert(0,str(ROOT/'dashboard'))
 import scope
 scope.load_current=lambda *a,**k: True # only synthetic scope in this browser test
 import bridge
 # Explicit test double: no host file watchers or network ClamAV access.
 bridge.attach=lambda *a: object()
 import app as backend
 backend.clamd_command=lambda verb: 'PONG' if verb=='PING' else 'ClamAV isolated test fixture'
 # Match gateway's external header stripping and protect monitor endpoint using the same session check.
 real=backend.app.wsgi_app
 def edge(environ,start):
  environ.pop('HTTP_X_ZIMASHIELD_INTERNAL',None);environ.pop('HTTP_X_CLAMAV_SCHEDULE',None)
  return real(environ,start)
 backend.app.wsgi_app=edge
 @backend.app.get('/shield-state.json')
 def monitor_fixture():return {'schema':1,'ts':int(time.time()),'dockerOK':True,'warnings':[],'events':[],'docker':[],'checks':[['Test fixture','No live Cube access','Synthetic']],'resolved':[]}
 @backend.app.get('/api/shield/events')
 def journal_fixture():return {'events':[]}
 ca,leaf,lk,home=cert_setup(root)
 s1=make_server('127.0.0.1',0,backend.app,threaded=True,ssl_context=(str(leaf),str(lk)),request_handler=Quiet)
 try:s2=make_server('127.0.0.2',s1.server_port,backend.app,threaded=True,ssl_context=(str(leaf),str(lk)),request_handler=Quiet)
 except Exception:s1.server_close();raise
 for server in (s1,s2):threading.Thread(target=server.serve_forever,daemon=True).start()
 url='https://127.0.0.1:'+str(s1.server_port);remote='https://127.0.0.2:'+str(s2.server_port)
 report={'fixture_only':True,'tls_trusted_without_bypass':False,'screens':[],'checks':[]}
 ctxssl=ssl.create_default_context(cafile=str(ca))
 opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=ctxssl))
 for u in (url,remote):
  with opener.open(u+'/account/setup',timeout=5) as rr:assert rr.status==200
 report['checks'].append('ca_chain_and_both_ip_sans')
 env=dict(os.environ,HOME=str(home),XDG_CONFIG_HOME=str(home/'.config'),XDG_CACHE_HOME=str(home/'.cache'))
 def shot(page,name):
  file=out/(name+'.png');page.screenshot(path=str(file),full_page=True,animations='disabled');report['screens'].append(file.name)
 def browser_status(page):return page.evaluate("async()=> (await fetch('/api/status',{credentials:'same-origin',cache:'no-store'})).status")
 def check(name,assertion=True):
  assert assertion,name;report['checks'].append(name)
 try:
  with sync_playwright() as pw:
   browser=pw.chromium.launch(executable_path=os.environ['CHROMIUM_PATH'],headless=True,args=['--no-sandbox','--disable-dev-shm-usage','--disable-gpu','--no-zygote','--no-proxy-server'],env=env)
   c=browser.new_context(viewport={'width':1440,'height':900},device_scale_factor=1,accept_downloads=True)
   page=c.new_page();errors=[];page.on('pageerror',lambda exc:errors.append(str(exc)))
   page.goto(url+'/account/setup',wait_until='networkidle');check('browser_trusted_https',page.title().startswith('ZimaShield'));report['tls_trusted_without_bypass']=True
   shot(page,'01-welcome-owner-verification')
   mobile_setup=browser.new_context(viewport={'width':390,'height':844},device_scale_factor=1,is_mobile=True,has_touch=True);ms=mobile_setup.new_page();ms.goto(url+'/account/setup');shot(ms,'12-mobile-first-time-setup');check('mobile_setup_no_overflow',ms.evaluate('document.documentElement.scrollWidth <= innerWidth'));mobile_setup.close()
   page.locator('#claim').fill('wrong-owner-code');page.get_by_role('button',name='Continue').click();page.get_by_text('Owner verification failed.',exact=True).wait_for();check('owner_proof_rejected_before_registration');page.locator('#claim').fill(claim);page.get_by_role('button',name='Continue').click();page.locator('[data-step="1"]').wait_for()
   check('wizard_step_2',page.locator('[data-step="1"]').is_visible());shot(page,'02-create-account')
   user='review-owner';pass1='Synthetic review passphrase 17!';pass2='Synthetic review passphrase 29!'
   page.locator('#username').fill(user);page.locator('#password').fill(pass1);page.locator('#confirm').fill(pass1)
   toggle=page.locator('button[data-toggle="password"]');toggle.click();check('visibility_toggle',page.locator('#password').get_attribute('type')=='text');toggle.click()
   page.get_by_role('button',name='Continue').click();shot(page,'03-protection-folders-and-schedules')
   page.locator('input[name="folders"][value="construction"]').uncheck();page.locator('#fast').select_option('60');page.locator('#night').fill('02:30');page.locator('#timezone').fill('Australia/Sydney');page.locator('input[name=phone]').check()
   page.get_by_role('button',name='Continue').click();check('review_previous_selections',page.locator('#review').inner_text().find('60 minutes')>=0)
   shot(page,'04-review-and-complete')
   page.get_by_role('button',name='Complete secure setup').click();
   try:page.wait_for_selector('#recovery-code',timeout=6000)
   except Exception:
    print('SETUP_FAILURE',page.url,page.locator('body').inner_text()[:1500],errors,flush=True);shot(page,'setup-failure');raise
   code=page.locator('#recovery-code').inner_text();check('single_use_code_format',len(code)==43);shot(page,'05-save-recovery-code')
   with page.expect_download() as d:page.get_by_role('button',name='Download recovery code').click()
   download=d.value;download_path=Path(download.path());check('download_matches_code',code in download_path.read_text())
   page.get_by_role('link',name='Open dashboard').click();page.wait_for_url('**/static/zimashield/index.html');check('dashboard_open_after_setup')
   page.get_by_role('button',name='Settings').click();page.get_by_role('link',name='Manage account & security →').click();page.wait_for_url('**/account/security');shot(page,'06-account-and-security')
   check('stored_real_schedule',backend._account.policy()['fast_minutes']==60 and 'construction' not in backend._account.policy()['folders'])
   check('native_timezone_and_phone_preference',backend._account.policy()['timezone']=='Australia/Sydney' and backend._account.policy()['phone_requested'])
   check('excluded_manual_scope',page.evaluate("async()=>!(await(await fetch('/api/storage')).json()).approved.includes('Approved folders/construction')"))
   # Distinct host/session simulates LAN and tunnel sharing the same account store.
   other=c.new_page();other.goto(remote+'/account/login');other.locator('#username').fill(user);other.locator('#password').fill(pass1);other.get_by_role('button',name='Sign in securely').click();other.wait_for_url('**/static/zimashield/index.html');check('second_host_login')
   page.locator('#current1').fill(pass1);page.locator('#username').fill('review-owner-new');page.locator('#new1').fill(pass2);page.locator('#new2').fill(pass2);page.get_by_role('button',name='Save credentials').click();page.wait_for_url('**/account/security?saved=1')
   check('credential_change_backend',backend._account.owner()['username']=='review-owner-new')
   check('other_host_session_revoked',browser_status(other)==401)
   marker.write_text(json.dumps({'ts':int(time.time()),'acl_verified':True}));page.reload();page.locator('#current-phone').fill(pass2);page.get_by_role('button',name='View private ntfy enrollment').click();page.wait_for_selector('#phone-secret');check('private_enrollment_current_password_and_hidden_secret',page.locator('#phone-secret').get_attribute('type')=='password' and page.locator('#phone-secret').input_value()=='Synthetic subscriber only!');shot(page,'15-private-phone-enrollment');page.goto(url+'/account/security');
   page.get_by_role('button',name='Sign out this browser').click();page.wait_for_url('**/account/login');shot(page,'07-branded-login')
   page.locator('#username').fill('review-owner-new');page.locator('#password').fill(pass2);page.get_by_role('button',name='Sign in securely').click();page.wait_for_url('**/static/zimashield/index.html');check('new_credentials_login')
   page.goto(url+'/account/security');page.locator('#current2').fill(pass2);page.get_by_role('button',name='Regenerate recovery code').click();page.wait_for_selector('#recovery-code')
   replacement=page.locator('#recovery-code').inner_text();check('regenerated_code_differs',replacement!=code);shot(page,'08-regenerate-recovery-code')
   page.goto(url+'/account/recover');shot(page,'09-forgot-password')
   page.locator('#username').fill('review-owner-new');page.locator('#code').fill(code);page.locator('#password').fill(pass1);page.locator('#confirm').fill(pass1);page.get_by_role('button',name='Reset password').click();check('old_code_rejected',page.get_by_role('alert').inner_text().find('Recovery verification failed')>=0)
   page.locator('#username').fill('review-owner-new');page.locator('#code').fill(replacement);page.locator('#password').fill(pass1);page.locator('#confirm').fill(pass1);page.get_by_role('button',name='Reset password').click();page.wait_for_selector('#recovery-code');final_code=page.locator('#recovery-code').inner_text();check('password_reset_new_code',final_code!=replacement);shot(page,'10-reset-success-replacement-code')
   check('reset_revokes_sessions',browser_status(page)==401)
   # Login then sign out every session including current browser.
   page.get_by_role('checkbox',name='I have saved the code securely.').check();page.get_by_role('link',name='Return to sign in').click();page.locator('#username').fill('review-owner-new');page.locator('#password').fill(pass1);page.get_by_role('button',name='Sign in securely').click();page.wait_for_url('**/static/zimashield/index.html')
   other.goto(remote+'/account/login');other.locator('#username').fill('review-owner-new');other.locator('#password').fill(pass1);other.get_by_role('button',name='Sign in securely').click();other.wait_for_url('**/static/zimashield/index.html')
   page.goto(url+'/account/security');page.locator('#current3').fill(pass1);page.get_by_role('button',name='Sign out all sessions').click();page.wait_for_url('**/account/login');check('all_sessions_revoked',browser_status(other)==401 and browser_status(page)==401)
   mobile=browser.new_context(viewport={'width':390,'height':844},device_scale_factor=1,is_mobile=True,has_touch=True);mp=mobile.new_page();mp.goto(url+'/account/login');shot(mp,'11-mobile-login');check('mobile_no_horizontal_overflow',mp.evaluate('document.documentElement.scrollWidth <= innerWidth'))
   check('no_javascript_errors',not errors)
   # Exercise the migration-specific screen and eight-character legacy password in a separate state.
   from account import Store,install
   from flask import Flask
   legacy_hash=subprocess.check_output(['openssl','passwd','-6','-salt','syntheticsalt','-stdin'],input=b'oldpass8\n').decode().strip()
   mc=root/'migration-bootstrap.json';mc.write_text(json.dumps({'mode':'migration','legacy_username':'operator','legacy_hash':legacy_hash,'phone_preconfigured':True}));mc.chmod(0o600)
   mpf=root/'migration-profiles.json';mpf.write_text(json.dumps({'fast':[{'slug':'downloads'},{'slug':'incoming'}],'night':[{'slug':'documents'}],'week':[{'slug':'media'}]}))
   migration=Store(root/'migration'/'account.sqlite3',mc,mpf,key)
   mapp=Flask('migration_fixture',template_folder=str(ROOT/'dashboard/templates'),static_folder=str(ROOT/'dashboard/static'))
   install(mapp,migration)
   sm=make_server('127.0.0.1',0,mapp,threaded=True,ssl_context=(str(leaf),str(lk)),request_handler=Quiet)
   threading.Thread(target=sm.serve_forever,daemon=True).start()
   mig=browser.new_context(viewport={'width':1440,'height':900},device_scale_factor=1);m=mig.new_page()
   try:
    m.goto('https://127.0.0.1:'+str(sm.server_port)+'/account/setup');shot(m,'13-existing-owner-migration')
    m.locator('#legacy_user').fill('operator');m.locator('#legacy_password').fill('oldpass8');m.get_by_role('button',name='Continue').click();m.locator('[data-step="1"]').wait_for()
    m.locator('#username').fill('migrated-owner');m.locator('#password').fill('Synthetic migrated passphrase!');m.locator('#confirm').fill('Synthetic migrated passphrase!');m.get_by_role('button',name='Continue').click()
    check('migration_paused_folder_not_listed',m.locator('input[value="construction"]').count()==0);check('migration_phone_preference_preserved',m.locator('input[name="phone"]').is_checked());shot(m,'14-migration-protection-preserved')
    m.get_by_role('button',name='Continue').click();m.get_by_role('button',name='Complete secure setup').click();m.wait_for_selector('#recovery-code')
    check('legacy_owner_migrated_in_browser',migration.owner()['username']=='migrated-owner' and 'construction' not in migration.policy()['folders'])
   finally:mig.close();sm.shutdown();sm.server_close()
   mobile.close();c.close();browser.close()
 finally:
  for server in (s1,s2):server.shutdown();server.server_close()
  (out/'browser-receipt.json').write_text(json.dumps(report,indent=2)+'\n')
  if root.parent==Path(tempfile.gettempdir()) and root.name.startswith('zs-browser-fixture-'):shutil.rmtree(root)
 print(json.dumps(report,indent=2))
if __name__=='__main__':main()
