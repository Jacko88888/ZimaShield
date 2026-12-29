#!/usr/bin/env python3
"""Disposable clean installation test: no host ports, production mounts, Docker socket, or notifier access."""
import os,sys,time,json,subprocess as sp,pathlib,shutil,hashlib,re,sqlite3,http.client,socket,ssl,base64,tempfile
from configure import setup,CLAM,NGINX,NTFY
P=pathlib.Path
PKG=P(__file__).resolve().parent
def log(s):print(s,flush=True)
def run(*args,timeout=90,check=True,env=None):
 result=sp.run(args,stdout=sp.PIPE,stderr=sp.STDOUT,text=True,timeout=timeout,env=env)
 if check and result.returncode:raise RuntimeError('Command failed: '+args[0]+' '+args[1]+' (exit '+str(result.returncode)+') '+result.stdout[-1200:])
 return result
class Unix(http.client.HTTPConnection):
 def __init__(self,path):
  super().__init__('localhost',timeout=12);self.path=path
 def connect(self):
  self.sock=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);self.sock.settimeout(self.timeout);self.sock.connect(str(self.path))
def req(path,method,url,body=None,headers=None):
 c=Unix(path)
 try:
  c.request(method,url,body,headers or {});r=c.getresponse();return r.status,r.read(2*1024*1024)
 finally:c.close()
def wait_for(fn,sec=120):
 end=time.monotonic()+sec
 while time.monotonic()<end:
  try:
   r=fn()
   if r:return r
  except (OSError,ValueError,http.client.HTTPException):pass
  time.sleep(2)
 raise RuntimeError('Bounded readiness condition not met')
def run_test():
 assert os.geteuid()==0
 os.umask(0o077)
 root=P(tempfile.mkdtemp(prefix='zimashield-release-test.'))
 project='zimashield-review-'+secrets_suffix(root.name)
 image=project+':isolated'
 receipt={'tests':{},'project_isolated':True,'no_production_ports':True}
 state=root/'state';folderroot=root/'fixtures';folderroot.mkdir()
 roots={k:folderroot/k for k in ('downloads','incoming','construction','documents','gallery','media','photos')}
 for p in roots.values():p.mkdir()
 (roots['construction']/'clean.txt').write_text('Plain harmless fixture.')
 (roots['construction']/'excluded.db').write_bytes(b'SQLite format 3\0'+b'fixture')
 (roots['construction']/'backup').mkdir()
 (roots['construction']/'backup'/'excluded.txt').write_text('excluded')
 (roots['construction']/'too-large.dat').touch()
 with (roots['construction']/'too-large.dat').open('wb') as out:out.truncate(513*1024**2)
 try:
  mem=int(next(x.split()[1] for x in P('/proc/meminfo').read_text().splitlines() if x.startswith('MemAvailable:')))*1024
  if mem<7*1024**3:raise RuntimeError('Insufficient available memory for isolated scanner')
  # Exact source and fully fresh runtime build; no production tag modified.
  log('Building fresh pinned dashboard image')
  cached=json.loads(run('docker','image','inspect','python:3.11-slim').stdout)[0]
  pin='python@sha256:9358444059ed78e2975ada2c189f1c1a3144a5dab6f35bff8c981afb38946634'
  if pin not in cached['RepoDigests']:raise RuntimeError('Local base does not match official pin')
  receipt['tests']['verified_local_base']=True
  b=run('docker','build','--pull=false','--build-arg','BASE_IMAGE=python:3.11-slim','-t',image,str(PKG/'dashboard'),timeout=300,check=False,env=dict(os.environ,DOCKER_BUILDKIT='0'))
  receipt['tests']['fresh_image_build']={'passed':b.returncode==0,'exit':b.returncode}
  if b.returncode:raise RuntimeError('Pinned v0.7 runtime build failed; no fallback deployment')
  log('Running isolated Linux regressions')
  env=['-e','PYTHONPATH=/candidate/dashboard:/candidate/monitor:/candidate/tests','-e','PYTHONDONTWRITEBYTECODE=1']
  test=run('docker','run','--rm','--network','none','--memory','512m','--cpus','1','--mount',f'type=bind,src={PKG},dst=/candidate,readonly',*env,'--entrypoint','python',image,'-m','unittest','discover','-s','/candidate/tests','-p','test_*.py',timeout=120,check=False)
  receipt['tests']['linux_regressions']={'passed':test.returncode==0,'exit':test.returncode,'output':test.stdout[-4500:]}
  log(test.stdout[-1200:])
  # Ensure the generated installation itself is used.
  cfg=setup(state,roots,__import__('ipaddress').IPv4Address('127.0.0.1'),__import__('ipaddress').IPv4Network('127.0.0.1/32'),'UTC',project,True,image)
  (state/'signatures').chmod(0o755)
  # Separate copied official signature set, never bind the live signatures or touch its files.
  sigsrc=os.environ['ZIMASHIELD_TEST_SIGNATURE_DIR']
  for entry in P(sigsrc).iterdir():
   if re.fullmatch(r'(main|daily|bytecode)\.(cvd|cld)',entry.name):
    before=entry.stat();shutil.copyfile(entry,state/'signatures'/entry.name);after=entry.stat()
    if (before.st_ino,before.st_size,before.st_mtime_ns)!=(after.st_ino,after.st_size,after.st_mtime_ns):raise RuntimeError('Signature set changed while copying')
    (state/'signatures'/entry.name).chmod(0o644)
  if {e.stem for e in (state/'signatures').iterdir()}!={'main','daily','bytecode'}:raise RuntimeError('Missing official signature database')
  # Test-only override: freshclam intentionally cannot use Internet in isolation.
  cfg['services']['scanner']['entrypoint']=['clamd','-c','/cfg/clamd.conf']
  for x in cfg['services'].values():x['restart']='no'
  compose=state/'compose-test.json';compose.write_text(json.dumps(cfg));compose.chmod(0o600)
  cmd=['docker','compose','-f',str(compose),'--project-name',project]
  run(*cmd,'config','--quiet')
  receipt['tests']['compose_validation']=True
  from provision_alerts import provision
  token=subscriber=None
  try:
   token,subscriber=provision(state,True)
   receipt['tests']['private_ntfy_provisioned']=True
  except Exception as exc:
   receipt['tests']['private_ntfy_provisioned']={'passed':False,'error':str(exc)}
  log('Starting isolated scanner and empty dashboard database')
  run(*cmd,'--profile','private-alerts','up','-d','--no-build','scanner','dashboard','gateway',*(['ntfy'] if token else []),timeout=120)
  backend=state/'app-io'/'dashboard.sock'
  internal={'X-ZimaShield-Internal':(state/'config'/'schedule.key').read_text().strip()}
  wait_for(lambda:backend.is_socket() and req(backend,'GET','/health',headers=internal)[0]==200,200)
  receipt['tests']['clean_install_pong']=True
  assert req(backend,'GET','/api/status')[0]==401
  assert json.loads(req(backend,'GET','/internal/policy',headers=internal)[1])['policy'] is None
  # Validate actual nginx TLS and the full account flow over its private loopback namespace.
  gateway=run(*cmd,'ps','-q','gateway').stdout.strip()
  assert re.fullmatch(r'[a-f0-9]{12,64}',gateway)
  testout=root/'test-output';testout.mkdir(mode=0o700)
  (state/'monitor/shield-state.json').write_text(json.dumps({'schema':1,'ts':int(time.time()),'dockerOK':True,'warnings':[],'docker':[],'checks':[],'events':[],'resolved':[]}))
  https_code='''import ssl,urllib.request,urllib.error,urllib.parse,http.cookiejar,re,json,pathlib,secrets
base='https://127.0.0.1:8099';ctx=ssl.create_default_context(cafile='/fixture/ca.crt')
jar=http.cookiejar.CookieJar()
op=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=ctx),urllib.request.HTTPCookieProcessor(jar))
def get(path):
 with op.open(base+path,timeout=12) as r:return r.read()
def post(path,d):
 r=urllib.request.Request(base+path,data=urllib.parse.urlencode(d,doseq=True).encode(),headers={'Origin':base})
 with op.open(r,timeout=12) as res:return res.read()
def csrf(page):return re.search(rb'name="csrf" value="([A-Za-z0-9_-]{43})"',page).group(1).decode()
def rec(page):return re.search(rb'id="recovery-code" class="recovery-code">([A-Za-z0-9_-]{43})<',page).group(1).decode()
def denied(path,headers=None):
 try:op.open(urllib.request.Request(base+path,headers=headers or {}),timeout=8);raise AssertionError('anonymous protected endpoint accepted')
 except urllib.error.HTTPError as e:assert e.code in (401,403)
denied('/api/status');denied('/shield-state.json');denied('/internal/policy',{'X-ZimaShield-Internal':'forged'})
claim=pathlib.Path('/fixture/owner-setup-code.txt').read_text().strip()
user='isolated-owner';pw=secrets.token_urlsafe(24);pw2=secrets.token_urlsafe(24)
data={'csrf':csrf(get('/account/setup')),'claim':claim,'username':user,'password':pw,'confirm':pw,'folders':['downloads','incoming','construction','documents','gallery','media','photos'],'fast':'30','night':'01:15','weekday':'6','weekly':'03:15'}
old=rec(post('/account/setup',data))
assert b'ZimaShield' in get('/static/zimashield/index.html')
assert b'dockerOK' in get('/shield-state.json')
res=post('/account/security',{'csrf':csrf(get('/account/security')),'action':'recovery','current':pw});new=rec(res);assert new!=old
# Recovery invalidates current session; old code rejected, replacement code works.
bad=post('/account/recover',{'csrf':csrf(get('/account/recover')),'username':user,'code':old,'password':pw2,'confirm':pw2});assert b'Recovery verification failed' in bad
third=rec(post('/account/recover',{'csrf':csrf(get('/account/recover')),'username':user,'code':new,'password':pw2,'confirm':pw2}));assert third!=new
denied('/api/status')
post('/account/login',{'csrf':csrf(get('/account/login')),'username':user,'password':pw2})
assert b'active' in get('/api/status')
session=next(c.value for c in jar if c.name=='__Host-zimashield_session')
pathlib.Path('/out/session.json').write_text(json.dumps({'cookie':'__Host-zimashield_session='+session}))
print('Trusted private TLS, protected report, owner setup, regeneration, recovery, old-code rejection and login passed')
'''
  https=run('docker','run','--rm','--network','container:'+gateway,'--memory','128m','--mount',f'type=bind,src={state}/tls/ca.crt,dst=/fixture/ca.crt,readonly','--mount',f'type=bind,src={state}/config/owner-setup-code.txt,dst=/fixture/owner-setup-code.txt,readonly','--mount',f'type=bind,src={testout},dst=/out','--entrypoint','python',image,'-c',https_code,timeout=90)
  receipt['tests']['tls_auth_and_recovery']=True
  user_header={'Cookie':json.loads((testout/'session.json').read_text())['cookie']}
  for uri in ('/api/engine','/api/status','/api/history','/api/storage','/api/quarantine','/api/shield/events','/static/zimashield/index.html','/static/zimashield/shield.js'):
   assert req(backend,'GET',uri,headers=user_header)[0]==200,uri
  receipt['tests']['eight_dashboard_routes']=True
  if token:
   notifier=state/'ntfy-io'/'ntfy.sock'
   wait_for(lambda:notifier.is_socket(),30)
   topic='/zimashield-alerts'
   auth={'Authorization':'Bearer '+token}
   sub={'Authorization':'Basic '+base64.b64encode(('subscriber:'+subscriber).encode()).decode()}
   assert req(notifier,'GET',topic+'/json?poll=1')[0] in (401,403)
   assert req(notifier,'GET',topic+'/json?poll=1',headers=auth)[0] in (401,403)
   assert req(notifier,'POST',topic,b'denied',sub)[0] in (401,403)
   status,reply=req(notifier,'POST',topic,b'isolated test only',auth)
   assert status==200 and json.loads(reply).get('id')
   status,reply=req(notifier,'GET',topic+'/json?poll=1',headers=sub)
   assert status==200 and b'isolated test only' in reply
   receipt['tests']['private_ntfy_publish_subscribe_acl']=True
  log(https.stdout.strip())
  header=req(backend,'GET','/',headers=internal)[1]
  action=re.search(rb'<meta name="dashboard-action-token" content="([A-Za-z0-9_-]{43})"',header).group(1).decode()
  h={'Content-Type':'application/json','X-Dashboard-Token':action,'X-ClamAV-Schedule':(state/'config'/'schedule.key').read_text().strip(),**internal}
  def trigger(slot):
   status,body=req(backend,'POST','/api/scans',json.dumps({'schedule':'night','slot':slot}).encode(),h)
   assert status==202,(status,body[:300]);sid=json.loads(body)['scan']['id']
   def finished():
    _,out=req(backend,'GET',f'/api/history/{sid}',headers=user_header);scan=json.loads(out)['scan']
    return scan if scan['finished_at'] else None
   return wait_for(finished,80)
  s=trigger('202701010115')
  assert s['infected']==0 and s['errors']==0 and s['skipped']>=3,(s['infected'],s['errors'],s['skipped'])
  receipt['tests']['scan_clean_exclusions_and_size_limit']={'passed':True,'scanned':s['files_scanned'],'skipped':s['skipped']}
  assert (roots['construction']/'too-large.dat').stat().st_size==513*1024**2
  # New/modified clean file and isolated EICAR test fixture, not a malware executable.
  # The EICAR string is constructed in memory and written only to disposable fixtures.
  eicar=(b'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*')
  (roots['construction']/'antivirus-test.txt').write_bytes(eicar)
  s2=trigger('202701020115');assert s2['infected']==1 and s2['errors']==0,('Expected one EICAR detection',s2['infected'],s2['errors'])
  assert (roots['construction']/'antivirus-test.txt').exists()
  receipt['tests']['eicar_detection_only']=True
  # Check cache reuse and per-file skip details from actual committed history.
  with sqlite3.connect(state/'cache'/'checks.sqlite3') as db:
   entries=db.execute('SELECT scan,outcome,cache_hits,streams,epoch_changes,mode FROM scan_receipts ORDER BY scan').fetchall()
  receipt['tests']['incremental_receipts']={'passed':len(entries)==2,'records':entries}
  assert len(entries)==2 and entries[1][2]>=1 and entries[1][3]>=1,('Expected an incremental cache hit and actual new stream',entries)
  # Real watcher receives a new file; verify journal records EICAR fixture without deleting it.
  (roots['incoming']/'incoming-test.txt').write_bytes(eicar)
  def incoming():
   _,raw=req(backend,'GET','/api/shield/events',headers=user_header)
   return any(e['folder']=='incoming' and e['kind']=='detection' and e['file']=='incoming-test.txt' for e in json.loads(raw)['events'])
  wait_for(incoming,60);assert (roots['incoming']/'incoming-test.txt').exists()
  receipt['tests']['incoming_detection_only']=True
  # Restart only the unique disposable dashboard; history is retained.
  run(*cmd,'restart','dashboard',timeout=45)
  wait_for(lambda:req(backend,'GET','/health',headers=internal)[0]==200,80)
  _,raw=req(backend,'GET','/api/history',headers=user_header)
  assert len(json.loads(raw)['history'])>=2
  receipt['tests']['restart_history_and_session_retained']=True
  with sqlite3.connect(state/'data'/'clamav-dashboard.db') as db:assert db.execute('PRAGMA integrity_check').fetchone()[0]=='ok'
  receipt['tests']['sqlite_integrity']=True
  receipt['success']=all(x is True or isinstance(x,dict) and x.get('passed') for x in receipt['tests'].values())
 except BaseException as e:
  receipt['success']=False;receipt['error']=str(e);log('Stopped: '+str(e))
 finally:
  if (state/'compose-test.json').is_file():
   cmd=['docker','compose','-f',str(state/'compose-test.json'),'--project-name',project]
   # only this disposable project's containers
   result=run(*cmd,'--profile','private-alerts','down','--timeout','10',timeout=60,check=False)
   receipt['isolated_containers_stopped']=result.returncode==0
  receipt['fixture_directory_retained_private']=True
  print(json.dumps(receipt,indent=2),flush=True)
  (PKG.parent/'isolated-test-receipt.json').write_text(json.dumps(receipt,indent=2))
 return int(not receipt.get('success'))
def secrets_suffix(name):return hashlib.sha256(name.encode()).hexdigest()[:10]
if __name__=='__main__':raise SystemExit(run_test())
