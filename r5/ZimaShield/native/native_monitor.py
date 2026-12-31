"""Unprivileged-in-reach monitor consumes collector report, authenticated app socket and private ntfy.
No Docker socket, host journal, host filesystem or published network listener.
"""
import json,os,time,threading,base64,stat,sys
from pathlib import Path
from bootstrap import atomic
P=Path
sys.path.insert(0,'/app/monitor')
def load_snapshot(path=P('/collector-output/snapshot.json'),now=None):
 now=int(time.time()) if now is None else now
 v=json.loads(path.read_text())
 if v.get('ok') is not True or type(v.get('ts'))!=int or not 0<=now-v['ts']<=45 or not isinstance(v.get('items'),list) or not isinstance(v.get('auth_counts'),dict):raise ValueError('Docker collector unavailable or stale')
 return v
def acl_check(incidents,token,subscriber):
 # Read-only live authorization probes. No routine push is sent.
 def check(auth):
  c=incidents.U('/n/ntfy.sock')
  try:
   h={} if auth is None else {'Authorization':auth}
   c.request('GET','/zimashield-alerts/auth',headers=h);r=c.getresponse();r.read(4096);return r.status
  finally:c.close()
 basic='Basic '+base64.b64encode(('subscriber:'+subscriber).encode()).decode()
 return check(None) in (401,403) and check('Bearer '+token) in (401,403) and check(basic)==200
def update_phone(incidents,config,tokenfile=P('/ntfy-token/publisher.token'),enrol=P('/enrolment/phone.json'),marker=P('/ntfy-health/verified'),verify=acl_check):
 cfg=json.loads(config.read_text())
 # A stale verified marker must never authorize forwarding on a dead monitor.
 try:
  token=tokenfile.read_text().strip();sub=json.loads(enrol.read_text())
  if not incidents.TOKEN.fullmatch(token) or sub['username']!='subscriber' or sub['topic']!='zimashield-alerts' or not verify(incidents,token,sub['password']):raise ValueError()
  cfg.update(ntfy=incidents.EXPECTED,token=token);atomic(marker,json.dumps({'ts':int(time.time()),'acl_verified':True}).encode())
 except Exception:
  cfg.pop('ntfy',None);cfg.pop('token',None)
  try:marker.unlink(missing_ok=True)
  except OSError:pass
 atomic(config,json.dumps(cfg).encode())
def secure_reports(directory=P('/reports')):
 # Only the dedicated mount root. Never follow links or chmod protected files.
 fd=os.open(directory,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
 try:
  st=os.fstat(fd)
  if st.st_uid!=os.geteuid():
   raise ValueError('Expected monitor-owned AppData reports mount. Check the reports mapping.')
  if stat.S_IMODE(st.st_mode)!=0o700:
   if set(os.listdir(fd))-{'shield-state.json'}:
    raise ValueError('Unexpected files in reports mount. Verify AppData mapping.')
   os.fchmod(fd,0o700)
  if stat.S_IMODE(os.fstat(fd).st_mode)!=0o700:
   raise ValueError('Reports filesystem must support private permissions')
 finally:os.close(fd)

def main():
 secure_reports()
 os.umask(0o077)
 ready=P('/bootstrap/ready.json')
 while not ready.is_file():time.sleep(2)
 state=json.loads(ready.read_text());port=state.get('port','8099')
 listeners=state['listeners'];lan=next(x['ip'] for x in listeners if x['kind']=='lan')
 os.environ.update(ZIMASHIELD_DB='/data/clamav-dashboard.db',ZIMASHIELD_DASHBOARD_SOCKET='/s/dashboard.sock',ZIMASHIELD_INTERNAL_KEY_FILE='/app-config/schedule.key',ZIMASHIELD_NTFY_SOCKET='/n/ntfy.sock',ZIMASHIELD_ALERT_URL='https://'+lan+':'+port+'/zimashield-alerts',ZIMASHIELD_GATEWAYS='dashboard,gateway',ZIMASHIELD_INCIDENT_LEDGER_DIR='/monitor-state',ZIMASHIELD_RECEIPT_ENROLMENT='/enrolment/phone.json')
 import monitor,incidents,inventory
 inventory.collect=lambda:load_snapshot()['items']
 def counts(name,now):
  v=load_snapshot(now=now);n=v['auth_counts'].get(name)
  if type(n)!=int or n<0:raise ValueError('Authentication source unavailable')
  return n
 incidents.gateway_failures=counts
 # The default-argument gateway reader in the inherited function is bound at definition.
 tick_original=incidents.tick
 def tick(*args,**kw):
  kw['gateway_reader']=counts
  return tick_original(*args,**kw)
 incidents.tick=tick
 def ssh_unavailable():raise RuntimeError('Native host SSH journal has not been mapped and verified')
 # Optional aggregate only: requires an independently approved host producer and explicit read-only mount.
 if os.getenv('ZIMASHIELD_SSH_AGGREGATE')=='/ssh-aggregate/status.json':
  from ssh_feed import verified_count
  monitor.journal=lambda:verified_count('/ssh-aggregate/status.json')
 elif os.getenv('ZIMASHIELD_HOST_EVIDENCE')=='/host-evidence':
  from ssh_feed import verified_status
  monitor.journal=lambda:verified_status('/host-evidence/ssh.json')
 else:monitor.journal=ssh_unavailable
 original_sample=monitor.sample
 def sample(*args,**kw):
  from recovery_evidence import verified_restore_config
  old,cfg,feed,now,*rest=args
  validated=verified_restore_config(cfg,P('/host-evidence/restore.json'),P('/app-config/schedule.key'),now)
  old,state=original_sample(old,validated,feed,now,*rest,**kw)
  try:
   v=json.loads(P('/scheduler-state/status.json').read_text())
   if not 0<=int(time.time())-v['ts']<=130 or v['status']!='ok':raise ValueError()
   state['checks'].append(['Native scheduler',v['detail'],'Container heartbeat'])
  except Exception:state['warnings'].append('Native scheduler unavailable or stale')
  return old,state
 monitor.sample=sample
 config=P('/monitor-state/monitor.json');meta=P('/monitor-state/migration-meta.json');base=json.loads(meta.read_text()) if meta.exists() else {'resolved':[]};base.update(state='/reports/shield-state.json',feed='/shield-feed/counters.json');atomic(config,json.dumps(base).encode())
 def phone():
  while True:
   try:update_phone(incidents,config)
   except Exception:pass
   time.sleep(15)
 threading.Thread(target=phone,daemon=True).start()
 monitor.main(config)
if __name__=='__main__':main()
