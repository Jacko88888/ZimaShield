"""Validate current app mounts and generate persistent profiles once. No automatic repin."""
import os,sys,time,json,hashlib,stat
from pathlib import Path
from scope import discover,compare,profiles,attach_proof
from bootstrap import dump,atomic
P=Path
def wait_ready(path,seconds=90):
 end=time.monotonic()+seconds
 while time.monotonic()<end:
  if path.is_file():return
  time.sleep(1)
 raise RuntimeError('Installer bootstrap has not completed')
def prepare(app_config=P('/app-config'),data=P('/data'),bootstrap=P('/bootstrap/ready.json'),root='/scheduled-scan',placeholder='/native-placeholders',proof_file=P('/scope-proof/mounts.json'),scanner_config=P('/scanner-config/clamd.conf'),proof_timeout=90):
 wait_ready(bootstrap)
 pins=discover(root,placeholder);pinfile=app_config/'native-pins.json'
 end=time.monotonic()+proof_timeout
 while True:
  try:pins=attach_proof(pins,json.loads(proof_file.read_text()),int(time.time()));break
  except (OSError,ValueError,TypeError):
   if time.monotonic()>=end:raise ValueError('Current Docker mount-source proof unavailable; protection stopped')
   time.sleep(2)

 if pinfile.exists():
  old=json.loads(pinfile.read_text());compare(old,pins)
  # Stale device major/minor after boot can safely prevent a scan: the stable filesystem identity
  # is first verified and native bridge config's current device number is then refreshed.
  if profiles(pins)!=json.loads((app_config/'profiles.json').read_text()):raise ValueError('Stored schedule profiles changed')
 else:
  pending=app_config/'migration-pending.json'
  if pending.exists():
   recorded=json.loads(pending.read_text())['expected']
   if set(recorded)!=set(pins):raise ValueError('Migrated root selection differs from the previously approved folders')
   for k,v in pins.items():
    if v['host_source']!=recorded[k]['source'] or v['inode']!=recorded[k]['inode']:raise ValueError('Migrated source path or inode differs: '+k)
   # Do not replace existing scan approvals, history, cache or quarantine.
   if not (data/'config.json').is_file() or not (data/'clamav-dashboard.db').is_file() or (data/'account.sqlite3').exists():raise ValueError('Native migration state incomplete')
  else:
   if (data/'clamav-dashboard.db').exists() or (data/'account.sqlite3').exists() or (data/'config.json').exists():raise ValueError('Existing application state detected without verified native mount pins; use offline migration')
   dump(data/'config.json',{'approved':['Approved folders/'+slug for slug in pins]})
  dump(pinfile,pins);dump(app_config/'profiles.json',profiles(pins))
  if not (app_config/'enabled-at').exists():atomic(app_config/'enabled-at',str(int(time.time())).encode())
 # Two reserved watcher roots only, every actual path still distinct read-only.
 watch={x:{'path':root+'/'+x,'identity':[os.stat(root+'/'+x,follow_symlinks=False).st_dev,pins[x]['inode']]} for x in ('downloads','incoming')}
 prior=app_config/'bridge-base.json'
 if prior.exists():
  bridge=json.loads(prior.read_text())
  if bridge.get('policy_reviewed') is not True or type(bridge.get('stream_limit'))!=int or not 0<bridge['stream_limit']<=512*1024**2:raise ValueError('Prior scanning policy is invalid')
 else:bridge={'policy_reviewed':True,'excluded_names':['appdata','docker','database','databases','db','quarantine','vms','vm','system','etc','proc','sys','dev','lost+found','overlay2','containerd','volumes','backup','backups','snapshots'],'excluded_suffixes':['.sqlite','.db','.part','.tmp'],'stream_limit':512*1024**2}
 bridge.update(roots=watch,feed='/shield-feed/counters.json')
 dump(app_config/'bridge.json',bridge)
 # Exact policy epoch uses unchanged scanner config and approved bridge roots; no private values logged.
 os.environ.update(ZIMASHIELD_BOOTSTRAP=str(app_config/'account-bootstrap.json'),ZIMASHIELD_PROFILES=str(app_config/'profiles.json'),ZIMASHIELD_INTERNAL_KEY=str(app_config/'schedule.key'),ZIMASHIELD_NATIVE_PINS=str(pinfile),SHIELD_CONFIG=str(app_config/'bridge.json'),ZIMASHIELD_SCAN_POLICY_SHA256=hashlib.sha256(scanner_config.read_bytes()+(app_config/'bridge.json').read_bytes()).hexdigest(),HOST_DATA_ROOT=root,MEDIA_ROOT='/native-empty',DATA_DIR=str(data),ZIMASHIELD_NATIVE_ENROLMENT='/enrolment/phone.json',ZIMASHIELD_NATIVE_NTFY_READY='/ntfy-health/verified')
 return pins
if __name__=='__main__':
 # Fresh deployment and every app-container restart validate actual mount mode and identities.
 os.umask(0o077)
 try:
  pins=prepare();print('Native protected mount identity verified: '+','.join(pins),flush=True)
 except Exception as e:
  print('NATIVE PROTECTION STOPPED: '+str(e),flush=True);raise SystemExit(1)
 os.chdir('/app/dashboard')
 os.execvp('gunicorn',['gunicorn','--bind','unix:/s/dashboard.sock','--workers','1','--threads','8','--timeout','300','--umask','007','app:app'])
