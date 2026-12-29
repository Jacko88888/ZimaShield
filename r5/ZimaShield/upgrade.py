#!/usr/bin/env python3
"""Stage v0.7 from a QUIESCED v0.6 review-format snapshot. Never starts/stops Docker or edits original."""
import argparse, hashlib, json, os, pathlib, shutil, stat, sqlite3, re
P=pathlib.Path
PKG=P(__file__).resolve().parent
def sha(p):
 with p.open('rb') as stream:return hashlib.file_digest(stream,'sha256').hexdigest()
def private(p,text):
 p.write_text(text);p.chmod(0o600)
def dump(p,obj):private(p,json.dumps(obj,indent=2)+'\n')
def regular_tree(src):
 for root,dirs,files in os.walk(src,followlinks=False):
  for name in dirs+files:
   p=P(root)/name;mode=p.lstat().st_mode
   if stat.S_ISSOCK(mode):raise ValueError('Snapshot includes a running service socket; make a verified quiesced backup first')
   if not (stat.S_ISDIR(mode) or stat.S_ISREG(mode)) or p.is_symlink():raise ValueError('Unexpected non-regular snapshot entry')
def replace_exact(text,old,new):
 if text.count(old)!=1:raise ValueError('Unsupported gateway configuration; manual isolated adapter review required')
 return text.replace(old,new)
def gateway_upgrade(text):
 # Only accept the known release v0.6 pattern; preserve existing exact address/CIDR/TLS and ntfy locations.
 text=replace_exact(text,' auth_basic "ZimaShield"; auth_basic_user_file /tls/dashboard.htpasswd;\n','')
 text=replace_exact(text,'location = /shield-state.json { alias /reports/shield-state.json; default_type application/json; }',
   'location = /__session { internal; proxy_pass_request_body off; proxy_set_header Content-Length ""; proxy_set_header Host $http_host; proxy_set_header X-ZimaShield-Internal ""; proxy_set_header X-ClamAV-Schedule ""; proxy_pass http://unix:/s/dashboard.sock:/account/session-check; }\n location = /shield-state.json { auth_request /__session; alias /reports/shield-state.json; default_type application/json; }\n location ^~ /internal/ { return 403; }')
 text=replace_exact(text,'location / { proxy_set_header Authorization ""; proxy_set_header Host $http_host; proxy_pass',
   'location / { proxy_set_header Authorization ""; proxy_set_header X-ZimaShield-Internal ""; proxy_set_header X-ClamAV-Schedule ""; proxy_set_header Host $http_host; proxy_pass')
 return text
def stage(source,target):
 source=P(source).resolve(strict=True);target=P(target)
 if target.exists() or not target.is_absolute() or target.resolve()!=target or source in target.parents or target in source.parents:raise ValueError('Require a distinct fresh absolute staging path')
 if source.stat().st_mode&0o077:raise ValueError('Private source snapshot required')
 regular_tree(source)
 meta=json.loads((source/'config/install.json').read_text());old=P(meta['state'])
 if not old.is_absolute() or not re.fullmatch(r'zimashield[a-z0-9-]{0,32}',meta['project']):raise ValueError('Not a supported generated v0.6 snapshot')
 if (source/'data/account.sqlite3').exists():raise ValueError('Source already has v0.7 account state')
 legacy=(source/'tls/dashboard.htpasswd').read_text().strip().split(':',1)
 if len(legacy)!=2 or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{2,31}',legacy[0]) or not legacy[1].startswith('$6$'):raise ValueError('Expected one SHA-512 crypt owner')
 old_compose=json.loads((source/'compose.json').read_text())
 if not {'scanner','dashboard','gateway'}<=old_compose['services'].keys() or not old_compose['services'].keys()<={'scanner','dashboard','gateway','ntfy'}:raise ValueError('Unsupported source compose or additional gateway: isolated adapter review required')
 # Preflight syntax conversion before copying secrets or data; no wildcard/other gateway assumptions.
 old_gateway=(source/'config/gateway.conf').read_text()
 new_gateway=gateway_upgrade(old_gateway)
 # Test DB integrity without modifying source; SHA verified after copying.
 db=source/'data/clamav-dashboard.db'
 if not db.is_file():raise ValueError('Expected existing scan history database')
 with sqlite3.connect(db.as_uri()+'?mode=ro&immutable=1',uri=True) as c:
  if c.execute('pragma integrity_check').fetchone()!=('ok',):raise ValueError('Source database integrity failed')
  counts={x:c.execute('SELECT count(*) FROM '+x).fetchone()[0] for x in ('scans','quarantine')}
 def ignore(path,names):return [n for n in names if n in ('worker.lock','dashboard.sock','ntfy.sock')]
 if any((source/'data'/f'clamav-dashboard.db{x}').exists() for x in ('-wal','-shm')):raise ValueError('Require checkpointed offline history snapshot, not live WAL files')
 shutil.copytree(source,target,ignore=ignore,copy_function=shutil.copy2);target.chmod(0o700)
 # Exact private data copied; no source mutation.
 db2=target/'data/clamav-dashboard.db'
 assert sha(db)==sha(db2)
 with sqlite3.connect(db2.as_uri()+'?mode=ro&immutable=1',uri=True) as c:
  assert c.execute('pragma integrity_check').fetchone()==('ok',)
  assert counts=={x:c.execute('SELECT count(*) FROM '+x).fetchone()[0] for x in counts}
 monitor=json.loads((target/'config/monitor.json').read_text())
 phone=bool(monitor.get('ntfy') and monitor.get('token'))
 dump(target/'config/account-bootstrap.json',{'mode':'migration','legacy_username':legacy[0],'legacy_hash':legacy[1],'phone_preconfigured':phone})
 # Keep old htpasswd only in the offline rollback snapshot; staged gateway no longer mounts it.
 (target/'tls/dashboard.htpasswd').unlink()
 def rebase(v):
  if isinstance(v,str):
   if v==str(old) or v.startswith(str(old)+'/'):return str(target)+v[len(str(old)):]
   return v
  if isinstance(v,list):return [rebase(x) for x in v]
  if isinstance(v,dict):return {k:rebase(x) for k,x in v.items()}
  return v
 cfg=rebase(old_compose);app=cfg['services']['dashboard'];project=meta['project']
 app['image']='zimashield:0.7.0-review';app['container_name']=project+'-dashboard'
 app['volumes'].append({'type':'bind','source':str(target/'config/account-bootstrap.json'),'target':'/account-bootstrap.json','read_only':True,'bind':{'create_host_path':False}})
 for name,val in cfg['services'].items():
  if name=='gateway':val['volumes']=[m for m in val['volumes'] if m['target']!='/tls/dashboard.htpasswd']
 dump(target/'compose.json',cfg);private(target/'config/gateway.conf',new_gateway)
 meta['state']=str(target);meta['account_migration']='pending_existing_owner';dump(target/'config/install.json',meta)
 env={}
 for line in (source/'config/host.env').read_text().splitlines():
  k,v=line.split('=',1);env[k]=rebase(v)
 env['ZIMASHIELD_INTERNAL_KEY_FILE']=str(target/'config/schedule.key')
 env['ZIMASHIELD_GATEWAYS']=project+'-dashboard,'+env.get('ZIMASHIELD_GATEWAYS',project+'-gateway')
 private(target/'config/host.env','\n'.join(k+'='+v for k,v in env.items())+'\n')
 dump(target/'config/monitor.json',rebase(monitor))
 # Copy only program files; persistent monitor state, alert database, credentials, cache and quarantine untouched.
 for name,src in [('monitor-code',PKG/'monitor'),('scheduler-code',PKG/'scheduler')]:
  for py in src.glob('*.py'):shutil.copy2(py,target/name/py.name)
 for f in (target/'config').glob(project+'-*'):
  if f.suffix in ('.service','.timer'):private(f,f.read_text().replace(str(old),str(target)))
 # Preserve original profile/bridge, TLS and ntfy database bytes.
 for rel in ('config/scopes.json','config/profiles.json','config/bridge.json','config/schedule.key','tls/ca.crt','tls/server.crt','tls/server.key'):
  assert sha(source/rel)==sha(target/rel),rel
 report={'status':'staged_not_deployed','history_counts':counts,'history_sha256_equal':True,'existing_ntfy_preserved':phone,'storage_profiles_unchanged':True,'legacy_owner_proof_required':True,'rollback':'original snapshot unchanged; no services started or stopped'}
 dump(target/'migration-receipt.json',report);return report
if __name__=='__main__':
 a=argparse.ArgumentParser();a.add_argument('--snapshot',required=True);a.add_argument('--stage',required=True);v=a.parse_args();print(json.dumps(stage(v.snapshot,v.stage),indent=2))
