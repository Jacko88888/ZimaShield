"""Dedicated non-listening Docker collector. No network service or raw inspection/log output.
The Docker socket is root-equivalent even when mounted :ro. This is the sole container holding it.
"""
import os,json,time,re,http.client,socket,stat
from pathlib import Path
from bootstrap import atomic
import sys
sys.path.insert(0,'/app/monitor')
import inventory
import incidents
P=Path
# Exact read-only API grammar, no caller-supplied endpoints from any service.
PATH=re.compile(r'^/version$|^/v1\.\d{2,3}/containers/json$|^/v1\.\d{2,3}/containers/[a-f0-9]{64}/json$|^/containers/[a-f0-9]{12,64}/json$|^/containers/[a-f0-9]{64}/logs\?stdout=1&stderr=1&timestamps=1&since=\d{1,16}&tail=500$')
class U(http.client.HTTPConnection):
 def __init__(self):super().__init__('localhost',timeout=5)
 def connect(self):
  self.sock=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);self.sock.settimeout(5);self.sock.connect('/var/run/docker.sock')
def get_bytes(path,limit=8388608):
 if not PATH.fullmatch(path):raise ValueError('Docker read allowlist rejected')
 c=U()
 try:
  c.request('GET',path);r=c.getresponse()
  if r.status!=200:raise RuntimeError('Docker source unavailable')
  raw=r.read(limit+1)
  if len(raw)>limit:raise ValueError('Docker source exceeds read bound')
  return raw
 finally:c.close()
def get(path):return json.loads(get_bytes(path))
def sample(now,get_json=get,get_raw=get_bytes,self_id=None,collect=None):
 self_id=self_id or os.environ.get('HOSTNAME','')
 if not re.fullmatch('[a-f0-9]{12,64}',self_id):raise ValueError('Docker collector identity unavailable')
 me=get_json('/containers/'+self_id+'/json')
 project=(me['Config'].get('Labels') or {}).get('com.docker.compose.project')
 if not isinstance(project,str) or not re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,127}',project):raise ValueError('Collector project unavailable')
 api=get_json('/version')['ApiVersion']
 if not re.fullmatch(r'1\.\d{2,3}',api):raise ValueError('Invalid API version')
 running=get_json('/v'+api+'/containers/json')
 own={}
 for obj in running:
  labels=obj.get('Labels') or {};svc=labels.get('com.docker.compose.service')
  if labels.get('com.docker.compose.project')==project and svc in ('dashboard','gateway'):
   ident=obj.get('Id')
   if not isinstance(ident,str) or not re.fullmatch('[a-f0-9]{64}',ident) or svc in own:raise ValueError('Ambiguous dashboard/gateway identity')
   own[svc]=ident
 counts={}
 for svc,ident in own.items():
  raw=get_raw('/containers/'+ident+'/logs?stdout=1&stderr=1&timestamps=1&since='+str(max(0,now-300))+'&tail=500',1048576)
  lines=incidents.docker_lines(raw).splitlines()
  if len(lines)>=500 and not any(incidents.AUTH_FAILURE.search(x) for x in lines):continue # coverage unavailable, not zero
  counts[svc]=sum(bool(incidents.AUTH_FAILURE.search(x)) for x in lines)
 # Existing inventory classifier keeps only the fields required for owner review.
 # It may observe Docker inspect environment in memory, but never persists raw inspect or raw logs.
 if collect is None:
  # Lab installations need their own runtime evidence, not other projects' inspect metadata.
  def scoped(path):
   value=get_json(path)
   if os.getenv('ZIMASHIELD_LAB_PROJECT_ONLY')=='1' and path=='/v'+api+'/containers/json':
    return [x for x in value if (x.get('Labels') or {}).get('com.docker.compose.project')==project]
   return value
  inventory.get=scoped;items=inventory.collect()
 else:items=collect()
 scope={}
 if 'dashboard' in own:
  detail=get_json('/v'+api+'/containers/'+own['dashboard']+'/json')
  if detail.get('Id')!=own['dashboard']:raise ValueError('Dashboard inspect identity mismatch')
  for m in detail.get('Mounts',[]):
   dst=m.get('Destination','')
   if not re.fullmatch(r'/scheduled-scan/(downloads|incoming|construction|documents|gallery|media|photos)',dst):continue
   slug=dst.rsplit('/',1)[1]
   if slug in scope:raise ValueError('Duplicate scope mount')
   scope[slug]={'source':m.get('Source'),'type':m.get('Type'),'rw':m.get('RW')}
 return {'ts':now,'ok':True,'items':items,'auth_counts':counts,'scope_mounts':scope}
def main():
 out=P('/collector-output/snapshot.json');proof=P('/scope-proof/mounts.json');os.umask(0o077)
 while True:
  try:r=sample(int(time.time()))
  except Exception:r={'ts':int(time.time()),'ok':False,'items':[],'auth_counts':{}}
  scope=r.pop('scope_mounts',{})
  atomic(proof,json.dumps({'ts':r['ts'],'ok':r['ok'] and bool(scope),'mounts':scope},separators=(',',':')).encode())
  atomic(out,json.dumps(r,separators=(',',':')).encode())
  time.sleep(15)
if __name__=='__main__':main()
