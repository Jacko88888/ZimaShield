"""Native scheduled worker: no root host service, Docker credentials or protected-data mounts."""
import os,json,time,datetime as dt,sqlite3,re,sys,http.client,socket
from pathlib import Path
from zoneinfo import ZoneInfo
from bootstrap import atomic
P=Path
UTC=dt.timezone.utc
def slots(now,policy,tz):
 nh,nm=map(int,policy['night_time'].split(':'));wh,wm=map(int,policy['weekly_time'].split(':'));interval=60*int(policy['fast_minutes'])
 day=now.replace(hour=nh,minute=nm,second=0,microsecond=0)
 if now<day:day-=dt.timedelta(days=1)
 week=(now-dt.timedelta(days=(now.weekday()-int(policy['weekly_day']))%7)).replace(hour=wh,minute=wm,second=0,microsecond=0)
 if now<week:week-=dt.timedelta(days=7)
 return {'night':day,'week':week,'fast':dt.datetime.fromtimestamp(int(now.timestamp())//interval*interval,UTC).astimezone(tz)}
class U(http.client.HTTPConnection):
 def __init__(self,path):super().__init__('localhost',timeout=10);self.path=str(path)
 def connect(self):
  self.sock=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);self.sock.settimeout(10);self.sock.connect(self.path)
def req(path,uri,key,method='GET',data=None,action=None):
 c=U(path)
 try:
  headers={'X-ZimaShield-Internal':key}
  if method=='POST':headers.update({'Content-Type':'application/json','X-ClamAV-Schedule':key,'X-Dashboard-Token':action})
  c.request(method,uri,None if data is None else json.dumps(data).encode(),headers);r=c.getresponse();body=r.read(2*1024*1024+1)
  if len(body)>2*1024*1024:raise ValueError('Dashboard response too large')
  return r.status,body
 finally:c.close()
def tick(sock,key,profile,now,tz,client=req,enabled_at=0):
 def get(uri):
  n,b=client(sock,uri,key)
  if n!=200:raise RuntimeError('Local backend not ready')
  return b
 policy=json.loads(get('/internal/policy'))['policy']
 if not policy:return 'Owner verification pending'
 if 'timezone' in policy:tz=ZoneInfo(policy['timezone']);now=now.astimezone(tz)
 health=json.loads(get('/health'))
 if not health.get('ok') or health.get('clamav')!='PONG':raise RuntimeError('Scanner or mount identity not healthy')
 if json.loads(get('/api/status'))['active'] is not None:return 'Bulk scan busy; retry next tick'
 action=re.search(rb'<meta name="dashboard-action-token" content="([A-Za-z0-9_-]{43})"',get('/')).group(1).decode()
 for group,when in slots(now,policy,tz).items():
  if group!='fast' and when.timestamp()<enabled_at:continue
  if not any(x['slug'] in policy['folders'] for x in profile.get(group,[])):continue
  n,b=client(sock,'/api/scans',key,'POST',{'schedule':group,'slot':when.astimezone(UTC).strftime('%Y%m%d%H%M')},action)
  if n==202:return 'Submitted '+group
  if n==409:return 'Bulk scan busy; retry next tick'
  if n!=200:raise RuntimeError('Scheduled scope was rejected; no bypass')
 return 'No new due scan slot'
def main():
 cfg=P('/app-config');report=P('/scheduler-state/status.json');tz=ZoneInfo(os.getenv('TZ','UTC'))
 while True:
  try:
   key=(cfg/'schedule.key').read_text().strip()
   profile=json.loads((cfg/'profiles.json').read_text())
   msg=tick('/s/dashboard.sock',key,profile,dt.datetime.now(tz),tz,enabled_at=float((cfg/'enabled-at').read_text()))
   atomic(report,json.dumps({'ts':int(time.time()),'status':'ok','detail':msg}).encode())
  except Exception:atomic(report,json.dumps({'ts':int(time.time()),'status':'unavailable','detail':'Scope, scanner or native scheduler unavailable; no scan submitted'}).encode())
  time.sleep(60)
if __name__=='__main__':main()
