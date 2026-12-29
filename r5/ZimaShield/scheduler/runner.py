
import datetime as dt,json,os,re,socket,subprocess as sp,sys,urllib.error,urllib.request as u
from pathlib import Path
from zoneinfo import ZoneInfo
P=Path(os.environ['ZIMASHIELD_SCHEDULER_DIR']); TZ=ZoneInfo(os.environ.get('ZIMASHIELD_TZ','UTC')); UTC=dt.timezone.utc
assert os.geteuid()==0

def slots(now,policy=None):
 policy=policy or {"night_time":"01:15","weekly_day":6,"weekly_time":"03:15","fast_minutes":30}
 nh,nm=map(int,policy["night_time"].split(":"));wh,wm=map(int,policy["weekly_time"].split(":"));interval=60*int(policy["fast_minutes"])
 day=now.replace(hour=nh,minute=nm,second=0,microsecond=0)
 if now<day:day-=dt.timedelta(days=1)
 week=(now-dt.timedelta(days=(now.weekday()-int(policy["weekly_day"]))%7)).replace(hour=wh,minute=wm,second=0,microsecond=0)
 if now<week:week-=dt.timedelta(days=7)
 return {'night':day,'week':week,'fast':dt.datetime.fromtimestamp(int(now.timestamp())//interval*interval,UTC).astimezone(TZ)}
def verify_path(e):
 p=Path(e['source']); assert p.is_dir() and str(p.resolve(strict=True))==str(p) and p.stat().st_ino==e['inode']
 assert sp.check_output(['findmnt','-n','-T',str(p),'-o','UUID,TARGET'],text=True,timeout=5).strip().split(maxsplit=1)==[e['uuid'],e['target']]
def get(path,maxbytes=2097152):
 import http.client
 from unix_http import UnixHTTP
 c=UnixHTTP(os.environ['ZIMASHIELD_DASHBOARD_SOCKET'],timeout=8)
 try:
  c.request('GET',path,headers={'X-ZimaShield-Internal':(P/'schedule.key').read_text().strip()}); r=c.getresponse()
  if r.status!=200:raise RuntimeError('Backend unavailable')
  return r.read(maxbytes)
 finally:c.close()
def submit(group,slot,token):
 h={'Content-Type':'application/json','X-Dashboard-Token':token,'X-ClamAV-Schedule':(P/'schedule.key').read_text().strip(),'X-ZimaShield-Internal':(P/'schedule.key').read_text().strip()}
 from unix_http import UnixHTTP
 c=UnixHTTP(os.environ['ZIMASHIELD_DASHBOARD_SOCKET'],timeout=10)
 try:
  c.request('POST','/api/scans',json.dumps({'schedule':group,'slot':slot}).encode(),h);r=c.getresponse();return r.status,json.load(r)
 finally:c.close()
def main():
 scope=json.loads((P/'scopes.json').read_text());times=slots(dt.datetime.now(TZ));
 if sys.argv[1:]==['--verify']:
  z=lambda s:dt.datetime.fromisoformat(s).replace(tzinfo=TZ)
  assert slots(z('2026-12-20T03:14'))['week'].date()==dt.date(2026,12,13) and slots(z('2026-12-20T03:15'))['week']==z('2026-12-20T03:15')
  assert slots(z('2026-12-17T01:14'))['night'].date()==dt.date(2026,12,16) and slots(z('2026-12-17T01:15'))['night']==z('2026-12-17T01:15')
  assert slots(z('2026-12-16T20:29'))['fast']==z('2026-12-16T20:00') and slots(z('2026-12-16T20:30'))['fast']==z('2026-12-16T20:30')
  for group,roots in scope.items():
   for e in roots:verify_path(e)
   print('VERIFIED',group,'folders',','.join(e['slug'] for e in roots));
  return
 policy=json.loads(get('/internal/policy')).get('policy')
 if not policy:print('Owner setup pending; scheduled scans not started');return
 times=slots(dt.datetime.now(TZ),policy)
 scope={k:[e for e in v if e['slug'] in policy['folders']] for k,v in scope.items()}
 scope={k:v for k,v in scope.items() if v}
 installed=float((P/'enabled-at').read_text());
 if json.loads(get('/health')).get('clamav')!='PONG':raise RuntimeError('Scanner not healthy; no job submitted')
 if json.loads(get('/api/status')).get('active') is not None:print('Dashboard busy; retrying on next timer tick');return
 token=re.search(rb'<meta name="dashboard-action-token" content="([A-Za-z0-9_-]{43})"',get('/')).group(1).decode()
 bad=[]
 for group,when in times.items():
  if group not in scope:continue
  if group!='fast' and when.timestamp()<installed:continue
  slot=when.astimezone(UTC).strftime('%Y%m%d%H%M')
  try:
   for e in scope[group]:verify_path(e)
  except (AssertionError,OSError,sp.SubprocessError):
   print('DEFERRED',group,'because an approved storage mount is not available or changed'); bad.append(group);continue
  n,v=submit(group,slot,token)
  if n==202:
   sid=v['scan']['id']; assert type(sid) is int
   print('SUBMITTED',group,slot,'scan_id',sid);return
  if n==409 and v.get('active') is not None:print('Dashboard busy; retrying on next timer tick');return
  if n==200 and type(v.get('existing')) is int:
   print('RECORDED',group,slot,'scan_id',v['existing'],'status',v.get('status'));continue
  print('REJECTED',group,slot,'HTTP',n);bad.append(group)
 if bad:raise RuntimeError('One or more due scan groups were deferred or rejected')
if __name__=='__main__':main()
