"""Verify an actual independently produced backup-review receipt. Never trust a bare timestamp."""
import hashlib,hmac,json,os,re,stat,time
from pathlib import Path
DBS={'data/clamav-dashboard.db','data/account.sqlite3','ntfy-db/auth.db','monitor-state/incidents-v2.sqlite3'}
SCOPE='individually consistent SQLite snapshots and one synthetic file; not full-system/offsite recovery'
HEX=re.compile(r'^[a-f0-9]{64}$')
def canonical(obj):return json.dumps(obj,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()
def key_bytes(path):
 k=Path(path).read_bytes().strip()
 if not re.fullmatch(rb'[a-fA-F0-9]{64}',k):raise ValueError('Installation evidence key unavailable')
 return k
def sealed(report,key):
 if not report_valid(report):raise ValueError('Incomplete restore report')
 body={'schema':2,'source':'host-verified-restore-v2','report':report}
 return dict(body,mac=hmac.new(key,canonical(body),hashlib.sha256).hexdigest())
def report_valid(r):
 try:
  if set(r)!={'schema','verified_at','sample_sha256','databases','scope'} or r['schema']!=1 or type(r['verified_at'])!=int or r['scope']!=SCOPE or not HEX.fullmatch(r['sample_sha256']) or set(r['databases'])!=DBS:return False
  for v in r['databases'].values():
   if set(v)!={'integrity','sha256','table_counts'} or v['integrity']!='ok' or not HEX.fullmatch(v['sha256']) or not isinstance(v['table_counts'],dict) or not v['table_counts'] or any(type(n)!=int or n<0 for n in v['table_counts'].values()):return False
  return True
 except (TypeError,KeyError,AttributeError):return False
def verified_receipt(path,keypath,now):
 fd=os.open(Path(path),os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
 with os.fdopen(fd,'rb') as f:
  st=os.fstat(f.fileno())
  if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_mode&0o077 or st.st_nlink!=1 or st.st_size>16384:raise ValueError('Unsafe restore evidence')
  v=json.loads(f.read(16385))
 if set(v)!={'schema','source','report','mac'} or v['schema']!=2 or v['source']!='host-verified-restore-v2' or not report_valid(v['report']) or not isinstance(v['mac'],str):raise ValueError('Invalid restore evidence')
 body={k:v[k] for k in ('schema','source','report')}
 if not hmac.compare_digest(v['mac'],hmac.new(key_bytes(keypath),canonical(body),hashlib.sha256).hexdigest()):raise ValueError('Restore evidence does not belong to this installation')
 age=now-v['report']['verified_at']
 if not 0<=age<=30*86400:raise ValueError('Restore evidence stale')
 return v['report']['verified_at']
def verified_restore_config(cfg,path,keypath,now):
 out=dict(cfg,restore_verified_at=0,restore_evidence_validated=False)
 try:
  out.update(restore_verified_at=verified_receipt(path,keypath,now),restore_evidence_validated=True)
 except (OSError,ValueError,TypeError,KeyError):pass
 return out
