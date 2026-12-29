"""Explicit, local, isolated sample recovery check; no replacement of live state or user files.
SQLite online backups are individually consistent, not a transactionally consistent whole-system backup.
"""
import argparse,hashlib,json,os,sqlite3,stat,shutil,time
from pathlib import Path
DBS=('data/clamav-dashboard.db','data/account.sqlite3','ntfy-db/auth.db','monitor-state/incidents-v2.sqlite3')
def digest(p):
 h=hashlib.sha256()
 with p.open('rb') as f:
  for b in iter(lambda:f.read(65536),b''):h.update(b)
 return h.hexdigest()
def safe_file(p):
 st=p.lstat()
 if p.resolve()!=p or not stat.S_ISREG(st.st_mode) or st.st_nlink!=1:raise ValueError('Unexpected file identity')
 return p
def inventory(db):
 with sqlite3.connect(db.as_uri()+'?mode=ro',uri=True) as c:
  c.execute('PRAGMA query_only=ON')
  if c.execute('PRAGMA integrity_check').fetchone()!=('ok',):raise ValueError('SQLite integrity failure')
  tables=[r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")]
  return {t:c.execute('SELECT count(*) FROM "'+t.replace('"','""')+'"').fetchone()[0] for t in tables}
def review(source,destination):
 source=Path(source);dst=Path(destination)
 if not source.is_absolute() or source.resolve()!=source or not source.is_dir() or not dst.is_absolute() or dst.resolve()!=dst or dst.exists() or source in dst.parents or dst in source.parents:raise ValueError('Require separate unaliased fresh review location')
 os.umask(0o077);dst.mkdir(mode=0o700);backup=dst/'snapshot';restored=dst/'restore';backup.mkdir();restored.mkdir();results={}
 for rel in DBS:
  src=safe_file(source/rel);snap=backup/rel;out=restored/rel;snap.parent.mkdir(parents=True,exist_ok=True);out.parent.mkdir(parents=True,exist_ok=True)
  with sqlite3.connect(src.as_uri()+'?mode=ro',uri=True,timeout=8) as s,sqlite3.connect(snap,timeout=8) as d:s.backup(d,pages=64,sleep=.05)
  before=inventory(snap);shutil.copyfile(snap,out)
  if digest(snap)!=digest(out) or inventory(out)!=before:raise ValueError('Restoration mismatch')
  results[rel]={'integrity':'ok','sha256':digest(out),'table_counts':before}
 # Independent harmless sample, no production/user file read or restore.
 sample=backup/'sample.txt';sample.write_bytes(b'ZimaShield synthetic restoration evidence\n'+os.urandom(256));target=restored/'sample.txt';shutil.copyfile(sample,target)
 if digest(sample)!=digest(target):raise ValueError('Sample restoration mismatch')
 report={'schema':1,'verified_at':int(time.time()),'sample_sha256':digest(target),'databases':results,'scope':'individually consistent SQLite snapshots and one synthetic file; not full-system/offsite recovery'}
 (dst/'receipt.json').write_text(json.dumps(report,indent=2)+'\n');return report
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('source');p.add_argument('destination');a=p.parse_args();print(json.dumps(review(a.source,a.destination)))
