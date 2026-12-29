"""Host-only read-only aggregate observation and isolated recovery validation, no network listeners or host setting changes."""
import argparse,os,re,subprocess as s,json,time,tempfile,stat
from pathlib import Path
from backup_review import review,DBS,digest,inventory
from recovery_evidence import sealed,key_bytes
P=Path
def run(*args):
 p=s.run(args,capture_output=True,text=True,timeout=8)
 if p.returncode or p.stderr.strip():raise ValueError('Host evidence query failed')
 return p.stdout
def write(path,v):
 fd,tmp=tempfile.mkstemp(dir=path.parent,prefix='.new.')
 try:
  with os.fdopen(fd,'w') as f:os.fchmod(f.fileno(),0o600);json.dump(v,f);f.flush();os.fsync(f.fileno())
  os.replace(tmp,path)
 finally:
  if os.path.exists(tmp):os.unlink(tmp)
def system_state():
 props=dict(x.split('=',1) for x in run('systemctl','show','sshd.service','-p','LoadState','-p','ActiveState','-p','UnitFileState').splitlines() if '=' in x)
 if props.get('LoadState')!='loaded':raise ValueError('sshd.service unverified')
 tcp=run('ss','-H','-lntp')
 # Named sshd/dropbear processes at ANY TCP port, plus port 22, are conservatively treated as listening.
 listening=any(re.search(r'(?i)\b(?:sshd(?:-session)?|dropbear)\b',ln) or re.search(r':22\s',ln) for ln in tcp.splitlines())
 units=run('systemctl','list-units','--all','--type=service','--type=socket','--no-legend','--no-pager')
 unknown=False
 for line in units.splitlines():
  cols=line.strip().split()
  if len(cols)<4:continue
  name=cols[0]
  if not re.search(r'(?i)(^ssh|^dropbear)',name) or cols[2] not in ('active','activating','reloading'):continue
  if name=='sshd-unix-local.socket':
   local=run('systemctl','show',name,'-p','Listen','--value').strip()
   if not re.fullmatch(r'/[^\r\n ]+ \(Stream\)',local):unknown=True
  elif name=='sshd.service' and listening:pass
  else:unknown=True
 if listening:return 'active'
 if props.get('UnitFileState') in ('disabled','masked') and props.get('ActiveState')=='inactive' and not unknown:return 'inactive'
 return 'unavailable'
def journal_rows(since,limit):
 return run('journalctl','--no-pager','-q','-o','json','--since='+since,'-n',str(limit),'-t','sshd','-t','sshd-session','_SYSTEMD_UNIT=sshd.service').splitlines()
def observe():
 now=int(time.time());v={'schema':2,'source':'host-network-ssh-v2','ts':now,'window_start':now-300,'window_end':now,'state':'unavailable','network_listener':None,'service_state':'unverified','failures':None,'complete':False}
 try:
  mode=system_state()
  if mode=='inactive':v.update(state='inactive',network_listener=False,service_state='disabled',complete=True)
  elif mode=='active':
   v.update(network_listener=True,service_state='listening')
   rows=journal_rows('-5min',500)
   if len(rows)>=500 or (not rows and not journal_rows('-24h',1)):raise ValueError('SSH journal not independently verified')
   n=sum(bool(re.search('Failed (?:password|publickey)|authentication failure|Invalid user',json.loads(x).get('MESSAGE',''))) for x in rows if x.strip())
   v.update(state='active',complete=True,failures=n)
 except (OSError,ValueError,TypeError,s.SubprocessError):pass
 return v
def run_restore(state,evidence,dest):
 report=review(state,dest)
 # Independently re-read all snapshot/restored evidence before attesting it.
 for rel in DBS:
  a=dest/'snapshot'/rel;b=dest/'restore'/rel
  assert digest(a)==digest(b)==report['databases'][rel]['sha256'] and inventory(a)==inventory(b)==report['databases'][rel]['table_counts']
 a=dest/'snapshot/sample.txt';b=dest/'restore/sample.txt';assert digest(a)==digest(b)==report['sample_sha256']
 write(evidence/'restore.json',sealed(report,key_bytes(state/'app-config/schedule.key')))
 print('PASS independent restore of four individually consistent databases and synthetic sample; no live file replaced',flush=True)
def main():
 os.umask(0o077);p=argparse.ArgumentParser();p.add_argument('operation',choices=['once','loop','restore']);p.add_argument('--state',required=True);p.add_argument('--evidence',required=True);p.add_argument('--destination');a=p.parse_args()
 state=P(a.state);e=P(a.evidence)
 assert os.geteuid()==0 and state.is_absolute() and state.resolve()==state and state.is_dir() and e==state/'host-evidence' and e.resolve()==e and e.is_dir() and e.stat().st_uid==0 and e.stat().st_mode&0o077==0
 if a.operation=='restore':run_restore(state,e,P(a.destination));return
 while True:
  write(e/'ssh.json',observe())
  if a.operation=='once':
   print(json.dumps(json.loads((e/'ssh.json').read_text())));return
  time.sleep(15)
if __name__=='__main__':main()
