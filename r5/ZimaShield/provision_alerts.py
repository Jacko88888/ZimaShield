#!/usr/bin/env python3
"""Prepare a NEW candidate's private ntfy database using the pinned official CLI; never access a live ntfy."""
import argparse, pathlib, os, subprocess, getpass, secrets, json, re, tempfile, time, stat
from configure import NTFY
P=pathlib.Path
def provision(state,sandbox=False,subscriber_password=None):
 os.umask(0o077)
 state=P(state).resolve(strict=True)
 meta=json.loads((state/'config/install.json').read_text())
 if meta['state']!=str(state) or bool(meta['sandbox'])!=sandbox or not re.fullmatch(r'zimashield[a-z0-9-]*',meta['project']):raise ValueError('Not a generated installation')
 if os.geteuid()!=0 or state.stat().st_mode&0o077 or (state/'ntfy-db/auth.db').exists():raise ValueError('Require fresh, root-private notification database')
 sub=subscriber_password if subscriber_password is not None else secrets.token_urlsafe(24) if sandbox else getpass.getpass('New phone subscriber password (minimum 16 characters): ')
 if len(sub)<16:raise ValueError('Password too short')
 pub=secrets.token_urlsafe(32)
 cmd=['docker','run','--rm','--network','none','--memory','128m','--mount',f'type=bind,src={state}/config/ntfy.yml,dst=/etc/ntfy/server.yml,readonly','--mount',f'type=bind,src={state}/ntfy-db,dst=/db','--entrypoint','ntfy']
 def cli(*args,password=None):
  env=dict(os.environ)
  if password is not None:env['NTFY_PASSWORD']=password
  r=subprocess.run(cmd+(['-e','NTFY_PASSWORD'] if password is not None else [])+[NTFY,*args],env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,timeout=45)
  if r.returncode:raise RuntimeError('Private ntfy CLI failed: '+args[0]+' '+args[1])
  return r.stdout+r.stderr
 # Bootstrap the auth schema with a disposable deny-all server bound only to its own isolated namespace/socket.
 bootstrap='zimashield-ntfy-bootstrap-'+secrets.token_hex(6)
 bcmd=['docker','run','--rm','-d','--name',bootstrap,'--network','none','--memory','128m','--mount',f'type=bind,src={state}/config/ntfy.yml,dst=/etc/ntfy/server.yml,readonly','--mount',f'type=bind,src={state}/ntfy-db,dst=/db','--mount',f'type=bind,src={state}/ntfy-io,dst=/n','--entrypoint','ntfy',NTFY,'serve']
 r=subprocess.run(bcmd,capture_output=True,text=True,timeout=45)
 if r.returncode:raise RuntimeError('Isolated auth bootstrap start failed')
 try:
  for _ in range(30):
   if (state/'ntfy-db/auth.db').is_file() and (state/'ntfy-io/ntfy.sock').is_socket():break
   time.sleep(1)
  else:
   logs=subprocess.run(['docker','logs','--tail','10',bootstrap],capture_output=True,text=True,timeout=15)
   raise RuntimeError('Isolated auth bootstrap not ready: '+(logs.stdout+logs.stderr)[-500:])
 finally:subprocess.run(['docker','stop','-t','5',bootstrap],capture_output=True,text=True,timeout=20,check=True)
 sock=state/'ntfy-io/ntfy.sock'
 if sock.exists():
  if not stat.S_ISSOCK(sock.lstat().st_mode):raise ValueError('Unexpected notification socket entry')
  sock.unlink()
 cli('user','add','publisher',password=pub)
 cli('user','add','subscriber',password=sub)
 cli('access','publisher','zimashield-alerts','write-only')
 cli('access','subscriber','zimashield-alerts','read-only')
 text=cli('token','add','--label=ZimaShield-publisher','publisher')
 tokens=set(re.findall(r'tk_[A-Za-z0-9_-]{12,256}',text))
 if len(tokens)!=1:raise RuntimeError('Publisher token creation not verified')
 token=tokens.pop()
 cfg=state/'config/monitor.json';d=json.loads(cfg.read_text())
 env=dict(x.split('=',1) for x in (state/'config/host.env').read_text().splitlines())
 d.update(ntfy=env['ZIMASHIELD_ALERT_URL'],token=token)
 fd,tmp=tempfile.mkstemp(dir=cfg.parent)
 with os.fdopen(fd,'w') as f:json.dump(d,f)
 os.replace(tmp,cfg);cfg.chmod(0o600)
 if sandbox:(state/'tls/subscriber-test-password').write_text(sub)
 boot=state/'config/account-bootstrap.json'
 if boot.exists():
  d=json.loads(boot.read_text());d['phone_preconfigured']=True
  # Same inode: supported when the file is already bind-mounted read-only.
  with boot.open('r+') as f:f.seek(0);json.dump(d,f);f.truncate();f.flush();os.fsync(f.fileno())
 print('Private publisher and subscriber created; no service started or alert published.')
 return token,sub
if __name__=='__main__':
 a=argparse.ArgumentParser();a.add_argument('--state',required=True);v=a.parse_args()
 provision(v.state)
