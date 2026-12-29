#!/usr/bin/env python3
"""Generate an installation into a NEW private directory; no deployment or host settings changed."""
import argparse, pathlib, os, re, json, stat, secrets, hashlib, ipaddress, subprocess, time, shutil, getpass, base64
from zoneinfo import ZoneInfo
P=pathlib.Path
PKG=P(__file__).resolve().parent
CLAM='clamav/clamav@sha256:f911d3fd6d760baee16f8438d6c55611a01abc0270f6acda4d0383ad06f31c96'
NGINX='nginx@sha256:1881968aff6f7cdcc4b888c00a11f4ce241ad7ec957e0cb4a9e19e93a3ff87ea'
NTFY='binwiederhier/ntfy@sha256:f2419f405127afa868f10985c1a41449e673477cee1eb19994339a5ae8b592e7'
ALLOWED={'downloads','incoming','construction','documents','gallery','media','photos'}
EXCLUDED={'appdata','docker','database','databases','db','vms','vm','backup','backups','snapshot','snapshots','quarantine','system','etc','proc','sys','dev','lost+found','overlay2','containerd','volumes'}
def run(*args,**kw):return subprocess.check_output(args,**kw)
def write(path,obj):
 path.write_text(json.dumps(obj,indent=2)+'\n' if not isinstance(obj,str) else obj)
 path.chmod(0o600)
def map_roots(config,state):
 if not isinstance(config,dict) or not {'downloads','incoming'}<=config.keys()<=ALLOWED:raise ValueError('Require downloads and incoming, other named scopes optional')
 out={}
 for slug,raw in config.items():
  p=P(raw)
  if not p.is_absolute() or p.resolve(strict=True)!=p or len(p.parts)<3 or not p.is_dir() or any(x.casefold() in EXCLUDED or x.startswith('.') for x in p.parts[1:]):raise ValueError('Unsafe folder: '+slug)
  if p==state or p in state.parents or state in p.parents or any(p==q or p in q.parents or q in p.parents for q in out.values()):raise ValueError('Overlapping folder or state: '+slug)
  out[slug]=p
 return out
def filesystem(p):
 # Retain both mount ID data and inode; fail closed on devices without UUID.
 a=run('findmnt','-n','-T',str(p),'-o','UUID,TARGET',text=True).strip().split(maxsplit=1)
 if len(a)!=2 or not a[0]:raise ValueError('Storage mount has no verifiable UUID')
 return {'uuid':a[0],'target':a[1]}
def openssl(private,*args,**kwargs):
 if shutil.which('openssl'):return run('openssl',*args,**kwargs)
 translated=[('/private/'+P(a).name if isinstance(a,str) and a.startswith(str(private)+'/') else a) for a in args]
 return run('docker','run','--rm','-i','--network','none','--memory','128m','--mount',f'type=bind,src={private},dst=/private','--entrypoint','openssl',NGINX,*translated,**kwargs)
def setup(state,roots,ip,cidr,tz,project,sandbox,app_image,owner_claim_hash=None):
 state.mkdir(mode=0o700)
 for name in ('data','cache','feed','signatures','app-io','monitor','ntfy-io','ntfy-db','config','tls','host-media','host-data','reports'):
  (state/name).mkdir(mode=0o700)
 for slug in roots:(state/'host-data'/slug).mkdir()
 for name in ('clamd.conf','scanner-start.sh'):shutil.copyfile(PKG/name,state/'config'/name)
 # Generated auth, certificates and key are never part of the source tree.
 private=state/'tls'
 claim=secrets.token_urlsafe(32) if owner_claim_hash is None else None
 if owner_claim_hash is not None and not re.fullmatch('[0-9a-f]{64}',owner_claim_hash):raise ValueError('Invalid owner claim hash')
 write(state/'config'/'account-bootstrap.json',{'mode':'fresh','claim_sha256':owner_claim_hash or hashlib.sha256(claim.encode()).hexdigest(),'phone_preconfigured':False})
 if claim is not None:write(state/'config'/'owner-setup-code.txt',claim+'\n')
 openssl(private,'req','-x509','-newkey','rsa:3072','-nodes','-days','3650','-subj','/CN=ZimaShield private CA','-keyout',str(private/'ca.key'),'-out',str(private/'ca.crt'),stderr=subprocess.DEVNULL)
 openssl(private,'req','-new','-newkey','rsa:2048','-nodes','-subj','/CN='+str(ip),'-keyout',str(private/'server.key'),'-out',str(private/'server.csr'),stderr=subprocess.DEVNULL)
 write(private/'extensions.cnf','subjectAltName=IP:'+str(ip)+'\nextendedKeyUsage=serverAuth\n')
 openssl(private,'x509','-req','-days','365','-in',str(private/'server.csr'),'-CA',str(private/'ca.crt'),'-CAkey',str(private/'ca.key'),'-CAcreateserial','-out',str(private/'server.crt'),'-extfile',str(private/'extensions.cnf'),stderr=subprocess.DEVNULL)
 token=secrets.token_hex(32);write(state/'config'/'schedule.key',token)
 roots_cfg={k:{'path':'/scheduled-scan/'+k,'identity':[p.stat().st_dev,p.stat().st_ino]} for k,p in roots.items() if k in ('downloads','incoming')}
 write(state/'config'/'bridge.json',{'policy_reviewed':True,'roots':roots_cfg,'feed':'/shield-feed/counters.json','excluded_names':sorted(EXCLUDED),'excluded_suffixes':['.sqlite','.db','.part','.tmp'],'stream_limit':512*1024**2})
 groups={'fast':['downloads','incoming'],'night':['construction','documents'],'week':['gallery','media','photos']}
 profiles={k:[{'slug':s,'inode':roots[s].stat().st_ino} for s in v if s in roots] for k,v in groups.items()}
 profiles={k:v for k,v in profiles.items() if v}
 write(state/'config'/'profiles.json',profiles)
 scopes={k:[dict(x,source=str(roots[x['slug']]),**(filesystem(roots[x['slug']]) if not sandbox else {'uuid':'sandbox','target':'sandbox'})) for x in v] for k,v in profiles.items()}
 write(state/'config'/'scopes.json',scopes)
 write(state/'config'/'enabled-at',str(time.time()))
 write(state/'data'/'config.json',{'approved':['Approved folders/'+k for k in roots]})
 env={'ZIMASHIELD_DB':str(state/'data'/'clamav-dashboard.db'),'ZIMASHIELD_DASHBOARD_SOCKET':str(state/'app-io'/'dashboard.sock'),'ZIMASHIELD_NTFY_SOCKET':str(state/'ntfy-io'/'ntfy.sock'),'ZIMASHIELD_ALERT_URL':'https://'+str(ip)+':8099/zimashield-alerts','ZIMASHIELD_GATEWAYS':project+'-dashboard,'+project+'-gateway','ZIMASHIELD_INTERNAL_KEY_FILE':str(state/'config'/'schedule.key'),'ZIMASHIELD_SCHEDULER_DIR':str(state/'config'),'ZIMASHIELD_TZ':tz}
 write(state/'config'/'host.env','\n'.join(k+'='+v for k,v in env.items())+'\n')
 write(state/'config'/'monitor.json',{'state':str(state/'monitor'/'shield-state.json'),'feed':str(state/'feed'/'counters.json'),'resolved':[]})
 conf=f'''user root;
worker_processes 1;
pid /tmp/nginx.pid;
error_log /dev/stderr warn;
events {{ worker_connections 128; }}
http {{
 include /etc/nginx/mime.types;
 access_log off;
 limit_req_zone $binary_remote_addr zone=shield:1m rate=8r/s;
 client_body_temp_path /tmp/client;
 proxy_temp_path /tmp/proxy;
 fastcgi_temp_path /tmp/fastcgi;
 uwsgi_temp_path /tmp/uwsgi;
 scgi_temp_path /tmp/scgi;
 map "$request_method:$http_origin" $shield_deny {{
 default 1;
 ~^(GET|HEAD): 0;
 "POST:https://{ip}:8099" 0;
 }}
 upstream private_ntfy {{ server unix:/n/ntfy.sock; }}
 server {{
 listen {ip}:8099 ssl;
 server_name {ip};
 ssl_certificate /tls/server.crt;
 ssl_certificate_key /tls/server.key;
 ssl_protocols TLSv1.2 TLSv1.3;
 if ($http_host != "{ip}:8099") {{ return 403; }}
 if ($shield_deny) {{ return 403; }}
 allow {cidr}; deny all;
 limit_req zone=shield burst=30 nodelay;
 add_header Cache-Control "no-store" always;
 add_header X-Content-Type-Options nosniff always;
 add_header X-Frame-Options SAMEORIGIN always;
 location = /zimashield-alerts {{ auth_basic off; limit_except GET {{ deny all; }} proxy_set_header Authorization $http_authorization; proxy_pass http://private_ntfy; }}
 location ~ ^/zimashield-alerts/(json|sse|raw|ws|auth)$ {{ auth_basic off; limit_except GET {{ deny all; }} proxy_http_version 1.1; proxy_set_header Authorization $http_authorization; proxy_set_header Upgrade $http_upgrade; proxy_set_header Connection "upgrade"; proxy_buffering off; proxy_read_timeout 1h; proxy_pass http://private_ntfy; }}
 location = /__session {{ internal; proxy_pass_request_body off; proxy_set_header Content-Length ""; proxy_set_header Host $http_host; proxy_set_header X-ZimaShield-Internal ""; proxy_set_header X-ClamAV-Schedule ""; proxy_pass http://unix:/s/dashboard.sock:/account/session-check; }}
 location = /shield-state.json {{ auth_request /__session; alias /reports/shield-state.json; default_type application/json; }}
 location ^~ /internal/ {{ return 403; }}
 location / {{ proxy_set_header Authorization ""; proxy_set_header X-ZimaShield-Internal ""; proxy_set_header X-ClamAV-Schedule ""; proxy_set_header Host $http_host; proxy_pass http://unix:/s/dashboard.sock:; }}
 }}
}}
'''
 write(state/'config'/'gateway.conf',conf)
 ntfyconf={'listen-http':'127.0.0.1:18080','listen-unix':'/n/ntfy.sock','listen-unix-mode':432,'auth-file':'/db/auth.db','auth-default-access':'deny-all','cache-file':'/db/cache.db','cache-duration':'3h','behind-proxy':True}
 write(state/'config'/'ntfy.yml',ntfyconf) # JSON is a YAML subset
 def mount(source,dest,ro=True):return {'type':'bind','source':str(source),'target':dest,'read_only':ro,'bind':{'create_host_path':False}}
 def sm(name,dest,ro=True):return mount(state/name,dest,ro)
 safe={'restart':'unless-stopped','security_opt':['no-new-privileges:true']}
 policy=hashlib.sha256((state/'config'/'clamd.conf').read_bytes()+(state/'config'/'bridge.json').read_bytes()).hexdigest()
 appvol=[sm('data','/data',False),sm('cache','/scan-cache',False),sm('feed','/shield-feed',False),sm('app-io','/s',False),sm('config/bridge.json','/shield-app-config.json'),sm('config/profiles.json','/clamav-schedule-profiles.json'),sm('config/schedule.key','/clamav-schedule.key'),sm('config/account-bootstrap.json','/account-bootstrap.json'),sm('host-media','/host-media'),sm('host-data','/host-data'),sm('signatures','/clamav-signatures')]
 for slug,p in roots.items():appvol += [mount(p,'/scheduled-scan/'+slug),mount(p,'/host-data/'+slug)]
 scanner=dict(safe,image=CLAM,network_mode='none' if sandbox else 'bridge',volumes=[sm('signatures','/var/lib/clamav',False),sm('config/clamd.conf','/cfg/clamd.conf'),sm('config/scanner-start.sh','/cfg/start.sh')],entrypoint=['sh','/cfg/start.sh'],mem_limit='4g',cpus=1 if sandbox else 2)
 app=dict(safe,image=app_image,container_name=project+'-dashboard',network_mode='service:scanner',depends_on=['scanner'],cap_drop=['ALL'],volumes=appvol,environment={'CLAMAV_HOST':'127.0.0.1','SHIELD_CONFIG':'/shield-app-config.json','ZIMASHIELD_SCHEDULED_BULK':'2','ZIMASHIELD_SCAN_CACHE':'/scan-cache','ZIMASHIELD_SIGNATURE_DIR':'/clamav-signatures','ZIMASHIELD_SCAN_POLICY_SHA256':policy},mem_limit='768m',cpus=1)
 gateway=dict(safe,image=NGINX,container_name=project+'-gateway',network_mode='none' if sandbox else 'host',entrypoint=['nginx','-c','/cfg/gateway.conf','-g','daemon off;'],volumes=[sm('tls/server.crt','/tls/server.crt'),sm('tls/server.key','/tls/server.key'),sm('config/gateway.conf','/cfg/gateway.conf'),sm('app-io','/s'),sm('monitor','/reports'),sm('ntfy-io','/n')],mem_limit='128m')
 ntfy=dict(safe,image=NTFY,network_mode='none',entrypoint=['ntfy','serve','--config','/etc/ntfy/server.yml'],volumes=[sm('config/ntfy.yml','/etc/ntfy/server.yml'),sm('ntfy-io','/n',False),sm('ntfy-db','/db',False)],mem_limit='128m')
 # Ntfy disabled pending explicit private subscriber/publisher provisioning. No anonymous topic.
 compose={'name':project,'services':{'scanner':scanner,'dashboard':app,'gateway':gateway,'ntfy':dict(ntfy,profiles=['private-alerts'])}}
 write(state/'compose.json',compose)
 # Copy host code into install tree, no dependency on the release source location after installation.
 shutil.copytree(PKG/'monitor',state/'monitor-code');shutil.copytree(PKG/'scheduler',state/'scheduler-code')
 write(state/'config'/'install.json',{'project':project,'state':str(state),'sandbox':sandbox,'timezone':tz,'scopes':sorted(roots)})
 for name,command in [('monitor',f'{state}/monitor-code/monitor.py {state}/config/monitor.json'),('schedule',f'{state}/scheduler-code/runner.py')]:
  unit=f'[Unit]\nDescription=ZimaShield {name}\nAfter=docker.service\n[Service]\nType={"simple" if name=="monitor" else "oneshot"}\nEnvironmentFile={state}/config/host.env\nExecStart=/usr/bin/python3 -B {command}\nUMask=0077\nNoNewPrivileges=true\n'+('Restart=on-failure\nRestartSec=10\n[Install]\nWantedBy=multi-user.target\n' if name=='monitor' else '')
  write(state/'config'/f'{project}-{name}.service',unit)
 write(state/'config'/f'{project}-schedule.timer',f'[Unit]\nDescription=ZimaShield schedule\n[Timer]\nOnBootSec=60s\nOnUnitActiveSec=60s\nUnit={project}-schedule.service\n[Install]\nWantedBy=timers.target\n')
 return compose
def main():
 os.umask(0o077)
 a=argparse.ArgumentParser();a.add_argument('--state',required=True);a.add_argument('--folders',required=True);a.add_argument('--ip',required=True);a.add_argument('--allow',required=True);a.add_argument('--timezone',required=True);a.add_argument('--project',default='zimashield');a.add_argument('--image',default='zimashield:0.7.0-review');a.add_argument('--sandbox',action='store_true');a.add_argument('--confirm-folders',action='store_true');a.add_argument('--owner-claim-sha256');v=a.parse_args()
 if not v.confirm_folders:raise ValueError('Review folder selections and exclusions first')
 state=P(v.state)
 if os.geteuid()!=0 or not state.is_absolute() or state.resolve()!=state or state.exists() or not re.fullmatch(r'/[A-Za-z0-9_./-]+',str(state)) or len(state.parts)<3 or not re.fullmatch(r'zimashield[a-z0-9-]{0,32}',v.project):raise ValueError('Require root and a fresh private state directory with a safe project name')
 ip=ipaddress.IPv4Address(v.ip);cidr=ipaddress.IPv4Network(v.allow,strict=True);ZoneInfo(v.timezone)
 if v.sandbox:
  if ip!=ipaddress.IPv4Address('127.0.0.1') or cidr.prefixlen!=32 or ip not in cidr:raise ValueError('Sandbox must be loopback only')
 else:
  private=[ipaddress.IPv4Network(n) for n in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16')]
  if not any(ip in n and cidr.subnet_of(n) for n in private) or cidr.prefixlen<24 or ip not in cidr:raise ValueError('Explicit private IPv4 and narrow trusted CIDR required')
  ips={i['local'] for x in json.loads(run('ip','-j','addr')) for i in x.get('addr_info',[]) if i.get('family')=='inet'}
  if str(ip) not in ips:raise ValueError('IP not assigned to this host')
 roots=map_roots(json.loads(P(v.folders).read_text()),state)
 if not v.sandbox:
  if not state.parent.is_dir():raise ValueError('Choose an existing persistent application-data parent directory')
  typ=run('findmnt','-n','-T',str(state.parent),'-o','FSTYPE',text=True).strip()
  if typ not in ('ext4','btrfs','xfs','zfs','f2fs'):raise ValueError('State must be on a persistent local filesystem, not RAM or root overlay')
  filesystem(state.parent)
  for p in roots.values():filesystem(p)
 setup(state,roots,ip,cidr,v.timezone,v.project,v.sandbox,v.image,v.owner_claim_sha256)
 print('STAGED only; review compose.json before starting. No services were started.')
if __name__=='__main__':main()
