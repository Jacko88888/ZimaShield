"""Private one-shot bootstrap. Host network is used only for local interface selection; no listener."""
import ipaddress,os,socket,struct,fcntl,json,secrets,hashlib,time,pathlib,re,datetime,stat,shutil
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID,ExtendedKeyUsageOID
P=pathlib.Path
PRIVATE=(ipaddress.IPv4Network('10.0.0.0/8'),ipaddress.IPv4Network('172.16.0.0/12'),ipaddress.IPv4Network('192.168.0.0/16'))
def private_ip(v):
 p=ipaddress.IPv4Address(v)
 if not any(p in n for n in PRIVATE):raise ValueError('Only an exact RFC1918 IPv4 listener is allowed')
 return p
def https_port():
 value=os.getenv('ZIMASHIELD_HTTPS_PORT','8099')
 if not re.fullmatch('[1-9][0-9]{3,4}',value) or not 1024<=int(value)<=65535:
  raise ValueError('Choose a free HTTPS port between 1024 and 65535')
 return value

def tail_address(raw):
 address=ipaddress.IPv4Address(raw)
 if address not in ipaddress.IPv4Network('100.64.0.0/10') or str(address)=='100.100.100.100':
  raise ValueError('Expected a Tailscale device IPv4 address')
 return str(address)

def default_interfaces(text):
 return sorted(set(line.split()[0] for line in text.splitlines()[1:] if len(line.split())>=8 and line.split()[1]=='00000000' and int(line.split()[3],16)&1))
def interface_addr(name):
 if not re.fullmatch(r'[A-Za-z0-9_.-]{1,15}',name):raise ValueError('Unsafe interface')
 with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
  data=struct.pack('256s',name.encode())
  return socket.inet_ntoa(fcntl.ioctl(s.fileno(),0x8915,data)[20:24]),socket.inet_ntoa(fcntl.ioctl(s.fileno(),0x891b,data)[20:24])
def resolve_listener(env=None,routes=None,iface_fn=interface_addr,names_fn=socket.if_nameindex):
 env=os.environ if env is None else env
 explicit=env.get('ZIMASHIELD_LAN_IP','').strip();allow=env.get('ZIMASHIELD_LAN_CIDR','').strip()
 if explicit:
  ip=private_ip(explicit)
  found=[n for _,n in names_fn() if _read_safe(iface_fn,n) and _read_safe(iface_fn,n)[0]==str(ip)]
  if len(found)!=1:raise ValueError('Configured private address not assigned to exactly one interface')
  mask=iface_fn(found[0])[1]
 else:
  candidates=[]
  for n in default_interfaces(routes if routes is not None else P('/proc/net/route').read_text()):
   try:
    a,mask=iface_fn(n);private_ip(a);candidates.append((n,a,mask))
   except (OSError,ValueError):continue
  if len(candidates)!=1:raise ValueError('Ambiguous or missing private default interface; set exact LAN IP through ZimaOS app settings')
  _,a,mask=candidates[0];ip=private_ip(a)
 actual=ipaddress.IPv4Network((str(ip),mask),strict=False)
 cidr=ipaddress.IPv4Network(allow,strict=True) if allow else ipaddress.IPv4Network((ip,max(24,actual.prefixlen)),strict=False)
 if ip not in cidr or cidr.prefixlen<24 or not cidr.subnet_of(actual):raise ValueError('Trusted LAN clients must be a narrow actual interface subnet')
 listeners=[{'ip':str(ip),'cidr':str(cidr),'kind':'lan'}]
 tun=env.get('ZIMASHIELD_TUNNEL_IP','').strip()
 if tun:
  p=private_ip(tun);tn=env.get('ZIMASHIELD_TUNNEL_IFACE','tun0')
  a,mask=iface_fn(tn)
  if a!=str(p) or p==ip:raise ValueError('Tunnel address is not the distinct configured tunnel interface')
  actual=ipaddress.IPv4Network((str(p),mask),strict=False)
  tc=ipaddress.IPv4Network(env.get('ZIMASHIELD_TUNNEL_CIDR',''),strict=True)
  if p not in tc or tc.prefixlen<24 or not tc.subnet_of(actual):raise ValueError('Tunnel trusted subnet must be narrow and assigned')
  listeners.append({'ip':str(p),'cidr':str(tc),'kind':'tunnel'})
 ts=env.get('ZIMASHIELD_TS_IP','').strip()
 peer=env.get('ZIMASHIELD_TS_PEER','').strip()
 if ts or peer:
  ts,peer=tail_address(ts),tail_address(peer)
  if ts==peer or _read_safe(iface_fn,'tailscale0') is None or iface_fn('tailscale0')[0]!=ts:
   raise ValueError('Use the host tailscale0 address and a different approved Tailscale client')
  listeners.append({'ip':ts,'cidr':peer+'/32','kind':'tailscale'})
 return listeners
def _read_safe(fn,name):
 try:return fn(name)
 except OSError:return None
def atomic(path,data,mode=0o600):
 path=P(path)
 if path.exists() and (path.is_symlink() or not path.is_file()):raise ValueError('Unexpected state path')
 fd,tmp=__import__('tempfile').mkstemp(dir=path.parent,prefix='.new.')
 try:
  with os.fdopen(fd,'wb') as f:
   os.fchmod(f.fileno(),mode);f.write(data);f.flush();os.fsync(f.fileno())
  os.replace(tmp,path)
 finally:
  if os.path.exists(tmp):os.unlink(tmp)
def dump(path,obj,mode=0o600):atomic(path,(json.dumps(obj,indent=2)+'\n').encode(),mode)
def make_tls(ca_dir,gateway_dir,public_dir,listeners):
 for p in (ca_dir,gateway_dir,public_dir):
  if any(p.iterdir()):raise ValueError('Refusing to overwrite existing certificate material')
 now=datetime.datetime.now(datetime.timezone.utc)
 key=rsa.generate_private_key(public_exponent=65537,key_size=3072);leaf=rsa.generate_private_key(public_exponent=65537,key_size=2048)
 name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'ZimaShield private installation CA')])
 base=lambda pub,subject,issuer,days:x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).public_key(pub).serial_number(x509.random_serial_number()).not_valid_before(now-datetime.timedelta(minutes=5)).not_valid_after(now+datetime.timedelta(days=days))
 ca=base(key.public_key(),name,name,3650).add_extension(x509.BasicConstraints(ca=True,path_length=0),True).add_extension(x509.KeyUsage(digital_signature=True,content_commitment=False,key_encipherment=False,data_encipherment=False,key_agreement=False,key_cert_sign=True,crl_sign=True,encipher_only=None,decipher_only=None),True).add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()),False).add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()),False).sign(key,hashes.SHA256())
 subject=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,listeners[0]['ip'])])
 cert=base(leaf.public_key(),subject,name,365).add_extension(x509.BasicConstraints(ca=False,path_length=None),True).add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.IPv4Address(x['ip'])) for x in listeners]),False).add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),False).add_extension(x509.SubjectKeyIdentifier.from_public_key(leaf.public_key()),False).add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()),False).add_extension(x509.KeyUsage(digital_signature=True,content_commitment=False,key_encipherment=True,data_encipherment=False,key_agreement=False,key_cert_sign=False,crl_sign=False,encipher_only=None,decipher_only=None),True).sign(key,hashes.SHA256())
 pem=lambda k:k.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())
 atomic(ca_dir/'ca.key',pem(key));atomic(ca_dir/'ca.crt',ca.public_bytes(serialization.Encoding.PEM))
 atomic(gateway_dir/'server.key',pem(leaf));atomic(gateway_dir/'server.crt',cert.public_bytes(serialization.Encoding.PEM))
 atomic(public_dir/'ZimaShield-LAN-CA.crt',ca.public_bytes(serialization.Encoding.PEM),0o644)
 return ca.fingerprint(hashes.SHA256()).hex().upper()
def gateway_config(listeners):
 port=https_port()
 server=[]
 for item in listeners:
  ip=item['ip'];cidr=item['cidr']
  network=ipaddress.IPv4Network(cidr,strict=True)
  if item['kind']=='tailscale':
   if network.prefixlen!=32 or tail_address(ip)==tail_address(network.network_address):
    raise ValueError('One distinct Tailscale peer required')
  else:private_ip(ip)
  # Subscriber routes exist only on the verified LAN address, never the tunnel.
  phone='' if item['kind']!='lan' else '''
 location = /zimashield-alerts { auth_request /__notify_ready; limit_except GET { deny all; } proxy_set_header Authorization $http_authorization; proxy_set_header X-Forwarded-For $remote_addr; proxy_set_header X-Real-IP $remote_addr; proxy_pass http://private_ntfy; }
 location ~ ^/zimashield-alerts/(json|sse|raw|ws|auth)$ { auth_request /__notify_ready; limit_except GET { deny all; } proxy_http_version 1.1; proxy_set_header Authorization $http_authorization; proxy_set_header X-Forwarded-For $remote_addr; proxy_set_header X-Real-IP $remote_addr; proxy_set_header Upgrade $http_upgrade; proxy_set_header Connection "upgrade"; proxy_buffering off; proxy_read_timeout 1h; proxy_pass http://private_ntfy; }
'''
  server.append(f'''
 server {{
 listen {ip}:{port} ssl;
 server_name {ip};
 ssl_certificate /gateway/server.crt; ssl_certificate_key /gateway/server.key;
 ssl_protocols TLSv1.2 TLSv1.3;
 if ($http_host != "{ip}:{port}") {{ return 403; }}
 if ($shield_deny) {{ return 403; }}
 allow {cidr}; deny all;
 limit_req zone=shield burst=30 nodelay;
 add_header Cache-Control "no-store" always;
 add_header X-Content-Type-Options nosniff always;
 add_header X-Frame-Options SAMEORIGIN always;
 location = /__session {{ internal; proxy_pass_request_body off; proxy_set_header Content-Length ""; proxy_set_header Host $http_host; proxy_set_header X-ZimaShield-Internal ""; proxy_set_header X-ClamAV-Schedule ""; proxy_pass http://unix:/s/dashboard.sock:/account/session-check; }}
 location = /shield-state.json {{ auth_request /__session; alias /reports/shield-state.json; default_type application/json; }}
 location ^~ /internal/ {{ return 403; }}
 location ^~ /_native/ {{ return 403; }}
 location = /__notify_ready {{ internal; proxy_pass_request_body off; proxy_set_header Content-Length ""; proxy_set_header Host $http_host; proxy_set_header X-ZimaShield-Internal ""; proxy_set_header X-ClamAV-Schedule ""; proxy_pass http://unix:/s/dashboard.sock:/_native/ntfy-ready; }}
 {phone}
 location = /setup-mounts.html {{ internal; root /gateway; default_type text/html; }}
 location / {{ proxy_intercept_errors on; error_page 502 503 504 =503 /setup-mounts.html; proxy_set_header Authorization ""; proxy_set_header X-ZimaShield-Internal ""; proxy_set_header X-ClamAV-Schedule ""; proxy_set_header Host $http_host; proxy_pass http://unix:/s/dashboard.sock:; }}
 }}
''')
 origins='\n'.join(f' "POST:https://{v["ip"]}:{port}" 0;' for v in listeners)
 return '''user root;
worker_processes 1;
pid /tmp/nginx.pid;
error_log /dev/stderr warn;
events { worker_connections 128; }
http {
 include /etc/nginx/mime.types;
 access_log off;
 limit_req_zone $binary_remote_addr zone=shield:1m rate=8r/s;
 client_body_temp_path /tmp/client;
 proxy_temp_path /tmp/proxy;
 fastcgi_temp_path /tmp/fastcgi;
 uwsgi_temp_path /tmp/uwsgi;
 scgi_temp_path /tmp/scgi;
 map "$request_method:$http_origin" $shield_deny {
 default 1;
 ~^(GET|HEAD): 0;
'''+origins+'''
 }
 upstream private_ntfy { server unix:/n/ntfy.sock; }
'''+''.join(server)+'\n}\n'
def write_manifests(base):
 for name,items in [('gateway',['gateway/nginx.conf','gateway/server.crt','gateway/server.key','gateway/setup-mounts.html']),('scanner',['scanner-config/clamd.conf','scanner-config/start.sh'])]:
  rows=[]
  for rel in items:
   runtime='/'+rel if name=='gateway' else '/cfg/'+P(rel).name
   rows.append(hashlib.sha256((base/rel).read_bytes()).hexdigest()+'  '+runtime+'\n')
  atomic(base/'bootstrap'/(name+'.sha256'),''.join(rows).encode())
def verify_manifests(base):
 for name,items in [('gateway',['gateway/nginx.conf','gateway/server.crt','gateway/server.key','gateway/setup-mounts.html']),('scanner',['scanner-config/clamd.conf','scanner-config/start.sh'])]:
  expected=(base/'bootstrap'/(name+'.sha256')).read_text().splitlines()
  actual=[hashlib.sha256((base/rel).read_bytes()).hexdigest()+'  '+('/'+rel if name=='gateway' else '/cfg/'+P(rel).name) for rel in items]
  if expected!=actual:raise ValueError('Persistent '+name+' configuration changed; startup refused')
def ntfy_config():
 return {'listen-http':'127.0.0.1:18080','listen-unix':'/n/ntfy.sock','listen-unix-mode':432,'auth-file':'/db/auth.db','auth-default-access':'deny-all','cache-file':'/db/cache.db','cache-duration':'3h','behind-proxy':False}
def init(base=P('/native'),listeners=None,owner_hash=None,clock=time.time):
 # Each directory is an explicitly app-owned persistent bind, never a user-data root.
 names=('bootstrap','app-config','gateway','ca-private','public','scanner-config','ntfy-config','ntfy-seed','ntfy-token','enrolment')
 dirs={n:base/n for n in names}
 for n,p in dirs.items():
  p.mkdir(mode=0o700,parents=True,exist_ok=True)
  if not p.is_dir() or p.is_symlink():raise ValueError('Invalid installer state directory')
  p.chmod(0o755 if n=='public' else 0o700)
 port=https_port()
 listeners=listeners or resolve_listener()
 sentinel=dirs['bootstrap']/'ready.json'
 if sentinel.exists():
  state=json.loads(sentinel.read_text())
  if state['listeners']!=listeners or state.get('port','8099')!=port:raise ValueError('Network identity changed; retain existing TLS and stop for owner review')
  for n in ('gateway/nginx.conf','gateway/setup-mounts.html','gateway/server.crt','gateway/server.key','ca-private/ca.key','public/ZimaShield-LAN-CA.crt','app-config/account-bootstrap.json','app-config/schedule.key','scanner-config/clamd.conf','ntfy-config/server.yml','enrolment/phone.json'):
   if not (base/n).is_file():raise ValueError('Existing native installation state incomplete; refuse fresh registration')
  verify_manifests(base)
  return {'new':False,'listeners':listeners,'fingerprint':state['fingerprint']}
 # The browser generates a 256-bit secret; only its digest reaches the installer.
 owner_hash=os.getenv('ZIMASHIELD_OWNER_CLAIM_SHA256','') if owner_hash is None else owner_hash
 if not isinstance(owner_hash,str) or not re.fullmatch(r'[0-9a-f]{64}',owner_hash) or owner_hash=='0'*64:raise ValueError('A valid browser-generated pairing digest is required before first boot')
 # Incomplete state is not silently reset. Placeholder dirs are outside these private areas.
 if any(any(d.iterdir()) for d in dirs.values()):raise ValueError('Nonempty incomplete native installation; recover verified snapshot, never regenerate silently')
 fingerprint=make_tls(dirs['ca-private'],dirs['gateway'],dirs['public'],listeners)
 atomic(dirs['gateway']/'nginx.conf',gateway_config(listeners).encode())
 atomic(dirs['gateway']/'setup-mounts.html',b'''<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><title>ZimaShield private setup</title><body style="background:#0a101a;color:#e7f4fb;font:18px system-ui;padding:6vw"><h1>ZimaShield is waiting for verified storage.</h1><p>Open ZimaOS application settings, choose distinct Downloads and Incoming source folders, and keep every protected mount read-only. Optional folders can remain unselected. No scanning or account registration takes place until the mount checks pass.</p><p>Read the authenticated application logs for the exact error. Never bypass a certificate warning or change a protected mount to writable. Restart only this new app after correcting its mappings.</p></body></html>''',0o644)
 dump(dirs['app-config']/'account-bootstrap.json',{'mode':'fresh','claim_sha256':owner_hash,'claim_expires_at':int(clock())+7200,'phone_preconfigured':False})
 atomic(dirs['app-config']/'schedule.key',secrets.token_hex(32).encode())
 # Scanner keeps the verified v0.6 loopback configuration; app shares its namespace, and no scanner port is published.
 scanner=(P('/native-src/clamd.conf') if P('/native-src/clamd.conf').exists() else P(__file__).resolve().parents[1]/'clamd.conf').read_text()
 if 'TCPAddr 127.0.0.1' not in scanner:raise ValueError('Expected loopback-only scanner configuration')
 atomic(dirs['scanner-config']/'clamd.conf',scanner.encode())
 atomic(dirs['scanner-config']/'start.sh',(P('/native-src/scanner-start.sh') if P('/native-src/scanner-start.sh').exists() else P(__file__).resolve().parents[1]/'scanner-start.sh').read_bytes())
 # The official ntfy CLI sidecar consumes seeds only once. Publisher password never enters dashboard.
 sub=secrets.token_urlsafe(24);pub=secrets.token_urlsafe(32)
 atomic(dirs['ntfy-seed']/'publisher-password',pub.encode())
 atomic(dirs['ntfy-seed']/'subscriber-password',sub.encode())
 dump(dirs['enrolment']/'phone.json',{'username':'subscriber','password':sub,'topic':'zimashield-alerts','url':'https://'+listeners[0]['ip']+':'+port})
 dump(dirs['ntfy-config']/'server.yml',ntfy_config())
 atomic(dirs['ntfy-config']/'init.sh',(P(__file__).parent/'ntfy-init.sh').read_bytes(),0o700)
 write_manifests(base)
 dump(sentinel,{'schema':1,'port':port,'listeners':listeners,'fingerprint':fingerprint})
 return {'new':True,'listeners':listeners,'fingerprint':fingerprint}
if __name__=='__main__':
 os.umask(0o077)
 try:
  r=init()
  if r['new']:print('Browser-generated pairing digest provisioned. Pair within two hours; no plaintext pairing code stored or logged.',flush=True)
  print('Public CA SHA-256: '+r['fingerprint']+'; private routes '+', '.join(x['ip'] for x in r['listeners']),flush=True)
 except Exception as e:
  print('BOOTSTRAP STOPPED: '+str(e),flush=True);raise SystemExit(1)
