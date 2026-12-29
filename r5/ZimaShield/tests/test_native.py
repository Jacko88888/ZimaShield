"""Isolated native ZimaOS architecture tests; actual Docker/GUI reboot acceptance is a separate gate."""
import ast, base64, datetime as dt, hashlib, json, os, re, sqlite3, stat, subprocess, sys, tempfile, time, types, unittest
from pathlib import Path
from unittest.mock import patch
from zoneinfo import ZoneInfo
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from bootstrap import resolve_listener,init,gateway_config
import scope,composegen,native_monitor,collector
import importlib.util
ROOT=Path(__file__).resolve().parents[1]
def load_native(name):
 spec=importlib.util.spec_from_file_location('fixture_'+name,ROOT/'native'/(name+'.py'));m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
scheduler=load_native('scheduler')
entry=load_native('entry')
migration=load_native('migrate')
LAN={'ip':'192.168.55.10','cidr':'192.168.55.0/24','kind':'lan'}
TUN={'ip':'10.55.1.1','cidr':'10.55.1.0/24','kind':'tunnel'}
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def pin(slug,index,dev=8):
 return {'slug':slug,'fsid':123456,'inode':100+index,'source_root':'/volume/'+slug,'filesystem':'btrfs','source':'/dev/fixture','device':[dev,1],'mount_id':str(index),'host_source':'/media/fixture/'+slug}
def proof(pins,now):return {'ok':True,'ts':now,'mounts':{k:{'source':v['host_source'],'type':'bind','rw':False} for k,v in pins.items()}}
def temp():
 t=tempfile.TemporaryDirectory();return t,Path(t.name)
class ListenerTests(unittest.TestCase):
 def route(self,ifs):
  return 'Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\n'+'\n'.join(n+' 00000000 00000000 0003 0 0 0 00000000 0 0 0' for n in ifs)
 def iface(self,n):
  return {'eth0':('192.168.55.10','255.255.255.0'),'eth1':('172.16.8.1','255.255.0.0'),'tun0':('10.55.1.1','255.255.255.0'),'pub':('8.8.8.8','255.255.255.0')}[n]
 def test_single_exact_default_route(self):
  self.assertEqual(resolve_listener({},self.route(['eth0']),self.iface),[LAN])
 def test_ambiguous_routes_refused(self):
  with self.assertRaises(ValueError):resolve_listener({},self.route(['eth0','eth1']),self.iface)
 def test_no_public_wildcard_or_broad_subnet(self):
  for v in ('0.0.0.0','8.8.8.8','127.0.0.1'):
   with self.assertRaises(ValueError):resolve_listener({'ZIMASHIELD_LAN_IP':v},self.route(['eth0']),self.iface,lambda:[(1,'eth0')])
  with self.assertRaises(ValueError):resolve_listener({'ZIMASHIELD_LAN_IP':LAN['ip'],'ZIMASHIELD_LAN_CIDR':'192.168.0.0/16'},self.route(['eth0']),self.iface,lambda:[(1,'eth0')])
 def test_exact_tunnel_opt_in(self):
  env={'ZIMASHIELD_TUNNEL_IP':TUN['ip'],'ZIMASHIELD_TUNNEL_CIDR':TUN['cidr']}
  self.assertEqual(resolve_listener(env,self.route(['eth0']),self.iface),[LAN,TUN])
  with self.assertRaises(ValueError):resolve_listener({'ZIMASHIELD_TUNNEL_IP':'10.55.1.2','ZIMASHIELD_TUNNEL_CIDR':TUN['cidr']},self.route(['eth0']),self.iface)
 def test_tls_two_sans_and_no_private_key_in_public(self):
  t,p=temp();self.addCleanup(t.cleanup)
  claim=__import__('secrets').token_urlsafe(32);digest=hashlib.sha256(claim.encode()).hexdigest()
  r=init(p,[LAN,TUN],owner_hash=digest,clock=lambda:100);self.assertTrue(r['new']);self.assertNotIn('claim',r);self.assertEqual(len(claim),43)
  self.assertEqual(json.loads((p/'app-config/account-bootstrap.json').read_text())['claim_expires_at'],7300)
  self.assertEqual(json.loads((p/'app-config/account-bootstrap.json').read_text())['claim_sha256'],hashlib.sha256(claim.encode()).hexdigest())
  self.assertEqual([x.name for x in (p/'public').iterdir()],['ZimaShield-LAN-CA.crt'])
  ca=x509.load_pem_x509_certificate((p/'public/ZimaShield-LAN-CA.crt').read_bytes())
  leaf=x509.load_pem_x509_certificate((p/'gateway/server.crt').read_bytes())
  self.assertEqual(ca.fingerprint(hashes.SHA256()).hex().upper(),r['fingerprint'])
  self.assertEqual({str(x) for x in leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.IPAddress)},{LAN['ip'],TUN['ip']})
  self.assertFalse(any(claim.encode() in f.read_bytes() for f in p.rglob('*') if f.is_file()))
  self.assertEqual((p/'ca-private/ca.key').stat().st_mode&0o777,0o600)
  given={str(f.relative_to(p)):sha(f) for f in p.rglob('*') if f.is_file()}
  retry=init(p,[LAN,TUN]);self.assertFalse(retry['new']);self.assertNotIn('claim',retry)
  self.assertEqual(given,{str(f.relative_to(p)):sha(f) for f in p.rglob('*') if f.is_file()})
  with self.assertRaises(ValueError):init(p,[LAN])
 def test_fresh_native_rejects_missing_digest_before_tls(self):
  t,p=temp();self.addCleanup(t.cleanup)
  with self.assertRaisesRegex(ValueError,'pairing digest'):init(p,[LAN],owner_hash='')
  self.assertFalse((p/'ca-private/ca.key').exists())
 def test_incomplete_bootstrap_failclosed(self):
  t,p=temp();self.addCleanup(t.cleanup);(p/'app-config').mkdir();(p/'app-config/old').touch()
  with self.assertRaises(ValueError):init(p,[LAN])
 def test_gateway_headers_private_ntfy_and_report(self):
  conf=gateway_config([LAN,TUN])
  self.assertIn('listen 192.168.55.10:8099 ssl;',conf);self.assertIn('listen 10.55.1.1:8099 ssl;',conf)
  self.assertNotRegex(conf,r'listen\s+(?:0\.0\.0\.0|\[::\]|8099)')
  self.assertEqual(conf.count('location = /zimashield-alerts'),1)
  self.assertEqual(conf.count('auth_request /__session'),2)
  self.assertEqual(conf.count('auth_request /__notify_ready'),2)
  self.assertIn('proxy_set_header X-ZimaShield-Internal "";',conf)
  self.assertIn('proxy_set_header X-ClamAV-Schedule "";',conf)
  self.assertIn('location ^~ /internal/ { return 403; }',conf)
  self.assertIn('location ^~ /_native/ { return 403; }',conf)
  self.assertNotIn('auth_basic "ZimaShield"',conf)
class MountTests(unittest.TestCase):
 def test_mountinfo_escaped_and_ro(self):
  r=scope.mountinfo('31 20 8:2 /volume/User\\040Files /scheduled-scan/downloads ro,relatime - ext4 /dev/sdb2 rw\n')
  self.assertEqual(r['/scheduled-scan/downloads'][0]['root'],'/volume/User Files')
 def test_real_canonical_dir_with_synthetic_ro_mount_metadata(self):
  t,p=temp();self.addCleanup(t.cleanup);root=p/'downloads';root.mkdir()
  row={str(root):[{'id':'31','dev':'8:2','root':'/volume/Downloads','options':['ro'],'fs':'ext4','source':'/dev/sdb2'}]}
  st=root.stat()
  f=lambda _:types.SimpleNamespace(f_flag=os.ST_RDONLY,f_fsid=123)
  result=scope.inspect_mount(root,row,statvfs_fn=f)
  self.assertEqual(result['inode'],st.st_ino);self.assertEqual(result['fsid'],123)
  row[str(root)][0]['options']=['rw']
  with self.assertRaises(ValueError):scope.inspect_mount(root,row,statvfs_fn=f)
  row[str(root)][0]['options']=['ro'];row[str(root)][0]['root']='/'
  with self.assertRaises(ValueError):scope.inspect_mount(root,row,statvfs_fn=f)
  row[str(root)][0]['root']='/volume/AppData/private'
  with self.assertRaises(ValueError):scope.inspect_mount(root,row,statvfs_fn=f)
 def test_scope_alias_and_missing_required(self):
  pins={'downloads':pin('downloads',1),'incoming':pin('incoming',2)}
  self.assertEqual(scope.validate_set(pins),pins)
  with self.assertRaises(ValueError):scope.validate_set({'downloads':pins['downloads']})
  b=dict(pins['incoming'],inode=pins['downloads']['inode'])
  with self.assertRaises(ValueError):scope.validate_set({'downloads':pins['downloads'],'incoming':b})
  b=dict(pins['incoming'],source_root='/volume/downloads/nested')
  with self.assertRaises(ValueError):scope.validate_set({'downloads':pins['downloads'],'incoming':b})
 def test_docker_source_proof_readonly_and_freshness(self):
  pins={k:pin(k,i) for i,k in enumerate(('downloads','incoming'))};n=int(time.time())
  self.assertEqual(scope.attach_proof(pins,proof(pins,n),n),pins)
  with self.assertRaises(ValueError):scope.attach_proof(pins,proof(pins,n-60),n)
  p=proof(pins,n);p['mounts']['downloads']['rw']=True
  with self.assertRaises(ValueError):scope.attach_proof(pins,p,n)
  p=proof(pins,n);p['mounts']['downloads']['source']='/DATA/AppData/example'
  with self.assertRaises(ValueError):scope.attach_proof(pins,p,n)
  p=proof(pins,n);p['mounts']['downloads']['source']='/DATA'
  with self.assertRaises(ValueError):scope.attach_proof(pins,p,n)
 def test_reboot_device_number_can_change_but_not_filesystem_or_source(self):
  a={k:pin(k,i) for i,k in enumerate(('downloads','incoming'))};b={k:dict(v,device=[9,1],source='/dev/new') for k,v in a.items()}
  self.assertTrue(scope.compare(a,b))
  b['downloads']['fsid']=654321
  with self.assertRaises(ValueError):scope.compare(a,b)
  b={k:dict(v) for k,v in a.items()};b['downloads']['host_source']='/media/other/downloads'
  with self.assertRaises(ValueError):scope.compare(a,b)
 def test_native_entry_restart_preserves_pins_and_rejects_drift(self):
  t,p=temp();self.addCleanup(t.cleanup)
  for n in ('cfg','data','root','placeholder'):(p/n).mkdir()
  for n in ('downloads','incoming'):(p/'root'/n).mkdir()
  ready=p/'ready.json';ready.write_text('{}');scanner=p/'clamd.conf';scanner.write_text('TCPAddr 127.0.0.1')
  pins={k:pin(k,i) for i,k in enumerate(('downloads','incoming'))}
  for k in pins:pins[k]['inode']=(p/'root'/k).stat().st_ino
  proof_file=p/'proof.json';proof_file.write_text(json.dumps(proof(pins,int(time.time()))))
  with patch.object(entry,'discover',return_value=pins),patch.dict(os.environ,{},clear=False):
   entry.prepare(p/'cfg',p/'data',ready,str(p/'root'),str(p/'placeholder'),proof_file,scanner,0)
   stored=sha(p/'cfg/native-pins.json');approved=sha(p/'data/config.json')
   entry.prepare(p/'cfg',p/'data',ready,str(p/'root'),str(p/'placeholder'),proof_file,scanner,0)
   self.assertEqual(sha(p/'cfg/native-pins.json'),stored);self.assertEqual(sha(p/'data/config.json'),approved)
   changed=proof(pins,int(time.time()));changed['mounts']['incoming']['source']='/media/other/incoming';proof_file.write_text(json.dumps(changed))
   with self.assertRaises(ValueError):entry.prepare(p/'cfg',p/'data',ready,str(p/'root'),str(p/'placeholder'),proof_file,scanner,0)
class ScheduleCollectorTests(unittest.TestCase):
 def test_native_scheduler_policy_and_timezone(self):
  now=dt.datetime(2026,12,29,15,20,tzinfo=dt.timezone.utc)
  calls=[];policy={'folders':['downloads','incoming','documents'],'fast_minutes':30,'night_time':'01:15','weekly_day':6,'weekly_time':'03:15','timezone':'Australia/Sydney'}
  profiles={'fast':[{'slug':'downloads'},{'slug':'incoming'}],'night':[{'slug':'construction'},{'slug':'documents'}]}
  def client(path,uri,key,method='GET',data=None,action=None):
   calls.append((uri,method,data))
   if uri=='/internal/policy':return 200,json.dumps({'policy':policy}).encode()
   if uri=='/health':return 200,b'{"ok":true,"clamav":"PONG"}'
   if uri=='/api/status':return 200,b'{"active":null}'
   if uri=='/':return 200,b'<meta name="dashboard-action-token" content="'+b'A'*43+b'">'
   if uri=='/api/scans':return 202,b'{}'
   raise AssertionError(uri)
  self.assertEqual(scheduler.tick('/s/socket','k',profiles,now,ZoneInfo('UTC'),client),'Submitted night')
  self.assertEqual(calls[-1][2]['slot'],'202612291415') # 01:15 next day Sydney = 14:15 UTC
  self.assertEqual(calls[-1][2]['schedule'],'night')
 def test_native_scheduler_waits_for_owner_and_unhealthy_mount(self):
  calls=[]
  def client(p,u,k,*a):calls.append(u);return 200,b'{"policy":null}'
  self.assertEqual(scheduler.tick('sock','k',{},dt.datetime.now(dt.timezone.utc),ZoneInfo('UTC'),client),'Owner verification pending')
  self.assertEqual(calls,['/internal/policy'])
  def client2(p,u,k,*a):return 200,b'{"policy":{"folders":["downloads"]}}' if u=='/internal/policy' else b'{"ok":false}'
  with self.assertRaises(RuntimeError):scheduler.tick('sock','k',{},dt.datetime.now(dt.timezone.utc),ZoneInfo('UTC'),client2)
 def test_collector_allowlist_own_project_never_reads_bootstrap_log(self):
  me='a'*12;dash='b'*64;gateway='c'*64;boot='d'*64;other='e'*64
  labels=lambda s,p='fixture':{'com.docker.compose.service':s,'com.docker.compose.project':p}
  running=[{'Id':dash,'Labels':labels('dashboard')},{'Id':gateway,'Labels':labels('gateway')},{'Id':boot,'Labels':labels('bootstrap')},{'Id':other,'Labels':labels('dashboard','other')}]
  def j(path):
   if path=='/containers/'+me+'/json':return {'Config':{'Labels':labels('docker-collector')}}
   if path=='/version':return {'ApiVersion':'1.47'}
   if path=='/v1.47/containers/json':return running
   if path=='/v1.47/containers/'+dash+'/json':return {'Id':dash,'Mounts':[{'Source':'/media/fixture/downloads','Destination':'/scheduled-scan/downloads','Type':'bind','RW':False},{'Source':'/private/keys','Destination':'/app-config','Type':'bind','RW':True}]}
   raise AssertionError(path)
  paths=[]
  def raw(path,limit):
   paths.append(path);return b'ZIMASHIELD_AUTH_FAILURE\n'
  out=collector.sample(123456,j,raw,me,lambda:[{'name':'fixture','priority':'Info'}])
  self.assertEqual(out['auth_counts'],{'dashboard':1,'gateway':1})
  self.assertTrue(all(dash in p or gateway in p for p in paths));self.assertFalse(any(boot in p or other in p for p in paths))
  self.assertEqual(out['scope_mounts'],{'downloads':{'source':'/media/fixture/downloads','type':'bind','rw':False}})
  for path in ('/containers/create','/containers/'+dash+'/exec','/containers/'+dash+'/logs?tail=500','/images/json','/containers/'+dash+'/json?anything=1'):
   with self.assertRaises(ValueError):collector.get_bytes(path)
 def test_stale_collector_is_not_healthy(self):
  t,p=temp();self.addCleanup(t.cleanup);f=p/'snap';f.write_text(json.dumps({'ok':True,'ts':100,'items':[],'auth_counts':{}}))
  self.assertTrue(native_monitor.load_snapshot(f,130)['ok'])
  with self.assertRaises(ValueError):native_monitor.load_snapshot(f,146)
 def test_private_ntfy_acl_probe_and_failclosed_marker(self):
  t,p=temp();self.addCleanup(t.cleanup)
  c=p/'monitor.json';c.write_text('{}');token=p/'token';token.write_text('tk_'+'a'*29);enrol=p/'phone';enrol.write_text(json.dumps({'username':'subscriber','topic':'zimashield-alerts','password':'synthetic fixture'}));marker=p/'verified'
  incidents=types.SimpleNamespace(TOKEN=re.compile(r'tk_[A-Za-z0-9_-]{29}'),EXPECTED='https://192.168.55.10:8099/zimashield-alerts')
  native_monitor.update_phone(incidents,c,token,enrol,marker,lambda *a:True)
  self.assertTrue(json.loads(marker.read_text())['acl_verified']);self.assertEqual(json.loads(c.read_text())['token'],'tk_'+'a'*29)
  native_monitor.update_phone(incidents,c,token,enrol,marker,lambda *a:False)
  self.assertFalse(marker.exists());self.assertNotIn('token',json.loads(c.read_text()))
class ComposeMigrationTests(unittest.TestCase):
 def test_native_compose_security_shape(self):
  cfg=composegen.build();services=cfg['services'];self.assertEqual(set(services),{'bootstrap','scanner','dashboard','gateway','ntfy-init','ntfy','scheduler','docker-collector','monitor'})
  self.assertEqual(cfg['x-casaos']['main'],'gateway');self.assertEqual(cfg['x-casaos']['scheme'],'https')
  self.assertEqual({s for s,v in services.items() if v['network_mode']=='host'},{'bootstrap','gateway'})
  self.assertTrue(all(not v.get('ports') and not v.get('privileged') and v['read_only'] for v in services.values()))
  self.assertEqual({s for s,v in services.items() if any(m['source']=='/var/run/docker.sock' for m in v['volumes'])},{'docker-collector'})
  self.assertEqual(services['docker-collector']['network_mode'],'none')
  self.assertEqual(services['scanner']['healthcheck']['test'],['CMD-SHELL','test "$$(echo PING | nc -w 3 127.0.0.1 3310)" = PONG'])
  self.assertEqual(services['scanner']['healthcheck']['timeout'],'5s')
  self.assertTrue(all(m['read_only'] for m in services['dashboard']['volumes'] if m['target'].startswith('/scheduled-scan/')))
  self.assertTrue(all(v['restart']=='unless-stopped' for s,v in services.items() if s not in ('bootstrap','ntfy-init')))
  self.assertNotIn('/native/ca-private',[m['target'] for m in services['dashboard']['volumes']])
  self.assertNotIn('/ntfy-token',[m['target'] for m in services['dashboard']['volumes']])
  self.assertNotIn('/monitor-state',[m['target'] for m in services['gateway']['volumes']])
  self.assertIn('${AppID:?',composegen.BASE)
  for n in ('gateway','ntfy-init','ntfy','scanner'):
   command=' '.join(services[n]['entrypoint']);self.assertNotRegex(command,r'(?<!\$)\$i\b')
 def test_native_snapshot_migration_preserves_state_and_independent_ntfy(self):
  legacy=os.getenv('ZIMASHIELD_LEGACY_PACKAGE')
  if not legacy:self.skipTest('Verified legacy artifact path needed')
  t,p=temp();self.addCleanup(t.cleanup);src=p/'legacy';roots={k:p/'fixtures'/k for k in ('downloads','incoming','documents','media')}
  for d in roots.values():d.mkdir(parents=True)
  code='from configure import setup;from pathlib import Path;import ipaddress,json,sys;setup(Path(sys.argv[1]),{k:Path(v) for k,v in json.loads(sys.argv[2]).items()},ipaddress.IPv4Address("192.168.55.10"),ipaddress.IPv4Network("192.168.55.0/24"),"Australia/Sydney","zimashield-fixture",True,"zimashield:0.6.0-review")'
  subprocess.run([sys.executable,'-c',code,str(src),json.dumps({k:str(v) for k,v in roots.items()})],cwd=legacy,check=True,capture_output=True)
  # Quiesced synthetic history and quarantine; source scope already excludes Construction.
  (src/'data/quarantine').mkdir();(src/'data/quarantine/item').write_bytes(b'harmless archived fixture')
  with sqlite3.connect(src/'data/clamav-dashboard.db') as c:c.executescript('CREATE TABLE scans(id INTEGER PRIMARY KEY,status TEXT); INSERT INTO scans VALUES(391,"cancelled"); CREATE TABLE quarantine(id INTEGER PRIMARY KEY); INSERT INTO quarantine VALUES(1);')
  oldcfg=json.loads((src/'config/monitor.json').read_text());oldcfg.update(ntfy='https://192.168.55.10:8099/zimashield-alerts',token='tk_'+'a'*29);(src/'config/monitor.json').write_text(json.dumps(oldcfg))
  (src/'ntfy-db/auth.db').write_bytes(b'synthetic protected independent ntfy database')
  phone=p/'phone.json';phone.write_text(json.dumps({'username':'subscriber','password':'fixture-only','topic':'zimashield-alerts','url':oldcfg['ntfy']}));phone.chmod(0o600)
  before=migration.files(src)
  with self.assertRaises(ValueError):migration.stage(src,p/'no-phone')
  dst=p/'native-stage';r=migration.stage(src,dst,phone)
  self.assertEqual(r['history_counts'],{'scans':1,'quarantine':1});self.assertTrue(r['history_sha256_equal']);self.assertTrue(r['existing_ntfy_preserved']);self.assertNotIn('construction',r['recorded_roots'])
  self.assertEqual(before,migration.files(src))
  for n in ('data/clamav-dashboard.db','data/quarantine/item','ntfy-db/auth.db'):self.assertEqual(sha(src/n),sha(dst/n))
  self.assertEqual(sha(src/'tls/server.key'),sha(dst/'gateway/server.key'));self.assertEqual((dst/'ntfy-token/publisher.token').read_text(),oldcfg['token'])
  self.assertEqual(json.loads((dst/'app-config/account-bootstrap.json').read_text())['timezone'],'Australia/Sydney')
if __name__=='__main__':unittest.main()
