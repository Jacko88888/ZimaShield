"""Quiesced fixture migration and actual source staging; never relies on a live Cube."""
import hashlib,ipaddress,json,os,sqlite3,sys,tempfile,unittest,subprocess
from pathlib import Path
from configure import setup
from upgrade import stage,gateway_upgrade
from account import Store,legacy_matches
ROOT=Path(__file__).resolve().parents[1]
def digest(p):return hashlib.sha256(p.read_bytes()).hexdigest()
class UpgradeTests(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.root=Path(self.tmp.name)
  self.roots={k:self.root/'fixtures'/k for k in ('downloads','incoming','documents','gallery','media','photos')}
  for p in self.roots.values():p.mkdir(parents=True)
 def fresh(self,name='state'):
  state=self.root/name;setup(state,self.roots,ipaddress.IPv4Address('127.0.0.1'),ipaddress.IPv4Network('127.0.0.1/32'),'UTC','zimashield-test',True,'zimashield:0.7.0-review')
  return state
 def test_fresh_prepares_only_owner_hash_no_default_password(self):
  s=self.fresh();boot=json.loads((s/'config/account-bootstrap.json').read_text());claim=(s/'config/owner-setup-code.txt').read_text().strip()
  self.assertEqual(boot['claim_sha256'],hashlib.sha256(claim.encode()).hexdigest())
  self.assertFalse((s/'tls/dashboard.htpasswd').exists())
  self.assertFalse((s/'tls/test-password').exists());self.assertEqual((s/'config/owner-setup-code.txt').stat().st_mode&0o777,0o600)
  cfg=json.loads((s/'compose.json').read_text())
  self.assertEqual(cfg['services']['gateway']['network_mode'],'none')
  self.assertFalse(any(x.get('ports') for x in cfg['services'].values()))
  self.assertFalse(any('/var/run/docker.sock' in str(x) for x in cfg['services'].values()))
  gateway=(s/'config/gateway.conf').read_text()
  self.assertNotIn('auth_basic "ZimaShield"',gateway)
  self.assertIn('auth_request /__session',gateway);self.assertIn('proxy_set_header X-ZimaShield-Internal "";',gateway);self.assertIn('proxy_set_header X-ClamAV-Schedule "";',gateway)
  self.assertIn('proxy_set_header Authorization $http_authorization;',gateway)
  # Actual generated certificate chain and IP SAN verification.
  subprocess.run(['openssl','verify','-CAfile',str(s/'tls/ca.crt'),'-verify_ip','127.0.0.1',str(s/'tls/server.crt')],check=True,capture_output=True)
 def test_quiesced_snapshot_stage_preserves_history_quarantine_phone(self):
  # Build a v0.6 shape from the original source generated installer, when provided.
  original=os.environ.get('ZIMASHIELD_LEGACY_PACKAGE')
  if not original:self.skipTest('Original v0.6 review package path not provided')
  src=self.root/'legacy'
  code='from configure import setup;from pathlib import Path;import ipaddress,json,sys;state=Path(sys.argv[1]);roots={k:Path(v) for k,v in json.loads(sys.argv[2]).items()};setup(state,roots,ipaddress.IPv4Address("127.0.0.1"),ipaddress.IPv4Network("127.0.0.1/32"),"UTC","zimashield-test",True,"zimashield:0.6.0-review")'
  subprocess.run([sys.executable,'-c',code,str(src),json.dumps({k:str(v) for k,v in self.roots.items()})],cwd=original,check=True,capture_output=True)
  # Synthetic short legacy password and separate fixed private ntfy fixture.
  legacy=subprocess.check_output(['openssl','passwd','-6','-salt','syntheticsalt','-stdin'],input=b'oldpass8\n').decode().strip()
  (src/'tls/dashboard.htpasswd').write_text('operator:'+legacy+'\n')
  m=json.loads((src/'config/monitor.json').read_text());m.update(ntfy='https://127.0.0.1:8099/zimashield-alerts',token='tk_synthetic_test_only');(src/'config/monitor.json').write_text(json.dumps(m))
  (src/'ntfy-db/auth.db').write_bytes(b'Synthetic ntfy separate credential store')
  q=src/'data/quarantine';q.mkdir();(q/'synthetic.quarantine').write_bytes(b'fixture only')
  with sqlite3.connect(src/'data/clamav-dashboard.db') as c:
   c.executescript('CREATE TABLE scans(id INTEGER PRIMARY KEY,status TEXT); INSERT INTO scans VALUES(391,"cancelled"); CREATE TABLE quarantine(id INTEGER PRIMARY KEY); INSERT INTO quarantine VALUES(1);')
  orig={f.relative_to(src).as_posix():digest(f) for f in src.rglob('*') if f.is_file()}
  dst=self.root/'staged';receipt=stage(src,dst)
  self.assertTrue(receipt['history_sha256_equal']);self.assertEqual(receipt['history_counts'],{'scans':1,'quarantine':1})
  for rel in ('data/clamav-dashboard.db','data/quarantine/synthetic.quarantine','ntfy-db/auth.db','tls/ca.crt','tls/server.key','config/profiles.json','config/scopes.json'):
   self.assertEqual(digest(dst/rel),orig[rel],rel)
  self.assertEqual({f.relative_to(src).as_posix():digest(f) for f in src.rglob('*') if f.is_file()},orig)
  self.assertEqual(json.loads((dst/'config/monitor.json').read_text())['token'],m['token'])
  b=json.loads((dst/'config/account-bootstrap.json').read_text());self.assertTrue(legacy_matches('oldpass8',b['legacy_hash']));self.assertTrue(b['phone_preconfigured'])
  a=Store(dst/'data/account.sqlite3',dst/'config/account-bootstrap.json',dst/'config/profiles.json',dst/'config/schedule.key')
  self.assertNotIn('construction',a.policy()['folders']);self.assertTrue(a.policy()['phone_requested'])
  s,r,e=a.create('','operator','oldpass8','fixture-owner','new test password','new test password',a.defaults())
  self.assertIsNone(e);self.assertTrue(s and r);self.assertEqual(digest(dst/'data/clamav-dashboard.db'),orig['data/clamav-dashboard.db'])
 def test_unsupported_gateway_fails_closed(self):
  with self.assertRaises(ValueError):gateway_upgrade('unrecognised gateway')
if __name__=='__main__':unittest.main()
