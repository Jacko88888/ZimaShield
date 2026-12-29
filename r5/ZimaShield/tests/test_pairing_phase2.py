import hashlib,json,os,tempfile,time,unittest
from pathlib import Path
from account import Store,token,digest
from native import lab_compose
class PairingTests(unittest.TestCase):
 def test_expired_pairing_fails_and_legacy_unchanged(self):
  with tempfile.TemporaryDirectory() as t:
   p=Path(t);code=token();cfg=p/'bootstrap.json';cfg.write_text(json.dumps({'mode':'fresh','claim_sha256':digest(code),'claim_expires_at':100}));cfg.chmod(0o600)
   s=Store(p/'account.sqlite3',cfg,p/'profiles',p/'key',clock=lambda:100)
   self.assertFalse(s.verify_bootstrap(code,'','')[0]);self.assertIsNone(s.owner())
   with self.assertRaises(ValueError):s.create(code,'','', 'testowner','synthetic password','synthetic password',{})
   s.clock=lambda:99;self.assertTrue(s.verify_bootstrap(code,'','')[0])
 def test_lab_definition(self):
  d=lab_compose.make('192.168.55.10','192.168.55.0/24','10.250.250.192/28','/media/fixture/lab','/media/fixture/state','a'*64)
  self.assertEqual(d['name'],'zimashield-v07-lab')
  self.assertEqual(d['services']['bootstrap']['environment']['ZIMASHIELD_TUNNEL_IP'],'')
  self.assertTrue(all(v.get('pull_policy')=='never' and not v.get('ports') and v['read_only'] for v in d['services'].values()))
  self.assertEqual(d['services']['scanner']['networks'],['lab-egress'])
  mounts=[m for m in d['services']['dashboard']['volumes'] if m['target'].startswith('/scheduled-scan/')]
  self.assertEqual(len(mounts),7)
  self.assertTrue(all(m['source'].startswith('/media/fixture/lab/') and m['read_only'] and not m['bind']['create_host_path'] for m in mounts))
  self.assertEqual(d['services']['docker-collector']['environment'],{'ZIMASHIELD_LAB_PROJECT_ONLY':'1'})
