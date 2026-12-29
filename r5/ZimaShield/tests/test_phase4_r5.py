import hashlib,json,os,tempfile,time,unittest
from pathlib import Path
from unittest.mock import patch
from ssh_feed import verified_status
from recovery_evidence import sealed,verified_restore_config,DBS,SCOPE
from account import storage_labels
import host_evidence
import monitor
class Phase4R5(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.p=Path(self.tmp.name);self.now=int(time.time())
  self.key=self.p/'key';self.key.write_text('a'*64)
 def write(self,name,val):
  p=self.p/name;p.write_text(json.dumps(val));p.chmod(0o600);return p
 def ssh(self,**kw):
  v={'schema':2,'source':'host-network-ssh-v2','ts':self.now,'window_start':self.now-300,'window_end':self.now,'state':'inactive','network_listener':False,'service_state':'disabled','failures':None,'complete':True};v.update(kw);return self.write('ssh.json',v)
 def report(self):
  return {'schema':1,'verified_at':self.now,'sample_sha256':'e'*64,'scope':SCOPE,'databases':{d:{'integrity':'ok','sha256':'f'*64,'table_counts':{'fixture':1}} for d in DBS}}
 def test_disabled_not_zero(self):self.assertEqual(verified_status(self.ssh(),self.now),'inactive')
 def test_active_failures_preserved(self):self.assertEqual(verified_status(self.ssh(state='active',network_listener=True,service_state='listening',failures=7),self.now),7)
 def test_stale_enabled_unknown_never_inactive(self):
  for kw in ({'ts':self.now-46},{'complete':False},{'state':'unavailable'},{'network_listener':True},{'service_state':'enabled'},{'failures':0}):
   with self.assertRaises(ValueError):verified_status(self.ssh(**kw),self.now)
 def test_restore_bare_timestamp_never_enough(self):
  self.assertFalse(verified_restore_config({'restore_verified_at':self.now},self.p/'absent',self.key,self.now)['restore_evidence_validated'])
 def test_restore_valid_signed_receipt(self):
  r=sealed(self.report(),b'a'*64)
  self.assertTrue(verified_restore_config({},self.write('restore.json',r),self.key,self.now)['restore_evidence_validated'])
 def test_restore_tamper_wrong_key_stale_missing_database(self):
  for mode in ('tamper','key','stale','missing'):
   report=self.report()
   if mode=='stale':report['verified_at']=self.now-31*86400
   r=sealed(report,b'b'*64 if mode=='key' else b'a'*64)
   if mode=='tamper':r['report']['sample_sha256']='c'*64
   if mode=='missing':r['report']['databases'].pop(next(iter(DBS)))
   self.assertFalse(verified_restore_config({},self.write('restore.json',r),self.key,self.now)['restore_evidence_validated'])
 def test_user_selected_labels_and_generic_fallback(self):
  p=self.write('pins.json',{'downloads':{'host_source':'/media/Shared/Client A'},'incoming':{'host_source':'/media/Shared/Incoming Mail'},'construction':{'host_source':'/media/Shared/Projects'}})
  self.assertEqual(storage_labels(['downloads','incoming','construction'],p)['construction'],'Projects')
  self.assertEqual(storage_labels(['construction'])['construction'],'Nightly folder 1')
  self.assertEqual(storage_labels(['construction'],p)['construction'],'Nightly folder 1')
 def test_duplicate_display_names_disambiguated(self):
  p=self.write('pins.json',{'downloads':{'host_source':'/media/A/Same'},'incoming':{'host_source':'/media/B/Same'}})
  self.assertNotEqual(*storage_labels(['downloads','incoming'],p).values())
 def test_host_probe_verified_inactive_and_ambiguous(self):
  def fake(*args):
   if args[:3]==('systemctl','show','sshd.service'):return 'LoadState=loaded\nActiveState=inactive\nUnitFileState=disabled\n'
   if args[0]=='ss':return 'LISTEN 0 20 127.0.0.1:8099 0.0.0.0:* users:(("nginx",pid=1,fd=5))\n'
   if args[1]=='list-units':return 'sshd-unix-local.socket loaded active listening local\n'
   if args[:3]==('systemctl','show','sshd-unix-local.socket'):return '/run/ssh-local.sock (Stream)\n'
   raise AssertionError(args)
  with patch('host_evidence.run',side_effect=fake):self.assertEqual(host_evidence.system_state(),'inactive')
  def ambiguous(*args):
   if args[:3]==('systemctl','show','sshd.service'):return 'LoadState=loaded\nActiveState=inactive\nUnitFileState=enabled\n'
   return fake(*args)
  with patch('host_evidence.run',side_effect=ambiguous):self.assertEqual(host_evidence.system_state(),'unavailable')
 def test_sample_no_duplicate_ssh_warning_and_real_incident(self):
  feed=self.write('counters.json',{'ts':self.now,'detections':0,'detection_id':0,'gap':False,'burst':False,'errors':0,'pending':0})
  with patch('monitor.inventory.collect',return_value=[]),patch('monitor.inventory.update',return_value={'items':[],'alerts':[]}),patch('monitor.journal',side_effect=ValueError):
   _,state=monitor.sample({}, {'restore_verified_at':self.now},feed,self.now)
   self.assertFalse(any('SSH' in w for w in state['warnings']));self.assertTrue(any('restore' in w for w in state['warnings']))
  with patch('monitor.inventory.collect',return_value=[]),patch('monitor.inventory.update',return_value={'items':[],'alerts':[]}),patch('monitor.journal',return_value='inactive'):
   _,state=monitor.sample({}, {},feed,self.now)
   self.assertTrue(any(c[0]=='SSH monitoring' and c[1]=='Inactive' for c in state['checks']))
  with patch('monitor.inventory.collect',return_value=[]),patch('monitor.inventory.update',return_value={'items':[],'alerts':[]}),patch('monitor.journal',return_value=2):
   _,state=monitor.sample({}, {},feed,self.now)
   self.assertIn('SSH authentication failures in the last five minutes',state['warnings'])
