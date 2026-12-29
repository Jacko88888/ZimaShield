import json,os,tempfile,unittest,time
from pathlib import Path
from unittest.mock import patch
from ssh_feed import verified_count
class SSHFeed(unittest.TestCase):
 def setUp(self):
  self.t=tempfile.TemporaryDirectory();self.addCleanup(self.t.cleanup);self.p=Path(self.t.name)/'status.json';self.now=int(time.time());self.v={'schema':1,'source':'host-sshd-journal','ts':self.now,'window_start':self.now-300,'window_end':self.now,'failures':0,'complete':True}
 def check(self):
  self.p.write_text(json.dumps(self.v));self.p.chmod(0o644)
  # Non-root cloud fixture cannot own a root file; actual container runs UID0.
  if os.geteuid()==0:return verified_count(self.p,self.now)
  real=os.fstat
  from types import SimpleNamespace
  def owned(fd):
   st=real(fd);return SimpleNamespace(st_uid=0,st_mode=st.st_mode,st_nlink=st.st_nlink,st_size=st.st_size)
  with patch('ssh_feed.os.fstat',owned):return verified_count(self.p,self.now)
 def test_zero_requires_observed_complete_window(self):
  self.assertEqual(self.check(),0);self.v['failures']=3;self.assertEqual(self.check(),3);self.v['complete']=False
  with self.assertRaises(ValueError):self.check()
 def test_stale_future_malformed_not_recovery(self):
  for key,value in [('ts',self.now-46),('ts',self.now+1),('failures',True),('source','other'),('window_start',self.now-120)]:
   old=self.v[key];self.v[key]=value
   with self.assertRaises(ValueError):self.check()
   self.v[key]=old
 def test_reject_link(self):
  target=self.p.with_name('real');target.write_text(json.dumps(self.v));self.p.symlink_to(target)
  with self.assertRaises(OSError):verified_count(self.p,self.now)
