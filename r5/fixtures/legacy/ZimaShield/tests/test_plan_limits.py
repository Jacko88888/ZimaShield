import contextlib,os,sqlite3,tempfile,threading,time,unittest
from pathlib import Path
from types import SimpleNamespace
import scan_plan

class PlanTests(unittest.TestCase):
 def setUp(self):
    self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup); self.root=Path(self.tmp.name); self.cache=self.root/'cache'; self.cache.mkdir(mode=0o700)
    self.a=self.root/'clean.txt'; self.b=self.root/'positive.txt';self.big=self.root/'oversize.txt';
    self.a.write_bytes(b'clean');self.b.write_bytes(b'found');self.big.write_bytes(b'x'*40)
    self.calls=[];self.scan_id=0;self.epoch='generation-one';self.hook=None
 def run_case(self,paths=None,epoch=None,cancel=False,workers=2):
    self.scan_id+=1
    j=SimpleNamespace(root_key='sched-fixture-slot',scan_id=self.scan_id,cancel_event=threading.Event(),current_file='',files_scanned=0,bytes_scanned=0,skipped=0,errors=0,infected=0,detections=[],error_details=[],skipped_details=[])
    if cancel:j.cancel_event.set()
    def stream(p,f,size):
        self.calls.append(p); data=f.read()
        if self.hook:self.hook(p)
        return {b'found':'stream: Fixture.Benign FOUND',b'limited':'stream: Heuristics.Limits.Exceeded.MaxFileSize FOUND',b'error':'stream: ERROR'}.get(data,'stream: OK')
    @contextlib.contextmanager
    def op(job,p,size):
        with p.open('rb') as fp:yield fp
    def limited(out,item):out.append(item)
    backend=SimpleNamespace(scan_stream=stream,_scheduled_open=op,record_limited=limited,MAX_STREAM_BYTES=32,_zs_ledger=SimpleNamespace(observe=lambda job,item,fn:fn(job.skipped_details,item)))
    paths=paths if paths is not None else [self.a,self.b,self.big]
    scan_plan.scheduled(backend,j,[(p,p.stat().st_size) for p in paths],workers,self.cache,epoch or (lambda:self.epoch));return j
 def test_restart_reuse_detection_and_exclusions(self):
    a=self.run_case(); self.assertEqual((a.status,a.infected,a.skipped,a.scan_plan['cache_hits']),('infected',1,1,0)); self.assertEqual(a.skipped_details[0]['reason'],'Exceeds stream limit'); self.calls.clear()
    b=self.run_case(); self.assertEqual((b.infected,b.files_scanned,b.scan_plan['cache_hits'],self.calls),(1,3,1,[self.b]));self.assertEqual(b.detections[0]['signature'],'Fixture.Benign')
    with sqlite3.connect(self.cache/'checks.sqlite3') as c:self.assertEqual(c.execute('SELECT COUNT(*) FROM scan_receipts').fetchone()[0],2)
 def test_same_size_same_mtime_edit_and_replacement(self):
    self.run_case([self.a]);self.calls.clear();before=self.a.stat();self.a.write_bytes(b'found');os.utime(self.a,ns=(before.st_atime_ns,before.st_mtime_ns))
    self.assertEqual(self.run_case([self.a]).infected,1);self.assertEqual(self.calls,[self.a]);self.calls.clear()
    temp=self.root/'replacement';temp.write_bytes(b'clean');temp.replace(self.a);self.assertEqual(self.run_case([self.a]).scan_plan['cache_hits'],0)
 def test_signature_update_unverified_and_midrun(self):
    self.run_case([self.a]); self.epoch='two';self.assertEqual(self.run_case([self.a]).scan_plan['cache_hits'],0);self.calls.clear()
    z=iter(['two','three']);j=self.run_case([self.a],lambda:next(z)); self.assertEqual((j.status,j.scan_plan['epoch_changes'],self.calls),('failed',1,[self.a]));self.calls.clear()
    j=self.run_case([self.a],lambda:None);self.assertEqual((j.scan_plan['mode'],self.calls),('full',[self.a]))
 def test_periodic_full_failures_and_cancel(self):
    self.run_case([self.a]);self.calls.clear()
    with sqlite3.connect(self.cache/'checks.sqlite3') as c:c.execute('UPDATE sweep SET completed=?',(int(time.time())-scan_plan.WEEK-1,))
    self.assertEqual(self.run_case([self.a]).scan_plan['mode'],'full');self.assertEqual(self.calls,[self.a]); self.calls.clear()
    self.assertEqual(self.run_case([self.a],cancel=True).status,'cancelled');self.assertFalse(self.calls)
    self.a.write_bytes(b'error');self.assertEqual(self.run_case([self.a]).status,'failed');self.assertEqual(self.run_case([self.a]).status,'failed');self.assertEqual(self.calls,[self.a,self.a])
 def test_changed_during_stream_never_clean(self):
    def modify(p):p.write_bytes(b'found')
    self.hook=modify; self.assertEqual(self.run_case([self.a]).status,'failed');self.hook=None;self.assertEqual(self.run_case([self.a]).infected,1)
 def test_worker_counts_and_bounded_submissions(self):
    for n in (1,2,4):
        current=high=0;lock=threading.Lock();gate=threading.Barrier(n)
        def f(i):
            nonlocal current,high
            with lock:current+=1;high=max(current,high)
            gate.wait(timeout=3)
            with lock:current-=1
            return i*i
        self.assertEqual(sorted(r for _,r in scan_plan.bounded(range(n*2),n,f,lambda:False)),[i*i for i in range(n*2)])
        self.assertEqual(high,n)
 def test_incomplete_archive_not_clean_cached_or_infected(self):
  self.a.write_bytes(b'limited')
  r=self.run_case(paths=[self.a])
  self.assertEqual((r.infected,r.skipped,r.errors),(0,1,0))
  self.assertEqual(r.skipped_details[0]['reason'],'Exceeds scanner inspection limit')
  self.calls.clear()
  r=self.run_case(paths=[self.a])
  self.assertEqual(r.scan_plan['cache_hits'],0)
  self.assertEqual(len(self.calls),1)
if __name__=='__main__':unittest.main(verbosity=2)
