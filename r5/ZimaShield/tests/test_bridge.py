import unittest,tempfile,threading,socket,json,types,time
from pathlib import Path
from bridge import Bridge
from wire import instrument,build
from test_worker_integration import FixtureGetRouter
class Worker(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.p=p=Path(tmp.name)
        for f in ['downloads','incoming']:(p/f).mkdir()
        self.b=b=types.SimpleNamespace(app=FixtureGetRouter(),job_lock=threading.Lock(),active_job=None,DB_PATH=p/'data.db')
        self.reads=[]
        def connect():
            a,y=socket.socketpair()
            self.addCleanup(y.close)
            y.sendall(b'stream: Test.Simulated FOUND\0')
            self.reads.append(y)
            return a
        self.w=Bridge(b,{k:str(p/k) for k in ('downloads','incoming')},lambda n:n.endswith('.tmp'),200,p/'counts',connect)
        self.addCleanup(self.w.close)
        self.w.worker.ready=lambda:True  # Existing stream-only protocol fixture
    def tick(self,job=None):
        self.w.next_slice=0;self.w.next_feed=0;self.w.slice(job)
    def test_job(self):
        (self.p/'incoming'/'first').write_bytes(b'123')
        self.b.active_job=job=object()
        self.tick();self.assertFalse(self.reads)
        self.tick(object());self.assertFalse(self.reads)
        self.tick(job)
        self.assertFalse(self.reads)
        for key in self.w.worker.watch.pending:self.w.worker.watch.pending[key]-=4
        self.tick(job)
        self.assertEqual(len(self.reads),1)
        self.assertEqual(json.loads((self.p/'counts').read_bytes())['detection_id'],1)
        self.assertEqual(self.w.log.summary(),(1,0))
        self.assertNotIn('first',(self.p/'counts').read_text())
    def test_directory_gap(self):
        self.tick()
        d=self.p/'downloads'/'new';d.mkdir();(d/'safe').write_bytes(b'example')
        (d/'skip.tmp').write_bytes(b'x')
        self.tick()
        self.assertEqual(len(self.reads),1)
        self.assertEqual(self.w.log.recent()[0]['file'],'new/safe')
    def test_replacement(self):
        self.tick()
        d=self.p/'incoming';d.rename(self.p/'other');d.mkdir()
        (d/'secret').write_bytes(b'new')
        self.tick()
        self.assertTrue(json.loads((self.p/'counts').read_bytes())['gap'])
        self.assertFalse(self.reads)
    def test_entry_barrier(self):
        done=threading.Event()
        with self.w.gate:
            t=threading.Thread(target=lambda:(self.w.enter(),done.set()));t.start()
            self.assertFalse(done.wait(.03))
        t.join(2);self.assertTrue(done.is_set())
    def test_reject_wrong_source(self):
        path=self.p/'app.py';path.write_text('pass')
        with self.assertRaises(ValueError):build(path,self.p/'staged')
        self.assertFalse((self.p/'staged').exists())
    def test_source(self):
        src=b'def is_excluded_name(n):pass\ndef save_job(job):pass\ndef run_scan(job):\n    job.files_scanned+=1\n    save_job(job)\n'
        new=instrument(src)
        self.assertEqual(new.count(b'_shield.slice(job)'),1)
        self.assertEqual(new.count(b'_shield.enter()'),1)
        with self.assertRaises(ValueError):instrument(src+b'threading.Thread(target=unknown)\n')
if __name__=='__main__':unittest.main()
