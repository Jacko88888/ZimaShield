"""Independent Linux startup/scan retry and evidence-resolution tests."""
import contextlib,json,os,socket,tempfile,threading,time,types,unittest
from pathlib import Path
from adapter import scanner_ready
from bridge import Bridge
from journal import Journal
from priority import checked
from scan_plan import scheduled
from test_worker_integration import FixtureGetRouter

class Protocol:
    def __init__(self,reply):self.reply=reply;self.sent=[]
    def __enter__(self):return self
    def __exit__(self,*args):pass
    def settimeout(self,n):pass
    def sendall(self,b):self.sent.append(b)
    def recv(self,n):
        if isinstance(self.reply,Exception):raise self.reply
        data,self.reply=self.reply[:n],self.reply[n:]
        return data

class Recovery(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.p=Path(self.tmp.name)
        self.roots={k:str(self.p/k) for k in ('incoming','downloads')}
        for root in self.roots.values():Path(root).mkdir()
        self.b=types.SimpleNamespace(app=FixtureGetRouter(),job_lock=threading.Lock(),active_job=None,DB_PATH=self.p/'db')
        self.response=b'PONG\0';self.stream=b'stream: OK\0';self.calls=[]
    def make(self):
        def connect():
            # Reply on the first actual command, not the socket existence.
            outer=self
            class Fixture(Protocol):
                def sendall(self,b):
                    super().sendall(b)
                    if b==b'zPING\0':self.reply=outer.response
                    if b==b'zINSTREAM\0':self.reply=outer.stream
            f=Fixture(b'');self.calls.append(f);return f
        w=Bridge(self.b,self.roots,lambda _:False,1024,self.p/'counts',connect)
        self.addCleanup(w.close)
        return w
    def due(self,w):
        for key in w.worker.watch.pending:w.worker.watch.pending[key]=time.monotonic()-4
        w.worker.probe_after=0
    def test_exact_ping(self):
        for reply,wanted in [(b'PONG\0',True),(b'PONG',False),(b'PONG\n',False),(b'BUSY\0',False),(OSError('unavailable'),False)]:
            f=Protocol(reply);self.assertEqual(scanner_ready(lambda:f),wanted);self.assertEqual(f.sent,[b'zPING\0'])
    def test_empty_inbox_startup_unavailable_then_ready(self):
        self.response=b'BUSY\0';w=self.make();w.cycle();self.assertEqual(w.health,'scanner unavailable')
        self.response=b'PONG\0';self.due(w);w.cycle();self.assertEqual(w.health,'watching')
    def test_startup_failure_does_not_consume_work_or_attempt(self):
        p=Path(self.roots['downloads'])/'sample';p.write_bytes(b'hello')
        self.response=b'NOPE\0';w=self.make();w.cycle()
        self.assertEqual(w.health,'scanner unavailable');self.assertEqual(w.log.summary(),(0,0))
        self.assertEqual(len(w.worker.watch.pending),1);self.assertEqual(getattr(w.worker.watch,'attempts',{}),{})
        self.assertTrue(all(f.sent==[b'zPING\0'] for f in self.calls))
        self.response=b'PONG\0';self.due(w);w.cycle()
        self.assertEqual(w.health,'watching');self.assertFalse(w.worker.watch.pending)
        self.assertIn(b'hello',[part for f in self.calls for part in f.sent if part.endswith(b'hello')][0])
    def test_retry_exhaustion_is_durable_and_clean_resolves(self):
        p=Path(self.roots['incoming'])/'sample';p.write_bytes(b'hello');w=self.make()
        w.next_failed_page=float('inf');self.stream=OSError('connection reset')
        for _ in range(4):
            self.due(w);w.cycle()
        self.assertFalse(w.worker.watch.pending);self.assertEqual(w.log.summary(),(0,1))
        # Durable unresolved work survives reconstruction. Do not remove evidence.
        old=w.log.recent()[0];w.close()
        w=self.make();self.stream=b'stream: OK\0';self.due(w);w.cycle()
        recovered=w.log.recent()[0]
        self.assertEqual(old['id'],recovered['id']);self.assertTrue(recovered['resolved']);self.assertEqual(w.log.summary(),(0,0))
    def test_periodic_retry_requeues_without_restart(self):
        p=Path(self.roots['downloads'])/'stable';p.write_bytes(b'still present');w=self.make()
        w.next_failed_page=float('inf');self.stream=OSError('failed')
        for _ in range(4):self.due(w);w.cycle()
        self.assertEqual(w.log.summary(),(0,1));self.assertFalse(w.worker.watch.pending)
        self.stream=b'stream: OK\0';w.next_failed_page=0;w.cycle()
        self.assertEqual(w.log.summary(),(0,0));self.assertTrue(w.log.recent()[0]['resolved'])
    def test_clean_proof_never_clears_detection_skip_or_other_path(self):
        j=Journal(self.p/'db');p=Path(self.roots['downloads'])/'f';p.write_bytes(b'clean')
        j.record('downloads',('f',),'error','old');j.record('downloads',('f',),'retry','old')
        j.record('downloads',('f',),'detection','stream: Test FOUND')
        j.record('downloads',('f',),'skip','Exceeds stream limit')
        j.record('incoming',('f',),'error','other root')
        j.record('downloads',('f',),'clean','') # No proof, no resolution
        self.assertEqual(j.summary(),(1,3))
        w=self.make();w.cycle();w.cycle()
        self.assertEqual(j.summary(),(1,1));self.assertEqual(len(j.recent()),5)
        for row in j.recent():
            self.assertEqual(row['resolved'],row['folder']=='downloads' and row['kind'] in ('error','retry'))
        with j.connect() as c:
            proofs=[json.loads(e[0]) for e in c.execute('SELECT evidence FROM shield_events_v1 WHERE resolved_at IS NOT NULL')]
        self.assertTrue(all(p['verdict']=='stream: OK' and len(p['fingerprint'])==7 for p in proofs))
    def test_replaced_path_after_stream_not_clean(self):
        p=Path(self.roots['incoming'])/'f';p.write_bytes(b'clean')
        root=os.open(self.roots['incoming'],os.O_DIRECTORY);self.addCleanup(os.close,root)
        def replace(f,n):
            f.read(n);p.rename(p.with_name('old'));p.write_bytes(b'other');return 'stream: OK'
        evidence=[]
        self.assertEqual(checked(root,('f',),lambda _:False,1024,replace,stable_clean=evidence.append)[0],'retry')
        self.assertFalse(evidence)
    def run_scheduled(self,reviewer,p,scan_id,epoch,reply='stream: OK',cancel=False):
        cache=self.p/'cache';cache.mkdir(exist_ok=True,mode=0o700)
        job=types.SimpleNamespace(root_key='sched-fast-slot',scan_id=scan_id,cancel_event=threading.Event(),current_file='',files_scanned=0,bytes_scanned=0,skipped=0,errors=0,infected=0,detections=[],error_details=[],skipped_details=[])
        if cancel:job.cancel_event.set()
        @contextlib.contextmanager
        def op(job,path,size):
            with path.open('rb',buffering=0) as f:yield f
        seen=[]
        def stream(path,f,size):
            seen.append(f.read());return reply
        b=types.SimpleNamespace(_shield=reviewer,scan_stream=stream,_scheduled_open=op,MAX_STREAM_BYTES=1024,record_limited=lambda out,item:out.append(item),_zs_ledger=types.SimpleNamespace(observe=lambda job,item,fn:fn(job.skipped_details,item)))
        scheduled(b,job,[(p,p.stat().st_size)],1,cache,epoch)
        return job,seen
    def test_scheduled_existing_cache_forces_fresh_proof(self):
        p=Path(self.roots['incoming'])/'f';p.write_bytes(b'clean');w=self.make()
        j,seen=self.run_scheduled(w,p,1,lambda:'epoch')
        self.assertEqual(seen,[b'clean'])
        w.log.record('incoming',('f',),'error','old')
        j,seen=self.run_scheduled(w,p,2,lambda:'epoch')
        self.assertEqual(seen,[b'clean']);self.assertEqual(j.scan_plan['cache_hits'],0)
        self.assertTrue(w.log.recent()[0]['resolved'])
        with w.log.connect() as c:proof=json.loads(c.execute('SELECT evidence FROM shield_events_v1').fetchone()[0])
        self.assertEqual(proof['source'],'scheduled scan #2')
    def test_scheduled_nonclean_never_resolves(self):
        p=Path(self.roots['incoming'])/'f';p.write_bytes(b'clean');w=self.make();w.log.record('incoming',('f',),'error','old')
        for i,response in enumerate(('stream: ERROR','stream: Test FOUND','stream: Heuristics.Limits.Exceeded.MaxFileSize FOUND'),1):
            self.run_scheduled(w,p,i,lambda:'epoch',response)
            self.assertEqual(w.log.summary(),(0,1))
        seq=iter(('epoch-one','epoch-two'))
        job,seen=self.run_scheduled(w,p,5,lambda:next(seq))
        self.assertEqual(job.status,'failed');self.assertEqual(w.log.summary(),(0,1))
        self.run_scheduled(w,p,6,lambda:'epoch',cancel=True);self.assertEqual(w.log.summary(),(0,1))
    def test_newer_event_survives_scheduled_cutoff(self):
        j=Journal(self.p/'db');j.record('downloads',('a',),'error','older')
        i=j.recent()[0]['id'];j.record('downloads',('a',),'retry','newer')
        j.resolve_clean('downloads',('a',),tuple(range(7)),'scheduled scan #3',i)
        self.assertFalse(j.recent()[0]['resolved']);self.assertTrue(j.recent()[1]['resolved'])

if __name__=='__main__':unittest.main()
