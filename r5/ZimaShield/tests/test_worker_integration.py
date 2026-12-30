"""Isolated Linux inotify -> scan protocol -> incident journal -> report check."""
from pathlib import Path
import json,socket,tempfile,time,unittest
from adapter import Incoming
from journal import Journal,bind

class FixtureGetRouter:
    def __init__(self):self.routes={}
    def get(self,path):
        def register(endpoint):
            self.routes[path]=endpoint
            return endpoint
        return register

class EndToEnd(unittest.TestCase):
    def test_busy_job_defers_io_and_recovers_record(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)
            roots={n:str(p/n) for n in ('incoming','downloads')}
            for folder in roots.values():Path(folder).mkdir()
            db=Journal(p/'incidents.sqlite')
            local,fixture=socket.socketpair()
            with local,fixture:
                fixture.settimeout(1)
                attempts=[]
                def connect():
                    attempts.append('one stream')
                    return local
                w=Incoming(roots,lambda n:n.endswith('.partial'),1024,connect,db.record)
                w.ready=lambda:True  # Existing stream-only protocol fixture
                try:
                    self.assertTrue(w.report(*db.feed_summary())['gap'])
                    self.assertFalse(w.reconcile(completed=True))  # simulated successful catch-up receipt
                    incoming=Path(roots['incoming'])
                    (incoming/'ignore.partial').write_bytes(b'not scanned')
                    (incoming/'sample.txt').write_bytes(b'benign fixture')
                    w.tick(False)
                    self.assertEqual(len(w.watch.pending),1)
                    for key in w.watch.pending:w.watch.pending[key]=time.monotonic()-4
                    w.tick(False)
                    self.assertFalse(attempts)
                    self.assertEqual(db.summary(),(0,0))
                    fixture.sendall(b'stream: Fixture.Test.Signature FOUND\0')
                    w.tick(True)  # simulated ownership of the existing scan lock
                    self.assertEqual(attempts,['one stream'])
                    self.assertEqual(fixture.recv(128),b'zINSTREAM\0'+(14).to_bytes(4,'big')+b'benign fixture'+bytes(4))
                    self.assertEqual(db.summary(),(1,0))
                    router=FixtureGetRouter()
                    bind(router,Journal(p/'incidents.sqlite'))
                    self.assertEqual(set(router.routes),{'/api/shield/events'})
                    self.assertEqual(router.routes['/api/shield/events']()['events'][0]['detail'],'stream: Fixture.Test.Signature FOUND')
                    w.update_feed(p/'counts.json',db)
                    report=json.loads((p/'counts.json').read_bytes())
                    self.assertEqual(report['detection_id'],1)
                    self.assertEqual((report['pending'],report['detections'],report['errors']),(0,1,0))
                    self.assertNotIn('sample.txt',str(report))
                finally:
                    w.close()

if __name__=='__main__':unittest.main()
