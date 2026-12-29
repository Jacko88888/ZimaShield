import tempfile,unittest
from pathlib import Path
from adapter import Incoming

class BurstGuard(unittest.TestCase):
    def test_real_linux_events_raise_report_without_sending_or_altering_files(self):
        with tempfile.TemporaryDirectory() as dst:
            top=Path(dst)
            roots={k:str(top/k) for k in ('incoming','downloads')}
            for p in roots.values():Path(p).mkdir()
            unexpected=lambda *a:self.fail('Report-only test must not scan, move or change files')
            worker=Incoming(roots,lambda n:n.endswith('.partial'),1024,unexpected,unexpected)
            try:
                folder=top/'downloads'
                for n in range(99):(folder/f'example-{n:03d}').write_text('benign sample')
                (folder/'excluded.partial').write_text('not counted')
                worker.tick(False)
                self.assertFalse(worker.report(0,0)['burst'])
                (folder/'boundary').write_text('benign sample')
                worker.tick(False)
                self.assertTrue(worker.report(0,0)['burst'])
                self.assertEqual(len(list(folder.iterdir())),101)
                self.assertEqual(worker.report(0,0)['pending'],100)
            finally:worker.close()

if __name__=='__main__':unittest.main()
