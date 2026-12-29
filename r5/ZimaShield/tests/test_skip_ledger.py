import sqlite3,unittest
from types import SimpleNamespace
from skip_ledger import observe,commit_job,summary,page,initialize

class CompleteSkipLedger(unittest.TestCase):
    def test_all_1200_entries_retain_reasons_without_changing_legacy_records(self):
        job=SimpleNamespace(scan_id=17,skipped_details=[])
        cap=lambda l,d:l.append(d) if len(l)<250 else None
        for i in range(1200):
            observe(job,dict(file=f'fixture/f{i}',reason=('Exceeds stream limit' if i<1190 else 'SQLite database')),cap)
        self.assertEqual(len(job.skipped_details),250)
        with sqlite3.connect(':memory:') as c:
            c.execute('CREATE TABLE scans (id INTEGER PRIMARY KEY, skipped INTEGER)')
            c.execute('INSERT INTO scans VALUES (16,1200)')
            c.commit()
            self.assertIsNone(summary(c,16,1200))
            c.execute('INSERT INTO scans VALUES (17,1200)')
            commit_job(c,job,1200)
            self.assertEqual(summary(c,17,1200),{'Exceeds stream limit':1190,'SQLite database':10})
            cursor=0
            while rows:=page(c,17,1200,cursor):
                for n,path,reason in rows:
                    self.assertEqual(n,cursor+1)
                    self.assertEqual(path,f'fixture/f{cursor}')
                    self.assertEqual(reason,'Exceeds stream limit' if cursor<1190 else 'SQLite database')
                    cursor=n
            self.assertEqual(cursor,1200)
            self.assertIsNone(page(c,16,1200,0))
            self.assertIsNone(summary(c,17,1199))
            c.rollback()
            self.assertEqual(c.execute('SELECT * FROM scans').fetchall(),[(16,1200)])
            self.assertIsNone(summary(c,17,1200))
    def test_mismatch_fails_without_saving_a_record(self):
        job=SimpleNamespace(scan_id=17,skipped_details=[])
        observe(job,dict(file='a',reason='No reason retained test'),lambda l,d:l.append(d))
        with sqlite3.connect(':memory:') as c:
            initialize(c)
            c.execute('INSERT INTO shield_skip_totals_v2 VALUES(16,4,\'{}\')')
            with self.assertRaises(ValueError):commit_job(c,job,2)
            self.assertIsNone(summary(c,17,2))
            self.assertIsNone(summary(c,16,4))
if __name__=='__main__':unittest.main()
