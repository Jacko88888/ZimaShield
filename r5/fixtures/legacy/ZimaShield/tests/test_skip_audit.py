import sqlite3
import stat
import unittest
from types import SimpleNamespace
from skip_audit import SkipAudit, file_reason, initialize, save_in_scan_transaction, load_for_scan

class Auditor(unittest.TestCase):
    def test_reason_order_and_boundaries(self):
        make=lambda mode,h=1,n=104857600:SimpleNamespace(st_mode=mode,st_nlink=h,st_size=n)
        cases=[(make(stat.S_IFLNK),'Symbolic link'),(make(stat.S_IFIFO),'Not a regular file'),
               (make(stat.S_IFREG,2),'Multiple hard links'),
               (make(stat.S_IFREG,n=104857601),'Exceeds stream limit'),(make(stat.S_IFREG),None)]
        for s,expected in cases:
            with self.subTest(s=s):
                self.assertEqual(file_reason(s,104857600),expected)

    def test_full_counts_transaction_preserves_legacy_db(self):
        with sqlite3.connect(':memory:') as c:
            c.execute('CREATE TABLE scans(id INTEGER PRIMARY KEY, skipped INTEGER NOT NULL, skipped_json TEXT)')
            c.execute("INSERT INTO scans VALUES(14,1200,'[]')")
            c.commit()
            initialize(c)
            self.assertIsNone(load_for_scan(c,14,1200))
            audit=SkipAudit()
            for reason,quantity in [('Exceeds stream limit',1180),('SQLite database',20)]:
                for _ in range(quantity): audit.record(reason)
            with self.assertRaises(RuntimeError):
                save_in_scan_transaction(c,17,1200,audit)
            c.execute("INSERT INTO scans VALUES(17,1200,'[]')")
            with self.assertRaises(ValueError):
                save_in_scan_transaction(c,17,1199,audit)
            save_in_scan_transaction(c,17,1200,audit)
            self.assertEqual(load_for_scan(c,17,1200),{'Exceeds stream limit':1180,'SQLite database':20})
            self.assertIsNone(load_for_scan(c,17,1201))
            c.rollback()
            self.assertIsNone(load_for_scan(c,17,1200))
            self.assertEqual(c.execute('SELECT * FROM scans').fetchall(),[(14,1200,'[]')])

if __name__=='__main__':
    unittest.main()
