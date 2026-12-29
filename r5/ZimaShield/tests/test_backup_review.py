import pathlib,sqlite3,tempfile,unittest
from backup_review import DBS,review,digest
class Restore(unittest.TestCase):
 def test_separate_restoration_and_source_identity(self):
  with tempfile.TemporaryDirectory() as t:
   root=pathlib.Path(t);src=root/'source';src.mkdir();original={}
   for rel in DBS:
    p=src/rel;p.parent.mkdir(parents=True,exist_ok=True)
    with sqlite3.connect(p) as c:c.execute('create table fixture(value)');c.execute('insert into fixture values(42)')
    original[rel]=digest(p)
   out=root/'restore-check';r=review(src,out)
   self.assertEqual(len(r['databases']),4);self.assertEqual({n:digest(src/n) for n in DBS},original)
   self.assertTrue(all(d['integrity']=='ok' and d['table_counts']=={'fixture':1} for d in r['databases'].values()))
   with self.assertRaises(ValueError):review(src,out)
   with self.assertRaises(ValueError):review(src,src/'nested')
