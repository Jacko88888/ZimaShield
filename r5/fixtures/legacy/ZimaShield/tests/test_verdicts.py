import ast,contextlib,os,pathlib,sqlite3,tempfile,types
import priority,journal
from pathlib import Path
with tempfile.TemporaryDirectory() as t:
 p=Path(t)/'fixture';p.write_bytes(b'clean')
 fd=os.open(t,os.O_RDONLY|os.O_DIRECTORY)
 try:
  def check(result):
   return priority.checked(fd,['fixture'],lambda n:False,1024,lambda f,n:(f.read(),result)[1])
  assert check('stream: OK')[0]=='clean'
  assert check('stream: Eicar-Test-Signature FOUND')[0]=='detection'
  assert check('stream: Heuristics.Limits.Exceeded.MaxFileSize FOUND')==('skip','Exceeds scanner inspection limit')
 finally:os.close(fd)
# Actual journal feed_summary function, with three unresolved categories.
tree=ast.parse((Path(__file__).resolve().parents[1]/'dashboard'/'journal.py').read_text())
fn=next(n for n in ast.walk(tree) if isinstance(n,ast.FunctionDef) and n.name=='feed_summary')
ns={};exec(compile(ast.Module(body=[fn],type_ignores=[]),'journal-test','exec'),ns)
db=sqlite3.connect(':memory:');db.execute('create table shield_events_v1(id integer,kind text,resolved_at integer)')
db.executemany('insert into shield_events_v1 values(?,?,null)',[(1,'skip'),(2,'skip'),(3,'error'),(4,'retry'),(5,'detection')])
@contextlib.contextmanager
def connection():yield db
assert ns['feed_summary'](types.SimpleNamespace(connect=connection))==(1,2,5)
# Exercise actual manual result branch using in-memory fake job and ledger.
tree=ast.parse((Path(__file__).resolve().parents[1]/'dashboard'/'app.py').read_text())
node=next(n for n in ast.walk(tree) if isinstance(n,ast.If) and 'Heuristics.Limits.Exceeded' in ast.unparse(n.test))
code=compile(ast.Module(body=[node],type_ignores=[]),'manual-test','exec')
for response,expected in [('stream: Heuristics.Limits.Exceeded.MaxFileSize FOUND',(1,0,0)),('stream: Eicar-Test-Signature FOUND',(0,1,0)),('stream: OK',(0,0,0)),('stream: ERROR',(0,0,1))]:
 job=types.SimpleNamespace(skipped=0,infected=0,errors=0,detections=[],error_details=[],scan_id=1)
 ledger=[]
 ns={'job':job,'result':response,'path':Path('/fixture'),'size':9,'_zs_ledger':types.SimpleNamespace(observe=lambda j,x,f:ledger.append(x)),'record_limited':lambda a,b:a.append(b)}
 exec(code,ns)
 assert (job.skipped,job.infected,job.errors)==expected
 if job.skipped:assert ledger[0]['reason']=='Exceeds scanner inspection limit'
print('Priority, journal and manual verdict regressions passed')
