import ast, os, tempfile, unittest, socket, struct, threading, contextlib, io, stat, types
from pathlib import Path
SOURCE=Path(__file__).resolve().parents[1]/'dashboard'/'app.py'
def load_func(name,scope):
 tree=ast.parse(SOURCE.read_text())
 fn=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name==name)
 exec(compile(ast.Module(body=[fn],type_ignores=[]),'app-regression','exec'),scope)
 return scope[name]
class StreamIntegrity(unittest.TestCase):
 def test_scheduled_reader_duplicate_from_byte_zero(self):
  @contextlib.contextmanager
  def root_s(path,expected):
   fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY)
   try:yield fd
   finally:os.close(fd)
  scope={'_ctx':contextlib.contextmanager,'os':os,'_root_s':root_s,'_mid':lambda fd:1,'_SDIR':os.O_RDONLY|os.O_DIRECTORY,'_SFILE':os.O_RDONLY|os.O_NOFOLLOW,'_stat':stat,'_SMS':512*1024**2,'_skip_scheduled':lambda x:False}
  f=load_func('_scheduled_open',scope)
  for size in (68,8192,16384):
   with tempfile.TemporaryDirectory() as td:
    root=Path(td);p=root/'payload';payload=(b'prefix'+b'x'*size)[:size];p.write_bytes(payload)
    job=types.SimpleNamespace(scheduled_paths={root:(1,2)})
    with f(job,p,len(payload)) as reader:
     self.assertEqual(os.lseek(reader.fileno(),0,os.SEEK_CUR),0)
     with os.fdopen(os.dup(reader.fileno()),'rb') as dup:self.assertEqual(dup.read(),payload)
 def scanner(self,local):
  scope={'socket':type('SocketFixture',(),{'create_connection':staticmethod(lambda *a,**k:local)}),'struct':struct,'CLAMAV_HOST':'fixture','CLAMAV_PORT':3310,'SOCKET_TIMEOUT':2}
  return load_func('scan_stream',scope)
 def test_short_stream_rejected(self):
  local,peer=socket.socketpair();self.addCleanup(peer.close)
  with self.assertRaisesRegex(OSError,'shorter'):
   self.scanner(local)(Path('/fixture'),io.BytesIO(b'abc'),68)
 def test_complete_stream_bytes(self):
  payload=b'prefix'+b'a'*12000;local,peer=socket.socketpair();peer.settimeout(5);self.addCleanup(peer.close)
  received=[]
  def exactly(n):
   out=b''
   while len(out)<n:
    b=peer.recv(n-len(out))
    if not b:raise EOFError
    out+=b
   return out
  def daemon():
   try:
    assert exactly(10)==b'zINSTREAM\0'
    while True:
     n=struct.unpack('!I',exactly(4))[0]
     if not n:break
     received.append(exactly(n))
    peer.sendall(b'stream: OK\0')
   except BaseException as e:received.append(e)
  t=threading.Thread(target=daemon);t.start()
  self.assertEqual(self.scanner(local)(Path('/fixture'),io.BytesIO(payload),len(payload)),'stream: OK')
  t.join(5);self.assertEqual(b''.join(received),payload)
if __name__=='__main__':unittest.main()
