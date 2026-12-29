import http.client,socket
class UnixHTTP(http.client.HTTPConnection):
 def __init__(self,path,timeout=8):
  super().__init__('localhost',timeout=timeout);self.path=path
 def connect(self):
  self.sock=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
  self.sock.settimeout(self.timeout)
  self.sock.connect(self.path)
