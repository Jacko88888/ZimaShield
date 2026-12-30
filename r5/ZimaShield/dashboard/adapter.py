"""Attach to existing single scan worker. Uses installed backend callbacks only."""
import socket,struct,os,time
from watch import Watch, mount
from priority import service
def scanner_ready(connect):
    """Require ClamAV protocol readiness, not just a listening TCP socket."""
    try:
        with connect() as client:
            client.settimeout(2)
            client.sendall(b'zPING\0')
            response=bytearray()
            while len(response)<5:
                chunk=client.recv(5-len(response))
                if not chunk:break
                response.extend(chunk)
            return response==b'PONG\0'
    except (OSError,ValueError):return False

def stream(src,size,connect):
    with connect() as client:
        client.settimeout(30)
        client.sendall(b'zINSTREAM\0')
        while size:
            chunk=src.read(min(size,262144))
            if not chunk:raise EOFError()
            client.sendall(struct.pack('!I',len(chunk))+chunk);size-=len(chunk)
        client.sendall(bytes(4));response=bytearray()
        while len(response)<4096:
            block=client.recv(512)
            if not block:break
            response.extend(block)
            if response.endswith(b'\0'):return response[:-1].decode('utf8','replace')
        raise ValueError('Invalid response')
class Incoming:
    def __init__(self,roots,exclude,maximum,connect,record):
        if not {'downloads','incoming'}<=roots.keys() or maximum<=0:raise ValueError()
        self.paths=dict(roots);self.exclude=exclude;self.maximum=maximum
        self.connect=connect;self.record=record;self.fds={};self.watch=None;self.probe_after=0
        try:
            for k,path in roots.items():
                self.fds[k]=os.open(path,os.O_DIRECTORY|os.O_NOFOLLOW)
            self.identity={k:self.proof(fd) for k,fd in self.fds.items()}
            self.watch=Watch(self.paths,exclude,root_fds=self.fds)
            self.gap=True;self.alarm=0
        except BaseException:self.close();raise
    @staticmethod
    def proof(fd):
        st=os.fstat(fd)
        return st.st_dev,st.st_ino,mount(fd)
    def roots_still_pinned(self):
        for k,path in self.paths.items():
            try:
                fd=os.open(path,os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
                try:
                    if self.proof(fd)!=self.identity[k]:return False
                finally:os.close(fd)
            except OSError:return False
        return True
    def ready(self):
        now=time.monotonic()
        if now<self.probe_after:return False
        if scanner_ready(self.connect):return True
        self.probe_after=now+3
        return False
    def tick(self,locked):
        if not self.roots_still_pinned():
            self.watch.gap=self.gap=True
            return
        self.watch.poll()
        if self.watch.burst():self.alarm=time.monotonic()+900
        if self.watch.gap:self.gap=True
        if locked and not self.watch.gap:
            service(self.watch,self.fds,self.exclude,self.maximum,lambda src,n:stream(src,n,self.connect),self.record,dedup=True,ready=self.ready)
    def report(self,detections,errors,detection_id=None):
        return dict(detection_id=detection_id,ts=int(time.time()),pending=len(self.watch.pending),gap=self.gap or self.watch.gap,burst=self.alarm>time.monotonic(),detections=detections,errors=errors)
    def update_feed(self,path,journal):
        """Write a consistent counters-only snapshot including the event high-water mark."""
        write_feed(path,self.report(*journal.feed_summary()))
    def close(self):
        if self.watch:self.watch.close()
        for fd in self.fds.values():os.close(fd)
        self.fds.clear()
    def reconcile(self,completed=False):
        """After a gap rebuild watches before requesting catch-up on both inboxes."""
        if not self.roots_still_pinned():
            self.watch.gap=self.gap=True
            return True
        if self.watch.gap:
            replacement=Watch(self.paths,self.exclude,root_fds=self.fds)
            self.watch.close();self.watch=replacement;self.gap=True
            return True
        if completed:self.gap=False
        return self.gap

def write_feed(path,status):
    """Atomic, counters only. Target directory belongs to the dashboard worker."""
    import tempfile,json
    from pathlib import Path
    path=Path(path)
    fd,tmp=tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd,'w') as f:
            json.dump(status,f);f.flush();os.fchmod(f.fileno(),0o640)
        os.replace(tmp,path)
    finally:Path(tmp).unlink(missing_ok=True)
