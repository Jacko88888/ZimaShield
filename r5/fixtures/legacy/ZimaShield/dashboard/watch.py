"""Linux file events. Never open file contents. Paths stay inside this process."""
import ctypes,os,struct,time,collections,select
lib=ctypes.CDLL(None,use_errno=True)
CLOSE,TO,FROM,DELETE,CREATE,ISDIR=8,128,64,512,256,0x40000000
MASK=CLOSE|TO|FROM|DELETE|CREATE|1024|2048|0x1000000|0x4000
def mount(fd):
    with open('/proc/self/fdinfo/'+str(fd)) as f:
        return next(line.strip() for line in f if line.startswith('mnt_id:'))
class Watch:
    def __init__(self,roots,exclude,limit=8192,root_fds=None):
        self.fd=lib.inotify_init1(os.O_NONBLOCK|os.O_CLOEXEC)
        if self.fd<0:raise OSError(ctypes.get_errno())
        self.dirs={};self.pending={};self.recent=collections.deque(maxlen=5000)
        self.gap=False;self.limit=limit;self.exclude=exclude
        try:
            if not roots:raise ValueError('No roots')
            for name,root in roots.items():
                if not os.path.isabs(root) or root!=os.path.realpath(root) or root=='/':raise ValueError('Require verified canonical folder')
                fd=os.dup(root_fds[name]) if root_fds is not None else os.open(root,os.O_DIRECTORY|os.O_NOFOLLOW)
                try:self.add(fd,name,(),mount(fd))
                finally:os.close(fd)
        except BaseException:
            self.close();raise
    def add(self,fd,label,parts,device):
        if mount(fd)!=device:return
        if len(self.dirs)>=self.limit or len(parts)>80:raise OverflowError()
        wd=lib.inotify_add_watch(self.fd,('/proc/self/fd/'+str(fd)).encode(),MASK)
        if wd<0 or wd in self.dirs:raise OSError('Watch unavailable or overlapping')
        self.dirs[wd]=(label,parts)
        with os.scandir(fd) as it:
            for e in it:
                if self.exclude(e.name) or not e.is_dir(follow_symlinks=False):continue
                child=os.open(e.name,os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd)
                try:self.add(child,label,parts+(e.name,),device)
                finally:os.close(child)
    def poll(self,timeout=0):
        if not select.select([self.fd],[],[],timeout)[0]:return
        data=os.read(self.fd,262144);pos=0;now=time.monotonic()
        while pos<len(data):
            wd,flags,cookie,size=struct.unpack_from('iIII',data,pos);pos+=16
            name=os.fsdecode(data[pos:pos+size].split(b'\0')[0]);pos+=size
            if flags&(1024|2048|8192|16384|32768|ISDIR) or wd not in self.dirs:
                self.gap=True;continue
            if not name or self.exclude(name):continue
            group,parts=self.dirs[wd];key=(group,parts+(name,))
            if flags&(CLOSE|TO|FROM|DELETE):self.recent.append((now,key))
            if group in ('downloads','incoming') and flags&(CLOSE|TO):
                if len(self.pending)>=4096:self.gap=True
                else:self.pending[key]=now
    def burst(self,threshold=100):
        return len({k for t,k in self.recent if time.monotonic()-t<60})>=threshold
    def close(self):
        if self.fd>=0:os.close(self.fd);self.fd=-1
