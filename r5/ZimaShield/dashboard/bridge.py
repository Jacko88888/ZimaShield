"""One in-process worker for the single-process dashboard. No network listener."""
import contextlib,fcntl,json,logging,os,socket,threading,time
from pathlib import Path
from adapter import Incoming,write_feed
from journal import Journal,bind
from watch import mount
from priority import service
LOG=logging.getLogger('shield.worker')
def walk(fd,device,exclude,parts=()):
    """Bound resource use during reconciliation. Never follow submounts or symlinks."""
    if len(parts)>80:raise ValueError('Directory depth exceeded')
    # Fresh directory description, independent of the original enumeration cursor.
    here=os.open('.',os.O_DIRECTORY,dir_fd=fd)
    try:
        with os.scandir(here) as entries:
            for entry in entries:
                name=entry.name
                if exclude(name):continue
                if not entry.is_dir(follow_symlinks=False):
                    yield parts+(name,)
                    continue
                child=os.open(name,os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=here)
                try:
                    if mount(child)==device:yield from walk(child,device,exclude,parts+(name,))
                finally:os.close(child)
    finally:os.close(here)

class Bridge:
    def __init__(self,backend,roots,exclude,limit,feed,connect,log=None):
        self.backend=backend
        self.feed=Path(feed)
        self.log=log if log is not None else Journal(backend.DB_PATH)
        self.worker=Incoming(roots,exclude,limit,connect,self.log.record)
        self.gate=threading.Lock()
        self.stop=threading.Event()
        self.catch=None
        self.next_slice=0
        self.next_feed=0
        self.next_retry=0
        self.health='starting'
        self.retry_cursor=0
        self.next_failed_page=0
        self.thread=None
        if log is None:bind(backend.app,self.log)
    def reconcile_paths(self):
        for label in ('downloads','incoming'):
            fd=self.worker.fds[label]
            for parts in walk(fd,mount(fd),self.worker.exclude):
                yield label,parts
    def reset_cursor(self):
        if self.catch is not None:self.catch.close()
        self.catch=None
    def cycle(self):
        w=self.worker
        if not w.roots_still_pinned():
            self.reset_cursor()
            w.watch.gap=w.gap=True
            self.health='root changed'
            return
        w.tick(False)
        if w.watch.gap:
            self.reset_cursor()
            w.reconcile()
        if w.gap and self.catch is None:self.catch=self.reconcile_paths()
        now=time.monotonic()
        if self.catch is not None and len(w.watch.pending)<4080:
            for _ in range(16):
                key=next(self.catch,None)
                if key is None:
                    self.reset_cursor()
                    w.watch.poll()
                    if not w.watch.gap:w.gap=False
                    break
                w.watch.pending.setdefault(key,now-4)
        if w.watch.gap:return
        # Recover exhausted transient failures from the durable journal. Limit
        # each page to leave room for realtime arrivals and avoid spinning on
        # files which no longer exist. They remain visible until verified.
        if not w.gap and now>=self.next_failed_page and len(w.watch.pending)<4080:
            rows=self.log.unresolved_retries(self.retry_cursor,16)
            for ident,label,parts in rows:
                if label in ('downloads','incoming') and label in w.fds:
                    w.watch.pending.setdefault((label,parts),now-4)
            self.retry_cursor=rows[-1][0] if rows else 0
            self.next_failed_page=now+(5 if rows else 60)
        from adapter import stream
        # Verify startup and recovery even when the inbox is empty. A probe
        # made this cycle can be reused for its single stream attempt.
        probe=self.health in ('starting','scanner unavailable')
        if probe and not w.ready():
            self.health='scanner unavailable'
            return
        ran=service(w.watch,w.fds,w.exclude,w.maximum,lambda src,n:stream(src,n,w.connect),w.record,limit=1,dedup=True,ready=(lambda:True) if probe else w.ready)
        if ran is False:self.health='scanner unavailable'
        else:self.health='catch-up' if w.gap else 'watching'
    def review_candidates(self):
        # Snapshot at most 4096 outstanding exact paths. A later error with a
        # higher id cannot be cleared by this run's evidence.
        result={}
        for ident,label,parts in self.log.unresolved_retries(0,4096):
            if label in ('downloads','incoming') and label in self.worker.paths and parts and all(p and p not in ('.','..') and '/' not in p and '\0' not in p for p in parts):
                result[Path(self.worker.paths[label]).joinpath(*parts)]=(label,parts,ident)
        return result
    def resolve_scheduled(self,entry,identity,scan_id):
        label,parts,through=entry
        return self.log.resolve_clean(label,parts,json.loads(identity),'scheduled scan #'+str(scan_id),through)
    def report(self):
        state=self.worker.report(*self.log.feed_summary())
        state['worker']=self.health
        if self.health not in ('watching','catch-up'):state['gap']=True
        write_feed(self.feed,state)
    def slice(self,job=None):
        # An idle tick cannot begin once the existing dashboard reserves a job.
        # Each worker passes the entry barrier before it can start scanning.
        now=time.monotonic()
        if now<self.next_slice or not self.gate.acquire(False):return
        try:
            if job is None:
                if not self.backend.job_lock.acquire(False):return
                try:
                    if self.backend.active_job is not None and not getattr(self.backend.active_job,"parallel_watcher",False):return
                finally:self.backend.job_lock.release()
            elif self.backend.active_job is not job:return
            self.next_slice=now+0.25
            if now>=self.next_retry:
                try:self.cycle()
                except Exception as exc:
                    self.worker.gap=True;self.reset_cursor()
                    self.next_retry=now+15;self.health='degraded'
                    LOG.error('Incoming cycle unavailable (%s)',type(exc).__name__)
            if now>=self.next_feed:
                self.report();self.next_feed=now+10
        except Exception as exc:
            LOG.error('Monitor feed unavailable (%s)',type(exc).__name__)
        finally:self.gate.release()
    def enter(self):
        with self.gate:pass
    def start(self):
        if self.thread is not None:raise RuntimeError('Worker already running')
        def loop():
            while not self.stop.wait(.5):self.slice()
        self.thread=threading.Thread(target=loop,daemon=True,name='shield-inbox')
        self.thread.start()
    def close(self):
        self.stop.set()
        if self.thread:self.thread.join()
        with self.gate:
            self.reset_cursor();self.worker.close()
            guard=getattr(self,"guard",None)
            if guard is not None:
                os.close(guard);self.guard=None

def attach(backend,config,log=None):
    import stat
    if not Path(backend.DB_PATH).is_file():raise ValueError('Expected initialised database')
    if backend.active_job is not None:raise RuntimeError('Backend already in use')
    cfg=json.loads(Path(config).read_text())
    if cfg.get('policy_reviewed') is not True:raise ValueError('Confirm actual exclusions and approved roots')
    roots={}
    for label,item in cfg['roots'].items():
        if label not in ('downloads','incoming','construction','documents','gallery','media','photos'):raise ValueError('Unexpected root')
        path=item['path']
        if not os.path.isabs(path) or os.path.realpath(path)!=path or path.count('/')<2:raise ValueError('Invalid root')
        st=os.stat(path,follow_symlinks=False)
        if not stat.S_ISDIR(st.st_mode) or [st.st_dev,st.st_ino]!=item['identity']:raise ValueError('Root identity changed')
        if not os.statvfs(path).f_flag & os.ST_RDONLY:raise ValueError('Watch roots require read-only mounts')
        for other in roots.values():
            if os.path.commonpath([path,other]) in (path,other):raise ValueError('Overlapping roots')
        roots[label]=path
    feed=Path(cfg['feed'])
    if not feed.is_absolute() or feed.parent.resolve()!=feed.parent or feed.name!='counters.json':raise ValueError('Invalid feed path')
    guard=os.open(feed.parent/'worker.lock',os.O_CREAT|os.O_NOFOLLOW|os.O_RDWR,0o600)
    try:
        fcntl.flock(guard,fcntl.LOCK_EX|fcntl.LOCK_NB)
        denied={x.casefold() for x in cfg['excluded_names']}|{'docker','quarantine','appdata','.trash','database','databases','db','vms','vm','backups','backup','snapshots'}
        suffixes=tuple(s.casefold() for s in cfg['excluded_suffixes'])+('.part','.partial','.tmp','.crdownload','.download','.sqlite','.sqlite3','.db','.db-wal','.db-shm')
        original=backend._skip_scheduled
        if not callable(original):raise ValueError("Expected pinned scheduler exclusions")
        def exclude(name):
            return name.startswith('.') or name.casefold() in denied or name.casefold().endswith(suffixes) or original(name)
        maximum=min(512*1024**2,backend.MAX_STREAM_BYTES,cfg['stream_limit'])
        if type(maximum)!=int or maximum<=0:raise ValueError('Stream limit')
        def connect():return socket.create_connection((backend.CLAMAV_HOST,backend.CLAMAV_PORT),timeout=5)
        worker=Bridge(backend,roots,exclude,maximum,feed,connect,log)
        worker.guard=guard
        worker.start()
        return worker
    except BaseException:
        os.close(guard)
        raise
