"""Bounded scheduled-scan improvements; isolated from Flask and watcher state."""
import concurrent.futures as cf
import hashlib,json,os,re,socket,sqlite3,stat,threading,time
from pathlib import Path
WEEK=604800

def signature_epoch(connect, directory, policy):
    if not directory or not re.fullmatch(r'[0-9a-f]{64}',policy or ''): return None
    def names():
        p=Path(directory)
        if not p.is_absolute() or p.resolve()!=p or not os.statvfs(p).f_flag & os.ST_RDONLY: raise ValueError('signature mount not read-only')
        result=[]; bases=set()
        for e in p.iterdir():
            if e.name=='freshclam.dat': continue
            if not re.fullmatch(r'(?:main|daily|bytecode)(?:\.(?:cvd|cld)|-\d+\.cvd\.sign)',e.name): raise ValueError('unknown signature file')
            z=e.lstat()
            if not stat.S_ISREG(z.st_mode): raise ValueError('unexpected signature file')
            if e.suffix in ('.cvd','.cld'): bases.add(e.stem)
            result.append((e.name,z.st_ino,z.st_size,z.st_mtime_ns,z.st_ctime_ns))
        if bases!={'main','daily','bytecode'}: raise ValueError('signature set incomplete')
        return sorted(result)
    try:
        first=names()
        with connect() as c:
            c.settimeout(3); c.sendall(b'zVERSION\0'); b=b''
            while len(b)<256 and not b.endswith(b'\0'):
                part=c.recv(256-len(b))
                if not part: break
                b+=part
        if not b.endswith(b'\0') or not re.fullmatch(rb'ClamAV [^/\x00\r\n]+/[0-9]+/[^\x00\r\n]+\x00',b) or first!=names(): return None
        return hashlib.sha256(repr((policy,b,first,'full-stream-v2')).encode()).hexdigest()
    except (OSError,ValueError): return None

def fingerprint(stream):
    z=os.fstat(stream.fileno())
    return json.dumps((z.st_dev,z.st_ino,z.st_mode,z.st_nlink,z.st_size,z.st_mtime_ns,z.st_ctime_ns),separators=(',',':'))

class Ledger:
    def __init__(self,dirpath):
        p=Path(dirpath)
        if not p.is_absolute() or p.resolve()!=p or p.stat().st_uid!=os.getuid() or p.stat().st_mode & 0o077: raise ValueError('cache directory not private')
        for n in ('checks.sqlite3','checks.sqlite3-journal','checks.sqlite3-wal','checks.sqlite3-shm'):
            f=p/n
            if f.exists() or f.is_symlink():
                z=f.lstat()
                if not stat.S_ISREG(z.st_mode) or z.st_nlink!=1 or z.st_uid!=os.getuid() or z.st_mode & 0o077: raise ValueError('cache file not private')
        name=p/'checks.sqlite3';fd=os.open(name,os.O_CREAT|os.O_NOFOLLOW|os.O_RDWR,0o600);os.close(fd)
        self.mu=threading.Lock();self.db=sqlite3.connect(name,timeout=2,check_same_thread=False)
        try:
            self.db.executescript('''CREATE TABLE IF NOT EXISTS clean (bucket TEXT,path BLOB, fingerprint TEXT, epoch TEXT, checked INTEGER, PRIMARY KEY(bucket,path)) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS sweep (bucket TEXT PRIMARY KEY, completed INTEGER);
            CREATE TABLE IF NOT EXISTS scan_receipts (scan INTEGER PRIMARY KEY, outcome TEXT, cache_hits INTEGER, streams INTEGER, epoch_changes INTEGER, mode TEXT);''')
        except BaseException: self.db.close();raise
    def previous_full(self,group):
        row=self.db.execute('SELECT completed FROM sweep WHERE bucket=?',(group,)).fetchone();return row[0] if row else 0
    def hit(self,group,path,identity,epoch,now):
        with self.mu:
            return bool(self.db.execute('SELECT 1 FROM clean WHERE bucket=? AND path=? AND fingerprint=? AND epoch=? AND checked BETWEEN ? AND ?',(group,os.fsencode(path),identity,epoch,now-WEEK,now)).fetchone())
    def store(self,group,path,identity,epoch,now):
        with self.mu:self.db.execute('INSERT OR REPLACE INTO clean VALUES(?,?,?,?,?)',(group,os.fsencode(path),identity,epoch,now))
    def complete(self,group,scan,outcome,stats,full,now):
        self.db.execute('INSERT OR REPLACE INTO scan_receipts VALUES(?,?,?,?,?,?)',(scan,outcome,stats['cache_hits'],stats['streams'],stats['epoch_changes'],stats['mode']))
        if full:
            self.db.execute('INSERT OR REPLACE INTO sweep VALUES(?,?)',(group,now));self.db.execute('DELETE FROM clean WHERE bucket=? AND checked<?',(group,now-WEEK))
        self.db.commit()
    def close(self):self.db.close()

def bounded(items,workers,fn,stop):
    if workers not in (1,2,3,4): raise ValueError('invalid bulk concurrency')
    it=iter(items)
    with cf.ThreadPoolExecutor(max_workers=workers,thread_name_prefix='shield-bulk') as ex:
        active={}
        exhausted=False
        while True:
            while not exhausted and not stop() and len(active)<workers:
                try: item=next(it)
                except StopIteration: exhausted=True;break
                active[ex.submit(fn,item)]=item
            if not active:return
            done,_=cf.wait(active,return_when=cf.FIRST_COMPLETED)
            for f in done:
                item=active.pop(f);yield item,f.result()

def scheduled(backend,job,items,workers,cache_dir,engine_epoch):
    """One coordinator owns counters and history. One additional watcher lane is reserved."""
    ledger=None;epoch=None;now=int(time.time());group=job.root_key.rsplit('-',1)[0]
    if cache_dir:
        try:
            ledger=Ledger(cache_dir);epoch=engine_epoch()
        except (OSError,ValueError,sqlite3.Error):
            if ledger is not None:ledger.close()
            ledger=None
    last=ledger.previous_full(group) if ledger else 0
    full=bool(getattr(job,'force_full',False)) or not epoch or not ledger or not 0<=now-last<WEEK
    reviewer=getattr(backend,'_shield',None)
    review_candidates=reviewer.review_candidates() if reviewer is not None and hasattr(reviewer,'review_candidates') else {}
    verified={}
    reused=[];stats=dict(mode='full' if full else 'incremental',cache_hits=0,streams=0,epoch_changes=0);job.scan_plan=stats
    def task(item,use_cache,stamp):
        path,size=item
        try:
            with backend._scheduled_open(job,path,size) as f:
                current=fingerprint(f)
                def stable():
                    if fingerprint(f)!=current:return False
                    with backend._scheduled_open(job,path,size) as reopened:
                        return fingerprint(reopened)==current
                if use_cache and path not in review_candidates and ledger.hit(group,path,current,stamp,now) and stable(): return ('cached','',None)
                # The installed INSTREAM helper closes its reader; retain the original for identity checks.
                with os.fdopen(os.dup(f.fileno()),'rb',buffering=0) as scan_reader:
                    scan_reader.seek(0)
                    result=backend.scan_stream(path,scan_reader,size)
                if result.startswith('stream: Heuristics.Limits.Exceeded') and result.endswith(' FOUND'):return ('limited','Exceeds scanner inspection limit',None)
                if result.endswith(' FOUND'):return ('found',result.split(':',1)[-1].rsplit(' FOUND',1)[0].strip(),None)
                if result!='stream: OK':return ('error',result or 'Scanner returned no verdict',None)
                if not stable():return ('error','File changed during scan; clean result not accepted',None)
                return ('clean','',current)
        except (OSError,sqlite3.Error) as e:return ('error',str(e),None)
    def candidates():
        for path,size in items:
            if size<=backend.MAX_STREAM_BYTES: yield path,size;continue
            job.skipped+=1;job.files_scanned+=1;job.bytes_scanned+=size
            backend._zs_ledger.observe(job,{'file':str(path),'reason':'Exceeds stream limit','size':size},backend.record_limited)
    try:
        def pass_files(files,use_cache,stamp,recheck=False):
            for (path,size),(kind,detail,identity) in bounded(files,workers,lambda it:task(it,use_cache,stamp),job.cancel_event.is_set):
                job.current_file=str(path)
                if not recheck:
                    job.files_scanned+=1;job.bytes_scanned+=size
                if kind=='cached':reused.append((path,size));stats['cache_hits']+=1;continue
                stats['streams']+=1
                if kind=='found':
                    job.infected+=1;job.detections.append(dict(scan_id=job.scan_id,file=str(path),signature=detail,size=size))
                elif kind=='limited':
                    job.skipped+=1;backend._zs_ledger.observe(job,{'file':str(path),'reason':detail,'size':size},backend.record_limited)
                elif kind=='error':
                    job.errors+=1;backend.record_limited(job.error_details,{'file':str(path),'error':detail})
                elif identity is not None:
                    if ledger is not None and stamp:ledger.store(group,path,identity,stamp,now)
                    if path in review_candidates:verified[path]=(size,identity)
        pass_files(candidates(),not full,epoch)
        if not job.cancel_event.is_set() and epoch and engine_epoch()!=epoch:
            stats['epoch_changes']+=1; stats['cache_hits']=0
            if reused:pass_files(reused,False,None,True)
            # Mark the receipt incomplete for the new generation, to require a full retry next time.
            if ledger:ledger.db.execute('DELETE FROM sweep WHERE bucket=?',(group,))
            job.errors+=1;backend.record_limited(job.error_details,{'file':'','error':'ClamAV signatures changed during scan; full recheck due next scheduled run'})
        if job.cancel_event.is_set():job.status='cancelled'
        elif job.infected:job.status='infected'
        elif job.errors:job.status='failed'
        else:job.status='clean'
        if ledger:ledger.complete(group,job.scan_id,job.status,stats,full and bool(epoch) and job.status in ('clean','infected') and not job.errors,int(time.time()))
        # Never treat cache hits, partial, cancelled, changed-epoch, or error
        # results as remediation evidence. Re-open the identical path before
        # marking anything resolved; incoming retries remain an independent route.
        if job.status=='clean' and epoch and not stats['epoch_changes']:
            for path,(size,identity) in verified.items():
                try:
                    with backend._scheduled_open(job,path,size) as f:
                        if fingerprint(f)==identity:reviewer.resolve_scheduled(review_candidates[path],identity,job.scan_id)
                except (OSError,sqlite3.Error,ValueError):pass
    finally:
        if ledger is not None:ledger.close()
