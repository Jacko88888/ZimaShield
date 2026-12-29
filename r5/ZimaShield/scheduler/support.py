
# Scheduled scans: constrained mirrors of the approved data roots only.
import hmac as _hmac
import re as _re
import stat as _stat
from contextlib import contextmanager as _ctx
_SBASE = Path('/scheduled-scan')
_SMS = 100 * 1024 * 1024
_SDIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_SFILE = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
_SDENY = frozenset(('quarantine','.quarantine','system','system32','etc','proc','sys','dev','lost+found','docker-root','overlay2','containerd','buildkit','containers','volumes','pgdata','postgresql','mysql','mariadb','redis','mongodb','redis-data','.git','thumbs.db','desktop.ini','.ds_store','.snapshots','@eaDir'.casefold()))
_SEXT = ('.db','.db-wal','.db-shm','.db-journal','.sqlite','.sqlite3','.sqlite-wal','.sqlite-shm','.sqlite-journal','.sqlite3-wal','.sqlite3-shm','.sqlite3-journal','.ldb','.rdb','.ibd','.mdb','.accdb','.part','.crdownload')

def _skip_scheduled(name):
    n=name.casefold()
    return exclusion_reason(name) or ('Excluded system, database, quarantine or partial file' if n in _SDENY or n.endswith(_SEXT) else None)

def _mid(fd):
    return next(int(l.split()[1]) for l in Path('/proc/self/fdinfo',str(fd)).read_text().splitlines() if l.startswith('mnt_id:'))

@_ctx
def _root_s(p,expected):
    fd=os.open(p,_SDIR)
    try:
        if _mid(fd)==expected[1] or os.fstat(fd).st_ino!=expected[0]:
            raise OSError('Approved scan mount is missing or changed')
        yield fd
    finally: os.close(fd)

def _mount_expect(p,inode):
    par=os.open(p.parent,_SDIR)
    try: expected=(inode,_mid(par))
    finally: os.close(par)
    with _root_s(p,expected): pass
    return expected

def _describe_scheduled(group,slot):
    sc=json.loads(Path('/clamav-schedule-profiles.json').read_text())
    if not isinstance(group,str) or not isinstance(slot,str) or group not in sc or not _re.fullmatch(r'[0-9]{12}',slot):
        raise ValueError('Invalid schedule group or slot')
    paths={}
    for item in sc[group]:
        k=item['slug']; assert _re.fullmatch('[a-z]+',k)
        p=_SBASE/k; paths[p]=_mount_expect(p,item['inode'])
    return ('sched-'+group+'-'+slot, paths)

def _authorized_scheduler():
    token=Path('/clamav-schedule.key').read_text().strip()
    supplied=request.headers.get('X-ClamAV-Schedule','')
    return bool(token) and supplied.isascii() and _hmac.compare_digest(token,supplied)

def _scheduled_index(job):
    files=[]
    def skipped(p,reason):
        job.skipped+=1; record_limited(job.skipped_details,{'file':str(p),'reason':reason})
    def failure(p,exc):
        job.errors+=1; record_limited(job.error_details,{'file':str(p),'error':str(exc)})
    def walk(fd,p,mid):
        if job.cancel_event.is_set():return
        try:
            with os.scandir(fd) as it: entries=sorted(it,key=lambda e:e.name)
            for e in entries:
                if job.cancel_event.is_set():return
                dest=p/e.name; reason=_skip_scheduled(e.name)
                if reason:skipped(dest,reason);continue
                try:
                    st=os.stat(e.name,dir_fd=fd,follow_symlinks=False)
                    if _stat.S_ISDIR(st.st_mode):
                        child=os.open(e.name,_SDIR,dir_fd=fd)
                        try:
                            if _mid(child)!=mid:skipped(dest,'Nested mount');continue
                            walk(child,dest,mid)
                        finally:os.close(child)
                    elif _stat.S_ISREG(st.st_mode) and st.st_nlink==1 and st.st_size<=_SMS:
                        a=os.open(e.name,_SFILE,dir_fd=fd)
                        try:
                            z=os.fstat(a)
                            if _mid(a)!=mid or not _stat.S_ISREG(z.st_mode) or z.st_nlink!=1 or z.st_size>_SMS:
                                skipped(dest,'Mount boundary or file changed');continue
                            if os.read(a,16)==b'SQLite format 3\x00':skipped(dest,'SQLite database');continue
                            files.append((dest,z.st_size));job.files_total+=1;job.bytes_total+=z.st_size
                        finally:os.close(a)
                    else:skipped(dest,'Not a single-link regular file within stream limit')
                except OSError as e:failure(dest,e)
        except OSError as e:failure(p,e)
    for root,expect in job.scheduled_paths.items():
        with _root_s(root,expect) as fd:walk(fd,root,_mid(fd))
    return files

@_ctx
def _scheduled_open(job,p,size):
    root=next((r for r in job.scheduled_paths if p.is_relative_to(r)),None)
    if root is None: raise OSError('Not an approved root')
    parts=p.relative_to(root).parts
    if not parts or any(t in ('.','..') or _skip_scheduled(t) for t in parts):raise OSError('Excluded path')
    with _root_s(root,job.scheduled_paths[root]) as origin:
        mid=_mid(origin); fd=os.dup(origin)
        try:
            for name in parts[:-1]:
                nf=os.open(name,_SDIR,dir_fd=fd);os.close(fd);fd=nf
                if _mid(fd)!=mid:raise OSError('Nested mount')
            a=os.open(parts[-1],_SFILE,dir_fd=fd)
            with os.fdopen(a,'rb') as f:
                z=os.fstat(a)
                if _mid(a)!=mid or not _stat.S_ISREG(z.st_mode) or z.st_nlink!=1 or z.st_size!=size or size>_SMS: raise OSError('File changed or crossed a mount boundary')
                if f.read(16)==b'SQLite format 3\x00': raise OSError('SQLite database')
                f.seek(0);yield f
        finally: os.close(fd)
