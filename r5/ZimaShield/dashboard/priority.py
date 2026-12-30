"""Adapter for the sole scan worker. Call only under its existing job lock."""
import os,time,stat,contextlib,re
from watch import mount
def reason(st,maximum):
    if stat.S_ISLNK(st.st_mode):return "Symbolic link"
    if not stat.S_ISREG(st.st_mode):return 'Not a regular file'
    if st.st_nlink!=1:return 'Multiple hard links'
    if st.st_size>maximum:return 'Exceeds stream limit'
    return ''
def fingerprint(st):
    return st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns
def clean_identity(st):
    return (st.st_dev,st.st_ino,st.st_mode,st.st_nlink,st.st_size,st.st_mtime_ns,st.st_ctime_ns)

def checked(rootfd,parts,exclude,maximum,scan,stable_detection=None,stable_clean=None):
    if not parts or any(not p or '/' in p or p in ('.','..') or exclude(p) for p in parts):
        return 'skip','Excluded by policy'
    with contextlib.ExitStack() as stack:
        fd=rootfd
        for i,p in enumerate(parts):
            flags=os.O_NOFOLLOW|(os.O_PATH if i==len(parts)-1 else os.O_DIRECTORY)
            fd=os.open(p,flags,dir_fd=fd);stack.callback(os.close,fd)
            if mount(fd)!=mount(rootfd):return 'skip','Different mount'
        st=os.fstat(fd);why=reason(st,maximum)
        if why:return 'skip',why
        with open('/proc/self/fd/'+str(fd),'rb',buffering=0) as src:
            if fingerprint(os.fstat(src.fileno()))!=fingerprint(st):return 'retry','Changed before scan'
            if src.read(16)==b'SQLite format 3\x00':return 'skip','SQLite database'
            src.seek(0)
            result=scan(src,st.st_size)
            if src.tell()!=st.st_size:return 'error','Incomplete scanner stream'
            if isinstance(result,str) and result.startswith('stream: Heuristics.Limits.Exceeded') and result.endswith(' FOUND'):return 'skip','Exceeds scanner inspection limit'
            found=isinstance(result,str) and re.fullmatch(r'stream: [^\x00\r\n]+ FOUND',result) is not None
            if found:
                if stable_detection is not None and fingerprint(os.fstat(src.fileno()))==fingerprint(st):stable_detection(fingerprint(st))
                return 'detection',result
            if fingerprint(os.fstat(src.fileno()))!=fingerprint(st):return 'retry','Changed during scan'
            if result!='stream: OK':return 'error','Invalid scanner response'
            # Re-open the actual path through pinned directory FDs. A stable open
            # descriptor alone is insufficient if a path was replaced or moved.
            current=rootfd
            try:
                for i,p in enumerate(parts):
                    flags=os.O_NOFOLLOW|(os.O_PATH if i==len(parts)-1 else os.O_DIRECTORY)
                    current=os.open(p,flags,dir_fd=current);stack.callback(os.close,current)
                    if mount(current)!=mount(rootfd):return 'retry','Path mount changed during scan'
                if clean_identity(os.fstat(current))!=clean_identity(st):return 'retry','Path changed during scan'
            except OSError:return 'retry','Path unavailable after scan'
            if stable_clean is not None:stable_clean(clean_identity(st))
            return 'clean',''
def service(watcher,roots,exclude,maximum,scan,record,limit=4,dedup=False,ready=None):
    """Single-threaded between deep files and when idle. record must commit before dequeue."""
    watcher.poll()
    if watcher.gap:return
    cutoff=time.monotonic()-3
    # Urgent Dropbridge arrivals must not sit behind a bulk Downloads batch.
    from collections import deque
    incoming,other=deque(),deque()
    for k,t in watcher.pending.items():
        if t<=cutoff:(incoming if k[0]=='incoming' else other).append(k)
    selected=[]
    streak=getattr(watcher,'incoming_streak',0)
    while len(selected)<limit and (incoming or other):
        if incoming and (not other or streak<3):
            selected.append(incoming.popleft()); streak=min(streak+1,3)
        else:
            selected.append(other.popleft()); streak=0
    if not selected: return
    if ready is not None and not ready():return False
    watcher.incoming_streak=streak
    for key in selected:
        label,parts=key
        evidence=[]
        try:kind,detail=checked(roots[label],parts,exclude,maximum,scan,evidence.append if dedup else None,evidence.append if dedup else None)
        except Exception as exc:kind,detail='error','File access or scanner failed ('+type(exc).__name__+')'
        if evidence and kind in ('clean','detection'):record(label,parts,kind,detail,file_identity=evidence[0])
        else:record(label,parts,kind,detail)
        del watcher.pending[key]
        if not hasattr(watcher,'attempts'):watcher.attempts={}
        if kind in ('error','retry'):
            attempt=watcher.attempts.get(key,0)+1
            if attempt<4:
                watcher.attempts[key]=attempt
                watcher.pending[key]=time.monotonic()+2**attempt
            else:watcher.attempts.pop(key,None)
        else:watcher.attempts.pop(key,None)
    return True
def restore_compare(original,restored):
    """Compare two authorised, individually selected regular file descriptors."""
    import hashlib
    a,b=os.fstat(original),os.fstat(restored)
    if any(not stat.S_ISREG(s.st_mode) or not s.st_size for s in (a,b)) or os.path.samestat(a,b):return False
    def digest(fd):
        h=hashlib.sha256();pos=0
        while chunk:=os.pread(fd,1048576,pos):
            h.update(chunk);pos+=len(chunk)
        return h.digest()
    return digest(original)==digest(restored) and all(fingerprint(os.fstat(fd))==fingerprint(st) for fd,st in [(original,a),(restored,b)])
