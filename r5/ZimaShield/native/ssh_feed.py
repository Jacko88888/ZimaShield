"""Optional SSH aggregate adapter. A separately owner-approved host collector is required.
No raw host logs, host journal mount, command execution or host credentials enter the app.
"""
import json,os,stat,time
from pathlib import Path

def verified_count(path,now=None):
    now=int(time.time()) if now is None else now
    fd=os.open(Path(path),os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        st=os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_mode&0o022 or st.st_nlink!=1 or st.st_size>2048:raise ValueError('Unsafe SSH aggregate')
        v=json.loads(f.read(2049))
    if set(v)!={'schema','source','ts','window_start','window_end','failures','complete'} or v['schema']!=1 or v['source']!='host-sshd-journal' or v['complete'] is not True:raise ValueError('SSH source unverified or incomplete')
    if any(type(v[k]) is not int for k in ('ts','window_start','window_end','failures')):raise ValueError('Invalid SSH aggregate')
    if not 0<=now-v['ts']<=45 or not 0<=v['ts']-v['window_end']<=5 or v['window_end']-v['window_start']!=300 or not 0<=v['failures']<=500:raise ValueError('SSH aggregate stale or invalid')
    return v['failures']

def verified_status(path,now=None):
    """Read root-owned, short-lived network-SSH evidence; inactive is not a zero failure count."""
    now=int(time.time()) if now is None else now
    fd=os.open(Path(path),os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        st=os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_mode&0o022 or st.st_nlink!=1 or st.st_size>2048:raise ValueError('Unsafe SSH status')
        v=json.loads(f.read(2049))
    fields={'schema','source','ts','window_start','window_end','state','failures','complete','network_listener','service_state'}
    if set(v)!=fields or v['schema']!=2 or v['source']!='host-network-ssh-v2' or v['complete'] is not True:raise ValueError('SSH evidence unavailable or incomplete')
    if any(type(v[k]) is not int for k in ('ts','window_start','window_end')) or not 0<=now-v['ts']<=45 or not 0<=v['ts']-v['window_end']<=5 or v['window_end']-v['window_start']!=300:raise ValueError('SSH evidence stale or malformed')
    if v['state']=='inactive' and v['network_listener'] is False and v['service_state']=='disabled' and v['failures'] is None:return 'inactive'
    if v['state']=='active' and v['network_listener'] is True and v['service_state']=='listening' and type(v['failures']) is int and 0<=v['failures']<=500:return v['failures']
    raise ValueError('SSH network state or journal coverage unavailable')
