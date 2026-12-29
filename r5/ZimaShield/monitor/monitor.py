"""Run only on trusted host. No socket server, app mutations or shell commands."""
import os,sys,time,subprocess,tempfile,json,re,ssl,http.client,stat
from pathlib import Path
from urllib.parse import urlsplit
import inventory
import incidents
def failed(lines):
    rows=[json.loads(v) for v in lines if v.strip()]
    if len(rows)>=500:raise ValueError()
    return sum(bool(re.search('Failed (?:password|publickey)|authentication failure|Invalid user',r.get('MESSAGE',''))) for r in rows)
def ssh_records(since,limit):
    p=subprocess.run(['journalctl','--no-pager','-q','-o','json','--since='+since,
                      '-n',str(limit),'-t','sshd','-t','sshd-session','_SYSTEMD_UNIT=sshd.service'],
                     capture_output=True,timeout=6,check=True)
    if p.stderr:raise ValueError('SSH log query warned')
    return p.stdout.splitlines()
def journal():
    rows=ssh_records('-5min',500)
    # Empty five-minute windows are normal, but an empty source is not evidence of no failures.
    if not rows and not ssh_records('-24h',1):
        raise ValueError('No SSH journal coverage independently observed')
    return failed(rows)
def atomic(path,obj):
    fd,tmp=tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd,'w') as f:
            json.dump(obj,f,allow_nan=False);f.flush();os.fchmod(f.fileno(),0o640)
        os.replace(tmp,path)
    finally:Path(tmp).unlink(missing_ok=True)
def load(path,private=False):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        s=os.fstat(fd)
        if not stat.S_ISREG(s.st_mode) or s.st_size>131072 or s.st_nlink!=1:raise ValueError()
        if private and (s.st_uid!=os.geteuid() or s.st_mode&0o077):raise ValueError()
        return json.loads(f.read(131073))
def sample(old,cfg,feed,now,queue=None):
    warnings=[];checks=[];items=[];ok=False
    try:
        old=inventory.update(old,inventory.collect(),now);ok=True
        for d in old['items']:
            items.append(dict(name=d['name'],priority=d['priority'],condition=d['condition'],flags=[inventory.LABELS[i] for i in d['flags']]+d['extra']))
            if d['condition'] in ('restarting','unhealthy'):warnings.append(d['name']+' · '+d['condition'])
        if any(now-900<t<=now for t,msg in old['alerts']):warnings.append('Recent container changes. Review Docker events.')
    except Exception:warnings.append('Docker inventory unavailable')
    try:
        n=journal()
        if n=='inactive':
            checks.append(['SSH monitoring','Inactive','Verified network SSH disabled; no TCP listener'])
        else:
            if type(n)!=int or n<0:raise ValueError('Invalid SSH source')
            checks.append(['SSH journal',str(n)+' failure messages in five minutes','Verified log coverage'])
            if n:warnings.append('SSH authentication failures in the last five minutes')
    except Exception:
        checks.append(['SSH monitoring','Unavailable','Review incident coverage warning'])
    try:
        v=load(feed)
        if type(v['ts'])!=int or abs(now-v['ts'])>120:raise ValueError()
        count=v['detections'];seq=v.get('detection_id')
        if type(count)!=int or count<0:raise ValueError()
        if type(seq)!=int or seq<count:
            seq=None
            if queue is not None:warnings.append('Detection event ID missing. Alert coverage limited.')
        if queue is not None:queue.observe(count,seq)
        for k,msg in [('gap','File watch gap. Run a catch-up scan.'),('burst','Rapid file changes detected'),('detections','Detection recorded. Review scan details.'),('errors','Scanner reported errors')]:
            if v[k]:warnings.append(msg)
        checks.append(['Incoming queue',str(int(v['pending']))+' pending','Event driven'])
    except Exception:warnings.append('Fresh file monitoring status unavailable')
    age=now-int(cfg.get('restore_verified_at',0))
    if cfg.get('restore_evidence_validated') is not True or not 0<=age<=30*86400:warnings.append('No verified restore test within 30 days')
    else:checks.append(['Backup recovery sample','Verified database and synthetic-file restoration','Sample only; not full-system or offsite recovery'])
    events=[[t,msg[:350]] for t,msg in old.get('alerts',[])[:20]]
    return old,dict(schema=1,ts=now,warnings=warnings,events=events,docker=items,dockerOK=ok,checks=checks,resolved=cfg.get('resolved',[]))
def main(config):
    cfg=load(config,True);old={};base=None;next_dashboard=0
    output=Path(cfg['state'])
    if output.parent.stat().st_uid!=os.geteuid() or not output.is_absolute() or output.name!='shield-state.json' or output.parent.stat().st_mode&0o022:raise ValueError('Private output required')
    ledger=incidents.Ledger(Path(os.environ.get('ZIMASHIELD_INCIDENT_LEDGER_DIR',str(output.parent)))/'incidents-v2.sqlite3')
    try:
        while True:
            now=int(time.time());mono=time.monotonic()
            if base is None or mono>=next_dashboard:
                cfg=load(config,True)
                if Path(cfg['state'])!=output:raise ValueError('Unexpected monitor output change')
                old,base=sample(old,cfg,cfg['feed'],now,None)
                next_dashboard=mono+30
            send=None
            try:
                account_policy=json.loads(incidents.get_unix(incidents.DASHBOARD,'/internal/policy')).get('policy')
            except Exception:account_policy=None
            if cfg.get('ntfy') and account_policy and account_policy.get('phone_requested'):
                enrollment=os.environ.get('ZIMASHIELD_RECEIPT_ENROLMENT')
                send=incidents.PrivateTransport(cfg['ntfy'],cfg['token'],enrollment) if enrollment else lambda title,body,priority:incidents.publish(cfg['ntfy'],cfg['token'],title,body,priority)
            coverage,checks,counts=incidents.tick(ledger,cfg,now,lambda p:load(p),journal,send)
            state=dict(base);state['warnings']=list(base['warnings']);state['checks']=list(base['checks'])
            if coverage:state['warnings'].append('Security incident coverage limited: '+', '.join(coverage))
            if counts.get('uncertain'):state['warnings'].append('A phone alert delivery is uncertain; no automatic duplicate was sent')
            state['checks'].append(['Phone alerts','New security incidents only' if send else 'Private topic required','Pending '+str(counts.get('pending',0))+'; uncertain '+str(counts.get('uncertain',0)) if send else 'Disabled'])
            state['checks'].append(['Incident sources',str(len(checks))+' verified','Critical checks each cycle'])
            state['alert_policy']='incident-only-v3' if os.environ.get('ZIMASHIELD_RECEIPT_ENROLMENT') else 'incident-only-v2';state['alert_state']=counts
            atomic(output,state)
            # No five-minute coalescing delay for genuine critical events.
            time.sleep(10)
    finally:ledger.close()
def probe(config):
    cfg=load(config,True);output=Path(cfg['state'])
    # Source verification under production-equivalent service restrictions;
    # disposable ledger and NO publisher, no persistent baseline mutation.
    with tempfile.TemporaryDirectory(prefix='incident-probe.',dir=output.parent) as path:
        l=incidents.Ledger(Path(path)/'test.sqlite3')
        try:
            coverage,checks,counts=incidents.tick(l,cfg,int(time.time()),lambda p:load(p),journal,None)
            print(json.dumps({'checks':checks,'coverage':coverage,'outbox':counts}))
            if coverage:raise RuntimeError('Critical source probe failed')
        finally:l.close()
if __name__=='__main__':
    if len(sys.argv)==3 and sys.argv[1]=='--probe':probe(sys.argv[2])
    elif len(sys.argv)==2:main(sys.argv[1])
    else:raise SystemExit('Usage: monitor.py [--probe] config')
