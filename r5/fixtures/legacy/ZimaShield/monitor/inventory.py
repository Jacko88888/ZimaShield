import http.client,socket,time,json,re,threading,socketserver,sys
LABELS=['','privileged','Docker socket','broad writes','host network','all interfaces']
def classify(name,priv,net,ports,mounts,image='',started=''):
    sock=any(a.endswith('/docker.sock') or b.endswith('/docker.sock') or a in ['/','/run','/var/run'] for a,b,w in mounts)
    broad=any(w and (a in ['/','/DATA','/dev','/sys','/proc','/media','/etc','/var','/var/lib/docker','/DATA/AppData'] or re.fullmatch('/media/[^/]+',a)) for a,b,w in mounts)
    flags=[i for i,v in enumerate([False,priv,sock,broad,net=='host',any(h in ('','0.0.0.0','::') for h,p in ports)]) if v]
    detail='\n'.join(x for x in [image and 'Image  '+image,started and 'Started  '+started,'Network  '+net,'Published ports  '+(', '.join(sorted(p for h,p in ports)) or 'None listed'),'Mounts  /  source → destination',*sorted(('RW  ' if w else 'RO  ')+a+' → '+b for a,b,w in mounts)] if x)
    return dict(name=name.lstrip('/'),flags=flags,priority='High' if priv or sock else 'Review' if flags else 'Info',detail=detail)
def order(rows):
    return sorted(rows,key=lambda r:({'High':0,'Review':1,'Info':2}[r['priority']],-len(r['flags']),r['name']))

class Unix(http.client.HTTPConnection):
    def connect(self):
        self.sock=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
        self.sock.settimeout(5)
        self.sock.connect('/var/run/docker.sock')

def get(path):
    client=Unix('localhost')
    try:
        client.request('GET',path)
        res=client.getresponse()
        if res.status!=200:raise RuntimeError('Docker query failed')
        data=res.read(8388609)
        if len(data)>8388608:raise ValueError('Response too large')
        return json.loads(data)
    finally:client.close()

def collect():
    ver=get('/version')['ApiVersion']
    if not re.fullmatch(r'1[.]\d{2,3}',ver):raise ValueError('API version')
    base='/v'+ver+'/containers/'
    def ids():
        result=[x['Id'] for x in get(base+'json')]
        if len(set(result))!=len(result) or not all(re.fullmatch('[a-f0-9]{64}',i) for i in result):raise ValueError('Invalid inventory')
        return sorted(result)
    before=ids()
    rows=[]
    for ident in before:
        obj=get(base+ident+'/json')
        if obj['Id']!=ident:raise ValueError('ID mismatch')
        cfg=obj['HostConfig']
        st=obj['State']
        name,priv,net=obj['Name'],cfg['Privileged'],cfg['NetworkMode']
        pubs,mounts=obj['NetworkSettings']['Ports'],obj['Mounts']
        image,start,running=obj['Config']['Image'],st['StartedAt'],st['Running']
        pid,caps,opts=cfg.get('PidMode'),cfg.get('CapAdd'),cfg.get('SecurityOpt')
        restarts,health,restarting,digest=obj['RestartCount'],(st.get('Health') or {}).get('Status'),st['Restarting'],obj['Image']
        if not running: raise RuntimeError('Inventory changed')
        ports=[]
        for target,bindings in (pubs or {}).items():
            for b in bindings or []:
                h=b['HostIp']
                ports.append((h,('['+h+']' if ':' in h else h)+':'+b['HostPort']+' → '+target))
        row=classify(name,priv,net,ports,[(m.get('Source',''),m['Destination'],m['RW']) for m in mounts or []],image,start)
        extra=[]
        if pid=='host':extra.append('Host PID namespace')
        for cap in sorted(caps or []):
            if cap.upper().removeprefix('CAP_') in ('ALL','SYS_ADMIN','SYS_MODULE','SYS_PTRACE','NET_ADMIN','DAC_READ_SEARCH','BPF'):
                extra.append('Added capability '+cap)
        for opt in sorted(opts or []):
            if opt.replace(':','=') in ('seccomp=unconfined','apparmor=unconfined','label=disable'):
                extra.append(opt)
        condition='restarting' if restarting else health or 'no health check'
        if extra:row['priority']='High'
        row.update(extra=extra,condition=condition,restarts=restarts,digest=digest,
                   bindings=sorted(p for h,p in ports),writes=sorted(m.get('Source','')+' → '+m['Destination'] for m in mounts or [] if m['RW']))
        row['detail']+='\nHealth  '+condition+' · Docker restart count  '+str(restarts)+'\nImage ID  '+digest
        rows.append(row)
    if before!=ids() or len({r['name'] for r in rows})!=len(rows):raise RuntimeError('Inventory changed')
    return order(rows)
def alerts(before,after,ts):
    out=[]
    for name,b in after.items():
        a=before.get(name,{})
        reasons=[]
        if b.get('condition') in ('unhealthy','restarting') and a.get('condition')!=b['condition']:
            reasons.append(b['condition'])
        if a and b.get('restarts',0)>a.get('restarts',0):reasons.append('Docker restart count increased')
        if a and b.get('digest')!=a.get('digest'):reasons.append('Image ID changed')
        if not a:reasons.append('New running container')
        reasons.extend('Added '+LABELS[k] for k in sorted(set(b['flags'])-set(a.get('flags',[]))))
        for key,label in [('extra','Access'),('bindings','New port'),('writes','New writable mount')]:
            diff=sorted(set(b.get(key,[]))-set(a.get(key,[])))
            if diff:reasons.append(label+' · '+', '.join(diff))
        if reasons:out.append([ts,name+' · '+' · '.join(reasons)])
    for name in sorted(before.keys()-after.keys()):out.append([ts,name+' · Left running inventory'])
    return out

def update(old,items,ts):
    before={x['name']:x for x in old.get('items',[])}
    after={x['name']:x for x in items}
    changes=[]
    if not old: changes.append('Initial inventory · %d running'%len(items))
    else:
        for name in sorted(set(before)|set(after)):
            a,b=before.get(name),after.get(name)
            if a==b:continue
            if not a: msg='Entered running inventory'
            elif not b: msg='Left running inventory'
            else:
                deltas=[('Added ' if j in b['flags'] else 'Removed ')+LABELS[j] for j in sorted(set(a['flags'])^set(b['flags']))]
                msg=', '.join(deltas) or 'Configuration, image, start time or health changed'
            changes.append(name+' · '+msg)
        if old.get('error'):changes.insert(0,'Collection recovered')
    warnings=alerts(before,after,ts) if old else [[ts,b['name']+' · '+b['condition']] for b in items if b.get('condition') in ('unhealthy','restarting')]
    return dict(sample=old.get('sample',0)+1,watch=True,serial=old.get('serial',0)+len(warnings),alerts=(warnings+old.get('alerts',[]))[:200],items=items,ts=ts,error=False,live=True,events=([[ts,m] for m in changes]+old.get('events',[]))[:200])
