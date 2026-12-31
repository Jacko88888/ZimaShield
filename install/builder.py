"""Create the offline installer from the R5 package."""
from pathlib import Path
import json, base64, re, sys
HERE=Path(__file__).resolve().parent
APP=HERE.parent/'r5/ZimaShield/Apps/ZimaShield'
NATIVE_BASE='/DATA/AppData/${AppID:?ZimaOS graphical installer must provide an app data identity}'
PUBLIC_BASE='/DATA/AppData/zimashield-r52'
# Shared Unix-socket directories are app-owned persistence, never a host
# system/overlay directory or a protected data root. Readers remain read-only.
IPC={
    '/s':('app-io',{'dashboard':False,'gateway':True,'scheduler':True,'monitor':True}),
    '/n':('ntfy-io',{'ntfy-init':False,'ntfy':False,'gateway':True,'monitor':True}),
}
def validate_runtime_ipc(spec,base):
    if base not in (NATIVE_BASE,PUBLIC_BASE):raise ValueError('Unapproved runtime storage base')
    seen={target:set() for target in IPC}
    for service,definition in spec['services'].items():
        for mount in definition['volumes']:
            target=mount.get('target');source=mount.get('source')
            if not isinstance(target,str) or not isinstance(source,str):raise ValueError('Invalid volume mapping')
            # Check literal paths before comparing directory boundaries. Compose
            # may otherwise normalise a second mount onto an approved socket.
            for path in (source,target):
                if not path.startswith('/') or any(part in ('','.','..') for part in path.split('/')[1:]):
                    raise ValueError('Noncanonical bind path: '+service)
            for expected,(directory,roles) in IPC.items():
                shared=base+'/'+directory
                if (target.startswith(expected+'/') or source.startswith(shared+'/')
                    or shared.startswith(source.rstrip('/')+'/') or (source==shared and target!=expected)):
                    raise ValueError('Unexpected nested, broad or aliased runtime mount: '+service)
                if target!=expected:continue
                bind=mount.get('bind')
                if (service not in roles or service in seen[expected] or source!=shared
                    or mount.get('type')!='bind' or mount.get('read_only') is not roles[service]
                    or not isinstance(bind,dict) or bind.get('create_host_path') is not True):
                    raise ValueError('Unsafe or inconsistent Unix socket directory: '+service+' '+target)
                seen[expected].add(service)
    for target,(_,roles) in IPC.items():
        if seen[target]!=set(roles):raise ValueError('Missing Unix socket mount participants: '+target)
DAEMONS = {'scanner', 'dashboard', 'gateway', 'ntfy', 'scheduler', 'docker-collector', 'monitor'}
INIT_JOBS = {'bootstrap', 'ntfy-init'}

def validate_startup(spec):
    services = spec['services']
    if set(services) != DAEMONS | INIT_JOBS:
        raise ValueError('Unexpected service inventory')
    if services['dashboard'].get('network_mode') != 'service:scanner':
        raise ValueError('Dashboard must share the scanner network namespace')
    for name, service in services.items():
        expected = 'unless-stopped' if name in DAEMONS else 'on-failure:3'
        if service.get('restart') != expected or 'restart_policy' in service.get('deploy', {}):
            raise ValueError('Unexpected restart policy for ' + name)
        # Pin the reviewed dependency graph. Only setup jobs gate on completion.
        deps = {}
        if name in {'scanner', 'dashboard', 'gateway', 'ntfy-init'}:
            deps['bootstrap'] = {'condition': 'service_completed_successfully'}
        if name == 'ntfy':
            deps['ntfy-init'] = {'condition': 'service_completed_successfully'}
        if name == 'dashboard':
            deps['scanner'] = {'condition': 'service_started'}
        if service.get('depends_on', {}) != deps:
            raise ValueError('Unexpected startup dependency for ' + name)

def generate(digest):
    if not re.fullmatch('sha256:[0-9a-f]{64}',digest): raise ValueError('Expected R5 manifest digest')
    spec=json.loads((APP/'docker-compose.yml').read_text())
    validate_startup(spec)
    validate_runtime_ipc(spec,NATIVE_BASE)
    services=spec['services']
    spec['name']='zimashield-r5'
    image='ghcr.io/jacko88888/zimashield-r5@'+digest
    for svc in services.values():
        if svc['image']=='zimashield-native:0.7.0-lab-r5': svc['image']=image
        if '@sha256:' not in svc['image']: raise ValueError('Unpinned image')
        for m in svc['volumes']:
            if m['source'].startswith('/DATA/AppData/'):
                m['source']='/DATA/AppData/zimashield-r52/'+m['source'].split('}/',1)[1]
    validate_startup(spec)
    validate_runtime_ipc(spec,PUBLIC_BASE)
    services['docker-collector']['environment']={'ZIMASHIELD_LAB_PROJECT_ONLY':'1'}
    meta=spec['x-casaos']
    meta.update(id='io.zimashield.security.r5',title={'en_US':'ZimaShield R5'},icon='data:image/png;base64,'+base64.b64encode((APP/'icon.png').read_bytes()).decode(),version='0.7.0-r5.2')
    meta['tips']={'before_install':{'en_US':'Fresh amd64 test install only. Confirm the private IP, chosen HTTPS port, new state directory and existing read-only test folders. Keep the setup page open. The isolated Docker collector uses the privileged Docker socket.'}}
    template=(HERE/'setup.template').read_text()
    html=template.replace('__SPEC__',json.dumps(spec,separators=(',',':')).replace('<','\\u003c'))
    (HERE/'ZimaShield-Setup.html').write_text(html)
if __name__=='__main__': generate(sys.argv[1])
