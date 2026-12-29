"""Generate a private-review Compose with safe, explicit mounts and no unpublished registry dependency.
Render local test with AppID explicitly passed; the native UI must verify its AppID substitution.
"""
import json,sys
from pathlib import Path
from scope import SLOTS
BASE='/DATA/AppData/${AppID:?ZimaOS graphical installer must provide an app data identity}'
# Terminal-free native distribution still requires a verified built image; this is a local private-review tag.
IMAGE='zimashield-native:0.7.0-lab-r5'
CLAM='clamav/clamav@sha256:f911d3fd6d760baee16f8438d6c55611a01abc0270f6acda4d0383ad06f31c96'
NGINX='nginx@sha256:1881968aff6f7cdcc4b888c00a11f4ce241ad7ec957e0cb4a9e19e93a3ff87ea'
NTFY='binwiederhier/ntfy@sha256:f2419f405127afa868f10985c1a41449e673477cee1eb19994339a5ae8b592e7'
def bind(src,dst,ro=True,create=True):
 return {'type':'bind','source':src,'target':dst,'read_only':ro,'bind':{'create_host_path':create}}
def m(name,dst,ro=True):return bind(BASE+'/'+name,dst,ro)
def shared(name,dst,ro=True):return m(name,dst,ro)
def safe(image,network='none',restart='unless-stopped',memory='256m',caps=None):
 d={'image':image,'network_mode':network,'restart':restart,'read_only':True,'security_opt':['no-new-privileges:true'],'cap_drop':['ALL'],'tmpfs':['/tmp:mode=1777,size=64m'],'mem_limit':memory}
 if caps:d['cap_add']=caps
 return d
def wait(path,cmd,preflight=''):return ['sh','-ec',f'i=0; while [ ! -s {path} ]; do i=$$((i+1)); [ "$$i" -lt 120 ] || exit 1; sleep 2; done; {preflight} exec {cmd}']
def build():
 ds=('bootstrap','app-config','gateway','ca-private','public','scanner-config','ntfy-config','ntfy-seed','ntfy-token','enrolment')
 b=dict(safe(IMAGE,'host','on-failure:3','256m'),entrypoint=['python','-B','/app/native/bootstrap.py'],volumes=[m(n,'/native/'+n,False) for n in ds],environment={'ZIMASHIELD_OWNER_CLAIM_SHA256':'','ZIMASHIELD_LAN_IP':'','ZIMASHIELD_LAN_CIDR':'','ZIMASHIELD_TUNNEL_IP':'','ZIMASHIELD_TUNNEL_CIDR':'','ZIMASHIELD_TUNNEL_IFACE':'tun0'})
 # Bootstrap success exits; runtime services independently verify required ready-file prerequisites.
 scanner=dict(safe(CLAM,'bridge',memory='4g',caps=['CHOWN','DAC_OVERRIDE','FOWNER','SETUID','SETGID']),entrypoint=wait('/bootstrap/ready.json','sh /cfg/start.sh','sha256sum -c /bootstrap/scanner.sha256;'),volumes=[m('bootstrap','/bootstrap'),m('scanner-config','/cfg'),m('signatures','/var/lib/clamav',False)],cpus=2,depends_on={'bootstrap':{'condition':'service_completed_successfully'}})
 # The vendor healthcheck resolves localhost to ::1, but our scanner intentionally binds IPv4.
 scanner['healthcheck']={'test':['CMD-SHELL','test "$$(echo PING | nc -w 3 127.0.0.1 3310)" = PONG'],'interval':'30s','timeout':'5s','retries':3,'start_period':'6m'}
 scanner['tmpfs']+=['/var/run/clamav:mode=1777,size=16m','/var/log/clamav:mode=1777,size=16m']
 # Users edit each distinct /scheduled-scan mapping through ZimaOS app settings BEFORE scanning.
 # Default placeholders deliberately expose no user data and never count as protected roots.
 scan=[m('slots/'+s,'/scheduled-scan/'+s,True) for s in SLOTS]
 app=dict(safe(IMAGE,'service:scanner',memory='768m'),entrypoint=['python','-B','/app/native/entry.py'],environment={'PYTHONPATH':'/app/native:/app/dashboard','CLAMAV_HOST':'127.0.0.1','ZIMASHIELD_SCHEDULED_BULK':'2','ZIMASHIELD_SCAN_CACHE':'/scan-cache','ZIMASHIELD_SIGNATURE_DIR':'/clamav-signatures','TZ':'UTC'},volumes=[m('bootstrap','/bootstrap'),m('app-config','/app-config',False),m('data','/data',False),m('cache','/scan-cache',False),m('app-io','/s',False),m('feed','/shield-feed',False),m('signatures','/clamav-signatures'),m('scanner-config','/scanner-config'),m('slots','/native-placeholders'),m('enrolment','/enrolment'),m('ntfy-health','/ntfy-health'),m('scope-proof','/scope-proof')]+scan,cpus=1,depends_on={'scanner':{'condition':'service_started'},'bootstrap':{'condition':'service_completed_successfully'}})
 gateway=dict(safe(NGINX,'host',memory='128m',caps=['SETUID','SETGID','CHOWN']),entrypoint=wait('/bootstrap/ready.json',"nginx -c /gateway/nginx.conf -g 'daemon off;'",'sha256sum -c /bootstrap/gateway.sha256; nginx -t -c /gateway/nginx.conf;'),volumes=[m('bootstrap','/bootstrap'),m('gateway','/gateway'),m('app-io','/s'),m('reports','/reports'),m('ntfy-io','/n')],depends_on={'bootstrap':{'condition':'service_completed_successfully'}})
 init=dict(safe(NTFY,restart='on-failure:3',memory='128m'),entrypoint=wait('/bootstrap/ready.json','sh /etc/ntfy/init.sh'),user='0:0',volumes=[m('bootstrap','/bootstrap'),m('ntfy-config','/etc/ntfy'),m('ntfy-seed','/seed',False),m('ntfy-token','/token',False),m('ntfy-db','/db',False),m('ntfy-io','/n',False)],depends_on={'bootstrap':{'condition':'service_completed_successfully'}})
 ntfy=dict(safe(NTFY,memory='128m'),entrypoint=wait('/token/ready','ntfy serve --config /etc/ntfy/server.yml'),user='0:0',volumes=[m('ntfy-config','/etc/ntfy'),m('ntfy-token','/token'),m('ntfy-db','/db',False),m('ntfy-io','/n',False)],depends_on={'ntfy-init':{'condition':'service_completed_successfully'}})
 scheduler=dict(safe(IMAGE,memory='128m'),entrypoint=['python','-B','/app/native/scheduler.py'],environment={'TZ':'UTC'},volumes=[m('app-config','/app-config'),m('app-io','/s'),m('scheduler-state','/scheduler-state',False)])
 # Raw socket remains root-equivalent even read-only; only this tiny no-network, non-listening collector holds it.
 collector=dict(safe(IMAGE,memory='128m'),entrypoint=['python','-B','/app/native/collector.py'],volumes=[bind('/var/run/docker.sock','/var/run/docker.sock',True,False),m('collector-output','/collector-output',False),m('scope-proof','/scope-proof',False)])
 monitor=dict(safe(IMAGE,memory='192m'),entrypoint=['python','-B','/app/native/native_monitor.py'],volumes=[m('bootstrap','/bootstrap'),m('app-config','/app-config'),m('app-io','/s'),m('data','/data'),m('feed','/shield-feed'),m('ntfy-token','/ntfy-token'),m('ntfy-io','/n'),m('enrolment','/enrolment'),m('ntfy-health','/ntfy-health',False),m('collector-output','/collector-output'),m('scheduler-state','/scheduler-state'),m('monitor-state','/monitor-state',False),m('reports','/reports',False)])
 services={'bootstrap':b,'scanner':scanner,'dashboard':app,'gateway':gateway,'ntfy-init':init,'ntfy':ntfy,'scheduler':scheduler,'docker-collector':collector,'monitor':monitor}
 # v2 store metadata: no custom runtime semantics or dependency on a public app-store until approved.
 metadata={'id':'io.zimashield.security','main':'gateway','index':'/static/zimashield/index.html','port_map':'8099','scheme':'https','icon':'./icon.png','title':{'en_US':'ZimaShield'},'tagline':{'en_US':'Private security monitoring and detection-only scanning'},'description':{'en_US':'Native graphical installation review. Private HTTPS, owner verification, read-only protected folders, independent phone credentials.'},'category':'Others','architectures':['amd64'],'version':'0.7.0','tips':{'before_install':{'en_US':'PRIVATE REVIEW: built local image required. In ZimaOS App Settings map actual protected folders to the seven named slots, keeping each mount read-only. Downloads and Incoming must be distinct. Generate a high-entropy one-time owner code with the offline pairing generator, paste only its SHA-256 digest into the bootstrap installer setting, and retain the code privately for setup. Trust only the verified public CA saved in AppData/public. No public service. Docker collector has root-equivalent read-only-mounted socket, isolated from the dashboard. SSH journal coverage requires a separate verified host-log integration.'}}}
 return {'name':'zimashield-native','services':services,'x-casaos':metadata}
if __name__=='__main__':
 # JSON is valid YAML; source filename remains docker-compose.yml for the app store builder.
 path=Path(sys.argv[1]);path.parent.mkdir(parents=True,exist_ok=True);path.write_text(json.dumps(build(),indent=2)+'\n')
