"""Render a local, review-only Board lab definition. Never publish the machine-specific output."""
import argparse,json,re
from pathlib import Path
import composegen
from scope import SLOTS
from lab_icon import data_url
def make(lan,cidr,subnet,roots,state,claimhash):
 import ipaddress
 ip=ipaddress.IPv4Address(lan);net=ipaddress.IPv4Network(cidr);bridge=ipaddress.IPv4Network(subnet)
 assert ip in net and net.prefixlen>=24 and bridge.prefixlen>=28 and not net.overlaps(bridge) and ip.is_private and bridge.is_private
 assert re.fullmatch('[0-9a-f]{64}',claimhash) and claimhash!='0'*64
 assert all(Path(x).is_absolute() and '..' not in Path(x).parts and len(Path(x).parts)>=4 for x in (roots,state))
 assert not Path(roots).is_relative_to(state) and not Path(state).is_relative_to(roots)
 composegen.BASE=state
 c=composegen.build();c['name']='zimashield-v07-lab';s=c['services']
 c['x-casaos']['id']='io.zimashield.security.lab';c['x-casaos']['title']={'en_US':'ZimaShield v0.7 Lab'};c['x-casaos']['icon']=data_url(Path(__file__).resolve().parents[1]/'Apps/ZimaShield/icon.png')
 # A lab installation is explicitly pinned to exactly one private IP. No tunnel/public routes.
 s['bootstrap']['environment'].update(ZIMASHIELD_LAN_IP=lan,ZIMASHIELD_LAN_CIDR=cidr,ZIMASHIELD_OWNER_CLAIM_SHA256=claimhash,ZIMASHIELD_TUNNEL_IP='',ZIMASHIELD_TUNNEL_IFACE='',ZIMASHIELD_TUNNEL_CIDR='')
 s['scanner'].pop('network_mode');s['scanner']['networks']=['lab-egress'];s['scanner']['cpus']=1.5
 c['networks']={'lab-egress':{'driver':'bridge','ipam':{'config':[{'subnet':subnet}]}}}
 # Test roots must already exist: no implicit creation or broad mount.
 for m in s['dashboard']['volumes']:
  if m['target'].startswith('/scheduled-scan/'):
   slug=m['target'].rsplit('/',1)[1];assert slug in SLOTS
   m['source']=roots+'/'+slug;m['bind']['create_host_path']=False;m['read_only']=True
 s['docker-collector']['environment']={'ZIMASHIELD_LAB_PROJECT_ONLY':'1'}
 # Explicit resource/pid limits for the trial; only pinned, pre-built/pulled images.
 for n,v in s.items():
  v['pull_policy']='never';v.setdefault('cpus',0.25);v['pids_limit']=128 if n!='scanner' else 256
 return c
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--lan',required=True);p.add_argument('--cidr',required=True);p.add_argument('--subnet',required=True);p.add_argument('--roots',required=True);p.add_argument('--state',required=True);p.add_argument('--digest',required=True);p.add_argument('--out',required=True);a=p.parse_args()
 Path(a.out).write_text(json.dumps(make(a.lan,a.cidr,a.subnet,a.roots,a.state,a.digest),indent=2)+'\n')
