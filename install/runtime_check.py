"""Exercise the generated two-folder install on an isolated GitHub runner."""
from pathlib import Path
import json, os
if os.environ.get('GITHUB_ACTIONS') != 'true' or os.environ.get('RUNNER_ENVIRONMENT')!='github-hosted':
    raise SystemExit('Only run on disposable GitHub-hosted infrastructure')
spec=json.loads(Path('/tmp/zimashield-fixture-2.yml').read_text())
services=spec['services']
# Keep all listeners off the runner network. Bootstrap and gateway use the
# same private IP in sequence, just as they would on the host interface.
spec['networks']={'trial':{'internal':True,'ipam':{'config':[{'subnet':'192.168.55.0/24'}]}}}
# Emulate the Tailscale address and one approved peer on a second private bridge.
# No actual tailnet credentials, external listener or internet routing.
spec['networks']['tail']={'internal':True,'ipam':{'config':[{'subnet':'100.64.1.0/24'}]}}
services['bootstrap']['environment'].update(ZIMASHIELD_TS_IP='100.64.1.10',ZIMASHIELD_TS_PEER='100.64.1.20')
for key in ('bootstrap','gateway'):
    service=services[key]
    assert service.pop('network_mode')=='host'
    service['networks']={'trial':{'ipv4_address':'192.168.55.10'}}
    service['networks']['tail']={'ipv4_address':'100.64.1.10'}
# Older runner engines cannot set interface_name. Resolve the isolated peer
# bridge by actual IP and alias only its name during this synthetic bootstrap.
services['bootstrap']['entrypoint']=['python','-B','-c',"""
import os,socket,bootstrap as b
os.umask(0o077)
matches=[name for _,name in socket.if_nameindex()
         if b._read_safe(b.interface_addr,name) and b.interface_addr(name)[0]=='100.64.1.10']
assert len(matches)==1
def address(name):
    return b.interface_addr(matches[0] if name=='tailscale0' else name)
b.init(listeners=b.resolve_listener(iface_fn=address))
"""]
for k in ('Downloads','Incoming'):
    folder=Path('/DATA/Test')/k
    folder.mkdir(parents=True,exist_ok=False)
    (folder/'sample.txt').write_text('Harmless example')
Path('/tmp/r5-ci.yml').write_text(json.dumps(spec))
