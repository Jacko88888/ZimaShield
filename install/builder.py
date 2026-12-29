"""Create the offline installer from the unmodified R5 package."""
from pathlib import Path
import json, base64, re, sys
HERE=Path(__file__).resolve().parent
APP=HERE.parent/'r5/ZimaShield/Apps/ZimaShield'
def generate(digest):
    if not re.fullmatch('sha256:[0-9a-f]{64}',digest): raise ValueError('Expected R5 manifest digest')
    spec=json.loads((APP/'docker-compose.yml').read_text())
    services=spec['services']
    spec['name']='zimashield-r5'
    image='ghcr.io/jacko88888/zimashield-r5@'+digest
    for svc in services.values():
        if svc['image']=='zimashield-native:0.7.0-lab-r5': svc['image']=image
        if '@sha256:' not in svc['image']: raise ValueError('Unpinned image')
        for m in svc['volumes']:
            if m['source'].startswith('/DATA/AppData/'):
                m['source']='/DATA/AppData/zimashield-r5/'+m['source'].split('}/',1)[1]
    services['docker-collector']['environment']={'ZIMASHIELD_LAB_PROJECT_ONLY':'1'}
    meta=spec['x-casaos']
    meta.update(id='io.zimashield.security.r5',title={'en_US':'ZimaShield R5'},icon='data:image/png;base64,'+base64.b64encode((APP/'icon.png').read_bytes()).decode(),version='0.7.0-r5')
    meta['tips']={'before_install':{'en_US':'Fresh amd64 test install only. Confirm the private IP, port 8099, new state directory and existing read-only test folders. Keep the setup page open. The isolated Docker collector uses the privileged Docker socket.'}}
    template=(HERE/'setup.template').read_text()
    html=template.replace('__SPEC__',json.dumps(spec,separators=(',',':')).replace('<','\\u003c'))
    (HERE/'ZimaShield-Setup.html').write_text(html)
if __name__=='__main__': generate(sys.argv[1])
