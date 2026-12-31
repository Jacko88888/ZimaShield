from builder import validate_startup
from playwright.sync_api import sync_playwright
import json, hashlib, pathlib
with sync_playwright() as pw:
 b=pw.chromium.launch(channel='chrome')
 for size in (2,7):
  page=b.new_page(viewport=dict(width=390 if size==2 else 1200,height=880));page.set_default_timeout(3500)
  page.on('pageerror',lambda e:print(str(e)))
  page.goto(pathlib.Path('install/ZimaShield-Setup.html').resolve().as_uri())
  page.fill('#ip','8.8.8.8');page.fill('#downloads','/DATA/Test/Downloads');page.fill('#incoming','/DATA/Test/Incoming');page.check('input[type=checkbox]')
  page.click('#create');assert 'IPv4' in page.inner_text('#error')
  page.fill('#ip','192.168.55.10')
  for path in ('/mnt/overlay/upper_etc','/mnt/boot/EFI','/etc/clamav','/DATA/AppData/test','/DATA/Test/Downloads/Other','/DATA/Test/Downloads','/DATA/Test/../escape','/DATA/Test/$var'):
   page.fill('#incoming',path);page.click('#create');assert page.inner_text('#error')
  page.fill('#incoming','/DATA/Test/Incoming')
  if size==2:
   for port in ('80','65536','8443x','08099'):
    page.fill('#port',port);page.click('#create');assert 'port' in page.inner_text('#error')
   page.fill('#port','8443')
  if size==7:
   page.click('#tailscale summary')
   page.fill('#ts','100.64.1.10')
   for bad in ('','100.64.1.10','8.8.8.8','100.128.1.5','100.100.100.100','100.64.1.20/24'):
    page.fill('#peer',bad);page.click('#create');assert 'Tailscale' in page.inner_text('#error')
   page.fill('#peer','100.64.1.20')
   page.click('summary:has-text("Optional nightly")')
   for k in ('construction','documents','gallery','media','photos'):page.fill('#'+k,'/DATA/Test/'+k)
  page.click('#create');page.wait_for_selector('#claim')
  secret=page.input_value('#claim')
  with page.expect_download() as event:page.click('#download')
  content=pathlib.Path(event.value.path()).read_text()
  assert len(secret)==43 and secret not in content and 'lab-r5' not in content and '${AppID' not in content
  data=json.loads(content);s=data['services']
  validate_startup(data)
  env=s['bootstrap']['environment']
  port='8443' if size==2 else '8099'
  assert env['ZIMASHIELD_HTTPS_PORT']==data['x-casaos']['port_map']==port
  assert page.inner_text('#url')=='https://192.168.55.10:'+port+'/account/setup'
  assert env['ZIMASHIELD_TS_PEER']==('100.64.1.20' if size==7 else '')
  if size==7:assert 'https://100.64.1.10:8099/account/setup' in page.inner_text('#remote')
  else:
   import os
   with os.fdopen(os.open('/tmp/r52-claim',os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),'w') as f:f.write(secret)
  assert len(s)==9 and all('@sha256:' in v['image'] and 'build' not in v and 'ports' not in v for v in s.values())
  for target,folder,writers,readers in [
      ('/s','app-io',{'dashboard'},{'gateway','monitor','scheduler'}),
      ('/n','ntfy-io',{'ntfy','ntfy-init'},{'gateway','monitor'})]:
   bindings=[(name,m) for name,v in s.items() for m in v['volumes'] if m['target']==target]
   assert len(bindings)==len(writers|readers)
   assert {name for name,m in bindings}==writers|readers
   for name,m in bindings:
    assert m['type']=='bind' and m['source']=='/DATA/AppData/zimashield-r52/'+folder
    assert bool(m.get('read_only'))==(name in readers)
  print('Socket sources and permissions verified')
  assert s['bootstrap']['environment']['ZIMASHIELD_OWNER_CLAIM_SHA256']==hashlib.sha256(secret.encode()).hexdigest()
  mounts=[v for v in s['dashboard']['volumes'] if v['target'].startswith('/scheduled-scan/')]
  assert len(mounts)==size and all(v['read_only'] and not v['bind']['create_host_path'] for v in mounts)
  assert page.evaluate('document.body.scrollWidth<=window.innerWidth')
  pathlib.Path("/tmp/zimashield-fixture-"+str(size)+".yml").write_text(content)
  print(size,'folders passed')
 b.close()
