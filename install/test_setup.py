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
  if size==7:
   page.click('summary')
   for k in ('construction','documents','gallery','media','photos'):page.fill('#'+k,'/DATA/Test/'+k)
  page.click('#create');page.wait_for_selector('#claim')
  secret=page.input_value('#claim')
  with page.expect_download() as event:page.click('#download')
  content=pathlib.Path(event.value.path()).read_text()
  assert len(secret)==43 and secret not in content and 'lab-r5' not in content and '${AppID' not in content
  data=json.loads(content);s=data['services']
  validate_startup(data)
  assert len(s)==9 and all('@sha256:' in v['image'] and 'build' not in v and 'ports' not in v for v in s.values())
  for target,folder,writers,readers in [
      ('/s','app-io',{'dashboard'},{'gateway','monitor','scheduler'}),
      ('/n','ntfy-io',{'ntfy','ntfy-init'},{'gateway','monitor'})]:
   bindings=[(name,m) for name,v in s.items() for m in v['volumes'] if m['target']==target]
   assert len(bindings)==len(writers|readers)
   assert {name for name,m in bindings}==writers|readers
   for name,m in bindings:
    assert m['type']=='bind' and m['source']=='/DATA/AppData/zimashield-r5/'+folder
    assert bool(m.get('read_only'))==(name in readers)
  print('Socket sources and permissions verified')
  assert s['bootstrap']['environment']['ZIMASHIELD_OWNER_CLAIM_SHA256']==hashlib.sha256(secret.encode()).hexdigest()
  mounts=[v for v in s['dashboard']['volumes'] if v['target'].startswith('/scheduled-scan/')]
  assert len(mounts)==size and all(v['read_only'] and not v['bind']['create_host_path'] for v in mounts)
  assert page.evaluate('document.body.scrollWidth<=window.innerWidth')
  pathlib.Path("/tmp/zimashield-fixture-"+str(size)+".yml").write_text(content)
  print(size,'folders passed')
 b.close()
