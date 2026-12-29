"""Stage a supported, quiesced v0.6 generated-state snapshot into the native app layout.
No live service changes; a custom host/tunnel layout or missing enrollment fails closed.
"""
import argparse,os,json,hashlib,shutil,sqlite3,re,ipaddress
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import padding
from bootstrap import atomic,dump,gateway_config,ntfy_config,private_ip,write_manifests
P=Path
def dig(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def files(root):
 result={}
 for p in root.rglob('*'):
  if p.is_symlink() or not (p.is_file() or p.is_dir()):raise ValueError('Migration requires a quiesced regular-file snapshot')
  if p.is_file():result[str(p.relative_to(root))]=dig(p)
 return result
def stage(src,dst,phone_file=None):
 src=P(src).resolve(strict=True);dst=P(dst)
 if not dst.is_absolute() or dst.resolve()!=dst or dst.exists() or src in dst.parents or dst in src.parents or src.stat().st_mode&0o077:raise ValueError('Require a fresh private staging location and quiesced source')
 original=files(src)
 if any(n.startswith('data/clamav-dashboard.db-') for n in original):raise ValueError('Checkpoint SQLite history before migration')
 old=json.loads((src/'compose.json').read_text());services=old.get('services',{})
 if not {'scanner','dashboard','gateway'}<=services.keys() or not services.keys()<={'scanner','dashboard','gateway','ntfy'}:raise ValueError('Custom/multi-gateway migration requires an explicit verified adapter')
 meta=json.loads((src/'config/install.json').read_text());assert not meta.get('account_migration')
 oldconf=(src/'config/gateway.conf').read_text()
 ips=re.findall(r'(?m)^\s*listen (\d+\.\d+\.\d+\.\d+):8099 ssl;',oldconf);allows=re.findall(r'(?m)^\s*allow (\d+\.\d+\.\d+\.\d+/\d+); deny all;',oldconf)
 if len(ips)!=1 or len(allows)!=1:raise ValueError('Only recognized single private gateway source is supported')
 ip=private_ip(ips[0]);cidr=ipaddress.IPv4Network(allows[0],strict=True)
 if ip not in cidr or cidr.prefixlen<24:raise ValueError('Invalid prior LAN restriction')
 listeners=[{'ip':str(ip),'cidr':str(cidr),'kind':'lan'}]
 tls=src/'tls';ca=x509.load_pem_x509_certificate((tls/'ca.crt').read_bytes());leaf=x509.load_pem_x509_certificate((tls/'server.crt').read_bytes())
 ca_key=serialization.load_pem_private_key((tls/'ca.key').read_bytes(),password=None)
 leaf_key=serialization.load_pem_private_key((tls/'server.key').read_bytes(),password=None)
 if ca.public_key().public_numbers()!=ca_key.public_key().public_numbers() or leaf.public_key().public_numbers()!=leaf_key.public_key().public_numbers():raise ValueError('Certificate private key mismatch')
 ca.public_key().verify(leaf.signature,leaf.tbs_certificate_bytes,padding.PKCS1v15(),leaf.signature_hash_algorithm)
 if ip not in leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.IPAddress):raise ValueError('Legacy certificate IP does not match')
 import datetime
 if leaf.not_valid_after_utc<=datetime.datetime.now(datetime.timezone.utc):raise ValueError('Legacy leaf expired; do not silently regenerate')
 fingerprint=ca.fingerprint(hashes.SHA256()).hex().upper()
 auth=(tls/'dashboard.htpasswd').read_text().strip().split(':',1)
 if len(auth)!=2 or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{2,31}',auth[0]) or not auth[1].startswith('$6$'):raise ValueError('Verified legacy owner hash unavailable')
 scope=json.loads((src/'config/scopes.json').read_text())
 expected={}
 for g,entries in scope.items():
  for e in entries:
   if e['slug'] in expected or not P(e['source']).is_absolute() or type(e['inode'])!=int or not e['uuid']:raise ValueError('Invalid recorded legacy source')
   expected[e['slug']]={'source':e['source'],'inode':e['inode'],'uuid':e['uuid'],'group':g}
 if not {'downloads','incoming'}<=expected.keys():raise ValueError('Required legacy watcher roots unavailable')
 db=src/'data/clamav-dashboard.db'
 with sqlite3.connect(db.as_uri()+'?mode=ro&immutable=1',uri=True) as c:
  assert c.execute('pragma integrity_check').fetchone()==('ok',)
  counts={n:c.execute('select count(*) from '+n).fetchone()[0] for n in ('scans','quarantine')}
 cfg=json.loads((src/'config/monitor.json').read_text());phone=bool(cfg.get('ntfy') and cfg.get('token'));enrol=None
 if phone:
  if not phone_file:raise ValueError('Existing private subscriber enrollment must be provided from protected backup; no credential reset')
  f=P(phone_file)
  if f.is_symlink() or f.stat().st_mode&0o077:raise ValueError('Private enrollment file required')
  enrol=json.loads(f.read_text())
  if enrol.get('username')!='subscriber' or enrol.get('topic')!='zimashield-alerts' or enrol.get('url')!=cfg['ntfy'] or not isinstance(enrol.get('password'),str):raise ValueError('Private subscriber scope does not match legacy configuration')
  if not re.fullmatch(r'tk_[A-Za-z0-9_-]{29}',cfg['token']):raise ValueError('Publisher token is not in expected ntfy format')
  if not (src/'ntfy-db/auth.db').is_file():raise ValueError('Private ntfy database missing')
 elif (src/'ntfy-db/auth.db').exists():raise ValueError('Unknown existing private ntfy state; do not replace it')
 dst.mkdir(mode=0o700)
 # Copy actual preserved data; never change the source, live containers, or user folders.
 for n in ('data','cache','signatures','ntfy-db'):
  if (src/n).is_dir():shutil.copytree(src/n,dst/n,copy_function=shutil.copy2)
 for n in ('bootstrap','app-config','gateway','ca-private','public','scanner-config','ntfy-config','ntfy-seed','ntfy-token','enrolment','monitor-state','reports','feed','scheduler-state','app-io','ntfy-io','collector-output','scope-proof','ntfy-health','slots'):
  (dst/n).mkdir(mode=0o755 if n=='public' else 0o700,exist_ok=True)
 for rel in ('data','cache','signatures','ntfy-db'):
  if (src/rel).is_dir():assert files(src/rel)==files(dst/rel)
 for n in ('ca.crt','ca.key'):shutil.copy2(tls/n,dst/'ca-private'/n)
 for n in ('server.crt','server.key'):shutil.copy2(tls/n,dst/'gateway'/n)
 atomic(dst/'public/ZimaShield-LAN-CA.crt',(tls/'ca.crt').read_bytes(),0o644)
 atomic(dst/'gateway/nginx.conf',gateway_config(listeners).encode())
 atomic(dst/'gateway/setup-mounts.html',b'<html><h1>ZimaShield migration is waiting for original verified storage mappings.</h1><p>Restore the exact prior read-only paths through ZimaOS app settings; do not add new roots.</p></html>',0o644)
 dump(dst/'app-config/account-bootstrap.json',{'mode':'migration','legacy_username':auth[0],'legacy_hash':auth[1],'phone_preconfigured':phone,'timezone':meta.get('timezone','UTC')})
 atomic(dst/'app-config/schedule.key',(src/'config/schedule.key').read_bytes())
 dump(dst/'app-config/migration-pending.json',{'expected':expected,'source_history_counts':counts,'legacy_scope':scope})
 dump(dst/'app-config/bridge-base.json',json.loads((src/'config/bridge.json').read_text()))
 if (src/'config/enabled-at').is_file():atomic(dst/'app-config/enabled-at',(src/'config/enabled-at').read_bytes())
 for n in ('clamd.conf','scanner-start.sh'):
  name='start.sh' if n=='scanner-start.sh' else n;atomic(dst/'scanner-config'/name,(src/'config'/n).read_bytes())
 # Preserve the private notify database and token; do not convert users or regenerate credentials.
 dump(dst/'ntfy-config/server.yml',json.loads((src/'config/ntfy.yml').read_text()) if phone else ntfy_config())
 atomic(dst/'ntfy-config/init.sh',(P(__file__).parent/'ntfy-init.sh').read_bytes(),0o700)
 if phone:
  atomic(dst/'ntfy-token/publisher.token',cfg['token'].encode());atomic(dst/'ntfy-token/ready',b'migrated private ntfy state\n');dump(dst/'enrolment/phone.json',enrol)
 else:
  import secrets
  sub=secrets.token_urlsafe(24);atomic(dst/'ntfy-seed/subscriber-password',sub.encode());atomic(dst/'ntfy-seed/publisher-password',secrets.token_urlsafe(32).encode())
  dump(dst/'enrolment/phone.json',{'username':'subscriber','password':sub,'topic':'zimashield-alerts','url':'https://'+str(ip)+':8099/zimashield-alerts'})
 # Preserve the incident ledger and existing verified recovery metadata without copying old socket paths or credentials to reports.
 if (src/'monitor/incidents-v2.sqlite3').is_file():
  if any((src/'monitor'/('incidents-v2.sqlite3'+x)).exists() for x in ('-wal','-shm')):raise ValueError('Require checkpointed incident ledger')
  shutil.copy2(src/'monitor/incidents-v2.sqlite3',dst/'monitor-state/incidents-v2.sqlite3')
 dump(dst/'monitor-state/migration-meta.json',{'restore_verified_at':cfg.get('restore_verified_at',0),'resolved':cfg.get('resolved',[])})
 write_manifests(dst)
 dump(dst/'bootstrap/ready.json',{'schema':1,'listeners':listeners,'fingerprint':fingerprint,'migration':True})
 assert original==files(src),'Source changed while staging'
 result={'status':'offline_staged_only','history_counts':counts,'history_sha256_equal':dig(db)==dig(dst/'data/clamav-dashboard.db'),'original_snapshot_unchanged':True,'recorded_roots':sorted(expected),'old_certificate_retained':True,'existing_ntfy_preserved':phone,'requires_actual_mount_source_and_inode_verification':True}
 dump(dst/'migration-receipt.json',result);return result
if __name__=='__main__':
 os.umask(0o077)
 a=argparse.ArgumentParser();a.add_argument('--snapshot',required=True);a.add_argument('--stage',required=True);a.add_argument('--private-phone-enrolment-file');v=a.parse_args();print(json.dumps(stage(v.snapshot,v.stage,v.private_phone_enrolment_file),indent=2))
