"""Native-app mount identity and fail-closed scope validation. No host discovery or Docker mutations."""
import json,os,re,stat
from pathlib import Path
GROUPS={'fast':('downloads','incoming'),'night':('construction','documents'),'week':('gallery','media','photos')}
SLOTS=tuple(x for v in GROUPS.values() for x in v)
REQUIRED={'downloads','incoming'}
DENY={'appdata','docker','docker-root','overlay2','containerd','volumes','system','etc','proc','sys','dev','quarantine','backup','backups','db','database','databases','lost+found'}
def unescape(s):return re.sub(r'\\([0-7]{3})',lambda m:chr(int(m[1],8)),s)
def mountinfo(text=None):
 rows={}
 for line in (text if text is not None else Path('/proc/self/mountinfo').read_text()).splitlines():
  left,right=line.split(' - ',1);a=left.split();b=right.split()
  dst=unescape(a[4])
  rows.setdefault(dst,[]).append({'id':a[0],'dev':a[2],'root':unescape(a[3]),'options':a[5].split(','),'fs':b[0],'source':unescape(b[1]),'super':b[2].split(',')})
 return rows
def related(a,b):
 try:x=Path(a);y=Path(b);return x==y or x.is_relative_to(y) or y.is_relative_to(x)
 except (TypeError,ValueError):return False
def inspect_mount(path,rows,stat_fn=os.stat,statvfs_fn=os.statvfs):
 path=Path(path)
 if str(path.resolve())!=str(path) or not path.is_dir() or path.is_symlink():raise ValueError('Mount must be an existing canonical directory')
 m=rows.get(str(path),[])
 if len(m)!=1 or 'ro' not in m[0]['options']:raise ValueError('Required distinct read-only bind mount is absent or writable: '+path.name)
 st=stat_fn(path,follow_symlinks=False);sv=statvfs_fn(path)
 if not stat.S_ISDIR(st.st_mode) or not sv.f_flag&os.ST_RDONLY:raise ValueError('Mount is not read-only: '+path.name)
 v=m[0]
 if v['root']=='/' or any(x.casefold() in DENY or x.startswith('.') for x in Path(v['root']).parts[1:]):raise ValueError('Unsafe source root: '+path.name)
 if v['fs'] not in ('ext4','btrfs','xfs','zfs','f2fs','ntfs','ntfs3','fuseblk','exfat'):raise ValueError('Unverified filesystem type: '+path.name)
 fsid=getattr(sv,'f_fsid',None)
 if fsid is None or fsid==0:raise ValueError('Stable filesystem identity unavailable: '+path.name)
 return {'slug':path.name,'fsid':fsid,'inode':st.st_ino,'source_root':v['root'],'filesystem':v['fs'],'source':v['source'],'device':[os.major(st.st_dev),os.minor(st.st_dev)],'mount_id':v['id']}
def identity(p):return tuple(p[k] for k in ('fsid','inode','source_root','filesystem'))
def validate_set(pins):
 if not REQUIRED<=pins.keys()<=set(SLOTS):raise ValueError('Downloads and Incoming must be distinct, selected data folders')
 values=list(pins.values())
 for a in values:
  for b in values:
   if a['slug']>=b['slug']:continue
   if a['fsid']==b['fsid'] and (a['inode']==b['inode'] or related(a['source_root'],b['source_root'])):raise ValueError('Overlapping/aliased protected roots')
   if a.get('host_source') and b.get('host_source') and related(a['host_source'],b['host_source']):raise ValueError('Overlapping host source paths')
 return pins
def discover(root='/scheduled-scan',placeholder='/native-placeholders',rows=None):
 rows=mountinfo() if rows is None else rows;root=Path(root);placeholder=Path(placeholder)
 # Placeholder directory is separately mounted readonly and never a scan root.
 if not placeholder.is_dir() or not os.statvfs(placeholder).f_flag&os.ST_RDONLY or len(rows.get(str(placeholder),[]))!=1:raise ValueError('Installer placeholder mount missing or writable')
 ph=os.stat(placeholder,follow_symlinks=False)
 result={}
 for slug in SLOTS:
  p=root/slug
  if not p.exists():continue
  if len(rows.get(str(p),[]))!=1:continue  # optional mount not selected
  if 'ro' not in rows[str(p)][0]['options'] or not os.statvfs(p).f_flag&os.ST_RDONLY:raise ValueError('ZimaOS rewrote a scan root writable: '+slug)
  stub=placeholder/slug;st=p.stat(follow_symlinks=False)
  if stub.is_dir():
   ps=stub.stat(follow_symlinks=False)
   if (ps.st_dev,ps.st_ino)==(st.st_dev,st.st_ino):continue
  # Never allow an alias of the app-owned placeholder parent itself.
  if (ph.st_dev,ph.st_ino)==(st.st_dev,st.st_ino):raise ValueError('Installer state cannot be scanned')
  result[slug]=inspect_mount(p,rows)
 return validate_set(result)
def compare(saved,current):
 validate_set(saved);validate_set(current)
 if set(saved)!=set(current) or any(identity(saved[k])!=identity(current[k]) or ('host_source' in current[k] and saved[k].get('host_source')!=current[k]['host_source']) for k in saved):
  raise ValueError('Protected storage changed: re-validation required; scanning refused')
 return True
def attach_proof(pins,proof,now):
 if not isinstance(proof,dict) or proof.get('ok') is not True or type(proof.get('ts'))!=int or not 0<=now-proof['ts']<=45:raise ValueError('Docker mount-source proof missing or stale')
 records=proof.get('mounts')
 if not isinstance(records,dict):raise ValueError('Missing Docker mount source map')
 out={}
 for slug,v in pins.items():
  m=records.get(slug,{})
  source=m.get('source')
  if m.get('rw') is not False or m.get('type')!='bind' or not isinstance(source,str) or not source.startswith('/'):raise ValueError('Docker mount proof rejected for '+slug)
  path=Path(source)
  if len(path.parts)<3 or any(x.casefold() in DENY or x in ('.','..') or (x.startswith('.') and x!='.media') for x in path.parts[1:]):raise ValueError('Unsafe Docker source path for '+slug)
  out[slug]=dict(v,host_source=source)
 return validate_set(out)

def load_current(pin_file,root='/scheduled-scan',placeholder='/native-placeholders'):
 saved=json.loads(Path(pin_file).read_text());return compare(saved,discover(root,placeholder))
def profiles(pins):
 return {g:[{'slug':s,'inode':pins[s]['inode']} for s in slots if s in pins] for g,slots in GROUPS.items() if any(s in pins for s in slots)}
