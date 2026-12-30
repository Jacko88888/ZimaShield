"""Guard public Compose IPC directory mappings; no host or device access."""
import copy,json,os,re,sys,tempfile,types,unittest
from pathlib import Path
from builder import APP,HERE,IPC,NATIVE_BASE,PUBLIC_BASE,validate_runtime_ipc,validate_startup
sys.path.insert(0,str(APP.parents[1]/'native'))
import scope

class RuntimePaths(unittest.TestCase):
    def setUp(self):
        self.native=json.loads((APP/'docker-compose.yml').read_text())
        html=(HERE/'ZimaShield-Setup.html').read_text()
        self.public=json.loads(re.search(r'^const spec=(.+);$',html,re.MULTILINE).group(1))
    def test_startup_templates(self):
        for spec in (self.native, self.public):
            validate_startup(spec)
    def test_restart_policy_drift(self):
        for name, service in self.public['services'].items():
            with self.subTest(name=name):
                prior = service.pop('restart')
                for replacement in (None, 'no', 'always'):
                    if replacement:
                        service['restart'] = replacement
                    with self.assertRaises(ValueError):
                        validate_startup(self.public)
                service['restart'] = prior
    def test_deploy_override(self):
        self.public['services']['scanner']['deploy'] = {'restart_policy': {'condition':'none'}}
        with self.assertRaises(ValueError):
            validate_startup(self.public)
    def test_slow_scanner_cannot_gate_dashboard_on_health(self):
        self.public['services']['dashboard']['depends_on']['scanner']['condition'] = 'service_healthy'
        with self.assertRaises(ValueError):
            validate_startup(self.public)
    def test_dashboard_must_join_scanner_network(self):
        self.public['services']['dashboard']['network_mode'] = 'bridge'
        with self.assertRaises(ValueError):
            validate_startup(self.public)
    def test_dependency_cycle(self):
        self.public['services']['scanner']['depends_on']['dashboard'] = {'condition':'service_started'}
        with self.assertRaises(ValueError):
            validate_startup(self.public)
    def mount(self,spec,service,target):
        return next(m for m in spec['services'][service]['volumes'] if m['target']==target)
    def test_original_and_public_compose_ipc_match_exactly(self):
        validate_runtime_ipc(self.native,NATIVE_BASE)
        validate_runtime_ipc(self.public,PUBLIC_BASE)
        for target,(directory,services) in IPC.items():
            self.assertEqual({self.mount(self.public,s,target)['source'] for s in services},{PUBLIC_BASE+'/'+directory})
    def reject_mutation(self,service,target,updates):
        spec=copy.deepcopy(self.public)
        self.mount(spec,service,target).update(updates)
        with self.assertRaises(ValueError):validate_runtime_ipc(spec,PUBLIC_BASE)
    def test_system_overlay_runtime_source_rejected(self):
        for target in IPC:
            for service in IPC[target][1]:
                self.reject_mutation(service,target,{'source':'/etc/zimashield/'+IPC[target][0]})
    def test_wrong_peer_mapping_rejected(self):
        self.reject_mutation('gateway','/s',{'source':PUBLIC_BASE+'/different'})
        self.reject_mutation('monitor','/n',{'source':PUBLIC_BASE+'/app-io'})
    def test_read_only_roles_preserved(self):
        for target,(_,services) in IPC.items():
            for service,ro in services.items():
                self.reject_mutation(service,target,{'read_only':not ro})
    def test_missing_or_duplicate_peer_rejected(self):
        spec=copy.deepcopy(self.public)
        m=self.mount(spec,'scheduler','/s');spec['services']['scheduler']['volumes'].remove(m)
        with self.assertRaises(ValueError):validate_runtime_ipc(spec,PUBLIC_BASE)
        spec=copy.deepcopy(self.public)
        spec['services']['gateway']['volumes'].append(copy.deepcopy(self.mount(spec,'gateway','/s')))
        with self.assertRaises(ValueError):validate_runtime_ipc(spec,PUBLIC_BASE)
    def test_unverified_mount_type_or_nested_override_rejected(self):
        self.reject_mutation('dashboard','/s',{'type':'volume'})
        spec=copy.deepcopy(self.public)
        spec['services']['gateway']['volumes'].append(dict(self.mount(spec,'gateway','/s'),target='/s/dashboard.sock'))
        with self.assertRaises(ValueError):validate_runtime_ipc(spec,PUBLIC_BASE)
    def test_wrong_service_and_alias_rejected(self):
        for target in ('/s','/elsewhere'):
            spec=copy.deepcopy(self.public)
            spec['services']['scanner']['volumes'].append(dict(self.mount(spec,'gateway','/s'),target=target))
            with self.assertRaises(ValueError):validate_runtime_ipc(spec,PUBLIC_BASE)
    def test_broad_or_nested_ipc_source_rejected(self):
        for source in ('/','/DATA','/DATA/AppData',PUBLIC_BASE,PUBLIC_BASE+'/app-io/dashboard.sock'):
            spec=copy.deepcopy(self.public)
            spec['services']['scanner']['volumes'].append(dict(self.mount(spec,'gateway','/s'),source=source,target='/elsewhere'))
            with self.assertRaises(ValueError):validate_runtime_ipc(spec,PUBLIC_BASE)
    def test_aliases_cannot_hide_an_extra_socket_mount(self):
        for updates in ({'source':PUBLIC_BASE+'/cache/../app-io'},
                        {'source':PUBLIC_BASE+'//ntfy-io'},
                        {'target':'/tmp/../s'}, {'target':'//n'}):
            with self.subTest(updates=updates):
                spec=copy.deepcopy(self.public)
                extra=dict(self.mount(spec,'gateway','/s'),source='/DATA/Test/Other',target='/other')
                extra.update(updates)
                spec['services']['scanner']['volumes'].append(extra)
                with self.assertRaises(ValueError):validate_runtime_ipc(spec,PUBLIC_BASE)
    def test_protected_root_overlay_unknown_fs_writable_rejected(self):
        with tempfile.TemporaryDirectory() as t:
            path=Path(t)/'downloads';path.mkdir()
            m={'id':'31','dev':'8:2','root':'/volume/Downloads','options':['ro'],'fs':'ext4','source':'/dev/sdb2'}
            rows={str(path):[m]}
            ro=lambda p:types.SimpleNamespace(f_flag=os.ST_RDONLY,f_fsid=123)
            pin=scope.inspect_mount(path,rows,statvfs_fn=ro)
            self.assertEqual(pin['filesystem'],'ext4')
            for fs in ('overlay','tmpfs','unknown'):
                m['fs']=fs
                with self.assertRaises(ValueError):scope.inspect_mount(path,rows,statvfs_fn=ro)
            m['fs']='ext4'
            for root in ('/','/etc/protected','/volume/AppData/private'):
                m['root']=root
                with self.assertRaises(ValueError):scope.inspect_mount(path,rows,statvfs_fn=ro)
            m['root']='/volume/Downloads';m['options']=['rw']
            with self.assertRaises(ValueError):scope.inspect_mount(path,rows,statvfs_fn=ro)
    def test_root_repin_not_silent(self):
        p={slug:{'slug':slug,'fsid':123,'inode':i,'source_root':'/volume/'+slug,'filesystem':'ext4','host_source':'/DATA/Test/'+slug} for i,slug in enumerate(('downloads','incoming'),1)}
        proof={'ok':True,'ts':100,'mounts':{k:{'source':v['host_source'],'type':'bind','rw':False} for k,v in p.items()}}
        self.assertTrue(scope.compare(p,scope.attach_proof(p,proof,120)))
        for updates in ({'source':'/etc/protected/downloads'},{'rw':True},{'type':'volume'}):
            bad=copy.deepcopy(proof);bad['mounts']['downloads'].update(updates)
            with self.assertRaises(ValueError):scope.attach_proof(p,bad,120)
        with self.assertRaises(ValueError):scope.attach_proof(p,proof,146)
        bad=copy.deepcopy(p);bad['downloads']['inode']=100
        with self.assertRaises(ValueError):scope.compare(p,bad)
        bad=copy.deepcopy(p);bad['downloads']['host_source']='/DATA/Test/replaced'
        with self.assertRaises(ValueError):scope.compare(p,bad)

if __name__=='__main__':unittest.main(verbosity=2)
