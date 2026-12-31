import os, stat, tempfile, unittest
from pathlib import Path
from unittest.mock import patch
from bootstrap import gateway_config, resolve_listener, https_port
from native_monitor import secure_reports


class InstallTests(unittest.TestCase):
    def test_reports(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'reports'
            path.mkdir()
            path.chmod(0o777)
            secure_reports(path)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o700)
            link = Path(tmp)/'alias'
            link.symlink_to(path)
            with self.assertRaises(OSError):
                secure_reports(link)
            (path/'unrelated').touch()
            path.chmod(0o775)
            with self.assertRaises(ValueError):
                secure_reports(path)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o775)

    def test_port(self):
        for bad in ['0','80','65536','8099;','8099\n','1e4']:
            with patch.dict(os.environ,ZIMASHIELD_HTTPS_PORT=bad), self.assertRaises(ValueError):
                https_port()

    def test_tail(self):
        env = dict(ZIMASHIELD_LAN_IP='192.168.55.10',ZIMASHIELD_TS_IP='100.64.1.10',ZIMASHIELD_TS_PEER='100.64.1.20')
        def resolve():
            return resolve_listener(env,iface_fn=lambda n: ('192.168.55.10','255.255.255.0') if n=='eth0' else ('100.64.1.10','255.255.255.255'),names_fn=lambda:[(1,'eth0'),(2,'tailscale0')])
        with patch.dict(os.environ,ZIMASHIELD_HTTPS_PORT='8443'):
            cfg=gateway_config(resolve())
        self.assertIn('listen 100.64.1.10:8443 ssl;',cfg)
        self.assertIn('allow 100.64.1.20/32; deny all;',cfg)
        self.assertIn('POST:https://100.64.1.10:8443',cfg)
        self.assertEqual(cfg.count('location = /zimashield-alerts'),1)
        self.assertNotIn('8099',cfg)
        for bad in ['','100.64.1.10','100.128.0.1','8.8.8.8','100.64.1.20/24','100.100.100.100']:
            env['ZIMASHIELD_TS_PEER']=bad
            with self.assertRaises(ValueError):
                resolve()
        env.update(ZIMASHIELD_TS_PEER='100.64.1.20',ZIMASHIELD_TS_IP='100.64.1.11')
        with self.assertRaises(ValueError):
            resolve()
