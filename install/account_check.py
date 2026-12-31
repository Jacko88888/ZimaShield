"""Exercise the first signed-in dashboard through the real TLS gateway in isolated CI."""
import http.cookiejar
import json
import secrets
import ssl
import time
import urllib.parse
import urllib.request
from pathlib import Path

origin = 'https://192.168.55.10:8443'
ctx = ssl.create_default_context(cafile='/certs/ZimaShield-LAN-CA.crt')
jar = http.cookiejar.CookieJar()
client = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx),
                                     urllib.request.HTTPCookieProcessor(jar))

def fetch(path, data=None):
    req = urllib.request.Request(origin + path, data, headers={'Origin':origin})
    with client.open(req, timeout=12) as response:
        assert response.status == 200 and response.url == origin + path
        return response.read()

fetch('/account/setup')
csrf = next(c.value for c in jar if c.name == '__Host-zimashield_form')
password = secrets.token_urlsafe(24)
form = dict(csrf=csrf, claim=Path('/claim').read_text(), username='testuser',
            password=password, confirm=password, folders=['downloads','incoming'],
            fast='30', night='01:15', weekday='6', weekly='03:15', timezone='UTC')
assert b'Save your recovery code' in fetch('/account/setup', urllib.parse.urlencode(form, doseq=True).encode())
assert any(c.name == '__Host-zimashield_session' for c in jar)
assert json.loads(fetch('/api/engine'))['online'] is True
assert json.loads(fetch('/health'))['clamav'] == 'PONG'
assert 'active' in json.loads(fetch('/api/status'))
assert isinstance(json.loads(fetch('/api/history'))['history'], list)
assert json.loads(fetch('/shield-state.json'))['ts'] > time.time()-150
print('Real owner session verified engine, health, status, history and private monitor report on 8443')
