"""Return a self-contained URL for the existing ZimaShield brand; no separate HTTP listener."""
import base64
from pathlib import Path

def data_url(path):
 p=Path(path);b=p.read_bytes()
 if not b.startswith(b'\x89PNG\r\n\x1a\n') or not 128<=len(b)<=65536:raise ValueError('Expected bounded PNG artwork')
 return 'data:image/png;base64,'+base64.b64encode(b).decode('ascii')
