import base64,hashlib,unittest
from pathlib import Path
from lab_icon import data_url
class Icon(unittest.TestCase):
 def test_embedded_brand_bytes_are_exact(self):
  p=Path(__file__).resolve().parents[1]/'Apps/ZimaShield/icon.png';url=data_url(p)
  self.assertEqual(base64.b64decode(url.split(',',1)[1],validate=True),p.read_bytes());self.assertTrue(url.startswith('data:image/png;base64,'))
