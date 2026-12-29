import ast,datetime as dt,json,types,unittest,tempfile,ctypes,ctypes.util
from pathlib import Path
from zoneinfo import ZoneInfo
from account import legacy_matches
from incidents import count_bad_gateway
ROOT=Path(__file__).resolve().parents[1]
class ScheduleAccountTests(unittest.TestCase):
 def test_configured_slots(self):
  source=ast.parse((ROOT/'scheduler/runner.py').read_text());fn=next(x for x in source.body if isinstance(x,ast.FunctionDef) and x.name=='slots')
  d={'dt':dt,'UTC':dt.timezone.utc,'TZ':ZoneInfo('Australia/Sydney')};exec(compile(ast.Module(body=[fn],type_ignores=[]),'fixture','exec'),d)
  z=ZoneInfo('Australia/Sydney');now=dt.datetime(2026,12,29,2,15,tzinfo=z)
  policy={'fast_minutes':60,'night_time':'02:30','weekly_day':1,'weekly_time':'06:15'}
  s=d['slots'](now,policy);self.assertEqual(s['fast'].minute,0);self.assertEqual(s['night'].day,28);self.assertEqual((s['night'].hour,s['night'].minute),(2,30));self.assertEqual(s['week'].weekday(),1);self.assertEqual(s['week'].day,22)
 def test_branded_failed_login_counted_no_personal_data(self):
  self.assertEqual(count_bad_gateway(b'WARNING ZIMASHIELD_AUTH_FAILURE\nordinary scan warning\n'),1)
 def test_existing_sha512_160000_rounds(self):
  lib=ctypes.CDLL(ctypes.util.find_library('crypt') or 'libcrypt.so.1');lib.crypt.argtypes=[ctypes.c_char_p,ctypes.c_char_p];lib.crypt.restype=ctypes.c_char_p
  h=lib.crypt(b'oldpass8',b'$6$rounds=160000$syntheticSalt$').decode()
  self.assertTrue(legacy_matches('oldpass8',h));self.assertFalse(legacy_matches('oldpass9',h))
if __name__=='__main__':unittest.main()
