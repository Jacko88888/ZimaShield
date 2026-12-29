import json,os,tempfile,types,unittest
from pathlib import Path
from unittest.mock import patch
from flask import Flask
import bridge
class FirstSetup(unittest.TestCase):
 def test_attach_after_first_request_with_prebound_journal(self):
  with tempfile.TemporaryDirectory() as t:
   p=Path(t);db=p/'data.db';db.touch();feed=p/'counters.json';a=Flask('isolated');log=bridge.Journal(db);bridge.bind(a,log)
   with a.test_client() as c:
    self.assertEqual(c.get('/api/shield/events').status_code,200)
    with self.assertRaises(AssertionError):bridge.bind(a,log)
    d=p/'downloads';d.mkdir();i=p/'incoming';i.mkdir()
    cfg=p/'bridge.json';cfg.write_text(json.dumps({'policy_reviewed':True,'roots':{n:{'path':str(x),'identity':[x.stat().st_dev,x.stat().st_ino]} for n,x in [('downloads',d),('incoming',i)]},'feed':str(feed),'stream_limit':512*1024**2,'excluded_names':[],'excluded_suffixes':[]}))
    backend=types.SimpleNamespace(DB_PATH=db,active_job=None,app=a,_skip_scheduled=lambda n:False,MAX_STREAM_BYTES=512*1024**2,CLAMAV_HOST='127.0.0.1',CLAMAV_PORT=3310)
    with patch('bridge.os.statvfs',return_value=types.SimpleNamespace(f_flag=os.ST_RDONLY)),patch('bridge.Incoming') as incoming,patch('bridge.Bridge.start'):
     w=bridge.attach(backend,cfg,log)
     try:self.assertIs(w.log,log);self.assertEqual(c.get('/api/shield/events').status_code,200)
     finally:os.close(w.guard)
