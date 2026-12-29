import unittest,tempfile,pathlib,sqlite3,json,struct,threading,socketserver,http.server,os,time
os.environ.setdefault("ZIMASHIELD_GATEWAYS","fixture-lan,fixture-tunnel")
import incidents as I
class Engine(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
  self.root=pathlib.Path(self.tmp.name);self.file=self.root/'events.sqlite3'
  with sqlite3.connect(self.file) as d:
   d.executescript("""CREATE TABLE shield_events_v1(id INTEGER PRIMARY KEY,folder TEXT,path TEXT,detail TEXT,kind TEXT,resolved_at INTEGER);
   CREATE TABLE scans(id INTEGER PRIMARY KEY,infected INTEGER,status TEXT,finished_at TEXT,errors INTEGER,skipped INTEGER,detections_json TEXT);""")
  self.ledger=self.new_ledger();self.addCleanup(lambda:self.ledger.close())
  self.cfg={'feed':'fixture','resolved':[]};self.events=[];self.now=100000
  self.burst=False;self.gap=False;self.ssh=0;self.gw={x:0 for x in I.GATEWAYS};self.active=None;self.fail_db=False;self.fail_active=False
  self.feed_ok=True;self.ssh_ok=True
 def new_ledger(self):return I.Ledger(self.root/'alerts.sqlite3')
 def db(self):
  if self.fail_db:raise OSError('fixture source unavailable')
  c=sqlite3.connect(self.file);c.row_factory=sqlite3.Row;return c
 def send(self,title,body,priority):
  self.events.append((self.now,title,body,priority));return 'fixture-'+str(len(self.events))
 def feed(self,p):
  if not self.feed_ok:raise OSError('fixture feed unavailable')
  return {'ts':self.now,'burst':self.burst,'gap':self.gap,'errors':2,'detections':0,'pending':0}
 def journal(self):
  if not self.ssh_ok:raise OSError('fixture journal unavailable')
  return self.ssh
 def gateway(self,name,now):
  n=self.gw[name]
  if n is None:raise OSError('fixture log unavailable')
  return n
 def api(self,path,route):
  self.assertEqual(route,'/api/status')
  if self.fail_active:raise OSError('fixture active unavailable')
  return json.dumps({'active':self.active}).encode()
 def tick(self,advance=10,send=None):
  self.now+=advance
  return I.tick(self.ledger,self.cfg,self.now,self.feed,self.journal,self.send if send is None else send,self.db,self.api,self.gateway)
 def event(self,id,folder='downloads',parts=('a.zip',),detail='stream: Eicar-Test-Signature FOUND',kind='detection',resolved=None):
  with self.db() as d:d.execute('INSERT INTO shield_events_v1 VALUES(?,?,?,?,?,?)',(id,folder,json.dumps(parts),detail,kind,resolved))
 def scan(self,id,items,skipped=0,errors=0,infected=None,finished='date',status='infected'):
  with self.db() as d:d.execute('INSERT INTO scans VALUES(?,?,?,?,?,?,?)',(id,len(items) if infected is None else infected,status,finished,errors,skipped,json.dumps(items)))
 def review(self,id,infected,skipped=0,errors=0):
  self.cfg['resolved'].append(dict(id=id,finished_at='date',infected=infected,skipped=skipped,errors=errors))
 def detail(self,name='a.zip',sig='Eicar-Test-Signature'):
  return {'file':'/scheduled-scan/downloads/'+name,'signature':sig}
 def test_routine_history_does_not_alert_24h(self):
  self.event(1);self.scan(1,[self.detail()])
  self.tick();self.assertEqual(self.events,[])
  for x in range(2,146):
   self.event(x,detail='Exceeds stream limit',kind='skip')
   self.scan(x,[],skipped=2,status='clean')
   self.tick(600)
  self.assertEqual(self.events,[]);self.assertEqual(self.ledger.state(),{})
 def test_malware_same_case_across_watcher_and_scans_restarts(self):
  self.tick()
  self.event(2);self.tick();self.assertEqual(len(self.events),1)
  self.scan(1,[self.detail()]);self.tick();self.assertEqual(len(self.events),1)
  self.ledger.close();self.ledger=self.new_ledger()
  self.scan(2,[self.detail()]);self.tick();self.assertEqual(len(self.events),1)
  self.scan(3,[self.detail('b.exe')]);self.tick();self.assertEqual(len(self.events),2)
  for _ in range(20):self.tick(600)
  self.assertEqual(len(self.events),2)
 def test_recovery_only_verified_every_reference(self):
  self.tick();self.event(2);self.tick();self.scan(1,[self.detail()]);self.tick()
  with self.db() as d:d.execute('UPDATE shield_events_v1 SET resolved_at=100000 WHERE id=2')
  self.tick();self.assertEqual(len(self.events),1)
  self.review(1,infected=999);self.tick();self.assertEqual(len(self.events),1)
  self.review(1,infected=1);self.tick();self.assertEqual(len(self.events),2);self.assertIn('recovery',self.events[-1][1])
  self.tick(1000);self.assertEqual(len(self.events),2)
  self.event(3);self.tick();self.assertEqual(len(self.events),3);self.assertIn('alert',self.events[-1][1])
 def test_active_scan_new_findings_and_completion(self):
  self.tick();self.active={'id':5,'infected':1,'detections':[self.detail()]};self.tick()
  self.assertEqual(len(self.events),1)
  self.active['infected']=2;self.active['detections'].append(self.detail('b.exe'));self.tick();self.assertEqual(len(self.events),2)
  self.scan(5,self.active['detections']);self.active=None;self.tick();self.assertEqual(len(self.events),2)
 def test_same_poll_groups_distinct_malware(self):
  self.tick();self.event(1,parts=('a.exe',));self.event(2,parts=('b.exe',));self.tick()
  self.assertEqual(len(self.events),1);self.assertIn('2 new malware',self.events[0][2])
  self.assertEqual(self.ledger.state().get('sent'),2)
 def test_no_malware_alert_for_archive_limit_or_routine_scan(self):
  self.tick();self.event(2,detail='stream: Heuristics.Limits.Exceeded.MaxFileSize FOUND')
  self.scan(1,[self.detail(sig='Heuristics.Limits.Exceeded.MaxFileSize')])
  self.tick();self.assertEqual(self.events,[])
 def test_missing_detection_detail_not_silent(self):
  self.tick();self.scan(1,[{'file':'/scheduled-scan/downloads/no-sig'}],infected=1);self.tick()
  self.assertEqual(len(self.events),1);self.assertIn('malware',self.events[0][1])
 def test_ransomware_episode_no_duplicate_unknown_is_not_recovery(self):
  self.tick();self.burst=True;self.tick();self.assertEqual(len(self.events),1);self.assertEqual(self.events[-1][-1],'high')
  for _ in range(60):self.tick(30)
  self.assertEqual(len(self.events),1)
  self.feed_ok=False;self.tick();self.assertEqual(len(self.events),1)
  self.feed_ok=True;self.burst=False;self.tick();self.assertEqual(len(self.events),2);self.assertIn('recovery',self.events[-1][1])
  self.tick();self.assertEqual(len(self.events),2)
  self.burst=True;self.tick();self.assertEqual(len(self.events),3)
 def test_ssh_and_gateway_critical_no_global_throttle(self):
  self.tick();self.ssh=1;self.gw[I.GATEWAYS[0]]=1;self.burst=True;self.tick()
  self.assertEqual(len(self.events),3);self.assertTrue(all(x[-1]=='high' for x in self.events))
  self.ssh=500;self.gw[I.GATEWAYS[0]]=8;self.tick();self.assertEqual(len(self.events),3)
  self.ssh_ok=False;self.gw[I.GATEWAYS[0]]=None;self.tick();self.assertEqual(len(self.events),3)
  self.ssh_ok=True;self.ssh=0;self.gw[I.GATEWAYS[0]]=0;self.burst=False;self.tick()
  self.assertEqual(len(self.events),6);self.assertTrue(all('recovery' in x[1] for x in self.events[3:]))
  self.tick(1000);self.assertEqual(len(self.events),6)
  self.ssh=1;self.tick();self.assertEqual(len(self.events),7)
 def test_protection_outage_waits_then_one_recovery(self):
  self.tick();self.fail_active=True;self.tick()
  self.tick(119);self.assertEqual(len(self.events),0)
  self.tick(1);self.assertEqual(len(self.events),1);self.assertIn('telemetry alert',self.events[0][1])
  self.tick(3600);self.assertEqual(len(self.events),1)
  self.fail_active=False;self.tick();self.assertEqual(len(self.events),2);self.assertIn('recovery',self.events[-1][1])
 def test_retry_only_before_send_and_other_new_incident_immediate(self):
  self.tick()
  def fail(*a):raise I.RetryBeforeSend()
  self.ssh=1;self.tick(send=fail);self.assertEqual(self.ledger.state(),{'pending':1})
  self.burst=True;self.tick();self.assertEqual(len(self.events),1);self.assertIn('ransomware',self.events[0][1])
  self.tick(60);self.assertEqual(len(self.events),2);self.assertIn('SSH',self.events[-1][1])
  self.ledger.close();self.ledger=self.new_ledger();self.tick(600);self.assertEqual(len(self.events),2)
 def test_ambiguous_delivery_and_crash_no_resend(self):
  self.tick();self.ssh=1
  def uncertain(*a):raise I.DeliveryUncertain()
  self.tick(send=uncertain);self.assertEqual(self.ledger.state(),{'uncertain':1})
  self.ledger.close();self.ledger=self.new_ledger();self.tick(600);self.assertEqual(self.events,[])
  self.ssh=0;self.tick();self.assertEqual(self.events,[]) # do not send recovery of unconfirmed open.
  self.burst=True
  with self.ledger.c:
   cid=self.ledger.open('ransomware','rapid-file-change',self.now)
   self.ledger.c.execute("UPDATE outbox SET state='sending' WHERE case_id=?",(cid,))
  self.ledger.close();self.ledger=self.new_ledger();self.tick();self.assertEqual(self.events,[]);self.assertEqual(self.ledger.state().get('uncertain'),2)
 def test_transient_incident_preserved_in_retry_queue(self):
  self.tick();self.ssh=1
  self.tick(send=lambda *a: (_ for _ in ()).throw(I.RetryBeforeSend()))
  self.ssh=0;self.tick();self.assertEqual(self.events,[])
  self.tick(60);self.assertEqual(len(self.events),1)
  self.tick();self.assertEqual(len(self.events),2);self.assertIn('recovery',self.events[1][1])
 def test_source_unavailable_does_not_fake_malware_recovery(self):
  self.tick();self.event(1);self.tick();self.fail_db=True;self.tick(100);self.assertEqual(len(self.events),1)
  self.fail_db=False;self.tick();self.assertEqual(len(self.events),1)

class Transport(unittest.TestCase):
 def test_gateway_parser_distinguishes_challenge(self):
  text=b'GET / HTTP/1.1 401\nuser "wrong": password mismatch\nuser "invalid" was not found\nGET / 200\n'
  raw=struct.pack('>BxxxI',2,len(text))+text
  self.assertEqual(I.count_bad_gateway(raw),2);self.assertEqual(I.count_bad_gateway(text),2)
  self.assertEqual(I.count_bad_gateway(b'GET / 401\nGET / 403\n'),0)
  with self.assertRaises(ValueError):I.docker_lines(raw[:-1])
 def test_private_transport_receipt_and_explicit_reject(self):
  with tempfile.TemporaryDirectory() as t:
   path=os.path.join(t,'fake.sock');observed=[];result=[200,401,500,200]
   class H(http.server.BaseHTTPRequestHandler):
    def log_message(self,*args):pass
    def do_POST(self):
     b=self.rfile.read(int(self.headers['Content-Length']));observed.append((self.path,self.headers['Authorization'],self.headers['Title'],self.headers['Priority'],b))
     status=result.pop(0);out=b'{"id":"fake-receipt"}' if len(result)!=0 else b'{}'
     self.send_response(status);self.send_header('Content-Length',str(len(out)));self.end_headers();self.wfile.write(out)
   server=socketserver.UnixStreamServer(path,H);th=threading.Thread(target=server.serve_forever,daemon=True);th.start()
   try:
    args=(I.EXPECTED,'tk_fixture1234567890','ZimaShield malware alert','Synthetic test, no external delivery','high')
    self.assertEqual(I.publish(*args,socket_path=path),'fake-receipt')
    with self.assertRaises(I.RetryBeforeSend):I.publish(*args,socket_path=path)
    with self.assertRaises(I.DeliveryUncertain):I.publish(*args,socket_path=path)
    with self.assertRaises(I.DeliveryUncertain):I.publish(*args,socket_path=path)
    with self.assertRaises(I.RetryBeforeSend):I.publish('https://other.invalid',*args[1:],socket_path=path)
    self.assertEqual(len(observed),4);self.assertEqual(observed[0][:4],('/zimashield-alerts','Bearer tk_fixture1234567890','ZimaShield malware alert','high'))
   finally:server.shutdown();server.server_close();th.join()
if __name__=='__main__':unittest.main(verbosity=2)
