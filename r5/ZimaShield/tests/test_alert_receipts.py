"""Positive cache reconciliation is exact, read-only, and crash-safe; no ambiguous POST retry."""
import base64,http.server,json,os,pathlib,socketserver,tempfile,threading,time,unittest
import incidents as I
class ReceiptTests(unittest.TestCase):
 def setUp(self):
  self.t=tempfile.TemporaryDirectory();self.addCleanup(self.t.cleanup);self.p=pathlib.Path(self.t.name)
  self.now=int(time.time());self.rows=[];self.posts=0;self.gets=0;self.mode='lost';self.token='tk_fixture1234567890';self.sub='fixture-private-subscriber'
  p=self.p/'enroll.json';p.write_text(json.dumps({'username':'subscriber','password':self.sub,'topic':'zimashield-alerts','url':I.EXPECTED.rsplit('/',1)[0]}));p.chmod(0o600)
  self.enroll=p;self.sock=str(self.p/'ntfy.sock');parent=self
  class H(http.server.BaseHTTPRequestHandler):
   def log_message(self,*a):pass
   def response(self,n,b):self.send_response(n);self.send_header('Content-Length',str(len(b)));self.end_headers();self.wfile.write(b)
   def do_POST(self):
    if self.headers.get('Authorization')!='Bearer '+parent.token:return self.response(401,b'{}')
    body=self.rfile.read(int(self.headers['Content-Length'])).decode();parent.posts+=1
    row={'id':'receipt-'+str(parent.posts),'time':parent.now,'event':'message','topic':'zimashield-alerts','title':self.headers['Title'],'message':body,'priority':4 if self.headers['Priority']=='high' else 3,'tags':[self.headers['Tags']]}
    if parent.mode!='missing':parent.rows.append(row)
    if parent.mode=='lost':return # server accepted to cache, response disappeared
    if parent.mode=='missing':return
    self.response(200,json.dumps(row).encode())
   def do_GET(self):
    parent.gets+=1
    if self.headers.get('Authorization')!='Basic '+base64.b64encode(('subscriber:'+parent.sub).encode()).decode():return self.response(401,b'{}')
    self.response(200,b'\n'.join(json.dumps(r).encode() for r in parent.rows))
  self.server=socketserver.UnixStreamServer(self.sock,H);self.th=threading.Thread(target=self.server.serve_forever,daemon=True);self.th.start();self.addCleanup(self.finish)
  self.transport=I.PrivateTransport(I.EXPECTED,self.token,self.enroll,self.sock)
  self.ledger=I.Ledger(self.p/'ledger.sqlite3');self.addCleanup(lambda:self.ledger.close())
 def finish(self):self.server.shutdown();self.server.server_close();self.th.join()
 def episode(self,key='x'):self.ledger.episode('malware',key,True,self.now)
 def restart(self):self.ledger.close();self.ledger=I.Ledger(self.p/'ledger.sqlite3')
 def test_lost_ack_positive_cache_reconciles_no_resend_after_restart(self):
  self.episode();self.ledger.drain(self.now,self.transport);self.assertEqual(self.ledger.state(),{'uncertain':1});self.assertEqual(self.posts,1)
  self.restart();self.ledger.reconcile(self.transport,self.now);self.assertEqual(self.ledger.state(),{'sent':1});self.assertEqual(self.ledger.c.execute('select delivery_evidence from outbox').fetchone()[0],'cache')
  for n in range(10):self.ledger.drain(self.now+n*60,self.transport);self.ledger.reconcile(self.transport,self.now+n*60)
  self.assertEqual(self.posts,1);self.ledger.episode('malware','x',False,self.now+600);self.mode='ok';self.ledger.drain(self.now+600,self.transport);self.assertEqual(self.posts,2);self.assertEqual(self.ledger.state(),{'sent':2})
 def test_absence_or_wrong_tag_never_accepts_or_reposts(self):
  self.mode='missing';self.episode();self.ledger.drain(self.now,self.transport);self.ledger.reconcile(self.transport,self.now);self.assertEqual(self.ledger.state(),{'uncertain':1})
  self.rows=[{'id':'other','time':self.now,'event':'message','topic':'zimashield-alerts','title':I.message('malware','open',1)[0],'message':I.message('malware','open',1)[1],'priority':4,'tags':['zs-'+'a'*32]}]
  self.restart();self.ledger.reconcile(self.transport,self.now+60);self.ledger.drain(self.now+3600,self.transport);self.assertEqual(self.posts,1);self.assertEqual(self.ledger.state(),{'uncertain':1})
  self.mode='ok';self.episode('new');self.ledger.drain(self.now+3601,self.transport);self.assertEqual(self.posts,2);self.assertEqual(self.ledger.state(),{'sent':1,'uncertain':1})
 def test_multiple_receipts_remain_uncertain(self):
  self.episode();self.ledger.drain(self.now,self.transport);self.rows.append(dict(self.rows[0],id='different'))
  self.ledger.reconcile(self.transport,self.now);self.assertEqual(self.ledger.state(),{'uncertain':1});self.assertEqual(self.posts,1)
 def test_legacy_uncertain_without_reference_is_not_falsely_resolved(self):
  self.episode();self.ledger.drain(self.now,lambda *a:(_ for _ in ()).throw(I.DeliveryUncertain()));self.restart();self.ledger.reconcile(self.transport,self.now)
  self.assertEqual(self.gets,0);self.assertEqual(self.ledger.state(),{'uncertain':1})
 def test_response_and_group_exact(self):
  self.mode='ok';self.episode();self.episode('second');self.ledger.drain(self.now,self.transport);self.assertEqual(self.posts,1);self.assertEqual(self.ledger.state(),{'sent':2});self.assertIn('2 new malware',self.rows[0]['message'])
 def test_migrated_enrollment_exact_topic_url_and_reject_other_server(self):
  s=json.loads(self.enroll.read_text());s['url']=I.EXPECTED;self.enroll.write_text(json.dumps(s))
  self.episode();self.ledger.drain(self.now,self.transport);self.ledger.reconcile(self.transport,self.now);self.assertEqual(self.ledger.state(),{'sent':1})
  s['url']='https://wrong.invalid/zimashield-alerts';self.enroll.write_text(json.dumps(s));self.episode('other');self.ledger.drain(self.now,self.transport)
  self.ledger.reconcile(self.transport,self.now);self.assertEqual(self.ledger.state(),{'sent':1,'uncertain':1});self.assertEqual(self.posts,2)
 def test_crash_after_cache_before_outbox_commit(self):
  self.episode();self.ledger.drain(self.now,self.transport)
  with self.ledger.c:self.ledger.c.execute("UPDATE outbox SET state='sending'")
  self.restart();self.ledger.reconcile(self.transport,self.now);self.assertEqual(self.ledger.state(),{'sent':1});self.assertEqual(self.posts,1)
if __name__=='__main__':unittest.main()
