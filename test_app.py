import unittest, tempfile, threading, urllib.request, json
from app import Engine, parse_http, Handler, ThreadingHTTPServer, CAT, run, port_keys, process_keys, LabServer, EvidenceCache, AdminGuard
class LabTests(unittest.TestCase):
 def test_http(self):
  self.assertEqual(parse_http('192.0.2.1 - - [05/Dec/2026:10:00:00 +0000] "GET /missing HTTP/1.1" 404 10'),('192.0.2.1',404,'GET /missing HTTP/1.1'))
 def test_alerts(self):
  e=Engine(':memory:');line='192.0.2.1 - - [05/Dec/2026:10:00:00 +0000] "GET /missing HTTP/1.1" 404 10'
  for _ in range(5):e.http(line)
  for _ in range(3):e.ssh('Failed password for demo from 192.0.2.1 port 123 ssh2')
  self.assertEqual(sum(x['level']=='Alert' for x in e.snapshot()['events']),2)
  e.compare('File',{'a'},'hash');e.compare('File',{'b'},'hash');self.assertEqual(e.snapshot()['events'][0]['source'],'File')
 def test_stable_ports(self):
  a='tcp LISTEN 0 128 127.0.0.1:9090 0.0.0.0:*'
  b='tcp LISTEN 5 256 127.0.0.1:9090 0.0.0.0:* users:((python3,pid=12,fd=3))'
  self.assertEqual(port_keys(a),port_keys(b))
  e=Engine(':memory:');self.addCleanup(e.db.close)
  e.compare('Listening ports',set(),'ss',0);e.compare('Listening ports',port_keys(a),'ss',1);e.compare('Listening ports',port_keys(b),'ss',2)
  self.assertEqual(len(e.snapshot()['events']),1);self.assertEqual(e.snapshot()['alerts'][0]['level'],'Warning')
  e.compare('Listening ports',set(),'ss',3);e.compare('Listening ports',port_keys(a),'ss',4)
  self.assertEqual(len(e.snapshot()['events']),2)
 def test_process_persistence(self):
  e=Engine(':memory:');self.addCleanup(e.db.close)
  self.assertEqual(process_keys(' ps  \nss\n systemd\n'),{'systemd'})
  e.compare('Process names',{'systemd'},'ps',0);e.compare('Process names',{'systemd','short'},'ps',1);e.compare('Process names',{'systemd'},'ps',4)
  e.compare('Process names',{'systemd','demo'},'ps',5);e.compare('Process names',{'systemd','demo'},'ps',14)
  self.assertFalse(e.snapshot()['events']);e.compare('Process names',{'systemd','demo'},'ps',15)
  self.assertEqual(e.snapshot()['events'][0]['message'],'New persistent process: demo');self.assertEqual(e.snapshot()['events'][0]['level'],'Info')
 def test_session_history(self):
  with tempfile.TemporaryDirectory() as d:
   path=d+'/events.db';e=Engine(path);e.event('old','Alert','old','old');e.db.close()
   e=Engine(path);self.addCleanup(e.db.close);self.assertFalse(e.snapshot()['events']);self.assertEqual(e.db.execute('select count(*) from events').fetchone()[0],1)
   e.event('new','Alert','new','new');self.assertEqual(e.snapshot()['alert_count'],1)
 def test_retention(self):
  e=Engine(':memory:')
  for i in range(1510):e.event('test','Info','x','x')
  self.assertEqual(e.db.execute('select count(*) from events').fetchone()[0],1500)
 def test_api(self):
  s=LabServer(('127.0.0.1',0),Handler);s.engine=Engine(':memory:');t=threading.Thread(target=s.serve_forever,daemon=True);t.start();base='http://127.0.0.1:'+str(s.server_port)
  try:
   self.assertEqual(len(json.load(urllib.request.urlopen(base+'/api/catalog'))),len(CAT));self.assertIn('events',json.load(urllib.request.urlopen(base+'/api/live')));self.assertIn(b'Incident Investigation Lab',urllib.request.urlopen(base+'/').read());self.assertIn('output',json.load(urllib.request.urlopen(base+'/api/evidence/1')))
   with self.assertRaises(urllib.error.HTTPError):urllib.request.urlopen(base+'/api/evidence/unknown')
  finally:s.shutdown();s.server_close()
 def test_admin_and_cache(self):
  from unittest.mock import patch
  e=Engine(':memory:');self.addCleanup(e.db.close);e.event('old','Alert','old','old');e.pending['old']=1
  self.assertTrue(e.request_reset());self.assertFalse(e.request_reset());self.assertTrue(e.apply_reset({'tcp'},{'demo'},'hash'));self.assertFalse(e.pending);self.assertEqual(e.snapshot()['alert_count'],1)
  e.clear_view();self.assertEqual(e.snapshot()['alert_count'],0);self.assertEqual(e.db.execute('select count(*) from events').fetchone()[0],3)
  c=EvidenceCache()
  with patch('app.run',return_value={'status':'Collected','output':'demo'}) as r:
   self.assertFalse(c.get(CAT['1'])[0]['cached']);self.assertTrue(c.get(CAT['1'])[0]['cached']);self.assertEqual(r.call_count,1)
  g=AdminGuard('test-secret');self.assertEqual(g.check('a','bad')[0],403);self.assertEqual(g.check('a','test-secret')[0],200)
  for _ in range(3):g.check('a','bad')
  self.assertEqual(g.check('a','test-secret')[0],429);self.assertEqual(AdminGuard('').check('a','')[0],503)
 def test_admin_http(self):
  s=LabServer(('127.0.0.1',0),Handler);s.guard=AdminGuard('test-secret');s.engine=Engine(':memory:');t=threading.Thread(target=s.serve_forever,daemon=True);t.start();base='http://127.0.0.1:'+str(s.server_port)
  try:
   req=urllib.request.Request(base+'/',headers={'Host':'10.0.40.86:8080'});self.assertEqual(urllib.request.urlopen(req).status,200)
   def post(action,pw):return urllib.request.urlopen(urllib.request.Request(base+'/api/admin/'+action,data=json.dumps({'password':pw}).encode(),headers={'Content-Type':'application/json'}))
   with self.assertRaises(urllib.error.HTTPError) as err:post('reset','wrong')
   self.assertEqual(err.exception.code,403);self.assertFalse(s.engine.reset_pending)
   self.assertEqual(post('reset','test-secret').status,202);self.assertTrue(s.engine.reset_pending)
   self.assertEqual(post('clear','test-secret').status,200)
  finally:s.shutdown();s.server_close();s.engine.db.close()
 def test_missing(self):self.assertEqual(run('no-such-command-cis2051')['status'],'Unavailable')
if __name__=='__main__':unittest.main()
