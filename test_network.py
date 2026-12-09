import unittest, tempfile, time
from pathlib import Path
from unittest.mock import patch
import network_evidence as n
from app import CAT, EvidenceCache
class NetworkTests(unittest.TestCase):
    def test_rates(self):
        self.assertEqual(n.rates({'eth0':(10,20)},{'eth0':(1034,2068)},2),{'eth0':{'rx':512.0,'tx':1024.0}})
        self.assertEqual(n.rates({'eth0':(10,20)},{'eth0':(1,2)},1),{})
    def test_syn_parse(self):
        self.assertEqual(n.parse_syn('1700000000.123 IP 192.0.2.1.43210 > 192.0.2.2.80: tcp 0','eth0'),(1700000000.123,'eth0','192.0.2.1',43210,'192.0.2.2',80))
        self.assertIsNone(n.parse_syn('unrecognised line','eth0'))
    def test_today_and_catalogue(self):
        with tempfile.TemporaryDirectory() as d, patch.object(n,'DB',Path(d)/'net.db'):
            db=n.connect();n.save_sample({'eth0':{'rx':1024,'tx':2048}},2,db)
            db.execute('INSERT INTO syn VALUES(?,?,?,?,?,?)',(time.time(),'eth0','192.0.2.1',43210,'192.0.2.2',80));db.commit();db.close()
            self.assertIn('2,048',n.today('traffic')['output']);self.assertIn('192.0.2.2:80',n.today('syn')['output'])
            item=next(x for x in CAT.values() if x['title']=='Today’s inbound TCP connection attempts')
            self.assertEqual(EvidenceCache().get(item)[0]['status'],'Collected')
            self.assertFalse(any('slide' in x for x in CAT.values()))
