import importlib.machinery,importlib.util,unittest
from pathlib import Path
p=Path(__file__).resolve().parents[1]/"exposure-monitor"
l=importlib.machinery.SourceFileLoader("tested_monitor",str(p));s=importlib.util.spec_from_loader(l.name,l);m=importlib.util.module_from_spec(s);l.exec_module(m)
class ValidationTests(unittest.TestCase):
 def test_email(self):self.assertEqual(m.normalize_target("email"," A@Example.com "),"a@example.com")
 def test_domain(self):self.assertEqual(m.normalize_target("domain","Example.COM."),"example.com")
 def test_ip(self):self.assertEqual(m.normalize_target("ip","2001:0db8::1"),"2001:db8::1")
 def test_bad_ip(self):
  with self.assertRaises(ValueError):m.normalize_target("ip","999.1.1.1")
 def test_url_requires_scheme(self):
  with self.assertRaises(ValueError):m.normalize_target("url","example.com")
 def test_bad_domain(self):
  with self.assertRaises(ValueError):m.normalize_target("domain","-bad.example")
 def test_unknown_type(self):
  with self.assertRaises(ValueError):m.normalize_target("unknown","abc")
if __name__=="__main__":unittest.main()
