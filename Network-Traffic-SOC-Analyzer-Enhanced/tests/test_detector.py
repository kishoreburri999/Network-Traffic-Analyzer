import unittest
import pandas as pd
from detector import validate,detect
class DetectionTests(unittest.TestCase):
 def test_all_rules(self):
  df=validate(pd.read_csv('sample_data/network_events.csv'))
  rules=set(detect(df).rule)
  for name in ['Possible port scan','Repeated authentication failures','Large allowed transfer','High DNS request volume','Unusual allowed destination port']:
   self.assertIn(name,rules)
 def test_invalid_port(self):
  df=pd.DataFrame([dict(timestamp='2026-01-01T00:00:00Z',source_ip='192.0.2.1',destination_ip='192.0.2.2',destination_port=70000,protocol='tcp',bytes=2,action='allowed',event_type='connection')])
  with self.assertRaises(ValueError):validate(df)
