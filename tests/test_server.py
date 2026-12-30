import importlib.util
import os
import tempfile
import unittest
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location("exposure_server",ROOT/"server.py")
server=importlib.util.module_from_spec(spec)
spec.loader.exec_module(server)

class ServerSchemaTests(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory()
  server.DATA=Path(self.tmp.name)
 def tearDown(self):self.tmp.cleanup()
 def test_dashboard_schema_maps_cli_fields(self):
  item={"type":"domain","value":"example.com","findings":[],"checked_at":"2026-01-01T00:00:00Z","notes":["partial"]}
  result=server.dashboard_target(item)
  self.assertEqual(result["status"],"clear")
  self.assertEqual(result["checkedAt"],item["checked_at"])
  self.assertEqual(result["sourceNotes"],["partial"])
 def test_storage_schema_roundtrip(self):
  item={"type":"email","value":"a@example.com","status":"exposed","checkedAt":"now","sourceNotes":["warning"],"findings":[]}
  stored=server.storage_target(item)
  self.assertEqual(stored["checked_at"],"now")
  self.assertEqual(stored["notes"],["warning"])
  self.assertNotIn("status",stored)
 def test_write_read_watchlist(self):
  server.write_list([{"type":"domain","value":"example.com","status":"pending","findings":[]}])
  result=server.read_list()
  self.assertEqual(result[0]["value"],"example.com")
  self.assertEqual(result[0]["status"],"pending")

if __name__=="__main__":unittest.main()
