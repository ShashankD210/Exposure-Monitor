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
 def test_dashboard_id_is_stable(self):
  item={"type":"domain","value":"example.com"}
  self.assertEqual(server.dashboard_target(item)["id"],server.dashboard_target(dict(item))["id"])
 def test_write_read_watchlist(self):
  server.write_list([{"type":"domain","value":"example.com","status":"pending","findings":[]}])
  result=server.read_list()
  self.assertEqual(result[0]["value"],"example.com")
  self.assertEqual(result[0]["status"],"pending")

 def test_legacy_watchlist_is_imported_to_sqlite_and_preserved(self):
  import json
  legacy=server.DATA/"watchlist.json"
  legacy.write_text(json.dumps([{"type":"domain","value":"legacy.example","findings":[]}]))
  self.assertEqual(server.read_list()[0]["value"],"legacy.example")
  self.assertTrue((server.DATA/"watchlist.sqlite3").is_file())
  self.assertIn("legacy.example",legacy.read_text())
  server.write_list([{"type":"domain","value":"new.example","findings":[]}])
  self.assertEqual(server.read_list()[0]["value"],"new.example")
  self.assertIn("legacy.example",legacy.read_text())

 def test_corrupt_legacy_json_blocks_migration_without_modification(self):
  legacy=server.DATA/"watchlist.json"
  legacy.write_text("{broken")
  with self.assertRaises(server.WatchlistStorageError):
   server.read_list()
  self.assertEqual(legacy.read_text(),"{broken")

 def test_corrupt_watchlist_fails_closed_without_overwriting_source(self):
  path=server.DATA/"watchlist.json"
  path.write_text("{not valid json")
  with self.assertRaises(server.WatchlistStorageError):
   server.read_list()
  with self.assertRaises(server.WatchlistStorageError):
   server.write_list([{"type":"domain","value":"replacement.example"}])
  self.assertEqual(path.read_text(),"{not valid json")

 def test_invalid_watchlist_structure_fails_closed(self):
  (server.DATA/"watchlist.json").write_text('{"unexpected":"object"}')
  with self.assertRaises(server.WatchlistStorageError):
   server.read_list()

 def test_head_checks_authentication_first(self):
  from unittest import mock
  handler=object.__new__(server.Handler)
  with mock.patch.object(server.Handler,"auth",return_value=False) as auth:
   handler.do_HEAD()
   auth.assert_called_once_with()
 def test_concurrent_watchlist_writes_keep_valid_json(self):
  import json
  import threading
  workers=[threading.Thread(target=server.write_list,args=([{"type":"domain","value":"host"+str(i)+".example","findings":[]}],)) for i in range(12)]
  for worker in workers:worker.start()
  for worker in workers:worker.join()
  import sqlite3
  database=server.DATA/"watchlist.sqlite3"
  with sqlite3.connect(str(database)) as connection:
   rows=connection.execute("SELECT payload FROM watchlist").fetchall()
  self.assertEqual(len(rows),1)
  self.assertIn('"value": "host',rows[0][0])
 def test_high_severity_alert_is_deduplicated_persistently(self):
  from unittest import mock
  from urllib.request import urlopen
  target={"type":"domain","value":"example.com","findings":[{"severity":"high","title":"Exposure"}]}
  with mock.patch.dict(os.environ,{"ALERT_WEBHOOK_URL":"https://alerts.invalid/hook","ALERT_EMAIL_TO":""}):
   with mock.patch.object(server.urllib.request,"urlopen") as send:
    server.notify(target)
    server.notify(target)
    self.assertEqual(send.call_count,1)
    state=__import__("json").loads((server.DATA/"alert_state.json").read_text())
    self.assertIn("webhook",state["domain:example.com"])
    changed={"type":"domain","value":"example.com","findings":[{"severity":"high","title":"Exposure","detail":"New evidence"}]}
    server.notify(changed)
    self.assertEqual(send.call_count,2)
 def test_auth_failure_tracking_is_bounded(self):
  from unittest import mock
  old=server.AUTH_FAILURE_MAX_CLIENTS
  old_password=server.PASSWORD
  old_failures=dict(server.AUTH_FAILURES)
  server.PASSWORD="test-password-with-more-than-16"
  server.AUTH_FAILURE_MAX_CLIENTS=2
  server.AUTH_FAILURES.clear()
  try:
   handler=object.__new__(server.Handler)
   handler.headers={}
   handler.send_response=mock.Mock()
   handler.send_header=mock.Mock()
   handler.end_headers=mock.Mock()
   for ip in ("192.0.2.1","192.0.2.2","192.0.2.3"):
    handler.client_address=(ip,1234)
    handler.auth()
   self.assertLessEqual(len(server.AUTH_FAILURES),2)
  finally:
   server.AUTH_FAILURE_MAX_CLIENTS=old
   server.PASSWORD=old_password
   server.AUTH_FAILURES.clear()
   server.AUTH_FAILURES.update(old_failures)

 def test_smtp_uses_starttls_without_authentication(self):
  from unittest import mock
  import smtplib
  with mock.patch.dict(os.environ,{"ALERT_EMAIL_TO":"ops@example.com","SMTP_HOST":"mail.example.com","SMTP_STARTTLS":"true","SMTP_USERNAME":"","ALERT_WEBHOOK_URL":""}):
   with mock.patch.object(smtplib,"SMTP") as smtp_cls:
    smtp=smtp_cls.return_value.__enter__.return_value
    server.notify({"type":"domain","value":"example.com","findings":[{"severity":"high","title":"Exposure"}]})
    smtp.starttls.assert_called_once()
    smtp.send_message.assert_called_once()

 def test_authentication_rate_limit(self):
  from unittest import mock
  old_password=server.PASSWORD
  old_failures=dict(server.AUTH_FAILURES)
  server.PASSWORD="test-password-with-more-than-16"
  server.AUTH_FAILURES.clear()
  try:
   handler=object.__new__(server.Handler)
   handler.headers={}
   handler.client_address=("192.0.2.55",1234)
   handler.send_response=mock.Mock()
   handler.send_header=mock.Mock()
   handler.end_headers=mock.Mock()
   for _ in range(server.AUTH_FAILURE_LIMIT): self.assertFalse(handler.auth())
   self.assertFalse(handler.auth())
   self.assertEqual(handler.send_response.call_args.args[0],429)
  finally:
   server.PASSWORD=old_password
   server.AUTH_FAILURES.clear()
   server.AUTH_FAILURES.update(old_failures)

class ReadinessTests(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory()
  self.previous_data=server.DATA
  self.previous_interval=server.INTERVAL
  self.previous_scheduler=server.SCHEDULER_LAST_SUCCESS
  server.DATA=Path(self.tmp.name)
  server.INTERVAL=15
  server.SCHEDULER_LAST_SUCCESS=1234567890
 def tearDown(self):
  server.DATA=self.previous_data
  server.INTERVAL=self.previous_interval
  server.SCHEDULER_LAST_SUCCESS=self.previous_scheduler
  self.tmp.cleanup()
 def test_readiness_reports_storage_and_scheduler_state(self):
  result=server.readiness_status()
  self.assertTrue(result["ready"])
  self.assertTrue(result["storage_writable"])
  self.assertTrue(result["scheduler_enabled"])
  self.assertEqual(result["scheduler_last_success"],1234567890)
 def test_readiness_fails_when_data_directory_is_missing(self):
  server.DATA=Path(self.tmp.name)/"missing"
  result=server.readiness_status()
  self.assertFalse(result["ready"])
  self.assertFalse(result["storage_writable"])

 def test_readiness_fails_when_watchlist_is_corrupt(self):
  (server.DATA/"watchlist.json").write_text("{broken")
  result=server.readiness_status()
  self.assertFalse(result["ready"])
  self.assertTrue(result["storage_writable"])
  self.assertFalse(result["watchlist_readable"])
 def test_scheduler_health_detects_stale_heartbeat_without_failing_storage_readiness(self):
  server.SCHEDULER_LAST_SUCCESS=1
  result=server.readiness_status()
  self.assertFalse(result["scheduler_healthy"])
  self.assertTrue(result["ready"])
  self.assertGreaterEqual(result["scheduler_last_success_age_seconds"],0)
 def test_scheduler_health_accepts_recent_heartbeat(self):
  server.SCHEDULER_LAST_SUCCESS=int(server.time.time())
  result=server.readiness_status()
  self.assertTrue(result["scheduler_healthy"])
  self.assertEqual(result["scheduler_last_success_age_seconds"],0)

 def test_prometheus_metrics_expose_only_aggregate_operational_state(self):
  import json
  server.write_list([{"type":"domain","value":"secret.example","findings":[]}])
  (server.DATA/"alert_queue.json").write_text(json.dumps([
   {"status":"pending","target_value":"private.example"},
   {"status":"dead","target_value":"private.example"},
   {"status":"sent","target_value":"private.example"},
  ]))
  metrics=server.prometheus_metrics()
  self.assertIn('exposure_monitor_alert_queue_entries{state="pending"} 1',metrics)
  self.assertIn('exposure_monitor_alert_queue_entries{state="dead"} 1',metrics)
  self.assertIn("exposure_monitor_ready 1",metrics)
  self.assertGreater(len(metrics.splitlines()),10)
  self.assertNotIn("private.example",metrics)
  self.assertNotIn("secret.example",metrics)

 def test_scheduler_is_healthy_when_disabled(self):
  server.INTERVAL=0
  server.SCHEDULER_LAST_SUCCESS=None
  result=server.readiness_status()
  self.assertFalse(result["scheduler_enabled"])
  self.assertTrue(result["scheduler_healthy"])
  self.assertIsNone(result["scheduler_stale_after_seconds"])

if __name__=="__main__":unittest.main()
