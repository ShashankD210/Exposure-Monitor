import importlib.util
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("exposure_server_alert_tests", ROOT / "server.py")
server = importlib.util.module_from_spec(spec)
spec.loader.exec_module(server)


class AlertDeliveryRetryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.previous_data = server.DATA
        server.DATA = Path(self.tmp.name)

    def tearDown(self):
        server.DATA = self.previous_data
        self.tmp.cleanup()

    def target(self, value="example.com"):
        return {"type": "domain", "value": value, "findings": [{"severity": "high", "title": "Exposure"}]}

    def test_failed_webhook_is_persisted_and_retried_after_backoff(self):
        target = self.target()
        with mock.patch.dict(os.environ, {"ALERT_WEBHOOK_URL": "https://alerts.invalid/hook", "ALERT_EMAIL_TO": ""}):
            with mock.patch.object(server.urllib.request, "urlopen", side_effect=OSError("temporary outage")) as send:
                server.notify(target)
                path = server.DATA / "alert_queue.json"
                queued = json.loads(path.read_text())
                self.assertEqual(queued[0]["status"], "pending")
                self.assertEqual(queued[0]["attempts"], 1)
                due = queued[0]["next_attempt_at"]
                server.process_alert_queue(now=due - 1)
                self.assertEqual(send.call_count, 1)
                with mock.patch.object(server.urllib.request, "urlopen", return_value=mock.MagicMock()) as retry:
                    server.process_alert_queue(now=due)
                    self.assertEqual(retry.call_count, 1)
                queued = json.loads(path.read_text())
                self.assertEqual(queued[0]["status"], "sent")
                state = json.loads((server.DATA / "alert_state.json").read_text())
                self.assertEqual(state["domain:example.com"]["webhook"], server.alert_fingerprint(target["findings"]))

    def test_successful_webhook_remains_deduplicated(self):
        target = self.target("example.org")
        with mock.patch.dict(os.environ, {"ALERT_WEBHOOK_URL": "https://alerts.invalid/hook", "ALERT_EMAIL_TO": ""}):
            with mock.patch.object(server.urllib.request, "urlopen", return_value=mock.MagicMock()) as send:
                server.notify(target)
                server.notify(target)
                self.assertEqual(send.call_count, 1)

    def test_retry_exhaustion_moves_entry_to_dead_letter(self):
        target = self.target("example.net")
        with mock.patch.dict(os.environ, {"ALERT_WEBHOOK_URL": "https://alerts.invalid/hook", "ALERT_EMAIL_TO": ""}):
            with mock.patch.object(server.urllib.request, "urlopen", side_effect=OSError("offline")):
                server.notify(target)
                queue = json.loads((server.DATA / "alert_queue.json").read_text())
                entry = queue[0]
                for _ in range(7):
                    server.process_alert_queue(now=entry["next_attempt_at"])
                    entry = json.loads((server.DATA / "alert_queue.json").read_text())[0]
                self.assertEqual(entry["status"], "dead")
                self.assertEqual(entry["attempts"], 8)

    def test_retry_worker_runs_without_scheduler_and_stops_cleanly(self):
        stop = mock.Mock()
        stop.is_set.side_effect = [False, True]
        with mock.patch.object(server, "process_alert_queue") as process:
            server.alert_retry_worker(stop, poll_seconds=2)
        process.assert_called_once_with()
        stop.wait.assert_called_once_with(2)

    def test_queue_prunes_completed_history_without_dropping_pending_alerts(self):
        pending = [{"id": "pending", "status": "pending", "attempts": 2}]
        completed = [{"id": str(i), "status": "sent"} for i in range(5100)]
        server._write_alert_queue(completed + pending)
        rows = json.loads((server.DATA / "alert_queue.json").read_text())
        self.assertIn("pending", [row["id"] for row in rows])
        self.assertEqual(len(rows), 5001)

    def test_queue_capacity_rejects_without_overwriting_pending_alerts(self):
        rows = [{"id": str(i), "status": "pending"} for i in range(server.MAX_PENDING_ALERTS + 1)]
        with self.assertRaisesRegex(ValueError, "pending capacity reached"):
            server._write_alert_queue(rows)
        self.assertFalse((server.DATA / "alert_queue.json").exists())

    def test_queue_is_private_and_deduplicates_pending_fingerprint(self):
        target = self.target("example.edu")
        with mock.patch.dict(os.environ, {"ALERT_WEBHOOK_URL": "https://alerts.invalid/hook", "ALERT_EMAIL_TO": ""}):
            with mock.patch.object(server.urllib.request, "urlopen", side_effect=OSError("offline")):
                server.notify(target)
                server.notify(target)
        path = server.DATA / "alert_queue.json"
        self.assertEqual(len(json.loads(path.read_text())), 1)
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)


if __name__ == "__main__":
    unittest.main()

    def test_bounded_integer_environment_validation(self):
        with mock.patch.dict(os.environ, {"ALERT_RETRY_POLL_SECONDS": "45"}):
            self.assertEqual(server.bounded_int_env("ALERT_RETRY_POLL_SECONDS", 15, 1, 300), 45)
        with mock.patch.dict(os.environ, {"ALERT_RETRY_POLL_SECONDS": "bad"}):
            with self.assertRaisesRegex(SystemExit, "must be an integer"):
                server.bounded_int_env("ALERT_RETRY_POLL_SECONDS", 15, 1, 300)
        with mock.patch.dict(os.environ, {"ALERT_RETRY_POLL_SECONDS": "301"}):
            with self.assertRaisesRegex(SystemExit, "between 1 and 300"):
                server.bounded_int_env("ALERT_RETRY_POLL_SECONDS", 15, 1, 300)

