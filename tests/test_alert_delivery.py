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

    def test_failed_webhook_is_not_marked_sent_and_can_retry(self):
        target = {
            "type": "domain",
            "value": "example.com",
            "findings": [{"severity": "high", "title": "Exposure"}],
        }
        with mock.patch.dict(os.environ, {"ALERT_WEBHOOK_URL": "https://alerts.invalid/hook", "ALERT_EMAIL_TO": ""}):
            with mock.patch.object(server.urllib.request, "urlopen", side_effect=[OSError("temporary outage"), mock.MagicMock()]) as send:
                server.notify(target)
                state_path = server.DATA / "alert_state.json"
                if state_path.exists():
                    state = json.loads(state_path.read_text())
                    self.assertNotIn("webhook", state.get("domain:example.com", {}))
                server.notify(target)
                self.assertEqual(send.call_count, 2)
                state = json.loads(state_path.read_text())
                self.assertEqual(state["domain:example.com"]["webhook"], server.alert_fingerprint(target["findings"]))

    def test_successful_webhook_remains_deduplicated(self):
        target = {
            "type": "domain",
            "value": "example.org",
            "findings": [{"severity": "high", "title": "Exposure"}],
        }
        with mock.patch.dict(os.environ, {"ALERT_WEBHOOK_URL": "https://alerts.invalid/hook", "ALERT_EMAIL_TO": ""}):
            with mock.patch.object(server.urllib.request, "urlopen", return_value=mock.MagicMock()) as send:
                server.notify(target)
                server.notify(target)
                self.assertEqual(send.call_count, 1)


if __name__ == "__main__":
    unittest.main()
