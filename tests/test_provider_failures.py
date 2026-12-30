import importlib.machinery
import importlib.util
import json
import urllib.error
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
loader = importlib.machinery.SourceFileLoader("exposure_monitor_provider_tests", str(ROOT / "exposure-monitor"))
spec = importlib.util.spec_from_loader(loader.name, loader)
monitor = importlib.util.module_from_spec(spec)
loader.exec_module(monitor)


class ProviderFailureTests(unittest.TestCase):
    def test_rate_limit_is_reported_without_exception(self):
        error = urllib.error.HTTPError("https://provider.invalid", 429, "rate limited", {}, None)
        with mock.patch.object(monitor.urllib.request, "urlopen", side_effect=error):
            status, data, message = monitor.try_http_get_json("https://provider.invalid")
        self.assertEqual(status, 429)
        self.assertIsNone(data)
        self.assertEqual(message, "HTTP 429")

    def test_network_timeout_is_reported_without_exception(self):
        error = urllib.error.URLError(TimeoutError("request timed out"))
        with mock.patch.object(monitor.urllib.request, "urlopen", side_effect=error):
            status, data, message = monitor.try_http_get_json("https://provider.invalid")
        self.assertIsNone(status)
        self.assertIsNone(data)
        self.assertIn("network error", message)
        self.assertIn("timed out", message)

    def test_malformed_json_is_reported_without_exception(self):
        response = mock.MagicMock()
        response.status = 200
        response.read.return_value = b"{not-json"
        response.__enter__.return_value = response
        response.__exit__.return_value = False
        with mock.patch.object(monitor.urllib.request, "urlopen", return_value=response):
            status, data, message = monitor.try_http_get_json("https://provider.invalid")
        self.assertIsNone(status)
        self.assertIsNone(data)
        self.assertIn("Expecting", message)

    def test_not_found_is_a_clean_empty_result(self):
        error = urllib.error.HTTPError("https://provider.invalid", 404, "not found", {}, None)
        with mock.patch.object(monitor.urllib.request, "urlopen", side_effect=error):
            status, data, message = monitor.try_http_get_json("https://provider.invalid")
        self.assertEqual(status, 404)
        self.assertIsNone(data)
        self.assertIsNone(message)


if __name__ == "__main__":
    unittest.main()
