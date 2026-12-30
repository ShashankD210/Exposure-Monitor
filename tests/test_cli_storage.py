import importlib.machinery
import importlib.util
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]


class CliStoragePathTests(unittest.TestCase):
    def test_cli_honors_exposure_data_dir_for_shared_watchlist(self):
        with tempfile.TemporaryDirectory() as temporary:
            data_dir = Path(temporary) / "shared-data"
            with mock.patch.dict(os.environ, {"EXPOSURE_DATA_DIR": str(data_dir)}):
                spec = importlib.util.spec_from_loader(
                    "exposure_monitor_cli_test",
                    importlib.machinery.SourceFileLoader("exposure_monitor_cli_test", str(ROOT / "exposure-monitor")),
                )
                cli = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(cli)
            self.assertEqual(Path(cli.WATCHLIST_FILE), data_dir / "watchlist.json")
            self.assertEqual(Path(cli.watchlist_store.database_path(cli.WATCHLIST_FILE)), data_dir / "watchlist.sqlite3")
            self.assertEqual(Path(cli.CONFIG_DIR), Path.home() / ".config" / "exposure-monitor")


if __name__ == "__main__":
    unittest.main()
