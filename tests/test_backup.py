import io, json, tarfile, tempfile, unittest
from pathlib import Path
from scripts.backup_data import write_backup
from scripts.restore_data import restore_backup
from scripts.verify_backup import verify_backup

class BackupRestoreTests(unittest.TestCase):
    def test_round_trip_restores_only_known_state(self):
        with tempfile.TemporaryDirectory() as source, tempfile.TemporaryDirectory() as target:
            source_dir, target_dir = Path(source), Path(target)
            (source_dir / "watchlist.json").write_text('[{"type":"domain"}]')
            (source_dir / "alert_state.json").write_text('{"domain:example.com":{}}')
            (source_dir / "alert_queue.json").write_text('[{"channel":"webhook","status":"pending"}]')
            (source_dir / "unrelated.txt").write_text("must not be backed up")
            archive = io.BytesIO(); write_backup(archive, source_dir); archive.seek(0)
            restore_backup(archive, target_dir)
            self.assertEqual((target_dir / "watchlist.json").read_text(), '[{"type":"domain"}]')
            self.assertEqual((target_dir / "alert_state.json").read_text(), '{"domain:example.com":{}}')
            self.assertEqual((target_dir / "alert_queue.json").read_text(), '[{"channel":"webhook","status":"pending"}]')
            self.assertFalse((target_dir / "unrelated.txt").exists())
            self.assertEqual((target_dir / "watchlist.json").stat().st_mode & 0o777, 0o600)

    def test_round_trip_includes_sqlite_database(self):
        import sqlite3
        with tempfile.TemporaryDirectory() as source, tempfile.TemporaryDirectory() as target:
            source_dir, target_dir = Path(source), Path(target)
            db = sqlite3.connect(str(source_dir / "watchlist.sqlite3"))
            db.execute("CREATE TABLE watchlist (target_type TEXT, target_value TEXT, payload TEXT, position INTEGER)")
            db.execute("INSERT INTO watchlist VALUES ('domain','example.com','{}',0)")
            db.commit(); db.close()
            archive = io.BytesIO(); write_backup(archive, source_dir); archive.seek(0)
            self.assertTrue(verify_backup(archive))
            archive.seek(0); restore_backup(archive, target_dir)
            with sqlite3.connect(str(target_dir / "watchlist.sqlite3")) as restored:
                self.assertEqual(restored.execute("PRAGMA integrity_check").fetchone()[0], "ok")
                self.assertEqual(restored.execute("SELECT target_value FROM watchlist").fetchone()[0], "example.com")

    def test_verifier_accepts_valid_backup(self):
        with tempfile.TemporaryDirectory() as source:
            root = Path(source)
            (root / "watchlist.json").write_text('[{"type":"domain","value":"example.com"}]')
            (root / "audit.jsonl").write_text('{"action":"check"}\n')
            archive = io.BytesIO(); write_backup(archive, root); archive.seek(0)
            self.assertTrue(verify_backup(archive))

    def test_verifier_rejects_invalid_application_json(self):
        with tempfile.TemporaryDirectory() as source:
            root = Path(source)
            (root / "watchlist.json").write_text('not-json')
            archive = io.BytesIO(); write_backup(archive, root); archive.seek(0)
            with self.assertRaises(json.JSONDecodeError):
                verify_backup(archive)

    def test_restore_rejects_unrecognized_archive_paths(self):
        with tempfile.TemporaryDirectory() as target:
            archive = io.BytesIO()
            with tarfile.open(fileobj=archive, mode="w:gz") as tar:
                payload = b"bad"; info = tarfile.TarInfo("../outside.txt"); info.size = len(payload); tar.addfile(info, io.BytesIO(payload))
            archive.seek(0)
            with self.assertRaises(ValueError): restore_backup(archive, Path(target))
            self.assertFalse((Path(target).parent / "outside.txt").exists())

    def test_restore_rejects_symlink_members(self):
        with tempfile.TemporaryDirectory() as target:
            archive = io.BytesIO()
            with tarfile.open(fileobj=archive, mode="w:gz") as tar:
                info = tarfile.TarInfo("watchlist.json"); info.type = tarfile.SYMTYPE; info.linkname = "/etc/passwd"; tar.addfile(info)
            archive.seek(0)
            with self.assertRaises(ValueError): restore_backup(archive, Path(target))

    def test_restore_rejects_duplicate_members(self):
        with tempfile.TemporaryDirectory() as target:
            archive = io.BytesIO()
            with tarfile.open(fileobj=archive, mode="w:gz") as tar:
                for value in (b"[]", b"[{}]"):
                    info = tarfile.TarInfo("watchlist.json"); info.size = len(value); tar.addfile(info, io.BytesIO(value))
            archive.seek(0)
            with self.assertRaisesRegex(ValueError, "duplicate"):
                restore_backup(archive, Path(target))

if __name__ == "__main__":
    unittest.main()
