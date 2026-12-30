#!/usr/bin/env python3
"""Validate an Exposure Monitor backup without changing application state."""
import json
import sqlite3
import sys
import tarfile
import tempfile
from pathlib import Path
try:
    from .restore_data import restore_backup
except ImportError:
    from restore_data import restore_backup

def verify_backup(source):
    with tempfile.TemporaryDirectory(prefix="exposure-backup-check-") as temporary:
        root = Path(temporary)
        restore_backup(source, root)
        database = root / "watchlist.sqlite3"
        if database.exists():
            try:
                with sqlite3.connect(str(database)) as connection:
                    result = connection.execute("PRAGMA integrity_check").fetchone()
                    if not result or result[0] != "ok":
                        raise ValueError("watchlist.sqlite3 failed SQLite integrity_check")
                    connection.execute("SELECT target_type, target_value, payload, position FROM watchlist").fetchall()
            except sqlite3.Error as error:
                raise ValueError("watchlist.sqlite3 is not a valid application database") from error
        watchlist = root / "watchlist.json"
        if watchlist.exists():
            value = json.loads(watchlist.read_text(encoding="utf-8"))
            if not isinstance(value, list) or any(not isinstance(item, dict) for item in value):
                raise ValueError("watchlist.json must contain a JSON array of objects")
        state = root / "alert_state.json"
        if state.exists() and not isinstance(json.loads(state.read_text(encoding="utf-8")), dict):
            raise ValueError("alert_state.json must contain a JSON object")
        queue = root / "alert_queue.json"
        if queue.exists():
            entries = json.loads(queue.read_text(encoding="utf-8"))
            if not isinstance(entries, list) or any(
                not isinstance(entry, dict)
                or entry.get("status") not in ("pending", "sent", "dead")
                or entry.get("channel") not in ("webhook", "email")
                for entry in entries
            ):
                raise ValueError("alert_queue.json must contain valid alert queue entries")
        for name in ("audit.jsonl", "history.jsonl"):
            path = root / name
            if path.exists():
                for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                    if not line.strip():
                        continue
                    try:
                        row = json.loads(line)
                    except json.JSONDecodeError as error:
                        raise ValueError(f"{name}:{number} contains invalid JSON") from error
                    if not isinstance(row, dict):
                        raise ValueError(f"{name}:{number} must contain a JSON object")
    return True

if __name__ == "__main__":
    try:
        verify_backup(sys.stdin.buffer)
        print("Backup archive and application data verified.")
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, tarfile.TarError, ValueError) as error:
        print("Backup verification failed: " + str(error), file=sys.stderr)
        raise SystemExit(1)
