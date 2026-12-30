"""Transactional SQLite storage for the shared Exposure Monitor watchlist.

The first access imports the legacy JSON watchlist in one SQLite transaction.
The JSON source is retained as a recovery snapshot and is never overwritten.
"""
import json
import os
import sqlite3
from pathlib import Path


class WatchlistStorageError(RuntimeError):
    """Persisted watchlist data is invalid or cannot be accessed."""


def database_path(legacy_json_path):
    path = Path(legacy_json_path)
    return path.with_name("watchlist.sqlite3")


def _connect(db_path):
    connection = sqlite3.connect(str(db_path), timeout=10)
    connection.execute("PRAGMA busy_timeout=10000")
    connection.execute("PRAGMA journal_mode=WAL")
    connection.execute("PRAGMA synchronous=FULL")
    connection.execute("CREATE TABLE IF NOT EXISTS metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
    connection.execute("""CREATE TABLE IF NOT EXISTS watchlist (
        target_type TEXT NOT NULL,
        target_value TEXT NOT NULL,
        payload TEXT NOT NULL,
        position INTEGER NOT NULL,
        PRIMARY KEY (target_type, target_value)
    )""")
    return connection


def _validate(items):
    if not isinstance(items, list) or any(not isinstance(item, dict) for item in items):
        raise WatchlistStorageError("watchlist must be a JSON list of objects")
    return items


def _initialize(db_path, legacy_path):
    try:
        db_path.parent.mkdir(parents=True, exist_ok=True)
        with _connect(db_path) as connection:
            migrated = connection.execute(
                "SELECT value FROM metadata WHERE key='legacy_json_imported'"
            ).fetchone()
            if migrated:
                return
            legacy = Path(legacy_path)
            if legacy.exists():
                try:
                    items = _validate(json.loads(legacy.read_text(encoding="utf-8")))
                except (OSError, UnicodeError, json.JSONDecodeError) as exc:
                    raise WatchlistStorageError(
                        "legacy watchlist cannot be imported; original JSON was preserved"
                    ) from exc
                for position, item in enumerate(items):
                    target_type = str(item.get("type", ""))
                    target_value = str(item.get("value", ""))
                    connection.execute(
                        "INSERT OR REPLACE INTO watchlist VALUES (?, ?, ?, ?)",
                        (target_type, target_value, json.dumps(item), position),
                    )
            connection.execute(
                "INSERT INTO metadata(key, value) VALUES('legacy_json_imported', '1')"
            )
        os.chmod(db_path, 0o600)
        for suffix in ("-wal", "-shm"):
            sidecar = Path(str(db_path) + suffix)
            if sidecar.exists():
                os.chmod(sidecar, 0o600)
    except WatchlistStorageError:
        raise
    except (OSError, sqlite3.Error) as exc:
        raise WatchlistStorageError("watchlist database is unavailable") from exc


def load_watchlist(legacy_json_path):
    db_path = database_path(legacy_json_path)
    _initialize(db_path, legacy_json_path)
    try:
        with _connect(db_path) as connection:
            rows = connection.execute(
                "SELECT payload FROM watchlist ORDER BY position, target_type, target_value"
            ).fetchall()
        return _validate([json.loads(row[0]) for row in rows])
    except (OSError, sqlite3.Error, json.JSONDecodeError) as exc:
        raise WatchlistStorageError("watchlist database could not be read") from exc


def save_watchlist(legacy_json_path, items):
    items = _validate(items)
    db_path = database_path(legacy_json_path)
    _initialize(db_path, legacy_json_path)
    try:
        with _connect(db_path) as connection:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute("DELETE FROM watchlist")
            for position, item in enumerate(items):
                connection.execute(
                    "INSERT INTO watchlist VALUES (?, ?, ?, ?)",
                    (str(item.get("type", "")), str(item.get("value", "")),
                     json.dumps(item), position),
                )
    except (OSError, sqlite3.Error) as exc:
        raise WatchlistStorageError("watchlist database write failed") from exc
    os.chmod(db_path, 0o600)
