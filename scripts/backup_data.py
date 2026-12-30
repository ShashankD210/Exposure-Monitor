#!/usr/bin/env python3
"""Stream a restricted archive of Exposure Monitor persistent state to stdout."""
import os, sys, tarfile
from pathlib import Path
DATA = Path(os.environ.get("EXPOSURE_DATA_DIR", "/data"))
ALLOWED = ("watchlist.sqlite3", "watchlist.sqlite3-wal", "watchlist.sqlite3-shm", "watchlist.json", "audit.jsonl", "history.jsonl", "alert_state.json", "alert_queue.json")
def write_backup(output, data_dir=DATA):
    with tarfile.open(fileobj=output, mode="w|gz") as archive:
        for name in ALLOWED:
            path = data_dir / name
            if path.is_file() and not path.is_symlink():
                info = archive.gettarinfo(str(path), arcname=name)
                info.mode = 0o600
                with path.open("rb") as source: archive.addfile(info, source)
if __name__ == "__main__": write_backup(sys.stdout.buffer)
