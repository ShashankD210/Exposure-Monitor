#!/usr/bin/env python3
"""Restore only known Exposure Monitor state files from a validated tar.gz stream."""
import os, sys, tarfile, tempfile
from pathlib import Path
DATA = Path(os.environ.get("EXPOSURE_DATA_DIR", "/data"))
ALLOWED = {"watchlist.sqlite3", "watchlist.sqlite3-wal", "watchlist.sqlite3-shm", "watchlist.json", "audit.jsonl", "history.jsonl", "alert_state.json", "alert_queue.json"}
MAX_FILE_SIZE = 100 * 1024 * 1024
MAX_TOTAL_SIZE = 250 * 1024 * 1024
def restore_backup(source, data_dir=DATA):
    data_dir.mkdir(parents=True, exist_ok=True)
    total = 0; staged = []; seen = set()
    try:
        with tarfile.open(fileobj=source, mode="r|gz") as archive:
            for member in archive:
                if member.name not in ALLOWED or not member.isfile(): raise ValueError("Backup contains an unsupported path or file type")
                if member.name in seen: raise ValueError("Backup contains duplicate state files")
                seen.add(member.name)
                if member.size < 0 or member.size > MAX_FILE_SIZE: raise ValueError("Backup file exceeds the permitted size")
                total += member.size
                if total > MAX_TOTAL_SIZE: raise ValueError("Backup exceeds the permitted total size")
                extracted = archive.extractfile(member)
                if extracted is None: raise ValueError("Unable to read backup member")
                fd, temp_name = tempfile.mkstemp(prefix=".restore-", dir=str(data_dir))
                staged.append((Path(temp_name), data_dir / member.name))
                with os.fdopen(fd, "wb") as destination:
                    remaining = member.size
                    while remaining:
                        chunk = extracted.read(min(1024 * 1024, remaining))
                        if not chunk: raise ValueError("Backup member ended unexpectedly")
                        destination.write(chunk); remaining -= len(chunk)
                    destination.flush(); os.fsync(destination.fileno())
                os.chmod(temp_name, 0o600)
        if not staged: raise ValueError("Backup contains no recognized state files")
        for temporary, destination in staged: os.replace(temporary, destination)
    finally:
        for temporary, _ in staged:
            try: temporary.unlink()
            except FileNotFoundError: pass
if __name__ == "__main__":
    try: restore_backup(sys.stdin.buffer)
    except (tarfile.TarError, OSError, ValueError) as error:
        print("Restore failed: " + str(error), file=sys.stderr); raise SystemExit(1)
