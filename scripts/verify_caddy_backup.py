#!/usr/bin/env python3
"""Validate a Caddy data/config archive before it is published or restored."""
import sys
import tarfile
from pathlib import PurePosixPath

MAX_FILE_SIZE = 512 * 1024 * 1024
MAX_TOTAL_SIZE = 1024 * 1024 * 1024
ALLOWED_ROOTS = {"data", "config"}


def verify_caddy_backup(source):
    seen = set()
    total = 0
    roots = set()
    with tarfile.open(fileobj=source, mode="r|gz") as archive:
        for member in archive:
            name = member.name.removeprefix("./")
            path = PurePosixPath(name)
            parts = path.parts
            if (
                not name
                or path.is_absolute()
                or not parts
                or parts[0] not in ALLOWED_ROOTS
                or any(part in ("", ".", "..") for part in parts)
            ):
                raise ValueError("Caddy backup contains an unsupported or unsafe path")
            if not (member.isdir() or member.isfile()):
                raise ValueError("Caddy backup contains a link or special file")
            if name in seen:
                raise ValueError("Caddy backup contains duplicate paths")
            seen.add(name)
            roots.add(parts[0])
            if member.size < 0 or member.size > MAX_FILE_SIZE:
                raise ValueError("Caddy backup member exceeds the permitted size")
            total += member.size
            if total > MAX_TOTAL_SIZE:
                raise ValueError("Caddy backup exceeds the permitted total size")
            if member.isfile():
                stream = archive.extractfile(member)
                if stream is None:
                    raise ValueError("Unable to read Caddy backup member")
                remaining = member.size
                while remaining:
                    chunk = stream.read(min(1024 * 1024, remaining))
                    if not chunk:
                        raise ValueError("Caddy backup member ended unexpectedly")
                    remaining -= len(chunk)
    if not roots:
        raise ValueError("Caddy backup contains no recognized state")
    return True


if __name__ == "__main__":
    try:
        verify_caddy_backup(sys.stdin.buffer)
        print("Caddy state archive verified.")
    except (OSError, tarfile.TarError, ValueError) as error:
        print("Caddy backup verification failed: " + str(error), file=sys.stderr)
        raise SystemExit(1)
