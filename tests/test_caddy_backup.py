import io
import tarfile
import unittest

from scripts.verify_caddy_backup import verify_caddy_backup


def make_archive(entries):
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w:gz") as archive:
        for name, kind, payload in entries:
            info = tarfile.TarInfo(name)
            if kind == "directory":
                info.type = tarfile.DIRTYPE
                archive.addfile(info)
            elif kind == "symlink":
                info.type = tarfile.SYMTYPE
                info.linkname = payload
                archive.addfile(info)
            else:
                data = payload
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))
    output.seek(0)
    return output


class CaddyBackupVerificationTests(unittest.TestCase):
    def test_accepts_regular_files_and_directories_in_both_roots(self):
        archive = make_archive([
            ("data/", "directory", b""),
            ("data/certificates/example.crt", "file", b"certificate"),
            ("config/", "directory", b""),
            ("config/caddy/autosave.json", "file", b"{}"),
        ])
        self.assertTrue(verify_caddy_backup(archive))

    def test_rejects_path_traversal(self):
        archive = make_archive([("data/../../outside", "file", b"bad")])
        with self.assertRaisesRegex(ValueError, "unsafe path"):
            verify_caddy_backup(archive)

    def test_rejects_symlinks(self):
        archive = make_archive([("data/link", "symlink", "/etc/passwd")])
        with self.assertRaisesRegex(ValueError, "link or special"):
            verify_caddy_backup(archive)

    def test_rejects_unexpected_roots(self):
        archive = make_archive([("other/file", "file", b"bad")])
        with self.assertRaisesRegex(ValueError, "unsafe path"):
            verify_caddy_backup(archive)

    def test_rejects_duplicate_paths(self):
        archive = make_archive([
            ("data/item", "file", b"one"),
            ("data/item", "file", b"two"),
        ])
        with self.assertRaisesRegex(ValueError, "duplicate"):
            verify_caddy_backup(archive)

    def test_rejects_empty_archive(self):
        archive = make_archive([])
        with self.assertRaisesRegex(ValueError, "no recognized"):
            verify_caddy_backup(archive)


if __name__ == "__main__":
    unittest.main()
