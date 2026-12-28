import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import retrieve_ubuntu as reader


class DirectUbuntuTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.output = Path(tmp.name) / "verified"
        self.identity = ("demo", "1.0-2")
        self.old = "ubuntu-files-" + "a" * 12
        self.new = "ubuntu-files-" + "b" * 12
        payload = b"original"
        checksum = hashlib.sha256(payload).hexdigest()
        manifest = f"Source: demo\nVersion: 1.0-2\nChecksums-Sha256:\n {checksum} 8 demo.tar.xz\n".encode()
        desc = hashlib.sha256(manifest).hexdigest()
        self.files = {checksum: payload, desc: manifest}
        self.raw = (f"demo\t1.0-2\tdemo.tar.xz\t8\t{checksum}\t{self.old}\n"
                    f"demo\t1.0-2\tdemo.dsc\t{len(manifest)}\t{desc}\t{self.new}\n").encode()
        entry = dict(release_tag=self.new, manifest_sha256=hashlib.sha256(self.raw).hexdigest(),
                     distribution="ubuntu", scope="installed-source-files", state="published",
                     public_download_verified_on="2026-12-28")
        self.catalog = dict(schema_version=1, sets=[entry])
        self.calls = []

    def download(self, url, dest, size, digest):
        self.calls.append(url)
        raw = self.files[digest]
        if len(raw) != size or hashlib.sha256(raw).hexdigest() != digest:
            raise ValueError("Invalid asset")
        dest.write_bytes(raw)

    def recover(self):
        with patch.object(Path, "read_text", return_value=json.dumps(self.catalog)), \
                patch.object(reader, "local_manifest", return_value=self.raw), \
                patch("archive_ubuntu.read", return_value=self.raw), \
                patch.object(reader, "download", self.download):
            reader.retrieve(self.identity, self.output)

    def test_exact_identity_and_shared_original(self):
        self.recover()
        self.assertEqual((self.output / "demo.tar.xz").read_bytes(), b"original")
        self.assertEqual(len(self.calls), 2)
        self.assertIn(self.old, self.calls[0])
        self.assertIn(self.new, self.calls[1])
        with self.assertRaises(ValueError):
            self.recover()

    def test_destination_created_at_commit_is_preserved(self):
        rename = reader.install_verified_directory

        def claim_destination(source, target):
            self.output.mkdir()
            return rename(source, target)

        with patch.object(reader, "install_verified_directory", claim_destination):
            with self.assertRaises(FileExistsError):
                self.recover()
        self.assertEqual(list(self.output.iterdir()), [])

    def test_missing_corrupt_or_duplicate(self):
        missing = next(iter(self.files))
        self.files[missing] = b"tampered"
        with self.assertRaises(ValueError):
            self.recover()
        self.assertFalse(self.output.exists())
        self.catalog["sets"] *= 2
        with self.assertRaisesRegex(ValueError, "exactly one"):
            self.recover()
        self.assertFalse(self.output.exists())

    def test_missing_identity_and_mismatched_descriptor(self):
        self.identity = ("demo", "1.0-1")
        with self.assertRaisesRegex(ValueError, "exactly one"):
            self.recover()
        self.raw = self.raw.replace(b"1.0-2", b"1.0-1")
        self.catalog["sets"][0]["manifest_sha256"] = hashlib.sha256(self.raw).hexdigest()
        with self.assertRaisesRegex(ValueError, "Wrong .dsc"):
            self.recover()
        self.assertFalse(self.output.exists())


if __name__ == "__main__":
    unittest.main()
