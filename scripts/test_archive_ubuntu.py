import hashlib
import lzma
from urllib.request import Request
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import archive_ubuntu as a


class ArchiveTests(unittest.TestCase):
    def test_exact_identity(self):
        self.assertEqual(a.pair("linux", "7.0.0-48.48"), ("linux", "7.0.0-48.48"))
        for name, version in (("../linux", "1"), ("linux", "$(id)"), ("linux", "latest")):
            with self.assertRaises(ValueError):
                a.pair(name, version)

    def test_gate_log(self):
        log = (
            "2026-12-07T05:56:17Z #49 0.922 ERROR: Ubuntu archive identity comparison: unmatched (209/210 matched); public image export blocked\n"
            "2026-12-07T05:56:17Z #49 0.922 Unmatched source: linux\t7.0.0-48.48\n"
            "2026-12-07T05:56:17Z 0.922 ERROR: Ubuntu archive identity comparison: unmatched (209/210 matched); public image export blocked\n"
            "2026-12-07T05:56:17Z 0.922 Unmatched source: linux\t7.0.0-48.48\n"
        )
        self.assertEqual(a.log_pairs(log), {("linux", "7.0.0-48.48")})
        self.assertEqual(a.log_pairs("0.922 Unmatched source: linux\t7.0.0-48.48"), set())
        self.assertEqual(a.log_pairs(log.replace("unmatched", "unknown")), set())

    def test_manifest(self):
        self.assertEqual(a.parse_pairs(b"linux\t7.0.0-48.48\n"), {("linux", "7.0.0-48.48")})
        with self.assertRaises(ValueError):
            a.parse_pairs(b"linux\t1\nlinux\t1\n")

    def test_dsc(self):
        digest = hashlib.sha256(b"test").hexdigest()
        with tempfile.TemporaryDirectory() as tmp:
            dsc = Path(tmp) / "linux.dsc"
            dsc.write_text(f"Source: linux\nVersion: 7.0.0-48.48\nChecksums-Sha256:\n {digest} 4 linux.tar.xz\n")
            files = {"linux.dsc": (1, digest), "linux.tar.xz": (4, digest)}
            a.verify_dsc(("linux", "7.0.0-48.48"), files, dsc)
            with self.assertRaises(ValueError):
                a.verify_dsc(("linux", "7.0.0-44.44"), files, dsc)
            with self.assertRaises(ValueError):
                a.verify_dsc(("linux", "7.0.0-48.48"), {**files, "linux.tar.xz": (5, digest)}, dsc)

    def test_index_record(self):
        digest = hashlib.sha256(b"source").hexdigest()
        payload = lzma.compress(
            f"Package: linux\nVersion: 7.0.0-48.48\nDirectory: pool/main/l/linux\nChecksums-Sha256:\n {digest} 6 linux.dsc\n\n"
            .encode()
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            release = ("Suite: resolute-updates\nCodename: resolute\nSHA256:\n "
                       f"{hashlib.sha256(payload).hexdigest()} {len(payload)} main/source/Sources.xz\n")
            def gpg(*args, **kwargs):
                (root / "Release").write_text(release)
            def download(url, dest, size, expected):
                self.assertEqual((size, expected), (len(payload), hashlib.sha256(payload).hexdigest()))
                dest.write_bytes(payload)
            with patch.object(a, "read", return_value=b"signed"), patch.object(a.subprocess, "run", side_effect=gpg), \
                 patch.object(a, "download", side_effect=download):
                record = a.index_record(("linux", "7.0.0-48.48"), "https://archive.ubuntu.com/ubuntu",
                                        "resolute-updates", "main", root)
                self.assertEqual(record["Version"], "7.0.0-48.48")
                self.assertIsNone(a.index_record(("linux", "7.0.0-44.44"), "https://archive.ubuntu.com/ubuntu",
                                                  "resolute-updates", "main", root))

    def test_discovered_input(self):
        self.assertEqual(a.parse_discovered('[["linux","7.0.0-48.48"]]'), {("linux", "7.0.0-48.48")})
        self.assertEqual(a.parse_discovered("[]"), set())
        for raw in ('[["../linux","1"]]', '[["linux",4]]', '{"linux":"1"}'):
            with self.assertRaises(ValueError):
                a.parse_discovered(raw)

    def test_redirect_strips_auth(self):
        req = Request("https://api.github.com/test", headers={"Authorization": "Bearer synthetic"})
        redirect = a.StripAuthorization().redirect_request(req, None, 302, "Found", {}, "https://blob.example/test")
        self.assertIsNone(redirect.get_header("Authorization"))

    def test_noop_does_not_download(self):
        args = a.argparse.Namespace(package="linux", version="7.0.0-48.48", snapshot="", pairs_json="",
                                    dry_run=False, output=Path("/not-created"))
        with patch.object(a, "catalog_pairs", return_value={("linux", "7.0.0-48.48")}), \
             patch.object(a, "get_source") as get:
            a.prepare(args)
            get.assert_not_called()

    def test_dry_run_does_not_download(self):
        args = a.argparse.Namespace(package="linux", version="7.0.0-48.48", snapshot="", pairs_json="",
                                    dry_run=True, output=Path("/not-created"))
        with patch.object(a, "catalog_pairs", return_value=set()), patch.object(a, "get_source") as get:
            a.prepare(args)
            get.assert_not_called()


if __name__ == "__main__":
    unittest.main()
