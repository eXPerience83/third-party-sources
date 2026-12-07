import hashlib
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

    def test_noop_does_not_download(self):
        args = a.argparse.Namespace(package="linux", version="7.0.0-48.48", snapshot="",
                                    dry_run=False, output=Path("/not-created"))
        with patch.object(a, "catalog_pairs", return_value={("linux", "7.0.0-48.48")}), \
             patch.object(a, "get_source") as get:
            a.prepare(args)
            get.assert_not_called()

    def test_dry_run_does_not_download(self):
        args = a.argparse.Namespace(package="linux", version="7.0.0-48.48", snapshot="",
                                    dry_run=True, output=Path("/not-created"))
        with patch.object(a, "catalog_pairs", return_value=set()), patch.object(a, "get_source") as get:
            a.prepare(args)
            get.assert_not_called()


if __name__ == "__main__":
    unittest.main()
