"""Temporary real-source acceptance; simulated publication, no remote writes."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import archive_ubuntu as a


class DirectAcceptance(unittest.TestCase):
    def test_two_real_perl_revisions(self):
        old = ("perl", "5.40.1-7ubuntu0.4")
        new = ("perl", "5.40.1-7ubuntu0.5")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            available = {}
            stored = {}
            for wanted, snapshot in ((old, "20261127T120000Z"), (new, "")):
                out = root / wanted[1]
                args = a.argparse.Namespace(package=wanted[0], version=wanted[1], snapshot=snapshot,
                                            pocket="resolute-updates", component="main",
                                            pairs_json="", dry_run=False, output=out)

                def catalog(*args, reusable=None):
                    reusable.update(available)
                    return set()

                # These versions are already in historical tar sets. Bypass
                # only catalog membership in the fixture, never APT checks.
                with patch.object(a, "catalog_pairs", side_effect=catalog):
                    a.prepare(args)
                raw = (out / "source-files.tsv").read_bytes()
                plan = json.loads((out / "plan.json").read_text())
                records = a.parse_file_manifest(raw)[wanted]
                tag = plan["release_tag"]
                self.assertEqual(hashlib.sha256(raw).hexdigest(), plan["manifest_sha256"])
                total = sum(size for size, _, _ in records.values())
                fresh = sum(p.stat().st_size for p in out.glob("sha256-*"))
                self.assertLessEqual(fresh, total)
                if wanted == new:
                    self.assertLess(fresh, total)
                    self.assertTrue(any(release != tag for _, _, release in records.values()))
                native = root / ("native-" + wanted[1])
                native.mkdir()
                for name, (size, digest, release) in records.items():
                    key = (release, digest)
                    if release == tag:
                        stored[key] = (out / f"sha256-{digest}").read_bytes()
                    data = stored[key]
                    self.assertEqual(len(data), size)
                    self.assertEqual(hashlib.sha256(data).hexdigest(), digest)
                    (native / name).write_bytes(data)
                    available[digest] = (size, release)
                dsc = next(native.glob("*.dsc"))
                a.verify_dsc(wanted, {n: (size, digest) for n, (size, digest, _) in records.items()}, dsc)
                print("REAL_DIRECT_ACCEPTANCE", wanted, "total", total, "new", fresh,
                      "reused", total - fresh, "files", len(records), flush=True)


if __name__ == "__main__":
    unittest.main()
