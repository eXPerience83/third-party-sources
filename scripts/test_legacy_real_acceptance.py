"""One-off real legacy acceptance: reauthenticate all native files; no remote writes."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

import archive_ubuntu as a
import plan_legacy_migration as m


class RealLegacyAcceptance(unittest.TestCase):
    def test_existing_small_archive(self):
        tag = "ubuntu-0b958687c3e0"
        catalog = json.loads(Path("catalog.json").read_text())
        entry = next(item for item in catalog["sets"] if item["release_tag"] == tag)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            local = root / "legacy"
            local.mkdir()
            for name in (entry["archive"], "SHA256SUMS", "SOURCE-SHA256SUMS", "source-pairs.tsv"):
                (local / name).write_bytes(a.read(f"{a.RELEASES}/{tag}/{name}", 16 * 1024 * 1024))
            candidate_pin = a.sha(local / "SHA256SUMS")
            # This pin is initially self-derived, not historical proof. Reauthenticate
            # every native file against the signed distribution indexes below.
            plan = m.estimate(entry, local, candidate_pin, {})
            scratch = root / "index"
            scratch.mkdir()
            env = a.apt_environment(scratch, "", "", "")
            for row in plan["identities"]:
                wanted = (row["package"], row["version"])
                actual = {f["name"]: (f["size"], f["sha256"]) for f in row["files"]}
                self.assertEqual(actual, a.source_files(wanted, env))
            self.assertEqual(plan["source_identities"], 2)
            self.assertEqual(plan["native_payload_bytes"], 9256452)
            print("LEGACY_REAUTHENTICATED", candidate_pin, "identities", plan["source_identities"],
                  "files", plan["native_files"], "new_bytes", plan["planned_new_asset_bytes"],
                  "legacy_retained", plan["legacy_archive_bytes_retained"], flush=True)
