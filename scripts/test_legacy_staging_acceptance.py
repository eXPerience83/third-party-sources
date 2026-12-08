"""One-off real migration staging acceptance, no public writes."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

import archive_ubuntu as a
import plan_legacy_migration as m


class LegacyStagingAcceptance(unittest.TestCase):
    def test_existing_small_archive(self):
        tag = "ubuntu-0b958687c3e0"
        catalog = json.loads(Path("catalog.json").read_text())
        entry = next(item for item in catalog["sets"] if item["release_tag"] == tag)
        pin = "c15b8350d41c3f40609a07774745effc2fe4e9e7dba6f975fae619b978040e63"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            local = root / "legacy"
            local.mkdir()
            for name in (entry["archive"], "SHA256SUMS", "SOURCE-SHA256SUMS", "source-pairs.tsv"):
                (local / name).write_bytes(a.read(f"{a.RELEASES}/{tag}/{name}", 16 * 1024 * 1024))
            before = {p.name: a.sha(p) for p in local.iterdir()}
            selected = a.parse_pairs((local / "source-pairs.tsv").read_bytes())
            self.assertEqual(len(selected), 2)
            result = m.stage(entry, local, pin, {}, selected, root / "prepared")
            out = root / "prepared"
            raw = (out / "source-files.tsv").read_bytes()
            plan = json.loads((out / "plan.json").read_text())
            self.assertEqual(plan["manifest_sha256"], hashlib.sha256(raw).hexdigest())
            self.assertEqual(plan["release_tag"], a.source_set_tag(selected))
            records = a.parse_file_manifest(raw)
            self.assertEqual(set(records), selected)
            self.assertEqual(result["native_payload_bytes"], 9256452)
            for identity, files in records.items():
                for size, digest, release in files.values():
                    self.assertEqual(release, plan["release_tag"])
                    self.assertEqual((out / f"sha256-{digest}").stat().st_size, size)
                    self.assertEqual(a.sha(out / f"sha256-{digest}"), digest)
            self.assertEqual(before, {p.name: a.sha(p) for p in local.iterdir()})
            print("LEGACY_STAGING_OK", result, flush=True)
