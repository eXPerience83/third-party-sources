import hashlib
import io
from pathlib import Path
import tarfile
import tempfile
import unittest

import plan_legacy_migration as m


def digest(data):
    return hashlib.sha256(data).hexdigest()


class MigrationTests(unittest.TestCase):
    def test_exact_legacy_estimate_is_read_only_and_rejects_bad_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            payload = b"original"
            tag = "ubuntu-" + "a" * 12
            archive_name = f"ubuntu-sources-{tag[7:]}.tar"
            identities = b"demo\t1.0-1\ndemo\t1.0-2\n"
            files = {}
            for version in ("1.0-1", "1.0-2"):
                folder = f"demo_{version}"
                files[f"{folder}/demo.orig.tar.gz"] = payload
                files[f"{folder}/demo.dsc"] = (
                    f"Source: demo\nVersion: {version}\nChecksums-Sha256:\n"
                    f" {digest(payload)} {len(payload)} demo.orig.tar.gz\n").encode()
            entry = {"release_tag": tag, "archive": archive_name, "distribution": "ubuntu",
                     "scope": "installed-source-pairs", "state": "published",
                     "public_download_verified_on": "2026-12-07",
                     "manifest_sha256": digest(identities)}

            def fixture(items, *, symlink=False, duplicate=False):
                with tarfile.open(root / archive_name, "w") as archive:
                    for name, data in items.items():
                        info = tarfile.TarInfo(name)
                        info.size = len(data)
                        if symlink:
                            info.type = tarfile.SYMTYPE
                            info.linkname = "/outside"
                            info.size = 0
                        archive.addfile(info, io.BytesIO(data))
                    if duplicate:
                        archive.addfile(info, io.BytesIO(data))
                (root / "source-pairs.tsv").write_bytes(identities)
                (root / "SOURCE-SHA256SUMS").write_text("".join(
                    f"{digest(data)}  {name}\n" for name, data in sorted(items.items())))
                (root / "SHA256SUMS").write_text("".join(
                    f"{m.sha(root / name)}  {name}\n"
                    for name in (archive_name, "source-pairs.tsv", "SOURCE-SHA256SUMS")))
                return m.sha(root / "SHA256SUMS")

            pin = fixture(files)
            before = {p.name: m.sha(p) for p in root.iterdir()}
            known = {digest(payload): (len(payload), "ubuntu-files-" + "b" * 12)}
            plan = m.estimate(entry, root, pin, known)
            self.assertEqual(plan, m.estimate(entry, root, pin, known))
            self.assertEqual(plan["source_identities"], 2)
            self.assertEqual(plan["native_files"], 4)
            self.assertEqual(plan["distinct_files"], 3)
            self.assertEqual(plan["within_legacy_duplicate_bytes"], len(payload))
            self.assertEqual(plan["reusable_public_asset_bytes"], len(payload))
            self.assertEqual(plan["planned_new_asset_bytes"], sum(len(data) for name, data in files.items()
                                                                 if name.endswith(".dsc")))
            self.assertEqual(before, {p.name: m.sha(p) for p in root.iterdir()})
            with self.assertRaisesRegex(ValueError, "checksum manifest pin"):
                m.estimate(entry, root, "0" * 64, known)
            with self.assertRaisesRegex(ValueError, "reusable source size"):
                m.estimate(entry, root, pin, {digest(payload): (99, "old")})
            with (root / archive_name).open("ab") as stream:
                stream.write(b"changed")
            with self.assertRaisesRegex(ValueError, "archive hash"):
                m.estimate(entry, root, pin, known)

            for bad, options in [
                ({**files, "../escape": b"x"}, {}),
                (files, {"symlink": True}),
                (files, {"duplicate": True}),
                ({k: v for k, v in files.items() if k != "demo_1.0-2/demo.dsc"}, {}),
                ({**files, "demo_1.0-2/demo.orig.tar.gz": b"wrong"}, {}),
                ({**files, "demo_1.0-2/demo.dsc": files["demo_1.0-1/demo.dsc"]}, {}),
            ]:
                with self.subTest(options=options, names=sorted(bad)):
                    pin = fixture(bad, **options)
                    with self.assertRaises(ValueError):
                        m.estimate(entry, root, pin, known)
