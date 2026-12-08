import hashlib
import json
import os
from urllib.request import Request
from pathlib import Path
import tempfile
import tarfile
import unittest
from unittest.mock import patch
import archive_ubuntu as a


class ArchiveTests(unittest.TestCase):
    def test_exact_identity(self):
        self.assertEqual(a.pair("linux", "7.0.0-48.48"), ("linux", "7.0.0-48.48"))
        for name, version in (("../linux", "1"), ("linux", "$(id)"), ("linux", "latest")):
            with self.assertRaises(ValueError):
                a.pair(name, version)

    def test_direct_manifest_reuses_public_assets(self):
        old = "ubuntu-files-" + "a" * 12
        new = "ubuntu-files-" + "b" * 12
        shared, dsc1, dsc2 = ("1" * 64, "2" * 64, "3" * 64)
        raw = ("\n".join((
            f"demo\t1.0-1\tdemo_1.0.orig.tar.gz\t100\t{shared}\t{old}",
            f"demo\t1.0-1\tdemo_1.0-1.dsc\t20\t{dsc1}\t{old}",
            f"demo\t1.0-2\tdemo_1.0.orig.tar.gz\t100\t{shared}\t{old}",
            f"demo\t1.0-2\tdemo_1.0-2.dsc\t21\t{dsc2}\t{new}",
        )) + "\n").encode()
        entry = {"distribution": "ubuntu", "scope": "installed-source-files",
                 "release_tag": new, "state": "published",
                 "public_download_verified_on": "2026-12-08",
                 "manifest_sha256": hashlib.sha256(raw).hexdigest()}
        catalog = {"schema_version": 1, "sets": [
            entry, {**entry, "release_tag": old}]}  # repeated locators across sets
        with patch.object(a, "read", return_value=raw), patch.object(a, "public_asset") as head:
            self.assertEqual(a.catalog_pairs(catalog), {("demo", "1.0-1"), ("demo", "1.0-2")})
            self.assertEqual({call.args[0] for call in head.call_args_list}, {
                f"{a.RELEASES}/{old}/sha256-{shared}", f"{a.RELEASES}/{old}/sha256-{dsc1}",
                f"{a.RELEASES}/{new}/sha256-{dsc2}"})
            self.assertEqual(head.call_count, 3)
        with patch.object(a, "read", return_value=raw), patch.object(
                a, "public_asset", side_effect=OSError("missing original")):
            with self.assertRaises(OSError):
                a.catalog_pairs(catalog)
        with patch.object(a, "read", return_value=raw + b"\n"), patch.object(a, "public_asset") as head:
            with self.assertRaisesRegex(ValueError, "manifest mismatch"):
                a.catalog_pairs(catalog)
            head.assert_not_called()
        for bad in (b"", raw.splitlines()[0] + b"\n", raw + raw,
                    raw.replace(b"demo_1.0.orig.tar.gz", b"../orig.tar.gz"),
                    raw.replace(old.encode(), b"https://outside.example"),
                    raw.replace(b"\t100\t", b"\t0\t"),
                    raw.replace(b"\t100\t", b"\t101\t", 1)):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                a.parse_file_manifest(bad)

    def test_catalog_mixed_legacy_and_direct_scope(self):
        raw = b"demo\t1.0-1\n"
        legacy = {"distribution": "ubuntu", "scope": "installed-source-pairs",
                  "release_tag": "old", "archive": "sources.tar", "state": "published",
                  "public_download_verified_on": "2026-12-05",
                  "manifest_sha256": hashlib.sha256(raw).hexdigest()}
        direct = {**legacy, "scope": "installed-source-files", "release_tag": "ubuntu-files-" + "a" * 12}
        with patch.object(a, "read", return_value=raw), patch.object(a, "public_asset") as head, patch.object(
                a, "direct_source_pairs", return_value={("demo", "1.0-2")}) as files:
            self.assertEqual(a.catalog_pairs({"schema_version": 1, "sets": [
                legacy, direct, {**direct, "state": "staged"}]}),
                {("demo", "1.0-1"), ("demo", "1.0-2")})
            head.assert_called_once_with(f"{a.RELEASES}/old/sources.tar")
            files.assert_called_once_with(direct, set())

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

    def test_native_apt_isolated_and_requires_trusted_indexes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with patch.object(a.subprocess, "run") as run, patch.object(
                    a.subprocess, "check_output", return_value="resolute-updates resolute main yes\n"):
                env = a.apt_environment(root, "", "resolute-updates", "main")
                self.assertEqual(env["APT_CONFIG"], str(root / "apt.conf"))
                self.assertIn("signed-by=" + a.KEYRING, (root / "sources.list").read_text())
                self.assertNotIn("check-valid-until=no", (root / "sources.list").read_text())
                self.assertIn('APT::Update::Error-Mode "any"', (root / "apt.conf").read_text())
                run.assert_called_once()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with patch.object(a.subprocess, "run"), patch.object(
                    a.subprocess, "check_output", return_value="resolute-updates resolute main no\n"):
                with self.assertRaisesRegex(ValueError, "Unexpected authenticated"):
                    a.apt_environment(root, "20261127T120000Z", "resolute-updates", "main")
                self.assertIn("check-valid-until=no", (root / "sources.list").read_text())

    def test_native_source_records_exact_and_conflicting(self):
        digest = hashlib.sha256(b"source").hexdigest()
        record = (f"Package: linux\nVersion: 7.0.0-48.48\nDirectory: pool/main/l/linux\n"
                  f"Checksums-Sha256:\n {digest} 6 linux.dsc\n")
        with patch.object(a.subprocess, "check_output", return_value=record + "\n" + record):
            self.assertEqual(a.source_files(("linux", "7.0.0-48.48"), {}),
                             {"linux.dsc": (6, digest)})
            with self.assertRaisesRegex(ValueError, "Exact source not found"):
                a.source_files(("linux", "7.0.0-44.44"), {})
        for wrong in (record + "\n" + record.replace("6 linux.dsc", "7 linux.dsc"),
                      record.replace("pool/main/l/linux", "pool/main/../linux")):
            with patch.object(a.subprocess, "check_output", return_value=wrong):
                with self.assertRaises(ValueError):
                    a.source_files(("linux", "7.0.0-48.48"), {})

    def test_native_source_download_exact_closure(self):
        wanted = ("linux", "7.0.0-48.48")
        payload = b"source"
        digest = hashlib.sha256(payload).hexdigest()
        dsc = (f"Source: linux\nVersion: 7.0.0-48.48\nChecksums-Sha256:\n"
               f" {digest} {len(payload)} linux.tar.xz\n").encode()
        files = {"linux.dsc": (len(dsc), hashlib.sha256(dsc).hexdigest()),
                 "linux.tar.xz": (len(payload), digest)}
        def download(*args, **kwargs):
            (kwargs["cwd"] / "linux.dsc").write_bytes(dsc)
            (kwargs["cwd"] / "linux.tar.xz").write_bytes(payload)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with patch.object(a, "source_files", return_value=files), patch.object(
                    a.subprocess, "run", side_effect=download) as run:
                self.assertEqual(a.get_source(wanted, root / "ok", {}, 1000),
                                 len(dsc) + len(payload))
                self.assertIn("linux=7.0.0-48.48", run.call_args.args[0])
                with self.assertRaisesRegex(ValueError, "Source set too large"):
                    a.get_source(wanted, root / "oversize", {}, 1)
                self.assertEqual(run.call_count, 1)
            with patch.object(a, "source_files", return_value=files), patch.object(
                    a.subprocess, "run", side_effect=lambda *x, **kw: (
                        download(*x, **kw), (kw["cwd"] / "linux.tar.xz").write_bytes(b"broken"))):
                with self.assertRaisesRegex(ValueError, "Download mismatch"):
                    a.get_source(wanted, root / "broken", {}, 1000)
            with patch.object(a, "source_files", return_value={**files, "../bad": (6, digest)}), patch.object(
                    a.subprocess, "run") as run:
                with self.assertRaisesRegex(ValueError, "unsafe file name"):
                    a.get_source(wanted, root / "unsafe", {}, 1000)
                run.assert_not_called()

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

    def test_release_creation_uses_returned_id_without_relisting(self):
        tag = "ubuntu-test"
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            local = out / "source-pairs.tsv"
            local.write_bytes(b"linux\t1\n")
            draft = {"id": 123, "tag_name": tag, "draft": True, "assets": []}
            asset = {"name": local.name, "state": "uploaded", "size": local.stat().st_size,
                     "digest": "sha256:" + a.sha(local)}
            published = {**draft, "draft": False}
            with patch.object(a, "releases", return_value=None) as lookup, \
                 patch.object(a, "command", side_effect=[json.dumps(draft), json.dumps(asset),
                                                        json.dumps(published)]) as call, \
                 patch.dict(os.environ, {"GITHUB_SHA": "a" * 40}):
                a.release_assets(tag, out, (local.name,), [])
                lookup.assert_called_once_with(tag)
                self.assertIn("/releases/123/assets?name=source-pairs.tsv", call.call_args_list[1].args[4])
                self.assertIn(f"repos/{a.REPO}/releases/123", call.call_args_list[2].args)

    def test_resume_existing_draft_and_reject_mismatch(self):
        tag = "ubuntu-test"
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            local = out / "source-pairs.tsv"
            local.write_bytes(b"linux\t1\n")
            asset = {"name": local.name, "state": "uploaded", "size": local.stat().st_size,
                     "digest": "sha256:" + a.sha(local)}
            draft = {"id": 123, "tag_name": tag, "draft": True, "assets": [asset]}
            with patch.object(a, "releases", return_value=draft), \
                 patch.object(a, "command", return_value=json.dumps({**draft, "draft": False})) as call:
                a.release_assets(tag, out, (local.name,), [])
                call.assert_called_once()
                self.assertIn("PATCH", call.call_args.args)
            asset["digest"] = "sha256:" + "0" * 64
            with patch.object(a, "releases", return_value=draft), patch.object(a, "command") as call:
                with self.assertRaises(ValueError):
                    a.release_assets(tag, out, (local.name,), [])
                call.assert_not_called()

    def test_prepare_batch_updates_once_and_preserves_archive_contract(self):
        identities = {("expat", "2.7.4-1"), ("linux", "7.0.0-48.48")}
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "prepared"
            args = a.argparse.Namespace(package="", version="", snapshot="", pocket="",
                                        component="", pairs_json=json.dumps(sorted(identities)),
                                        dry_run=False, output=out)
            def apt_environment(scratch, *args):
                (scratch / "sources.list").write_text("deb-src https://archive.ubuntu.com/ubuntu resolute main\n")
                return {"APT_CONFIG": str(scratch / "apt.conf")}
            def get_source(wanted, output, env, remaining):
                output.mkdir()
                data = "\t".join(wanted).encode()
                (output / "source.dsc").write_bytes(data)
                return len(data)
            with patch.object(a, "catalog_pairs", return_value=set()), patch.object(
                    a, "apt_environment", side_effect=apt_environment) as apt, patch.object(
                    a, "get_source", side_effect=get_source) as get:
                a.prepare(args)
                apt.assert_called_once()
                self.assertEqual(get.call_count, 2)
                self.assertEqual(get.call_args_list[0].args[2], get.call_args_list[1].args[2])
                self.assertLess(get.call_args_list[1].args[3], get.call_args_list[0].args[3])
            self.assertEqual(a.parse_pairs((out / "source-pairs.tsv").read_bytes()), identities)
            plan = json.loads((out / "plan.json").read_text())
            self.assertEqual(plan["manifest_sha256"], a.sha(out / "source-pairs.tsv"))
            with tarfile.open(out / plan["archive"], "r") as tar:
                self.assertEqual(set(tar.getnames()), {
                    "expat_2.7.4-1/source.dsc", "linux_7.0.0-48.48/source.dsc"})
                sums = (out / "SOURCE-SHA256SUMS").read_text().splitlines()
                self.assertEqual(set(sums), {
                    hashlib.sha256(tar.extractfile(name).read()).hexdigest() + "  " + name
                    for name in tar.getnames()})
            for line in (out / "SHA256SUMS").read_text().splitlines():
                digest, name = line.split(maxsplit=1)
                self.assertEqual(digest, a.sha(out / name))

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
