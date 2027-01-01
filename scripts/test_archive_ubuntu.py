import hashlib
import io
import json
import os
from urllib.request import Request
from urllib.error import HTTPError, URLError
from email.message import Message
from pathlib import Path
import tempfile
import unittest
from unittest.mock import ANY, MagicMock, call, patch
import archive_ubuntu as a


class ArchiveTests(unittest.TestCase):
    def test_release_storage_counts_uploaded_assets_across_pages(self):
        releases = [[{"id": 1, "tag_name": "public", "draft": False}],
                    [{"id": 2, "tag_name": "draft", "draft": True}]]
        public = [[{"id": 3, "size": 20, "state": "uploaded"}],
                  [{"id": 4, "size": 30, "state": "uploaded"}]]
        draft = [[{"id": 5, "size": 20, "state": "uploaded"},
                  {"id": 6, "size": 0, "state": "starter"}]]
        with patch.object(a, "command", side_effect=map(json.dumps, (releases, public, draft))) as cmd:
            report = a.release_storage()
        self.assertEqual(report["public_bytes"], 50)
        self.assertEqual(report["draft_bytes"], 20)
        self.assertEqual(report["uploaded_assets"], 3)
        self.assertEqual(report["incomplete_assets"], 1)
        self.assertEqual(cmd.call_args_list, [
            call("gh", "api", "--paginate", "--slurp", f"repos/{a.REPO}/releases?per_page=100"),
            call("gh", "api", "--paginate", "--slurp", f"repos/{a.REPO}/releases/1/assets?per_page=100"),
            call("gh", "api", "--paginate", "--slurp", f"repos/{a.REPO}/releases/2/assets?per_page=100"),
        ])

    def test_release_storage_rejects_duplicate_or_invalid_asset_records(self):
        release = [[{"id": 1, "tag_name": "public", "draft": False}]]
        asset = {"id": 3, "size": 20, "state": "uploaded"}
        for assets in ([[asset], [asset]], [[{**asset, "size": -1}]]):
            with self.subTest(assets=assets), patch.object(
                    a, "command", side_effect=map(json.dumps, (release, assets))):
                with self.assertRaises(ValueError):
                    a.release_storage()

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

    def test_debian_catalog_is_profile_scoped_and_fails_closed(self):
        ubuntu = "ubuntu-files-" + "a" * 12
        debian = "debian-trixie-files-" + "b" * 12
        identity = ("demo", "1.0-1")
        raw = (f"demo\t1.0-1\tdemo.dsc\t20\t{'1' * 64}\t{debian}\n"
               f"demo\t1.0-1\tdemo.tar.gz\t100\t{'2' * 64}\t{debian}\n").encode()
        row = {"distribution": "debian", "profile": "trixie-main",
               "scope": "installed-source-files", "state": "published",
               "release_tag": debian, "public_download_verified_on": "2026-12-08",
               "manifest_sha256": hashlib.sha256(raw).hexdigest()}
        catalog = {"schema_version": 1, "sets": [row]}
        with patch.object(a, "read", return_value=raw) as read, patch.object(a, "public_asset") as head:
            self.assertEqual(a.catalog_pairs(catalog), set())
            read.assert_not_called()
            head.assert_not_called()
            reusable = {}
            self.assertEqual(a.catalog_pairs(catalog, distribution="debian", reusable=reusable), {identity})
            self.assertEqual(len(reusable), 2)
            self.assertEqual(head.call_count, 2)
        with self.assertRaises(ValueError):
            a.parse_file_manifest(raw)
        with self.assertRaises(ValueError):
            a.parse_file_manifest(raw.replace(debian.encode(), ubuntu.encode()), distribution="debian")
        for changed in ({"profile": "bookworm-main"}, {"scope": "installed-source-pairs"},
                        {"public_download_verified_on": None}):
            with self.assertRaises(ValueError):
                a.catalog_pairs({"schema_version": 1, "sets": [{**row, **changed}]}, distribution="debian")
        self.assertNotEqual(a.source_set_tag({identity}),
                            a.source_set_tag({identity}, distribution="debian"))
        with patch.object(a, "read", return_value=raw), patch.object(
                a, "public_asset", side_effect=OSError("missing Debian file")):
            with self.assertRaises(OSError):
                a.catalog_pairs(catalog, distribution="debian")

    def test_debian_preparation_uses_local_manifest_for_unrelated_older_set(self):
        tag = a.source_set_tag({("demo", "1")}, distribution="debian")
        raw = (f"demo\t1\tdemo.dsc\t20\t{'1' * 64}\t{tag}\n"
               f"demo\t1\tdemo.tar.gz\t100\t{'2' * 64}\t{tag}\n").encode()
        row = {"distribution": "debian", "profile": "trixie-main",
               "scope": "installed-source-files", "state": "published",
               "release_tag": tag, "public_download_verified_on": "2026-12-08",
               "manifest": f"manifests/{tag}.tsv", "manifest_sha256": hashlib.sha256(raw).hexdigest()}
        catalog = {"schema_version": 1, "sets": [row]}
        with patch.object(a, "local_manifest", return_value=raw), \
             patch.object(a, "read", side_effect=OSError("unavailable")) as read, \
             patch.object(a, "public_asset") as head:
            reusable = {}
            self.assertEqual(a.catalog_pairs(catalog, distribution="debian", reusable=reusable,
                                             requested={("demo", "2")}), set())
            self.assertEqual(reusable["2" * 64], (100, tag))
            read.assert_not_called()
            head.assert_not_called()
            with self.assertRaises(OSError):
                a.catalog_pairs(catalog, distribution="debian", reusable={}, requested={("demo", "1")})

    def test_debian_preparation_probes_only_requested_files_in_shared_manifest(self):
        wanted = {("demo", "1")}
        tag = a.source_set_tag(wanted | {("other", "1")}, distribution="debian")
        raw = (f"demo\t1\tdemo.dsc\t20\t{'1' * 64}\t{tag}\n"
               f"demo\t1\tdemo.tar.gz\t100\t{'2' * 64}\t{tag}\n"
               f"other\t1\tother.dsc\t20\t{'3' * 64}\t{tag}\n"
               f"other\t1\tother.tar.gz\t100\t{'4' * 64}\t{tag}\n").encode()
        entry = {"distribution": "debian", "profile": "trixie-main", "release_tag": tag,
                 "manifest_sha256": hashlib.sha256(raw).hexdigest()}
        reusable = {}
        with patch.object(a, "local_manifest", return_value=raw), \
             patch.object(a, "read", return_value=raw), patch.object(a, "public_asset") as probe:
            self.assertEqual(a.direct_source_pairs(entry, set(), reusable, requested=wanted), wanted)
            self.assertEqual(probe.call_args_list, [
                call(f"{a.RELEASES}/{tag}/sha256-{digest * 64}") for digest in "12"])
            self.assertEqual(reusable["4" * 64], (100, tag))
            probe.side_effect = OSError("Unreachable requested file")
            with self.assertRaisesRegex(OSError, "Unreachable requested file"):
                a.direct_source_pairs(entry, set(), requested=wanted)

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
            files.assert_called_once_with(direct, set(), None, requested=None)

    def test_discovery_prefilters_local_manifests_but_requires_public_evidence(self):
        old = "ubuntu-" + "a" * 12
        other = "ubuntu-" + "b" * 12
        direct = "ubuntu-files-" + "c" * 12
        staged = "ubuntu-" + "d" * 12
        wanted = {("demo", "1.0-1"), ("demo", "1.0-2"), ("missing", "2")}
        manifests = {
            old: b"demo\t1.0-1\n",
            other: b"unrelated\t1\n",
            direct: (f"demo\t1.0-2\tdemo.dsc\t20\t{'1' * 64}\t{direct}\n"
                     f"demo\t1.0-2\tdemo.tar.gz\t100\t{'2' * 64}\t{direct}\n").encode(),
        }
        def entry(tag, raw, scope="installed-source-pairs", state="published"):
            return {"distribution": "ubuntu", "scope": scope, "state": state,
                    "release_tag": tag, "archive": "sources.tar",
                    "manifest": f"manifests/{tag}.tsv",
                    "manifest_sha256": hashlib.sha256(raw).hexdigest(),
                    "public_download_verified_on": "2026-12-08"}

        catalog = {"schema_version": 1, "sets": [
            entry(old, manifests[old]), entry(other, manifests[other]),
            entry(direct, manifests[direct], "installed-source-files"),
            entry(staged, b"missing\t2\n", state="staged")]}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "manifests").mkdir()
            (root / "catalog.json").write_text(json.dumps(catalog))
            for tag, raw in manifests.items():
                (root / f"manifests/{tag}.tsv").write_bytes(raw)
            urls = {f"{a.RELEASES}/{old}/source-pairs.tsv": manifests[old],
                    f"{a.RELEASES}/{direct}/source-files.tsv": manifests[direct]}
            with patch.object(a, "read", side_effect=urls.__getitem__) as read, patch.object(
                    a, "public_asset") as head:
                self.assertEqual(a.discovery_catalog_pairs(wanted, root),
                                 {("demo", "1.0-1"), ("demo", "1.0-2")})
                self.assertEqual(read.call_count, 2)
                self.assertEqual(head.call_count, 3)
                self.assertNotIn(f"{a.RELEASES}/{other}/sources.tar",
                                 [call.args[0] for call in head.call_args_list])
                read.reset_mock()
                head.reset_mock()
                self.assertEqual(a.discovery_catalog_pairs({("missing", "2")}, root), set())
                read.assert_not_called()
                head.assert_not_called()

            with patch.object(a, "read", side_effect=urls.__getitem__), patch.object(
                    a, "public_asset", side_effect=OSError("public asset unavailable")):
                with self.assertRaises(OSError):
                    a.discovery_catalog_pairs(wanted, root)
            with patch.object(a, "read", return_value=b"wrong"), patch.object(a, "public_asset") as head:
                with self.assertRaisesRegex(ValueError, "manifest mismatch"):
                    a.discovery_catalog_pairs(wanted, root)
                head.assert_not_called()

            # Invalid local metadata must not silently exclude a possible source set.
            (root / f"manifests/{other}.tsv").write_bytes(b"tampered")
            with patch.object(a, "read") as read:
                with self.assertRaisesRegex(ValueError, "Local manifest mismatch"):
                    a.discovery_catalog_pairs(wanted, root)
                read.assert_not_called()

    def test_retention_audit_requires_public_catalog_coverage(self):
        with patch("sys.argv", ["archive_ubuntu.py", "audit-catalog"]), patch.object(
                a, "catalog_pairs", return_value={("demo", "1")}) as compare:
            a.main()
            self.assertEqual(compare.call_count, 2)
            self.assertEqual(compare.call_args_list[1].kwargs, {"distribution": "debian"})
        for result in (set(), OSError("historical asset missing")):
            with self.subTest(result=result), patch("sys.argv", ["archive_ubuntu.py", "audit-catalog"]), patch.object(
                    a, "catalog_pairs", side_effect=result if isinstance(result, OSError) else None,
                    return_value=result):
                with self.assertRaises((ValueError, OSError)):
                    a.main()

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
        with self.assertRaisesRegex(ValueError, "Incomplete"):
            a.log_pairs(log.replace("209/210", "208/210"))
        with self.assertRaisesRegex(ValueError, "Conflicting"):
            a.log_pairs(log + log.replace("7.0.0-48.48", "7.0.0-49.49"))
        with self.assertRaisesRegex(ValueError, "Conflicting"):
            a.log_pairs(log + log.replace("209/210", "208/209"))
        with self.assertRaisesRegex(ValueError, "extra missing"):
            a.log_pairs(log + "0.922 Unmatched source: extra\t1.0\n")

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
            with patch.dict(os.environ, {"GH_TOKEN": "synthetic", "GITHUB_TOKEN": "synthetic"}), \
                    patch.object(a.subprocess, "run") as run, patch.object(
                    a.subprocess, "check_output", return_value="resolute-updates resolute main yes\n"):
                env = a.apt_environment(root, "", "resolute-updates", "main")
                self.assertNotIn("GH_TOKEN", env)
                self.assertNotIn("GITHUB_TOKEN", env)
                self.assertEqual(run.call_args.kwargs["env"], env)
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

    def test_debian_profile_authenticates_exact_signed_codenames(self):
        for snapshot, pocket, expected_url in (
                ("", "trixie", "https://deb.debian.org/debian"),
                ("20261129T220000Z", "trixie-updates",
                 "https://snapshot.debian.org/archive/debian/20261129T220000Z/"),
                ("20261204T080500Z", "trixie-security",
                 "https://snapshot.debian.org/archive/debian-security/20261204T080500Z/")):
            with self.subTest(pocket=pocket), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                with patch.object(a.subprocess, "run") as run, patch.object(
                        a.subprocess, "check_output", return_value=f"{pocket} main yes\n"):
                    a.apt_environment(root, snapshot, pocket, "main", distribution="debian")
                    sources = (root / "sources.list").read_text()
                    self.assertIn(f"{expected_url} {pocket} main", sources)
                    self.assertIn("signed-by=" + a.DEBIAN_KEYRING, sources)
                    self.assertEqual("check-valid-until=no" in sources, bool(snapshot))
                    run.assert_called_once()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with patch.object(a.subprocess, "run") as run:
                for pocket, component, keyring in (
                        ("resolute", "main", None), ("trixie", "universe", None),
                        ("trixie", "main", "/tmp/key] trusted=yes")):
                    with self.assertRaises(ValueError):
                        a.apt_environment(root, "", pocket, component, distribution="debian", keyring=keyring)
                run.assert_not_called()
            with patch.object(a.subprocess, "run"), patch.object(
                    a.subprocess, "check_output", return_value="bookworm main yes\n"):
                with self.assertRaisesRegex(ValueError, "Unexpected authenticated"):
                    a.apt_environment(root, "", "trixie", "main", distribution="debian")
        with patch("sys.argv", ["archive_ubuntu.py", "prepare", "--distribution", "debian"]), patch.object(
                a, "prepare") as prepare:
            with self.assertRaises(SystemExit):
                a.main()
            prepare.assert_not_called()

    def test_native_source_records_exact_and_conflicting(self):
        digest = hashlib.sha256(b"source").hexdigest()
        record = (f"Package: linux\nVersion: 7.0.0-48.48\nDirectory: pool/main/l/linux\n"
                  f"Checksums-Sha256:\n {digest} 6 linux.dsc\n")
        with patch.object(a.subprocess, "check_output", return_value=record + "\n" + record):
            self.assertEqual(a.source_files(("linux", "7.0.0-48.48"), {}),
                             {"linux.dsc": (6, digest)})
            self.assertEqual(a.source_files(("linux", "7.0.0-48.48"), {}, distribution="debian"),
                             {"linux.dsc": (6, digest)})
            with self.assertRaisesRegex(ValueError, "Exact source not found"):
                a.source_files(("linux", "7.0.0-44.44"), {})
        for wrong in (record + "\n" + record.replace("6 linux.dsc", "7 linux.dsc"),
                      record.replace("pool/main/l/linux", "pool/main/../linux")):
            with patch.object(a.subprocess, "check_output", return_value=wrong):
                with self.assertRaises(ValueError):
                    a.source_files(("linux", "7.0.0-48.48"), {})

        security = record.replace("pool/main/", "pool/updates/main/")
        with patch.object(a.subprocess, "check_output", return_value=security):
            self.assertEqual(a.source_files(("linux", "7.0.0-48.48"), {}, distribution="debian"),
                             {"linux.dsc": (6, digest)})
            with self.assertRaisesRegex(ValueError, "Unsafe source directory"):
                a.source_files(("linux", "7.0.0-48.48"), {}, distribution="ubuntu")
        for directory in ("pool/universe/", "pool/updates/non-free/", "pool/updates/main/../",
                          "pool/updates/updates/main/", "https://outside.example/pool/main/"):
            with patch.object(a.subprocess, "check_output", return_value=record.replace("pool/main/", directory)):
                with self.assertRaisesRegex(ValueError, "Unsafe source directory"):
                    a.source_files(("linux", "7.0.0-48.48"), {}, distribution="debian")

    def test_public_download_streams_and_rejects_bad_bytes(self):
        class Response(io.BytesIO):
            def geturl(self):
                return "https://example.test/asset"

        data = b"exact source content"
        digest = hashlib.sha256(data).hexdigest()
        url = "https://example.test/asset"
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "asset"
            with patch.object(a, "urlopen", return_value=Response(data)):
                a.download(url, None, len(data), digest)
            self.assertFalse(dest.exists())
            with patch.object(a, "urlopen", return_value=Response(data)):
                a.download(url, dest, len(data), digest)
            self.assertEqual(dest.read_bytes(), data)
        for payload in (data[:-1], data + b"x", b"x" * len(data)):
            with self.subTest(payload=payload), patch.object(a, "urlopen", return_value=Response(payload)):
                with self.assertRaises(ValueError):
                    a.download(url, None, len(data), digest)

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
                self.assertEqual(a.get_source(wanted, root / "ok", {}, 1000), files)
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

            staged = root / "staged"
            staged.mkdir()
            previous = staged / f"sha256-{digest}"
            previous.write_bytes(payload)

            def apt_reuses_local(*args, **kwargs):
                native = kwargs["cwd"] / "linux.tar.xz"
                self.assertEqual(native.read_bytes(), payload)
                self.assertNotEqual(native.stat().st_ino, previous.stat().st_ino)
                (kwargs["cwd"] / "linux.dsc").write_bytes(dsc)

            with patch.object(a, "source_files", return_value=files), patch.object(
                    a.subprocess, "run", side_effect=apt_reuses_local):
                self.assertEqual(a.get_source(wanted, root / "reused", {}, 1000, staged=staged), files)
            previous.write_bytes(b"bad")
            with patch.object(a, "source_files", return_value=files), patch.object(
                    a.subprocess, "run") as run:
                with self.assertRaisesRegex(ValueError, "Invalid staged source asset"):
                    a.get_source(wanted, root / "bad-staged", {}, 1000, staged=staged)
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
        with self.assertRaises(ValueError):
            a.StripAuthorization().redirect_request(req, None, 302, "Found", {}, "http://blob.example/test")

    def test_api_uses_token_and_keeps_public_reads_unauthenticated(self):
        response = MagicMock()
        response.__enter__.return_value = response
        response.geturl.return_value = a.API + "/branches/main"
        response.read.return_value = b'{"commit": {"sha": "abc"}}'
        with patch.object(a, "build_opener") as build, patch.object(a, "urlopen") as public:
            build.return_value.open.return_value = response
            self.assertEqual(a.api("branches/main", "synthetic"), {"commit": {"sha": "abc"}})
            req = build.return_value.open.call_args.args[0]
            self.assertEqual(req.get_header("Authorization"), "Bearer synthetic")
            self.assertEqual(req.full_url, a.API + "/branches/main")
            public.assert_not_called()
            a.api("branches/main")
            self.assertIsNone(build.return_value.open.call_args.args[0].get_header("Authorization"))
            with self.assertRaises(ValueError):
                a.github_read("https://outside.example", 100, "synthetic")

    @staticmethod
    def api_error(status, message="", headers=None):
        metadata = Message()
        for key, value in (headers or {}).items():
            metadata[key] = value
        return HTTPError(a.API + "/branches/main", status, message, metadata,
                         io.BytesIO(json.dumps({"message": message}).encode()))

    def test_api_scope_fallback_is_bounded_and_rate_limit_fails_closed(self):
        response = MagicMock()
        response.__enter__.return_value = response
        response.geturl.return_value = a.API + "/branches/main"
        response.read.return_value = b"{}"
        for error in (self.api_error(403, "Resource not accessible by integration"),
                      self.api_error(404, "Not Found")):
            with patch.object(a, "build_opener") as build:
                opener = build.return_value
                opener.open.side_effect = [error, response]
                self.assertEqual(a.api("branches/main", "synthetic"), {})
                self.assertEqual(opener.open.call_count, 2)
                self.assertEqual(opener.open.call_args_list[0].args[0].get_header("Authorization"),
                                 "Bearer synthetic")
                self.assertIsNone(opener.open.call_args_list[1].args[0].get_header("Authorization"))
        for error in (self.api_error(403, "API rate limit exceeded"),
                      self.api_error(429), self.api_error(403, headers={"X-RateLimit-Remaining": "0"}),
                      self.api_error(403, headers={"Retry-After": "60"})):
            with patch.object(a, "build_opener") as build, patch.object(a.time, "sleep") as sleep:
                build.return_value.open.side_effect = error
                with self.assertRaisesRegex(ValueError, "rate limited"):
                    a.api("branches/main", "synthetic")
                build.return_value.open.assert_called_once()
                sleep.assert_not_called()
        for error in (self.api_error(401, "Bad credentials"), self.api_error(403, "Forbidden")):
            with patch.object(a, "build_opener") as build:
                build.return_value.open.side_effect = error
                with self.assertRaises(HTTPError):
                    a.api("branches/main", "synthetic")
                build.return_value.open.assert_called_once()

    def test_transient_api_failures_retry_within_budget(self):
        response = MagicMock()
        response.__enter__.return_value = response
        response.geturl.return_value = a.API + "/branches/main"
        response.read.return_value = b"{}"
        with patch.object(a, "build_opener") as build, patch.object(a.time, "sleep") as sleep:
            build.return_value.open.side_effect = [self.api_error(503), URLError("temporary"), response]
            self.assertEqual(a.api("branches/main", "synthetic"), {})
            self.assertEqual(sleep.call_args_list, [call(1), call(2)])
            self.assertEqual(build.return_value.open.call_count, 3)
        with patch.object(a, "build_opener") as build, patch.object(a.time, "sleep"):
            build.return_value.open.side_effect = [self.api_error(503) for _ in range(3)]
            with self.assertRaises(HTTPError):
                a.api("branches/main", "synthetic")
            self.assertEqual(build.return_value.open.call_count, 3)

    def test_discovery_passes_token_to_all_metadata_and_log_reads(self):
        source = "a" * 40
        run = {"id": 123, "run_attempt": 1, "head_sha": source, "head_branch": "main",
               "path": ".github/workflows/publish-edge-amd64.yml",
               "head_repository": {"full_name": a.CONSUMER}, "event": "push",
               "conclusion": "failure"}
        job = {"id": 456, "name": "publish-edge", "conclusion": "failure",
               "steps": [{"name": "Build untagged edge base candidate", "number": 9,
                          "conclusion": "failure"}]}
        log = ("#49 2.982 ERROR: Ubuntu archive identity comparison: unmatched (210/212 matched); public image export blocked\n"
               "#49 2.982 Unmatched source: dbus\t1.16.2-2ubuntu4.1\n"
               "#49 2.982 Unmatched source: glibc\t2.43-2ubuntu2.8\n")
        with patch.object(a, "api", side_effect=[{"commit": {"sha": source}},
                {"workflow_runs": [run]}, {"jobs": [job]}, {"workflow_runs": []}]) as api, \
             patch.object(a, "job_log", return_value=log) as logs:
            self.assertEqual(a.discover("synthetic"), {("dbus", "1.16.2-2ubuntu4.1"),
                                                        ("glibc", "2.43-2ubuntu2.8")})
            self.assertEqual(api.call_count, 4)
            self.assertTrue(all(c.args[1] == "synthetic" for c in api.call_args_list))
            logs.assert_called_once_with(456, 9, "synthetic")

    def test_reject_active_publication_outside_recent_page(self):
        for workflow, workflow_id in a.PUBLISHERS.items():
            older = dict(id=1, workflow_id=workflow_id, path=".github/workflows/" + workflow,
                         head_branch="main", status="in_progress", run_attempt=2)
            recent = [dict(older, id=i, status="completed") for i in range(2, 102)]
            empty = dict(total_count=0, workflow_runs=[])
            first = dict(total_count=101, workflow_runs=recent)
            final = dict(total_count=101, workflow_runs=[older])
            pages = [empty] * list(a.PUBLISHERS).index(workflow) + [first, final]
            with self.subTest(workflow=workflow), patch.object(a, "api", side_effect=pages) as api:
                with self.assertRaisesRegex(ValueError, "pending or active"):
                    a.check_publishers_idle("")
                self.assertIn("page=2", api.call_args.args[0])
                self.assertNotIn("status=", api.call_args.args[0])
            for bad in (dict(total_count=102, workflow_runs=[older]), dict(total_count=101, workflow_runs=[]),
                        dict(total_count=101, workflow_runs=recent[:1])):
                with patch.object(a, "api", side_effect=[*pages[:-1], bad]):
                    with self.assertRaisesRegex(ValueError, "Incomplete|Inconsistent"):
                        a.check_publishers_idle("")

    def test_beta_dry_run_and_incomplete_evidence_never_reach_source_discovery(self):
        source = "a" * 40
        remote = {"id": 1309214441, "full_name": a.CONSUMER}
        actor = {"id": 16572400}
        run = dict(id=19, run_attempt=1, head_sha=source, head_branch="main",
                   path=".github/workflows/" + a.BETA_WORKFLOW, workflow_id=a.PUBLISHERS[a.BETA_WORKFLOW],
                   repository=remote, head_repository=remote, event="workflow_dispatch",
                   actor=actor, triggering_actor=actor, status="completed", conclusion="failure",
                   created_at=a.datetime.now(a.timezone.utc).isoformat())
        main = {"commit": {"sha": source}}
        pair = {("libtirpc", "1.3.7-0.1ubuntu0.1")}
        guard = dict(name=a.BETA_GUARD, conclusion="success", number=8)
        build = dict(name=a.BETA_BUILD, conclusion="failure", number=11)
        job = dict(name=a.BETA_JOB, conclusion="failure", steps=[guard, build])
        with patch.object(a, "check_publishers_idle", return_value=({a.BETA_WORKFLOW: run}, 3)):
            for bad in (dict(total_count=2, jobs=[job]),
                        dict(total_count=1, jobs=[dict(job, name="unknown")]),
                        dict(total_count=1, jobs=[dict(job, steps=[build])]),
                        dict(total_count=1, jobs=[dict(job, steps=[guard, guard, build])]),
                        dict(total_count=1, jobs=[dict(job, steps=[dict(guard, conclusion="skipped"), build])]),
                        dict(total_count=1, jobs=[dict(job, steps=[dict(guard, number=12), build])])):
                with self.subTest(bad=bad), patch.object(a, "api", side_effect=[main, main, bad]), \
                     patch.object(a, "publication_missing") as logs:
                    with self.assertRaises(ValueError):
                        a.discover("synthetic", publication_run="19")
                    logs.assert_not_called()
            with patch.object(a, "api", side_effect=[main, main, dict(total_count=1, jobs=[job]), main, main]), \
                 patch.object(a, "publication_missing", return_value=pair) as logs:
                self.assertEqual(a.discover("synthetic", publication_run="19"), pair)
                logs.assert_called_once_with(run, a.BETA_JOB, [a.BETA_BUILD], "synthetic")

    def test_discovery_only_reads_the_selected_current_owner_incident(self):
        source = "a" * 40
        remote = {"id": 1309214441, "full_name": a.CONSUMER}
        actor = {"id": 16572400}
        edge = dict(id=11, run_attempt=1, head_sha=source, head_branch="main",
                    path=".github/workflows/publish-edge-amd64.yml", workflow_id=318911668,
                    repository=remote, head_repository=remote, event="workflow_dispatch",
                    actor=actor, triggering_actor=actor, status="completed", conclusion="failure",
                    created_at=a.datetime.now(a.timezone.utc).isoformat())
        stable = dict(edge, id=12, workflow_id=436266769, path=".github/workflows/release-stable-amd64.yml")
        main = {"commit": {"sha": source}}
        pair = {("glibc", "2.43-2ubuntu2.8")}
        histories = [dict(total_count=1, workflow_runs=[run]) for run in (edge, stable)] + [dict(total_count=0, workflow_runs=[])]
        for selected in (edge, stable):
            with self.subTest(selected=selected["id"]), patch.object(a, "api", side_effect=[
                    main, main, *histories, main, main]) as api, \
                    patch.object(a, "publication_missing", return_value=pair) as missing:
                self.assertEqual(a.discover("synthetic", publication_run=str(selected["id"])), pair)
                self.assertTrue(all("status=" not in request.args[0] for request in api.call_args_list))
                missing.assert_called_once()
                self.assertEqual(missing.call_args.args[0], selected)
        for change in (dict(workflow_id=1), dict(run_attempt=2), dict(run_attempt=True), dict(actor={"id": 9}),
                       dict(triggering_actor={"id": 9}), dict(event="push"), dict(conclusion="success"),
                       dict(created_at="2000-01-01T00:00:00Z")):
            with self.subTest(change=change), patch.object(a, "api", side_effect=[
                    main, main, dict(total_count=1, workflow_runs=[{**edge, **change}]), *histories[1:]]), \
                    patch.object(a, "publication_missing") as missing:
                with self.assertRaises(ValueError):
                    a.discover("synthetic", publication_run="11")
                missing.assert_not_called()
        for newer in (dict(edge, id=13), dict(edge, id=14, status="queued", head_sha="b" * 40)):
            with self.subTest(newer=newer), patch.object(a, "api", side_effect=[
                    main, dict(total_count=2, workflow_runs=[edge, newer]), *histories[1:]]):
                with self.assertRaisesRegex(ValueError, "no longer current|pending or active"):
                    a.recheck_incident("synthetic", "11", source)
        with patch.object(a, "api", side_effect=[main, *histories, {"commit": {"sha": "b" * 40}}]):
            with self.assertRaisesRegex(ValueError, "Main changed"):
                a.recheck_incident("synthetic", "11", source)
        with patch.object(a, "api", side_effect=[main, *histories, main]):
            self.assertEqual(a.recheck_incident("synthetic", "11", source), (edge, 5))

        def replies():
            yield main
            yield from histories
            edge["created_at"] = "2020-01-01T00:00:00Z"
            yield main

        with patch.object(a, "api", side_effect=replies()):
            with self.assertRaisesRegex(ValueError, "Expired publication incident"):
                a.recheck_incident("synthetic", "11", source)

    def test_incident_budget_checked_before_any_new_or_resumed_draft_write(self):
        expected = {f"asset-{i}": (1, "a" * 64) for i in range(16)}
        draft = dict(id=123, tag_name="ubuntu-test", draft=True, assets=[])
        core = {"remaining": 60, "limit": 60, "reset": 1798465960}
        with patch.object(a, "github_read") as read, patch.object(a, "command") as command:
            read.return_value = json.dumps({"resources": {"core": core}}).encode()
            for existing in (None, draft):
                with self.assertRaisesRegex(ValueError, "Too many incident assets"):
                    a.release_assets("ubuntu-test", Path("."), expected, [], existing=existing,
                                     recheck=MagicMock(return_value=7))
            core["remaining"] = 13
            read.return_value = json.dumps({"resources": {"core": core}}).encode()
            with self.assertRaisesRegex(ValueError, "retry after .*fresh discovery"):
                a.release_assets("ubuntu-test", Path("."), {"source-files.tsv": (1, "a" * 64)}, [],
                                 existing=draft, recheck=MagicMock(return_value=7))
            command.assert_not_called()
            read.assert_called_with(a.PUBLIC_RATE_LIMIT_API, a.MAX_METADATA)
            a.check_incident_budget(0, 7)
        with self.assertRaisesRegex(ValueError, "Unexpected GitHub API endpoint"):
            a.github_read(a.PUBLIC_RATE_LIMIT_API, a.MAX_METADATA, "synthetic")

    def test_incident_stages_only_private_uploads_before_one_reset(self):
        # 313 Edge runs, 8 Stable runs and two main reads, one manifest and eight payloads.
        names = ["source-files.tsv"] + [f"asset-{i}" for i in range(8)]
        expected = {name: (1, "a" * 64) for name in names}
        draft = dict(id=123, tag_name="ubuntu-test", draft=True, assets=[])
        for outcome in ("success", "stale", "exhausted", "changed"):
            with self.subTest(outcome=outcome):
                core = dict(remaining=46, limit=60, reset=1200)
                renewed = dict(remaining=53 if outcome != "exhausted" else 34, limit=60, reset=4800)
                receipts = [dict(id=i, name=name, state="uploaded", size=1, digest="sha256:" + "a" * 64)
                            for i, name in enumerate(names, 1)]
                staged = dict(draft, assets=receipts[:5])
                if outcome == "changed":
                    staged["assets"][0] = dict(receipts[0], id=999)
                checks = [7] * 7 + [ValueError("Stale") if outcome == "stale" else 7] + [7] * 5
                with patch.dict(os.environ, GITHUB_SHA="a" * 40), \
                        patch.object(a, "releases", return_value=staged), \
                        patch.object(a, "github_read") as read, patch.object(a, "command") as command, \
                        patch.object(a.time, "time", return_value=1000), patch.object(a.time, "sleep") as sleep:
                    read.side_effect = [json.dumps({"resources": {"core": c}}).encode() for c in (core, renewed)]
                    command.side_effect = map(json.dumps, [draft, *receipts, dict(draft, draft=False)])
                    recheck = MagicMock(side_effect=checks)
                    args = ("ubuntu-test", Path("."), expected, [])
                    if outcome == "success":
                        a.release_assets(*args, existing=None, recheck=recheck)
                        self.assertEqual(recheck.call_count, 13)
                        self.assertEqual(command.call_count, 11)
                        self.assertIn("PATCH", command.call_args.args)
                    else:
                        with self.assertRaisesRegex(ValueError, "Stale|Insufficient public API budget|Draft asset changed"):
                            a.release_assets(*args, existing=None, recheck=recheck)
                        self.assertEqual(command.call_count, 6)
                        self.assertTrue(all("POST" in c.args for c in command.call_args_list))
                    sleep.assert_called_once_with(202)

    def test_incident_expiring_during_budget_read_cannot_create_a_draft(self):
        with (patch.object(a, "command") as command,
              patch.object(a, "check_incident_budget", return_value=None) as budget):
            check = MagicMock(side_effect=[7, ValueError("Expired")])
            with self.assertRaisesRegex(ValueError, "Expired"):
                a.release_assets("ubuntu-test", Path("."), {"source-files.tsv": (1, "a" * 64)}, [],
                                 existing=None, recheck=check)
            budget.assert_called_once_with(2, 7, allow_split=True)
            command.assert_not_called()

    def test_growing_history_reprices_remaining_checks_before_writing(self):
        draft = dict(id=123, tag_name="ubuntu-test", draft=True, assets=[])
        with (patch.object(a, "command") as command, patch.object(a, "check_incident_budget", return_value=None) as budget):
            check = MagicMock(side_effect=[7, 8, 9])
            with self.assertRaisesRegex(ValueError, "history grew"):
                a.release_assets("ubuntu-test", Path("."), {"source-files.tsv": (1, "a" * 64)}, [],
                                 existing=draft, recheck=check)
            self.assertEqual(budget.call_args_list, [call(1, 7, allow_split=True), call(1, 8)])
            command.assert_not_called()

    def test_interrupted_draft_rechecks_before_upload_and_before_publication(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            asset = root / "source-files.tsv"
            asset.write_bytes(b"manifest")
            expected = {asset.name: (asset.stat().st_size, a.sha(asset))}
            receipt = dict(name=asset.name, state="uploaded", size=asset.stat().st_size,
                           digest="sha256:" + a.sha(asset))
            draft = dict(id=123, tag_name="ubuntu-test", draft=True, assets=[])
            for writes in (0, 1, 2):
                checks = [7] * writes + [ValueError("Stale")]
                with patch.object(a, "command", return_value=json.dumps(receipt)) as command, \
                        patch.object(a, "recheck_incident", side_effect=checks) as recheck, \
                        patch.object(a, "check_incident_budget", return_value=None) as budget:
                    with self.assertRaisesRegex(ValueError, "Stale"):
                        a.release_assets("ubuntu-test", root, expected, [], existing=draft, recheck=recheck)
                    self.assertEqual(command.call_count, max(0, writes - 1))
                    if writes:
                        budget.assert_called_once_with(1, 7, allow_split=True)

    def test_job_log_uses_shared_client_and_falls_back_only_for_missing_step(self):
        with patch.object(a, "github_read", side_effect=[self.api_error(404), b"job log"]) as read:
            self.assertEqual(a.job_log(456, 9, "synthetic"), "job log")
            self.assertEqual(read.call_args_list, [
                call(a.API + "/actions/jobs/456/steps/9/logs", a.MAX_LOG, "synthetic"),
                call(a.API + "/actions/jobs/456/logs", a.MAX_LOG, "synthetic")])
        with patch.object(a, "github_read", side_effect=ValueError("GitHub API rate limited")) as read:
            with self.assertRaisesRegex(ValueError, "rate limited"):
                a.job_log(456, 9, "synthetic")
            read.assert_called_once()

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
                a.release_assets(tag, out, {local.name: (asset["size"], a.sha(local))}, [], existing=a.releases(tag))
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
                a.release_assets(tag, out, {local.name: (asset["size"], a.sha(local))}, [], existing=a.releases(tag))
                call.assert_called_once()
                self.assertIn("PATCH", call.call_args.args)
            for change in ({"digest": "sha256:" + "0" * 64}, {"size": asset["size"] + 1}):
                bad = {**draft, "assets": [{**asset, **change}]}
                with self.subTest(change=change), patch.object(a, "command") as call:
                    with self.assertRaisesRegex(ValueError, "Release asset differs"):
                        a.release_assets(tag, out, {local.name: (asset["size"], a.sha(local))}, [], existing=bad)
                    call.assert_not_called()

    def test_debian_draft_publishes_current_reuse_locator(self):
        tag = a.source_set_tag({("demo", "1")}, distribution="debian")
        other = a.source_set_tag({("demo", "2")}, distribution="debian")
        old_url = f"{a.RELEASES}/{tag}/sha256-{'a' * 64}"
        new_url = f"{a.RELEASES}/{other}/sha256-{'a' * 64}"
        draft = {"id": 123, "tag_name": tag, "draft": True, "assets": [], "body": old_url}
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            local = out / "source-files.tsv"
            local.write_bytes(b"manifest")
            asset = {"name": local.name, "state": "uploaded", "size": local.stat().st_size,
                     "digest": "sha256:" + a.sha(local)}
            for assets in ([], [asset]):
                # The first attempt may have uploaded the manifest before stopping.
                prior = {**draft, "assets": assets}
                responses = [] if assets else [json.dumps(asset)]
                responses.append(json.dumps({**draft, "draft": False}))
                with self.subTest(assets=assets), patch.object(a, "command", side_effect=responses) as cmd:
                    a.release_assets(tag, out, {local.name: (asset["size"], a.sha(local))},
                                     [new_url], existing=prior, distribution="debian")
                    args = cmd.call_args.args
                    self.assertIn("PATCH", args)
                    self.assertIn(new_url, "\n".join(args))
                    self.assertNotIn(old_url, "\n".join(args))

    def test_debian_batch_requires_explicit_distinct_bounded_identities(self):
        with tempfile.TemporaryDirectory() as tmp:
            args = a.argparse.Namespace(package="", version="", snapshot="", pocket="",
                                        component="", pairs_json="", dry_run=True,
                                        output=Path(tmp) / "prepared", distribution="debian", keyring=None)
            for raw in ("", "[]", '[["demo","1"],["demo","1"]]',
                        json.dumps([["demo", str(i)] for i in range(a.MAX_PAIRS + 1)]),
                        '[["demo","*"]]'):
                args.pairs_json = raw
                with self.subTest(raw=raw), patch.object(a, "catalog_pairs") as catalog:
                    with self.assertRaises((ValueError, json.JSONDecodeError)):
                        a.prepare(args)
                    catalog.assert_not_called()
            args.pairs_json = '[["demo","1"],["other","2"]]'
            args.snapshot = "20261204T080500Z"
            with patch.object(a, "catalog_pairs", return_value=set()), patch.object(
                    a, "apt_environment") as apt:
                a.prepare(args)
                apt.assert_not_called()
            self.assertFalse(args.output.exists())
            args.package, args.version = "demo", "1"
            with patch.object(a, "catalog_pairs") as catalog:
                with self.assertRaises(ValueError):
                    a.prepare(args)
                catalog.assert_not_called()

    def test_debian_prepare_is_local_and_profile_scoped(self):
        original = b"original"
        digest = hashlib.sha256(original).hexdigest()
        wanted = ("demo", "1.0-1")
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "prepared"
            args = a.argparse.Namespace(package=wanted[0], version=wanted[1], snapshot="",
                                        pocket="trixie", component="main", pairs_json="",
                                        dry_run=False, output=out, distribution="debian", keyring=None)

            def apt(scratch, *args, **kwargs):
                self.assertEqual(kwargs["distribution"], "debian")
                (scratch / "sources.list").write_text("deb-src https://deb.debian.org/debian trixie main\n")
                return {}

            def acquire(identity, payload, env, remaining, *, staged, distribution):
                self.assertEqual(identity, wanted)
                self.assertEqual(distribution, "debian")
                payload.mkdir()
                dsc = (f"Source: demo\nVersion: 1.0-1\nChecksums-Sha256:\n"
                       f" {digest} {len(original)} demo.tar.gz\n").encode()
                (payload / "demo.dsc").write_bytes(dsc)
                (payload / "demo.tar.gz").write_bytes(original)
                return {"demo.dsc": (len(dsc), hashlib.sha256(dsc).hexdigest()),
                        "demo.tar.gz": (len(original), digest)}

            with patch.object(a, "catalog_pairs", return_value=set()) as catalog, patch.object(
                    a, "apt_environment", side_effect=apt), patch.object(
                    a, "get_source", side_effect=acquire), patch.object(a, "release_assets") as release:
                a.prepare(args)
                self.assertEqual(catalog.call_args.kwargs["distribution"], "debian")
                release.assert_not_called()
            plan = json.loads((out / "plan.json").read_text())
            self.assertEqual(plan["profile"], "trixie-main")
            self.assertEqual(plan["distribution"], "debian")
            self.assertEqual(set(a.parse_file_manifest((out / "source-files.tsv").read_bytes(),
                                                      distribution="debian")), {wanted})
            with patch.dict(os.environ, {"GITHUB_REPOSITORY": a.REPO, "GITHUB_REF": "refs/heads/main"}), patch.object(
                    a, "release_assets") as release:
                with self.assertRaises(ValueError):
                    a.publish(out)
                release.assert_not_called()

    @patch.object(a, "releases", return_value=None)
    @patch.object(a, "verify_debian_approval")
    def test_prepare_batch_updates_once_and_reuses_original(self, _approval, _lookup):
        for distribution in ("ubuntu", "debian"):
            with self.subTest(distribution=distribution):
                self.check_prepare_batch(distribution)

    def check_prepare_batch(self, distribution):
        identities = {("demo", "1.0-1"), ("demo", "1.0-2")}
        original = b"original source"
        digest = hashlib.sha256(original).hexdigest()
        old = ("ubuntu-files-" if distribution == "ubuntu" else "debian-trixie-files-") + "a" * 12
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "prepared"
            args = a.argparse.Namespace(package="", version="", snapshot="", pocket="",
                                        component="", pairs_json=json.dumps(sorted(identities)),
                                        dry_run=False, output=out, distribution=distribution, keyring=None)
            def apt_environment(scratch, *args, **kwargs):
                (scratch / "sources.list").write_text("deb-src https://archive.ubuntu.com/ubuntu resolute main\n")
                return {"APT_CONFIG": str(scratch / "apt.conf")}
            def get_source(wanted, output, env, remaining, *, staged=None, distribution="ubuntu"):
                self.assertEqual(staged, out)
                output.mkdir()
                dsc = (f"Source: {wanted[0]}\nVersion: {wanted[1]}\nChecksums-Sha256:\n"
                       f" {digest} {len(original)} demo_1.0.orig.tar.gz\n").encode()
                (output / "demo_1.0.orig.tar.gz").write_bytes(original)
                (output / f"demo_{wanted[1]}.dsc").write_bytes(dsc)
                return {"demo_1.0.orig.tar.gz": (len(original), digest),
                        f"demo_{wanted[1]}.dsc": (len(dsc), hashlib.sha256(dsc).hexdigest())}
            def catalog(*args, reusable=None, distribution="ubuntu", requested=None):
                reusable[digest] = (len(original), old)
                return set()
            with patch.object(a, "catalog_pairs", side_effect=catalog), patch.object(
                    a, "apt_environment", side_effect=apt_environment) as apt, patch.object(
                    a, "get_source", side_effect=get_source) as get, patch.object(
                    a, "sha", side_effect=AssertionError("Already verified source was rehashed")):
                a.prepare(args)
                apt.assert_called_once()
                self.assertEqual(get.call_count, 2)
                self.assertEqual(get.call_args_list[0].args[2], get.call_args_list[1].args[2])
                self.assertLess(get.call_args_list[1].args[3], get.call_args_list[0].args[3])
            records = a.parse_file_manifest((out / "source-files.tsv").read_bytes(), distribution=distribution)
            self.assertEqual(set(records), identities)
            self.assertTrue(all(files["demo_1.0.orig.tar.gz"] == (len(original), digest, old)
                                for files in records.values()))
            self.assertFalse((out / f"sha256-{digest}").exists())
            self.assertEqual(len(list(out.glob("sha256-*"))), 2)
            plan = json.loads((out / "plan.json").read_text())
            self.assertEqual(plan["manifest_sha256"], a.sha(out / "source-files.tsv"))
            self.assertEqual(plan["release_tag"], a.source_set_tag(identities, distribution=distribution))
            self.assertEqual(plan["scope"], "installed-source-files")

            # Exercise the actual common writer on a batch, including a reused
            # original shared by two descriptors. All remote operations mocked.
            root = Path(tmp)
            (root / "manifests").mkdir()
            (root / "catalog.json").write_text('{"schema_version":1,"sets":[]}')
            def public_download(url, dest, size, wanted_digest):
                filename = url.rsplit("/", 1)[1]
                data = original if filename == f"sha256-{digest}" else (out / filename).read_bytes()
                self.assertEqual((len(data), hashlib.sha256(data).hexdigest()), (size, wanted_digest))
                if dest is not None:
                    dest.write_bytes(data)
            cwd = Path.cwd()
            try:
                os.chdir(root)
                with patch.dict(os.environ, {"GITHUB_REPOSITORY": a.REPO, "GITHUB_REF": "refs/heads/main",
                                              "GITHUB_EVENT_NAME": "workflow_dispatch",
                                              "GITHUB_ACTOR_ID": "16572400"}), patch.object(
                        a, "release_assets") as release, patch.object(
                        a, "download", side_effect=public_download) as fetch, patch.object(a, "command"), \
                     patch.object(a, "public_asset") as probe:
                    a.publish(out, distribution=distribution)
                    self.assertEqual(fetch.call_count, 5 if distribution == "debian" else 4)
                    probe.assert_not_called()
                    self.assertEqual(len(release.call_args.args[2]), 3)
                    self.assertEqual(release.call_args.kwargs["distribution"], distribution)
                    admitted = json.loads((root / "catalog.json").read_text())["sets"][0]
                    self.assertEqual(admitted["distribution"], distribution)
                    self.assertEqual(admitted["release_tag"], plan["release_tag"])
                    self.assertEqual((root / admitted["manifest"]).read_bytes(),
                                     (out / "source-files.tsv").read_bytes())
            finally:
                os.chdir(cwd)

    def test_reconcile_only_appends_a_verified_public_ubuntu_batch(self):
        wanted = ("demo", "1")
        tag = a.source_set_tag({wanted})
        original = b"original"
        digest = hashlib.sha256(original).hexdigest()
        descriptor = (f"Source: demo\nVersion: 1\nChecksums-Sha256:\n"
                      f" {digest} {len(original)} demo_1.tar.gz\n").encode()
        files = {"demo_1.tar.gz": original, "demo_1.dsc": descriptor}
        index = {name: (len(data), hashlib.sha256(data).hexdigest()) for name, data in files.items()}
        raw = "".join(f"demo\t1\t{name}\t{size}\t{sha}\t{tag}\n"
                      for name, (size, sha) in index.items()).encode()
        reference = f"{tag}@{hashlib.sha256(raw).hexdigest()}"
        payloads = {f"sha256-{index[name][1]}": data for name, data in files.items()}
        payloads["source-files.tsv"] = raw
        assets = [dict(name=name, state="uploaded", size=len(data),
                       digest="sha256:" + hashlib.sha256(data).hexdigest()) for name, data in payloads.items()]
        public = dict(id=42, tag_name=tag, draft=False, assets=assets)
        env = dict(GITHUB_REPOSITORY=a.REPO, GITHUB_REF="refs/heads/main", GITHUB_ACTOR_ID="16572400",
                   GITHUB_EVENT_NAME="workflow_dispatch", GITHUB_RUN_ATTEMPT="1", RECONCILE_PUBLIC=reference)

        def signed(scratch, *args):
            (scratch / "sources.list").write_text("deb-src https://archive.ubuntu.com/ubuntu resolute main\n")
            return {}

        def fetch(url, dest, size, sha):
            data = payloads[url.rsplit("/", 1)[1]]
            self.assertEqual((len(data), hashlib.sha256(data).hexdigest()), (size, sha))
            if dest is not None:
                dest.write_bytes(data)

        cases = [
            ({"GITHUB_ACTOR_ID": "9"}, public, index, "Only the owner"),
            ({"GITHUB_RUN_ATTEMPT": "2"}, public, index, "Only the owner"),
            ({"PUBLICATION_RUN": "11"}, public, index, "Only the owner"),
            ({"RECONCILE_PUBLIC": tag + "@" + "0" * 64}, public, index, "Public manifest differs"),
            ({}, public, {}, "signed Ubuntu index"),
            ({}, None, index, "exact public"),
            ({}, dict(public, draft=True), index, "exact public"),
            ({}, dict(public, assets=assets[:-1]), index, "Public release incomplete"),
            ({}, public, index, None),
        ]
        cwd = Path.cwd()
        for overrides, existing, signed_index, error in cases:
            with self.subTest(error=error, overrides=overrides), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / "manifests").mkdir()
                (root / "catalog.json").write_text('{"schema_version":1,"sets":[]}')
                try:
                    os.chdir(root)
                    with patch.dict(os.environ, {**env, **overrides}), patch.object(a, "read", return_value=raw), \
                         patch.object(a, "apt_environment", side_effect=signed), \
                         patch.object(a, "source_files", return_value=signed_index), \
                         patch.object(a, "releases", return_value=existing), \
                         patch.object(a, "download", side_effect=fetch), patch.object(a, "command") as command:
                        if error:
                            with self.assertRaisesRegex(ValueError, error):
                                a.publish(root / "out")
                            command.assert_not_called()
                        else:
                            a.publish(root / "out")
                            self.assertEqual((root / "manifests" / f"{tag}.tsv").read_bytes(), raw)
                            self.assertNotIn("--method", str(command.call_args_list))
                            self.assertEqual(command.call_args.args[:2], ("git", "push"))
                finally:
                    os.chdir(cwd)

    @patch.object(a, "releases", return_value=None)
    @patch.object(a, "verify_debian_approval")
    def test_publish_requires_exact_anonymous_files_and_dsc_closure(self, _approval, _lookup):
        for distribution in ("ubuntu", "debian"):
            with self.subTest(distribution=distribution):
                self.check_publication(distribution)

    def check_publication(self, distribution):
        wanted = ("demo", "1.0-2")
        tag = a.source_set_tag({wanted}, distribution=distribution)
        prefix = "ubuntu-files-" if distribution == "ubuntu" else "debian-trixie-files-"
        old = prefix + "a" * 12
        orig = b"original"
        h = hashlib.sha256(orig).hexdigest()
        dsc = (f"Source: demo\nVersion: 1.0-2\nChecksums-Sha256:\n {h} {len(orig)} demo.orig.tar.gz\n").encode()
        d = hashlib.sha256(dsc).hexdigest()
        raw = (f"demo\t1.0-2\tdemo.dsc\t{len(dsc)}\t{d}\t{tag}\n"
               f"demo\t1.0-2\tdemo.orig.tar.gz\t{len(orig)}\t{h}\t{old}\n").encode()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            out = root / "prepared"
            out.mkdir()
            (root / "manifests").mkdir()
            (root / "catalog.json").write_text('{"schema_version":1,"sets":[]}')
            (out / "source-files.tsv").write_bytes(raw)
            (out / f"sha256-{d}").write_bytes(dsc)
            (out / "plan.json").write_text(json.dumps({
                "distribution": distribution, "scope": "installed-source-files", "state": "published",
                **({"profile": "trixie-main"} if distribution == "debian" else {}),
                "manifest": f"manifests/{tag}.tsv", "release_tag": tag,
                "manifest_sha256": hashlib.sha256(raw).hexdigest(), "origins": []}))
            def download(url, dest, size, digest):
                data = {"source-files.tsv": raw, f"sha256-{d}": dsc, f"sha256-{h}": orig}[url.rsplit("/", 1)[1]]
                self.assertEqual((len(data), hashlib.sha256(data).hexdigest()), (size, digest))
                if dest is not None:
                    dest.write_bytes(data)
            cwd = Path.cwd()
            try:
                os.chdir(root)
                if distribution == "ubuntu":
                    with patch.dict(os.environ, {"GITHUB_REPOSITORY": a.REPO,
                            "GITHUB_REF": "refs/heads/main", "PUBLICATION_RUN": "11",
                            "DISCOVERY_REVISION": "a" * 40, "DISCOVERED": json.dumps([wanted])}), \
                            patch.object(a, "recheck_incident", side_effect=ValueError("Stale")) as check, \
                            patch.object(a, "publication_missing") as logs, \
                            patch.object(a, "discovery_catalog_pairs", return_value=set()) as covered, \
                            patch.object(a, "releases") as lookup:
                        with self.assertRaisesRegex(ValueError, "Stale"):
                            a.publish(out)
                        check.assert_called_once_with("", "11", "a" * 40)
                        covered.return_value = {wanted}
                        with self.assertRaisesRegex(ValueError, "no longer requests"):
                            a.publish(out)
                        logs.assert_not_called()
                        lookup.assert_not_called()
                if distribution == "debian":
                    for event, actor in (("schedule", "16572400"), ("workflow_dispatch", "99")):
                        with patch.dict(os.environ, {"GITHUB_REPOSITORY": a.REPO,
                                "GITHUB_REF": "refs/heads/main", "GITHUB_EVENT_NAME": event,
                                "GITHUB_ACTOR_ID": actor}), patch.object(a, "release_assets") as release:
                            with self.assertRaisesRegex(ValueError, "explicit owner dispatch"):
                                a.publish(out, distribution=distribution)
                            release.assert_not_called()
                    with patch.dict(os.environ, {"GITHUB_REPOSITORY": a.REPO,
                            "GITHUB_REF": "refs/heads/feature", "GITHUB_EVENT_NAME": "workflow_dispatch",
                            "GITHUB_ACTOR_ID": "16572400"}), patch.object(a, "release_assets") as release:
                        with self.assertRaisesRegex(ValueError, "Wrong publication repository/ref"):
                            a.publish(out, distribution=distribution)
                        release.assert_not_called()
                    with patch.dict(os.environ, {"GITHUB_REPOSITORY": a.REPO,
                            "GITHUB_REF": "refs/heads/main", "GITHUB_EVENT_NAME": "workflow_dispatch",
                            "GITHUB_ACTOR_ID": "16572400"}), patch.object(a, "release_assets") as release:
                        path = out / "plan.json"
                        saved = path.read_text()
                        invalid = json.loads(saved)
                        invalid["profile"] = "bookworm-main"
                        path.write_text(json.dumps(invalid))
                        try:
                            with self.assertRaisesRegex(ValueError, "Invalid prepared release identity"):
                                a.publish(out, distribution=distribution)
                            release.assert_not_called()
                        finally:
                            path.write_text(saved)
                with patch.dict(os.environ, {"GITHUB_REPOSITORY": a.REPO, "GITHUB_REF": "refs/heads/main",
                                             "GITHUB_EVENT_NAME": "workflow_dispatch",
                                             "GITHUB_ACTOR_ID": "16572400"}):
                    if distribution == "debian":
                        corrupt = io.BytesIO(b"x" * len(orig))
                        corrupt.geturl = lambda: f"{a.RELEASES}/{old}/sha256-{h}"
                        with patch.object(a, "release_assets") as release, patch.object(
                                a, "urlopen", return_value=corrupt):
                            with self.assertRaisesRegex(ValueError, "Download mismatch"):
                                a.publish(out, distribution=distribution)
                            release.assert_not_called()
                    with patch.object(a, "release_assets") as release, patch.object(
                            a, "download", side_effect=OSError("public file missing")), patch.object(a, "command") as cmd:
                        with self.assertRaises(OSError):
                            a.publish(out, distribution=distribution)
                        cmd.assert_not_called()
                        self.assertEqual(json.loads((root / "catalog.json").read_text())["sets"], [])
                    # Correct public bytes alone do not prove the .dsc component closure.
                    bad_raw = raw.replace(b"demo.orig.tar.gz", b"wrong.orig.tar.gz")
                    manifest = out / "source-files.tsv"
                    plan_path = out / "plan.json"
                    saved_plan = plan_path.read_text()
                    bad_plan = json.loads(saved_plan)
                    bad_plan["manifest_sha256"] = hashlib.sha256(bad_raw).hexdigest()
                    manifest.write_bytes(bad_raw)
                    plan_path.write_text(json.dumps(bad_plan))

                    def download_bad_manifest(url, dest, size, digest):
                        if url.endswith("/source-files.tsv"):
                            self.assertEqual((len(bad_raw), hashlib.sha256(bad_raw).hexdigest()),
                                             (size, digest))
                            if dest is not None:
                                dest.write_bytes(bad_raw)
                        else:
                            download(url, dest, size, digest)

                    with patch.object(a, "release_assets"), patch.object(
                            a, "download", side_effect=download_bad_manifest), patch.object(a, "command") as cmd:
                        with self.assertRaisesRegex(ValueError, "component hashes differ"):
                            a.publish(out, distribution=distribution)
                        cmd.assert_not_called()
                        self.assertEqual(json.loads((root / "catalog.json").read_text())["sets"], [])
                        self.assertFalse((root / f"manifests/{tag}.tsv").exists())
                    manifest.write_bytes(raw)
                    plan_path.write_text(saved_plan)
                    with patch.object(a, "release_assets") as release, patch.object(
                            a, "download", side_effect=download) as fetch, patch.object(a, "command"):
                        a.publish(out, distribution=distribution)
                        self.assertEqual(set(release.call_args.args[2]), {"source-files.tsv", f"sha256-{d}"})
                        self.assertEqual(release.call_args.kwargs["distribution"], distribution)
                        self.assertEqual(fetch.call_count, 4 if distribution == "debian" else 3)
                        if distribution == "debian":
                            self.assertEqual(fetch.call_args_list[0],
                                             call(f"{a.RELEASES}/{old}/sha256-{h}", None, len(orig), h))
                            self.assertEqual(fetch.call_args_list.count(fetch.call_args_list[0]), 2)
                        destinations = {c.args[0]: c.args[1] for c in fetch.call_args_list}
                        self.assertIsNone(destinations[f"{a.RELEASES}/{old}/sha256-{h}"])
                        self.assertIsNone(destinations[f"{a.RELEASES}/{tag}/source-files.tsv"])
                        self.assertIsNotNone(destinations[f"{a.RELEASES}/{tag}/sha256-{d}"])
                        self.assertEqual((root / f"manifests/{tag}.tsv").read_bytes(), raw)
                        admitted = json.loads((root / "catalog.json").read_text())["sets"][0]
                        self.assertEqual(admitted["release_tag"], tag)
                        self.assertEqual(admitted["distribution"], distribution)
            finally:
                os.chdir(cwd)

    def test_debian_approval_is_bound_to_the_owner_issue_and_exact_set(self):
        tag = a.source_set_tag({("demo", "1")}, distribution="debian")
        other = a.source_set_tag({("demo", "2")}, distribution="debian")
        consumer = {"id": 99, "issue_url": "https://api.github.com/repos/eXPerience83/news-bulletin-playlist/issues/738",
                    "body": "Evidence for both binaries"}
        evidence = ("Consumer obligation: https://github.com/eXPerience83/news-bulletin-playlist/issues/738"
                    f"#issuecomment-99 {hashlib.sha256(consumer['body'].encode()).hexdigest()}")
        owner = {"user": {"id": 16572400}, "issue_url": f"https://api.github.com/repos/{a.REPO}/issues/6"}
        raw = (f"demo\t1\tdemo.dsc\t10\t{'a'*64}\t{tag}\n"
               f"demo\t1\tdemo.tar\t20\t{'b'*64}\t{other}\n").encode()
        row = (f"Independent acceptance: {tag} {hashlib.sha256(raw).hexdigest()} "
               f"{len(raw)} {len(raw)+10} {other} trixie-main/all/live")
        second = f"Independent acceptance: {other} {'f'*64} 200 300 - trixie-main/all/live"
        scope = [evidence, "Review: technical report", row, second]
        select = f"Approve Debian source publication: {tag}"
        both = [select, select.replace(tag, other)]
        def comments(rows, selected, review="122"):
            pin = a.debian_scope_hash(review, rows, selected)
            return [{"id": 123, **owner, "body": "\n".join([f"Scope review: {review}", f"Scope SHA256: {pin}", *selected])},
                    {"id": 122, **owner, "body": "\n".join(rows)}, consumer.copy()]

        with patch.dict(os.environ, {"DEBIAN_APPROVAL": "123", "RUNNER_TEMP": "/runner",
                                     "POCKET": "", "SNAPSHOT": ""}), patch.object(a, "read") as read:
            def check(data, **kwargs):
                read.side_effect = [json.dumps(obj).encode() for obj in data]
                a.verify_debian_approval(tag, **kwargs)

            def reject(data, **kwargs):
                with self.assertRaisesRegex(ValueError, "Debian approval"):
                    check(data, **kwargs)

            for selected in ([select], both):
                check(comments(scope, selected))
            self.assertEqual(a.debian_scope_hash("122", scope, both), hashlib.sha256(
                ("Scope review: 122\n" + "\n".join(sorted(scope) + sorted(both)) + "\n").encode()).hexdigest())
            reordered = comments(scope, both)
            reordered[1]["body"] = "\n".join([*scope[:2], *reversed(scope[2:])])
            check(reordered)
            for selected in ([], [both[1]], [select, select], [select, "Scope review: 122"], [select, select[:-1]]):
                reject(comments(scope, selected))
            for bad in ([*scope, row], [*scope, row.replace("live", "20250810T000000Z")],
                        [*scope, evidence], [*scope, "Review: different"], scope[:2], [evidence, row],
                        [*scope[:2], row.replace(other, f"{other},{other}")],
                        [*scope[:2], row.replace(other, tag)]):
                reject(comments(bad, [select]))
            reject(comments(scope, both, "123"))
            reject(comments(scope[:3], both))
            reject(comments([evidence, scope[1], f"Independent acceptance: {tag}"], [select]))
            for index in (0, 1):
                for change in ({"user": {"id": 1}}, {"id": 124}, {"issue_url": "https://example.test/6"}):
                    data = comments(scope, both)
                    data[index].update(change)
                    reject(data)
            for change in ({"body": "changed"}, {"body": ""}, {"issue_url": "https://example.test/738"}):
                data = comments(scope, both)
                data[2].update(change)
                reject(data)
            for index, value in ((0, "Scope review: 122\n" + select), (1, "\n".join(scope[:3])),
                                 (0, comments(scope, both)[0]["body"] + "\n" + both[1])):
                data = comments(scope, [select])
                data[index]["body"] = value
                reject(data)

            published = {"distribution": "debian", "profile": "trixie-main", "state": "published",
                         "scope": "installed-source-files", "release_tag": other, "public_download_verified_on": "today"}
            origins = a.debian_sources("", "", "/runner/debian-archive-keyring.gpg")
            catalog = {"schema_version": 1, "sets": [published]}
            inputs = dict(raw=raw, catalog=catalog, origins=origins)
            with patch.object(a, "direct_records", return_value={("demo", "2"): {"orig": (20, "b"*64, other)}}):
                check(comments(scope, [select]), **inputs)
                for bad in (row.replace(hashlib.sha256(raw).hexdigest(), "0"*64),
                            row.replace(f" {len(raw)} ", " 1 "), row.replace(f" {len(raw)+10} ", " 1 "),
                            row.replace(other, "-"), row.replace("all/live", "trixie/live")):
                    reject(comments([*scope[:2], bad], [select]), **inputs)
                reject(comments(scope, [select]), **{**inputs, "catalog": {**catalog, "sets": []}})
                reject(comments(scope, [select]), **{**inputs, "origins": origins[:1]})
                reject(comments(scope, [select]), **{**inputs, "raw": raw.replace(b"demo.tar", b"diff.tar")})
                reject(comments(scope, [select]), **{**inputs, "raw": raw.replace(other.encode(), tag.encode())})
                with patch.object(a, "direct_records", return_value={("demo", "2"): {"orig": (19, "b"*64, other)}}):
                    reject(comments(scope, [select]), **inputs)
                with patch.dict(os.environ, {"SNAPSHOT": "20250810T000000Z"}):
                    reject(comments(scope, [select]), **inputs)
                    snapshot = row.replace("all/live", "all/20250810T000000Z")
                    sources = a.debian_sources("", "20250810T000000Z", "/runner/debian-archive-keyring.gpg")
                    check(comments([*scope[:2], snapshot], [select]), **{**inputs, "origins": sources})
            with patch.dict(os.environ, {"DEBIAN_APPROVAL": ""}):
                reject([])
                self.assertEqual(list(read.side_effect), [])

    def test_owner_reconciliation_rejects_an_uncataloged_donor_before_staging(self):
        tag = a.source_set_tag({("demo", "1")})
        donor = a.source_set_tag({("demo", "2")})
        raw = (f"demo\t1\tdemo.dsc\t10\t{'b' * 64}\t{tag}\n"
               f"demo\t1\tdemo.tar.gz\t20\t{'a' * 64}\t{donor}\n").encode()
        with (tempfile.TemporaryDirectory() as tmp, patch.object(a, "read", return_value=raw),
              patch.object(a, "discovery_catalog_pairs", return_value=set()),
              patch.object(a, "apt_environment") as apt,
              patch.object(Path, "read_text", return_value='{"schema_version":1,"sets":[]}')):
            with self.assertRaisesRegex(ValueError, "Unknown published source locator"):
                a.reconcile_public_ubuntu(Path(tmp) / "new", f"{tag}@{hashlib.sha256(raw).hexdigest()}")
            apt.assert_not_called()

    def test_existing_public_ubuntu_release_requires_exact_owner_reconciliation(self):
        tag = a.source_set_tag({("demo", "1")})
        raw = (f"demo\t1\tdemo.dsc\t10\t{'b' * 64}\t{tag}\n"
               f"demo\t1\tdemo.tar.gz\t20\t{'a' * 64}\t{tag}\n").encode()
        plan = dict(distribution="ubuntu", scope="installed-source-files", release_tag=tag,
                    manifest=f"manifests/{tag}.tsv", manifest_sha256=hashlib.sha256(raw).hexdigest(),
                    state="published", origins=[])
        public = dict(id=123, tag_name=tag, draft=False, assets=[{"name": "source-files.tsv"}])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "plan.json").write_text(json.dumps(plan))
            (root / "source-files.tsv").write_bytes(raw)
            with (patch.object(a, "releases", return_value=public), patch.object(a, "command") as command,
                  patch.object(a, "recover_manifest") as resume, patch.object(a, "release_assets") as release,
                  patch.object(a, "discovery_catalog_pairs", return_value=set()),
                  patch.object(a, "recheck_incident", return_value=({}, 7))):
                for actor, incident in (("367443821", "123"), ("16572400", "")):
                    env = dict(GITHUB_REPOSITORY=a.REPO, GITHUB_REF="refs/heads/main",
                               GITHUB_EVENT_NAME="workflow_dispatch", GITHUB_RUN_ATTEMPT="1",
                               GITHUB_ACTOR_ID=actor, PUBLICATION_RUN=incident,
                               DISCOVERY_REVISION="a" * 40, DISCOVERED='[["demo","1"]]')
                    with patch.dict(os.environ, env, clear=True), self.assertRaisesRegex(
                            ValueError, "requires owner reconciliation"):
                        a.publish(root)
                command.assert_not_called()
                resume.assert_not_called()
                release.assert_not_called()

    def test_ubuntu_draft_reuses_original_verified_locators(self):
        wanted = ("demo", "1")
        tag = a.source_set_tag({wanted})
        other = a.source_set_tag({("demo", "2")})
        digest = "a" * 64
        raw = (f"demo\t1\tdemo.dsc\t10\t{'b' * 64}\t{tag}\n"
               f"demo\t1\tdemo.tar.gz\t20\t{digest}\t{tag}\n").encode()
        prepared = a.parse_file_manifest(raw.replace(tag.encode(), other.encode()))
        asset = dict(id=19, name="source-files.tsv", size=len(raw), state="uploaded",
                     digest="sha256:" + hashlib.sha256(raw).hexdigest())
        draft = dict(id=123, tag_name=tag, draft=True, assets=[asset])
        catalog = {"schema_version": 1, "sets": []}
        with patch.object(a, "command", return_value=raw.decode()) as read:
            previous, records = a.recover_manifest(tag, prepared, catalog, draft, distribution="ubuntu")
            self.assertEqual(previous, raw)
            self.assertEqual(records[wanted]["demo.tar.gz"], (20, digest, tag))
            self.assertNotIn("--method", read.call_args.args)
            prepared[wanted]["demo.tar.gz"] = (20, "d" * 64, other)
            with self.assertRaisesRegex(ValueError, "Published source file differs"):
                a.recover_manifest(tag, prepared, catalog, draft, distribution="ubuntu")

    @patch.object(a, "verify_debian_approval")
    def test_resume_debian_after_reuse_map_changes(self, approval):
        class Response(io.BytesIO):
            def geturl(self):
                return "https://example.test/asset"

        def digest(data):
            return hashlib.sha256(data).hexdigest()

        original = b"shared original"
        h = digest(original)
        files = {}
        releases = {}
        tags = {v: a.source_set_tag({("demo", v)}, distribution="debian") for v in ("1", "2")}

        def prepare(version, locator):
            tag = tags[version]
            dsc = (f"Source: demo\nVersion: {version}\nChecksums-Sha256:\n"
                   f" {h} {len(original)} demo.orig.tar.gz\n").encode()
            raw = (f"demo\t{version}\tdemo.dsc\t{len(dsc)}\t{digest(dsc)}\t{tag}\n"
                   f"demo\t{version}\tdemo.orig.tar.gz\t{len(original)}\t{h}\t{locator}\n").encode()
            out = root / f"prepared-{version}-{locator}"
            out.mkdir()
            (out / "source-files.tsv").write_bytes(raw)
            (out / f"sha256-{digest(dsc)}").write_bytes(dsc)
            if locator == tag:
                (out / f"sha256-{h}").write_bytes(original)
            plan = {"distribution": "debian", "profile": "trixie-main", "state": "published",
                    "scope": "installed-source-files", "release_tag": tag, "origins": [],
                    "manifest": f"manifests/{tag}.tsv", "manifest_sha256": digest(raw)}
            (out / "plan.json").write_text(json.dumps(plan))
            return out

        def public(out, tag):
            assets = []
            for item in out.iterdir():
                if item.name != "plan.json":
                    data = files[f"{a.RELEASES}/{tag}/{item.name}"] = item.read_bytes()
                    assets.append({"name": item.name, "size": len(data), "state": "uploaded",
                                   "digest": "sha256:" + digest(data)})
            releases[tag] = {"id": len(releases) + 1, "draft": False, "tag_name": tag, "assets": assets}

        def fetch(req, **kwargs):
            self.assertIsNone(req.get_header("Authorization"))
            return Response(files[req.full_url])

        cwd = Path.cwd()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "manifests").mkdir()
            (root / "catalog.json").write_text('{"schema_version":1,"sets":[]}')
            env = {"GITHUB_REPOSITORY": a.REPO, "GITHUB_REF": "refs/heads/main",
                   "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_ACTOR_ID": "16572400"}
            try:
                os.chdir(root)
                with patch.dict(os.environ, env), patch.object(a, "releases", side_effect=releases.get), \
                     patch.object(a, "urlopen", side_effect=fetch), patch.object(a, "command") as cmd:
                    first = prepare("1", tags["1"])
                    public(first, tags["1"])
                    url = f"{a.RELEASES}/{tags['1']}/sha256-{h}"
                    files[url] = b"bad"
                    with self.assertRaisesRegex(ValueError, "Download mismatch"):
                        a.publish(first, distribution="debian")
                    cmd.assert_not_called()
                    files[url] = original
                    second = prepare("2", tags["2"])
                    public(second, tags["2"])
                    a.publish(second, distribution="debian")
                    cmd.reset_mock()
                    retry = prepare("1", tags["2"])
                    self.assertFalse((retry / f"sha256-{h}").exists())
                    raw = (first / "source-files.tsv").read_bytes()
                    manifest = f"{a.RELEASES}/{tags['1']}/source-files.tsv"
                    local = root / "local"
                    a.retrieve_debian(("demo", "1"), local, prepared=retry)
                    self.assertEqual((local / "demo.orig.tar.gz").read_bytes(), original)
                    self.assertTrue((local / "demo.dsc").is_file())
                    # The partial draft has its manifest and descriptor but no original.
                    published = releases[tags["1"]]
                    draft = {**published, "draft": True,
                             "assets": [{**asset, "id": 123} for asset in published["assets"]
                                        if asset["name"] != f"sha256-{h}"]}
                    releases[tags["1"]] = draft
                    with patch.object(a, "release_assets") as release:
                        cmd.return_value = raw.decode() + "bad"
                        with self.assertRaisesRegex(ValueError, "Draft manifest differs"):
                            a.publish(retry, distribution="debian")
                        release.assert_not_called()
                        cmd.return_value = raw.decode()
                        # The new preparation points to a different locator. Its approval must
                        # not admit the recovered original, even with identical native files.
                        def approve_preparation(tag, *, raw, catalog, origins):
                            a.require(raw == (retry / "source-files.tsv").read_bytes(),
                                      "Unapproved recovered manifest")
                        approval.side_effect = approve_preparation
                        with self.assertRaisesRegex(ValueError, "Unapproved recovered manifest"):
                            a.publish(retry, distribution="debian")
                        release.assert_not_called()
                        self.assertFalse((retry / f"sha256-{h}").exists())
                        approval.side_effect = None
                        with patch.object(a, "download", wraps=a.download) as download:
                            a.publish(retry, distribution="debian")
                        self.assertEqual(download.call_args_list[0].args[0],
                                         f"{a.RELEASES}/{tags['2']}/sha256-{h}")
                        self.assertEqual((retry / f"sha256-{h}").read_bytes(), original)
                        self.assertEqual(release.call_args.args[2]["source-files.tsv"], (len(raw), digest(raw)))
                    # Restore the pre-admission catalog for the public retry.
                    catalog = json.loads((root / "catalog.json").read_text())
                    catalog["sets"].pop()
                    (root / "catalog.json").write_text(json.dumps(catalog))
                    (root / "manifests" / f"{tags['1']}.tsv").unlink()
                    (retry / f"sha256-{h}").unlink()
                    releases[tags["1"]] = published
                    cmd.reset_mock()
                    for changed in (raw.replace(b"demo\t1", b"demo\t3"), raw.replace(h.encode(), b"0" * 64),
                                    raw.replace(tags["1"].encode(), b"debian-trixie-files-000000000000")):
                        files[manifest] = changed
                        with self.assertRaises(ValueError):
                            a.publish(retry, distribution="debian")
                        cmd.assert_not_called()
                    files[manifest] = raw
                    a.publish(retry, distribution="debian")
                    approval.assert_called_with(tags["1"], raw=raw, catalog=ANY, origins=[])
                    self.assertFalse(any("POST" in c.args or "PATCH" in c.args for c in cmd.call_args_list))
                    self.assertEqual((root / "manifests" / f"{tags['1']}.tsv").read_bytes(), raw)
                    catalog = json.loads((root / "catalog.json").read_text())
                    self.assertEqual(catalog["sets"][-1]["manifest_sha256"], digest(raw))
                    self.assertEqual(a.catalog_pairs(distribution="debian"), {("demo", "1"), ("demo", "2")})
                    args = a.argparse.Namespace(package="demo", version="1", snapshot="", pocket="",
                                                component="", pairs_json="", dry_run=False,
                                                output=root / "noop", distribution="debian", keyring=None)
                    with patch.object(a, "public_asset"), patch.object(a, "apt_environment") as apt:
                        a.prepare(args)
                        apt.assert_not_called()
                    self.assertFalse(args.output.exists())
                    args.package = args.version = ""
                    args.pairs_json = '[["demo","1"],["demo","3"]]'
                    with patch.object(a, "public_asset"), self.assertRaisesRegex(ValueError, "original batch"):
                        a.prepare(args)
                    output = root / "retrieved"
                    other = f"{a.RELEASES}/{tags['2']}/source-files.tsv"
                    files.pop(other)
                    a.retrieve_debian(("demo", "1"), output)
                    self.assertEqual((output / "demo.orig.tar.gz").read_bytes(), original)
                    dsc_digest = raw.decode().splitlines()[0].split("\t")[4]
                    self.assertEqual((output / "demo.dsc").read_bytes(),
                                     (first / f"sha256-{dsc_digest}").read_bytes())
                    with self.assertRaises(ValueError):
                        a.retrieve_debian(("demo", "1"), output)
                    files[url] = b"corrupt"
                    with self.assertRaises(ValueError):
                        a.retrieve_debian(("demo", "1"), root / "invalid")
                    self.assertFalse((root / "invalid").exists())
                    files[manifest] = raw + b"\n"
                    with self.assertRaisesRegex(ValueError, "manifest mismatch"):
                        a.retrieve_debian(("demo", "1"), root / "invalid")
            finally:
                os.chdir(cwd)

    def test_only_manual_dispatch_can_discover_or_archive(self):
        source = (Path(__file__).resolve().parents[1] / ".github/workflows/archive-ubuntu.yml").read_text()
        self.assertNotIn("13,43", source)
        self.assertIn('cron: "17 3 * * 1"', source)
        self.assertIn("audit-catalog", source)
        self.assertIn("report-storage", source)
        discovery = source.split("id: discovery", 1)[1].split("  archive:", 1)[0]
        archive = source.split("\n  archive:\n", 1)[1].split("    runs-on:", 1)[0]
        for gate in (discovery, archive):
            self.assertIn("github.event_name == 'workflow_dispatch'", gate)
            self.assertNotIn("schedule", gate)
            self.assertNotIn("push", gate)
        self.assertIn("!inputs.dry_run", archive)
        self.assertIn('prepare --dry-run --package "$PACKAGE"', source.split("id: discovery", 1)[0])
        self.assertIn('if [[ -z "$PACKAGE" && -z "$VERSION" && -z "$RECONCILE_PUBLIC" ]]; then\n'
                      '                test -z "$SNAPSHOT"', source.split("id: discovery", 1)[0])
        self.assertIn('--output "$RUNNER_TEMP/ubuntu-source-set"', source.split("id: discovery", 1)[0])
        writer = source.split("name: Publish verified sources", 1)[1]
        self.assertIn("DISCOVERY_REVISION: ${{ needs.test.outputs.revision }}", writer)
        self.assertIn("DISCOVERED: ${{ needs.test.outputs.pairs }}", writer)
        self.assertIn("github.actor_id == '16572400'", archive)
        self.assertIn("github.actor_id == vars.SOURCE_RECOVERY_APP_ACTOR_ID", archive)
        app = archive.split("github.actor_id == vars.SOURCE_RECOVERY_APP_ACTOR_ID", 1)[1]
        self.assertIn("github.triggering_actor == github.actor && github.run_attempt == 1 && "
                      "inputs.publication_run != '' && needs.test.outputs.revision != '' &&",
                      " ".join(app.split()))
        self.assertIn("github.triggering_actor == github.actor && github.run_attempt == 1", app)
        self.assertIn("inputs.publication_run != '' && needs.test.outputs.revision != ''", app)
        self.assertIn("inputs.distribution == 'ubuntu'", archive)
        self.assertIn("inputs.debian_pairs_json == ''", archive)
        self.assertIn("inputs.reconcile_public == ''", archive)
        self.assertIn("inputs.reconcile_public == ''", discovery)
        self.assertIn('if: inputs.reconcile_public == \'\'',
                      source.split("name: Prepare missing sources", 1)[1].split("name: Publish", 1)[0])
        self.assertIn("PUBLICATION_RUN: ${{ inputs.publication_run }}",
                      source.split("name: Publish verified sources", 1)[1])

    def test_noop_does_not_download(self):
        args = a.argparse.Namespace(package="linux", version="7.0.0-48.48", snapshot="", pairs_json="",
                                    dry_run=False, output=Path("/not-created"), distribution="ubuntu", keyring=None)
        with patch.object(a, "catalog_pairs", return_value={("linux", "7.0.0-48.48")}), \
             patch.object(a, "get_source") as get:
            a.prepare(args)
            get.assert_not_called()

    def test_dry_run_does_not_download(self):
        args = a.argparse.Namespace(package="linux", version="7.0.0-48.48", snapshot="", pairs_json="",
                                    dry_run=True, output=Path("/not-created"), distribution="ubuntu", keyring=None)
        with patch.object(a, "catalog_pairs", return_value=set()), patch.object(a, "get_source") as get:
            a.prepare(args)
            get.assert_not_called()


if __name__ == "__main__":
    unittest.main()
