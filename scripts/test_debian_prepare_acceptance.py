"""Temporary real local preparation and publisher refusal; no release writes."""
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import archive_ubuntu as a


class DebianPrepareAcceptance(unittest.TestCase):
    def test_exact_debian_local_prepare(self):
        image = ("python:3.15.2-slim-trixie@sha256:"
                 "08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e")
        subprocess.run(["docker", "pull", "--platform", "linux/amd64", image],
                       check=True, timeout=180)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            keyring = root / "debian-archive-keyring.gpg"
            keyring.write_bytes(subprocess.check_output([
                "docker", "run", "--rm", "--network", "none", "--read-only",
                "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
                "--entrypoint", "/bin/cat", image, "/usr/share/keyrings/debian-archive-keyring.gpg"],
                timeout=30))
            out = root / "prepared"
            args = a.argparse.Namespace(package="debconf", version="1.5.91", snapshot="",
                                        pocket="trixie", component="main", pairs_json="",
                                        dry_run=False, output=out, distribution="debian", keyring=keyring)
            a.prepare(args)
            plan = json.loads((out / "plan.json").read_text())
            raw = (out / "source-files.tsv").read_bytes()
            self.assertEqual(plan["manifest_sha256"], hashlib.sha256(raw).hexdigest())
            self.assertEqual(plan["profile"], "trixie-main")
            self.assertEqual(plan["release_tag"], a.source_set_tag({("debconf", "1.5.91")},
                                                                   distribution="debian"))
            files = a.parse_file_manifest(raw, distribution="debian")[("debconf", "1.5.91")]
            self.assertEqual(len(files), 2)
            self.assertEqual(sum(size for size, _, _ in files.values()), 611999)
            for size, digest, tag in files.values():
                path = out / f"sha256-{digest}"
                self.assertEqual(tag, plan["release_tag"])
                self.assertEqual(path.stat().st_size, size)
                self.assertEqual(a.sha(path), digest)
            with patch.dict(a.os.environ, {"GITHUB_REPOSITORY": a.REPO, "GITHUB_REF": "refs/heads/main"}), patch.object(
                    a, "release_assets") as release:
                with self.assertRaises(ValueError):
                    a.publish(out)
                release.assert_not_called()
            print("DEBIAN_PREPARE_OK", plan["release_tag"], len(files), 611999, flush=True)
