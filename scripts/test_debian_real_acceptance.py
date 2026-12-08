"""One-off Debian source profile acceptance against the shared pinned base."""
import hashlib
from pathlib import Path
import subprocess
import tempfile
import unittest

import archive_ubuntu as a


IMAGE = ("python:3.15.2-slim-trixie@sha256:"
         "08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e")
RUN = ["docker", "run", "--rm", "--network", "none", "--read-only",
       "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true"]


class RealDebianAcceptance(unittest.TestCase):
    def test_signed_debian_native_sources_and_base_notices(self):
        subprocess.run(["docker", "pull", "--platform", "linux/amd64", IMAGE],
                       check=True, timeout=180)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            keyring = root / "debian-archive-keyring.gpg"
            keyring.write_bytes(subprocess.check_output([
                *RUN, "--entrypoint", "/bin/cat", IMAGE,
                "/usr/share/keyrings/debian-archive-keyring.gpg"], timeout=30))
            live = root / "live"
            live.mkdir()
            env = a.apt_environment(live, "", "", "main", distribution="debian",
                                    keyring=keyring)
            rows = subprocess.check_output([
                *RUN, "--entrypoint", "/usr/bin/dpkg-query", IMAGE, "-W",
                "-f=${binary:Package}\t${source:Package}\t${source:Version}\t${Architecture}\t${Built-Using}\t${Static-Built-Using}\n",
                "debconf", "libmd0", "zlib1g"], text=True, timeout=30)
            for i, row in enumerate(rows.splitlines()):
                binary, name, version, arch, built, static = row.split("\t")
                self.assertIn(name, {"debconf", "libmd", "zlib"})
                raw = subprocess.check_output([
                    *RUN, "--entrypoint", "/bin/cat", IMAGE,
                    f"/usr/share/doc/{binary.split(':')[0]}/copyright"], timeout=30)
                files = a.get_source((name, version), root / f"native-{i}", env,
                                     a.MAX_ARCHIVE, distribution="debian")
                print("DEBIAN_BASE_EVIDENCE", binary, name, version, arch,
                      "built", built or "none", "static", static or "none",
                      "notice_sha256", hashlib.sha256(raw).hexdigest(),
                      "verified_files", len(files), "bytes", sum(s for s, _ in files.values()),
                      flush=True)
            self.assertEqual(len(rows.splitlines()), 3)
            with self.assertRaisesRegex(ValueError, "Exact source not found"):
                a.source_files(("debconf", "0.0.0"), env, distribution="debian")
            snapshot = root / "snapshot"
            snapshot.mkdir()
            snap_env = a.apt_environment(snapshot, "20261204T080500Z", "trixie-security", "main",
                                         distribution="debian", keyring=keyring)
            security = a.source_files(("openssl", "3.5.10-1~deb13u1"), snap_env, distribution="debian")
            print("DEBIAN_SECURITY_SNAPSHOT", "openssl", "3.5.10-1~deb13u1",
                  len(security), sum(s for s, _ in security.values()), flush=True)
