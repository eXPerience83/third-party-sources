"""Temporary read-only official Ubuntu source retrieval comparison."""
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

import archive_ubuntu as archive


class NativeAptEvidence(unittest.TestCase):
    def test_exact_official_sources(self):
        tag = "ubuntu-0b958687c3e0"
        raw = archive.read(f"{archive.RELEASES}/{tag}/SOURCE-SHA256SUMS")
        self.assertEqual(hashlib.sha256(raw).hexdigest(),
                         "d1d52d64b1a7063a5a3a1b3a626cf09a12206491f5460a6851d4bb0e1234ea72")
        expected = {}
        for line in raw.decode().splitlines():
            digest, name = line.split(maxsplit=1)
            expected[name.strip()] = digest
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ("lists", "archives", "sources", "empty-config"):
                (root / name).mkdir()
            (root / "status").touch()
            source_list = root / "sources.list"
            source_list.write_text(
                "deb-src [signed-by=/usr/share/keyrings/ubuntu-archive-keyring.gpg] "
                "https://archive.ubuntu.com/ubuntu resolute-updates main universe\n"
                "deb-src [signed-by=/usr/share/keyrings/ubuntu-archive-keyring.gpg] "
                "https://security.ubuntu.com/ubuntu resolute-security main universe\n"
                "deb-src [signed-by=/usr/share/keyrings/ubuntu-archive-keyring.gpg] "
                "https://archive.ubuntu.com/ubuntu resolute main universe\n"
            )
            config = root / "apt.conf"
            config.write_text(
                f'Dir::Etc::parts "{root / "empty-config"}";\n'
                'Dir::Etc::main "/dev/null";\n'
                f'Dir::Etc::sourcelist "{source_list}";\n'
                f'Dir::Etc::sourceparts "{root / "empty-config"}";\n'
                f'Dir::State::lists "{root / "lists"}";\n'
                f'Dir::State::status "{root / "status"}";\n'
                f'Dir::Cache::archives "{root / "archives"}";\n'
                'Dir::Cache::pkgcache "";\nDir::Cache::srcpkgcache "";\n'
                'APT::Update::Error-Mode "any";\n'
                'Acquire::Retries "1";\n'
                'Acquire::https::Timeout "45";\n'
            )
            env = dict(os.environ, APT_CONFIG=str(config), LC_ALL="C")
            subprocess.run(["apt-get", "--version"], env=env, check=True, timeout=30)
            subprocess.run(["apt-get", "update"], env=env, check=True, timeout=180)
            dest = root / "sources"
            for package, version in (("expat", "2.7.4-1ubuntu0.5"),
                                     ("git-lfs", "3.7.1-1ubuntu0.1")):
                out = dest / f"{package}_{version}"
                out.mkdir()
                subprocess.run(["apt-get", "source", "--download-only", "--only-source",
                                f"{package}={version}"], cwd=out, env=env,
                               check=True, timeout=120)
                actual = {f"{out.name}/{p.name}": archive.sha(p) for p in out.iterdir()
                          if p.is_file()}
                wanted = {name: digest for name, digest in expected.items()
                          if name.startswith(out.name + "/")}
                self.assertTrue(wanted)
                self.assertEqual(actual, wanted)
                print("NATIVE_APT_MATCH", package, version, len(actual),
                      sum(p.stat().st_size for p in out.iterdir()), flush=True)
            missing = subprocess.run(
                ["apt-get", "source", "--download-only", "--only-source", "expat=0.0-0"],
                cwd=dest, env=env, timeout=60, capture_output=True, text=True)
            self.assertNotEqual(missing.returncode, 0)
            print("NATIVE_APT_MISSING_VERSION_REJECTED", missing.returncode, flush=True)


if __name__ == "__main__":
    unittest.main()
