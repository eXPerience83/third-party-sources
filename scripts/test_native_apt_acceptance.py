"""Temporary live acceptance of the actual candidate, not a recurring CI test."""
import hashlib
from pathlib import Path
import tempfile
import unittest

import archive_ubuntu as a


class NativeAcceptance(unittest.TestCase):
    def compare(self, tag, digest, snapshot, pocket, component, identities):
        raw = a.read(f"{a.RELEASES}/{tag}/SOURCE-SHA256SUMS")
        self.assertEqual(hashlib.sha256(raw).hexdigest(), digest)
        expected = {}
        for line in raw.decode().splitlines():
            checksum, name = line.split(maxsplit=1)
            expected[name.strip()] = checksum
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            scratch = root / "index"
            scratch.mkdir()
            env = a.apt_environment(scratch, snapshot, pocket, component)
            for package, version in identities:
                dest = root / f"{package}_{version}"
                size = a.get_source((package, version), dest, env, a.MAX_ARCHIVE)
                actual = {p.name: a.sha(p) for p in dest.iterdir()}
                wanted = {}
                # Legacy archives use different directory layouts; compare
                # unique native filenames, with closure already verified by APT.
                for name, checksum in expected.items():
                    basename = Path(name).name
                    if basename in actual:
                        self.assertNotIn(basename, wanted)
                        wanted[basename] = checksum
                self.assertEqual(actual, wanted)
                print("CANDIDATE_APT_MATCH", package, version, len(actual), size,
                      "snapshot" if snapshot else "live", flush=True)
            with self.assertRaises((ValueError, a.subprocess.CalledProcessError)):
                a.source_files((identities[0][0], "0.0-0"), env)
            print("CANDIDATE_APT_MISSING_REJECTED", flush=True)

    def test_live_batch(self):
        self.compare("ubuntu-0b958687c3e0",
                     "d1d52d64b1a7063a5a3a1b3a626cf09a12206491f5460a6851d4bb0e1234ea72",
                     "", "", "", (("expat", "2.7.4-1ubuntu0.5"), ("git-lfs", "3.7.1-1ubuntu0.1")))

    def test_explicit_historical_snapshot(self):
        self.compare("ubuntu-7fe494b8b3cf",
                     "60702dc81c2f42d42c227e0cec144f0459538b4e8e2c6a61558c4d1dd7b11530",
                     "20261127T120000Z", "resolute-updates", "main",
                     (("perl", "5.40.1-7ubuntu0.4"),))


if __name__ == "__main__":
    unittest.main()
