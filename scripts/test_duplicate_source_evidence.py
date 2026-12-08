"""Temporary metadata-only measurement of known cross-version duplicates."""
from pathlib import Path
import tempfile
import unittest

import archive_ubuntu as a


class DuplicateEvidence(unittest.TestCase):
    def test_measure(self):
        # Hashes independently matched between existing release manifests in
        # run 47937036509. Compare with authenticated native source records.
        duplicates = {
            "libzstd_1.5.7+dfsg.orig.tar.xz": "0c092ef267edce57ba7f3f2645c861f72eaf5e76273c6c3632869423464b90a5",
            "git-lfs_3.7.1.orig.tar.gz": "0e83566a9e2477e03627e7fd6bf81f01fadbf93dcaf6abd2686fca90f6bac7dd",
            "perl_5.40.1.orig-regen-configure.tar.xz": "4ea023d08101443f6ed9dc3bdd9bb5f5e08087678dc9e443d195df22da36209a",
            "expat_2.7.4.orig.tar.gz": "5b356795b889d3e5b379433ece069b8781bf0727f6959ad3bbc9da0c22164f59",
            "openssl_3.5.5.orig.tar.gz": "b28c91532a8b65a1f983b4c28b7488174e4a01008e29ce8e69bd789f28bc2a89",
            "linux_7.0.0.orig.tar.gz": "c6343795c8c7e4feff55f5b309365c8e0eaf49cd6abcb412e32315313f149536",
            "perl_5.40.1.orig.tar.xz": "dfa20c2eef2b4af133525610bbb65dd13777ecf998c9c5b1ccf0d308e732ee3f",
            "openssl_3.5.5.orig.tar.gz.asc": "eaef5b1054b84b8d1e6c61c9fc8867828be5ce686d0221580faf8bdc16489da9",
        }
        seen = {}
        for snapshot, pocket, component, identities in (
            ("", "", "", (("linux", "7.0.0-48.48"), ("libzstd", "1.5.7+dfsg-3ubuntu0.1"),
                          ("expat", "2.7.4-1ubuntu0.5"), ("git-lfs", "3.7.1-1ubuntu0.1"))),
            ("20261127T120000Z", "resolute-updates", "main",
             (("perl", "5.40.1-7ubuntu0.4"), ("openssl", "3.5.5-1ubuntu3.7"))),
        ):
            with tempfile.TemporaryDirectory() as tmp:
                env = a.apt_environment(Path(tmp), snapshot, pocket, component)
                for wanted in identities:
                    try:
                        files = a.source_files(wanted, env)
                    except (ValueError, a.subprocess.CalledProcessError) as exc:
                        print("SOURCE_METADATA_UNAVAILABLE", wanted, str(exc), flush=True)
                        continue
                    total = sum(size for size, digest in files.values())
                    reused = 0
                    for name, (size, digest) in files.items():
                        if duplicates.get(name) == digest:
                            seen[name] = size
                            reused += size
                            print("DUPLICATE_BYTES", name, size, digest, flush=True)
                    print("SET_BYTES", *wanted, total, reused, flush=True)
        print("MEASURED_DUPLICATES", len(seen), sum(seen.values()), flush=True)
        # No source payload is downloaded or published. Partial evidence is valid
        # if a live exact revision is no longer available.
        self.assertTrue(seen)


if __name__ == "__main__":
    unittest.main()
