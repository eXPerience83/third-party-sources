"""One-off evidence probe. This branch is not intended for merge."""
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import tarfile
import tempfile
import unittest

import archive_ubuntu as archive

# Already published, checksum-verified source sets; do not fetch the initial bulk set.
SETS = (
    ("ubuntu-0b958687c3e0", 9267200, "8a541ccf4a4fbf3c0150e8bccd7dcec78ea31a96f8c9a9502cc865e0f98f7bd4",
     {"expat_2.7.4-1ubuntu0.5", "git-lfs_3.7.1-1ubuntu0.1"}),
    ("ubuntu-9587887de879", 1873920, "3eb388b775682bb699b46cc0f9338777192d8542fa9939b9a1bc6488a9be774c",
     {"libzstd_1.5.7+dfsg-3ubuntu0.1"}),
)
MAX_TEXT = 128 * 1024
MAX_INNER = 16 * 1024 * 1024
PACKAGING = {"debian/copyright", "debian/control", "debian/rules"}


def evidence(package, member, payload):
    if len(payload) > MAX_TEXT:
        raise ValueError("Oversized evidence")
    print("SOURCE_REVIEW " + json.dumps({
        "package": package, "path": member,
        "sha256": hashlib.sha256(payload).hexdigest(),
        "text": payload.decode("utf-8"),
    }, ensure_ascii=True))


class ExactSourceReview(unittest.TestCase):
    def test_exact_packaging_metadata(self):
        with tempfile.TemporaryDirectory() as tmp:
            for tag, size, digest, packages in SETS:
                name = "ubuntu-sources-" + tag.removeprefix("ubuntu-") + ".tar"
                dest = Path(tmp) / name
                archive.download(f"{archive.RELEASES}/{tag}/{name}", dest, size, digest)
                seen = set()
                with tarfile.open(dest, mode="r:") as outer:
                    for m in outer:
                        path = PurePosixPath(m.name)
                        if (len(path.parts) != 2 or path.parts[0] not in packages
                                or not m.isfile()):
                            continue
                        package = path.parts[0]
                        if path.name.endswith(".dsc"):
                            evidence(package, path.name, outer.extractfile(m).read(MAX_TEXT + 1))
                        if ".debian.tar." not in path.name:
                            continue
                        self.assertLessEqual(m.size, MAX_INNER)
                        with tarfile.open(fileobj=io.BytesIO(outer.extractfile(m).read()), mode="r:*") as inner:
                            for record in inner:
                                relative = str(PurePosixPath(record.name))
                                if relative in PACKAGING and record.isfile():
                                    self.assertLessEqual(record.size, MAX_TEXT)
                                    evidence(package, relative, inner.extractfile(record).read(MAX_TEXT + 1))
                                    seen.add((package, relative))
                self.assertEqual(seen, {(p, f) for p in packages for f in PACKAGING})


if __name__ == "__main__":
    unittest.main()
