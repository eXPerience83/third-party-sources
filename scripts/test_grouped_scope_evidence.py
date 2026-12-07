"""One-off read-only evidence collection. Do not merge this branch."""
import base64
import hashlib
import json
import subprocess
import unittest

import archive_ubuntu as archive

IMAGES = (
    "ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd",
    "ghcr.io/experience83/remote-dev-base@sha256:dbdbfe8b26d3515629061a4f472fe9bb343e1db7fd8217d05bb18170ad0a42f5",
)
MANIFESTS = {
    "ubuntu-2406eb4b31c6": "70ca2645676bbfba5f91520a6625cea53e2ab5751b3aa1b55d1f7953bfeb90de",
    "ubuntu-7fe494b8b3cf": "60702dc81c2f42d42c227e0cec144f0459538b4e8e2c6a61558c4d1dd7b11530",
    "ubuntu-eb3d7eead939": "8e156f89a920f98d908d5327b55bc2afa82f84797a57248d805e2a52dce86e5c",
    "ubuntu-9587887de879": "cd425fe2cc7b5a22a59fb46f63189c4342987020ab689c812e4a3156fd991b5e",
    "ubuntu-0b958687c3e0": "d1d52d64b1a7063a5a3a1b3a626cf09a12206491f5460a6851d4bb0e1234ea72",
}
# Shortlist for evidence, not an exemption list or classifier.
CANDIDATES = set("""brotli bzip2 curl expat jansson jemalloc jq libcbor libedit
libevent libffi libfido2 libfontenc libice libmd libonig libpciaccess libpng1.6
libsm libssh2 libuv1 libx11 libxau libxcb libxcomposite libxdmcp libxext
libxfixes libxi libxrandr libxrender libxres libxshmfence libzstd lz4
netcat-openbsd nghttp2 openssh pcre2 pixman pkgconf sqlite3 tini tmux xxhash zlib""".split())
DOCKER = ["docker", "run", "--rm", "--network", "none", "--read-only",
          "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true"]
QUERY = r"${db:Status-Status}\t${source:Package}\t${source:Version}\t${Package}\t${Architecture}\t${Built-Using}\t${Static-Built-Using}\n"
NOTICE_SCRIPT = r"""
set -euo pipefail
for package in "$@"; do
  notice="/usr/share/doc/$package/copyright"
  printf '%s\t' "$package"
  if [[ -f "$notice" && -r "$notice" && "$(stat -Lc '%s' "$notice")" -le 131072 ]]; then
    base64 -w0 -- "$notice"
  fi
  printf '\n'
done
"""


class GroupedEvidence(unittest.TestCase):
    def test_existing_archive_duplicates(self):
        seen = {}
        for tag, digest in MANIFESTS.items():
            raw = archive.read(f"{archive.RELEASES}/{tag}/SOURCE-SHA256SUMS")
            self.assertEqual(hashlib.sha256(raw).hexdigest(), digest)
            for line in raw.decode("utf-8").splitlines():
                h, path = line.split(maxsplit=1)
                self.assertRegex(h, r"^[0-9a-f]{64}$")
                seen.setdefault(h, []).append([tag, path.strip()])
        for h, entries in sorted(seen.items()):
            if len(entries) > 1:
                print("DUPLICATE " + json.dumps({"sha256": h, "files": entries}))
        print("DEDUPE_TOTAL " + json.dumps({
            "files": sum(len(x) for x in seen.values()),
            "unique_hashes": len(seen),
            "repeated_file_occurrences": sum(len(x)-1 for x in seen.values()),
        }))

    def test_grouped_installed_notices(self):
        for image in IMAGES:
            subprocess.run(["docker", "pull", "--platform", "linux/amd64", image],
                           check=True, timeout=360)
            rows = subprocess.check_output(
                [*DOCKER, "--entrypoint", "/usr/bin/dpkg-query", image, "-W", "-f=" + QUERY],
                text=True, timeout=60)
            packages = []
            for line in rows.splitlines():
                state, source, version, binary, arch, built, static = line.split("\t")
                if state == "installed":
                    packages.append((source, version, binary, arch, bool(built or static)))
            selected = sorted({binary for source, _, binary, _, _ in packages
                               if source in CANDIDATES})
            for name in selected:
                self.assertRegex(name, r"^[a-z0-9][a-z0-9+.-]*$")
            notices = subprocess.check_output(
                [*DOCKER, "--entrypoint", "/bin/bash", image, "-c", NOTICE_SCRIPT, "evidence", *selected],
                text=True, timeout=60)
            texts = dict(line.split("\t", 1) for line in notices.splitlines())
            print("PACKAGE_TOTAL " + json.dumps({
                "image": image, "binary_count": len(packages),
                "source_count": len({(s, v) for s, v, *_ in packages}),
            }))
            for source, version, binary, arch, static in packages:
                if source not in CANDIDATES:
                    continue
                raw = base64.b64decode(texts[binary], validate=True)
                content = raw.decode("utf-8", errors="replace")
                fields = [line for line in content.splitlines()
                          if line.startswith(("Format:", "Files:", "License:"))]
                print("NOTICE_EVIDENCE " + json.dumps({
                    "image": image, "source": source, "version": version,
                    "binary": binary, "arch": arch, "built_using": static,
                    "notice_sha256": hashlib.sha256(raw).hexdigest() if raw else None,
                    "license_fields": fields,
                }, ensure_ascii=True))
            seen = set()
            for binary, encoded in sorted(texts.items()):
                raw = base64.b64decode(encoded, validate=True)
                digest = hashlib.sha256(raw).hexdigest()
                if raw and digest not in seen:
                    seen.add(digest)
                    print("NOTICE_TEXT " + json.dumps({
                        "image": image, "binary": binary, "sha256": digest,
                        "text": raw.decode("utf-8", errors="replace"),
                    }, ensure_ascii=True))


if __name__ == "__main__":
    unittest.main()
