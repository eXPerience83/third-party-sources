"""Temporary read-only acceptance of the existing public release transport."""
import json
from pathlib import Path
import tempfile
import unittest

import archive_ubuntu as a


class PublicTransportAcceptance(unittest.TestCase):
    def test_existing_public_release_without_credentials(self):
        manifest = json.loads(Path("manifests/python-build-standalone-20261026.json").read_text())
        asset = manifest["build_recipe_archive"]
        url = f"{a.RELEASES}/{manifest['release_tag']}/{asset['name']}"
        a.public_asset(url)
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / asset["name"]
            a.download(url, dest, asset["size"], asset["sha256"])
            self.assertEqual(dest.stat().st_size, asset["size"])
            self.assertEqual(a.sha(dest), asset["sha256"])
        print(f"Public transport verified: {asset['name']}, {asset['size']} bytes, SHA-256 {asset['sha256']}")
