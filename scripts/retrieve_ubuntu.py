"""Recover a single Ubuntu identity from verified direct release assets."""
import argparse
import json
from pathlib import Path
import tempfile

from archive_ubuntu import (RELEASES, direct_records, download, local_manifest, pair,
                            parse_file_manifest, published_entries, require, verify_dsc)


def retrieve(wanted, output):
    catalog = json.loads(Path("catalog.json").read_text())
    matches = []
    for entry in published_entries(catalog):
        if entry["scope"] != "installed-source-files":
            continue
        records = parse_file_manifest(local_manifest(entry))
        if wanted in records:
            matches.append(entry)
    require(len(matches) == 1, "Expected exactly one published direct Ubuntu identity")
    files = direct_records(matches[0])[wanted]
    require(not output.exists() and not output.is_symlink(), "Output directory already exists")
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        dest = Path(tmp) / "verified"
        dest.mkdir()
        for name, (size, digest, release) in files.items():
            download(f"{RELEASES}/{release}/sha256-{digest}", dest / name, size, digest)
        dsc = next(name for name in files if name.endswith(".dsc"))
        verify_dsc(wanted, {name: data[:2] for name, data in files.items()}, dest / dsc)
        require(not output.exists() and not output.is_symlink(), "Output directory appeared")
        dest.rename(output)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("package")
    parser.add_argument("version")
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    retrieve(pair(args.package, args.version), args.output)
