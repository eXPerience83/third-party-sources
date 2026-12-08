#!/usr/bin/env python3
"""Read-only conversion estimate for an independently verified historical Ubuntu tar."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import tarfile

from archive_ubuntu import (
    HASH, MAX_ARCHIVE, MAX_METADATA, MAX_PAIRS, SAFE_FILE, catalog_pairs,
    checksums, dsc_control, pair, parse_pairs, require, sha,
)


def metadata(path):
    require(path.is_file() and not path.is_symlink(), "Missing or unsafe metadata")
    with path.open("rb") as stream:
        raw = stream.read(MAX_METADATA + 1)
    require(len(raw) <= MAX_METADATA, "Metadata exceeds size limit")
    return raw


def sum_records(raw):
    result = {}
    for line in raw.decode().splitlines():
        digest, sep, name = line.partition("  ")
        require(sep and HASH.fullmatch(digest) and name and name not in result,
                "Invalid or duplicate checksum record")
        result[name] = digest
    require(result, "Empty checksum manifest")
    return result


def estimate(entry, directory, checksum_digest, reusable):
    """No extraction, no writes. The caller supplies an independent historical pin."""
    tag = entry["release_tag"]
    require(entry["distribution"] == "ubuntu" and entry["scope"] == "installed-source-pairs"
            and entry["state"] == "published" and entry.get("public_download_verified_on")
            and re.fullmatch(r"ubuntu-[0-9a-f]{12}", tag), "Not a published Ubuntu legacy set")
    archive_name = entry["archive"]
    require(archive_name == f"ubuntu-sources-{tag[7:]}.tar", "Invalid legacy archive name")
    sums_raw = metadata(directory / "SHA256SUMS")
    require(HASH.fullmatch(checksum_digest) and hashlib.sha256(sums_raw).hexdigest() == checksum_digest,
            "Historical checksum manifest pin differs")
    sums = sum_records(sums_raw)
    require(set(sums) == {archive_name, "source-pairs.tsv", "SOURCE-SHA256SUMS"},
            "Unexpected legacy release assets")
    raw_pairs = metadata(directory / "source-pairs.tsv")
    raw_files = metadata(directory / "SOURCE-SHA256SUMS")
    require(hashlib.sha256(raw_pairs).hexdigest() == sums["source-pairs.tsv"] == entry["manifest_sha256"]
            and hashlib.sha256(raw_files).hexdigest() == sums["SOURCE-SHA256SUMS"],
            "Legacy metadata hash mismatch")
    identities = parse_pairs(raw_pairs)
    file_sums = sum_records(raw_files)
    require(len(file_sums) <= 8192, "Too many legacy source files")
    archive = directory / archive_name
    require(archive.is_file() and not archive.is_symlink()
            and 0 < archive.stat().st_size <= MAX_ARCHIVE and sha(archive) == sums[archive_name],
            "Legacy archive hash or size mismatch")

    groups = {}
    descriptors = {}
    seen = set()
    total = 0
    with tarfile.open(archive, "r:") as source:
        for member in source:
            folder, sep, name = member.name.partition("/")
            require(sep and SAFE_FILE.fullmatch(folder) and SAFE_FILE.fullmatch(name)
                    and member.type in (tarfile.REGTYPE, tarfile.AREGTYPE) and not member.issparse()
                    and member.name in file_sums and member.name not in seen,
                    "Unexpected, unsafe or duplicate tar member")
            total += member.size
            require(0 < member.size <= MAX_ARCHIVE and total <= MAX_ARCHIVE,
                    "Legacy payload exceeds size limit")
            with source.extractfile(member) as stream:
                if name.endswith(".dsc"):
                    require(member.size <= MAX_METADATA and folder not in descriptors,
                            "Invalid legacy descriptor count or size")
                    data = stream.read(MAX_METADATA + 1)
                    require(len(data) == member.size, "Truncated descriptor")
                    digest = hashlib.sha256(data).hexdigest()
                    descriptors[folder] = (name, dsc_control(data))
                else:
                    digest = hashlib.file_digest(stream, "sha256").hexdigest()
            require(digest == file_sums[member.name], "Legacy member checksum mismatch")
            groups.setdefault(folder, {})[name] = (member.size, digest)
            seen.add(member.name)
    require(seen == set(file_sums) and set(groups) == set(descriptors),
            "Missing legacy member or descriptor")

    records = {}
    for folder, files in groups.items():
        name, fields = descriptors[folder]
        identity = pair(fields["Source"], fields["Version"])
        require(folder == f"{identity[0]}_{identity[1].replace(':', '_')}"
                and identity not in records and identity in identities, "Wrong legacy source identity")
        require(checksums(fields["Checksums-Sha256"]) ==
                {n: v for n, v in files.items() if n != name}, "Legacy .dsc component hashes differ")
        records[identity] = files
    require(set(records) == identities, "Legacy source identities differ from catalog")

    unique = {}
    reused = {}
    for files in records.values():
        for size, digest in files.values():
            require(unique.setdefault(digest, size) == size, "Conflicting source file size")
            if digest in reusable:
                known_size, release = reusable[digest]
                require(known_size == size, "Conflicting reusable source size")
                reused[digest] = release
    new_bytes = sum(size for digest, size in unique.items() if digest not in reused)
    return {
        "mode": "estimate-only",
        "legacy_tag": tag,
        "source_identities": len(records),
        "native_files": len(seen),
        "distinct_files": len(unique),
        "native_payload_bytes": total,
        "within_legacy_duplicate_bytes": total - sum(unique.values()),
        "reusable_public_asset_bytes": sum(unique[digest] for digest in reused),
        "planned_new_asset_bytes": new_bytes,
        "legacy_archive_bytes_retained": archive.stat().st_size,
        "minimum_batches": (len(records) + MAX_PAIRS - 1) // MAX_PAIRS,
        "identities": [
            {"package": n, "version": v, "files": [
                {"name": name, "size": size, "sha256": digest, "reuse_release": reused.get(digest)}
                for name, (size, digest) in sorted(files.items())]}
            for (n, v), files in sorted(records.items())
        ],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tag")
    parser.add_argument("directory", type=Path)
    parser.add_argument("--checksum-manifest-sha256", required=True,
                        help="Independent previously recorded SHA-256 of SHA256SUMS")
    args = parser.parse_args()
    catalog = json.loads(Path("catalog.json").read_text())
    matches = [entry for entry in catalog["sets"] if entry["release_tag"] == args.tag]
    require(len(matches) == 1, "Unknown or ambiguous legacy catalog entry")
    reusable = {}
    catalog_pairs(catalog, reusable=reusable)
    print(json.dumps(estimate(matches[0], args.directory, args.checksum_manifest_sha256, reusable),
                     indent=2))


if __name__ == "__main__":
    main()
