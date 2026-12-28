#!/usr/bin/env python3
"""Read-only conversion estimate for an independently verified historical Ubuntu tar."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import tarfile
import tempfile

from archive_ubuntu import (
    HASH, MAX_ARCHIVE, MAX_METADATA, MAX_PAIRS, SAFE_FILE, catalog_pairs,
    apt_environment, checksums, dsc_control, pair, parse_file_manifest, parse_pairs,
    require, sha, source_files, source_set_tag,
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


# The original operator-created archive predates the automated writer.
ORIGINAL_TAG = "ubuntu-2406eb4b31c6"
DIRECTORY_TAG = "ubuntu-7fe494b8b3cf"


def legacy_folder(entry, identity):
    name, version = pair(*identity)
    if entry["release_tag"] in (ORIGINAL_TAG, DIRECTORY_TAG):
        return f"packages/{name}/{version}"
    return f"{name}_{version.replace(':', '_')}"


def member_location(entry, path):
    folder, sep, name = path.rpartition("/")
    require(sep and SAFE_FILE.fullmatch(name), "Unexpected, unsafe or duplicate tar member")
    if entry["release_tag"] in (ORIGINAL_TAG, DIRECTORY_TAG):
        parts = folder.split("/")
        require(len(parts) == 3 and parts[0] == "packages",
                "Unexpected, unsafe or duplicate tar member")
        pair(parts[1], parts[2])
    else:
        require(SAFE_FILE.fullmatch(folder), "Unexpected, unsafe or duplicate tar member")
    return folder, name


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
    original = tag == ORIGINAL_TAG
    expected_sums = {archive_name} if original else {archive_name, "source-pairs.tsv", "SOURCE-SHA256SUMS"}
    require(set(sums) == expected_sums, "Unexpected legacy release assets")
    raw_pairs = metadata(directory / "source-pairs.tsv")
    raw_files = metadata(directory / "SOURCE-SHA256SUMS")
    require(hashlib.sha256(raw_pairs).hexdigest() == entry["manifest_sha256"],
            "Legacy metadata hash mismatch")
    if not original:
        require(hashlib.sha256(raw_pairs).hexdigest() == sums["source-pairs.tsv"]
                and hashlib.sha256(raw_files).hexdigest() == sums["SOURCE-SHA256SUMS"],
                "Legacy metadata hash mismatch")
    # The original per-file list is not separately pinned. Every listed byte
    # and member must match the independently pinned complete tar below.
    identities = parse_pairs(raw_pairs)
    # This release has explicit directory entries for the exact declared
    # packages. They are never extracted or counted as source files.
    directories = set()
    if tag == DIRECTORY_TAG:
        directories = {"packages", *(f"packages/{name}" for name, _ in identities),
                       *(legacy_folder(entry, identity) for identity in identities)}
    file_sums = sum_records(raw_files)
    require(len(file_sums) <= 8192, "Too many legacy source files")
    archive = directory / archive_name
    require(archive.is_file() and not archive.is_symlink()
            and 0 < archive.stat().st_size <= MAX_ARCHIVE and sha(archive) == sums[archive_name],
            "Legacy archive hash or size mismatch")

    groups = {}
    descriptors = {}
    seen = set()
    embedded = {"source-pairs.tsv": raw_pairs, "SOURCE-SHA256SUMS": raw_files} if original else {}
    total = 0
    with tarfile.open(archive, "r:") as source:
        for member in source:
            if member.name in embedded:
                # Require the initial tar's metadata to match the external copies.
                data = embedded.pop(member.name)
                require(member.type in (tarfile.REGTYPE, tarfile.AREGTYPE)
                        and not member.issparse() and member.size == len(data),
                        "Unexpected embedded metadata")
                with source.extractfile(member) as stream:
                    require(stream.read() == data, "Embedded legacy metadata mismatch")
                continue
            if member.isdir():
                require(member.name in directories and member.size == 0
                        and not member.issparse(), "Unexpected legacy directory")
                directories.remove(member.name)
                continue
            folder, name = member_location(entry, member.name)
            require(member.type in (tarfile.REGTYPE, tarfile.AREGTYPE) and not member.issparse()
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
        require(folder == legacy_folder(entry, identity)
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


def stage(entry, directory, checksum_digest, reusable, selected, output, *,
          snapshot="", pocket="", component=""):
    """Build a local direct-format plan after exact signed-index reauthentication."""
    require(0 < len(selected) <= MAX_PAIRS, "Select a bounded migration batch")
    require(not output.exists() and not output.is_symlink(), "Output directory already exists")
    require(output.parent.is_dir(), "Output parent must exist")
    plan = estimate(entry, directory, checksum_digest, reusable)
    rows = {(row["package"], row["version"]): row["files"] for row in plan["identities"]}
    require(selected <= rows.keys(), "Selected identity not in legacy archive")
    total = sum(f["size"] for identity in selected for f in rows[identity])
    require(total <= MAX_ARCHIVE, "Migration batch exceeds byte limit")
    tag = source_set_tag(selected)
    # Authenticate every selected native file before creating any staging output.
    with tempfile.TemporaryDirectory() as tmp:
        scratch = Path(tmp)
        env = apt_environment(scratch, snapshot, pocket, component)
        origins = (scratch / "sources.list").read_text().splitlines()
        for identity in sorted(selected):
            expected = {f["name"]: (f["size"], f["sha256"]) for f in rows[identity]}
            require(source_files(identity, env) == expected, "Signed migration source record differs")

    # Stage into a new temporary directory on the destination filesystem. Only
    # digest-named regular files are ever written, never tar member paths.
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        staged = Path(tmp) / "prepared"
        staged.mkdir()
        needed = {}
        manifest_rows = []
        for n, v in sorted(selected):
            folder = legacy_folder(entry, (n, v))
            for f in rows[(n, v)]:
                name, size, digest = f["name"], f["size"], f["sha256"]
                release = f["reuse_release"] or tag
                manifest_rows.append(f"{n}\t{v}\t{name}\t{size}\t{digest}\t{release}\n")
                if release == tag:
                    needed.setdefault(digest, (f"{folder}/{name}", size))
        raw = "".join(manifest_rows).encode()
        require(len(raw) <= MAX_METADATA and set(parse_file_manifest(raw)) == selected,
                "Invalid migration direct manifest")
        by_member = {member: (digest, size) for digest, (member, size) in needed.items()}
        written = set()
        with tarfile.open(directory / entry["archive"], "r:") as archive:
            for member in archive:
                if member.name not in by_member:
                    continue
                digest, size = by_member[member.name]
                require(digest not in written and member.type in (tarfile.REGTYPE, tarfile.AREGTYPE)
                        and not member.issparse() and member.size == size, "Migration member changed")
                dest = staged / f"sha256-{digest}"
                with archive.extractfile(member) as src, dest.open("xb") as dst:
                    shutil.copyfileobj(src, dst, length=1024 * 1024)
                require(dest.stat().st_size == size and sha(dest) == digest,
                        "Migration staged file differs")
                written.add(digest)
        require(written == set(needed), "Missing staged migration file")
        (staged / "source-files.tsv").write_bytes(raw)
        # Keep the normal publisher contract; source records were reauthenticated.
        # This command has no writer/token path. Publication is a separate decision.
        (staged / "plan.json").write_text(json.dumps({
            "distribution": "ubuntu", "scope": "installed-source-files",
            "manifest": f"manifests/{tag}.tsv",
            "manifest_sha256": hashlib.sha256(raw).hexdigest(),
            "release_tag": tag, "state": "published",
            "origins": [*origins, f"Reauthenticated legacy source set: {entry['release_tag']}",
                        f"Verified historical SHA256SUMS: {checksum_digest}"],
        }, indent=2) + "\n")
        require(not output.exists() and not output.is_symlink(), "Output directory appeared")
        staged.rename(output)
    return {"mode": "local-stage-only", "release_tag": tag, "source_identities": len(selected),
            "native_payload_bytes": total,
            "planned_new_asset_bytes": sum(size for _, size in needed.values())}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tag")
    parser.add_argument("directory", type=Path)
    parser.add_argument("--checksum-manifest-sha256", required=True,
                        help="Independent previously recorded SHA-256 of SHA256SUMS")
    parser.add_argument("--stage-output", type=Path)
    parser.add_argument("--identity", nargs=2, action="append", default=[], metavar=("PACKAGE", "VERSION"))
    parser.add_argument("--snapshot", default="")
    parser.add_argument("--pocket", default="")
    parser.add_argument("--component", default="")
    args = parser.parse_args()
    require(bool(args.stage_output) == bool(args.identity), "Staging requires explicit output and identities")
    catalog = json.loads(Path("catalog.json").read_text())
    matches = [entry for entry in catalog["sets"] if entry["release_tag"] == args.tag]
    require(len(matches) == 1, "Unknown or ambiguous legacy catalog entry")
    reusable = {}
    catalog_pairs(catalog, reusable=reusable)
    if args.stage_output:
        selected = {pair(*identity) for identity in args.identity}
        require(len(selected) == len(args.identity), "Duplicate migration identity")
        tag = source_set_tag(selected)
        require(not any(entry["release_tag"] == tag for entry in catalog["sets"]),
                "Direct migration release already cataloged")
        result = stage(matches[0], args.directory, args.checksum_manifest_sha256, reusable,
                       selected, args.stage_output, snapshot=args.snapshot,
                       pocket=args.pocket, component=args.component)
    else:
        require(not (args.snapshot or args.pocket or args.component), "Acquisition options require staging")
        result = estimate(matches[0], args.directory, args.checksum_manifest_sha256, reusable)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
