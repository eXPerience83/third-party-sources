#!/usr/bin/env python3
"""Archive exact Ubuntu source identities; never execute downloaded source code."""
import argparse
from contextlib import nullcontext
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import shutil
import tempfile
import time
from urllib.request import Request, urlopen, HTTPRedirectHandler, build_opener
from urllib.error import HTTPError, URLError

REPO = "eXPerience83/third-party-sources"
CONSUMER = "eXPerience83/remote-dev-containers"
RELEASES = f"https://github.com/{REPO}/releases/download"
API = f"https://api.github.com/repos/{CONSUMER}"
CATALOG_HEAD_API = f"https://api.github.com/repos/{REPO}/branches/main"
PUBLIC_RATE_LIMIT_API = "https://api.github.com/rate_limit"
KEYRING = "/usr/share/keyrings/ubuntu-archive-keyring.gpg"
MAX_ARCHIVE = 1800 * 1024 * 1024
MAX_INDEX = 64 * 1024 * 1024
MAX_METADATA = 1024 * 1024
MAX_LOG = 32 * 1024 * 1024
MAX_PAIRS = 5
NAME = re.compile(r"[a-z0-9][a-z0-9+.-]*")
VERSION = re.compile(r"[0-9][A-Za-z0-9.+:~\-]*")
SAFE_FILE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+~\-]*")
HASH = re.compile(r"[0-9a-f]{64}")
SNAPSHOT = re.compile(r"[0-9]{8}T[0-9]{6}Z")
POCKETS = ("resolute-updates", "resolute-security", "resolute")
COMPONENTS = ("main", "universe")
DEBIAN_POCKETS = ("trixie", "trixie-updates", "trixie-security")
DEBIAN_KEYRING = "/usr/share/keyrings/debian-archive-keyring.gpg"
BETA_WORKFLOW = "publish-beta-amd64.yml"
BETA_JOB = "publish-beta / publish-edge"
BETA_GUARD = "Guard Beta version before building"
BETA_BUILD = "Build untagged edge Remote Dev candidate"
PUBLISHERS = {"publish-edge-amd64.yml": 318911668, "release-stable-amd64.yml": 436266769,
              BETA_WORKFLOW: 475977010}
WORKFLOWS = {
    "publish-edge-amd64.yml": ("publish-edge", "Build untagged edge base candidate",
                               "Build untagged edge Remote Dev candidate"),
    "release-stable-amd64.yml": ("publish", "Build untagged stable base candidate",
                                "Build untagged stable Remote Dev candidate"),
    BETA_WORKFLOW: (BETA_JOB, BETA_BUILD),
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def pair(name, version):
    require(NAME.fullmatch(name) and VERSION.fullmatch(version), "Invalid source identity")
    return name, version


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def read(url, limit=MAX_METADATA):
    with urlopen(Request(url, headers={"User-Agent": "third-party-source-archive"}), timeout=60) as res:
        require(res.geturl().startswith("https://"), "Insecure redirect")
        data = res.read(limit + 1)
    require(len(data) <= limit, "Metadata exceeds size limit")
    return data


def download(url, dest, size, digest):
    require(0 < size <= MAX_ARCHIVE and HASH.fullmatch(digest), "Invalid file size/hash")
    h = hashlib.sha256()
    remaining = size
    with urlopen(Request(url, headers={"User-Agent": "third-party-source-archive"}), timeout=90) as res:
        require(res.geturl().startswith("https://"), "Insecure redirect")
        with (dest.open("xb") if dest is not None else nullcontext()) as out:
            while chunk := res.read(min(1024 * 1024, remaining + 1)):
                remaining -= len(chunk)
                require(remaining >= 0, "Download exceeds expected size")
                h.update(chunk)
                if out is not None:
                    out.write(chunk)
    require(remaining == 0 and h.hexdigest() == digest, f"Download mismatch: {url}")


class StripAuthorization(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        require(newurl.startswith("https://"), "Insecure GitHub API redirect")
        request = super().redirect_request(req, fp, code, msg, headers, newurl)
        if request is not None:
            request.remove_header("Authorization")
        return request


def github_read(url, limit, token=""):
    """Read trusted public consumer API endpoints or the exact archive main ref with bounded retries.

    The caller's repository-scoped read token may not have cross-repository
    access. Only fall back to public access on explicit access denial/404;
    never treat a failed metadata request as absence of missing sources.
    """
    require(url.startswith(API + "/") or url == CATALOG_HEAD_API
            or (url == PUBLIC_RATE_LIMIT_API and not token), "Unexpected GitHub API endpoint")
    headers = {"User-Agent": "third-party-source-archive", "Accept": "application/vnd.github+json",
               "X-GitHub-Api-Version": "2022-11-28"}
    if token:
        headers["Authorization"] = "Bearer " + token
    opener = build_opener(StripAuthorization())
    for attempt in range(3):
        try:
            with opener.open(Request(url, headers=headers), timeout=60) as res:
                require(res.geturl().startswith("https://"), "Insecure GitHub API redirect")
                data = res.read(limit + 1)
            require(len(data) <= limit, "GitHub API response exceeds size limit")
            return data
        except HTTPError as exc:
            # GitHub can deny a repository-scoped installation token access
            # to another public repository. Retry anonymously only for that
            # explicit permission error (or a potentially hidden resource).
            with exc:
                detail = exc.read(MAX_METADATA + 1)
            try:
                message = json.loads(detail).get("message", "").lower()
            except (ValueError, AttributeError, UnicodeError):
                message = ""
            limited = (exc.code == 429 or exc.headers.get("X-RateLimit-Remaining") == "0"
                       or "rate limit" in message or exc.headers.get("Retry-After") is not None)
            if ("Authorization" in headers and not limited and attempt < 2
                    and (exc.code == 404 or (exc.code == 403
                         and "resource not accessible by integration" in message))):
                del headers["Authorization"]
                continue
            if limited:
                # Do not spin on exhausted quota or ignore Retry-After.
                raise ValueError(f"GitHub API rate limited (HTTP {exc.code}); retry in a later run") from exc
            if exc.code not in (500, 502, 503, 504) or attempt == 2:
                raise
        except (URLError, TimeoutError):
            if attempt == 2:
                raise
        time.sleep(2 ** attempt)
    raise ValueError("GitHub API retry limit reached")


def job_log(job_id, step_number, token=""):
    require(type(job_id) is int and type(step_number) is int, "Invalid job/step identity")
    url = f"{API}/actions/jobs/{job_id}/steps/{step_number}/logs"
    # Some GitHub installations do not expose the individual-step endpoint.
    # Fall back to the bounded whole-job log only for the already validated build job.
    for endpoint in (url, f"{API}/actions/jobs/{job_id}/logs"):
        try:
            return github_read(endpoint, MAX_LOG, token).decode()
        except HTTPError as exc:
            if endpoint == url and exc.code in (403, 404):
                continue
            raise
    raise ValueError("No accessible publication log")


def api(path, token=""):
    return json.loads(github_read(f"{API}/{path}", 4 * MAX_METADATA, token))


def control(text):
    """Parse one deb822 stanza, including continued checksum fields."""
    result = {}
    key = None
    for line in text.splitlines():
        if line.startswith((" ", "\t")):
            require(key is not None, "Unexpected continuation")
            result[key] += "\n" + line.strip()
        elif line:
            key, sep, value = line.partition(":")
            require(sep and key not in result, "Invalid or duplicate control field")
            result[key] = value.strip()
    return result


def checksums(field):
    result = {}
    for line in field.splitlines():
        if not line.strip():
            continue
        digest, size, name = line.split()
        require(HASH.fullmatch(digest) and size.isascii() and size.isdecimal()
                and name not in result, "Invalid SHA256 record")
        result[name] = (int(size), digest)
    require(result, "Missing SHA256 records")
    return result


def parse_pairs(raw):
    lines = raw.decode().splitlines()
    result = {pair(*line.split("\t")) for line in lines}
    require(result and len(result) == len(lines), "Invalid or duplicate manifest")
    return result


def direct_tag_pattern(distribution):
    require(distribution in ("ubuntu", "debian"), "Unsupported source distribution")
    return r"ubuntu-files-[0-9a-f]{12}" if distribution == "ubuntu" else r"debian-trixie-files-[0-9a-f]{12}"


def parse_file_manifest(raw, *, distribution="ubuntu"):
    """Native source filenames, exact bytes and direct release asset locators."""
    records = {}
    locations = {}
    for line in raw.decode("utf-8").splitlines():
        name, version, filename, size, digest, tag = line.split("\t")
        identity = pair(name, version)
        require(SAFE_FILE.fullmatch(filename) and size.isascii() and size.isdecimal()
                and 0 < int(size) <= MAX_ARCHIVE and HASH.fullmatch(digest)
                and re.fullmatch(direct_tag_pattern(distribution), tag),
                "Invalid direct source file record")
        files = records.setdefault(identity, {})
        require(filename not in files, "Duplicate native source filename")
        files[filename] = (int(size), digest, tag)
        locator = (tag, digest)
        require(locations.setdefault(locator, int(size)) == int(size),
                "Conflicting direct source file size")
    require(records, "Empty direct source manifest")
    for files in records.values():
        require(len(files) >= 2 and sum(n.endswith(".dsc") for n in files) == 1,
                "Incomplete native source set")
        require(sum(size for size, _, _ in files.values()) <= MAX_ARCHIVE,
                "Direct source set exceeds size limit")
    return records


def public_asset(url):
    with urlopen(Request(url, method="HEAD"), timeout=60) as res:
        require(res.geturl().startswith("https://"), "Insecure archive redirect")


def direct_records(entry):
    tag = entry["release_tag"]
    distribution = entry["distribution"]
    require(re.fullmatch(direct_tag_pattern(distribution), tag), "Invalid direct release tag")
    if distribution == "debian":
        require(entry.get("profile") == "trixie-main", "Invalid Debian source profile")
    raw = read(f"{RELEASES}/{tag}/source-files.tsv")
    require(hashlib.sha256(raw).hexdigest() == entry["manifest_sha256"],
            "Direct source manifest mismatch")
    return parse_file_manifest(raw, distribution=distribution)


def direct_source_pairs(entry, checked_assets, reusable=None, *, requested=None):
    records = None
    if requested is not None and entry["distribution"] == "debian":
        local = parse_file_manifest(local_manifest(entry), distribution="debian")
        if requested.isdisjoint(local):
            # The pinned local manifest suffices for deduplication. Only the
            # selected reused assets will need public checks before writing.
            records = local
    if records is None:
        records = direct_records(entry)
        locators = {(tag, digest) for identity, files in records.items()
                    if requested is None or identity in requested
                    for _, digest, tag in files.values()}
        for release, digest in sorted(locators - checked_assets):
            public_asset(f"{RELEASES}/{release}/sha256-{digest}")
            checked_assets.add((release, digest))
    if reusable is not None:
        for files in records.values():
            for size, digest, release in files.values():
                previous = reusable.setdefault(digest, (size, release))
                require(previous[0] == size, "Conflicting reusable source size")
    return set(records) if requested is None else requested.intersection(records)


def published_entries(catalog, distribution="ubuntu"):
    require(catalog["schema_version"] == 1 and isinstance(catalog["sets"], list),
            "Unsupported catalog")
    direct_tag_pattern(distribution)
    for entry in catalog["sets"]:
        if entry["distribution"] != distribution or entry["state"] != "published":
            continue
        if distribution == "debian":
            require(entry.get("profile") == "trixie-main"
                    and entry["scope"] == "installed-source-files"
                    and entry.get("public_download_verified_on"), "Invalid published Debian source entry")
        if (entry["scope"] in ("installed-source-pairs", "installed-source-files")
                and entry.get("public_download_verified_on")):
            yield entry


def local_manifest(entry, root=Path(".")):
    tag = entry["release_tag"]
    pattern = (direct_tag_pattern(entry["distribution"]) if entry["scope"] == "installed-source-files"
               else r"ubuntu-[0-9a-f]{12}")
    require(re.fullmatch(pattern, tag), "Invalid local manifest identity")
    relative = f"manifests/{tag}.tsv"
    require(entry["manifest"] == relative, "Invalid local manifest path")
    path = root / relative
    require(path.is_file() and not path.is_symlink(), "Missing or unsafe local manifest")
    with path.open("rb") as stream:
        raw = stream.read(MAX_METADATA + 1)
    require(len(raw) <= MAX_METADATA and hashlib.sha256(raw).hexdigest() == entry["manifest_sha256"],
            "Local manifest mismatch")
    return raw


def retrieve_debian(wanted, output, *, prepared=None):
    """Recover one exact identity from a trusted local preparation or public catalog."""
    if prepared is None:
        catalog = json.loads(Path("catalog.json").read_text())
        matches = [entry for entry in published_entries(catalog, "debian")
                   if wanted in parse_file_manifest(local_manifest(entry), distribution="debian")]
        require(len(matches) == 1, "Expected exactly one published Debian source identity")
        files = direct_records(matches[0])[wanted]
    else:
        plan = json.loads((prepared / "plan.json").read_text())
        raw = (prepared / "source-files.tsv").read_bytes()
        records = parse_file_manifest(raw, distribution="debian")
        require(len(raw) <= MAX_METADATA and plan["distribution"] == "debian"
                and plan["profile"] == "trixie-main"
                and plan["release_tag"] == source_set_tag(records, distribution="debian")
                and plan["manifest_sha256"] == hashlib.sha256(raw).hexdigest()
                and wanted in records, "Invalid prepared Debian source identity")
        files = records[wanted]
    require(not output.exists() and not output.is_symlink(), "Output directory already exists")
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        dest = Path(tmp) / "verified"
        dest.mkdir()
        for name, (size, digest, release) in files.items():
            if prepared is not None and release == plan["release_tag"]:
                local = prepared / f"sha256-{digest}"
                require(local.is_file() and not local.is_symlink() and local.stat().st_size == size
                        and sha(local) == digest, "Prepared source asset differs")
                shutil.copyfile(local, dest / name)
            else:
                download(f"{RELEASES}/{release}/sha256-{digest}", dest / name, size, digest)
        dsc = next(name for name in files if name.endswith(".dsc"))
        verify_dsc(wanted, {name: data[:2] for name, data in files.items()}, dest / dsc)
        dest.rename(output)
    print("Verified Debian source files:", wanted, output)


def discovery_catalog_pairs(requested, root=Path(".")):
    """Prefilter the trusted checkout; only public evidence can satisfy a request."""
    catalog = json.loads((root / "catalog.json").read_text())
    candidates = []
    for entry in published_entries(catalog):
        direct = entry["scope"] == "installed-source-files"
        raw = local_manifest(entry, root)
        pairs = parse_file_manifest(raw) if direct else parse_pairs(raw)
        if not requested.isdisjoint(pairs):
            candidates.append(entry)
    return catalog_pairs({**catalog, "sets": candidates})


def catalog_pairs(catalog=None, *, reusable=None, distribution="ubuntu", requested=None):
    if catalog is None:
        catalog = json.loads(Path("catalog.json").read_text())
    result = set()
    checked_assets = set()
    for entry in published_entries(catalog, distribution):
        if entry["scope"] == "installed-source-files":
            result.update(direct_source_pairs(entry, checked_assets, reusable, requested=requested))
            continue
        tag, archive = entry["release_tag"], entry["archive"]
        require(SAFE_FILE.fullmatch(tag) and SAFE_FILE.fullmatch(archive), "Invalid archive identity")
        raw = read(f"{RELEASES}/{tag}/source-pairs.tsv")
        require(hashlib.sha256(raw).hexdigest() == entry["manifest_sha256"], "Catalog manifest mismatch")
        public_asset(f"{RELEASES}/{tag}/{archive}")
        result.update(parse_pairs(raw))
    return result


def log_pairs(log):
    """Only parse the native gate's explicit unmatched diagnostic; never execute log text."""
    result = None
    totals = None
    block = set()
    expected = None
    for line in log.splitlines():
        # BuildKit's live progress and its repeated final error rendering.
        m = re.search(r"(?:#\d+ )?\d+\.\d+ (.*)$", line)
        msg = m.group(1) if m else ""
        header = re.fullmatch(r"ERROR: Ubuntu archive identity comparison: unmatched \((\d+)/(\d+) matched\); public image export blocked", msg)
        if expected is not None:
            require(msg.startswith("Unmatched source: "), "Incomplete source diagnostic")
            fields = msg.removeprefix("Unmatched source: ").split("\t")
            require(len(fields) == 2, "Invalid source diagnostic")
            identity = pair(*fields)
            require(identity not in block, "Repeated missing source identity")
            block.add(identity)
            if len(block) == expected:
                require(result is None or result == block, "Conflicting source diagnostics")
                result, expected = block, None
        elif header:
            counts = (int(header[1]), int(header[2]))
            require(totals is None or totals == counts, "Conflicting source diagnostics")
            totals = counts
            expected = counts[1] - counts[0]
            require(0 < expected <= MAX_PAIRS, "Invalid or excessive missing identities; use manual review")
            block = set()
        elif msg.startswith("Unmatched source: ") and result is not None:
            raise ValueError("Unexpected extra missing source identity")
    require(expected is None, "Incomplete source diagnostic")
    return result or set()


def publication_missing(run, job_name, steps, token=""):
    """Read only the exact failed source-gate build job/attempt."""
    require(type(run["id"]) is int and run["id"] > 0
            and type(run["run_attempt"]) is int and run["run_attempt"] > 0,
            "Invalid publication identity")
    jobs = api(f"actions/runs/{run['id']}/attempts/{run['run_attempt']}/jobs?per_page=100", token)["jobs"]
    matches = [j for j in jobs if j["name"] == job_name and j["conclusion"] == "failure"]
    if len(matches) != 1:
        return set()
    job = matches[0]
    failed = [s for s in job["steps"] if s["name"] in steps and s["conclusion"] == "failure"]
    if len(failed) != 1:
        return set()
    return log_pairs(job_log(job["id"], failed[0]["number"], token))


def verify_incident(run, publication_run, current):
    """Revalidate the original attempt after any blocking catalog or asset operation."""
    path = run["path"].split("@")[0]
    workflow = {".github/workflows/" + name: number for name, number in PUBLISHERS.items()}
    require(str(run["id"]) == publication_run and run["head_sha"] == current
            and run["head_branch"] == "main" and run["workflow_id"] == workflow.get(path)
            and run["repository"]["id"] == run["head_repository"]["id"] == 1309214441
            and run["head_repository"]["full_name"].lower() == CONSUMER.lower()
            and run["event"] == "workflow_dispatch"
            and type(run["run_attempt"]) is int and run["run_attempt"] == 1
            and run["actor"]["id"] == run["triggering_actor"]["id"] == 16572400
            and run["status"] == "completed" and run["conclusion"] == "failure",
            "Untrusted publication incident")
    age = datetime.now(timezone.utc) - datetime.fromisoformat(run["created_at"])
    require(0 <= age.total_seconds() <= 86400, "Expired publication incident")


def check_publishers_idle(token):
    """Use complete unfiltered histories, including older reruns on other revisions."""
    latest = {}
    pages = 0
    for workflow, workflow_id in PUBLISHERS.items():
        seen = set()
        total = None
        for page in range(1, 11):
            data = api(f"actions/workflows/{workflow_id}/runs?per_page=100&page={page}", token)
            pages += 1
            runs = data["workflow_runs"]
            if total is None:
                total = data["total_count"]
            require(type(total) is int and 0 <= total < 1000 and data["total_count"] == total
                    and len(runs) == min(100, total - len(seen)), "Incomplete publisher history")
            for run in runs:
                require(type(run["id"]) is int and run["id"] > 0 and run["id"] not in seen
                        and run["workflow_id"] == workflow_id
                        and run["path"].split("@")[0] == ".github/workflows/" + workflow,
                        "Inconsistent publisher history")
                seen.add(run["id"])
                require(run["status"] == "completed", "Another publication is pending or active")
                if run["head_branch"] == "main" and run["id"] > latest.get(workflow, {}).get("id", 0):
                    latest[workflow] = run
            if len(seen) == total:
                break
    return latest, pages


def require_beta_publication(run, token):
    """Prove the publication-only guard passed before the failed build."""
    data = api(f"actions/runs/{run['id']}/attempts/1/jobs?per_page=100", token)
    jobs = data["jobs"]
    require(type(data["total_count"]) is int and data["total_count"] == 1
            and isinstance(jobs, list) and len(jobs) == 1,
            "Incomplete or unexpected Beta job list")
    job = jobs[0]
    require(job["name"] == BETA_JOB and job["conclusion"] == "failure",
            "Wrong Beta publication job")
    guards = [step for step in job["steps"] if step["name"] == BETA_GUARD]
    builds = [step for step in job["steps"] if step["name"] == BETA_BUILD]
    require(len(guards) == len(builds) == 1
            and guards[0]["conclusion"] == "success" and builds[0]["conclusion"] == "failure"
            and type(guards[0]["number"]) is int and type(builds[0]["number"]) is int
            and 0 < guards[0]["number"] < builds[0]["number"],
            "Beta publication-only guard did not succeed before the failed build")


def recheck_incident(token, publication_run, current):
    """Return the checked publisher and exact cost of this full read-only pass."""
    require(re.fullmatch(r"[1-9][0-9]*", publication_run), "Invalid publication run ID")
    require(api("branches/main", token)["commit"]["sha"] == current,
            "Main changed during archive review")
    latest, pages = check_publishers_idle(token)
    matches = [run for run in latest.values() if str(run["id"]) == publication_run]
    require(len(matches) == 1, "Publication incident is no longer current")
    verify_incident(matches[0], publication_run, current)
    if matches[0]["workflow_id"] == PUBLISHERS[BETA_WORKFLOW]:
        require_beta_publication(matches[0], token)
        pages += 1
    require(api("branches/main", token)["commit"]["sha"] == current, "Main changed during discovery")
    verify_incident(matches[0], publication_run, current)
    return matches[0], pages + 2


def discover(token="", *, publication_run=""):
    """Read either the exact owner incident or the legacy manual fallback."""
    current = api("branches/main", token)["commit"]["sha"]
    require(re.fullmatch(r"[a-f0-9]{40}", current), "Invalid main identity")
    if publication_run:
        run, _ = recheck_incident(token, publication_run, current)
        workflow = run["path"].split("@")[0].removeprefix(".github/workflows/")
        job_name, *steps = WORKFLOWS[workflow]
        result = publication_missing(run, job_name, steps, token)
        require(result and len(result) <= MAX_PAIRS, "Missing or excessive publication evidence")
        require(api("branches/main", token)["commit"]["sha"] == current, "Main changed during discovery")
        print(f"Inspected exact publication run {run['id']}")
        return result
    result = set()
    for workflow, (job_name, *steps) in WORKFLOWS.items():
        if workflow == BETA_WORKFLOW:
            continue  # Beta recovery requires an exact owner incident.
        path = f".github/workflows/{workflow}"
        runs = api(f"actions/workflows/{workflow}/runs?branch=main&status=completed&per_page=5", token)["workflow_runs"]
        eligible = [r for r in runs if r["head_sha"] == current and r["head_branch"] == "main"
                    and r["path"].split("@")[0] == path and r["head_repository"]["full_name"].lower() == CONSUMER.lower()
                    and r["event"] in ("push", "schedule", "workflow_dispatch")]
        if not eligible:
            continue
        run = max(eligible, key=lambda x: x["id"])
        if run["conclusion"] != "failure":
            continue
        if job_name == "publish":
            require(run["event"] == "workflow_dispatch" and run["actor"]["id"] == 16572400
                    and run["run_attempt"] == 1, "Unexpected Stable publisher identity")
        result.update(publication_missing(run, job_name, steps, token))
        print(f"Inspected trusted publication run {run['id']}")
    require(len(result) <= MAX_PAIRS, "Too many missing identities")
    return result


def debian_sources(pocket, snapshot, keyring):
    options = f"signed-by={keyring}" + (" check-valid-until=no" if snapshot else "")
    origins = []
    for p in ([pocket] if pocket else DEBIAN_POCKETS):
        archive = "debian-security" if p.endswith("-security") else "debian"
        base = (f"https://snapshot.debian.org/archive/{archive}/{snapshot}/" if snapshot else
                f"https://deb.debian.org/{archive}")
        origins.append(f"deb-src [{options}] {base} {p} main")
    return origins


def apt_environment(scratch, snapshot, pocket, component, *, distribution="ubuntu", keyring=None):
    """Authenticate official source indexes once, with isolated APT state."""
    require(distribution in ("ubuntu", "debian"), "Unsupported source distribution")
    require(not snapshot or SNAPSHOT.fullmatch(snapshot), "Invalid snapshot timestamp")
    debian = distribution == "debian"
    allowed_pockets = DEBIAN_POCKETS if debian else POCKETS
    allowed_components = ("main",) if debian else COMPONENTS
    require(not pocket or pocket in allowed_pockets, "Unsupported source pocket")
    require(not component or component in allowed_components, "Unsupported source component")
    require(debian or keyring is None, "Ubuntu keyring is fixed")
    keyring = str(keyring or (DEBIAN_KEYRING if debian else KEYRING))
    require(re.fullmatch(r"/[A-Za-z0-9._/-]+", keyring)
            and ".." not in Path(keyring).parts, "Unsafe keyring path")
    pockets = [pocket] if pocket else allowed_pockets
    components = [component] if component else allowed_components
    for name in ("lists", "archives", "empty"):
        (scratch / name).mkdir()
    (scratch / "status").touch()
    sources = scratch / "sources.list"
    if debian:
        origins = debian_sources(pocket, snapshot, keyring)
    else:
        options = f"signed-by={keyring}" + (" check-valid-until=no" if snapshot else "")
        origins = []
        for p in pockets:
            base = (f"https://snapshot.ubuntu.com/ubuntu/{snapshot}" if snapshot else
                    "https://security.ubuntu.com/ubuntu" if p.endswith("-security") else
                    "https://archive.ubuntu.com/ubuntu")
            origins.append(f"deb-src [{options}] {base} {p} {' '.join(components)}")
    sources.write_text("\n".join(origins) + "\n")
    config = scratch / "apt.conf"
    config.write_text(
        f'Dir::Etc::parts "{scratch / "empty"}";\nDir::Etc::main "/dev/null";\n'
        f'Dir::Etc::sourcelist "{sources}";\nDir::Etc::sourceparts "{scratch / "empty"}";\n'
        f'Dir::State::lists "{scratch / "lists"}";\nDir::State::status "{scratch / "status"}";\n'
        f'Dir::Cache::archives "{scratch / "archives"}";\n'
        'Dir::Cache::pkgcache "";\nDir::Cache::srcpkgcache "";\n'
        'APT::Update::Error-Mode "any";\nAcquire::Retries "1";\nAcquire::https::Timeout "45";\n'
        f'Acquire::MaxReleaseFileSize "{MAX_METADATA}";\n')
    # Reconciliation can run inside the writer. APT needs no GitHub credentials.
    env = {key: os.environ[key] for key in ("PATH", "TMPDIR") if key in os.environ}
    env.update(APT_CONFIG=str(config), LC_ALL="C")
    subprocess.run(["prlimit", f"--fsize={MAX_INDEX}:{MAX_INDEX}", "--",
                    "apt-get", "update"], env=env, check=True, timeout=180)
    # Debian's suite moves from stable to oldstable; its signed codename stays exact.
    target_format = ("$(CODENAME) $(COMPONENT) $(TRUSTED)" if debian else
                     "$(SUITE) $(CODENAME) $(COMPONENT) $(TRUSTED)")
    targets = subprocess.check_output(
        ["apt-get", "indextargets", "--format", target_format,
         "Identifier: Sources"], env=env, text=True, timeout=30)
    expected = ({f"{p} {c} yes" for p in pockets for c in components} if debian else
                {f"{p} resolute {c} yes" for p in pockets for c in components})
    require(set(targets.splitlines()) == expected, "Unexpected authenticated Ubuntu source indexes")
    return env


def source_files(wanted, env, *, distribution="ubuntu"):
    require(distribution in ("ubuntu", "debian"), "Unsupported source distribution")
    # Debian security uses pool/updates/main, unlike the regular archive.
    pool = "(?:updates/)?main" if distribution == "debian" else "main|universe"
    raw = subprocess.check_output(["apt-cache", "--only-source", "showsrc", wanted[0]],
                                  env=env, text=True, timeout=60)
    records = [control(block) for block in raw.strip().split("\n\n") if block.strip()]
    matches = []
    for record in records:
        if (record.get("Package"), record.get("Version")) != wanted:
            continue
        directory = record["Directory"]
        require(re.fullmatch(rf"pool/({pool})/[A-Za-z0-9+.\-/]+", directory)
                and all(part not in ("", ".", "..") for part in directory.split("/")),
                "Unsafe source directory")
        matches.append(checksums(record["Checksums-Sha256"]))
    require(matches, f"Exact source not found: {wanted[0]} {wanted[1]}; specify an official snapshot")
    require(all(files == matches[0] for files in matches), "Conflicting exact source records")
    return matches[0]


def dsc_control(raw):
    text = raw.decode("utf-8")
    if text.startswith("-----BEGIN PGP SIGNED MESSAGE-----"):
        # The .dsc bytes are already authenticated by the signed Sources index.
        text = text.split("\n\n", 1)[1].split("\n-----BEGIN PGP SIGNATURE-----", 1)[0]
        text = "\n".join(line[2:] if line.startswith("- ") else line for line in text.splitlines())
    return control(text)


def verify_dsc(wanted, record_files, dsc, *, native_name=None):
    fields = dsc_control(dsc.read_bytes())
    require((fields["Source"], fields["Version"]) == wanted, "Wrong .dsc source/version")
    native_name = dsc.name if native_name is None else native_name
    require(native_name in record_files and checksums(fields["Checksums-Sha256"]) ==
            {n: v for n, v in record_files.items() if n != native_name},
            ".dsc and authenticated index component hashes differ")


def get_source(wanted, output, env, remaining, *, staged=None, distribution="ubuntu"):
    files = source_files(wanted, env, distribution=distribution)
    total = sum(size for size, _ in files.values())
    require(0 < total < remaining and all(0 < size and SAFE_FILE.fullmatch(n)
            for n, (size, _) in files.items()), "Source set too large or unsafe file name")
    dscs = [n for n in files if n.endswith(".dsc")]
    require(len(dscs) == 1, "Expected exactly one .dsc")
    output.mkdir()
    # APT verifies and skips already present native files. Copy only assets staged
    # in this batch; keep the upload copy independent of APT's working directory.
    if staged is not None:
        for name, (size, digest) in files.items():
            previous = staged / f"sha256-{digest}"
            if previous.is_file():
                require(not previous.is_symlink() and previous.stat().st_size == size,
                        "Invalid staged source asset")
                shutil.copyfile(previous, output / name)
    subprocess.run(["prlimit", f"--fsize={remaining}:{remaining}", "--", "apt-get",
                    "source", "--download-only", "--only-source", f"{wanted[0]}={wanted[1]}"],
                   cwd=output, env=env, check=True, timeout=600)
    require({p.name for p in output.iterdir()} == set(files), "Unexpected source files")
    for name, (size, digest) in files.items():
        path = output / name
        require(path.is_file() and not path.is_symlink() and path.stat().st_size == size
                and sha(path) == digest, f"Download mismatch: {name}")
    verify_dsc(wanted, files, output / dscs[0])
    return files


def parse_discovered(raw):
    rows = json.loads(raw)
    require(isinstance(rows, list) and len(rows) <= MAX_PAIRS, "Invalid discovered identities")
    require(all(isinstance(row, list) and len(row) == 2
                and all(isinstance(value, str) for value in row) for row in rows),
            "Invalid discovered identity record")
    return {pair(*row) for row in rows}


def requested_sources(args):
    distribution = args.distribution
    require(distribution in ("ubuntu", "debian"), "Unsupported source distribution")
    require(bool(args.package) == bool(args.version), "Supply both package and version or neither")
    require(not args.snapshot or SNAPSHOT.fullmatch(args.snapshot), "Invalid snapshot timestamp")
    require(not args.snapshot or args.package or (distribution == "debian" and args.pairs_json),
            "Snapshots require explicit source identities")
    if args.package:
        require(not args.pairs_json, "Manual identity cannot be combined with discovered identities")
        requested = {pair(args.package, args.version)}
    else:
        if distribution == "debian":
            require(args.pairs_json, "Debian preparation requires explicit identities")
        requested = parse_discovered(args.pairs_json)
        if distribution == "debian":
            require(requested and len(requested) == len(json.loads(args.pairs_json)),
                    "Debian batch must contain distinct exact identities")
    return requested


def prepare(args):
    distribution = args.distribution
    requested = requested_sources(args)
    if not requested:
        print("No missing identities detected")
        return
    reusable = {}
    selected = requested if distribution == "debian" else None
    missing = requested - catalog_pairs(reusable=reusable, distribution=distribution, requested=selected)
    if not missing:
        print("All requested source identities already archived")
        return
    if distribution == "debian":
        require(missing == requested, "Mixed archived and missing Debian identities; reconcile the original batch")
    print("Missing:", sorted(missing))
    if args.dry_run:
        return
    out = args.output
    require(not out.exists(), "Output directory already exists")
    out.mkdir()
    tag = source_set_tag(missing, distribution=distribution)
    rows = []
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        scratch = root / "index"
        scratch.mkdir()
        total = 0
        env = apt_environment(scratch, args.snapshot, args.pocket, args.component,
                              distribution=distribution, keyring=args.keyring)
        origins = (scratch / "sources.list").read_text().splitlines()
        for n, v in sorted(missing):
            payload = root / f"{n}_{v.replace(':', '_')}"
            files = get_source((n, v), payload, env, MAX_ARCHIVE - total, staged=out,
                               distribution=distribution)
            total += sum(size for size, _ in files.values())
            for name, (size, digest) in sorted(files.items()):
                path = payload / name
                known_size, release = reusable.setdefault(digest, (size, tag))
                require(known_size == size, "Conflicting reusable source size")
                dest = out / f"sha256-{digest}"
                if release == tag and not dest.exists():
                    shutil.move(path, dest)
                else:
                    path.unlink()
                rows.append(f"{n}\t{v}\t{name}\t{size}\t{digest}\t{release}\n")
            payload.rmdir()
    raw = "".join(rows).encode()
    require(len(raw) <= MAX_METADATA, "Direct source manifest too large")
    require(set(parse_file_manifest(raw, distribution=distribution)) == missing,
            "Missing prepared source identity")
    (out / "source-files.tsv").write_bytes(raw)
    (out / "plan.json").write_text(json.dumps({
        "distribution": distribution, "scope": "installed-source-files",
        **({"profile": "trixie-main"} if distribution == "debian" else {}),
        "manifest": f"manifests/{tag}.tsv",
        "manifest_sha256": hashlib.sha256(raw).hexdigest(),
        "release_tag": tag, "state": "published", "origins": origins,
    }, indent=2) + "\n")
    new_bytes = sum(p.stat().st_size for p in out.glob("sha256-*"))
    print(f"Prepared {tag}: {total} source bytes, {new_bytes} new asset bytes")


def source_set_tag(identities, *, distribution="ubuntu"):
    direct_tag_pattern(distribution)
    raw = "".join(f"{n}\t{v}\n" for n, v in sorted(identities)).encode()
    prefix = "ubuntu-files-" if distribution == "ubuntu" else "debian-trixie-files-"
    return prefix + hashlib.sha256(raw).hexdigest()[:12]

def command(*argv):
    return subprocess.check_output(argv, text=True, timeout=1800)


def release_storage():
    """Read-only inventory of actual uploaded assets; not retention eligibility."""
    def pages(endpoint):
        data = json.loads(command("gh", "api", "--paginate", "--slurp", endpoint))
        require(isinstance(data, list) and all(isinstance(page, list) for page in data),
                "Invalid release inventory response")
        return [item for page in data for item in page]

    rows = []
    release_ids, asset_ids = set(), set()
    for release in pages(f"repos/{REPO}/releases?per_page=100"):
        rid = release["id"]
        require(type(rid) is int and rid > 0 and rid not in release_ids
                and type(release["draft"]) is bool and isinstance(release["tag_name"], str),
                "Invalid or duplicate release inventory identity")
        release_ids.add(rid)
        size = count = incomplete = 0
        for asset in pages(f"repos/{REPO}/releases/{rid}/assets?per_page=100"):
            aid, n = asset["id"], asset["size"]
            require(type(aid) is int and aid > 0 and aid not in asset_ids
                    and type(n) is int and n >= 0, "Invalid or duplicate release asset")
            asset_ids.add(aid)
            if asset["state"] != "uploaded":
                incomplete += 1
                continue
            size += n
            count += 1
        rows.append({"tag": release["tag_name"], "draft": release["draft"],
                     "uploaded_assets": count, "uploaded_bytes": size,
                     "incomplete_assets": incomplete})
    return {"scope": "GitHub Release assets only (no Git, Actions or GHCR)",
            "observed_at": datetime.now(timezone.utc).isoformat(),
            "public_bytes": sum(row["uploaded_bytes"] for row in rows if not row["draft"]),
            "draft_bytes": sum(row["uploaded_bytes"] for row in rows if row["draft"]),
            "uploaded_assets": sum(row["uploaded_assets"] for row in rows),
            "incomplete_assets": sum(row["incomplete_assets"] for row in rows),
            "releases": rows}


def releases(tag):
    pages = json.loads(command("gh", "api", "--paginate", "--slurp",
                              f"repos/{REPO}/releases?per_page=100"))
    matches = [r for page in pages for r in page if r["tag_name"] == tag]
    require(len(matches) <= 1, "Duplicate release tag")
    return matches[0] if matches else None


def check_incident_budget(uploads, reads_per_check, *, allow_split=False):
    """Reserve every check, including promotion. A large draft may span one reset."""
    core = json.loads(github_read(PUBLIC_RATE_LIMIT_API, MAX_METADATA))["resources"]["core"]
    remaining, limit, reset = core["remaining"], core["limit"], core["reset"]
    require(all(type(n) is int for n in (remaining, limit, reset))
            and 0 <= remaining <= limit and reset > 0, "Invalid public API budget")
    # Reserve the remaining write checks, including promotion.
    needed = (uploads + 1) * reads_per_check
    if needed > limit:
        # Only private draft writes may precede the reset. Reserve a fresh
        # full check after the reset, as well as every remaining write check.
        first = min(uploads, remaining // reads_per_check)
        if allow_split and first >= 2 and (uploads - first + 2) * reads_per_check <= limit:
            delay = reset - time.time() + 2
            require(0 < delay <= 3602, "Invalid public API reset time")
            return first, reset
        raise ValueError("Too many incident assets for a single public API window; use owner review")
    if remaining < needed:
        retry = datetime.fromtimestamp(reset, timezone.utc).isoformat()
        raise ValueError(f"Insufficient public API budget before draft writes; retry after {retry} "
                         "with fresh discovery and incident verification")


def release_assets(tag, out, expected, origins, *, existing, distribution="ubuntu", recheck=None):
    """Use the returned release ID, including for drafts without a Git tag."""
    direct_tag_pattern(distribution)
    label = "Ubuntu" if distribution == "ubuntu" else "Debian Trixie"
    body = (f"Exact source files authenticated against signed {label} indexes and .dsc hashes.\n"
            + "\n".join(origins) + "\nThird-party licenses remain applicable.")
    if recheck is not None and (existing is None or existing["draft"]):
        uploaded = {asset["name"] for asset in existing["assets"]} if existing else set()
        remaining = len(expected.keys() - uploaded) + int(existing is None)
        reads = recheck()
        split = check_incident_budget(remaining, reads, allow_split=True)

        def verify_write():
            nonlocal reads, remaining, split
            if split is not None:
                first, reset = split
                if first == 0:
                    # The draft is still private. A single bounded wait cannot
                    # relax incident freshness or the per-write checks.
                    delay = max(0, reset - time.time() + 2)
                    require(delay <= 3602, "Invalid public API reset time")
                    print("Private draft staged; rechecking after the public API reset", flush=True)
                    time.sleep(delay)
                    reads = recheck()
                    check_incident_budget(remaining, reads)
                    draft = releases(tag)
                    require(draft is not None and draft["draft"] is True and draft["id"] == release_id
                            and len(draft["assets"]) == len(assets), "Draft changed during API reset")
                    for asset in draft["assets"]:
                        name = asset["name"]
                        require(name in assets and asset["id"] == assets[name]["id"],
                                "Draft asset changed during API reset")
                        check_asset(name, asset)
                    require(len({asset["name"] for asset in draft["assets"]}) == len(assets),
                            "Duplicate draft assets after API reset")
                    split = None
                else:
                    split = first - 1, reset
            current = recheck()
            if current > reads:
                reads = current
                check_incident_budget(remaining, reads)
                require(recheck() <= reads, "Publisher history grew during budget review")
            remaining -= 1

    if existing is None:
        if recheck is not None:
            verify_write()
        existing = json.loads(command(
            "gh", "api", "--method", "POST", f"repos/{REPO}/releases",
            "-f", f"tag_name={tag}", "-f", f"target_commitish={os.environ['GITHUB_SHA']}",
            "-f", f"name={label} source set {tag.removeprefix(distribution + '-')}",
            "-F", "draft=true", "-f", "make_latest=false",
            "-f", f"body={body}"))
        require(existing["draft"] is True, "Expected a new draft")
    release_id = existing["id"]
    require(type(release_id) is int and release_id > 0
            and existing["tag_name"] == tag, "Unexpected release identity")
    print(f"Using release ID {release_id} for {tag}", flush=True)
    assets = {asset["name"]: asset for asset in existing["assets"]}
    require(len(assets) == len(existing["assets"]) and set(assets).issubset(expected),
            "Unexpected or duplicate existing release assets")
    def check_asset(name, asset):
        size, digest = expected[name]
        require(asset["name"] == name and asset["state"] == "uploaded"
                and asset["digest"] == "sha256:" + digest and asset["size"] == size,
                "Release asset differs; never overwrite")

    for name, asset in assets.items():
        check_asset(name, asset)
    for name in expected:
        local = out / name
        require(SAFE_FILE.fullmatch(name), "Unsafe asset name")
        if name not in assets:
            require(existing["draft"], "Public release incomplete; manual review required")
            if recheck is not None:
                verify_write()
            assets[name] = json.loads(command(
                "gh", "api", "--method", "POST",
                f"https://uploads.github.com/repos/{REPO}/releases/{release_id}/assets?name={name}",
                "-H", "Content-Type: application/octet-stream", "--input", str(local)))
            check_asset(name, assets[name])
    if existing["draft"]:
        # A retry may have uploaded the manifest before the description was updated.
        refresh = distribution == "debian" and existing.get("body") != body
        if recheck is not None:
            verify_write()
        actual = json.loads(command(
            "gh", "api", "--method", "PATCH", f"repos/{REPO}/releases/{release_id}",
            "-F", "draft=false", "-f", "make_latest=false",
            *(["-f", f"body={body}"] if refresh else [])))
        require(actual["id"] == release_id and actual["tag_name"] == tag
                and actual["draft"] is False, "Release publication not confirmed")


def recover_manifest(tag, prepared, catalog, existing, *, distribution):
    """Keep the original locators of an interrupted public release or draft."""
    if existing["draft"]:
        assets = [item for item in existing["assets"] if item["name"] == "source-files.tsv"]
        require(len(assets) == 1, "Missing or ambiguous draft manifest")
        asset = assets[0]
        require(type(asset["id"]) is int and asset["id"] > 0 and asset["state"] == "uploaded"
                and 0 < asset["size"] <= MAX_METADATA, "Invalid draft manifest")
        raw = command("gh", "api", f"repos/{REPO}/releases/assets/{asset['id']}",
                      "-H", "Accept: application/octet-stream").encode()
        require(len(raw) == asset["size"] and "sha256:" + hashlib.sha256(raw).hexdigest() == asset["digest"],
                "Draft manifest differs")
    else:
        raw = read(f"{RELEASES}/{tag}/source-files.tsv")
    records = parse_file_manifest(raw, distribution=distribution)
    require(records.keys() == prepared.keys(), "Published source identities differ")
    for identity, files in records.items():
        expected = prepared[identity]
        require(files.keys() == expected.keys(), "Published source filenames differ")
        for name, (size, digest, release) in files.items():
            require((size, digest) == expected[name][:2], "Published source file differs")
    verify_reused_locators(tag, records, catalog, distribution)
    return raw, records


def verify_reused_locators(tag, records, catalog, distribution):
    """Only depend on a locator already admitted by a verified direct manifest."""
    known = {entry["release_tag"]: entry for entry in published_entries(catalog, distribution)
             if entry["scope"] == "installed-source-files"}
    reused = {}
    for files in records.values():
        for size, digest, release in files.values():
            require(release == tag or release in known, "Unknown published source locator")
            if release != tag:
                if release not in reused:
                    prior = direct_records(known[release])
                    reused[release] = {data for row in prior.values() for data in row.values()}
                require((size, digest, release) in reused[release], "Unverified published source locator")


def debian_scope_hash(review, scope, selected):
    """Bind the complete scope, its comment ID and the exact authorized subset."""
    canonical = [f"Scope review: {review}", *sorted(scope), *sorted(selected)]
    return hashlib.sha256(("\n".join(canonical) + "\n").encode()).hexdigest()


def debian_row(tag, raw, catalog, origins, profile):
    """Describe the final manifest, including distinct new assets and actual reuse."""
    records = parse_file_manifest(raw, distribution="debian")
    require(source_set_tag(records, distribution="debian") == tag, "Debian approval identity differs")
    assets = {}
    reused = {}
    for files in records.values():
        for size, digest, release in files.values():
            if release == tag:
                assets[digest] = size
            else:
                reused.setdefault(release, set()).add((size, digest, release))
    for release, required in reused.items():
        matches = [entry for entry in published_entries(catalog, "debian") if entry["release_tag"] == release]
        require(len(matches) == 1, "Debian approval requires a published dependency")
        prior = direct_records(matches[0])
        require(required <= {asset for files in prior.values() for asset in files.values()},
                "Debian approval dependency differs")
    pocket, snapshot = os.environ.get("POCKET", ""), os.environ.get("SNAPSHOT", "")
    keyring = Path(os.environ["RUNNER_TEMP"]) / "debian-archive-keyring.gpg"
    require(origins == debian_sources(pocket, snapshot, keyring), "Debian approval origin differs")
    dependencies = ",".join(sorted(reused)) or "-"
    return (f"Independent acceptance: {tag} {hashlib.sha256(raw).hexdigest()} {len(raw)} "
            f"{len(raw) + sum(assets.values())} {dependencies} {profile}")


def verify_debian_approval(tag, *, raw=None, catalog=None, origins=None):
    """Check both owner comments at dispatch and bind the final bytes before writing."""
    def receipt(comment):
        require(re.fullmatch(r"[1-9][0-9]*", comment), "Missing Debian approval in #6")
        item = json.loads(read(f"https://api.github.com/repos/{REPO}/issues/comments/{comment}"))
        require(str(item["id"]) == comment and item["user"]["id"] == 16572400
                and item["issue_url"] == f"https://api.github.com/repos/{REPO}/issues/6",
                "Debian approval must be recorded by the owner in #6")
        body = item["body"].replace("\r\n", "\n").removesuffix("\n")
        require(body.splitlines() == body.split("\n"), "Invalid Debian approval lines")
        return body.split("\n")

    approval = os.environ.get("DEBIAN_APPROVAL", "")
    lines = receipt(approval)
    pattern = direct_tag_pattern("debian")
    review = re.fullmatch(r"Scope review: ([1-9][0-9]*)", lines[0])
    pin = re.fullmatch(r"Scope SHA256: ([0-9a-f]{64})", lines[1]) if len(lines) > 1 else None
    require(review and pin and int(review[1]) < int(approval), "Debian approval requires a prior pinned review")
    selected = lines[2:]
    prefix = "Approve Debian source publication: "
    require(len(selected) == len(set(selected)) and f"{prefix}{tag}" in selected
            and all(re.fullmatch(prefix + pattern, line) for line in selected),
            "Invalid Debian approval selection")
    scope = receipt(review[1])
    require(debian_scope_hash(review[1], scope, selected) == pin[1], "Debian approval scope changed")
    evidence = re.fullmatch(r"Consumer obligation: https://github.com/eXPerience83/"
                            r"([a-zA-Z0-9_-]+)/issues/([1-9][0-9]*)#issuecomment-([1-9][0-9]*) "
                            r"([0-9a-f]{64})", scope[0])
    require(evidence and len(scope) >= 3 and re.fullmatch(r"Review: \S.*", scope[1]),
            "Debian approval lacks review or consumer evidence")
    rows = {}
    row_pattern = (rf"Independent acceptance: ({pattern}) [0-9a-f]{{64}} [1-9][0-9]* [1-9][0-9]* "
                   rf"(-|{pattern}(?:,{pattern})*) trixie-main/(?:all|{'|'.join(DEBIAN_POCKETS)})/"
                   rf"(?:live|{SNAPSHOT.pattern})")
    for line in scope[2:]:
        match = re.fullmatch(row_pattern, line)
        require(match and match[1] not in rows, "Invalid or duplicate Debian approval row")
        dependencies = match[2].split(",")
        require(dependencies == sorted(set(dependencies)) and match[1] not in dependencies,
                "Invalid Debian approval dependencies")
        rows[match[1]] = line
    require(all(line.removeprefix(prefix) in rows for line in selected), "Debian approval exceeds scope")
    repo, issue, comment, digest = evidence.groups()
    base = f"https://api.github.com/repos/eXPerience83/{repo}/issues"
    source = json.loads(read(f"{base}/comments/{comment}"))
    require(str(source["id"]) == comment and source["issue_url"] == f"{base}/{issue}"
            and source["body"].strip() and hashlib.sha256(source["body"].encode()).hexdigest() == digest,
            "Debian approval has invalid consumer evidence")
    pocket, snapshot = os.environ.get("POCKET", ""), os.environ.get("SNAPSHOT", "")
    profile = f"trixie-main/{pocket or 'all'}/{snapshot or 'live'}"
    require(rows[tag].endswith(" " + profile), "Debian approval origin differs")
    if raw is not None:
        require(rows[tag] == debian_row(tag, raw, catalog, origins, profile),
                "Debian approval differs from final manifest")


def reconcile_public_ubuntu(out, reference):
    """Rebuild the plan from an already public release, without authorizing any upload."""
    tag, _, digest = reference.partition("@")
    require(re.fullmatch(direct_tag_pattern("ubuntu"), tag) and HASH.fullmatch(digest),
            "Expected an exact Ubuntu release tag and manifest SHA-256")
    raw = read(f"{RELEASES}/{tag}/source-files.tsv")
    require(hashlib.sha256(raw).hexdigest() == digest, "Public manifest differs")
    records = parse_file_manifest(raw)
    require(0 < len(records) <= MAX_PAIRS and source_set_tag(records) == tag,
            "Unexpected Ubuntu release identities")
    require(not discovery_catalog_pairs(set(records)), "Ubuntu release overlaps the current catalog")
    verify_reused_locators(tag, records, json.loads(Path("catalog.json").read_text()), "ubuntu")
    with tempfile.TemporaryDirectory() as tmp:
        scratch = Path(tmp)
        env = apt_environment(scratch, os.environ.get("SNAPSHOT", ""), "", "")
        for identity, files in records.items():
            require(source_files(identity, env) == {name: data[:2] for name, data in files.items()},
                    "Public release differs from the signed Ubuntu index")
        origins = (scratch / "sources.list").read_text().splitlines()
    out.mkdir()
    (out / "source-files.tsv").write_bytes(raw)
    (out / "plan.json").write_text(json.dumps({
        "distribution": "ubuntu", "scope": "installed-source-files",
        "manifest": f"manifests/{tag}.tsv", "manifest_sha256": digest,
        "release_tag": tag, "state": "published", "origins": origins,
    }))


def publish(out, *, distribution="ubuntu"):
    direct_tag_pattern(distribution)
    require(os.environ.get("GITHUB_REPOSITORY", "").lower() == REPO.lower()
            and os.environ.get("GITHUB_REF") == "refs/heads/main", "Wrong publication repository/ref")
    if distribution == "debian":
        require(os.environ.get("GITHUB_EVENT_NAME") == "workflow_dispatch"
                and os.environ.get("GITHUB_ACTOR_ID") == "16572400",
                "Debian publication requires explicit owner dispatch")
    reconcile = os.environ.get("RECONCILE_PUBLIC", "")
    if reconcile:
        require(distribution == "ubuntu" and not os.environ.get("PUBLICATION_RUN")
                and os.environ.get("GITHUB_EVENT_NAME") == "workflow_dispatch"
                and os.environ.get("GITHUB_ACTOR_ID") == "16572400"
                and os.environ.get("GITHUB_RUN_ATTEMPT") == "1",
                "Only the owner can reconcile a public Ubuntu release")
        reconcile_public_ubuntu(out, reconcile)
    plan = json.loads((out / "plan.json").read_text())
    tag = plan["release_tag"]
    manifest = out / "source-files.tsv"
    raw = manifest.read_bytes()
    require(len(raw) <= MAX_METADATA, "Direct source manifest too large")
    records = parse_file_manifest(raw, distribution=distribution)
    require(tag == source_set_tag(records, distribution=distribution) and len(records) <= MAX_PAIRS
            and plan["distribution"] == distribution and plan["scope"] == "installed-source-files"
            and (distribution != "debian" or
                 plan.get("profile") == "trixie-main")
            and plan["state"] == "published" and plan["manifest_sha256"] == sha(manifest)
            and plan["manifest"] == f"manifests/{tag}.tsv", "Invalid prepared release identity")
    require(sum(size for files in records.values() for size, _, _ in files.values()) <= MAX_ARCHIVE,
            "Source batch exceeds publication size limit")
    incident = os.environ.get("PUBLICATION_RUN", "")
    recheck = None
    if incident:
        require(distribution == "ubuntu", "Only Ubuntu recovery accepts a publication incident")
        # Only the trusted read-only discovery job reads the original job log.
        # Its outputs must match the prepared set. Never send the writer's
        # token to the consumer or assume it can read another repo's logs.
        current = os.environ.get("DISCOVERY_REVISION", "")
        requested = parse_discovered(os.environ.get("DISCOVERED", ""))
        require(re.fullmatch(r"[a-f0-9]{40}", current) and requested == records.keys()
                and not discovery_catalog_pairs(requested),
                "The exact incident no longer requests the prepared sources")
        def recheck():
            _, reads = recheck_incident("", incident, current)
            return reads

        require(re.fullmatch(r"[1-9][0-9]*", incident), "Invalid publication run ID")
        recheck()
    catalog = json.loads(Path("catalog.json").read_text())
    if any(entry["release_tag"] == tag for entry in catalog["sets"]):
        raise ValueError("Catalog changed since prepare; run again")
    existing = releases(tag)
    if existing is not None:
        require(existing["tag_name"] == tag and type(existing["draft"]) is bool,
                "Unexpected release identity")
    uploaded = {asset["name"] for asset in existing["assets"]} if existing else set()
    resume = bool(uploaded) and not reconcile
    public = existing is not None and not existing["draft"]
    if public and distribution == "ubuntu":
        require(reconcile, "Existing public Ubuntu release requires owner reconciliation with the exact tag and hash")
    if reconcile:
        require(public and reconcile == f"{tag}@{plan['manifest_sha256']}",
                "Reconciliation requires the exact public Ubuntu release")
    if resume:
        prepared = records
        raw, records = recover_manifest(tag, prepared, catalog, existing, distribution=distribution)
        plan["manifest_sha256"] = hashlib.sha256(raw).hexdigest()
    if distribution == "debian":
        verify_debian_approval(tag, raw=raw, catalog=catalog, origins=plan["origins"])
    if resume and not public:
        # Only re-stage originals missing from an interrupted draft. A later
        # preparation may have omitted them after a verified catalog reuse.
        for identity, files in records.items():
            for name, (size, digest, release) in files.items():
                asset = f"sha256-{digest}"
                local = out / asset
                if release == tag and asset not in uploaded and not local.exists():
                    prior = prepared[identity][name][2]
                    require(prior != tag, "Missing prepared source asset")
                    download(f"{RELEASES}/{prior}/{asset}", local, size, digest)
    locators = {(release, digest): size for files in records.values()
                for size, digest, release in files.values()}
    expected = {"source-files.tsv": (len(raw), plan["manifest_sha256"])}
    for (release, digest), size in sorted(locators.items()):
        if release == tag:
            name = f"sha256-{digest}"
            local = out / name
            if not reconcile and not (resume and (public or name in uploaded)):
                require(local.is_file() and not local.is_symlink() and local.stat().st_size == size
                        and sha(local) == digest, "Prepared source asset differs")
            expected[name] = (size, digest)
        elif (distribution == "debian" or resume) and not public:
            # Validate an existing public asset before linking it in a new release.
            download(f"{RELEASES}/{release}/sha256-{digest}", None, size, digest)
    directions = ["Download each file for the required exact version, saving it under its native name.",
                  "Verify SHA-256 against source-files.tsv, then use dpkg-source -x on the .dsc."]
    for (n, v), files in sorted(records.items()):
        directions.append(f"\n### {n} {v}")
        for name, (_, digest, release) in sorted(files.items()):
            directions.append(f"- [{name}]({RELEASES}/{release}/sha256-{digest})")
    release_assets(tag, out, expected, plan["origins"] + directions,
                   existing=existing, distribution=distribution, recheck=recheck)
    # Verify each distinct public asset once, including reused originals.
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        download(f"{RELEASES}/{tag}/source-files.tsv", None,
                 len(raw), plan["manifest_sha256"])
        # Only .dsc bytes are needed after streaming hash verification.
        descriptors = {(release, digest) for files in records.values()
                       for name, (_, digest, release) in files.items() if name.endswith(".dsc")}
        for (release, digest), size in sorted(locators.items()):
            dest = root / f"{release}-{digest}" if (release, digest) in descriptors else None
            download(f"{RELEASES}/{release}/sha256-{digest}", dest, size, digest)
        for wanted, files in records.items():
            dsc = next(n for n in files if n.endswith(".dsc"))
            _, digest, release = files[dsc]
            verify_dsc(wanted, {n: (size, h) for n, (size, h, _) in files.items()},
                       root / f"{release}-{digest}", native_name=dsc)
    # The release is already public and verified. Complete its catalog entry
    # even if a newer Remote run starts after the last pre-publication check.
    # The non-forced push still rejects a changed Sources main.
    plan.pop("origins")
    plan["public_download_verified_on"] = datetime.now(timezone.utc).date().isoformat()
    label = "Ubuntu" if distribution == "ubuntu" else "Debian Trixie"
    plan["verification_scope"] = (f"GitHub Actions anonymous SHA-256 verification of manifest and all distinct "
                                  f"native source assets; signed {label} indexes and .dsc component hashes")
    catalog["sets"].append(plan)
    Path(plan["manifest"]).write_bytes(raw)
    Path("catalog.json").write_text(json.dumps(catalog, indent=2) + "\n")
    command("git", "config", "user.name", "github-actions[bot]")
    command("git", "config", "user.email", "41898282+github-actions[bot]@users.noreply.github.com")
    command("git", "add", "--", "catalog.json", plan["manifest"])
    command("git", "commit", "-m", f"Archive verified {label} source set {tag}")
    # Non-forced push: concurrent changes are never overwritten.
    command("gh", "auth", "setup-git", "--hostname", "github.com")
    command("git", "push", "origin", "HEAD:refs/heads/main")
    print(f"Published and cataloged {tag}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("prepare", "publish", "probe", "probe-source",
                                         "audit-catalog", "report-storage", "retrieve-debian"))
    parser.add_argument("--package", default="")
    parser.add_argument("--version", default="")
    parser.add_argument("--pairs-json", default="")
    parser.add_argument("--snapshot", default="")
    parser.add_argument("--pocket", choices=("", *POCKETS, *DEBIAN_POCKETS), default="")
    parser.add_argument("--distribution", choices=("ubuntu", "debian"), default="ubuntu")
    parser.add_argument("--keyring", type=Path, help="Trusted Debian keyring for read-only probe")
    parser.add_argument("--component", choices=("", *COMPONENTS), default="")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--prepared", type=Path, help="Local Debian preparation for retrieve-debian")
    args = parser.parse_args()
    if args.prepared is not None and args.mode != "retrieve-debian":
        parser.error("--prepared is only for retrieve-debian")
    if args.mode in ("probe", "audit-catalog") and args.distribution != "ubuntu":
        parser.error("Automatic discovery remains Ubuntu-only; audit covers both distributions")
    if args.mode not in ("probe-source", "prepare") and args.keyring is not None:
        parser.error("Keyring is for local acquisition only")
    if args.distribution == "debian" and args.mode == "prepare" and not (args.package or args.pairs_json):
        parser.error("Debian preparation requires explicit package/version or batch")
    if args.mode == "probe":
        token = os.environ.get("DISCOVERY_TOKEN", "")
        incident = os.environ.get("PUBLICATION_RUN", "")
        current = api("branches/main", token)["commit"]["sha"] if incident else ""
        found = discover(token, publication_run=incident)
        found = sorted(found - discovery_catalog_pairs(found)) if found else []
        if incident:
            recheck_incident(token, incident, current)
        print("Public discovery:", found)
        if os.environ.get("GITHUB_OUTPUT"):
            with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as stream:
                stream.write("pairs=" + json.dumps(found, separators=(",", ":")) + "\n")
                if incident:
                    stream.write("revision=" + current + "\n")
    elif args.mode == "report-storage":
        print(json.dumps(release_storage(), indent=2))
    elif args.mode == "audit-catalog":
        available = catalog_pairs()
        require(available, "No verified published Ubuntu source identities")
        print(f"Historical public source availability: {len(available)} exact Ubuntu identities")
        debian = catalog_pairs(distribution="debian")
        print(f"Historical public source availability: {len(debian)} exact Debian Trixie identities")
    elif args.mode == "probe-source":
        wanted = pair(args.package, args.version)
        require(not args.snapshot or SNAPSHOT.fullmatch(args.snapshot), "Invalid snapshot timestamp")
        with tempfile.TemporaryDirectory() as tmp:
            pocket = args.pocket or ("trixie" if args.distribution == "debian" else "resolute-updates")
            env = apt_environment(Path(tmp), args.snapshot, pocket, args.component or "main",
                                  distribution=args.distribution, keyring=args.keyring)
            files = source_files(wanted, env, distribution=args.distribution)
            print("Authenticated source record:", wanted, sorted(files), sum(s for s, _ in files.values()))
    elif args.mode == "retrieve-debian":
        require(args.distribution == "debian" and args.output is not None
                and not (args.pairs_json or args.snapshot or args.pocket or args.component or args.dry_run),
                "Supply one exact Debian identity and a new output directory")
        retrieve_debian(pair(args.package, args.version), args.output, prepared=args.prepared)
    elif args.mode == "prepare":
        require(args.output is not None, "Missing output")
        prepare(args)
    else:
        require(args.output is not None, "Missing output")
        publish(args.output, distribution=args.distribution)


if __name__ == "__main__":
    main()
