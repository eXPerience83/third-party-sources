#!/usr/bin/env python3
"""Read-only, bounded Edge retry decision; no publication credentials."""
from datetime import datetime, timezone, timedelta
import json
import os
import re
import archive_ubuntu as archive

WORKFLOW = "publish-edge-amd64.yml"
MAX_ATTEMPTS = 3
MAX_AGE = timedelta(hours=24)
CATALOG = "https://raw.githubusercontent.com/eXPerience83/third-party-sources/{sha}/catalog.json"


def current_catalog(token):
    # The mutable raw main URL may lag just after the archive writer commits.
    # Resolve the current public ref and read its immutable catalog instead.
    head = json.loads(archive.github_read(archive.CATALOG_HEAD_API, archive.MAX_METADATA, token))
    sha = head["commit"]["sha"]
    archive.require(isinstance(sha, str) and re.fullmatch(r"[a-f0-9]{40}", sha),
                    "Invalid archive main identity")
    return json.loads(archive.read(CATALOG.format(sha=sha)))


def trusted_run(run, source):
    return (run["head_sha"] == source and run["head_branch"] == "main"
            and run["head_repository"]["full_name"].lower() == archive.CONSUMER.lower()
            and run["path"].split("@")[0] == ".github/workflows/" + WORKFLOW
            and run["event"] in ("push", "schedule", "workflow_dispatch"))


def candidate(token, now=None, *, publication_run=""):
    now = now or datetime.now(timezone.utc)
    source = archive.api("branches/main", token)["commit"]["sha"]
    archive.require(re.fullmatch(r"[a-f0-9]{40}", source), "Invalid main identity")
    if publication_run:
        missing = archive.discover(token, publication_run=publication_run)
        ready = missing <= archive.catalog_pairs(current_catalog(token))
        archive.recheck_incident(token, publication_run, source)
        return int(publication_run), source, 1, ready
    runs = archive.api(f"actions/workflows/{WORKFLOW}/runs?branch=main&per_page=5", token)["workflow_runs"]
    eligible = [r for r in runs if trusted_run(r, source)]
    if not eligible:
        return None
    run = max(eligible, key=lambda r: r["id"])
    if run["status"] != "completed" or run["conclusion"] != "failure":
        return None
    attempt = run["run_attempt"]
    archive.require(type(run["id"]) is int and run["id"] > 0
                    and type(attempt) is int and attempt > 0, "Invalid run identity")
    age = now - datetime.fromisoformat(run["created_at"].replace("Z", "+00:00"))
    if attempt >= MAX_ATTEMPTS or age < timedelta(0) or age > MAX_AGE:
        print("Retry limit or age reached; inspect the original publication.")
        return None
    job, *steps = archive.WORKFLOWS[WORKFLOW]
    missing = archive.publication_missing(run, job, steps, token)
    if not missing:
        print("Latest failure is not an explicit pre-export source mismatch.")
        return None
    catalog = current_catalog(token)
    ready = missing <= archive.catalog_pairs(catalog)
    if not ready:
        print("Waiting for verified public source archive:", sorted(missing))
    # Distinguish a genuine archive request from a ready retry without ever
    # exposing a retry run ID before the public source gate is satisfied.
    return run["id"], source, attempt, ready


def main():
    archive.require(os.environ.get("GITHUB_REPOSITORY", "").lower() == archive.CONSUMER.lower()
                    and os.environ.get("GITHUB_REF") == "refs/heads/main", "Wrong recovery repository/ref")
    token = os.environ.get("DISCOVERY_TOKEN", "")
    publication_run = os.environ.get("PUBLICATION_RUN", "")
    result = candidate(token, publication_run=publication_run) if publication_run else candidate(token)
    if result is None:
        print("No eligible Edge retry.")
        return
    run_id, source, attempt, ready = result
    # Exact incidents end with owner handoff for both channels. Only legacy
    # Edge inspection can expose the retry-oriented output.
    key = "archive_run_id"
    if ready:
        key = "ready_run_id" if publication_run else "run_id"
    if ready:
        print(f"Verified sources available; publication run {run_id}, attempt {attempt}, source {source}")
    else:
        print(f"Archive required for publication run {run_id}, attempt {attempt}, source {source}")
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as stream:
        stream.write(f"{key}={run_id}\nsource={source}\nattempt={attempt}\n")


if __name__ == "__main__":
    main()
