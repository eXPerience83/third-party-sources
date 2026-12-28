"""Offline review of one owner dispatch. No credentials, archive acquisition or writer."""
from datetime import datetime, timedelta
import hashlib
import json
import re

from archive_ubuntu import CONSUMER, HASH, MAX_PAIRS, pair, require

WORKFLOWS = {
    "edge": (318911668, ".github/workflows/publish-edge-amd64.yml"),
    "stable": (436266769, ".github/workflows/release-stable-amd64.yml"),
}
OWNER = 16572400
REMOTE = 1309214441


def preview(request, run, evidence, *, main, now, covered, approved, busy=False):
    """Compare an independently retrieved run and candidate to an untrusted request.

    The caller must authenticate the evidence and both manifests out of band.
    No input here can authorize a write. In particular, a failed publication log
    cannot stand in for the accepted candidate of an in-progress dispatch.
    """
    require(set(request) == {"consumer", "channel", "revision", "run", "images", "sources",
                             "policy_sha256", "candidate_sha256"}
            and request["consumer"] == evidence["consumer"] == "Remote"
            and type(request["run"]) is int and isinstance(request["channel"], str)
            and request["channel"] in WORKFLOWS,
            "Unexpected consumer or request")
    workflow_id, path = WORKFLOWS[request["channel"]]
    require(run["repository"]["id"] == run["head_repository"]["id"] == REMOTE
            and run["head_repository"]["full_name"] == CONSUMER
            and run["workflow_id"] == workflow_id and run["path"].split("@")[0] == path
            and run["event"] == "workflow_dispatch" and run["head_branch"] == "main"
            and run["actor"]["id"] == run["triggering_actor"]["id"] == OWNER
            and type(run["run_attempt"]) is int and run["run_attempt"] == 1 and run["id"] == request["run"] > 0
            and run["status"] == "in_progress" and not busy, "Unexpected dispatch or concurrent writer")
    require(re.fullmatch(r"[a-f0-9]{40}", main)
            and run["head_sha"] == request["revision"] == main, "Main changed")
    created = datetime.fromisoformat(run["created_at"])
    require(created.tzinfo and now.tzinfo and timedelta(0) <= now-created <= timedelta(hours=24),
            "Stale publication")
    require(evidence["run"] == run["id"] and type(evidence["attempt"]) is int and evidence["attempt"] == 1
            and evidence["revision"] == main and evidence["channel"] == request["channel"]
            and isinstance(evidence["images"], (list, tuple)) and evidence["images"] == request["images"]
            and len(evidence["images"]) == 2
            and all(isinstance(digest, str) and re.fullmatch("sha256:[a-f0-9]{64}", digest)
                    for digest in evidence["images"])
            and evidence["policy_sha256"] == request["policy_sha256"]
            and evidence["candidate_sha256"] == request["candidate_sha256"]
            and all(isinstance(request[key], str) and HASH.fullmatch(request[key])
                    for key in ("policy_sha256", "candidate_sha256")),
            "Candidate or policy evidence differs")
    if request["channel"] == "stable":
        edge = evidence["accepted_edge"]
        require(isinstance(edge, (list, tuple)) and len(edge) == 2 and edge[0] == main
                and isinstance(edge[1], (list, tuple)) and tuple(edge[1]) == tuple(request["images"]),
                "Accepted Edge differs")
    records = evidence["sources"]
    require(isinstance(records, (list, tuple)) and records == request["sources"]
            and all(isinstance(item, (list, tuple)) and len(item) == 2
                    and all(isinstance(value, str) for value in item) for item in records),
            "Invalid source records")
    pairs = tuple(pair(*item) for item in records)
    require(pairs and pairs == tuple(sorted(set(pairs))),
            "Source identity mismatch")
    require(all(isinstance(value, str) and HASH.fullmatch(value)
                for table in (covered, approved) for value in table.values()),
            "Invalid source evidence")
    delta = tuple(item for item in pairs if item not in covered)
    if not delta:
        return "covered", ()
    if len(delta) > MAX_PAIRS or not set(delta) <= approved.keys():
        return "manual-review", delta
    fingerprint = hashlib.sha256(json.dumps(request, sort_keys=True).encode()).hexdigest()
    return "review-only", (fingerprint, delta)
