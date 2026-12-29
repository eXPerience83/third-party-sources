from datetime import datetime, timezone
import unittest
import os
from pathlib import Path
import tempfile
from unittest.mock import patch
import recover_edge as r

NOW = datetime(2026, 12, 7, 19, 0, tzinfo=timezone.utc)
SHA = "a" * 40
PAIR = ("libzstd", "1.5.7+dfsg-3ubuntu0.1")


def run(**changes):
    return {"id": 123, "head_sha": SHA, "head_branch": "main",
            "head_repository": {"full_name": r.archive.CONSUMER},
            "path": ".github/workflows/publish-edge-amd64.yml",
            "event": "push", "status": "completed", "conclusion": "failure",
            "run_attempt": 1, "created_at": "2026-12-07T18:42:18Z", **changes}


class RecoveryTests(unittest.TestCase):
    def decision(self, runs, missing={PAIR}, available={PAIR}):
        with patch.object(r.archive, "api", side_effect=[
                {"commit": {"sha": SHA}}, {"workflow_runs": runs}]) as api, \
             patch.object(r.archive, "publication_missing", return_value=missing) as failure, \
             patch.object(r, "current_catalog", return_value={}), \
             patch.object(r.archive, "catalog_pairs", return_value=available) as catalog:
            result = r.candidate("synthetic", NOW)
            self.assertEqual(api.call_count, 2)
            self.assertTrue(all(c.args[1] == "synthetic" for c in api.call_args_list))
            return result, failure.call_count, catalog.call_count

    def test_exact_run_is_rechecked_against_the_current_catalog_and_main(self):
        main = {"commit": {"sha": SHA}}
        for available in (set(), {PAIR}):
            with patch.object(r.archive, "api", side_effect=[main]), \
                    patch.object(r.archive, "discover", return_value={PAIR}) as inspect, \
                    patch.object(r.archive, "recheck_incident") as verify, \
                    patch.object(r, "current_catalog", return_value={}), \
                    patch.object(r.archive, "catalog_pairs", return_value=available):
                result = r.candidate("synthetic", NOW, publication_run="123")
                self.assertEqual(result, (123, SHA, 1, bool(available)))
                inspect.assert_called_once_with("synthetic", publication_run="123")
                verify.assert_called_once_with("synthetic", "123", SHA)
        with patch.object(r.archive, "api", side_effect=[main, {"commit": {"sha": "b" * 40}}]), \
                patch.object(r.archive, "discover", return_value={PAIR}), \
                patch.object(r, "current_catalog", return_value={}), \
                patch.object(r.archive, "catalog_pairs", return_value={PAIR}):
            with self.assertRaisesRegex(ValueError, "Main changed"):
                r.candidate("synthetic", NOW, publication_run="123")
        with patch.object(r.archive, "api", side_effect=[main, main]), \
                patch.object(r.archive, "check_publishers_idle", return_value=(
                    {r.WORKFLOW: run(run_attempt=2, workflow_id=318911668, repository={"id": 1309214441},
                                     head_repository={"id": 1309214441, "full_name": r.archive.CONSUMER},
                                     actor={"id": 16572400}, triggering_actor={"id": 16572400},
                                     event="workflow_dispatch")}, 2)), \
                patch.object(r.archive, "discover", return_value={PAIR}), \
                patch.object(r, "current_catalog", return_value={}), \
                patch.object(r.archive, "catalog_pairs", return_value={PAIR}):
            with self.assertRaisesRegex(ValueError, "Untrusted publication incident"):
                r.candidate("synthetic", NOW, publication_run="123")

    def test_ready_only_when_all_sources_verified(self):
        self.assertEqual(self.decision([run()]), ((123, SHA, 1, True), 1, 1))
        self.assertEqual(self.decision([run()], available=set()), ((123, SHA, 1, False), 1, 1))
        self.assertEqual(self.decision([run()], missing=set()), (None, 1, 0))

    def test_no_retry_stale_or_untrusted(self):
        for bad in (run(head_sha="b" * 40), run(event="pull_request"),
                    run(path=".github/workflows/release-stable-amd64.yml"),
                    run(head_repository={"full_name": "other/repo"})):
            self.assertEqual(self.decision([bad]), (None, 0, 0))

    def test_no_retry_after_newer_run_or_cap(self):
        for newer in (run(id=124, status="in_progress", conclusion=None),
                      run(id=124, conclusion="success"), run(id=124, run_attempt=3),
                      run(id=124, created_at="2026-12-05T18:42:18Z")):
            self.assertEqual(self.decision([run(), newer]), (None, 0, 0))
        self.assertEqual(self.decision([run(run_attempt=2)])[0], (123, SHA, 2, True))

    def test_output_contract_never_requests_retry_before_archive(self):
        cases = ((None, ""),
                 ((123, SHA, 1, False), f"archive_run_id=123\nsource={SHA}\nattempt=1\n"),
                 ((123, SHA, 2, True), f"run_id=123\nsource={SHA}\nattempt=2\n"))
        for decision, expected in cases:
            with self.subTest(decision=decision), tempfile.TemporaryDirectory() as tmp:
                output = Path(tmp) / "output"
                output.touch()
                with patch.dict(os.environ, {"GITHUB_REPOSITORY": r.archive.CONSUMER,
                                             "GITHUB_REF": "refs/heads/main",
                                             "GITHUB_OUTPUT": str(output)}), \
                     patch.object(r, "candidate", return_value=decision):
                    r.main()
                self.assertEqual(output.read_text(), expected)

    def test_exact_ready_incident_never_exposes_legacy_edge_retry_id(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "output"
            with patch.dict(os.environ, {"GITHUB_REPOSITORY": r.archive.CONSUMER,
                                         "GITHUB_REF": "refs/heads/main", "PUBLICATION_RUN": "123",
                                         "GITHUB_OUTPUT": str(output)}), \
                    patch.object(r, "candidate", return_value=(123, SHA, 1, True)):
                r.main()
            self.assertEqual(output.read_text(), f"ready_run_id=123\nsource={SHA}\nattempt=1\n")

    def test_wrong_ref_rejects_before_decision(self):
        with patch.dict(os.environ, {"GITHUB_REPOSITORY": r.archive.CONSUMER,
                                     "GITHUB_REF": "refs/heads/other"}), \
             patch.object(r, "candidate") as decision:
            with self.assertRaises(ValueError):
                r.main()
            decision.assert_not_called()

    def test_catalog_uses_current_immutable_ref(self):
        new_sha = "b" * 40
        with patch.object(r.archive, "github_read", return_value=(
                b'{"commit":{"sha":"' + new_sha.encode() + b'"}}')) as ref, \
             patch.object(r.archive, "read", return_value=b'{"sets":[]}') as raw:
            self.assertEqual(r.current_catalog("synthetic"), {"sets": []})
            ref.assert_called_once_with(r.archive.CATALOG_HEAD_API, r.archive.MAX_METADATA, "synthetic")
            raw.assert_called_once_with(r.CATALOG.format(sha=new_sha))

    def test_invalid_archive_ref_fails_closed(self):
        with patch.object(r.archive, "github_read", return_value=b'{"commit":{"sha":"main"}}'), \
             patch.object(r.archive, "read") as raw:
            with self.assertRaises(ValueError):
                r.current_catalog("synthetic")
            raw.assert_not_called()

    def test_unavailable_catalog_fails_closed(self):
        with patch.object(r.archive, "api", side_effect=[
                {"commit": {"sha": SHA}}, {"workflow_runs": [run()]}]), \
             patch.object(r.archive, "publication_missing", return_value={PAIR}), \
             patch.object(r, "current_catalog", side_effect=OSError("unavailable")):
            with self.assertRaises(OSError):
                r.candidate("synthetic", NOW)


if __name__ == "__main__":
    unittest.main()
