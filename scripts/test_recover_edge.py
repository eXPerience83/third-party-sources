from datetime import datetime, timezone
import unittest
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
             patch.object(r.archive, "read", return_value=b"{}"), \
             patch.object(r.archive, "catalog_pairs", return_value=available) as catalog:
            result = r.candidate("synthetic", NOW)
            self.assertEqual(api.call_count, 2)
            self.assertTrue(all(c.args[1] == "synthetic" for c in api.call_args_list))
            return result, failure.call_count, catalog.call_count

    def test_ready_only_when_all_sources_verified(self):
        self.assertEqual(self.decision([run()]), ((123, SHA, 1), 1, 1))
        self.assertEqual(self.decision([run()], available=set()), (None, 1, 1))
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
        self.assertEqual(self.decision([run(run_attempt=2)])[0], (123, SHA, 2))

    def test_unavailable_catalog_fails_closed(self):
        with patch.object(r.archive, "api", side_effect=[
                {"commit": {"sha": SHA}}, {"workflow_runs": [run()]}]), \
             patch.object(r.archive, "publication_missing", return_value={PAIR}), \
             patch.object(r.archive, "read", side_effect=OSError("unavailable")):
            with self.assertRaises(OSError):
                r.candidate("synthetic", NOW)


if __name__ == "__main__":
    unittest.main()
