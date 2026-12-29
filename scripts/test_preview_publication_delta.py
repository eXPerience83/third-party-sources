from datetime import datetime, timedelta, timezone
import json
import unittest

import preview_publication_delta as preview


class PublicationDelta(unittest.TestCase):
    def setUp(self):
        self.now = datetime(2026, 12, 28, tzinfo=timezone.utc)
        self.revision = "a" * 40
        self.changes = (("bash", "5.3-2ubuntu1"), ("glibc", "2.43-2ubuntu2.9"))
        self.images = ("sha256:" + "b" * 64, "sha256:" + "c" * 64)
        self.request = dict(consumer="Remote", channel="edge", revision=self.revision,
                            run=17, images=self.images, sources=self.changes,
                            policy_sha256="d" * 64, candidate_sha256="e" * 64)
        workflow, path = preview.WORKFLOWS["edge"]
        self.run_data = dict(id=17, repository={"id": preview.REMOTE},
                             head_repository={"id": preview.REMOTE, "full_name": preview.CONSUMER},
                             head_sha=self.revision, head_branch="main", workflow_id=workflow, path=path,
                             actor={"id": preview.OWNER}, triggering_actor={"id": preview.OWNER},
                             event="workflow_dispatch", status="in_progress", run_attempt=1,
                             created_at=self.now.isoformat())
        self.evidence = dict(self.request, attempt=1)
        self.args = dict(request=self.request, run=self.run_data, evidence=self.evidence,
                         main=self.revision, now=self.now, covered={self.changes[0]: "1" * 64},
                         approved={self.changes[1]: "2" * 64})

    def check(self, **diff):
        return preview.preview(**{**self.args, **diff})

    def test_exact_delta(self):
        self.assertEqual(self.check(covered={**self.args["covered"], **self.args["approved"]}), ("covered", ()))
        self.assertEqual(self.check(approved={}), ("manual-review", self.changes[1:]))
        state, (fingerprint, delta) = self.check()
        self.assertEqual((state, delta), ("review-only", self.changes[1:]))
        self.assertEqual(len(fingerprint), 64)
        self.assertEqual(self.check(), self.check())
        images = (self.images[0], "sha256:" + "f" * 64)
        changed = self.check(request=dict(self.request, images=images),
                             evidence=dict(self.evidence, images=images))
        self.assertNotEqual(changed[1][0], fingerprint)

    def test_reject_mappings_in_both_matching_inputs(self):
        for key in ("policy_sha256", "candidate_sha256"):
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.check(request={**self.request, key: 1}, evidence={**self.evidence, key: 1})
        with self.assertRaises(ValueError):
            self.check(approved={self.changes[1]: None})
        for change in (dict(images=dict.fromkeys(self.images, "invalid")),
                       dict(sources=tuple(dict.fromkeys(item, "invalid") for item in self.changes)),
                       dict(sources=(("bash", 1),)), dict(images=(self.images[0], 1))):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.check(request={**self.request, **change}, evidence={**self.evidence, **change})

    def test_stable_requires_exact_accepted_edge(self):
        workflow, path = preview.WORKFLOWS["stable"]
        run = dict(self.run_data, workflow_id=workflow, path=path)
        request = dict(self.request, channel="stable")
        for accepted in (None, (self.revision, self.images[::-1]), ("f" * 40, self.images)):
            with self.assertRaises(ValueError):
                self.check(run=run, request=request, evidence=dict(request, attempt=1, accepted_edge=accepted))
        evidence = dict(request, attempt=1, accepted_edge=(self.revision, self.images))
        converted = json.loads(json.dumps(dict(run=dict(run, path=path + "@refs/heads/main"),
                                               request=request, evidence=evidence)))
        self.assertEqual(self.check(**converted)[0], "review-only")
        self.assertEqual(self.check(run=run, request=request, evidence=evidence)[0], "review-only")

    def test_exact_bounds(self):
        for count, result in ((5, "review-only"), (6, "manual-review")):
            pairs = tuple(("demo", str(i)) for i in range(count))
            self.assertEqual(self.check(request=dict(self.request, sources=pairs),
                                        evidence=dict(self.evidence, sources=pairs),
                                        covered={}, approved={pair: "1" * 64 for pair in pairs})[0], result)
        boundary = self.now - timedelta(hours=24)
        self.assertEqual(self.check(run=dict(self.run_data, created_at=boundary.isoformat()))[0], "review-only")
        with self.assertRaisesRegex(ValueError, "Stale publication"):
            self.check(run=dict(self.run_data, created_at=(boundary - timedelta(seconds=1)).isoformat()))

    def test_reject_confused_origin(self):
        for change in (dict(id=18), dict(run_attempt=2), dict(run_attempt=True), dict(event="push"), dict(event="schedule"),
                       dict(status="completed"), dict(path="other"), dict(head_branch="dev"),
                       dict(triggering_actor={"id": 367443821}), dict(repository={"id": 1}),
                       dict(head_repository={"id": 1}), dict(workflow_id=42)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.check(run={**self.run_data, **change})
        for change in (dict(busy=True), dict(main="f" * 40), dict(now=self.now + timedelta(hours=25))):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.check(**change)

    def test_reject_stale_or_arbitrary_evidence(self):
        for change in (dict(consumer="News"), dict(channel="beta"), dict(channel=[]),
                       dict(channel={}), dict(run=True), dict(extra=True)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.check(request={**self.request, **change})
        for change in (dict(sources=self.changes * 2), dict(sources=self.changes[:1]), dict(attempt=2), dict(attempt=True),
                       dict(candidate_sha256="0" * 64), dict(images=self.images[::-1]),
                       dict(policy_sha256="f" * 64), dict(run=18), dict(channel="stable")):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.check(evidence={**self.evidence, **change})


if __name__ == "__main__":
    unittest.main()
