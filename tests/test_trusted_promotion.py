import hashlib
import json
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import Mock, patch

from scripts.check_promotion import WORKLOAD_APPLICATION, approval_marker, fetch_candidate, render_promotion, verify_pull
from scripts.promote_image import registry_digest
from scripts.promotion_policy import CONFIG_REPOSITORY, CONTROL_PATH, VALUES_PATH, PolicyError
from test_promotion import (
    BASE_SHA, BLOCK, DIGEST, NEXT, PINNED_BASE, PINNED_CANDIDATE, PINNED_IMAGE,
    REVERTED_SHA, SOURCE, evidence, request,
)

HEAD, MERGE = "d" * 40, "e" * 40
BOT, REVIEWER = 11, 12
NOW = datetime(2026, 11, 26, tzinfo=timezone.utc)
RENDERED_IMAGE = f"ghcr.io/{SOURCE}@{DIGEST}"
IMAGE_ID = "sha256:" + "7" * 64


class TrustedPromotionTests(unittest.TestCase):
    def setUp(self):
        self.intent = request(expected_tag=PINNED_IMAGE.tag)
        self.proof = evidence(self.intent)
        self.proof["receipt"].update(
            published_at="2026-11-25T12:02:00+00:00",
            media_type="application/vnd.oci.image.manifest.v1+json",
            archive_sha256="a" * 64, image_id=IMAGE_ID, scanner_version="v0.76.2",
        )
        self.proof["run"].update(status="completed", run_started_at="2026-11-25T12:00:00Z",
                                 updated_at="2026-11-25T12:04:00Z")
        self.pull = {
            "number": 10, "state": "open", "draft": False, "mergeable": True,
            "merge_commit_sha": MERGE, "user": {"id": BOT, "type": "Bot"},
            "base": {"sha": BASE_SHA, "ref": "main", "repo": {"full_name": CONFIG_REPOSITORY}},
            "head": {"sha": HEAD, "ref": f"promotion/workload-api/g1-{NEXT}",
                     "repo": {"full_name": CONFIG_REPOSITORY}},
        }
        self.proposed = PINNED_CANDIDATE
        self.base_control = {"generation": 1, "frozen": False, "request": self.intent,
                             "blocked_images": BLOCK}
        self.head_control = self.base_control
        self.parents = f"{MERGE} {BASE_SHA} {HEAD}"
        self.paths = VALUES_PATH
        self.jobs = [{"name": name, "conclusion": "success",
                      "steps": [{"name": step, "conclusion": "success"} for step in names]}
                     for name, names in (
                         ("Build and smoke", ["Build image", "Test HTTP endpoints", "Upload tested image"]),
                         ("Scan image", ["Verify image archive", "Scan image with Trivy", "Scan image secrets",
                                         "Generate SBOM from tested image", "Upload image SBOM"]),
                         ("Publish image", ["Verify image archive", "Load the scanned image",
                                            "Publish image to GHCR", "Upload verified publication receipt"]),
                     )]
        self.review = {
            "id": 101, "submitted_at": "2026-11-26T00:00:00Z",
            "state": "APPROVED", "commit_id": HEAD, "user": {"id": REVIEWER, "type": "User"},
            "body": approval_marker(10, BASE_SHA, HEAD, MERGE, self.intent, RENDERED_IMAGE),
        }

    def verify(self, reviews=None, *, review_reads=None, candidates=None, fetch=None, **expected):
        config, source = Mock(), Mock()
        sequences = iter(review_reads) if review_reads is not None else None
        pulls = iter(candidates) if candidates is not None else None

        def config_response(repo, path, *, with_links=False):
            self.assertEqual(repo, CONFIG_REPOSITORY)
            if path == "pulls/10":
                return self.pull if pulls is None else next(pulls)
            if path == "branches/main":
                return {"protected": True, "commit": {"sha": BASE_SHA}}
            if path == "pulls/10/reviews?per_page=100&page=1":
                self.assertTrue(with_links)
                listing = next(sequences) if sequences is not None else ([self.review] if reviews is None else reviews)
                return listing, []
            if path.startswith("pulls?state=closed"):
                return []
            self.fail(f"Unexpected config API endpoint {path}")

        config.get.side_effect = config_response
        source.head.return_value = self.proof["source_tip"]
        source.receipt.return_value = self.proof["receipt"]
        source.get.side_effect = lambda repo, path: {
            "branches/main": {"protected": True, "commit": {"sha": self.proof["source_tip"]}},
            "actions/runs/42": self.proof["run"],
            "actions/runs/42/attempts/1": self.proof["run"],
            "actions/runs/42/attempts/1/jobs?per_page=100": {
                "total_count": len(self.jobs), "jobs": self.jobs,
            },
        }[path]
        objects = {
            ("rev-list", "--parents", "-n", "1", MERGE): self.parents,
            ("diff", "--no-renames", "--name-only", "-z", BASE_SHA, MERGE): self.paths,
            ("show", f"{BASE_SHA}:{VALUES_PATH}"): PINNED_BASE,
            ("show", f"{MERGE}:{VALUES_PATH}"): self.proposed,
            ("show", f"{BASE_SHA}:{CONTROL_PATH}"): json.dumps(self.base_control),
            ("show", f"{MERGE}:{CONTROL_PATH}"): json.dumps(self.head_control),
        }
        with (
            patch("scripts.check_promotion.git", side_effect=lambda _, *args: objects[args]),
            patch("scripts.check_promotion.render_promotion", return_value=RENDERED_IMAGE) as render,
            patch("scripts.check_promotion.registry_digest", return_value=self.proof["observed_digest"]),
        ):
            result = verify_pull(Path("."), config, source, 10, BASE_SHA, {REVIEWER}, BOT,
                                 now=NOW, fetch=fetch, **expected)
        render.assert_called_once_with(Path("."), MERGE, NEXT)
        source.receipt.assert_called_once()
        self.assertEqual([call.args for call in config.get.call_args_list if call.kwargs.get("with_links")],
                         [(CONFIG_REPOSITORY, "pulls/10/reviews?per_page=100&page=1")] * 2)
        return result

    def test_verified_candidate(self):
        self.assertEqual(self.verify(), ("promotion", MERGE))

    def test_fresh_refresh_observes_approval_after_initial_failure(self):
        with self.assertRaisesRegex(PolicyError, "Independent approval of exact candidate required"):
            self.verify([])
        self.assertEqual(self.verify(expected_merge=MERGE), ("promotion", MERGE))

    def test_approval_revoked_during_verification_is_rejected(self):
        for state in ("DISMISSED", "CHANGES_REQUESTED"):
            with self.subTest(state=state), self.assertRaisesRegex(
                PolicyError, "Independent approval changed during verification",
            ):
                revoked = self.review | {"state": state}
                self.verify(review_reads=[[self.review], [revoked]])

    def test_stale_event_head_or_dispatch_merge_is_rejected_before_fetch(self):
        fetch = Mock()
        with self.assertRaisesRegex(PolicyError, "PR head no longer matches the event"):
            self.verify(fetch=fetch, expected_head="f" * 40)
        with self.assertRaisesRegex(PolicyError, "PR merge candidate no longer matches the refresh input"):
            self.verify(fetch=fetch, expected_merge="f" * 40)
        fetch.assert_not_called()

    def test_candidate_changed_while_run_was_in_progress(self):
        for updated in ({"merge_commit_sha": "f" * 40}, {"head": self.pull["head"] | {"sha": "f" * 40}}):
            with self.subTest(updated=updated), self.assertRaisesRegex(PolicyError, "candidate changed during"):
                self.verify(candidates=[self.pull, self.pull | updated])
        moved_base = self.pull | {"base": self.pull["base"] | {"sha": "f" * 40}}
        with self.assertRaisesRegex(PolicyError, "checked-out protected main"):
            self.verify(candidates=[self.pull, moved_base])

    def test_closed_draft_and_missing_candidate_are_rejected(self):
        for candidate, reason in (
            (self.pull | {"state": "closed"}, "open, mergeable candidate"),
            (self.pull | {"draft": True}, "non-draft PR"),
            (None, "Malformed GitHub candidate response"),
            (self.pull | {"head": None}, "Malformed GitHub candidate response"),
        ):
            with self.subTest(reason=reason), self.assertRaisesRegex(PolicyError, reason):
                self.verify(candidates=[candidate])

    def test_wrong_reviewer_cannot_approve_exact_candidate(self):
        with self.assertRaisesRegex(PolicyError, "Independent approval of exact candidate required"):
            self.verify([self.review | {"user": {"id": 99, "type": "User"}}])

    def test_candidate_enclosing_workflow_change_is_rejected(self):
        self.paths = f"{VALUES_PATH}\0.github/workflows/trusted-promotion.yml\0"
        with self.assertRaisesRegex(PolicyError, "Promotion must change only the values file"):
            self.verify()

    def test_approval_for_other_head_base_or_merge_is_rejected(self):
        other = "f" * 40
        for base, head, merge, image in (
            (other, HEAD, MERGE, RENDERED_IMAGE),
            (BASE_SHA, other, MERGE, RENDERED_IMAGE),
            (BASE_SHA, HEAD, other, RENDERED_IMAGE),
            (BASE_SHA, HEAD, MERGE, f"ghcr.io/{SOURCE}:{NEXT}"),
        ):
            with self.subTest(base=base, head=head, merge=merge, image=image), \
                 self.assertRaisesRegex(PolicyError, "Independent approval of exact candidate"):
                self.verify([self.review | {"body": approval_marker(
                    10, base, head, merge, self.intent, image,
                )}])

    def test_unresolved_or_modified_candidate_is_rejected(self):
        self.pull["mergeable"] = None
        with self.assertRaisesRegex(PolicyError, "mergeable candidate"):
            self.verify()
        self.pull["mergeable"] = True
        self.parents = f"{MERGE} {BASE_SHA} {'f' * 40}"
        with self.assertRaisesRegex(PolicyError, "does not match the trusted base"):
            self.verify()

    def test_fetched_ref_must_match_the_github_merge_object(self):
        with (
            patch("scripts.check_promotion.subprocess.run") as run,
            patch("scripts.check_promotion.git", return_value="f" * 40),
            self.assertRaisesRegex(PolicyError, "Fetched merge object"),
        ):
            fetch_candidate(Path("."), 10, MERGE, "fixture")
        self.assertEqual(run.call_args.args[0][-1], "refs/pull/10/merge")
        self.assertNotIn("fixture", " ".join(run.call_args.args[0]))

    def test_stale_base_or_wrong_review_head_is_rejected(self):
        review = self.review | {"commit_id": "f" * 40}
        with self.assertRaisesRegex(PolicyError, "Independent approval of exact candidate"):
            self.verify([review])
        self.pull["base"]["sha"] = "f" * 40
        with self.assertRaisesRegex(PolicyError, "checked-out protected main"):
            self.verify()

    def test_receipt_cannot_be_replayed_or_used_for_another_digest(self):
        self.proof["receipt"]["published_at"] = "2026-10-01T00:00:00Z"
        with self.assertRaisesRegex(PolicyError, "receipt is stale"):
            self.verify()
        self.proof["receipt"]["published_at"] = "2026-11-25T12:02:00Z"
        self.proof["observed_digest"] = "sha256:" + "f" * 64
        with self.assertRaisesRegex(PolicyError, "registry digest mismatch"):
            self.verify()

    def test_missing_failed_or_skipped_job_is_rejected(self):
        jobs = self.jobs
        for invalid in (jobs[:-1], jobs[:-1] + [jobs[-1] | {"conclusion": "failure"}],
                        [jobs[0], jobs[1] | {"conclusion": "skipped"}, jobs[2]]):
            self.jobs = invalid
            with self.subTest(jobs=invalid), self.assertRaisesRegex(PolicyError, "job is missing"):
                self.verify()

    def test_successful_job_cannot_hide_missing_or_skipped_scan_evidence(self):
        steps = self.jobs[1]["steps"]
        for name in ("Scan image with Trivy", "Scan image secrets",
                     "Generate SBOM from tested image", "Upload image SBOM"):
            for conclusion in (None, "skipped"):
                self.jobs[1]["steps"] = [
                    step if step["name"] != name else step | {"conclusion": conclusion}
                    for step in steps if step["name"] != name or conclusion is not None
                ]
                with self.subTest(name=name, conclusion=conclusion), self.assertRaisesRegex(PolicyError, "step"):
                    self.verify()

    def test_receipt_from_superseded_workflow_attempt_is_rejected(self):
        self.proof["run"]["run_attempt"] = 2
        with self.assertRaisesRegex(PolicyError, "stale or incomplete"):
            self.verify()

    def test_historical_v2_and_same_pr_approval_are_rejected(self):
        self.base_control = self.base_control | {"request": request(REVERTED_SHA)}
        with self.assertRaisesRegex(PolicyError, "Candidate is blocked"):
            self.verify()
        self.base_control = self.base_control | {"request": None, "frozen": True, "generation": 0}
        self.paths = f"{CONTROL_PATH}\0{VALUES_PATH}"
        with self.assertRaisesRegex(PolicyError, "Rollback"):
            self.verify()

    def test_pr_author_or_dismissed_review_does_not_authorize(self):
        with self.assertRaisesRegex(PolicyError, "Independent approval of exact candidate"):
            self.verify([self.review | {"user": {"id": BOT, "type": "Bot"}}])
        with self.assertRaisesRegex(PolicyError, "Independent approval of exact candidate"):
            self.verify([self.review | {"state": "DISMISSED"}])

    def test_promotion_guard_workflow_checks_out_only_trusted_base(self):
        import yaml

        workflow = yaml.load(Path(".github/workflows/trusted-promotion.yml").read_bytes(), Loader=yaml.BaseLoader)
        self.assertEqual(set(workflow["on"]), {"pull_request_target", "workflow_dispatch"})
        trusted = workflow["jobs"]["trusted-promotion"]
        checkout = next(step for step in trusted["steps"] if step.get("uses", "").startswith("actions/checkout@"))
        self.assertEqual(checkout["with"]["ref"], "${{ github.sha }}")
        self.assertEqual(checkout["with"]["persist-credentials"], "false")
        self.assertEqual(trusted["permissions"], {"contents": "read", "pull-requests": "read"})
        self.assertEqual(workflow["permissions"], {})
        self.assertEqual(trusted["environment"], "promotion-verification")
        self.assertEqual(trusted["steps"][0]["name"], "Require protected main before checkout")
        self.assertIn('"$GITHUB_REF" == "refs/heads/main"', trusted["steps"][0]["run"])
        self.assertFalse(any("head.sha" in step.get("with", {}).get("ref", "") for step in trusted["steps"]))

    def test_registry_verifies_raw_manifest_and_scanned_config_id(self):
        media_type = self.proof["receipt"]["media_type"]
        body = json.dumps({"mediaType": media_type, "config": {"digest": IMAGE_ID}}).encode()
        identity = Mock(sha=NEXT, digest="sha256:" + hashlib.sha256(body).hexdigest())
        result = Mock(stdout=body)
        with patch("scripts.promote_image.subprocess.run", return_value=result) as runner:
            self.assertEqual(registry_digest(identity, media_type=media_type, image_id=IMAGE_ID), identity.digest)
            self.assertEqual(runner.call_count, 2)
            with self.assertRaisesRegex(PolicyError, "scanned image ID"):
                registry_digest(identity, media_type=media_type, image_id="sha256:" + "f" * 64)
            result.stdout = body + b" "
            with self.assertRaisesRegex(PolicyError, "manifest bytes"):
                registry_digest(identity, media_type=media_type, image_id=IMAGE_ID)

    def test_render_binds_git_values_and_rejects_extra_workloads(self):
        root = Path(".")
        blobs = {path.relative_to(root).as_posix(): path.read_text(encoding="utf-8")
                 for path in (root / "apps/workload-api").rglob("*") if path.is_file()}
        blobs[VALUES_PATH] = self.proposed
        rows = {f"{index:040x}": item for index, item in enumerate(blobs.items(), 1)}

        def blob(_, operation, *args):
            if operation == "show":
                self.assertEqual(args, (f"{MERGE}:{WORKLOAD_APPLICATION}",))
                return (root / WORKLOAD_APPLICATION).read_text(encoding="utf-8")
            if operation == "ls-tree":
                return "\0".join(f"100644 blob {sha}\t{row[0]}" for sha, row in rows.items())
            if operation == "cat-file":
                content = rows[args[-1]][1]
                return str(len(content.encode())) if args[0] == "-s" else content
            self.fail(f"Unexpected Git operation {operation}")

        with patch("scripts.check_promotion.git", side_effect=blob):
            self.assertEqual(render_promotion(root, MERGE, NEXT), RENDERED_IMAGE)
            with self.assertRaisesRegex(PolicyError, "different image"):
                render_promotion(root, MERGE, "f" * 40)
            manifest = ("kind: Deployment\nmetadata: {name: workload-api}\n---\n"
                        "kind: Service\nmetadata: {name: workload-api}\n---\n"
                        "kind: Job\nmetadata: {name: other}\n")
            with patch("scripts.check_promotion.subprocess.check_output", return_value=manifest):
                with self.assertRaisesRegex(PolicyError, "unexpected object"):
                    render_promotion(root, MERGE, NEXT)
