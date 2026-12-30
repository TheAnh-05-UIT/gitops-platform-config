import hashlib
import json
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import Mock, patch

from scripts.check_promotion import approval_marker, fetch_candidate, render_promotion, verify_pull
from scripts.promote_image import registry_digest
from scripts.promotion_policy import CONFIG_REPOSITORY, CONTROL_PATH, VALUES_PATH, WORKLOAD_API, PolicyError, receipt_text
from test_promotion import (
    BASE_SHA, BLOCK, DIGEST, IMAGE_ID, NEXT, PINNED_BASE, PINNED_CANDIDATE, PINNED_IMAGE, RECEIPT_PATH,
    REVERTED_SHA, SOURCE, receipt_for, request, run_for,
)

HEAD, MERGE = "d" * 40, "e" * 40
BOT, REVIEWER = 11, 12
NOW = datetime(2026, 11, 26, tzinfo=timezone.utc)
RENDERED_IMAGE = f"ghcr.io/{SOURCE}@{DIGEST}"


class TrustedPromotionTests(unittest.TestCase):
    def setUp(self):
        self.intent = request(expected_tag=PINNED_IMAGE.tag)
        self.receipt = receipt_for(self.intent)
        self.stored = self.receipt
        self.proof = {"source_tip": NEXT, "receipt": self.receipt, "run": run_for(self.intent)}
        self.registry_error = None
        self.ancestor = NEXT
        self.pull = {
            "number": 10, "state": "open", "draft": False, "mergeable": True,
            "merge_commit_sha": MERGE, "user": {"id": BOT, "type": "Bot"},
            "base": {"sha": BASE_SHA, "ref": "main", "repo": {"full_name": CONFIG_REPOSITORY}},
            "head": {"sha": HEAD, "ref": f"promotion/workload-api/g1-{NEXT}",
                     "repo": {"full_name": CONFIG_REPOSITORY}},
        }
        self.proposed = PINNED_CANDIDATE
        self.base_control = {"generation": 0, "frozen": False, "request": None, "blocked_images": BLOCK}
        self.head_control = self.base_control | {"generation": 1, "request": self.intent}
        self.parents = f"{MERGE} {BASE_SHA} {HEAD}"
        self.changes = {VALUES_PATH: "M", CONTROL_PATH: "M", RECEIPT_PATH: "A"}
        self.jobs = [{"name": name, "conclusion": "success",
                      "steps": [{"name": step, "conclusion": "success"} for step in names]}
                     for name, names in (
                         ("workload-api / Build and smoke", ["Build image", "Test the running image", "Upload tested image"]),
                         ("workload-api / Scan image", ["Verify image archive", "Scan image with Trivy", "Scan image secrets",
                                         "Generate SBOM from tested image", "Upload image SBOM"]),
                         ("workload-api / Publish image", ["Verify image archive", "Load the scanned image",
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
            "actions/workflows/ci.yml/runs?branch=main&event=push&per_page=1":
                {"workflow_runs": [{"head_sha": self.proof["source_tip"]}]},
            f"compare/{NEXT}...{self.proof['source_tip']}": {"merge_base_commit": {"sha": self.ancestor}},
            "actions/runs/42": self.proof["run"],
            "actions/runs/42/attempts/1": self.proof["run"],
            "actions/runs/42/attempts/1/jobs?per_page=100": {
                "total_count": len(self.jobs), "jobs": self.jobs,
            },
        }[path]
        objects = {
            ("rev-list", "--parents", "-n", "1", MERGE): self.parents,
            ("diff", "--no-renames", "--raw", "--no-abbrev", "-z", BASE_SHA, MERGE):
                "".join(f":100644 100644 {'0' * 40} {'0' * 40} {kind}\0{path}\0" for path, kind in self.changes.items()),
            ("ls-tree", "--name-only", MERGE, "--", RECEIPT_PATH): RECEIPT_PATH if self.stored else "",
            ("show", f"{MERGE}:{RECEIPT_PATH}"): self.stored and receipt_text(self.stored),
            ("show", f"{BASE_SHA}:{RECEIPT_PATH}"): self.stored and receipt_text(self.stored),
            ("show", f"{BASE_SHA}:{VALUES_PATH}"): PINNED_BASE,
            ("show", f"{MERGE}:{VALUES_PATH}"): self.proposed,
            ("show", f"{BASE_SHA}:{CONTROL_PATH}"): json.dumps(self.base_control),
            ("show", f"{MERGE}:{CONTROL_PATH}"): json.dumps(self.head_control),
        }
        with (
            patch("scripts.check_promotion.git", side_effect=lambda _, *args: objects[args]),
            patch.dict("scripts.check_promotion.CATALOG", {"workload-api": WORKLOAD_API}, clear=True),
            patch("scripts.check_promotion.render_promotion", return_value=RENDERED_IMAGE) as render,
            patch("scripts.check_promotion.registry_digest", side_effect=self.registry_error) as registry,
        ):
            result = verify_pull(Path("."), config, source, 10, BASE_SHA, {REVIEWER}, BOT,
                                 now=NOW, fetch=fetch, **expected)
        render.assert_called_once_with(Path("."), MERGE, NEXT, WORKLOAD_API)
        registry.assert_called_once()
        self.assertEqual(source.receipt.call_count, 1 if self.intent["mode"] == "promote" else 0)
        self.assertEqual([call.args for call in config.get.call_args_list if call.kwargs.get("with_links")],
                         [(CONFIG_REPOSITORY, "pulls/10/reviews?per_page=100&page=1")] * 2)
        return result

    def test_verified_candidate(self):
        self.assertEqual(self.verify(), ("release", MERGE))

    def test_fresh_refresh_observes_approval_after_initial_failure(self):
        with self.assertRaisesRegex(PolicyError, "Independent approval of exact candidate required"):
            self.verify([])
        self.assertEqual(self.verify(expected_merge=MERGE), ("release", MERGE))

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
        self.changes[".github/workflows/trusted-promotion.yml"] = "M"
        with self.assertRaisesRegex(PolicyError, "changes only the control, values"):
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

    def test_old_receipt_is_rejected(self):
        self.receipt["published_at"] = "2026-10-01T00:00:00Z"
        with self.assertRaisesRegex(PolicyError, "receipt is stale"):
            self.verify()

    def test_forged_receipt_is_compared_with_the_original(self):
        for change in ({"archive_sha256": "b" * 64}, {"image_id": "sha256:" + "8" * 64},
                       {"published_at": "2026-11-25T12:03:00+00:00"}):
            self.stored = self.receipt | change
            with self.subTest(change=change), self.assertRaisesRegex(PolicyError, "differs from the original"):
                self.verify()

    def test_registry_digest_mismatch_is_rejected(self):
        self.registry_error = PolicyError("Registry manifest bytes, media type or scanned image ID do not match")
        with self.assertRaisesRegex(PolicyError, "Registry manifest bytes"):
            self.verify()

    def test_release_of_an_outdated_source_is_rejected(self):
        self.proof["source_tip"] = "9" * 40
        with self.assertRaisesRegex(PolicyError, "newer commit of this service"):
            self.verify()

    def repromotion(self):
        blocks = BLOCK + [{"sha": NEXT, "digest": DIGEST, "reason": "Lab rollback"}]
        self.intent = self.intent | {"mode": "repromote", "replaces_blocks": [NEXT]}
        self.base_control = self.base_control | {"frozen": True, "blocked_images": blocks}
        self.head_control = self.head_control | {"request": self.intent, "blocked_images": blocks}
        del self.changes[RECEIPT_PATH]
        self.review["body"] = approval_marker(10, BASE_SHA, HEAD, MERGE, self.intent, RENDERED_IMAGE)

    def test_repromotion_uses_the_stored_receipt_after_the_artifact_expired(self):
        self.repromotion()
        self.receipt["published_at"] = "2026-01-01T00:00:00+00:00"
        self.proof.update(source_tip="9" * 40, receipt=None)
        self.assertEqual(self.verify(), ("release", MERGE))

    def test_repromotion_still_checks_registry_ancestry_and_receipt(self):
        self.repromotion()
        self.registry_error = PolicyError("Registry manifest bytes changed")
        with self.assertRaisesRegex(PolicyError, "Registry manifest bytes"):
            self.verify()
        self.registry_error = None
        self.proof["source_tip"], self.ancestor = "9" * 40, "8" * 40
        with self.assertRaisesRegex(PolicyError, "not part of workload main"):
            self.verify()
        self.stored = None
        with self.assertRaisesRegex(PolicyError, "needs the stored receipt"):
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

    def test_blocked_image_and_frozen_control_are_rejected(self):
        accepted = self.head_control
        self.head_control = accepted | {"request": request(REVERTED_SHA)}
        with self.assertRaisesRegex(PolicyError, "Candidate is blocked"):
            self.verify()
        self.head_control = accepted
        self.base_control = self.base_control | {"frozen": True}
        with self.assertRaisesRegex(PolicyError, "frozen"):
            self.verify()

    def test_only_the_configured_bot_can_open_a_release(self):
        for user in ({"id": BOT + 1, "type": "Bot"}, {"id": BOT, "type": "User"}, None):
            self.pull["user"] = user
            with self.subTest(user=user), self.assertRaisesRegex(PolicyError, "configured bot"):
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
                self.assertEqual(args, (f"{MERGE}:{WORKLOAD_API.application_path}",))
                return (root / WORKLOAD_API.application_path).read_text(encoding="utf-8")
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
