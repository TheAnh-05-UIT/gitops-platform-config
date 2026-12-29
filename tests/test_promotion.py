import io
import hashlib
import json
import unittest
import urllib.error
import zipfile
from pathlib import Path
from unittest.mock import Mock, patch

from scripts.promotion_policy import (
    CONFIG_REPOSITORY, CONTROL_PATH, IMAGE_REPOSITORY, REVERTED_SHA, VALUES_PATH, WORKLOAD_API, ImageIdentity,
    PolicyError, guard, image_identity, patch_image, read_receipt, read_state, receipt_text, validate_rendered,
)
from scripts.check_promotion import check_merge
from scripts.promote_image import (
    ApiFailure, GitHubReader, check_rejection_history, verify_run,
)


V1 = "97172600d3b87dded805e942d6e247190a0827e1"
NEXT = "a" * 40
DIGEST = "sha256:" + "b" * 64
BASE_SHA = "c" * 40
IMAGE_ID = "sha256:" + "7" * 64
SOURCE = "theanh-05-uit/gitops-platform-workload-api"
BLOCK = [{"sha": REVERTED_SHA, "digest": None, "reason": "Config PR #3"}]
PINNED_BASE = (Path(__file__).resolve().parents[1] / VALUES_PATH).read_bytes().decode()
PINNED_IMAGE = image_identity(PINNED_BASE)
PINNED_CANDIDATE = PINNED_BASE.replace(f'tag: "{PINNED_IMAGE.tag}"', f'tag: "{NEXT}"').replace(
    f'digest: "{PINNED_IMAGE.digest}"', f'digest: "{DIGEST}"',
)


def request(sha=NEXT, generation=1, mode="promote", **overrides):
    return {
        "id": f"workload-api-g{generation}", "mode": mode, "sha": sha,
        "digest": DIGEST, "run_id": 42, "run_attempt": 1,
        "expected_tag": V1, "decision": "Reviewed lab candidate",
        "replaces_blocks": [REVERTED_SHA] if mode == "repromote" else [],
    } | overrides


def control(candidate=None, generation=0, frozen=False, blocks=BLOCK):
    return read_state({
        "generation": generation, "frozen": frozen, "request": candidate,
        "blocked_images": blocks,
    })


def receipt_for(candidate, **overrides):
    return {
        "version": 1, "repository": SOURCE, "workflow": ".github/workflows/ci.yml",
        "sha": candidate["sha"], "run_id": 42, "run_attempt": 1,
        "image": f"{IMAGE_REPOSITORY}:{candidate['sha']}", "digest": candidate["digest"],
        "published_at": "2026-11-25T12:02:00+00:00",
        "media_type": "application/vnd.oci.image.manifest.v1+json",
        "archive_sha256": "a" * 64, "image_id": IMAGE_ID, "scanner_version": "v0.76.2",
    } | overrides


def run_for(candidate):
    return {
        "id": 42, "run_attempt": 1, "path": ".github/workflows/ci.yml",
        "head_sha": candidate["sha"], "head_branch": "main", "status": "completed",
        "event": "push", "conclusion": "success", "head_repository": {"full_name": SOURCE},
        "run_started_at": "2026-11-25T12:00:00Z", "updated_at": "2026-11-25T12:04:00Z",
    }


RECEIPT_PATH = WORKLOAD_API.receipt_path(NEXT)
RELEASE_PATHS = {CONTROL_PATH, VALUES_PATH, RECEIPT_PATH}


class PromotionTests(unittest.TestCase):
    def setUp(self):
        self.candidate = request(expected_tag=PINNED_IMAGE.tag)
        self.base = control()
        self.state = control(self.candidate, 1)
        self.receipt = receipt_for(self.candidate)

    def release(self, base=None, proposed=None, old=PINNED_BASE, new=PINNED_CANDIDATE, paths=RELEASE_PATHS, **kwargs):
        state = proposed or self.state
        kwargs = {"head_ref": state.request and state.request.branch, "receipt": self.receipt} | kwargs
        return guard(base or self.base, state, old, new, paths, **kwargs)

    def test_one_pull_request_carries_request_image_and_receipt(self):
        self.assertEqual(self.release(), "release")
        self.assertEqual(self.state.request.branch, f"promotion/workload-api/g1-{NEXT}")
        old, new = (text.replace("\n", "\r\n") for text in (PINNED_BASE, PINNED_CANDIDATE))
        self.assertEqual(self.release(old=old, new=new), "release")

    def test_image_change_without_its_request_is_rejected(self):
        for base, proposed in ((self.base, self.base), (self.state, self.state)):
            with self.subTest(base=base.generation), self.assertRaisesRegex(PolicyError, "same pull request"):
                self.release(base, proposed, paths={VALUES_PATH}, head_ref=self.state.request.branch)

    def test_request_without_its_image_is_rejected(self):
        with self.assertRaisesRegex(PolicyError, "must change the image"):
            self.release(new=PINNED_BASE, paths={CONTROL_PATH})

    def test_missing_or_mismatched_receipt_is_rejected(self):
        with self.assertRaisesRegex(PolicyError, "needs the stored receipt"):
            self.release(receipt=None)
        for change in ({"sha": "d" * 40}, {"digest": "sha256:" + "e" * 64}, {"run_id": 43}, {"run_attempt": 2}):
            with self.subTest(change=change), self.assertRaisesRegex(PolicyError, "does not match the release"):
                self.release(receipt=self.receipt | change)

    def test_stored_receipt_has_one_strict_form(self):
        self.assertEqual(read_receipt(receipt_text(self.receipt)), self.receipt)
        for text in ("{", "[]", json.dumps(self.receipt), receipt_text(self.receipt) + " "):
            with self.subTest(text=text[:20]), self.assertRaises(PolicyError):
                read_receipt(text)
        for change in (
            {"version": 2}, {"version": True}, {"repository": "other/repository"}, {"workflow": "other.yml"},
            {"sha": "short"}, {"digest": "sha256:short"}, {"image": f"{IMAGE_REPOSITORY}:{'d' * 40}"},
            {"run_id": 0}, {"run_attempt": "1"}, {"media_type": "application/vnd.oci.image.index.v1+json"},
            {"archive_sha256": ""}, {"image_id": None}, {"scanner_version": "v0.1.0"}, {"extra": 1},
        ):
            with self.subTest(change=change), self.assertRaises(PolicyError):
                read_receipt(receipt_text(self.receipt | change))

    def test_run_must_be_the_successful_publication(self):
        candidate = self.state.request
        verify_run(candidate, run_for(self.candidate))
        for change in (
            {"conclusion": "failure"}, {"run_attempt": 2}, {"event": "pull_request"}, {"head_branch": "topic"},
            {"path": ".github/workflows/other.yml"}, {"head_sha": "d" * 40},
            {"head_repository": {"full_name": "fork/repository"}}, {"head_repository": None},
        ):
            with self.subTest(change=change), self.assertRaises(PolicyError):
                verify_run(candidate, run_for(self.candidate) | change)

    def test_generation_and_expected_image_must_be_current(self):
        with self.assertRaisesRegex(PolicyError, "advance one generation"):
            self.release(base=control(generation=1, frozen=True))
        with self.assertRaisesRegex(PolicyError, "does not match the release request"):
            self.release(proposed=control(request(), 1))
        with self.assertRaisesRegex(PolicyError, "generation"):
            self.release(head_ref=f"promotion/workload-api/g2-{NEXT}")

    def test_release_cannot_touch_other_files_values_or_blocks(self):
        for paths in (RELEASE_PATHS | {"apps/workload-api/Chart.yaml"}, RELEASE_PATHS - {RECEIPT_PATH},
                      RELEASE_PATHS | {".github/workflows/trusted-promotion.yml"}):
            with self.subTest(paths=paths), self.assertRaisesRegex(PolicyError, "changes only the control"):
                self.release(paths=paths)
        with self.assertRaisesRegex(PolicyError, "unrelated values"):
            self.release(new=PINNED_CANDIDATE.replace("replicaCount: 2", "replicaCount: 3"))
        extra = BLOCK + [{"sha": "d" * 40, "digest": None, "reason": "Unrelated"}]
        with self.assertRaisesRegex(PolicyError, "block list"):
            self.release(proposed=control(self.candidate, 1, blocks=extra))

    def test_frozen_control_stops_a_release_but_not_a_reviewed_repromotion(self):
        frozen = control(frozen=True)
        with self.assertRaisesRegex(PolicyError, "frozen"):
            self.release(base=frozen)
        candidate = request(REVERTED_SHA, mode="repromote", expected_tag=PINNED_IMAGE.tag)
        values = patch_image(PINNED_BASE, ImageIdentity(REVERTED_SHA, DIGEST))
        stored = receipt_for(candidate)
        paths = {CONTROL_PATH, VALUES_PATH}
        self.assertEqual(self.release(frozen, control(candidate, 1), new=values, paths=paths, receipt=stored), "release")
        with self.assertRaisesRegex(PolicyError, "changes only the control"):
            self.release(frozen, control(candidate, 1), new=values, receipt=stored,
                         paths=paths | {WORKLOAD_API.receipt_path(REVERTED_SHA)})

    def test_blocked_image_requires_explicit_repromotion(self):
        with self.assertRaises(PolicyError):
            control(request(REVERTED_SHA), 1)
        with self.assertRaises(PolicyError):
            control(request(REVERTED_SHA, mode="repromote") | {"replaces_blocks": []}, 1)

    def test_control_only_changes_can_freeze_unfreeze_and_block(self):
        frozen = control(generation=2, frozen=True)
        self.assertEqual(guard(self.state, frozen, PINNED_BASE, PINNED_BASE, {CONTROL_PATH}), "control")
        self.assertEqual(guard(frozen, control(generation=3), PINNED_BASE, PINNED_BASE, {CONTROL_PATH}), "control")
        with self.assertRaisesRegex(PolicyError, "only the control file"):
            guard(self.state, frozen, PINNED_BASE, PINNED_BASE, {CONTROL_PATH, RECEIPT_PATH})
        with self.assertRaisesRegex(PolicyError, "only by a release"):
            guard(self.state, self.state, PINNED_BASE, PINNED_BASE, {RECEIPT_PATH})

    def test_blocks_cannot_be_removed(self):
        base = control(blocks=BLOCK + [{"sha": "d" * 40, "digest": None, "reason": "Known bad"}])
        with self.assertRaisesRegex(PolicyError, "cannot be removed"):
            guard(base, control(generation=1, frozen=True), PINNED_BASE, PINNED_BASE, {CONTROL_PATH})

    def test_rollback_freezes_and_blocks_the_withdrawn_image(self):
        blocks = BLOCK + [{"sha": NEXT, "digest": DIGEST, "reason": "Lab rollback"}]
        rollback = control(generation=2, frozen=True, blocks=blocks)
        paths = {VALUES_PATH, CONTROL_PATH}
        self.assertEqual(guard(self.state, rollback, PINNED_CANDIDATE, PINNED_BASE, paths, {PINNED_IMAGE}), "rollback")
        with self.assertRaisesRegex(PolicyError, "trusted config history"):
            guard(self.state, rollback, PINNED_CANDIDATE, PINNED_BASE, paths, set())
        with self.assertRaisesRegex(PolicyError, "must block the withdrawn"):
            guard(self.state, control(generation=2, frozen=True), PINNED_CANDIDATE, PINNED_BASE, paths, {PINNED_IMAGE})
        with self.assertRaisesRegex(PolicyError, "stored receipt"):
            guard(self.state, rollback, PINNED_CANDIDATE, PINNED_BASE, paths, {PINNED_IMAGE},
                  receipt=self.receipt)
        with self.assertRaisesRegex(PolicyError, "same pull request"):
            guard(rollback, rollback, PINNED_BASE, PINNED_CANDIDATE, {VALUES_PATH})
        with self.assertRaisesRegex(PolicyError, "advance one generation"):
            guard(rollback, self.state, PINNED_BASE, PINNED_BASE, {CONTROL_PATH})

    def test_ambiguous_image_edit_fails(self):
        for values in (PINNED_BASE + "\nimage: {}\n", PINNED_BASE.replace("  tag:", "  extra: 1\n  tag:")):
            with self.subTest(values=values[-30:]), self.assertRaises(PolicyError):
                self.release(new=values)

    def test_missing_authentication_and_redacted_timeout(self):
        with self.assertRaises(ApiFailure):
            GitHubReader("")
        failing = Mock(side_effect=TimeoutError("sensitive transport data"))
        with self.assertRaisesRegex(ApiFailure, "^GitHub read timed out$"):
            GitHubReader("synthetic", opener=failing).get(SOURCE, "git/ref/heads/main")
        self.assertEqual(failing.call_args.args[0].get_method(), "GET")

    def test_failed_rendered_image_policy(self):
        with self.assertRaisesRegex(PolicyError, "Rendered workload image"):
            validate_rendered([], NEXT)

    def test_repromotion_can_be_rolled_back_again(self):
        candidate = request(REVERTED_SHA, mode="repromote")
        admitted = control(candidate, 1)
        updated_blocks = [BLOCK[0] | {"digest": DIGEST}]
        frozen = control(generation=2, frozen=True, blocks=updated_blocks)
        withdrawn = patch_image(PINNED_BASE, ImageIdentity(REVERTED_SHA, DIGEST))
        self.assertEqual(guard(admitted, frozen, withdrawn, PINNED_BASE,
                               {VALUES_PATH, CONTROL_PATH}, {PINNED_IMAGE}), "rollback")

    def test_prior_closed_pr_requires_reviewed_repromotion(self):
        reader = Mock()
        reader.get.side_effect = [
            [{"number": 3, "head": {"ref": self.state.request.branch,
                                    "repo": {"full_name": CONFIG_REPOSITORY}}}],
            {"merged_at": None},
        ]
        with self.assertRaisesRegex(PolicyError, "Prior closed"):
            check_rejection_history(reader, self.state.request)

    def merge(self, status, stored=None, head=None, mode="100644"):
        merge = "e" * 40
        blobs = {
            f"{BASE_SHA}:{VALUES_PATH}": PINNED_BASE, f"{merge}:{VALUES_PATH}": PINNED_CANDIDATE,
            f"{BASE_SHA}:{CONTROL_PATH}": json.dumps({"generation": 0, "frozen": False, "request": None,
                                                      "blocked_images": BLOCK}),
            f"{merge}:{CONTROL_PATH}": json.dumps({"generation": 1, "frozen": False, "request": self.candidate,
                                                   "blocked_images": BLOCK}),
            f"{merge}:{RECEIPT_PATH}": stored,
        }

        def git(_, operation, *args):
            return {
                "rev-list": lambda: f"{merge} {BASE_SHA} {'d' * 40}",
                "diff": lambda: "".join(f":100644 {mode} {'0' * 40} {'0' * 40} {kind}\0{path}\0" for path, kind in status.items()),
                "ls-tree": lambda: args[-1] if stored else "",
                "show": lambda: blobs[args[0]],
            }[operation]()

        with patch("scripts.check_promotion.git", side_effect=git):
            return check_merge(Path("."), BASE_SHA, merge, head or "d" * 40, self.state.request.branch,
                               CONFIG_REPOSITORY)

    def test_merge_reads_the_receipt_and_checks_exact_parents(self):
        status = {VALUES_PATH: "M", CONTROL_PATH: "M", RECEIPT_PATH: "A"}
        self.assertEqual(self.merge(status, receipt_text(self.receipt)), "release")
        with self.assertRaisesRegex(PolicyError, "needs the stored receipt"):
            self.merge(status)
        with self.assertRaisesRegex(PolicyError, "does not match the trusted base"):
            self.merge(status, receipt_text(self.receipt), head=NEXT)

    def test_release_files_cannot_be_symbolic_links(self):
        with self.assertRaisesRegex(PolicyError, "regular files"):
            self.merge({VALUES_PATH: "M", CONTROL_PATH: "M", RECEIPT_PATH: "A"}, receipt_text(self.receipt), mode="120000")

    def test_stored_receipts_are_immutable(self):
        for kind in ("M", "D", "T"):
            with self.subTest(kind=kind), self.assertRaisesRegex(PolicyError, "cannot be changed or removed"):
                self.merge({VALUES_PATH: "M", CONTROL_PATH: "M", RECEIPT_PATH: kind}, receipt_text(self.receipt))

    def test_receipt_archive_digest_and_run_scope(self):
        archive = io.BytesIO()
        with zipfile.ZipFile(archive, "w") as bundle:
            bundle.writestr("publication-receipt.json", json.dumps(self.receipt))
        data = archive.getvalue()
        artifact = {"name": "publication-receipt-1", "expired": False, "id": 1,
                    "digest": "sha256:" + hashlib.sha256(data).hexdigest()}
        reader = GitHubReader("synthetic")
        with patch.object(reader, "get", return_value={"total_count": 1, "artifacts": [artifact]}) as listing:
            with patch.object(reader, "_read", return_value=data):
                self.assertEqual(reader.receipt(self.state.request), self.receipt)
            listing.assert_called_once_with(SOURCE, "actions/runs/42/artifacts?name=publication-receipt-1")
            with patch.object(reader, "_read", return_value=data + b"tampered"):
                with self.assertRaisesRegex(PolicyError, "ZIP digest mismatch"):
                    reader.receipt(self.state.request)

    def test_http_failure_does_not_log_response_body(self):
        error = urllib.error.HTTPError("https://example.invalid", 401, "redact this", {}, io.BytesIO(b""))
        with self.assertRaisesRegex(ApiFailure, r"^GitHub read failed \(HTTP 401\)$"):
            GitHubReader("synthetic", opener=Mock(side_effect=error)).get(SOURCE, "git/ref/heads/main")
