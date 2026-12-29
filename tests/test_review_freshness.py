from contextlib import redirect_stderr
from datetime import datetime, timezone
from email.message import Message
from io import BytesIO, StringIO
import json
from pathlib import Path
import unittest
import urllib.error
from unittest.mock import Mock, patch

import yaml

from scripts.check_promotion import review_approved, trusted_main
from scripts.promote_image import GitHubReader
from scripts.promotion_policy import CONFIG_REPOSITORY, PolicyError


HEAD = "d" * 40
MARKER = "promotion-approval-sha256:" + "a" * 64
REVIEWER = 12
AUTHOR = 11
BASE = "b" * 40


def review(review_id=1, state="APPROVED", second=1):
    return {
        "id": review_id,
        "state": state,
        "user": {"id": REVIEWER, "type": "User"},
        "commit_id": HEAD,
        "body": MARKER,
        "submitted_at": datetime(2026, 11, 26, 0, 0, second, tzinfo=timezone.utc).isoformat(),
    }


def link(page, relation="next"):
    return f'<https://api.github.com/repos/{CONFIG_REPOSITORY}/pulls/10/reviews?page={page}>; rel="{relation}"'


def response(rows, *links):
    stream = BytesIO(json.dumps(rows).encode())
    stream.headers = Message()
    for header in links:
        stream.headers["Link"] = header
    return stream


class ReviewFreshnessTests(unittest.TestCase):
    def verify(self, *pages):
        opener = Mock(side_effect=pages)
        reader = GitHubReader("synthetic-reader", opener=opener)
        return review_approved(reader, 10, HEAD, MARKER, {REVIEWER}, AUTHOR)

    def test_out_of_order_response_cannot_revive_old_approval(self):
        self.assertFalse(self.verify(response([review(2, "DISMISSED", 2), review()])))

    def test_short_page_with_next_cannot_hide_changes_requested(self):
        self.assertFalse(self.verify(response([review()], link(2)),
                                     response([review(2, "CHANGES_REQUESTED", 2)], link(1, "prev"))))

    def test_review_pagination_must_be_complete_and_consistent(self):
        for pages, reason in (
            ([response([review()], link(2)), response([])], "ended before the next page"),
            ([response([review()], link(3))], "not sequential"),
            ([response([review()], link(2, "last"))], "omitted the next page"),
            ([response([review()], link(2)), response([review()])], "repeated GitHub review ID"),
            ([response([review(index, "COMMENTED")], link(index + 1)) for index in range(1, 11)],
             "exceeds the verified scan limit"),
        ):
            with self.subTest(reason=reason), self.assertRaisesRegex(PolicyError, reason):
                self.verify(*pages)

    def test_missing_invalid_or_ambiguous_review_evidence_fails_closed(self):
        for rows, reason in (
            ({"message": "incomplete"}, "Malformed GitHub review page"),
            ([review() | {"id": None}], "Missing or repeated GitHub review ID"),
            ([review() | {"state": "unexpected"}], "Unknown GitHub review state"),
            ([review() | {"user": None}], "Malformed GitHub reviewer identity"),
            ([review() | {"submitted_at": None}], "Malformed GitHub review timestamp"),
            ([review() | {"commit_id": None}], "Malformed GitHub review binding"),
            ([review(), review(2, "DISMISSED")], "Ambiguous GitHub review chronology"),
        ):
            with self.subTest(reason=reason), self.assertRaisesRegex(PolicyError, reason):
                self.verify(response(rows))

    def test_incomplete_pagination_on_timeout_or_rate_limit_fails_closed(self):
        for failure, reason in (
            (TimeoutError(), "GitHub read timed out"),
            (urllib.error.HTTPError("https://api.github.com/", 429, "rate limit", {}, BytesIO()),
             "GitHub rate limit reached"),
        ):
            with self.subTest(reason=reason), self.assertRaisesRegex(PolicyError, reason):
                self.verify(response([review()], link(2)), failure)

    def test_trusted_refresh_has_explicit_candidate_input(self):
        workflow = yaml.load(Path(".github/workflows/trusted-promotion.yml").read_bytes(), Loader=yaml.BaseLoader)
        self.assertIn("workflow_dispatch", workflow["on"])
        inputs = workflow["on"]["workflow_dispatch"]["inputs"]
        self.assertEqual(set(inputs), {"pr", "merge_sha"})
        self.assertTrue(all(item["required"] == "true" for item in inputs.values()))
        self.assertEqual(inputs["pr"]["type"], "number")
        job = workflow["jobs"]["trusted-promotion"]
        self.assertEqual(job["concurrency"], {
            "group": "trusted-promotion-${{ github.event.pull_request.number || inputs.pr }}",
            "cancel-in-progress": "false",
        })
        verify = next(s for s in job["steps"] if s.get("name") == "Verify the exact GitHub merge candidate")
        self.assertEqual(verify["env"]["EXPECTED_HEAD"], "${{ github.event.pull_request.head.sha }}")
        self.assertEqual(verify["env"]["EXPECTED_MERGE"], "${{ inputs.merge_sha }}")
        self.assertIn('--expected-head "$EXPECTED_HEAD" --expected-merge "$EXPECTED_MERGE"', verify["run"])
        self.assertNotIn("${{ inputs.", verify["run"])

    def test_cli_refuses_untrusted_workflow_context_before_api_access(self):
        environ = {
            "GITHUB_REPOSITORY": CONFIG_REPOSITORY,
            "GITHUB_REF": "refs/heads/main",
            "GITHUB_REF_PROTECTED": "true",
            "GITHUB_WORKFLOW_REF": f"{CONFIG_REPOSITORY}/.github/workflows/trusted-promotion.yml@refs/heads/main",
            "GITHUB_WORKFLOW_SHA": BASE,
            "GITHUB_SHA": BASE,
            "GITHUB_EVENT_NAME": "workflow_dispatch",
        }
        for overrides, reason, args in (
            ({"GITHUB_REF": "refs/heads/topic"}, "protected Config workflow", ["--expected-merge", HEAD]),
            ({"GITHUB_REF_PROTECTED": "false"}, "protected Config workflow", ["--expected-merge", HEAD]),
            ({"GITHUB_WORKFLOW_SHA": HEAD}, "protected Config workflow", ["--expected-merge", HEAD]),
            ({"GITHUB_EVENT_NAME": "pull_request_review"}, "exact candidate SHA", ["--expected-merge", HEAD]),
            ({}, "exact candidate SHA", ["--expected-merge", "invalid"]),
            ({"GITHUB_EVENT_NAME": "pull_request_target"}, "exact candidate SHA", ["--expected-merge", HEAD]),
        ):
            stderr = StringIO()
            with (
                self.subTest(overrides=overrides, args=args),
                patch.dict("os.environ", environ | overrides, clear=True),
                patch("scripts.check_promotion.git", return_value=BASE),
                patch("scripts.check_promotion.GitHubReader") as reader,
                redirect_stderr(stderr),
                self.assertRaises(SystemExit) as failure,
            ):
                trusted_main(["--pr", "10", *args])
            self.assertEqual(failure.exception.code, 1)
            self.assertIn(reason, stderr.getvalue())
            reader.assert_not_called()
