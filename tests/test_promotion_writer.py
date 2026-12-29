import base64
import json
import unittest
from datetime import datetime, timezone
from io import BytesIO
from pathlib import Path
from unittest.mock import Mock, patch

import yaml

from scripts.promote_image import RejectedImage
from scripts.promotion_policy import (
    CONFIG_REPOSITORY, CONTROL_PATH, VALUES_PATH, WORKLOAD_API, ImageIdentity, PolicyError, load_yaml, receipt_text,
)
from scripts.submit_promotion import GitHubPromotionWriter, main, plan_rollback, propose, submit
from test_promotion import (
    BASE_SHA, BLOCK, DIGEST, NEXT, PINNED_BASE, PINNED_CANDIDATE, PINNED_IMAGE, RECEIPT_PATH, receipt_for, request,
)

HEAD = "d" * 40
BOT = "fixture-app[bot]"
NOW = datetime(2026, 11, 26, tzinfo=timezone.utc)


class ReleaseBotTests(unittest.TestCase):
    def setUp(self):
        self.config, self.source, self.writer = Mock(), Mock(), Mock()
        self.control = {"generation": 0, "frozen": False, "request": None, "blocked_images": BLOCK}
        self.receipt = receipt_for(request())
        self.files = {CONTROL_PATH: json.dumps(self.control), VALUES_PATH: PINNED_BASE}
        self.branch_files, self.ref, self.pull = {}, None, None
        self.config.file.side_effect = self.read_file
        self.config.head.return_value = BASE_SHA
        self.config.get.side_effect = self.get
        self.runs = [{"id": 42, "run_attempt": 1, "head_sha": NEXT}]
        self.source.get.side_effect = self.get_source
        self.source.receipt.side_effect = lambda *args, **kwargs: self.receipt
        self.writer.create_branch.side_effect = self.save_branch
        self.writer.commit_files.side_effect = self.write_commit
        self.writer.open_pull.side_effect = self.make_pull

    def read_file(self, repo, path, ref, *, missing=False):
        files = self.files if ref == BASE_SHA else self.branch_files
        return files.get(path) if missing else files[path]

    def get_source(self, repo, endpoint):
        self.assertEqual(repo, WORKLOAD_API.source_repository)
        if endpoint == "branches/main":
            return {"protected": True, "commit": {"sha": NEXT}}
        if endpoint.startswith("actions/workflows/ci.yml/runs?"):
            if "per_page=1&" not in endpoint + "&":
                self.assertIn(f"head_sha={NEXT}", endpoint)
            return {"workflow_runs": self.runs}
        self.fail(f"Unexpected read {endpoint}")

    def get(self, repo, endpoint, **kwargs):
        self.assertEqual(repo, CONFIG_REPOSITORY)
        if endpoint.startswith("pulls?"):
            return [self.pull] if self.pull else []
        if endpoint.startswith("git/ref/heads/"):
            return {"object": {"sha": self.ref}} if self.ref else None
        if endpoint == f"commits/{HEAD}":
            return {"sha": HEAD, "author": {"login": BOT, "type": "Bot"}, "parents": [{"sha": BASE_SHA}],
                    "files": [{"filename": path} for path in self.branch_files]}
        self.fail(f"Unexpected read {endpoint}")

    def save_branch(self, branch, base):
        self.assertEqual(base, BASE_SHA)
        self.ref = base

    def write_commit(self, branch, base, files, title):
        self.branch_files, self.ref = files, HEAD
        return HEAD

    def make_pull(self, branch, title, body):
        self.pull = {
            "number": 17, "state": "open", "draft": False, "user": {"login": BOT, "type": "Bot"},
            "head": {"ref": branch, "sha": HEAD, "repo": {"full_name": CONFIG_REPOSITORY}},
            "base": {"ref": "main", "sha": BASE_SHA, "repo": {"full_name": CONFIG_REPOSITORY}}, "body": body,
        }
        return self.pull

    def propose(self, action="promote", **kwargs):
        with patch("scripts.submit_promotion.publication_evidence", return_value=NEXT) as self.evidence, \
             patch("scripts.submit_promotion.stored_evidence", return_value=NEXT) as self.stored, \
             patch("scripts.submit_promotion.check_rejection_history"):
            return propose(self.config, self.source, action, base=BASE_SHA, now=NOW, **kwargs)

    def submit(self):
        proposal = self.propose()
        return submit(self.config, self.writer, proposal, BOT, BASE_SHA)

    def test_release_has_exactly_control_values_and_receipt(self):
        proposal = self.propose()
        self.evidence.assert_called_once()
        self.assertEqual(set(proposal.files), {CONTROL_PATH, VALUES_PATH, RECEIPT_PATH})
        self.assertEqual(proposal.files[VALUES_PATH], PINNED_CANDIDATE)
        self.assertEqual(proposal.files[RECEIPT_PATH], receipt_text(self.receipt))
        written = load_yaml(proposal.files[CONTROL_PATH])
        self.assertEqual((written["generation"], written["request"]["expected_tag"]), (1, PINNED_IMAGE.tag))
        self.assertEqual(written["blocked_images"], BLOCK)

    def test_creates_one_pull_request_and_reuses_it(self):
        self.assertEqual(self.submit(), 17)
        self.assertEqual(self.submit(), 17)
        for call in (self.writer.create_branch, self.writer.commit_files, self.writer.open_pull):
            call.assert_called_once()

    def test_recovers_after_each_partial_step(self):
        self.ref = BASE_SHA
        self.assertEqual(self.submit(), 17)
        self.writer.create_branch.assert_not_called()
        self.pull = None
        self.assertEqual(self.submit(), 17)
        self.writer.commit_files.assert_called_once()

    def test_moved_base_and_foreign_branch_stop_the_bot(self):
        self.config.head.return_value = "b" * 40
        with self.assertRaisesRegex(PolicyError, "moved"):
            self.submit()
        self.writer.create_branch.assert_not_called()
        self.ref, self.branch_files = HEAD, {VALUES_PATH: PINNED_BASE}
        with self.assertRaisesRegex(PolicyError, "does not match"):
            self.submit()
        self.writer.open_pull.assert_not_called()

    def test_rejected_or_foreign_pull_request_is_not_replaced(self):
        self.submit()
        self.pull["state"] = "closed"
        with self.assertRaisesRegex(PolicyError, "was closed"):
            self.submit()
        self.pull.update(state="open", user={"login": "someone", "type": "User"})
        with self.assertRaisesRegex(PolicyError, "does not belong"):
            self.submit()

    def test_nothing_to_do_is_a_quiet_result(self):
        self.assertIn("no publication", (setattr(self, "runs", []), self.propose())[1])
        self.runs = [{"id": 42, "run_attempt": 1, "head_sha": NEXT}]
        receipt, self.receipt = self.receipt, None
        self.assertIn("no publication", self.propose())
        self.receipt = receipt
        self.files[RECEIPT_PATH] = receipt_text(self.receipt)
        self.assertIn("released before", self.propose())
        self.files[CONTROL_PATH] = json.dumps(self.control | {"frozen": True})
        self.assertIn("frozen", self.propose())
        del self.files[RECEIPT_PATH]
        self.files[CONTROL_PATH] = json.dumps(self.control | {
            "blocked_images": BLOCK + [{"sha": "9" * 40, "digest": DIGEST, "reason": "Same bytes"}]})
        self.assertIn("blocked", self.propose())
        self.files.update({CONTROL_PATH: json.dumps(self.control), VALUES_PATH: PINNED_CANDIDATE})
        self.source.receipt.reset_mock()
        self.assertIn("already selected", self.propose())
        self.source.receipt.assert_not_called()

    def test_image_rejected_by_a_reviewer_is_not_proposed_again(self):
        with patch("scripts.submit_promotion.publication_evidence"), \
             patch("scripts.submit_promotion.check_rejection_history", side_effect=RejectedImage("closed")):
            self.assertIn("closed", propose(self.config, self.source, "promote", base=BASE_SHA, now=NOW))

    def test_rollback_restores_only_a_deployed_image(self):
        self.files[VALUES_PATH] = PINNED_CANDIDATE
        history = {"1" * 40: PINNED_CANDIDATE, "2" * 40: "not: an image\n", "3" * 40: PINNED_BASE}
        read = self.read_file
        self.config.file.side_effect = lambda repo, path, ref, **kwargs: (
            history[ref] if ref in history else read(repo, path, ref, **kwargs))
        self.config.get.side_effect = lambda repo, endpoint: [{"sha": sha} for sha in history]
        proposal = self.propose("rollback", sha=PINNED_IMAGE.tag, reason="Error rate is high")
        self.assertEqual(proposal.files[VALUES_PATH], PINNED_BASE)
        written = load_yaml(proposal.files[CONTROL_PATH])
        self.assertTrue(written["frozen"])
        self.assertEqual(written["blocked_images"][-1], {"sha": NEXT, "digest": DIGEST, "reason": "Error rate is high"})
        with self.assertRaisesRegex(PolicyError, "never deployed"):
            self.propose("rollback", sha="8" * 40, reason="Unknown")
        with self.assertRaisesRegex(PolicyError, "a reason"):
            self.propose("rollback", sha=PINNED_IMAGE.tag, reason=" ")

    def test_repromotion_needs_a_stored_receipt_and_names_every_block(self):
        self.files[CONTROL_PATH] = json.dumps(self.control | {
            "frozen": True, "blocked_images": BLOCK + [{"sha": NEXT, "digest": DIGEST, "reason": "Rollback"}]})
        with self.assertRaisesRegex(PolicyError, "No stored receipt"):
            self.propose("repromote", sha=NEXT, reason="Fixed upstream")
        self.files[RECEIPT_PATH] = receipt_text(self.receipt)
        proposal = self.propose("repromote", sha=NEXT, reason="Fixed upstream")
        self.stored.assert_called_once()
        self.evidence.assert_not_called()
        self.assertEqual(set(proposal.files), {CONTROL_PATH, VALUES_PATH})
        written = load_yaml(proposal.files[CONTROL_PATH])
        self.assertEqual((written["frozen"], written["request"]["replaces_blocks"]), (False, [NEXT]))

    def test_rollback_records_the_digest_of_a_known_block(self):
        control = json.dumps(self.control | {"blocked_images": BLOCK + [
            {"sha": NEXT, "digest": None, "reason": "Known"}]})
        proposal = plan_rollback(control, PINNED_CANDIDATE, ImageIdentity(PINNED_IMAGE.tag, PINNED_IMAGE.digest), "Again")
        self.assertEqual(load_yaml(proposal.files[CONTROL_PATH])["blocked_images"][-1]["digest"], DIGEST)

    def test_writer_commits_only_release_files_with_compare_and_swap(self):
        opener = Mock(return_value=BytesIO(json.dumps(
            {"data": {"createCommitOnBranch": {"commit": {"oid": HEAD}}}}
        ).encode()))
        writer = GitHubPromotionWriter("synthetic-app", opener=opener)
        branch, files = f"promotion/workload-api/g1-{NEXT}", self.propose().files
        self.assertEqual(writer.commit_files(branch, BASE_SHA, files, "Release"), HEAD)
        http_request = opener.call_args.args[0]
        data = json.loads(http_request.data)["variables"]["input"]
        self.assertEqual(http_request.full_url, "https://api.github.com/graphql")
        self.assertEqual(data["expectedHeadOid"], BASE_SHA)
        self.assertEqual({item["path"]: base64.b64decode(item["contents"]).decode()
                          for item in data["fileChanges"]["additions"]}, files)
        for path in (".github/workflows/trusted-promotion.yml", "scripts/check_promotion.py", "apps/../x/values.yaml"):
            with self.subTest(path=path), self.assertRaisesRegex(PolicyError, "Unexpected file"):
                writer.commit_files(branch, BASE_SHA, {path: ""}, "Release")
        with self.assertRaisesRegex(PolicyError, "Invalid promotion branch"):
            writer.commit_files("main", BASE_SHA, files, "Release")

    def test_cli_closed_gate_fails_before_constructing_a_client(self):
        with patch.dict("os.environ", {"PROMOTION_PROPOSAL_ENABLED": "false"}), \
             patch("sys.argv", ["submit_promotion"]), patch("sys.stderr"), \
             patch("scripts.submit_promotion.GitHubReader") as reader, self.assertRaises(SystemExit):
            main()
        reader.assert_not_called()

    def test_workflow_keeps_the_app_key_on_protected_main(self):
        path = Path(".github/workflows/propose-release.yml")
        workflow = yaml.load(path.read_bytes(), Loader=yaml.BaseLoader)
        self.assertEqual(set(workflow["on"]), {"schedule", "workflow_dispatch"})
        self.assertEqual(workflow["permissions"], {})
        job, = workflow["jobs"].values()
        self.assertEqual(job["permissions"], {"contents": "read", "pull-requests": "read"})
        self.assertEqual(job["environment"], "promotion-proposal")
        for condition in ("github.ref == 'refs/heads/main'", "github.ref_protected",
                          "vars.PROMOTION_PROPOSAL_ENABLED == 'true'"):
            self.assertIn(condition, job["if"])
        checkout = next(step for step in job["steps"] if step.get("uses", "").startswith("actions/checkout@"))
        self.assertEqual(checkout["with"], {"ref": "${{ github.sha }}", "persist-credentials": "false"})
        app = next(step for step in job["steps"] if "create-github-app-token" in step.get("uses", ""))
        self.assertEqual({key: value for key, value in app["with"].items() if key.startswith("permission-")},
                         {"permission-contents": "write", "permission-pull-requests": "write"})
        self.assertEqual(app["with"]["repositories"], "gitops-platform-config")
        self.assertEqual(path.read_text(encoding="utf-8").count("secrets.PROMOTION_APP_PRIVATE_KEY"), 1)
        for step in job["steps"]:
            self.assertNotIn("${{ inputs.", step.get("run", ""))


if __name__ == "__main__":
    unittest.main()
