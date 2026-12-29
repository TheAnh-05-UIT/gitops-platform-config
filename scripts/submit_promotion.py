"""Open one release, rollback or re-promotion pull request with the config GitHub App.

The bot only proposes. The guard in check_promotion.py verifies the pull request again
from protected main, and one authorized person approves it.
"""

import argparse
import base64
from dataclasses import dataclass
from datetime import datetime, timezone
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request

import yaml

from .check_promotion import publication_evidence, source_tip, stored_evidence
from .promote_image import ApiFailure, GitHubReader, NoRedirect, RejectedImage, check_rejection_history
from .promotion_policy import (
    CATALOG, CONFIG_REPOSITORY, WORKLOAD_API, ImageIdentity, PolicyError, Request, guard, image_identity, is_sha,
    load_yaml, patch_image, read_receipt, read_state, receipt_text, require,
)

BRANCH = re.compile(r"promotion/[a-z][a-z0-9-]*/(?:rollback-)?g[1-9][0-9]*-[a-f0-9]{40}")
WRITABLE = re.compile(r"apps/[a-z][a-z0-9-]*/values\.yaml|promotion/[a-z][a-z0-9-]*\.yaml"
                      r"|promotion/receipts/[a-z][a-z0-9-]*/[0-9a-f]{40}\.json")
BOT_LOGIN = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}\[bot\]")


@dataclass(frozen=True)
class Proposal:
    kind: str
    branch: str
    title: str
    files: dict
    summary: str
    request: Request | None = None


def control_text(state):
    return yaml.safe_dump(state, sort_keys=False, allow_unicode=True, width=100)


def plan_release(control, values, receipt, mode, decision, service=WORKLOAD_API):
    """Build the control, values and receipt files of one release from its verified receipt."""
    state = load_yaml(control)
    before, current = read_state(state, service), image_identity(values, service)
    generation = before.generation + 1
    blocks = sorted({block.sha for block in before.blocks
                     if block.sha == receipt["sha"] or block.digest == receipt["digest"]})
    state = state | {"generation": generation, "frozen": False, "request": {
        "id": f"{service.name}-g{generation}", "mode": mode, "sha": receipt["sha"], "digest": receipt["digest"],
        "run_id": receipt["run_id"], "run_attempt": receipt["run_attempt"], "expected_tag": current.tag,
        "decision": decision, "replaces_blocks": blocks if mode == "repromote" else [],
    }}
    after = read_state(state, service)
    request = after.request
    target = ImageIdentity(request.sha, request.digest, service.image_repository)
    files = {service.control_path: control_text(state), service.values_path: patch_image(values, target, service)}
    if mode == "promote":
        files[service.receipt_path(request.sha)] = receipt_text(receipt)
    require(guard(before, after, values, files[service.values_path], set(files), head_ref=request.branch,
                  receipt=receipt, service=service) == "release", "Expected a release")
    verb = "Promote" if mode == "promote" else "Re-promote"
    summary = (f"| | |\n| --- | --- |\n| Source commit | `{request.sha}` |\n| Digest | `{request.digest}` |\n"
               f"| Publication run | {request.run_id}, attempt {request.run_attempt} |\n"
               f"| Replaces | `{current.tag}` |\n\n{decision}")
    return Proposal(mode, request.branch, f"{verb} {service.name} {request.sha[:12]}", files, summary, request)


def plan_rollback(control, values, target, reason, *, receipt=None, service=WORKLOAD_API):
    """Restore an earlier image, freeze releases and block the withdrawn image."""
    state = load_yaml(control)
    before, current = read_state(state, service), image_identity(values, service)
    generation = before.generation + 1
    blocked = [dict(block) for block in state["blocked_images"]]
    known = next((block for block in blocked if block["sha"] == current.tag), None)
    if known is None:
        blocked.append({"sha": current.tag, "digest": current.digest, "reason": reason})
    elif known["digest"] is None:
        known["digest"] = current.digest
    state = state | {"generation": generation, "frozen": True, "request": None, "blocked_images": blocked}
    files = {service.control_path: control_text(state), service.values_path: patch_image(values, target, service)}
    require(guard(before, read_state(state, service), values, files[service.values_path], set(files), {target},
                  receipt=receipt, service=service) == "rollback", "Expected a rollback")
    summary = (f"Restore `{target.tag}` and withdraw `{current.tag}`. Releases stay frozen until a reviewed "
               f"re-promotion or control change.\n\n{reason}")
    return Proposal("rollback", f"promotion/{service.name}/rollback-g{generation}-{target.tag}",
                    f"Roll back {service.name} to {target.tag[:12]}", files, summary)


class GitHubPromotionWriter:
    """Write only release branches and pull requests in the config repository."""

    def __init__(self, token, opener=None):
        require(bool(token), "Missing Config App installation token")
        self.token = token
        self.opener = opener or urllib.request.build_opener(NoRedirect()).open

    def _post(self, url, payload):
        request = urllib.request.Request(
            url, data=json.dumps(payload).encode(), method="POST",
            headers={"Accept": "application/vnd.github+json", "Content-Type": "application/json",
                     "Authorization": f"Bearer {self.token}", "X-GitHub-Api-Version": "2022-11-28"},
        )
        try:
            with self.opener(request, timeout=12) as response:
                raw = response.read(1024 * 1024 + 1)
            require(len(raw) <= 1024 * 1024, "Unexpected promotion API response size")
            return json.loads(raw)
        except urllib.error.HTTPError as error:
            error.close()
            raise ApiFailure(f"Promotion write unconfirmed (HTTP {error.code}); recheck the same request") from None
        except (OSError, ValueError) as error:
            if isinstance(error, PolicyError):
                raise
            raise ApiFailure("Promotion write unconfirmed; recheck the same request") from None

    def create_branch(self, branch, base):
        require(BRANCH.fullmatch(branch) and is_sha(base), "Invalid promotion branch or base")
        self._post(GitHubReader._url(CONFIG_REPOSITORY, "git/refs"),
                   {"ref": f"refs/heads/{branch}", "sha": base})

    def commit_files(self, branch, base, files, title):
        require(BRANCH.fullmatch(branch) and is_sha(base), "Invalid promotion branch or base")
        require(files and all(WRITABLE.fullmatch(path) for path in files), "Unexpected file in a release commit")
        result = self._post("https://api.github.com/graphql", {
            "query": "mutation($input: CreateCommitOnBranchInput!) { createCommitOnBranch(input: $input) { commit { oid } } }",
            "variables": {"input": {
                "branch": {"repositoryNameWithOwner": CONFIG_REPOSITORY, "branchName": branch},
                "expectedHeadOid": base, "message": {"headline": title},
                "fileChanges": {"additions": [
                    {"path": path, "contents": base64.b64encode(text.encode()).decode()}
                    for path, text in sorted(files.items())
                ]},
            }},
        })
        require(not result.get("errors"), "Promotion commit unconfirmed; check branch head before retrying")
        return result["data"]["createCommitOnBranch"]["commit"]["oid"]

    def open_pull(self, branch, title, body):
        require(BRANCH.fullmatch(branch), "Invalid promotion branch")
        return self._post(GitHubReader._url(CONFIG_REPOSITORY, "pulls"),
                          {"base": "main", "head": branch, "title": title, "body": body, "draft": False})


def find_publication(source, tip, service=WORKLOAD_API):
    """Return the receipt of the newest successful run for this commit."""
    workflow = service.workflow.rsplit("/", 1)[1]
    query = urllib.parse.urlencode({"branch": "main", "event": "push", "head_sha": tip, "status": "success",
                                    "per_page": 20})
    listing = source.get(service.source_repository, f"actions/workflows/{workflow}/runs?{query}")
    for run in sorted(listing["workflow_runs"], key=lambda item: item["id"], reverse=True):
        probe = Request("", "promote", tip, "", run["id"], run["run_attempt"], "", "", ())
        receipt = source.receipt(probe, service, missing=True)
        if receipt is not None:
            return read_receipt(receipt_text(receipt), service)
    return None


def previous_image(config, base, sha, service=WORKLOAD_API):
    """Find an image that protected main really deployed before."""
    query = urllib.parse.urlencode({"path": service.values_path, "sha": base, "per_page": 100})
    for commit in config.get(CONFIG_REPOSITORY, f"commits?{query}"):
        try:
            image = image_identity(config.file(CONFIG_REPOSITORY, service.values_path, commit["sha"]), service)
        except PolicyError:
            continue
        if image.tag == sha:
            return image
    raise PolicyError("Rollback target was never deployed from config main")


def _branch_head(config, branch):
    ref = config.get(CONFIG_REPOSITORY, f"git/ref/heads/{branch}", missing=True)
    if ref is None:
        return None
    head = ref["object"]["sha"]
    require(is_sha(head), "Unexpected promotion branch SHA")
    return head


def _verify_commit(config, head, base, bot_login, files):
    require(is_sha(head) and head != base, "Expected one release commit")
    commit = config.get(CONFIG_REPOSITORY, f"commits/{head}")
    author = commit.get("author") or {}
    require(commit["sha"] == head and author.get("login") == bot_login and author.get("type") == "Bot"
            and [parent["sha"] for parent in commit["parents"]] == [base]
            and {item["filename"] for item in commit["files"]} == set(files)
            and all(config.file(CONFIG_REPOSITORY, path, head) == text for path, text in files.items()),
            "Release branch does not match the planned commit; delete the branch and run again")


def _verify_pull(pull, branch, bot_login):
    author = pull.get("user") or {}
    require(type(pull["number"]) is int and pull["number"] > 0
            and pull["state"] == "open" and pull.get("draft") is False
            and author.get("login") == bot_login and author.get("type") == "Bot"
            and pull["head"]["ref"] == branch and pull["base"]["ref"] == "main"
            and all(pull[side]["repo"]["full_name"].lower() == CONFIG_REPOSITORY for side in ("head", "base")),
            "Open pull request does not belong to this release")
    return pull["number"]


def propose(config, source, action, *, base, sha=None, reason="", now=None, service=WORKLOAD_API):
    """Return the pull request to open, or the reason why there is nothing to do."""
    control = config.file(CONFIG_REPOSITORY, service.control_path, base)
    values = config.file(CONFIG_REPOSITORY, service.values_path, base)
    state, current = read_state(load_yaml(control), service), image_identity(values, service)

    def stored(commit):
        text = config.file(CONFIG_REPOSITORY, service.receipt_path(commit), base, missing=True)
        return None if text is None else read_receipt(text, service)

    if action == "promote":
        if state.frozen:
            return "Releases are frozen"
        # Compare commits first: the artifact of an image that is already deployed may have expired.
        _, tip = source_tip(source, service)
        if tip is not None and tip == current.tag:
            return "The newest image is already selected"
        if tip is not None and stored(tip) is not None:
            return "The newest image was released before; publish a new commit"
        receipt = None if tip is None else find_publication(source, tip, service)
        if receipt is None:
            return "The newest commit has no publication receipt"
        if any(block.sha == receipt["sha"] or block.digest == receipt["digest"] for block in state.blocks):
            return "The newest image is blocked; use a re-promotion"
        proposal = plan_release(control, values, receipt, "promote",
                                reason or f"Automatic proposal for publication run {receipt['run_id']}.", service)
        publication_evidence(source, proposal.request, receipt, now or datetime.now(timezone.utc), service)
        try:
            check_rejection_history(config, proposal.request, service)
        except RejectedImage:
            return "A reviewer closed the pull request for the newest image"
        return proposal
    require(is_sha(sha) and reason.strip(), "A rollback or re-promotion needs a full commit SHA and a reason")
    require(sha != current.tag, "This image is already selected")
    receipt = stored(sha)
    if action == "repromote":
        require(receipt is not None, "No stored receipt for this image; publish a new commit instead")
        proposal = plan_release(control, values, receipt, "repromote", reason, service)
        stored_evidence(source, proposal.request, receipt, service)
        return proposal
    require(action == "rollback", "Unknown action")
    return plan_rollback(control, values, previous_image(config, base, sha, service), reason,
                         receipt=receipt, service=service)


def submit(config, writer, proposal, bot_login, base):
    """Create the branch, commit and pull request. Every step can be repeated safely."""
    require(BOT_LOGIN.fullmatch(bot_login), "Expected the reviewed config App bot login")
    query = urllib.parse.urlencode({"state": "all", "base": "main",
                                    "head": f"{CONFIG_REPOSITORY.split('/')[0]}:{proposal.branch}"})
    pulls = config.get(CONFIG_REPOSITORY, f"pulls?{query}")
    require(isinstance(pulls, list) and len(pulls) <= 1, "Ambiguous release pull request history")
    if pulls:
        require(pulls[0]["state"] == "open", f"Pull request #{pulls[0]['number']} was closed. Reopen it to continue")
        return _verify_pull(pulls[0], proposal.branch, bot_login)

    def same_base():
        require(config.head(CONFIG_REPOSITORY) == base, "Config main moved; run again")

    head = _branch_head(config, proposal.branch)
    if head is None:
        same_base()
        writer.create_branch(proposal.branch, base)
        head = base
    if head == base:
        same_base()
        head = writer.commit_files(proposal.branch, base, proposal.files, proposal.title)
    _verify_commit(config, head, base, bot_login, proposal.files)
    require(_branch_head(config, proposal.branch) == head, "Release branch moved during verification")
    body = (f"{proposal.summary}\n\n### Approve\n\n"
            "1. Open the failed check *Verify promotion from protected Config base* and copy the review text it prints.\n"
            "2. Submit an approving review with exactly that text.\n"
            "3. Re-run the check, then merge.\n\n"
            "Closing this pull request rejects the image.")
    return _verify_pull(writer.open_pull(proposal.branch, proposal.title, body), proposal.branch, bot_login)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--action", choices=("promote", "rollback", "repromote"), default="promote")
    parser.add_argument("--service", choices=("all", *CATALOG), default="all")
    parser.add_argument("--sha", default="", help="Image source commit for a rollback or re-promotion")
    parser.add_argument("--reason", default="", help="Reviewed reason, required for a rollback or re-promotion")
    options = parser.parse_args()
    if os.environ.get("PROMOTION_PROPOSAL_ENABLED") != "true":
        parser.error("Set PROMOTION_PROPOSAL_ENABLED=true to let the bot open pull requests")
    try:
        config = GitHubReader(os.environ.get("PROMOTION_CONFIG_READ_TOKEN"))
        source = GitHubReader(os.environ.get("PROMOTION_SOURCE_READ_TOKEN"))
        writer = GitHubPromotionWriter(os.environ.get("PROMOTION_APP_TOKEN"))
        protected = config.get(CONFIG_REPOSITORY, "branches/main")
        require(protected.get("protected") is True, "Config main is not protected")
        base = config.head(CONFIG_REPOSITORY)
    except (OSError, ValueError, TypeError, KeyError, AttributeError) as error:
        parser.exit(1, f"Promotion proposal stopped: {error if isinstance(error, PolicyError) else 'GitHub is unreadable'}\n")
    if options.action != "promote" and options.service == "all":
        parser.error("Name one service for a rollback or re-promotion")
    failed = False
    for name in CATALOG if options.service == "all" else [options.service]:
        # One broken service must not stop the releases of the others.
        try:
            proposal = propose(config, source, options.action, base=base, sha=options.sha, reason=options.reason,
                               service=CATALOG[name])
            if isinstance(proposal, str):
                print(f"{name}: nothing to do. {proposal}.")
                continue
            number = submit(config, writer, proposal, os.environ.get("PROMOTION_BOT_LOGIN", ""), base)
            print(f"{name}: release pull request #{number}. {proposal.title}")
        except PolicyError as error:
            failed = True
            print(f"{name}: stopped. {error}")
        except (OSError, ValueError, TypeError, KeyError, AttributeError):
            failed = True
            print(f"{name}: unconfirmed. Run the same action again.")
    if failed:
        parser.exit(1)


if __name__ == "__main__":
    main()
