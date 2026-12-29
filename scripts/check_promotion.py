"""Validate a proposed merge using policy and approval from the trusted base."""

import argparse
import base64
import binascii
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import zipfile
from dataclasses import asdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import yaml

from .promotion_policy import (
    CONFIG_REPOSITORY, CONTROL_PATH, IMAGE_REPOSITORY, SOURCE_REPOSITORY, VALUES_PATH,
    PolicyError, guard, image_identity, is_sha, load_yaml, read_state, require, validate_rendered,
)
from .check_deployment_policies import check_deployment
from .promote_image import GitHubReader, check_rejection_history, registry_digest, verify_evidence

PUBLISH_JOBS = {
    "Build and smoke": {"Build image", "Test HTTP endpoints", "Upload tested image"},
    "Scan image": {"Verify image archive", "Scan image with Trivy", "Scan image secrets",
                   "Generate SBOM from tested image", "Upload image SBOM"},
    "Publish image": {"Verify image archive", "Load the scanned image", "Publish image to GHCR",
                       "Upload verified publication receipt"},
}
IMAGE_MANIFESTS = {
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
}
WORKLOAD_CHART = "apps/workload-api"
WORKLOAD_APPLICATION = "argocd/applications/workload-api.yaml"

def git(repository, *args):
    try:
        return subprocess.check_output(
            ["git", *args], cwd=repository, stderr=subprocess.DEVNULL, timeout=30,
        ).decode("utf-8")
    except (OSError, subprocess.SubprocessError, UnicodeError):
        raise PolicyError("Required Git objects are inaccessible") from None


def check_merge(repository, base, merge, head, head_ref, head_repository, rendered=None):
    require(all(map(is_sha, (base, merge, head))), "Expected immutable Git commit SHAs")
    parents = git(repository, "rev-list", "--parents", "-n", "1", merge).split()
    require(parents == [merge, base, head], "Merge candidate does not match the trusted base and PR head")
    paths = set(git(repository, "diff", "--no-renames", "--name-only", "-z", base, merge).split("\0")) - {""}
    old = git(repository, "show", f"{base}:{VALUES_PATH}")
    new = git(repository, "show", f"{merge}:{VALUES_PATH}")
    before = read_state(load_yaml(git(repository, "show", f"{base}:{CONTROL_PATH}")))
    after = read_state(load_yaml(git(repository, "show", f"{merge}:{CONTROL_PATH}")))
    rollback_targets = set()
    if before != after and after.frozen and after.request is None and image_identity(old) != image_identity(new):
        commits = git(repository, "log", "--first-parent", "--format=%H", base, "--", VALUES_PATH)
        for commit in commits.splitlines():
            try:
                rollback_targets.add(image_identity(git(repository, "show", f"{commit}:{VALUES_PATH}")))
            except PolicyError:
                continue
    operation = guard(before, after, old, new, paths, rollback_targets, head_ref=head_ref)
    if operation == "promotion":
        require(head_repository.lower() == CONFIG_REPOSITORY, "Promotion branch must belong to the config repository")
    if rendered is not None:
        manifests = [doc for doc in yaml.safe_load_all(rendered) if isinstance(doc, dict)]
        validate_rendered(manifests, image_identity(new))
    return operation


def approval_marker(number, base, head, merge, intent, rendered_image):
    request = intent if isinstance(intent, dict) else asdict(intent)
    binding = {
        "config": CONFIG_REPOSITORY,
        "pr": number,
        "base": base,
        "head": head,
        "merge": merge,
        "intent": request,
        "generation": int(request["id"].removeprefix("workload-api-g")),
        "source_repository": SOURCE_REPOSITORY,
        "rendered_image": rendered_image,
    }
    encoded = json.dumps(binding, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return "promotion-approval-sha256:" + hashlib.sha256(encoded).hexdigest()


def surface_review_marker(number, base, head, merge, operation):
    # These candidates can change the effective image without changing image values.
    payload = [CONFIG_REPOSITORY, number, base, head, merge, operation]
    return "config-surface-approval-sha256:" + hashlib.sha256(json.dumps(payload).encode("utf-8")).hexdigest()


def touches_deployment_surface(repository, base, merge):
    paths = git(repository, "diff", "--no-renames", "--name-only", "-z", base, merge).split("\0")
    return any(path != VALUES_PATH and path.startswith(("apps/", "argocd/", "scripts/", ".github/workflows/", "promotion/"))
               and not path.lower().endswith(".md") for path in paths)


def verify_workload_surface(repository, merge, *, expected_tag=None):
    """Read only regular Git blobs and render in an empty Helm environment."""
    application = load_yaml(git(repository, "show", f"{merge}:{WORKLOAD_APPLICATION}"))
    source = application["spec"]["source"]
    require(source == {"repoURL": f"https://github.com/{CONFIG_REPOSITORY}.git", "path": WORKLOAD_CHART,
                       "targetRevision": "main"} and not application["spec"].get("sources")
            and application["spec"]["destination"] == {"namespace": "workloads", "server": "https://kubernetes.default.svc"},
            "Workload Application source or effective Helm values changed")
    entries = [row for row in git(repository, "ls-tree", "-r", "-z", merge, "--", WORKLOAD_CHART).split("\0") if row]
    require(2 <= len(entries) <= 80, "Candidate chart file count is outside the verified range")
    with tempfile.TemporaryDirectory() as isolated:
        root = Path(isolated)
        for entry in entries:
            metadata, path = entry.split("\t", 1)
            mode, kind, object_id = metadata.split()
            parts = path.split("/")
            require(mode == "100644" and kind == "blob" and is_sha(object_id)
                    and parts[:2] == WORKLOAD_CHART.split("/")
                    and all(re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*", part) for part in parts),
                    "Candidate chart contains an unsupported Git entry")
            size = int(git(repository, "cat-file", "-s", object_id))
            require(0 <= size <= 131072, "Candidate chart file is too large")
            output = root.joinpath(*parts)
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(git(repository, "cat-file", "blob", object_id), encoding="utf-8", newline="")
        chart = root / WORKLOAD_CHART
        require(not load_yaml((chart / "Chart.yaml").read_text(encoding="utf-8")).get("dependencies"),
                "Candidate chart introduces Helm dependencies")
        image = image_identity((root / VALUES_PATH).read_text(encoding="utf-8"))
        require(expected_tag is None or image.tag == expected_tag, "Merge candidate selects a different image")
        env = {key: os.environ[key] for key in ("PATH", "SystemRoot", "TMP", "TEMP") if key in os.environ}
        env.update(HOME=isolated, USERPROFILE=isolated, KUBECONFIG=str(root / "absent-kubeconfig"),
                   HELM_CACHE_HOME=isolated, HELM_CONFIG_HOME=isolated, HELM_DATA_HOME=isolated)
        try:
            result = subprocess.check_output(["helm", "template", "workload-api", str(chart), "-n", "workloads"],
                                             cwd=root, env=env, timeout=30, stderr=subprocess.DEVNULL)
        except (OSError, subprocess.SubprocessError):
            raise PolicyError("Isolated candidate chart render failed") from None
    manifests = [document for document in yaml.safe_load_all(result) if isinstance(document, dict)]
    _verify_workload_manifests(manifests, image)
    return image.reference


def _verify_workload_manifests(manifests, image):
    required = {("apps/v1", "Deployment", "workload-api"), ("v1", "Service", "workload-api")}
    allowed = required | {
        ("networking.k8s.io/v1", "Ingress", "workload-api"),
        ("autoscaling/v2", "HorizontalPodAutoscaler", "workload-api"),
        ("policy/v1", "PodDisruptionBudget", "workload-api"),
        ("networking.k8s.io/v1", "NetworkPolicy", "workload-api"),
        ("v1", "ResourceQuota", "workload-api-budget"),
        ("v1", "LimitRange", "workload-api-budget"),
    }
    identities = {(obj.get("apiVersion"), obj.get("kind"), obj.get("metadata", {}).get("name"))
                  for obj in manifests}
    require(len(identities) == len(manifests) and required <= identities <= allowed
            and all(obj.get("metadata", {}).get("namespace", "workloads") == "workloads" for obj in manifests),
            "Candidate chart renders an unexpected object")
    validate_rendered(manifests, image)
    deployment = next(obj for obj in manifests if obj["kind"] == "Deployment")
    pod = deployment["spec"]["template"]["spec"]
    require(len(pod["containers"]) == 1 and not pod.get("initContainers") and not pod.get("ephemeralContainers"),
            "Candidate chart renders an unexpected container")
    require(not check_deployment(deployment), "Candidate Deployment fails the protected security policy")


def current_candidate(config, number, trusted_base):
    require(type(number) is int and number > 0 and is_sha(trusted_base), "Invalid protected base or PR number")
    pr = config.get(CONFIG_REPOSITORY, f"pulls/{number}")
    require(isinstance(pr, dict), "Malformed GitHub candidate response")
    require(type(pr.get("number")) is int and pr["number"] == number
            and pr.get("state") == "open" and pr.get("mergeable") is True,
            "GitHub has not resolved an open, mergeable candidate")
    require(pr.get("draft") is False, "GitHub candidate must be a non-draft PR")
    protected = config.get(CONFIG_REPOSITORY, "branches/main")
    try:
        base, head = pr["base"], pr["head"]
        base_repo = base["repo"]["full_name"].lower()
        protected_sha = protected["commit"]["sha"]
        base_ref, base_sha = base["ref"], base["sha"]
        head_sha, head_ref, head_repo = head["sha"], head["ref"], head["repo"]["full_name"]
    except (AttributeError, KeyError, TypeError):
        raise PolicyError("Malformed GitHub candidate response") from None
    require(base_repo == CONFIG_REPOSITORY and base_ref == "main" and base_sha == trusted_base
            and protected_sha == trusted_base and protected.get("protected") is True,
            "Config base is no longer the checked-out protected main")
    merge = pr.get("merge_commit_sha")
    require(is_sha(merge) and is_sha(head_sha), "GitHub candidate has no immutable merge and head SHAs")
    require(isinstance(head_ref, str) and head_ref and isinstance(head_repo, str) and head_repo,
            "Malformed GitHub candidate response")
    return pr, (base_sha, merge, head_sha, head_ref, head_repo)


def fetch_candidate(repository, number, merge, token):
    # Fetch the Git object only. The candidate tree is never checked out.
    basic = base64.b64encode(f"x-access-token:{token}".encode()).decode()
    env = os.environ | {
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_CONFIG_COUNT": "1",
        "GIT_CONFIG_KEY_0": "http.https://github.com/.extraheader",
        "GIT_CONFIG_VALUE_0": f"AUTHORIZATION: basic {basic}",
    }
    try:
        subprocess.run(
            ["git", "fetch", "--no-tags", "--no-recurse-submodules",
             f"https://github.com/{CONFIG_REPOSITORY}.git", f"refs/pull/{number}/merge"],
            cwd=repository, env=env, capture_output=True, timeout=30, check=True,
        )
    except (OSError, subprocess.SubprocessError):
        raise PolicyError("GitHub merge object is unavailable") from None
    require(git(repository, "rev-parse", "FETCH_HEAD").strip() == merge,
            "Fetched merge object does not match the GitHub candidate")


def render_promotion(repository, merge, tag):
    # The merge guard already restricts promotion to values.yaml. Use the
    # same immutable chart/render policy for promotion, rollback and review.
    return verify_workload_surface(repository, merge, expected_tag=tag)


def next_review_page(links, page):
    require(isinstance(links, list) and all(isinstance(link, str) for link in links),
            "Malformed GitHub review pagination")
    relations = {}
    for header in links:
        for field in re.split(r",\s*(?=<)", header):
            match = re.fullmatch(r'\s*<(https://api\.github\.com/[^<>]+)>;\s*rel="(next|prev|first|last)"\s*', field)
            require(match is not None and match[2] not in relations, "Malformed GitHub review pagination")
            relations[match[2]] = match[1]
    if "next" in relations:
        target = parse_qs(urlsplit(relations["next"]).query)
        require(target.get("page") == [str(page + 1)], "GitHub review pagination is not sequential")
    elif "last" in relations:
        require(parse_qs(urlsplit(relations["last"]).query).get("page") == [str(page)],
                "GitHub review pagination omitted the next page")
    return "next" in relations


def review_approved(config, number, head, marker, reviewer_ids, author_id):
    latest = {}
    seen = set()
    continuation = False
    for page in range(1, 11):
        reviews, links = config.get(CONFIG_REPOSITORY, f"pulls/{number}/reviews?per_page=100&page={page}",
                                    with_links=True)
        require(isinstance(reviews, list) and len(reviews) <= 100, "Malformed GitHub review page")
        require(reviews or not continuation, "GitHub review pagination ended before the next page")
        for review in reviews:
            require(isinstance(review, dict), "Malformed GitHub review")
            review_id, state = review.get("id"), review.get("state")
            require(type(review_id) is int and review_id > 0 and review_id not in seen,
                    "Missing or repeated GitHub review ID")
            seen.add(review_id)
            require(state in ("APPROVED", "CHANGES_REQUESTED", "DISMISSED", "COMMENTED", "PENDING"),
                    "Unknown GitHub review state")
            if state in ("COMMENTED", "PENDING"):
                continue
            user = review.get("user")
            require(isinstance(user, dict) and type(user.get("id")) is int and user["id"] > 0
                    and isinstance(user.get("type"), str), "Malformed GitHub reviewer identity")
            identity = user["id"]
            if identity not in reviewer_ids or identity == author_id or user["type"] != "User":
                continue
            try:
                submitted = datetime.fromisoformat(review["submitted_at"])
            except (KeyError, TypeError, ValueError):
                raise PolicyError("Malformed GitHub review timestamp") from None
            require(submitted.utcoffset() is not None, "Malformed GitHub review timestamp")
            body = review.get("body")
            require(is_sha(review.get("commit_id")) and (body is None or isinstance(body, str)),
                    "Malformed GitHub review binding")
            previous = latest.get(identity)
            require(previous is None or submitted != previous[0], "Ambiguous GitHub review chronology")
            if previous is None or submitted > previous[0]:
                latest[identity] = (submitted, review)
        continuation = next_review_page(links, page)
        if not continuation and len(reviews) < 100:
            current = [review for _, review in latest.values()]
            return all(r["state"] != "CHANGES_REQUESTED" for r in current) and any(
                r["state"] == "APPROVED" and r["commit_id"] == head and (r.get("body") or "").strip() == marker
                for r in current
            )
    raise PolicyError("PR review history exceeds the verified scan limit")


def publication_evidence(source, request, now):
    endpoint = f"actions/runs/{request.run_id}"
    attempt = f"{endpoint}/attempts/{request.run_attempt}"
    run = source.get(SOURCE_REPOSITORY, attempt)
    current = source.get(SOURCE_REPOSITORY, endpoint)
    require(current.get("id") == request.run_id and current.get("run_attempt") == request.run_attempt
            and run.get("status") == "completed", "Publication attempt is stale or incomplete")
    jobs = source.get(SOURCE_REPOSITORY, f"{attempt}/jobs?per_page=100")
    required_jobs = [job for job in jobs["jobs"] if job["name"] in PUBLISH_JOBS]
    require(jobs["total_count"] == len(jobs["jobs"]) and len(required_jobs) == len(PUBLISH_JOBS)
            and {job["name"] for job in required_jobs} == PUBLISH_JOBS.keys()
            and all(job["conclusion"] == "success" for job in required_jobs),
            "Required build, scan or publishing job is missing, failed or skipped")
    for job in required_jobs:
        steps = [step for step in job.get("steps", []) if step["name"] in PUBLISH_JOBS[job["name"]]]
        require(len(steps) == len(PUBLISH_JOBS[job["name"]])
                and {step["name"] for step in steps} == PUBLISH_JOBS[job["name"]]
                and all(step["conclusion"] == "success" for step in steps),
                "Required validation, scan or publication step is missing, failed or skipped")
    receipt = source.receipt(request)
    require(isinstance(receipt, dict), "Missing or invalid publication receipt")
    media_type = receipt.get("media_type")
    require(media_type in IMAGE_MANIFESTS, "Promotion requires a supported single-image manifest")
    require(re.fullmatch(r"[0-9a-f]{64}", str(receipt.get("archive_sha256", "")))
            and re.fullmatch(r"sha256:[0-9a-f]{64}", str(receipt.get("image_id", "")))
            and receipt.get("scanner_version") == "v0.76.2",
            "Publication receipt has no verified scan handoff")
    try:
        published = datetime.fromisoformat(receipt["published_at"])
        started = datetime.fromisoformat(run["run_started_at"])
        updated = datetime.fromisoformat(run["updated_at"])
        valid_time = started <= published <= updated and now - timedelta(days=30) <= published <= now
    except (TypeError, ValueError, KeyError):
        valid_time = False
    require(valid_time, "Publication receipt is stale or outside the trusted workflow attempt")
    protected = source.get(SOURCE_REPOSITORY, "branches/main")
    tip = protected["commit"]["sha"]
    require(protected.get("protected") is True, "Workload main is not protected")
    ancestor = False
    if request.mode == "repromote" and request.sha != tip:
        comparison = source.get(SOURCE_REPOSITORY, f"compare/{request.sha}...{tip}")
        ancestor = comparison["merge_base_commit"]["sha"] == request.sha
    digest = registry_digest(request, media_type=media_type, image_id=receipt["image_id"])
    verify_evidence(request, {
        "receipt": receipt, "run": run, "source_tip": tip, "ancestor": ancestor,
        "observed_digest": digest,
    })
    return tip


def verify_pull(repository, config, source, number, trusted_base, reviewer_ids, bot_id, *,
                now=None, fetch=None, expected_head="", expected_merge=""):
    pr, candidate = current_candidate(config, number, trusted_base)
    base, merge, head = candidate[:3]
    require(not expected_head or head == expected_head, "PR head no longer matches the event")
    require(not expected_merge or merge == expected_merge, "PR merge candidate no longer matches the refresh input")
    if fetch is not None:
        fetch(repository, number, merge)
    operation = check_merge(repository, *candidate)
    actor = pr.get("user") or {}
    author = actor.get("id")
    marker = None
    tip = None
    if operation == "promotion":
        require(type(bot_id) is int and bot_id > 0 and type(author) is int
                and author == bot_id and actor.get("type") == "Bot",
                "Promotion PR does not belong to the configured bot")
        require(bool(reviewer_ids), "Promotion requires authorized reviewers")
        state = read_state(load_yaml(git(repository, "show", f"{base}:{CONTROL_PATH}")))
        intent = state.request
        rendered = render_promotion(repository, merge, intent.sha)
        tip = publication_evidence(source, intent, now or datetime.now(timezone.utc))
        check_rejection_history(config, intent)
        marker = approval_marker(number, base, head, merge, intent, rendered)
    else:
        surface_change = touches_deployment_surface(repository, base, merge)
        values_changed = git(repository, "show", f"{base}:{VALUES_PATH}") != git(repository, "show", f"{merge}:{VALUES_PATH}")
        if operation == "rollback" or surface_change:
            marker = surface_review_marker(number, base, head, merge, operation)
            require(type(author) is int and author > 0 and reviewer_ids
                    and review_approved(config, number, head, marker, reviewer_ids, author),
                    f"Independent approval of exact Config change required. Review body: {marker}")
        if operation == "rollback" or surface_change or values_changed:
            verify_workload_surface(repository, merge)

    if operation == "promotion":
        require(review_approved(config, number, head, marker, reviewer_ids, author),
                f"Independent approval of exact candidate required. Review body: {marker}")
    refreshed, current = current_candidate(config, number, trusted_base)
    current_actor = refreshed.get("user") or {}
    require(current == candidate and current_actor.get("id") == author
            and current_actor.get("type") == actor.get("type")
            and (tip is None or source.head(SOURCE_REPOSITORY) == tip),
            "Protected refs or PR candidate changed during verification")
    if marker is not None:
        require(review_approved(config, number, head, marker, reviewer_ids, author),
                f"Independent approval changed during verification. Review body: {marker}")
    return operation, merge


def trusted_main(argv):
    parser = argparse.ArgumentParser(description="Verify the live GitHub merge candidate using protected policy.")
    parser.add_argument("--repository", type=Path, default=Path("."))
    parser.add_argument("--pr", type=int, required=True)
    parser.add_argument("--expected-head", default="")
    parser.add_argument("--expected-merge", default="")
    args = parser.parse_args(argv)
    try:
        expected_ref = f"{CONFIG_REPOSITORY}/.github/workflows/trusted-promotion.yml@refs/heads/main"
        base = os.environ["GITHUB_SHA"]
        event = os.environ["GITHUB_EVENT_NAME"]
        require(os.environ["GITHUB_REPOSITORY"].lower() == CONFIG_REPOSITORY
                and os.environ["GITHUB_REF"] == "refs/heads/main"
                and os.environ["GITHUB_REF_PROTECTED"] == "true"
                and os.environ["GITHUB_WORKFLOW_REF"].lower() == expected_ref
                and os.environ["GITHUB_WORKFLOW_SHA"] == base
                and is_sha(base)
                and git(args.repository, "rev-parse", "HEAD").strip() == base,
                "Guard must run from the protected Config workflow and checkout")
        require((event == "pull_request_target" and is_sha(args.expected_head) and not args.expected_merge)
                or (event == "workflow_dispatch" and is_sha(args.expected_merge) and not args.expected_head),
                "Trusted event requires its exact candidate SHA")
        token = os.environ["CONFIG_READ_TOKEN"]
        config = GitHubReader(token)
        source = GitHubReader(os.environ.get("WORKLOAD_READ_TOKEN") or token)
        reviewer_ids = {int(value) for value in os.environ.get("PROMOTION_REVIEWER_IDS", "").split()}
        configured_bot = int(os.environ.get("PROMOTION_BOT_ID") or "0")
        operation, merge = verify_pull(
            args.repository, config, source, args.pr, base, reviewer_ids, configured_bot,
            expected_head=args.expected_head, expected_merge=args.expected_merge,
            fetch=lambda repository, number, merge: fetch_candidate(repository, number, merge, token),
        )
    except (OSError, ValueError, TypeError, KeyError, AttributeError, yaml.YAMLError,
            binascii.Error, zipfile.BadZipFile) as error:
        message = str(error) if isinstance(error, PolicyError) else "Invalid or inaccessible trusted verification inputs"
        parser.exit(1, f"Promotion guard blocked: {message}\n")
    print(f"Trusted validation passed: {operation}; merge candidate {merge}")
    return 0


def main():
    if sys.argv[1:2] == ["--trusted-pr"]:
        return trusted_main(sys.argv[2:])
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository", type=Path, default=Path("."))
    parser.add_argument("--base", required=True)
    parser.add_argument("--merge", required=True)
    parser.add_argument("--head", required=True)
    parser.add_argument("--head-ref", required=True)
    parser.add_argument("--head-repository", required=True)
    parser.add_argument("--rendered", required=True, type=Path)
    args = parser.parse_args()
    try:
        result = check_merge(args.repository, args.base, args.merge, args.head, args.head_ref, args.head_repository,
                             args.rendered.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError, TypeError, KeyError, yaml.YAMLError) as error:
        message = str(error) if isinstance(error, PolicyError) else "Invalid or unreadable merge inputs"
        parser.exit(1, f"Promotion guard blocked: {message}\n")
    print(f"Local structural validation passed: {result}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
