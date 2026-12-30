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
    CATALOG, CONFIG_REPOSITORY, RECEIPTS_ROOT, UNRELEASED, WORKLOAD_API, PolicyError, guard, image_identity, is_sha, load_yaml,
    match_receipt, read_receipt, read_state, receipt_text, require, validate_rendered,
)
from .service_catalog import CATALOG_PATH, parse_catalog
from .check_deployment_policies import check_deployment
from .promote_image import GitHubReader, check_rejection_history, registry_digest, verify_run

# Each caller names its job after the service, so the names are "<service> / <job>" and unique.
PUBLISH_JOBS = {
    "Build and smoke": {"Build image", "Test the running image", "Upload tested image"},
    "Scan image": {"Verify image archive", "Scan image with Trivy", "Scan image secrets",
                             "Generate SBOM from tested image", "Upload image SBOM"},
    "Publish image": {"Verify image archive", "Load the scanned image", "Publish image to GHCR",
                                "Upload verified publication receipt"},
}


def git(repository, *args):
    try:
        return subprocess.check_output(
            ["git", "-c", "diff.ignoreSubmodules=none", *args], cwd=repository, stderr=subprocess.DEVNULL, timeout=30,
        ).decode("utf-8")
    except (OSError, subprocess.SubprocessError, UnicodeError):
        raise PolicyError("Required Git objects are inaccessible") from None


def tree_file(repository, commit, path):
    """Return a file from a commit, or None when that commit does not have it."""
    if not git(repository, "ls-tree", "--name-only", commit, "--", path).strip():
        return None
    return git(repository, "show", f"{commit}:{path}")


def check_merge(repository, base, merge, head, head_ref, head_repository, rendered=None, *, service=WORKLOAD_API):
    require(all(map(is_sha, (base, merge, head))), "Expected immutable Git commit SHAs")
    parents = git(repository, "rev-list", "--parents", "-n", "1", merge).split()
    require(parents == [merge, base, head], "Merge candidate does not match the trusted base and PR head")
    raw = git(repository, "diff", "--no-renames", "--raw", "--no-abbrev", "-z", base, merge).split("\0")
    entries = {path: entry.split() for entry, path in zip(raw[::2], raw[1::2])}
    changes = {path: entry[4] for path, entry in entries.items()}
    require(all(entry[1] in ("100644", "000000") for path, entry in entries.items()
                if path.startswith(("promotion/", "catalog/")) or path == service.values_path),
            "Release files must be regular files")
    require(all(kind == "A" for path, kind in changes.items() if path.startswith(RECEIPTS_ROOT)),
            "Stored receipts cannot be changed or removed")
    old = git(repository, "show", f"{base}:{service.values_path}")
    new = git(repository, "show", f"{merge}:{service.values_path}")
    before = read_state(load_yaml(git(repository, "show", f"{base}:{service.control_path}")), service)
    after = read_state(load_yaml(git(repository, "show", f"{merge}:{service.control_path}")), service)
    target = image_identity(new, service)
    changed = image_identity(old, service) != target
    rollback_targets = set()
    if before != after and after.frozen and after.request is None and changed:
        commits = git(repository, "log", "--first-parent", "--format=%H", base, "--", service.values_path)
        for commit in commits.splitlines():
            try:
                rollback_targets.add(image_identity(git(repository, "show", f"{commit}:{service.values_path}"), service))
            except PolicyError:
                continue
    stored = tree_file(repository, merge, service.receipt_path(target.tag)) if changed else None
    operation = guard(before, after, old, new, set(changes), rollback_targets, head_ref=head_ref,
                      receipt=read_receipt(stored, service) if stored is not None else None, service=service)
    if operation == "release":
        require(head_repository.lower() == CONFIG_REPOSITORY, "Release branch must belong to the config repository")
    if rendered is not None:
        manifests = [doc for doc in yaml.safe_load_all(rendered) if isinstance(doc, dict)]
        validate_rendered(manifests, target, service)
    return operation


def check_candidate(repository, base, merge, head, head_ref, head_repository):
    """Return the one service that this change releases or controls, and the operation."""
    candidate = (base, merge, head, head_ref, head_repository)
    operations = {name: check_merge(repository, *candidate, service=service) for name, service in CATALOG.items()}
    active = [name for name, operation in operations.items() if operation != "unchanged-image"]
    require(len(active) <= 1, "Change the image or control of one service per pull request")
    if active:
        return CATALOG[active[0]], operations[active[0]]
    paths = git(repository, "diff", "--no-renames", "--name-only", "-z", base, merge).split("\0")
    require(not any(path.startswith(RECEIPTS_ROOT) for path in paths), "Receipts are written only by a release")
    if CATALOG_PATH in paths:
        check_catalog_change(repository, merge)
    return None, "unchanged-image"


def check_catalog_change(repository, merge):
    """A new service starts without an image, so its first image must pass a normal release."""
    try:
        services = parse_catalog(git(repository, "show", f"{merge}:{CATALOG_PATH}"))
    except (ValueError, TypeError, AttributeError, yaml.YAMLError):
        raise PolicyError("Invalid service catalog") from None
    for name, service in CATALOG.items():
        require(services.get(name) == service, "A catalog entry in use cannot be changed or removed")
    for name in services.keys() - CATALOG.keys():
        service = services[name]
        image = image_identity(git(repository, "show", f"{merge}:{service.values_path}"), service)
        state = read_state(load_yaml(git(repository, "show", f"{merge}:{service.control_path}")), service)
        require(image.tag == UNRELEASED and image.digest is None and state.generation == 0 and state.request is None,
                "A new service must start without an image")


def approval_marker(number, base, head, merge, intent, rendered_image, service=WORKLOAD_API):
    request = intent if isinstance(intent, dict) else asdict(intent)
    binding = {
        "config": CONFIG_REPOSITORY,
        "pr": number,
        "base": base,
        "head": head,
        "merge": merge,
        "intent": request,
        "generation": int(request["id"].rsplit("-g", 1)[1]),
        "source_repository": service.source_repository,
        "rendered_image": rendered_image,
    }
    encoded = json.dumps(binding, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return "promotion-approval-sha256:" + hashlib.sha256(encoded).hexdigest()


def surface_review_marker(number, base, head, merge, operation):
    # These candidates can change the effective image without changing image values.
    payload = [CONFIG_REPOSITORY, number, base, head, merge, operation]
    return "config-surface-approval-sha256:" + hashlib.sha256(json.dumps(payload).encode("utf-8")).hexdigest()


# Plain names only. A directory has no dot, so it cannot take the place of a file that a tool writes.
DOCUMENTATION = re.compile(r"(?:\.github/)?(?:[A-Za-z0-9_-]+/)*[A-Za-z0-9_.-]+\.md")


def is_documentation(path, mode):
    """A Markdown file in a chart can be a manifest, or break the file limits of the release check.

    A link out of the repository, or a path near the system limit, stops Argo CD for every service.
    """
    if not path.endswith(".md") or path.lower().startswith(("apps/", "catalog/")):
        return False
    return mode == "000000" or mode == "100644" and len(path) <= 200 and DOCUMENTATION.fullmatch(path) is not None


# The two lines that the portal may propose. The regions are those of optimizer/data/regions.csv
# in the platform repository. A snapshot may offer another region, which then needs an approval.
PLACEMENT_LINES = (
    re.compile(r"(?m)^(replicaCount:[ \t]*)[1-3](?=[ \t]*(?:#[^\r\n]*)?\r?$)"),
    re.compile(r"(?m)^(nodeSelector:[ \t]*\r?\n[ \t]+idp\.example\.com/region:[ \t]*)"
               r"(?:us-east-1|eu-west-1|ap-southeast-1)(?=[ \t]*(?:#[^\r\n]*)?\r?$)"),
)


def without_placement(text):
    """Mask the placement lines. Comparing text avoids YAML that Python and Helm read differently."""
    load_yaml(text)  # Refuses a NUL character, so no file can contain the mask itself.
    for line in PLACEMENT_LINES:
        text = line.sub("\\1\0", text)
    return text


def touches_deployment_surface(repository, base, merge):
    """Return False only for documentation and placement. Every other file needs an approval.

    The guard and the bot run from the repository root, so any new file there can change them.
    """
    values = {service.values_path for service in CATALOG.values()}
    raw = git(repository, "diff", "--no-renames", "--raw", "-z", base, merge).split("\0")
    paths = {path: entry.split()[1] for entry, path in zip(raw[::2], raw[1::2])}
    if any(not is_documentation(path, mode) for path, mode in paths.items() if path not in values):
        return True
    return any(without_placement(git(repository, "show", f"{base}:{path}"))
               != without_placement(git(repository, "show", f"{merge}:{path}")) for path in paths.keys() & values)


def verify_workload_surface(repository, merge, *, expected_tag=None, service=WORKLOAD_API):
    """Read only regular Git blobs and render in an empty Helm environment."""
    application = load_yaml(git(repository, "show", f"{merge}:{service.application_path}"))
    source = application["spec"]["source"]
    require(source == {"repoURL": f"https://github.com/{CONFIG_REPOSITORY}.git", "path": service.chart_path,
                       "targetRevision": "main"} and not application["spec"].get("sources")
            and application["spec"]["destination"] == {"namespace": "workloads", "server": "https://kubernetes.default.svc"},
            "Workload Application source or effective Helm values changed")
    entries = [row for row in git(repository, "ls-tree", "-r", "-z", merge, "--", service.chart_path).split("\0") if row]
    require(2 <= len(entries) <= 80, "Candidate chart file count is outside the verified range")
    with tempfile.TemporaryDirectory() as isolated:
        root = Path(isolated)
        for entry in entries:
            metadata, path = entry.split("\t", 1)
            mode, kind, object_id = metadata.split()
            parts = path.split("/")
            require(mode == "100644" and kind == "blob" and is_sha(object_id)
                    and parts[:2] == service.chart_path.split("/")
                    and all(re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*", part) for part in parts),
                    "Candidate chart contains an unsupported Git entry")
            size = int(git(repository, "cat-file", "-s", object_id))
            require(0 <= size <= 131072, "Candidate chart file is too large")
            output = root.joinpath(*parts)
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(git(repository, "cat-file", "blob", object_id), encoding="utf-8", newline="")
        chart = root / service.chart_path
        require(not load_yaml((chart / "Chart.yaml").read_text(encoding="utf-8")).get("dependencies"),
                "Candidate chart introduces Helm dependencies")
        image = image_identity((root / service.values_path).read_text(encoding="utf-8"), service)
        require(expected_tag is None or image.tag == expected_tag, "Merge candidate selects a different image")
        env = {key: os.environ[key] for key in ("PATH", "SystemRoot", "TMP", "TEMP") if key in os.environ}
        env.update(HOME=isolated, USERPROFILE=isolated, KUBECONFIG=str(root / "absent-kubeconfig"),
                   HELM_CACHE_HOME=isolated, HELM_CONFIG_HOME=isolated, HELM_DATA_HOME=isolated)
        try:
            result = subprocess.check_output(["helm", "template", service.name, str(chart), "-n", "workloads"],
                                             cwd=root, env=env, timeout=30, stderr=subprocess.DEVNULL)
        except (OSError, subprocess.SubprocessError):
            raise PolicyError("Isolated candidate chart render failed") from None
    manifests = [document for document in yaml.safe_load_all(result) if isinstance(document, dict)]
    _verify_workload_manifests(manifests, image, service)
    return image.reference


def _verify_workload_manifests(manifests, image, service):
    # Values may choose a canary Rollout and a lab database. Nothing else may own Pods.
    owners = [obj for obj in manifests if obj.get("kind") in ("Deployment", "Rollout")]
    postgres = f"{service.name}-postgres"
    required = {("v1", "Service", service.name)}
    if image.tag != UNRELEASED:
        require(len(owners) == 1, "Candidate chart renders an unexpected object")
        required.add(("argoproj.io/v1alpha1", "Rollout", service.name) if owners[0]["kind"] == "Rollout"
                     else ("apps/v1", "Deployment", service.name))
    allowed = required | {
        ("networking.k8s.io/v1", "Ingress", service.name),
        ("autoscaling/v2", "HorizontalPodAutoscaler", service.name),
        ("policy/v1", "PodDisruptionBudget", service.name),
        ("networking.k8s.io/v1", "NetworkPolicy", service.name),
        ("v1", "ResourceQuota", f"{service.name}-budget"),
        ("v1", "LimitRange", f"{service.name}-budget"),
        ("argoproj.io/v1alpha1", "AnalysisTemplate", service.name),
        ("v1", "Service", postgres), ("apps/v1", "StatefulSet", postgres),
        ("networking.k8s.io/v1", "NetworkPolicy", postgres),
    }
    identities = {(obj.get("apiVersion"), obj.get("kind"), obj.get("metadata", {}).get("name"))
                  for obj in manifests}
    require(len(identities) == len(manifests) and required <= identities <= allowed
            and all(obj.get("metadata", {}).get("namespace", "workloads") == "workloads" for obj in manifests),
            "Candidate chart renders an unexpected object")
    for obj in manifests:
        if obj["kind"] not in ("Deployment", "Rollout", "StatefulSet"):
            continue
        pod = obj["spec"]["template"]["spec"]
        first = pod.get("initContainers") or []
        require(len(pod["containers"]) == 1 and not pod.get("ephemeralContainers"),
                "Candidate chart renders an unexpected container")
        if obj["kind"] == "StatefulSet":
            require(not first and re.fullmatch(r"docker\.io/library/postgres@sha256:[0-9a-f]{64}",
                                               pod["containers"][0]["image"]),
                    "Candidate database must be the pinned PostgreSQL image")
        else:
            require([(item["name"], item["image"]) for item in first] in ([], [("migrate", image.reference)]),
                    "Candidate chart renders an unexpected container")
        require(not check_deployment(obj), "Candidate workload fails the protected security policy")
    if image.tag != UNRELEASED:
        validate_rendered(manifests, image, service)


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


def render_promotion(repository, merge, tag, service=WORKLOAD_API):
    # Use the same chart and render policy for a release, a rollback and a review.
    return verify_workload_surface(repository, merge, expected_tag=tag, service=service)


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


def publication_evidence(source, request, committed, now, service=WORKLOAD_API):
    """Compare a new receipt with the original evidence on GitHub and in the registry."""
    endpoint = f"actions/runs/{request.run_id}"
    attempt = f"{endpoint}/attempts/{request.run_attempt}"
    run = source.get(service.source_repository, attempt)
    current = source.get(service.source_repository, endpoint)
    require(current.get("id") == request.run_id and current.get("run_attempt") == request.run_attempt
            and run.get("status") == "completed", "Publication attempt is stale or incomplete")
    jobs = source.get(service.source_repository, f"{attempt}/jobs?per_page=100")
    publish_jobs = {f"{service.name} / {name}": steps for name, steps in PUBLISH_JOBS.items()}
    required_jobs = [job for job in jobs["jobs"] if job["name"] in publish_jobs]
    require(jobs["total_count"] == len(jobs["jobs"]) and len(required_jobs) == len(publish_jobs)
            and {job["name"] for job in required_jobs} == publish_jobs.keys()
            and all(job["conclusion"] == "success" for job in required_jobs),
            "Required build, scan or publishing job is missing, failed or skipped")
    for job in required_jobs:
        steps = [step for step in job.get("steps", []) if step["name"] in publish_jobs[job["name"]]]
        require(len(steps) == len(publish_jobs[job["name"]])
                and {step["name"] for step in steps} == publish_jobs[job["name"]]
                and all(step["conclusion"] == "success" for step in steps),
                "Required validation, scan or publication step is missing, failed or skipped")
    receipt = source.receipt(request, service)
    require(isinstance(receipt, dict), "Missing or invalid publication receipt")
    require(receipt == committed, "Committed receipt differs from the original on GitHub")
    read_receipt(receipt_text(receipt), service)
    match_receipt(request, receipt)
    verify_run(request, run, service)
    try:
        published = datetime.fromisoformat(receipt["published_at"])
        started = datetime.fromisoformat(run["run_started_at"])
        updated = datetime.fromisoformat(run["updated_at"])
        valid_time = started <= published <= updated and now - timedelta(days=30) <= published <= now
    except (TypeError, ValueError, KeyError):
        valid_time = False
    require(valid_time, "Publication receipt is stale or outside the trusted workflow attempt")
    tip = source_tip(source, service)
    require(request.sha == tip[1], "A newer commit of this service exists on workload main")
    registry_digest(request, media_type=receipt["media_type"], image_id=receipt["image_id"], service=service)
    return tip


def stored_evidence(source, request, receipt, service=WORKLOAD_API):
    """Check a re-promotion with the receipt that a reviewed release stored on protected main.

    The GitHub artifact expires after 30 days, so it is not needed here.
    """
    match_receipt(request, receipt)
    tip = source_tip(source, service)
    if request.sha != tip[0]:
        comparison = source.get(service.source_repository, f"compare/{request.sha}...{tip[0]}")
        require(comparison["merge_base_commit"]["sha"] == request.sha, "Release source is not part of workload main")
    registry_digest(request, media_type=receipt["media_type"], image_id=receipt["image_id"], service=service)
    return tip


def source_tip(source, service):
    """Return the tip of protected main and the newest commit that started this service's workflow."""
    protected = source.get(service.source_repository, "branches/main")
    require(protected.get("protected") is True, "Workload main is not protected")
    workflow = service.workflow.rsplit("/", 1)[1]
    listing = source.get(service.source_repository, f"actions/workflows/{workflow}/runs?branch=main&event=push&per_page=1")
    newest = [run["head_sha"] for run in listing["workflow_runs"]]
    tip = (protected["commit"]["sha"], newest[0] if newest else None)
    require(is_sha(tip[0]) and (newest == [] or is_sha(tip[1])), "Missing workload main SHA")
    return tip


def verify_pull(repository, config, source, number, trusted_base, reviewer_ids, bot_id, *,
                now=None, fetch=None, expected_head="", expected_merge=""):
    pr, candidate = current_candidate(config, number, trusted_base)
    base, merge, head = candidate[:3]
    require(not expected_head or head == expected_head, "PR head no longer matches the event")
    require(not expected_merge or merge == expected_merge, "PR merge candidate no longer matches the refresh input")
    if fetch is not None:
        fetch(repository, number, merge)
    service, operation = check_candidate(repository, *candidate)
    actor = pr.get("user") or {}
    author = actor.get("id")
    marker = None
    tip = None
    if operation == "release":
        require(type(bot_id) is int and bot_id > 0 and type(author) is int
                and author == bot_id and actor.get("type") == "Bot",
                "Release PR does not belong to the configured bot")
        require(bool(reviewer_ids), "A release requires authorized reviewers")
        intent = read_state(load_yaml(git(repository, "show", f"{merge}:{service.control_path}")), service).request
        rendered = render_promotion(repository, merge, intent.sha, service)
        path = service.receipt_path(intent.sha)
        if intent.mode == "promote":
            receipt = read_receipt(git(repository, "show", f"{merge}:{path}"), service)
            tip = publication_evidence(source, intent, receipt, now or datetime.now(timezone.utc), service)
        else:
            receipt = read_receipt(git(repository, "show", f"{base}:{path}"), service)
            tip = stored_evidence(source, intent, receipt, service)
        check_rejection_history(config, intent, service)
        marker = approval_marker(number, base, head, merge, intent, rendered, service)
    else:
        surface_change = touches_deployment_surface(repository, base, merge)
        changed = [item for item in CATALOG.values()
                   if git(repository, "show", f"{base}:{item.values_path}")
                   != git(repository, "show", f"{merge}:{item.values_path}")]
        if operation == "rollback" or surface_change:
            marker = surface_review_marker(number, base, head, merge, operation)
            require(type(author) is int and author > 0 and reviewer_ids
                    and review_approved(config, number, head, marker, reviewer_ids, author),
                    f"Independent approval of exact Config change required. Review body: {marker}")
        for item in CATALOG.values() if surface_change else changed:
            verify_workload_surface(repository, merge, service=item)

    if operation == "release":
        require(review_approved(config, number, head, marker, reviewer_ids, author),
                f"Independent approval of exact candidate required. Review body: {marker}")
    refreshed, current = current_candidate(config, number, trusted_base)
    current_actor = refreshed.get("user") or {}
    require(current == candidate and current_actor.get("id") == author
            and current_actor.get("type") == actor.get("type")
            and (tip is None or source_tip(source, service) == tip),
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
    parser.add_argument("--rendered", type=Path, help="Rendered workload-api manifests, to compare their image as well")
    args = parser.parse_args()
    try:
        _, result = check_candidate(args.repository, args.base, args.merge, args.head, args.head_ref,
                                    args.head_repository)
        if args.rendered:
            check_merge(args.repository, args.base, args.merge, args.head, args.head_ref, args.head_repository,
                        args.rendered.read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError, KeyError, yaml.YAMLError) as error:
        message = str(error) if isinstance(error, PolicyError) else "Invalid or unreadable merge inputs"
        parser.exit(1, f"Promotion guard blocked: {message}\n")
    print(f"Local structural validation passed: {result}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
