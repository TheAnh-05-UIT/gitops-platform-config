"""Trusted parser and transition rules for image releases."""

import json
import re
from dataclasses import dataclass
from typing import Any

import yaml

CONFIG_REPOSITORY = "theanh-05-uit/gitops-platform-config"
RECEIPTS_ROOT = "promotion/receipts/"
SCANNER_VERSION = "v0.76.2"
IMAGE_MANIFESTS = {
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
}


@dataclass(frozen=True)
class Service:
    name: str
    source_repository: str
    image_repository: str
    workflow: str
    required_blocks: tuple[str, ...] = ()

    @property
    def chart_path(self):
        return f"apps/{self.name}"

    @property
    def values_path(self):
        return f"{self.chart_path}/values.yaml"

    @property
    def control_path(self):
        return f"promotion/{self.name}.yaml"

    @property
    def application_path(self):
        return f"argocd/applications/{self.name}.yaml"

    def receipt_path(self, sha):
        return f"{RECEIPTS_ROOT}{self.name}/{sha}.json"


REVERTED_SHA = "2dd86b7d8237da0ae37878ae99bc9cf983e3a9d0"
WORKLOAD_API = Service(
    name="workload-api",
    source_repository="theanh-05-uit/gitops-platform-workload-api",
    image_repository="ghcr.io/theanh-05-uit/gitops-platform-workload-api",
    workflow=".github/workflows/ci.yml",
    required_blocks=(REVERTED_SHA,),
)
SOURCE_REPOSITORY = WORKLOAD_API.source_repository
IMAGE_REPOSITORY = WORKLOAD_API.image_repository
WORKFLOW = WORKLOAD_API.workflow
VALUES_PATH = WORKLOAD_API.values_path
CONTROL_PATH = WORKLOAD_API.control_path


class PolicyError(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise PolicyError(message)


def is_sha(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{40}", value) is not None


def is_digest(value):
    return isinstance(value, str) and re.fullmatch(r"sha256:[0-9a-f]{64}", value) is not None


class UniqueLoader(yaml.SafeLoader):
    def construct_mapping(self, node, deep=False):
        result = {}
        for key_node, value_node in node.value:
            key = self.construct_object(key_node, deep=deep)
            require(isinstance(key, str) and key not in result, "Non-string or duplicate YAML key")
            result[key] = self.construct_object(value_node, deep=deep)
        return result


def load_yaml(text):
    try:
        require(
            not any(isinstance(token, (yaml.tokens.AnchorToken, yaml.tokens.AliasToken))
                    for token in yaml.scan(text)),
            "YAML anchors and aliases are unsupported in promotion inputs",
        )
        return yaml.load(text, Loader=UniqueLoader)
    except yaml.YAMLError:
        raise PolicyError("Invalid YAML syntax") from None


def fields(value, names, name):
    require(isinstance(value, dict) and value.keys() == set(names.split()), f"Invalid {name} fields")


@dataclass(frozen=True)
class Block:
    sha: str
    digest: str | None
    reason: str


@dataclass(frozen=True)
class Request:
    id: str
    mode: str
    sha: str
    digest: str
    run_id: int
    run_attempt: int
    expected_tag: str
    decision: str
    replaces_blocks: tuple[str, ...]

    @property
    def branch(self):
        service, generation = self.id.rsplit("-g", 1)
        return f"promotion/{service}/g{generation}-{self.sha}"


@dataclass(frozen=True)
class State:
    generation: int
    frozen: bool
    request: Request | None
    blocks: tuple[Block, ...]


def read_state(value, service=WORKLOAD_API):
    fields(value, "generation frozen request blocked_images", "control")
    generation, frozen = value["generation"], value["frozen"]
    require(type(generation) is int and generation >= 0, "Invalid generation")
    require(type(frozen) is bool, "Invalid freeze state")
    require(isinstance(value["blocked_images"], list), "Invalid block list")
    blocks = []
    for row in value["blocked_images"]:
        fields(row, "sha digest reason", "block")
        require(is_sha(row["sha"]), "Invalid blocked SHA")
        require(row["digest"] is None or is_digest(row["digest"]), "Invalid blocked digest")
        require(isinstance(row["reason"], str) and row["reason"].strip(), "Missing block reason")
        blocks.append(Block(**row))
    require(len({block.sha for block in blocks}) == len(blocks), "Duplicate block")
    require({block.sha for block in blocks} >= set(service.required_blocks), "Historical block is required")
    candidate = value["request"]
    if candidate is None:
        return State(generation, frozen, None, tuple(blocks))
    fields(candidate, "id mode sha digest run_id run_attempt expected_tag decision replaces_blocks", "request")
    require(not frozen and generation > 0, "Frozen or initial state cannot authorize a promotion")
    require(candidate["id"] == f"{service.name}-g{generation}", "Request ID must match generation")
    require(candidate["mode"] in ("promote", "repromote"), "Invalid request mode")
    require(is_sha(candidate["sha"]) and is_sha(candidate["expected_tag"]), "Invalid request SHA tag")
    require(is_digest(candidate["digest"]), "Invalid request digest")
    for key in ("run_id", "run_attempt"):
        require(type(candidate[key]) is int and candidate[key] > 0, f"Invalid {key}")
    require(isinstance(candidate["decision"], str) and candidate["decision"].strip(), "Missing decision")
    replacements = candidate["replaces_blocks"]
    require(isinstance(replacements, list) and all(map(is_sha, replacements)), "Invalid block references")
    matched = {
        b.sha for b in blocks if b.sha == candidate["sha"] or b.digest == candidate["digest"]
    }
    if candidate["mode"] == "promote":
        require(not matched and not replacements, "Candidate is blocked or requests an override")
    else:
        require(matched and sorted(replacements) == sorted(matched), "Re-promotion must name every applicable block")
        require(all(b.sha != candidate["sha"] or b.digest in (None, candidate["digest"]) for b in blocks),
                "Re-promotion cannot rebind a blocked source SHA to another digest")
    req = Request(**(candidate | {"replaces_blocks": tuple(replacements)}))
    return State(generation, frozen, req, tuple(blocks))


@dataclass(frozen=True)
class ImageIdentity:
    tag: str
    digest: str | None = None
    repository: str = IMAGE_REPOSITORY

    @property
    def reference(self):
        suffix = f"@{self.digest}" if self.digest else f":{self.tag}"
        return self.repository + suffix


def image_identity(text, service=WORKLOAD_API):
    values = load_yaml(text)
    require(isinstance(values, dict), "Invalid workload values")
    image = values.get("image")
    require(isinstance(image, dict) and image.keys() in ({"repository", "tag"}, {"repository", "tag", "digest"}),
            "Invalid image fields")
    require(image["repository"] == service.image_repository, "Unexpected image repository")
    require(is_sha(image["tag"]), "Image tag must be a full workload SHA")
    require("digest" not in image or is_digest(image["digest"]), "Invalid image digest")
    return ImageIdentity(image["tag"], image.get("digest"), service.image_repository)


def image_tag(text):
    return image_identity(text).tag


def patch_tag(values, new_tag):
    require(image_identity(values).digest is None, "Digest-pinned images must use a paired source SHA and digest")
    return patch_image(values, ImageIdentity(new_tag))


def patch_image(values, target, service=WORKLOAD_API):
    current = image_identity(values, service)
    require(is_sha(target.tag) and (target.digest is None or is_digest(target.digest)), "Invalid replacement image")
    require(current.digest is None or target.digest is not None, "Cannot remove digest pinning")
    document = yaml.compose(values, Loader=UniqueLoader)
    image = next(v for k, v in document.value if k.value == "image")
    nodes = {key.value: (key, value) for key, value in image.value}
    edits = []
    for key, old, new in (("tag", current.tag, target.tag), ("digest", current.digest, target.digest)):
        if key in nodes:
            _, node = nodes[key]
            start, end = node.start_mark.index, node.end_mark.index
            quote = node.style or ""
            require(quote in ("", "'", '"') and values[start:end] == f"{quote}{old}{quote}",
                    "Unsupported image scalar layout")
            edits.append((start, end, f"{quote}{new}{quote}"))
    if current.digest is None and target.digest is not None:
        key, node = nodes["tag"]
        require(not image.flow_style and key.start_mark.line == node.end_mark.line, "Unsupported image mapping layout")
        end = values.find("\n", node.end_mark.index)
        indent = " " * key.start_mark.column
        newline = "\r\n" if end > 0 and values[end - 1] == "\r" else "\n"
        entry = f'{indent}digest: "{target.digest}"'
        edits.append((end + 1, end + 1, entry + newline) if end >= 0
                     else (len(values), len(values), newline + entry))
    updated = values
    for start, end, replacement in sorted(edits, reverse=True):
        updated = updated[:start] + replacement + updated[end:]
    require(image_identity(updated, service) == target, "Updated fields do not select the intended image")
    return updated


RECEIPT_FIELDS = (
    "version repository workflow sha run_id run_attempt image digest published_at "
    "media_type archive_sha256 image_id scanner_version"
)


def receipt_text(receipt):
    """The one stored form of a receipt. A stored receipt never changes."""
    return json.dumps(receipt, indent=2, sort_keys=True) + "\n"


def read_receipt(text, service=WORKLOAD_API):
    try:
        receipt = json.loads(text)
    except ValueError:
        raise PolicyError("Stored receipt is not valid JSON") from None
    fields(receipt, RECEIPT_FIELDS, "receipt")
    require(receipt_text(receipt) == text, "Stored receipt is not in its canonical form")
    require(type(receipt["version"]) is int and receipt["version"] == 1
            and receipt["repository"] == service.source_repository and receipt["workflow"] == service.workflow,
            "Receipt belongs to another publication workflow")
    require(is_sha(receipt["sha"]) and is_digest(receipt["digest"])
            and receipt["image"] == f"{service.image_repository}:{receipt['sha']}", "Receipt has an invalid image")
    require(all(type(receipt[key]) is int and receipt[key] > 0 for key in ("run_id", "run_attempt")),
            "Receipt has no workflow run")
    require(receipt["media_type"] in IMAGE_MANIFESTS, "Promotion requires a supported single-image manifest")
    require(re.fullmatch(r"[0-9a-f]{64}", str(receipt["archive_sha256"])) and is_digest(receipt["image_id"])
            and receipt["scanner_version"] == SCANNER_VERSION, "Publication receipt has no verified scan handoff")
    return receipt


def match_receipt(request, receipt):
    require(all(receipt[key] == getattr(request, key) for key in ("sha", "digest", "run_id", "run_attempt")),
            "Publication receipt does not match the release request")


def guard(base, proposed, old_values, new_values, paths, rollback_targets=frozenset(), *,
          head_ref=None, receipt=None, service=WORKLOAD_API):
    """Classify a change and reject anything that is not one of the allowed transitions.

    receipt is the stored receipt of the newly selected image, when the merge tree has one.
    """
    old_image, new_image = image_identity(old_values, service), image_identity(new_values, service)
    old_tag, new_tag = old_image.tag, new_image.tag
    if base == proposed:
        require(old_image == new_image, "An image change needs its release request in the same pull request")
        require(not any(path.startswith(RECEIPTS_ROOT + service.name + "/") for path in paths),
                "Receipts are written only by a release")
        return "unchanged-image"
    require(proposed.generation == base.generation + 1, "Control change must advance one generation")
    retained = proposed.blocks[:len(base.blocks)]
    require(len(retained) == len(base.blocks) and all(
        (old.sha, old.reason) == (new.sha, new.reason)
        and (old.digest is None or old.digest == new.digest)
        for old, new in zip(base.blocks, retained)
    ), "Historical blocks cannot be removed or rewritten")
    if old_image == new_image:
        require(paths == {service.control_path}, "A control change must change only the control file")
        require(proposed.request is None, "A release request must change the image in the same pull request")
        return "control"
    if proposed.frozen:
        require(paths == {service.control_path, service.values_path}, "Rollback must change only image and control")
        require(proposed.request is None, "Rollback must freeze and clear the request")
        added = proposed.blocks[len(base.blocks):]
        require(all(old == new or old.sha == old_tag for old, new in zip(base.blocks, retained)),
                "Rollback cannot update unrelated blocks")
        previous_block = any(block.sha == old_tag for block in base.blocks)
        require(tuple(block.sha for block in added) == (() if previous_block else (old_tag,)),
                "Rollback must block the withdrawn image")
        blocked = next(b for b in proposed.blocks if b.sha == old_tag)
        if old_image.digest:
            require(blocked.digest == old_image.digest, "Rollback block omits the withdrawn pinned digest")
        if base.request and base.request.sha == old_tag:
            require(blocked.digest == base.request.digest, "Rollback block omits the known digest")
        require(new_image in rollback_targets or (new_image.digest is None and new_tag in rollback_targets),
                "Rollback requires a prior image from trusted config history")
        require(not any(block.sha == new_tag or (new_image.digest is not None and block.digest == new_image.digest)
                        for block in proposed.blocks), "Rollback target is blocked")
        require(new_values == patch_image(old_values, new_image, service), "Rollback changes unrelated values")
        require(receipt is None or (receipt["sha"], receipt["digest"]) == (new_tag, new_image.digest),
                "Rollback target differs from its stored receipt")
        return "rollback"

    request = proposed.request
    require(request is not None, "An image change needs a release request")
    require(proposed.blocks == base.blocks, "A release cannot change the block list")
    require(request.mode == "repromote" or not base.frozen, "Releases are frozen")
    require(head_ref == request.branch, "Pull request branch does not identify this generation")
    require(old_tag == request.expected_tag and new_tag == request.sha, "Image does not match the release request")
    require(old_tag != new_tag, "An existing pin for the source SHA cannot be rebound")
    require(new_image.digest == request.digest, "Pin differs from the requested digest")
    require(receipt is not None, "A release needs the stored receipt of its image")
    match_receipt(request, receipt)
    added = {service.receipt_path(request.sha)} if request.mode == "promote" else set()
    require(paths == {service.control_path, service.values_path} | added,
            "A release changes only the control, values and its new receipt")
    require(new_values == patch_image(old_values, new_image, service), "Release changes unrelated values")
    return "release"


def validate_rendered(rendered: list[dict[str, Any]], image: str | ImageIdentity, service=WORKLOAD_API):
    identity = ImageIdentity(image) if isinstance(image, str) else image
    images = [
        container.get("image")
        for document in rendered
        if document.get("kind") == "Deployment" and document.get("metadata", {}).get("name") == service.name
        for container in document["spec"]["template"]["spec"]["containers"]
        if container.get("name") == service.name
    ]
    require(images == [identity.reference], "Rendered workload image does not match guarded values")
