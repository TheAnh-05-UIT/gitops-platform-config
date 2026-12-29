from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import yaml

from scripts.check_promotion import render_promotion, verify_workload_surface
from scripts.promotion_policy import (
    CONTROL_PATH, IMAGE_REPOSITORY, REVERTED_SHA, VALUES_PATH, WORKLOAD_API, ImageIdentity,
    PolicyError, guard, image_identity, patch_image, read_state, validate_rendered,
)

ROOT = Path(__file__).resolve().parents[1]
CURRENT = "a" * 40
CANDIDATE = "b" * 40
OLD_DIGEST = "sha256:" + "c" * 64
DIGEST = "sha256:" + "d" * 64
VALUES = f'image:\n  repository: "{IMAGE_REPOSITORY}"\n  tag: "{CURRENT}" # provenance\nreplicaCount: 2\n'
BLOCKS = [{"sha": REVERTED_SHA, "digest": None, "reason": "Historical revert"}]


def approved(candidate=CANDIDATE):
    return read_state({
        "generation": 1, "frozen": False, "blocked_images": BLOCKS,
        "request": {
            "id": "workload-api-g1", "mode": "promote", "sha": candidate, "digest": DIGEST, "run_id": 1,
            "run_attempt": 1, "expected_tag": CURRENT, "decision": "synthetic", "replaces_blocks": [],
        },
    })


class DigestCompatibilityTests(unittest.TestCase):
    def test_patch_pins_digest_and_preserves_placement_comments_and_crlf(self):
        base = VALUES.replace("\n", "\r\n")
        patched = patch_image(base, ImageIdentity(CANDIDATE, DIGEST))
        self.assertIn(f'  tag: "{CANDIDATE}" # provenance\r\n  digest: "{DIGEST}"\r\nreplicaCount: 2\r\n', patched)
        self.assertEqual(image_identity(patched).reference, f"{IMAGE_REPOSITORY}@{DIGEST}")

    def release(self, old, new, state=None):
        state, base = state or approved(), read_state({
            "generation": 0, "frozen": False, "request": None, "blocked_images": BLOCKS,
        })
        receipt = {"sha": state.request.sha, "digest": state.request.digest, "run_id": 1, "run_attempt": 1}
        paths = {CONTROL_PATH, VALUES_PATH, WORKLOAD_API.receipt_path(state.request.sha)}
        return guard(base, state, old, new, paths, head_ref=state.request.branch, receipt=receipt)

    def test_guard_uses_paired_source_and_digest_and_rejects_downgrade(self):
        pinned = patch_image(VALUES, ImageIdentity(CURRENT, OLD_DIGEST))
        self.assertEqual(self.release(pinned, patch_image(pinned, ImageIdentity(CANDIDATE, DIGEST))), "release")
        for new, reason in (
            (patch_image(VALUES, ImageIdentity(CANDIDATE, OLD_DIGEST)), "Pin differs from the requested digest"),
            (patch_image(VALUES, ImageIdentity("e" * 40, DIGEST)), "Image does not match the release request"),
            (VALUES.replace(CURRENT, CANDIDATE), "Pin differs from the requested digest"),
        ):
            with self.subTest(reason=reason), self.assertRaisesRegex(PolicyError, reason):
                self.release(pinned, new)

    def test_existing_pin_cannot_be_rebound(self):
        other = patch_image(VALUES, ImageIdentity(CURRENT, OLD_DIGEST))
        with self.assertRaisesRegex(PolicyError, "cannot be rebound"):
            self.release(other, patch_image(VALUES, ImageIdentity(CURRENT, DIGEST)), approved(CURRENT))

    def test_rollback_matches_trusted_pair_and_blocks_digest_aliases(self):
        state = approved()
        withdrawn = patch_image(VALUES, ImageIdentity(CANDIDATE, DIGEST))
        prior = ImageIdentity(CURRENT, OLD_DIGEST)
        target = patch_image(withdrawn, prior)
        paths = {CONTROL_PATH, VALUES_PATH}
        rollover = {"generation": 2, "frozen": True, "request": None,
                    "blocked_images": BLOCKS + [{"sha": CANDIDATE, "digest": DIGEST, "reason": "Synthetic rollback"}]}
        paused = read_state(rollover)
        self.assertEqual(guard(state, paused, withdrawn, target, paths, {prior}), "rollback")
        with self.assertRaisesRegex(PolicyError, "prior image from trusted config history"):
            guard(state, paused, withdrawn, target, paths, {CURRENT})
        alias = ImageIdentity(CURRENT, DIGEST)
        tempting = patch_image(withdrawn, alias)
        with self.assertRaisesRegex(PolicyError, "Rollback target is blocked"):
            guard(state, paused, withdrawn, tempting, paths, {alias})

    @unittest.skipUnless(shutil.which("helm"), "Helm required")
    def test_digest_render_and_invalid_value(self):
        with tempfile.TemporaryDirectory() as temp:
            values = Path(temp) / "values.yaml"
            values.write_text(patch_image(VALUES, ImageIdentity(CANDIDATE, DIGEST)), encoding="utf-8")
            command = ["helm", "template", "workload-api", "./apps/workload-api", "-f", str(values)]
            result = subprocess.check_output(command, cwd=ROOT)
            validate_rendered([doc for doc in yaml.safe_load_all(result) if doc], ImageIdentity(CANDIDATE, DIGEST))
            malformed = VALUES.replace("replicaCount", '  digest: "sha256:wrong"\nreplicaCount')
            values.write_text(malformed, encoding="utf-8")
            result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("digest", result.stderr)
            with self.assertRaisesRegex(PolicyError, "Invalid image digest"):
                image_identity(malformed)

    @unittest.skipUnless(shutil.which("helm"), "Helm required")
    def test_surface_render_rejects_a_literal_changed_image(self):
        rendered_source = ROOT / "apps/workload-api"
        items = [(path.relative_to(ROOT).as_posix(), path.read_text(encoding="utf-8"))
                 for path in rendered_source.rglob("*") if path.is_file()]
        content = {f"{index:040x}": text for index, (_, text) in enumerate(items, 1)}
        sha_for_path = {path: f"{index:040x}" for index, (path, _) in enumerate(items, 1)}

        def read_object(repository, *args):
            if args[0] == "show":
                assert args[-1].endswith(WORKLOAD_API.application_path)
                return (ROOT / WORKLOAD_API.application_path).read_text(encoding="utf-8")
            if args[0] == "ls-tree":
                return "\0".join(f"100644 blob {sha}\t{path}" for path, sha in sha_for_path.items())
            body = content[args[-1]]
            return str(len(body.encode())) if args[1] == "-s" else body

        with patch("scripts.check_promotion.git", side_effect=read_object):
            values_id = sha_for_path[VALUES_PATH]
            default = content[values_id]
            image = yaml.safe_load(default)["image"]
            self.assertEqual(verify_workload_surface(ROOT, CURRENT), f"{IMAGE_REPOSITORY}@{image['digest']}")
            for option in ("networkPolicy", "autoscaling", "namespaceBudget"):
                with self.subTest(option=option):
                    data = yaml.safe_load(default)
                    data[option]["enabled"] = True
                    content[values_id] = yaml.safe_dump(data)
                    self.assertEqual(render_promotion(ROOT, CURRENT, image["tag"]),
                                     f"{IMAGE_REPOSITORY}@{image['digest']}")
            sha = sha_for_path["apps/workload-api/templates/deployment.yaml"]
            original = content[sha]
            legacy = yaml.safe_load(default)
            del legacy["image"]["digest"]
            for values, reference, template_image in (
                (default, f"{IMAGE_REPOSITORY}@{image['digest']}",
                 "{{ .Values.image.repository }}@{{ .Values.image.digest }}"),
                (yaml.safe_dump(legacy), f"{IMAGE_REPOSITORY}:{image['tag']}",
                 "{{ .Values.image.repository }}:{{ .Values.image.tag }}"),
            ):
                with self.subTest(reference=reference):
                    content[values_id] = values
                    content[sha] = original
                    self.assertEqual(verify_workload_surface(ROOT, CURRENT), reference)
                    content[sha] = original.replace(template_image, "fixture/wrong:v1")
                    with self.assertRaisesRegex(PolicyError, "does not match guarded values"):
                        verify_workload_surface(ROOT, CURRENT)
            content[values_id] = default
            content[sha] = original
            extra = "f" * 40
            sha_for_path["apps/workload-api/templates/extra.yaml"] = extra
            content[extra] = original.replace("- name: workload-api", "- name: alternate")
            with self.assertRaisesRegex(PolicyError, "renders an unexpected object"):
                verify_workload_surface(ROOT, CURRENT)
