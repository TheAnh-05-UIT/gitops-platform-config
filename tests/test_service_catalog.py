import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

from scripts.check_deployment_policies import check_deployment
from scripts.check_promotion import check_candidate, touches_deployment_surface, verify_workload_surface
from scripts.promotion_policy import CONFIG_REPOSITORY, PolicyError, image_identity, read_state, load_yaml
from scripts.service_catalog import CATALOG, CATALOG_PATH, UNRELEASED, generated_files, parse_catalog, sync

ROOT = Path(__file__).resolve().parents[1]
ENTRY = """
search-api:
  source: theanh-05-uit/search-api
  workflow: .github/workflows/release.yml
  image: ghcr.io/theanh-05-uit/search-api
"""


def git(folder, *args):
    return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-C", str(folder), *args],
                          check=True, capture_output=True, text=True).stdout.strip()


class CatalogTests(unittest.TestCase):
    def test_every_generated_file_matches_the_catalog(self):
        for path, text in generated_files().items():
            with self.subTest(path=path):
                self.assertEqual((ROOT / path).read_text(encoding="utf-8"), text, "Run: python -m scripts.service_catalog sync")
        for service in CATALOG.values():
            expected = {path for path in generated_files() if path.startswith(f"{service.chart_path}/templates/")}
            actual = {path.relative_to(ROOT).as_posix() for path in (ROOT / service.chart_path / "templates").rglob("*")}
            self.assertEqual(actual, expected)
            image_identity((ROOT / service.values_path).read_text(encoding="utf-8"), service)
            read_state(load_yaml((ROOT / service.control_path).read_text(encoding="utf-8")), service)

    def test_invalid_entries_are_rejected(self):
        valid = yaml.safe_load(ENTRY)["search-api"]
        for change in ({"source": "no-owner"}, {"workflow": "../x.yml"}, {"image": "docker.io/x/y"}, {"extra": 1},
                       {"image": "ghcr.io/someone-else/search-api"}, {"required_blocks": ["short"]}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                parse_catalog(yaml.safe_dump({"search-api": valid | change}))
        for name in ("Search", "../x", "x"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                parse_catalog(yaml.safe_dump({name: valid}))
        with self.assertRaisesRegex(ValueError, "share an image"):
            parse_catalog(yaml.safe_dump({"one-api": valid, "two-api": valid}))


@unittest.skipUnless(shutil.which("helm"), "Helm required")
class CandidateTests(unittest.TestCase):
    """Run the guard on real commits."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        for name in ("apps", "argocd", "catalog", "promotion"):
            shutil.copytree(ROOT / name, self.root / name)
        git(self.root, "init", "-q", "-b", "main")
        git(self.root, "config", "core.fileMode", "false")
        self.base = self.commit()

    def commit(self):
        git(self.root, "add", "-A")
        git(self.root, "commit", "-q", "--allow-empty", "-m", "fixture")
        return git(self.root, "rev-parse", "HEAD")

    def candidate(self):
        """Commit the working tree as a pull request and return its merge commit."""
        self.head = self.commit()
        tree = git(self.root, "rev-parse", "HEAD^{tree}")
        self.merge = git(self.root, "commit-tree", tree, "-p", self.base, "-p", self.head, "-m", "merge")
        return check_candidate(self.root, self.base, self.merge, self.head, "topic", CONFIG_REPOSITORY)

    def append(self, path, text):
        target = self.root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text((target.read_text(encoding="utf-8") if target.exists() else "") + text, encoding="utf-8")

    def test_one_catalog_entry_creates_a_deployable_service(self):
        self.append(CATALOG_PATH, ENTRY)
        created = sync(self.root)
        self.assertTrue(all("search-api" in path for path in created), created)
        self.assertEqual(self.candidate(), (None, "unchanged-image"))
        self.assertTrue(touches_deployment_surface(self.root, self.base, self.merge))
        service = parse_catalog((self.root / CATALOG_PATH).read_text())["search-api"]
        verify_workload_surface(self.root, self.merge, service=service)

    def test_new_service_cannot_arrive_with_an_image(self):
        self.append(CATALOG_PATH, ENTRY)
        sync(self.root)
        values = self.root / "apps/search-api/values.yaml"
        values.write_text(values.read_text().replace(UNRELEASED, "a" * 40))
        with self.assertRaisesRegex(PolicyError, "without an image"):
            self.candidate()

    def test_existing_entry_cannot_be_redirected(self):
        catalog = self.root / CATALOG_PATH
        catalog.write_text(catalog.read_text().replace("gitops-platform-orders-api", "gitops-platform-other-api"))
        with self.assertRaisesRegex(PolicyError, "cannot be changed or removed"):
            self.candidate()

    def test_markdown_in_templates_is_a_manifest(self):
        self.append("apps/workload-api/templates/notes.md", "\n---\napiVersion: apps/v1\nkind: Deployment\n"
                    "metadata: {name: evil}\nspec: {template: {spec: {containers: [{name: x, image: evil}]}}}\n")
        self.candidate()
        self.assertTrue(touches_deployment_surface(self.root, self.base, self.merge))
        with self.assertRaisesRegex(PolicyError, "unexpected object"):
            verify_workload_surface(self.root, self.merge)

    def test_plain_documentation_needs_no_approval(self):
        self.append("docs/README.md", "\nText\n")
        self.candidate()
        self.assertFalse(touches_deployment_surface(self.root, self.base, self.merge))

    def test_documentation_that_is_not_a_regular_file_needs_an_approval(self):
        # Argo CD refuses the whole repository when any symlink points outside it.
        link = git(self.root, "hash-object", "-w", "promotion/workload-api.yaml")
        for mode, target, path in (("120000", link, "docs/link.md"), ("160000", self.base, "docs/module.md"),
                                   ("120000", link, "README.md")):
            with self.subTest(mode=mode, path=path):
                git(self.root, "update-index", "--add", "--cacheinfo", f"{mode},{target},{path}")
                tree = git(self.root, "write-tree")
                merge = git(self.root, "commit-tree", tree, "-p", self.base, "-m", "candidate")
                git(self.root, "read-tree", self.base)
                self.assertTrue(touches_deployment_surface(self.root, self.base, merge))

    def test_documentation_with_an_unusual_path_needs_an_approval(self):
        # Argo CD cannot walk a path near the system limit, and git cannot check out a name over 255 bytes.
        blob = git(self.root, "hash-object", "-w", "promotion/workload-api.yaml")
        deep = "docs/" + ("d" * 250 + "/") * 15 + "x.md"
        for path in (deep, "docs/" + "a" * 300 + ".md", "rendered.yaml/x.md", "docs/two words.md"):
            with self.subTest(path=path[:40]):
                git(self.root, "update-index", "--add", "--cacheinfo", f"100644,{blob},{path}")
                merge = git(self.root, "commit-tree", git(self.root, "write-tree"), "-p", self.base, "-m", "candidate")
                git(self.root, "read-tree", self.base)
                self.assertTrue(touches_deployment_surface(self.root, self.base, merge))
                self.assertFalse(touches_deployment_surface(self.root, merge, self.base), "A removal needs no approval")

    def test_git_settings_cannot_hide_a_submodule(self):
        git(self.root, "config", "diff.ignoreSubmodules", "all")
        git(self.root, "update-index", "--add", "--cacheinfo", f"160000,{self.base},docs/module.md")
        merge = git(self.root, "commit-tree", git(self.root, "write-tree"), "-p", self.base, "-m", "candidate")
        self.assertTrue(touches_deployment_surface(self.root, self.base, merge))

    def test_documentation_in_a_chart_needs_an_approval(self):
        # The release check limits the files of a chart, so one bad file would stop later releases.
        self.append("apps/workload-api/release notes.md", "Text\n")
        self.candidate()
        self.assertTrue(touches_deployment_surface(self.root, self.base, self.merge))

    def change_values(self, **changes):
        path = self.root / "apps/workload-api/values.yaml"
        values = yaml.safe_load((ROOT / "apps/workload-api/values.yaml").read_text())
        path.write_text(yaml.safe_dump(values))
        self.base = self.commit()
        path.write_text(yaml.safe_dump(values | changes))
        self.candidate()
        return touches_deployment_surface(self.root, self.base, self.merge)

    def test_only_placement_values_need_no_approval(self):
        selector = {"idp.example.com/region": "eu-west-1"}
        self.assertFalse(self.change_values(replicaCount=3, nodeSelector=selector))
        for change in ({"migration": {"command": ["python", "-c", "print(1)"]}}, {"canary": SharedChartTests.CANARY},
                       {"networkPolicy": {"enabled": False, "allowedIngress": []}}, {"replicaCount": "3"},
                       {"replicaCount": 0}, {"replicaCount": 500}, {"nodeSelector": {"idp.example.com/region": "nowhere"}},
                       {"nodeSelector": {"idp.example.com/region": "zz-nowhere-9"}},
                       {"nodeSelector": {"idp.example.com/region": "<placement>"}},
                       {"postgres": {"enabled": True, "storage": "1Gi"}}, {"nodeSelector": selector | {"other": "x"}}):
            with self.subTest(change=change):
                self.assertTrue(self.change_values(**change))

    def test_values_that_only_python_reads_as_equal_need_an_approval(self):
        path = self.root / "apps/workload-api/values.yaml"
        text = path.read_text()
        for old, new in (("  enabled: false", "  enabled: 0"), ("maxReplicas: 3", "maxReplicas: 0b11")):
            with self.subTest(new=new):
                self.assertIn(old, text)
                path.write_text(text.replace(old, new, 1))
                self.candidate()
                self.assertTrue(touches_deployment_surface(self.root, self.base, self.merge))

    def test_every_other_file_needs_an_approval(self):
        # The guard runs from the repository root, so a module there would replace a library.
        for path in ("zipfile.py", "yaml/__init__.py", ".github/actions/x/action.yml", "tests/test_promotion.py",
                     ".gitattributes", "observability/metrics/x.yaml"):
            with self.subTest(path=path):
                self.append(path, "\n")
                self.candidate()
                self.assertTrue(touches_deployment_surface(self.root, self.base, self.merge))
                self.base = self.head

    def test_guard_accepts_a_canary(self):
        self.change_values(canary=SharedChartTests.CANARY)
        verify_workload_surface(self.root, self.merge)

    def test_policy_check_accepts_a_service_without_a_workload_only_before_its_release(self):
        manifest = self.root / "rendered.yaml"
        manifest.write_text("kind: Service\n")
        command = [sys.executable, str(ROOT / "scripts/check_deployment_policies.py"), str(manifest)]
        self.assertEqual(subprocess.run(command, capture_output=True).returncode, 1)
        self.assertEqual(subprocess.run([*command, "--unreleased"], capture_output=True).returncode, 0)

    def test_receipts_need_a_release(self):
        # A released service already has a folder here, and this test needs a file with that name.
        shutil.rmtree(self.root / "promotion/receipts", ignore_errors=True)
        self.base = self.commit()
        for path in ("promotion/receipts/unknown/x.json", "promotion/receipts/workload-api"):
            with self.subTest(path=path):
                self.append(path, "{}")
                with self.assertRaisesRegex(PolicyError, "only by a release"):
                    self.candidate()
                git(self.root, "rm", "-q", "--cached", path)
                (self.root / path).unlink()

    def test_two_services_cannot_change_together(self):
        for service in CATALOG.values():
            path = self.root / service.control_path
            state = yaml.safe_load(path.read_text())
            path.write_text(yaml.safe_dump(state | {"generation": state["generation"] + 1, "frozen": True, "request": None}))
        with self.assertRaisesRegex(PolicyError, "only the control file|one service"):
            self.candidate()


@unittest.skipUnless(shutil.which("helm"), "Helm required")
class SharedChartTests(unittest.TestCase):
    CANARY = {"enabled": True, "weight": 50, "initialDelay": "20s", "interval": "10s", "checks": 3, "window": "30s",
              "maxErrorRatio": 0.05, "prometheus": "http://prometheus.observability:9090"}

    def render(self, name, **values):
        with tempfile.NamedTemporaryFile("w", suffix=".yaml") as file:
            yaml.safe_dump(values, file)
            file.flush()
            output = subprocess.check_output(["helm", "template", name, str(ROOT / "apps" / name), "-f", file.name], text=True)
        return {(doc["kind"], doc["metadata"]["name"]): doc for doc in yaml.safe_load_all(output) if doc}

    def test_unreleased_service_renders_no_application_pod(self):
        self.assertFalse(any(kind in ("Deployment", "Rollout") for kind, _ in
                             self.render("orders-api", image={"tag": UNRELEASED})))

    def test_database_service_is_isolated_and_waits_for_its_migration(self):
        image = {"tag": "a" * 40, "digest": "sha256:" + "b" * 64}
        objects = self.render("orders-api", image=image)
        pod = objects["Deployment", "orders-api"]["spec"]["template"]["spec"]
        migrate, = pod["initContainers"]
        self.assertEqual(migrate["image"], pod["containers"][0]["image"])
        self.assertEqual(pod["containers"][0]["livenessProbe"]["httpGet"]["path"], "/livez")
        self.assertEqual(pod["containers"][0]["readinessProbe"]["httpGet"]["path"], "/healthz")
        policy = objects["NetworkPolicy", "orders-api-postgres"]["spec"]
        self.assertEqual(policy["ingress"][0]["from"], [{"podSelector": {"matchLabels": {"app.kubernetes.io/name": "orders-api"}}}])
        for key in (("Deployment", "orders-api"), ("StatefulSet", "orders-api-postgres")):
            self.assertEqual(check_deployment(objects[key]), [])
        self.assertFalse(any(kind == "Secret" for kind, _ in objects))

    def test_canary_replaces_the_deployment_and_blocks_on_errors(self):
        objects = self.render("workload-api", canary=self.CANARY)
        rollout = objects["Rollout", "workload-api"]
        self.assertNotIn(("Deployment", "workload-api"), objects)
        self.assertEqual(check_deployment(rollout), [])
        steps = rollout["spec"]["strategy"]["canary"]["steps"]
        self.assertEqual(steps[0], {"setWeight": 50})
        self.assertEqual(steps[1]["analysis"]["templates"], [{"templateName": "workload-api"}])
        metric, = objects["AnalysisTemplate", "workload-api"]["spec"]["metrics"]
        self.assertIn("workload_api_http_requests_total", metric["provider"]["prometheus"]["query"])
        self.assertIn('pod_template_hash="{{args.canary-hash}}"', metric["provider"]["prometheus"]["query"])
        self.assertIn("> 0.05", metric["failureCondition"])


if __name__ == "__main__":
    unittest.main()
