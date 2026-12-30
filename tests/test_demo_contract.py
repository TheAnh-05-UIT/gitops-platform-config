import json
import math
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[1]
WORKLOADS = "workloads"
API = {"app.kubernetes.io/name": "workload-api"}
WORKER = {"app.kubernetes.io/name": "demo-probe-worker", "idp.example.com/demo-probe": "true"}
BATCH = {**WORKER, "app.kubernetes.io/name": "demo-availability-batch"}


def load(path):
    return list(yaml.safe_load_all((ROOT / path).read_text(encoding="utf-8")))


def render(chart, *args):
    command = ["helm", "template", chart, f"apps/{chart}", "-n", WORKLOADS, *args]
    return [doc for doc in yaml.safe_load_all(subprocess.check_output(command, cwd=ROOT, text=True)) if doc]


def render_application(app, *overrides):
    source = app["spec"]["source"]
    settings = source["helm"]
    files = [arg for path in settings["valueFiles"] for arg in ("-f", str(ROOT / source["path"] / path))]
    with tempfile.TemporaryDirectory() as directory:
        if "valuesObject" in settings:
            values = Path(directory) / "values.json"
            values.write_text(json.dumps(settings["valuesObject"]), encoding="utf-8")
            files += ["-f", str(values)]
        docs = render(Path(source["path"]).name, *files, *overrides)
    return {doc["kind"]: doc for doc in docs}


def matches(selector, labels):
    if set(selector) - {"matchLabels"}:
        raise AssertionError("Update the evaluator for additional label selector fields")
    return all(labels.get(key) == value for key, value in selector.get("matchLabels", {}).items())


def allows(policies, direction, subject, peer, port, protocol="TCP"):
    namespace, labels = subject
    peer_namespace, peer_labels = peer
    peer_key = "from" if direction == "ingress" else "to"
    selected = [policy["spec"] for policy in policies
                if policy["metadata"].get("namespace", WORKLOADS) == namespace
                and direction.title() in policy["spec"]["policyTypes"]
                and matches(policy["spec"]["podSelector"], labels)]
    if not selected:
        return True
    for spec in selected:
        for rule in spec.get(direction, []):
            if rule.get("ports") and not any((p.get("port") is None or p["port"] == port)
                                             and p.get("protocol", "TCP") == protocol for p in rule["ports"]):
                continue
            if not rule.get(peer_key):
                return True
            for candidate in rule[peer_key]:
                if set(candidate) - {"namespaceSelector", "podSelector"}:
                    raise AssertionError("Update the evaluator for additional NetworkPolicy peer fields")
                namespace_match = (matches(candidate["namespaceSelector"], {"kubernetes.io/metadata.name": peer_namespace})
                                   if "namespaceSelector" in candidate else peer_namespace == namespace)
                if namespace_match and matches(candidate.get("podSelector", {}), peer_labels):
                    return True
    return False


def policies(*manifests):
    return [doc for documents in manifests for doc in documents if doc["kind"] == "NetworkPolicy"]


class DemoContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.canonical, = load("apps/workload-api/values.yaml")
        cls.api_app, = load("argocd/examples/workload-api-demo.yaml.example")
        cls.jobs_project, cls.jobs_app = load("argocd/examples/demo-jobs.yaml.example")
        cls.api = render_application(cls.api_app)
        cls.jobs = render_application(cls.jobs_app)
        cls.network = policies(cls.api.values(), cls.jobs.values())

    def test_private_demo_probes_have_egress_and_ingress(self):
        worker = self.jobs["Deployment"]["spec"]["template"]
        batch = self.jobs["CronJob"]["spec"]["jobTemplate"]["spec"]["template"]
        self.assertEqual([pod["metadata"]["labels"] for pod in (worker, batch)], [WORKER, BATCH])
        for pod in (worker, batch):
            probe = pod["metadata"]["labels"]
            with self.subTest(probe=probe["app.kubernetes.io/name"]):
                self.assertTrue(allows(self.network, "egress", (WORKLOADS, probe), (WORKLOADS, API), 8080))
                self.assertTrue(allows(self.network, "ingress", (WORKLOADS, API), (WORKLOADS, probe), 8080),
                                "private API ingress excludes the demo probe")

    def test_previous_profiles_stay_separate_from_the_demo(self):
        default = render("workload-api")
        self.assertEqual({doc["kind"] for doc in default}, {"Deployment", "Service", "NetworkPolicy"})
        self.assertEqual(render("demo-jobs"), [])
        for path in ("apps/workload-api/examples/private-lab.values.yaml",
                     "observability/metrics/private-workload.values.yaml"):
            network = policies(render("workload-api", "-f", path), self.jobs.values())
            for probe in (WORKER, BATCH):
                self.assertFalse(allows(network, "ingress", (WORKLOADS, API), (WORKLOADS, probe), 8080))

    def test_demo_network_keeps_peer_namespace_label_and_port_narrow(self):
        for peer in (("other", WORKER), (WORKLOADS, {"idp.example.com/demo-probe": "true"}),
                     (WORKLOADS, {"app.kubernetes.io/name": "demo-probe-worker"}),
                     (WORKLOADS, {"app.kubernetes.io/name": "other"})):
            self.assertFalse(allows(self.network, "ingress", (WORKLOADS, API), peer, 8080), peer)
        self.assertFalse(allows(self.network, "ingress", (WORKLOADS, API), (WORKLOADS, WORKER), 80))
        self.assertFalse(allows(self.network, "ingress", (WORKLOADS, API), (WORKLOADS, WORKER), 8080, "UDP"))
        self.assertFalse(allows(self.network, "ingress", (WORKLOADS, WORKER), (WORKLOADS, API), 8080))
        dns = ("kube-system", {"k8s-app": "kube-dns"})
        for probe in (WORKER, BATCH):
            for protocol in ("TCP", "UDP"):
                self.assertTrue(allows(self.network, "egress", (WORKLOADS, probe), dns, 53, protocol))
            for peer, port in ((dns, 80), (("other", dns[1]), 53), (("kube-system", {}), 53),
                               (("other", API), 8080), ((WORKLOADS, API), 8443)):
                self.assertFalse(allows(self.network, "egress", (WORKLOADS, probe), peer, port))
        self.assertFalse(allows(self.network, "egress", (WORKLOADS, API), dns, 53))

    def test_argo_examples_use_one_commit_same_ownership_and_manual_sync(self):
        baseline, = load("argocd/applications/workload-api.yaml")
        project, = load("argocd/projects/workload-lab.yaml")
        self.assertEqual(self.api_app["metadata"], baseline["metadata"])
        self.assertEqual(self.api_app["spec"]["destination"], baseline["spec"]["destination"])
        revisions = set()
        for app, scope, docs in ((self.api_app, project, self.api), (self.jobs_app, self.jobs_project, self.jobs)):
            spec = app["spec"]
            self.assertEqual(spec["project"], scope["metadata"]["name"])
            self.assertEqual(scope["spec"]["destinations"], [spec["destination"]])
            self.assertEqual(scope["spec"]["sourceRepos"], [spec["source"]["repoURL"]])
            self.assertEqual(scope["spec"]["clusterResourceWhitelist"], [])
            self.assertEqual(spec["syncPolicy"], {"automated": {"enabled": False}})
            allowed = {(item["group"], item["kind"]) for item in scope["spec"]["namespaceResourceWhitelist"]}
            used = {(doc["apiVersion"].partition("/")[0] if "/" in doc["apiVersion"] else "", kind)
                    for kind, doc in docs.items()}
            # The shared chart can also render a canary rollout and a lab database.
            optional = {("apps", "StatefulSet"), ("argoproj.io", "Rollout"), ("argoproj.io", "AnalysisTemplate")}
            self.assertLessEqual(used, allowed)
            self.assertLessEqual(allowed - used, optional)
            revisions.add(spec["source"]["targetRevision"])
        self.assertEqual(revisions, {"<reviewed-config-commit>"})

    def test_image_placement_probes_and_service_contract(self):
        image = self.canonical["image"]
        reference = image["repository"] + "@" + image["digest"]
        override = ("--set", r"nodeSelector.idp\.example\.com/region=eu-west-1")
        api = render_application(self.api_app, *override)
        jobs = render_application(self.jobs_app, *override)
        for expected_placement, api_docs, jobs_docs in ((self.canonical["nodeSelector"], self.api, self.jobs),
                 ({"idp.example.com/region": "eu-west-1"}, api, jobs)):
            deploy = api_docs["Deployment"]["spec"]["template"]
            worker = jobs_docs["Deployment"]["spec"]["template"]
            batch = jobs_docs["CronJob"]["spec"]["jobTemplate"]["spec"]["template"]
            port, = api_docs["Service"]["spec"]["ports"]
            self.assertEqual(port, {"name": "http", "port": 80, "targetPort": "http"})
            self.assertEqual(deploy["metadata"]["labels"], api_docs["Service"]["spec"]["selector"])
            container, = deploy["spec"]["containers"]
            self.assertEqual(container["ports"], [{"name": "http", "containerPort": 8080}])
            self.assertEqual(container["livenessProbe"]["tcpSocket"], {"port": "http"})
            for probe in ("readinessProbe", "startupProbe"):
                self.assertEqual(container[probe]["httpGet"], {"path": "/healthz", "port": "http"})
            for pod in (deploy, worker, batch):
                self.assertEqual(pod["spec"]["nodeSelector"], expected_placement)
                self.assertEqual(pod["spec"]["containers"][0]["image"], reference)

    def test_canonical_jobs_inputs_reject_mixed_mode_and_missing_digest(self):
        command = ["helm", "template", "demo-jobs", "apps/demo-jobs", "-n", WORKLOADS,
                   "-f", "apps/workload-api/values.yaml", "--set", "enabled=true"]
        for settings, reason in (("placementRegion=eu-west-1", "cannot mix canonical"),
                                 ("image.digest=", "requires the independently verified image digest"),
                                 ("image.tag=latest", "requires the canonical workload repository and source SHA")):
            with self.subTest(settings=settings):
                result = subprocess.run([*command, "--set", settings], cwd=ROOT, text=True, capture_output=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(reason, result.stderr)

    def test_autoscaling_disruption_and_budget_fit_concurrent_rollouts(self):
        hpa = self.api["HorizontalPodAutoscaler"]["spec"]
        pdb = self.api["PodDisruptionBudget"]["spec"]
        quota = self.api["ResourceQuota"]["spec"]["hard"]
        deployment = self.api["Deployment"]["spec"]
        self.assertNotIn("replicas", deployment)
        self.assertEqual(hpa["scaleTargetRef"], {"apiVersion": "apps/v1", "kind": "Deployment", "name": "workload-api"})
        self.assertEqual((hpa["minReplicas"], hpa["maxReplicas"]), (2, 3))
        self.assertEqual(hpa["metrics"][0]["resource"]["name"], "cpu")
        self.assertLess(pdb["minAvailable"], hpa["minReplicas"])
        self.assertEqual(pdb["selector"], deployment["selector"])
        self.assertEqual(deployment["template"]["spec"]["topologySpreadConstraints"][0]["whenUnsatisfiable"], "ScheduleAnyway")
        worker = self.jobs["Deployment"]["spec"]
        cron = self.jobs["CronJob"]["spec"]
        self.assertEqual(cron["concurrencyPolicy"], "Forbid")
        api_peak = hpa["maxReplicas"] + math.ceil(hpa["maxReplicas"] / 4)
        worker_peak = worker["replicas"] + math.ceil(worker["replicas"] / 4)
        pods = ((api_peak, deployment["template"]), (worker_peak, worker["template"]),
                (1, cron["jobTemplate"]["spec"]["template"]))
        self.assertLessEqual(sum(count for count, _ in pods), int(quota["pods"]))
        for section in ("requests", "limits"):
            cpu = sum(count * int(pod["spec"]["containers"][0]["resources"][section]["cpu"].removesuffix("m"))
                      for count, pod in pods)
            memory = sum(count * int(pod["spec"]["containers"][0]["resources"][section]["memory"].removesuffix("Mi"))
                         for count, pod in pods)
            cpu_limit = quota[section + ".cpu"]
            self.assertLessEqual(cpu, int(cpu_limit.removesuffix("m")) * (1 if cpu_limit.endswith("m") else 1000))
            self.assertLessEqual(memory, int(quota[section + ".memory"].removesuffix("Gi")) * 1024)

    def test_observability_uses_the_effective_demo_service_and_policy(self):
        stack, = load("observability/metrics/stack.values.yaml")
        monitor, _ = load("observability/metrics/workload-monitoring.yaml")
        prometheus = stack["prometheus"]["prometheusSpec"]
        source = ("observability", prometheus["podMetadata"]["labels"])
        self.assertTrue(allows(self.network, "ingress", (WORKLOADS, API), source, 8080))
        self.assertTrue(allows(self.network, "ingress", (WORKLOADS, API), ("kube-system", {"app.kubernetes.io/name": "traefik"}), 8080))
        self.assertEqual(monitor["spec"]["selector"]["matchLabels"], self.api["Service"]["metadata"]["labels"])
        self.assertEqual(monitor["metadata"]["labels"], {"release": "lab-observe"})
        self.assertEqual(monitor["spec"]["namespaceSelector"]["matchNames"], [WORKLOADS])
        endpoint, = monitor["spec"]["endpoints"]
        self.assertEqual(endpoint["port"], self.api["Service"]["spec"]["ports"][0]["name"])
        self.assertEqual(endpoint["path"], "/metrics")
        rule, = self.api["Ingress"]["spec"]["rules"]
        path, = rule["http"]["paths"]
        self.assertEqual((path["path"], path["pathType"]), ("/", "Exact"))
        self.assertEqual(path["backend"]["service"], {"name": "workload-api", "port": {"name": "http"}})
        config, = load("observability/metrics/dashboard.yaml")
        dashboard = json.loads(config["data"]["workload-api.json"])
        self.assertEqual({item["datasource"]["uid"] for item in dashboard["panels"]}, {"prometheus"})
        _, _, _, alloy_config, alloy = load("observability/logs/alloy.yaml")
        loki, = load("observability/logs/loki.values.yaml")
        logs, = load("observability/logs/grafana-loki.values.yaml")
        policy, = load("observability/logs/loki-policy.yaml")
        url = f"http://{loki['fullnameOverride']}.observability.svc:3100"
        self.assertIn(url + "/loki/api/v1/push", alloy_config["data"]["config.alloy"])
        self.assertEqual(logs["grafana"]["additionalDataSources"][0]["url"], url)
        loki_pod = ("observability", policy["spec"]["podSelector"]["matchLabels"])
        for labels in (alloy["spec"]["template"]["metadata"]["labels"], stack["grafana"]["podLabels"]):
            self.assertTrue(allows([policy], "ingress", loki_pod, ("observability", labels), 3100))
            self.assertFalse(allows([policy], "ingress", loki_pod, (WORKLOADS, labels), 3100))
