"""Read the service catalog and generate the files that every service needs.

sync writes the shared chart and the Argo CD Application of each service. It creates
values and release control only once, because releases own them afterwards.
"""

import argparse
from dataclasses import dataclass
from pathlib import Path
import re

import yaml

ROOT = Path(__file__).resolve().parents[1]
CATALOG_PATH = "catalog/services.yaml"
CHART_SOURCE = "catalog/chart"
RECEIPTS_ROOT = "promotion/receipts/"
CONFIG_REPOSITORY = "theanh-05-uit/gitops-platform-config"
UNRELEASED = "0" * 40
FIELDS = {"source", "workflow", "image", "required_blocks", "values"}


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


def parse_catalog(text):
    entries = yaml.safe_load(text)
    if not isinstance(entries, dict) or not entries:
        raise ValueError("The catalog must map service names to entries")
    services = {}
    for name, entry in entries.items():
        if not re.fullmatch(r"[a-z][a-z0-9-]{0,38}[a-z0-9]", str(name)):
            raise ValueError(f"Invalid service name: {name}")
        if not isinstance(entry, dict) or not {"source", "workflow", "image"} <= set(entry) <= FIELDS:
            raise ValueError(f"{name}: expected source, workflow and image, and only known fields")
        blocks = tuple(entry.get("required_blocks", ()))
        if (not re.fullmatch(r"[a-z0-9-]+/[a-z0-9._-]+", entry["source"])
                or not re.fullmatch(r"\.github/workflows/[a-z0-9-]+\.yml", entry["workflow"])
                or not re.fullmatch(r"ghcr\.io/[a-z0-9-]+(/[a-z0-9._-]+)+", entry["image"])
                or entry["image"].split("/")[1] != entry["source"].split("/")[0]
                or not all(re.fullmatch(r"[0-9a-f]{40}", str(sha)) for sha in blocks)):
            raise ValueError(f"{name}: invalid source, workflow, image or block")
        services[name] = Service(name, entry["source"], entry["image"], entry["workflow"], blocks)
    for field in ("image_repository",):
        if len({getattr(service, field) for service in services.values()}) != len(services):
            raise ValueError("Two services cannot share an image repository")
    if len({(service.source_repository, service.workflow) for service in services.values()}) != len(services):
        raise ValueError("Two services cannot share a release workflow")
    return services


CATALOG = parse_catalog((ROOT / CATALOG_PATH).read_text(encoding="utf-8"))


def application(service):
    return f"""apiVersion: argoproj.io/v1alpha1
kind: Application
metadata:
  name: {service.name}
  namespace: argocd
spec:
  project: workload-lab
  source:
    repoURL: https://github.com/{CONFIG_REPOSITORY}.git
    targetRevision: main
    path: {service.chart_path}
  destination:
    server: https://kubernetes.default.svc
    namespace: workloads
  syncPolicy:
    automated:
      enabled: true
      prune: true
      selfHeal: true
"""


def first_values(service, extra):
    """Nothing runs until the first release replaces the all-zero tag."""
    text = f"""image:
  repository: "{service.image_repository}"
  tag: "{UNRELEASED}"

replicaCount: 2

nodeSelector:
  idp.example.com/region: ap-southeast-1

resources:
  requests:
    cpu: 100m
    memory: 64Mi
  limits:
    cpu: 250m
    memory: 128Mi

networkPolicy:
  enabled: true
  allowedIngress:
    - namespace: observability
      podLabels:
        idp.example.com/metrics-collector: workload-observability
"""
    return text + ("\n" + yaml.safe_dump(extra, sort_keys=False) if extra else "")


def first_control(service):
    blocks = [{"sha": sha, "digest": None, "reason": "Required by the catalog."} for sha in service.required_blocks]
    return yaml.safe_dump({"generation": 0, "frozen": False, "request": None, "blocked_images": blocks}, sort_keys=False)


def generated_files(root=ROOT):
    """Return path to content for every file that must always match the catalog."""
    source = root / CHART_SOURCE
    services = parse_catalog((root / CATALOG_PATH).read_text(encoding="utf-8"))
    files = {}
    for service in services.values():
        files[service.application_path] = application(service)
        files[f"{service.chart_path}/Chart.yaml"] = (
            f"apiVersion: v2\nname: {service.name}\nversion: 0.2.0\ntype: application\n")
        for path in sorted(item for item in source.rglob("*") if item.is_file()):
            files[f"{service.chart_path}/{path.relative_to(source).as_posix()}"] = path.read_text(encoding="utf-8")
    return files


def sync(root=ROOT):
    entries = yaml.safe_load((root / CATALOG_PATH).read_text(encoding="utf-8"))
    services = parse_catalog((root / CATALOG_PATH).read_text(encoding="utf-8"))
    files = generated_files(root)
    for name, service in services.items():
        for path, text in ((service.values_path, first_values(service, entries[name].get("values"))),
                           (service.control_path, first_control(service))):
            if not (root / path).exists():
                files[path] = text
    changed = []
    for path, text in files.items():
        target = root / path
        if not target.exists() or target.read_text(encoding="utf-8") != text:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text, encoding="utf-8", newline="\n")
            changed.append(path)
    return changed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("sync", "names"))
    if parser.parse_args().action == "names":
        print("\n".join(CATALOG))
        return
    for path in sync() or ["Everything is up to date"]:
        print(path)


if __name__ == "__main__":
    main()
