# GitOps configuration

The desired state that Argo CD deploys, and the policy that decides which image may enter it. Changes arrive only through reviewed pull requests to `main`. Part of the [GitOps Platform](https://github.com/TheAnh-05-UIT/gitops-platform).

| Path | Holds |
| --- | --- |
| `apps/` | Helm charts and values |
| `argocd/` | Argo CD projects and applications |
| `promotion/` | Which image is approved, and which images are blocked |
| `scripts/` | Promotion guard and manifest policy checks |
| `observability/` | Metrics, logs and dashboards |

## Run the tests

You need Python 3.12 or later and Helm 4.

```sh
pip install PyYAML==6.0.3
python -B -m unittest discover -s tests
helm lint ./apps/workload-api
```
