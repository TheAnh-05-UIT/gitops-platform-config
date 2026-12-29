# GitOps configuration

The desired state that Argo CD deploys, and the policy that decides which image may enter it. Changes arrive only through reviewed pull requests to `main`. Part of the [GitOps Platform](https://github.com/TheAnh-05-UIT/gitops-platform).

| Path | Holds |
| --- | --- |
| `apps/` | Helm charts and values |
| `argocd/` | Argo CD projects and applications |
| `promotion/` | The selected image, the blocked images and the stored publication receipts |
| `scripts/` | Release bot, promotion guard and manifest policy checks |
| `observability/` | Metrics, logs and dashboards |

## How a release works

1. The workload repository publishes an image and a receipt that ties it to one commit, workflow run and digest.
2. `propose-release.yml` finds the receipt and opens one pull request with the new image, the release request and the receipt.
3. `trusted-promotion.yml` checks that pull request with the policy from protected `main`. One authorized person approves it.
4. Argo CD deploys the merge.

Start a rollback or a re-promotion from the same workflow with **Run workflow**. A rollback freezes releases and blocks the withdrawn image.

## Run the tests

You need Python 3.12 or later and Helm 4.

```sh
pip install PyYAML==6.0.3
python -B -m unittest discover -s tests
helm lint ./apps/workload-api
```
