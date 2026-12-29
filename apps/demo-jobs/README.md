# Demo jobs

The worker logs an availability observation every 30 seconds. The CronJob groups three observations every 15 minutes and exits nonzero on a failed request. Both use the private workload API health endpoint. Logs contain only the event kind, counts and latency. The chart is disabled by default and creates a Deployment, CronJob and scoped NetworkPolicy when explicitly enabled.

```sh
helm lint ./apps/demo-jobs -n workloads -f apps/workload-api/values.yaml --set enabled=true
helm template demo-jobs ./apps/demo-jobs -n workloads -f apps/workload-api/values.yaml --set enabled=true
helm template workload-api ./apps/workload-api -n workloads -f apps/workload-api/examples/demo-lab.values.yaml
```

The demo uses the digest and placement label from the reviewed Workload API values. The API overlay admits the two named probe Pod roles in `workloads` along with the selected Traefik and Prometheus peers. Jobs allow DNS and the API Pod's HTTP port on egress. Confirm CoreDNS labels, at least two eligible nodes, capacity and Service DNAT behavior on the selected CNI. Explicit `imageDigest` and `placementRegion` still support standalone renders with no canonical values file.

Follow the [Config Argo CD gate](../../argocd/README.md). Prepare private copies of the [API variant](../../argocd/examples/workload-api-demo.yaml.example) and [jobs example](../../argocd/examples/demo-jobs.yaml.example) using the same reviewed Config commit in both. The API variant replaces the settings of the existing `workload-api` Application for this demo. Review both diffs, then sync `workload-api` and wait for readiness before syncing `demo-jobs`. Review the published image digest and availability, resources and private network policy as part of the approval.

```powershell
# Owner only, from the approved Config root with the AWS-15 context and loopback Argo connection.
kubectl --context $Context apply -f $ApiManifest -f $DemoManifest
argocd app diff workload-api --server localhost:8443 --revision $Revision
argocd app diff demo-jobs --server localhost:8443 --revision $Revision
# Separate owner approval after reviewing the observed diff.
argocd app sync workload-api --server localhost:8443 --revision $Revision
kubectl --context $Context -n workloads rollout status deployment/workload-api --timeout=3m
argocd app sync demo-jobs --server localhost:8443 --revision $Revision
kubectl --context $Context -n workloads rollout status deployment/demo-probe-worker --timeout=3m
kubectl --context $Context -n workloads get cronjob demo-availability-batch
kubectl --context $Context -n workloads logs deployment/demo-probe-worker --tail=5
```

Capture worker and next scheduled Job outcomes, relevant image digest and rollout revision without private node information. Stop if quotas, private DNS or policies fail. Roll back to the approved recorded Application settings and Git revision. Review deletion/prune separately. Jobs and logs consume the lab's existing compute and storage.
