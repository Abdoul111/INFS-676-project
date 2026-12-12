# Experimentation

Scenarios, configuration, datasets and results. The experiment design (metrics,
oracle, threats to validity) is in [`EXPERIMENT.md`](EXPERIMENT.md); how to run it
is in [`instructions/`](../instructions/README.md).

| Path | Contents |
|---|---|
| `scenarios/` | 15 executable attack scenarios (`scenario.yaml`, `k8s.yaml`, `cloud.yaml`, `remediations.yaml`), each mapped to ATT&CK |
| `results/ci-kind/` | **Main run**: full kind lab, 15 scenarios × 3 repetitions, 443 measured edges, remediation and STIX ([report](results/ci-kind/report.md)) |
| `results/ci-kind-generated/` | Generalization: 20 random configurations, 14,308 measured edges ([report](results/ci-kind-generated/report.md)) |
| `results/controlplane-k3s*/` | Control-plane-only runs (no pods, no network probes) |
| `results/scale/` | Offline scalability sweep, 10 → 400 workloads ([report](results/scale/report.md)) |
| `results/index.json` | List of all runs |
| `EXPERIMENT.md` | Experiment design |
| `CALDERA.md` | Designed, not built: Caldera as a second oracle |

## Output of a run

`results/<run>/`:

- `report.md`: human-readable summary, all tables;
- `summary.json`: everything the dashboard shows;
- `scenario-metrics.csv`: one row per scenario × model;
- `<scenario>/edges.json`: every candidate edge with its observed outcome, the
  evidence level, the probe detail and each model's prediction;
- `<scenario>/state.json`: the collected configuration (no Secret values);
- `<scenario>/manifest.yaml`: the exact Kubernetes objects applied;
- `<scenario>/remediation.json`: the remediation validation (if the scenario has fixes);
- `stix/<scenario>.json`: the STIX 2.1 bundle with its Attack Flow.

`results/scale/` holds the scalability sweep.

`results/index.json` lists all runs.


## Adding a scenario

Create `scenarios/SNN-name/` with the following files:

- `scenario.yaml`: id, title, family, description, hypothesis, `mitre`,
  `start`, `namespaces`, `serviceAccounts` (optionally `iamRole`), and
  `workloads` (rendered as busybox pods serving the listed ports);
- `k8s.yaml`: any extra objects (RBAC, Secrets, NetworkPolicies);
- `cloud.yaml`: `buckets` (`sensitive: true` marks targets), `roles` (`irsa`,
  `trust`, `policies`) and `users` (`credentialsSecret` stores their keys in a
  Kubernetes Secret).

Do not write the expected outcome anywhere: the oracle measures it.
