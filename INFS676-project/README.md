# Cloud Security Digital Twin: code and experiment

For the project overview, see the [repository README](../README.md). For the
experiment design, see [`EXPERIMENT.md`](EXPERIMENT.md).

## Quick start

```bash
./run.sh setup               # Python dependencies
./run.sh quick               # smoke test: S01, S06, S13 × 1 repetition
./run.sh experiment          # all scenarios × 3 repetitions
./run.sh dashboard           # http://127.0.0.1:5000
./run.sh test                # pytest + opa test
```

Windows: `.\run.ps1 <same command>`. Every command is a thin wrapper around:

```bash
python -m twin list                                   # scenario catalog
python -m twin run [-s S01 S13] [-r 3] [-b auto|kind|k3s-docker|existing] [-o NAME]
python -m twin run --generated 20 -r 1                # random configurations (generalization)
python -m twin scale                                  # offline scalability experiment
python -m twin stix --run ci-kind                     # (re)export STIX 2.1 / Attack Flow bundles
python -m twin lab up|down -b kind                    # manage the lab cluster yourself
```

`python -m twin run` also validates every remediation in `scenarios/*/remediations.yaml`
(skip with `--no-remediation`) and writes validated STIX bundles.

## Lab backends

| Backend | What is real | When it is used |
|---|---|---|
| `kind` | Everything: API server, RBAC, admission, kubelet (pods run), kindnet NetworkPolicy enforcement | Developer machines with Docker; GitHub Actions |
| `k3s-docker` | API server, authentication, RBAC, admission. Pods are admitted but never run, so network probes are skipped and `exec` is observed at authorization level | Hosts where nested containers do not work |
| `existing` | Whatever the given kubeconfig points to (`--kubeconfig`, `--context`) | Your own cluster |

`auto` picks `kind` when nested containers work and `k3s-docker` otherwise.
In every mode the cloud side is a local moto server with IAM enforcement
switched on (`twin/cloud.py`, `twin/moto_server.py`). No real AWS account is
used. Only `busybox` workloads are deployed, and every Secret holds clearly
fake lab values.

## How a run works

```
scenario.yaml + k8s.yaml + cloud.yaml
      │ provision (cloud sandbox) + kubectl apply
      ▼
live lab ──collect──► state.json ──► models v1 / v2 / v3 ──► predicted edges P
      │                    │
      │                    └─► candidate universe U (every possible edge)
      └──── oracle executes every edge in U with the source's credentials ──► observed edges A
                                                   │
                       metrics over U: precision, recall, F1, blast-radius Jaccard,
                       missed/false sensitive targets, error causes, stability
                                                   │
                       OPA posture rules on state.json ──► scanner baseline
```

| Module | Role |
|---|---|
| `twin/collect.py` | Reads the cluster and cloud through read APIs. Never stores Secret values. |
| `twin/universe.py` | Edge vocabulary, candidate universe, blast-radius reachability |
| `twin/models/v1.py` | Runs the original builder (`scripts/pipeline/build-attack-graph.py`) unchanged |
| `twin/models/v2.py` | Documented RBAC and IAM semantics (v3 adds `netpol.py`) |
| `twin/oracle.py` | Executes each candidate edge and records the outcome and the evidence level |
| `twin/metrics.py`, `twin/report.py` | Scoring, `report.md`, CSV |
| `twin/posture.py` | Runs `policies/opa/posture.rego` (CIS-style scanner) and scores it |
| `twin/offline.py` | Builds the twin state from manifests (pre-deployment prediction, synthetic clusters) |
| `twin/remediation.py` | Predicts each fix (OPA what-if and twin), applies it, attacks again |
| `twin/generate.py`, `twin/scale.py` | Random configurations (generalization) and the offline scalability sweep |
| `twin/stix.py` | STIX 2.1 + MITRE Attack Flow export and validation |
| `web/` | Dashboard: model comparison, per-scenario predicted-vs-observed graph, OPA what-if |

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
