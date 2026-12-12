# Code

The experiment harness (`twin`), the prediction models, the OPA policies and the
dashboard. How to install and run it: [`instructions/`](../instructions/README.md).

| Path | Contents |
|---|---|
| `twin/` | Experiment harness: collector, candidate universe, models v1–v3, oracle, metrics, remediation, generator, scale, STIX |
| `scripts/pipeline/build-attack-graph.py` | The original graph builder from the midterm, used unchanged as model v1 |
| `policies/opa/` | OPA/Rego: `posture.rego` (CIS-style scanner baseline), `graph.rego` (what-if controls) |
| `web/` | Results dashboard (Flask) |
| `tests/` | Unit tests (pytest); Rego tests are in `policies/opa/` |
| `run.sh`, `run.ps1` | One-command entry points |
| `archive/` | Earlier iterations (OSAKA, LocalStack pipeline, first dashboard) and why they were retired |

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


Scenarios and results live in [`experimentation/`](../experimentation/).
