# Validation methodology

## Purpose and scope

The Cloud Twin validation work checks whether graph reachability predictions
agree with scenario expectations and, when controlled actions have been run,
with observed outcomes. It is an empirical graph-modeling exercise, not a
machine-learning benchmark.

The repository currently has five offline Kubernetes RBAC fixtures and one
diagnostic cross-cloud path built from the collected LocalStack snapshot. The
offline fixtures are reproducible model tests; they do not execute Kubernetes
API calls. The cross-cloud path is a configuration-derived prediction; it does
not prove that a role session was obtained or an S3 object was read.

Public resources are recorded as comparison references in
`data/validation/scenario-catalog.json`. They are not automatically downloaded,
merged into the project graph, or scored as if they were ground truth. The
Invictus CloudTrail logs are AWS event data without the corresponding graph
snapshots; KubeHound is a graph-model comparison; Kubernetes Goat is a
testbed; and Stratus Red Team/Grimoire generate AWS traces in a separate AWS
environment.

## Scenario catalog

| Scenario ID | Classification | Expected result | Current interpretation |
|---|---|---:|---|
| `k8s-vulnerable-rbac` | Positive control | Secret reachable | `web-sa` is granted `get` and `list` on Secrets. |
| `k8s-restricted-rbac` | Negative control | Secret not reachable | `web-sa` can read ConfigMaps but has no Secret permission. |
| `k8s-mixed-rbac` | **Problematic edge case** | Secret reachable | `list` is removed, but `get` remains. Secret contents are still exposed. |
| `k8s-wildcard-secret-rbac` | **Problematic edge case** | Three Secrets reachable | Wildcard verbs and resources grant broad access to all modeled Secrets in the namespace. |
| `k8s-cross-namespace-secret-binding` | **Problematic edge case** | Two shared Secrets reachable | A RoleBinding in `shared-secrets` binds the `cloud-twin/web-sa` identity; access is scoped to the binding namespace. |
| `cloud-twin-cross-cloud-path` | **Problematic model gap** | Sensitive object predicted reachable | The graph predicts role assumption and S3 access, but role trust is not checked against the source principal, IAM trust conditions are not evaluated, and no credential exchange/object read has been observed. |

`data/validation/scenario-catalog.json` is the authoritative scenario and
external-source registry. Fixture data stays in `data/scenarios/`. The
`problematic` flag means a scenario contains a known unsafe configuration or
modeling limitation; it is not synonymous with a failed test.

## Policy-profile demonstrations

The legacy dashboard's OPA policy lab can replay the same graph with six
different guardrails: an approved-ServiceAccount allow-list, wildcard-RBAC
denial, cross-namespace denial, IAM role-chaining prevention, sensitive-S3
protection, and a layered combination. These rules target different graph
edges, so a class demonstration can show a precise control boundary—for
example, wildcard denial blocks the wildcard fixture but leaves a narrow
`get` permission alone, while the namespace rule blocks cross-namespace
Secret edges but preserves same-namespace access.

The dashboard recalculates modeled paths after each OPA decision. This validates
the rule against the local fixture graph, not against a live Kubernetes API,
AWS authorization decision, or observed attack outcome. Record controlled
observations separately before treating a policy profile as empirically
validated.

## Run the validation report

From the project directory:

```powershell
python .\scripts\pipeline\validate-osaka-scenarios.py
```

The command reads:

- `data/raw/localstack-state.json` as the base cloud snapshot
- `data/scenarios/<fixture>` for Kubernetes scenario overrides
- `data/validation/scenario-catalog.json` for expected reachability and checks
- `data/validation/observations.json` for explicitly recorded observations

It writes the structured report to `data/validation/latest.json`. To make a
model mismatch fail a scripted check:

```powershell
python .\scripts\pipeline\validate-osaka-scenarios.py --fail-on-model-mismatch
```

The default command records failures in the report without stopping OSAKA
synchronization, so the dashboard can display the discrepancy.

Each report also records the base LocalStack snapshot's collection time,
region, and endpoint. Review the snapshot time before interpreting results;
refresh the environment and state collection when the fixture or policy state
has changed.

## Evidence levels and result semantics

- **Model check** compares `predictedReachable` with the scenario's
  `expectedReachable` oracle. `PASS` means only that the graph implementation
  agrees with the declared scenario expectation.
- **Observed check** compares a recorded action outcome (`allow`/`deny`) with
  the expected action outcome in the catalog.
- **Observed path** is scored only after every check marked
  `requiredForPath` has an observation. A missing action is unknown, never an
  implicit denial.
- **Observed status** is `NOT_RUN`, `PARTIAL`, `MATCH`, or `MISMATCH`.
- **Precision, recall, and accuracy** compare predicted reachability with
  completed observed paths only. If no path has been observed, these metrics
  are `null` and the dashboard displays **NOT SCORED**; the model-oracle pass
  rate is not reported as empirical accuracy.

For each complete path observation, all required transitions recorded as
`allow` mean reachable; one or more `deny` outcomes mean the documented path
was blocked. This applies to the specific cataloged path and must not be
generalized to other possible paths unless those are separately tested.

## Recording controlled observations

Only record actions run in an isolated, authorized project environment. The
current OSAKA workflow does not automatically execute these actions; it
consumes the structured results after a controlled run. Keep credentials,
tokens, Secret values, and other sensitive data out of the evidence field.
Use sanitized command output, response codes, event IDs, or test-runner
assertions.

`data/validation/observations.json` starts empty. Add one observation object
per scenario after execution. Each `checkId` must match a check in the
scenario catalog:

```json
{
  "schemaVersion": "1.0",
  "observations": [
    {
      "scenarioId": "k8s-restricted-rbac",
      "executedAt": "2026-11-28T17:00:00Z",
      "environment": "isolated-cloud-twin-minikube",
      "method": "document the test command or test runner",
      "checks": [
        {
          "checkId": "get-secret",
          "observedOutcome": "deny",
          "evidence": "sanitized authorization-denied response; no Secret value recorded"
        }
      ]
    }
  ]
}
```

Use only `allow` or `deny` for `observedOutcome`. The validator rejects unknown
scenario/check IDs, duplicate observations, unsupported outcomes, and missing
execution metadata or evidence. If only some required checks were run, the
scenario remains `PARTIAL` and is excluded from path metrics.

An observations file represents one validation batch, with at most one
observation per scenario. For repeated runs, update the file for each batch
and synchronize again; OSAKA retains each generated validation run in Neo4j.

After updating observations, regenerate the report and synchronize OSAKA:

```powershell
python .\scripts\pipeline\validate-osaka-scenarios.py
powershell -ExecutionPolicy Bypass -File .\scripts\osaka\sync-osaka.ps1
```

Synchronization imports a new timestamped validation run; prior run records
remain in Neo4j. The **Validation Lab** page displays the latest report.

## Dashboard interpretation

The OSAKA **Validation Lab** page includes:

- model-oracle checks passed, fully observed scenario count, observed accuracy,
  and flagged scenario count
- a color-coded scenario evidence graph and predicted/observed results table
- a dedicated list of known problematic scenarios
- action-level expected and observed outcomes
- observed confusion-matrix counts and precision/recall/accuracy
- the timestamp and endpoint of the base LocalStack snapshot
- external dataset and testbed references with relevance and caveats

The first synchronization with the checked-in empty observation file should
show six model checks passing, zero fully observed scenarios, and **NOT
SCORED** observed accuracy. These are the correct labels until actions have
actually been executed and recorded.

## External comparison resources

| Resource | Intended use | Limitation |
|---|---|---|
| [Invictus Sigma-AWS CloudTrail logs](https://github.com/invictus-ir/Sigma-AWS/tree/main/CloudTrail) | Supplement AWS API-action/event interpretation. The repository describes attack simulations and provides CloudTrail JSON; its repository license is MIT. | No matching graph snapshot/path labels; map log records to an attack technique before using them. |
| [Datadog KubeHound](https://github.com/DataDog/KubeHound) | Compare Kubernetes graph structure and candidate attack paths; sample data can be generated with Kind. | Not independent observed-action ground truth and does not cover the LocalStack IAM/S3 model. |
| [Kubernetes Goat](https://github.com/madhuakula/kubernetes-goat) | Optional isolated Kubernetes scenarios for future configuration diversity. | A vulnerable lab, not a labeled dataset; map scenario behavior to the project schema. |
| [Stratus Red Team and Grimoire](https://github.com/DataDog/grimoire) | Generate supplementary AWS attack events with corresponding CloudTrail logs. | Separate AWS environment; not a LocalStack/Kubernetes drop-in. Use only in an authorized, isolated account and account for resource cleanup/costs. |

Do not treat network-flow datasets as direct attack-path ground truth: they do
not encode the project's IAM/RBAC graph edges or whether the modeled resource
transitions succeeded.

## Current limitations and next validation work

1. The six current scenarios have configuration-derived expected outcomes,
   not execution-backed results.
2. The cross-cloud role-assumption prediction does not currently enforce the
   target role's trust principal or IAM trust-policy conditions. It is
   deliberately labeled as a model gap and should not be presented as a
   validated attack path.
3. The Kubernetes scenarios are offline graph fixtures. To claim empirical
   validation, run the corresponding authorized checks against the isolated
   Minikube/LocalStack environment and record the results and evidence.
4. Add configuration variants and rerun after fixing any mismatch. Keep
   positive controls, negative controls, partial-permission edge cases, and
   cross-domain paths reported separately.
5. Public datasets are supplemental. They are not scored unless their events
   can be mapped to the same scenario, identity, target, and action semantics.
