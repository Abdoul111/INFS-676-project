# Cloud Security Digital Twin: Predicting Attack Paths in a Simulated Cloud Environment

INFS676 Cloud Security and Virtualization · Research Project

**Group:** Abd Alwahed Haj Omar · Avner Sehayek · Dallas Thompson

The project models a Kubernetes + AWS-style environment as a graph of
identities, permissions, workloads and network paths. It uses that graph to
predict where an attacker can go after compromising one workload. Unlike most
attack-graph work, **every prediction is checked against attacks actually
executed in a lab**. Each candidate attack edge is tried with the attacker's
own credentials, so the project reports measured precision, recall and
blast-radius accuracy, and shows where the model breaks down.

> **Research question.** Can a security graph generated automatically from a
> cloud environment's live configuration predict the attack paths and blast
> radius of a compromised workload, and where does its accuracy break down?
>
> 1. How much of the accuracy depends on modelling RBAC and IAM evaluation
>    semantics correctly, as opposed to the graph search itself?
> 2. Does adding NetworkPolicy reachability change the predicted blast radius?
> 3. Does path prediction beat a scanner that checks each misconfiguration in
>    isolation?

## Results at a glance

Latest committed run: [`results/controlplane-k3s`](INFS676-project/results/controlplane-k3s/report.md)
(15 scenarios × 3 repetitions, 389 measured candidate edges, identical outcomes in every repetition).
This run used the control-plane-only lab, so the network edges of S10–S12 were not measured.
The full kind lab, which also measures them, runs in CI.

| Model | Precision | Recall | F1 | Blast radius exactly right (sensitive targets) |
|---|---|---|---|---|
| v1: original graph builder | 0.86 | 0.68 | 0.76 | 7 / 15 scenarios |
| v2: documented RBAC + IAM semantics | 1.00 | 0.96 | 0.98 | 15 / 15 scenarios |
| v3: v2 + NetworkPolicy layer | 1.00 | 0.96 | 0.98 | 15 / 15 scenarios |

Main findings so far:

- **Most errors come from evaluation semantics, not from the graph search.**
  Of v1's 35 edge errors, 25 are policy-semantics errors: ignored
  `resourceNames`, ignored group subjects, assuming every pod mounts its
  token, trust policies, explicit Deny on prefixes, `Resource: "*"`, and IAM
  users. The other 10 are capabilities v1 does not model at all (`exec`, pod
  creation, TokenRequest, impersonation, Secrets that hold cloud keys). As a
  result, v1 misses sensitive targets in 5 scenarios and reports false ones
  in 4.
- **Measured finding: `get` on `pods/exec` is enough to exec.** On
  Kubernetes 1.33 a ServiceAccount whose role allows only `get` on
  `pods/exec` passes authorization for exec over WebSocket. Models and
  scanners that follow the usual "exec needs `create`" rule miss it. These
  are v2's only 3 misses.
- **Isolated-misconfiguration scanning is noisy.** CIS-style OPA rules flag
  all 15 scenarios, including all 5 where no attack path to sensitive data
  exists: 59 findings in total, 18 of them on safe scenarios. Restricted to
  severe rules, the scanner misses the role-chaining scenario, in which every
  individual policy looks reasonable.
- **The lab itself needs validation.** LocalStack Community does not enforce
  IAM at all. The moto sandbox needed two fixes, for role chaining and
  Service principals. An oracle self-test now measures 8/11 AWS-documented
  behaviours before every run.

## Repository map

| Path | Contents |
|---|---|
| [`INFS676-project/`](INFS676-project/) | Code, scenarios, policies, results (see its [README](INFS676-project/README.md)) |
| [`INFS676-project/twin/`](INFS676-project/twin/) | Experiment harness: collector, models v1–v3, oracle, metrics, report |
| [`INFS676-project/scenarios/`](INFS676-project/scenarios/) | 15 executable attack scenarios with ATT&CK mappings |
| [`INFS676-project/policies/opa/`](INFS676-project/policies/opa/) | OPA/Rego: posture-rule scanner baseline and what-if controls |
| [`INFS676-project/results/`](INFS676-project/results/) | Committed experiment runs (`report.md`, CSV, per-edge evidence) |
| [`INFS676-project/web/`](INFS676-project/web/) | Results dashboard |
| [`INFS676-project/EXPERIMENT.md`](INFS676-project/EXPERIMENT.md) | Experiment design, metrics, threats to validity |
| [`Report/`](Report/) | Report (PDF) |
| [`Presentation/`](Presentation/) | Presentation slides |
| [`INFS676-project/archive/`](INFS676-project/archive/) | Earlier iterations (OSAKA, LocalStack pipeline, first dashboard), with the reasons they were retired |

## Reproduce

Requirements: Python 3.11+, Docker, `kubectl`, and `kind` (for the full lab
with real pods and network probes). OPA is optional: the `opa` binary is
used if present, otherwise the official OPA container image.

```bash
cd INFS676-project
./run.sh setup        # pip install -r requirements.txt
./run.sh experiment   # all 15 scenarios × 3 repetitions → results/<timestamp>-<backend>/
./run.sh dashboard    # http://127.0.0.1:5000
```

On Windows, use `.\run.ps1 setup`, `.\run.ps1 experiment` and `.\run.ps1 dashboard`.
The experiment also runs automatically in GitHub Actions on a kind cluster
([`.github/workflows/experiment.yml`](.github/workflows/experiment.yml)), and
the workflow commits its results to `INFS676-project/results/ci-kind/`.

## Status

| Component | State |
|---|---|
| Scenario corpus (15) | Done |
| Ground-truth oracle (K8s API, IAM-enforcing cloud sandbox, in-pod network probes) | Done |
| Models v1 (original), v2 (semantics), v3 (+network) | Done |
| OPA posture scanner baseline + what-if controls | Done |
| Results dashboard | Done |
| Full-lab (kind) results for the network scenarios | Pending: needs the CI workflow or a local run with kind |
| Report and presentation update with the measured results | To do |
| Caldera adversary emulation | Future work |

## Contributions

| Member | Contributions |
|---|---|
| Abd Alwahed Haj Omar | Environment, graph schema and original builder (model v1), experiment harness, oracle, models v2/v3, OPA integration, dashboard |
| Avner Sehayek | LocalStack collector (original pipeline), attack scripts checklist, state-of-the-art review, methodology write-up |
| Dallas Thompson | Bibliography, literature search, diagrams, results tables, report structure and proofreading |
