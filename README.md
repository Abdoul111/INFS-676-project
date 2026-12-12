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

Main run: [`results/ci-kind`](experimentation/results/ci-kind/report.md). This is the full lab on kind
(real pods, NetworkPolicy enforcement verified by a deny-all self-test): 15 scenarios × 3 repetitions,
443 measured candidate edges, identical outcomes in every repetition. It is produced automatically by
GitHub Actions on every change to the harness or the scenarios.

| Model | Precision | Recall | F1 | Sensitive blast radius exactly right |
|---|---|---|---|---|
| v1: original graph builder | 0.86 | 0.43 | 0.57 | 3 / 15 scenarios |
| v2: documented RBAC + IAM semantics | 1.00 | 0.62 | 0.76 | 11 / 15 scenarios |
| v3: v2 + NetworkPolicy layer | 1.00 | 0.98 | 0.99 | 15 / 15 scenarios |

Main findings:

- **Most identity-layer errors come from evaluation semantics, not from the
  graph search.** On the Kubernetes and cloud layers, v1 makes 35 edge errors:
  - 25 are policy-semantics errors: ignored `resourceNames`, ignored group
    subjects, assuming every pod mounts its token, trust policies, explicit
    Deny on prefixes, `Resource: "*"`, and IAM users;
  - the other 10 are capabilities v1 does not model at all (`exec`, pod
    creation, TokenRequest, impersonation, Secrets that hold cloud keys).

  v2 fixes all of them except one (see the next point).
- **The network layer matters (sub-question 2).** Identity-only models (v1,
  v2) miss all 45 pod-to-pod edges. As a result:
  - they under-estimate the blast radius in every network scenario;
  - they declare the "least-privilege" scenario S02 safe, but its flat
    network lets the web pod reach the API pod, whose ServiceAccount reads
    the database Secret.

  With NetworkPolicy reachability, v3 predicts the observed blast radius
  exactly in 15 of 15 scenarios.
- **Measured finding: `get` on `pods/exec` is enough to exec.** On
  Kubernetes 1.33, a ServiceAccount whose role allows only `get` on
  `pods/exec` passes authorization for exec over WebSocket. Models and
  scanners that follow the usual "exec needs `create`" rule miss it. These
  are v3's only 3 misses.
- **Isolated-misconfiguration scanning does not prioritise.** CIS-style OPA
  rules raise 59 findings, 31 of which are the same token-automount
  warning. With all rules on, the scanner flags every scenario. Restricted
  to severe rules, it detects only 8 of the 14 scenarios that have a real
  path. v3 detects 14 of 14 with no false alarm.
- **The lab itself needs validation.** LocalStack Community does not enforce
  IAM at all. The moto sandbox needed two fixes, for role chaining and
  Service principals. An oracle self-test measures 8/11 AWS-documented
  behaviours before every run.

### Remediation, generalization, scale

| Experiment | Result (full lab, [`ci-kind`](experimentation/results/ci-kind/report.md) / [`ci-kind-generated`](experimentation/results/ci-kind-generated/report.md)) |
|---|---|
| **Remediation**: 11 fixes predicted before deployment, then applied and re-attacked | **The twin predicted the residual blast radius correctly for 11/11 fixes**, the OPA what-if for 10/11. All 11 fixes kept the declared legitimate access, but only 4 removed every intended target. In 7 cases the attacker *adapts*: identity fixes (S05-R1, S06-R2, S13-R1) cut their path, but the flat network still lets the web pod reach the API pod, which legitimately holds the access. Without the network layer (control-plane run), 6/8 identity fixes look effective. S06-R1 (downgrading exec to `get`) and S14-R1 (a parallel cloud grant) fail in both labs. |
| **Generalization**: 20 random configurations nobody hand-wrote (14,308 measured edges) | v1 F1 0.32 · v2 0.48 · **v3 0.96**, with an exact sensitive blast radius in 20/20 (v3). v3 makes no new kind of error: all 105 misses are the `get pods/exec` finding, and its 10 false positives all depend on a documented sandbox gap (same-account trust without an identity grant), labelled `oracle-fidelity-gap`. |
| **Scalability**: offline twin, 10 → 400 workloads ([`scale`](experimentation/results/scale/report.md)) | Prediction stays cheap (v3: 0.27 s at 100 workloads, 11 s at 400). The candidate space grows quadratically in identities (1.2 M edges at 400 workloads), so exhaustive lab validation goes from 52 min to about 14 h. Beyond small clusters, ground truth must be *sampled*. |
| **STIX / ATT&CK** | Each run writes one STIX 2.1 bundle per scenario: ATT&CK attack patterns, the observed path as a MITRE CTID **Attack Flow** with per-step model predictions, and validated courses of action. All bundles are validated with `stix2` and the Attack Flow schema ([`results/ci-kind/stix`](experimentation/results/ci-kind/stix/)). |
| **Caldera** | Designed, not built: [`CALDERA.md`](experimentation/CALDERA.md) (autonomous second oracle and an adaptation experiment) |

A control-plane-only run ([`results/controlplane-k3s`](experimentation/results/controlplane-k3s/report.md),
no pods, so no network probes) reproduces the identity-layer numbers exactly.

## Deliverables

- **Report:** [`report/final-report.pdf`](report/final-report.pdf) (Typst source in [`report/source/`](report/source/))
- **Presentation:** [`presentation/`](presentation/) (slide source in [`presentation/source/`](presentation/source/))
- **Reproduction:** [`instructions/README.md`](instructions/README.md)

## Repository structure

```
├── README.md
├── report/
│   ├── source/            Typst source, bibliography, figure script
│   ├── final-report.pdf
│   └── midterm/           midterm report
├── presentation/
│   ├── source/            slide source
│   ├── presentation.pdf
│   └── midterm/           midterm slides
├── code/                  harness (twin/), models, OPA policies, dashboard, tests, archive/
├── experimentation/       scenarios, results of every run, experiment design
└── instructions/          installation, execution and reproduction
```

| Path | Contents |
|---|---|
| [`code/twin/`](code/twin/) | Experiment harness: collector, models v1–v3, oracle, metrics, remediation, STIX |
| [`code/policies/opa/`](code/policies/opa/) | OPA/Rego: posture-rule scanner baseline and what-if controls |
| [`code/web/`](code/web/) | Results dashboard |
| [`code/archive/`](code/archive/) | Earlier iterations (OSAKA, still runnable; LocalStack pipeline; first dashboard), with the reasons they were retired |
| [`experimentation/scenarios/`](experimentation/scenarios/) | 15 executable attack scenarios with ATT&CK mappings |
| [`experimentation/results/`](experimentation/results/) | Committed experiment runs (`report.md`, CSV, per-edge evidence, STIX) |
| [`experimentation/EXPERIMENT.md`](experimentation/EXPERIMENT.md) | Experiment design, metrics, threats to validity |
| [`instructions/`](instructions/README.md) | Install, run, reproduce, OSAKA demo |

## Quick start

```bash
cd code
./run.sh setup        # pip install -r requirements.txt
./run.sh dashboard    # committed results at http://127.0.0.1:5000
./run.sh experiment   # all 15 scenarios × 3 repetitions → experimentation/results/<timestamp>-<backend>/
```

On Windows, use `powershell -ExecutionPolicy Bypass -File .\run.ps1 <command>`. Requirements, lab
backends and the full reproduction steps: [`instructions/`](instructions/README.md). The experiment
also runs in GitHub Actions on a kind cluster
([`.github/workflows/experiment.yml`](.github/workflows/experiment.yml)), which commits its results
to `experimentation/results/ci-kind/`.

## Status

| Component | State |
|---|---|
| Scenario corpus (15) | Done |
| Ground-truth oracle (K8s API, IAM-enforcing cloud sandbox, in-pod network probes) | Done |
| Models v1 (original), v2 (semantics), v3 (+network) | Done |
| OPA posture scanner baseline + what-if controls | Done |
| Remediation validation (11 fixes) | Done |
| Generalization (random configurations) and scalability sweep | Done |
| STIX 2.1 + Attack Flow export | Done |
| Results dashboard | Done |
| Full-lab (kind) results incl. network scenarios | Done (CI, `results/ci-kind`) |
| Report | Done ([`report/final-report.pdf`](report/final-report.pdf)) |
| Presentation | Slides done; PDF export in [`presentation/`](presentation/) |
| Caldera adversary emulation | Designed ([`CALDERA.md`](experimentation/CALDERA.md)), future work |

## Contributions

| Member | Contributions |
|---|---|
| Abd Alwahed Haj Omar | Environment, graph schema and original builder (model v1), experiment harness, oracle, models v2/v3, OPA integration, dashboard |
| Avner Sehayek | LocalStack collector (original pipeline), attack scripts checklist, state-of-the-art review, methodology write-up |
| Dallas Thompson | Bibliography, literature search, diagrams, results tables, report structure and proofreading |
