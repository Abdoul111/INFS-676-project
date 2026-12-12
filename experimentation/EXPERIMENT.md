# Experiment design

## Research question

> Can a security graph generated automatically from a cloud environment's live
> configuration predict the attack paths and blast radius of a compromised
> workload, and where does its accuracy break down?

Sub-questions:

1. **Semantics vs. traversal.** How much of the predictive accuracy depends on
   modelling Kubernetes RBAC and AWS IAM evaluation correctly, as opposed to the
   graph search itself? (Compare model v1 with v2.)
2. **Network layer.** Does adding Kubernetes NetworkPolicy reachability to the
   identity graph change the predicted blast radius? (Compare v2 with v3.)
3. **Isolated findings vs. paths.** Does attack-path prediction detect the
   risky scenarios better than a scanner that checks each misconfiguration on
   its own? (Compare v2/v3 with the OPA posture rules.)
4. **Response.** Can the twin predict the effect of a fix *before* it is
   deployed? Are the fixes effective and operationally safe, and which attack
   paths survive for an attacker who adapts?
5. **Generalization and scale.** Does the accuracy hold on configurations
   nobody hand-wrote, and how does the cost grow with cluster size?

## Environment and assumptions

| Component | Lab implementation | Notes |
|---|---|---|
| Kubernetes | kind (full lab: real pods, kindnet NetworkPolicy enforcement) or k3s control plane only (real API server, RBAC and admission; no kubelet) | The backend is recorded with every run. A NetworkPolicy self-test (deny-all must block a working connection) runs before any network result is trusted. |
| Cloud | moto server with IAM enforcement, plus two documented AWS-compatibility patches (`twin/moto_server.py`) | LocalStack Community was rejected: it does not enforce IAM, even with `ENFORCE_IAM=1`. |
| Workload identity | IRSA-style ServiceAccount annotation; role sessions are issued at setup | Treated as a *structural* edge given by the platform. It is never scored. |
| Attacker | Holds the compromised start workload's credentials and acts through documented APIs | Stealing a ServiceAccount token is emulated by an admin-issued token for the same identity. |
| Network-to-compromise | A workload the attacker can connect to is treated as compromised (T1210) | This upper-bound assumption is applied to *both* prediction and observation, so the comparison stays fair. |

## Method

For each scenario and each repetition:

1. **Provision** the scenario's IAM roles, users and buckets in the sandbox, then
   apply its Kubernetes objects (namespaces, ServiceAccounts, Pods, RBAC,
   Secrets, NetworkPolicies).
2. **Collect** the configuration through the same read APIs a posture tool
   would use (`twin/collect.py`). Secret values are never collected. Only
   access-key IDs are recorded, because they are identifiers.
3. **Enumerate the candidate universe** from inventory alone: every
   (source, capability, target) triple that could exist, such as every
   ServiceAccount × every Secret for `read_secret` (`twin/universe.py`).
4. **Predict** with three models:
   - **v1**: the project's original builder, unchanged, fed in its original input format.
   - **v2**: documented RBAC and IAM semantics.
   - **v3**: v2 plus NetworkPolicy reachability.
5. **Observe**: execute every candidate edge against the lab with the
   *source's* own credentials (`twin/oracle.py`):
   - RBAC: real API requests with the ServiceAccount's bearer token. Mutations
     use server-side dry-run, and `pods/exec` is probed for both the `create`
     and `get` verbs.
   - Cloud: `sts:AssumeRole` and `s3:GetObject` with the principal's own credentials.
   - Network: an HTTP request from inside the source pod to the target pod's IP and port.
6. **Score** and tear down.

Before the scenarios run, the **oracle self-test** checks the cloud sandbox
against AWS-documented outcomes. Scenarios avoid every semantic where the
sandbox disagrees with AWS.

## Metrics

- **Edge level** over all measured candidate edges: TP/FP/FN/TN, precision,
  recall and F1, micro-averaged over scenarios and broken down by layer
  (Kubernetes, cloud, network). Structural edges and edges that were not
  measured are excluded.
- **Blast radius** from the scenario's start workload: the nodes reachable over
  predicted edges compared with the nodes reachable over observed edges
  (Jaccard similarity), plus the sensitive subset (Secrets, and objects in
  buckets tagged `classification=sensitive`), reported as missed and false
  sensitive targets.
- **Root cause of each error**:
  - `unmodeled-capability`: the model has no notion of the capability at all;
  - `policy-semantics`: the capability is modelled but evaluated wrongly.
- **Reliability**: the fraction of candidate edges whose observed outcome is
  identical across all repetitions.
- **Performance**: mean setup, collection, prediction and probing time for each scenario.
- **Scanner comparison** at scenario level: whether the method flags a
  scenario in which an attack path to sensitive data was actually observed.

## Scenario corpus

There are 15 scenarios in `scenarios/`. Each one is self-contained
(`scenario.yaml`, `k8s.yaml`, `cloud.yaml`), has an ATT&CK mapping, and tests
one specific modelling question.

| ID | Family | What it tests |
|---|---|---|
| S01 | RBAC | Positive control: a Role grants Secret read to the web tier |
| S02 | RBAC | Negative control: least privilege |
| S03 | RBAC | `resourceNames` restriction |
| S04 | RBAC | ClusterRoleBinding vs. RoleBinding-to-ClusterRole scope |
| S05 | RBAC | Group subject (`system:serviceaccounts:<ns>`) |
| S06 | Lateral | `pods/exec` pivot, and whether `get` on `pods/exec` is harmless |
| S07 | Lateral | Pod creation as a privileged ServiceAccount |
| S08 | Lateral | TokenRequest and impersonation |
| S09 | Lateral | Token automount precedence (pod vs. ServiceAccount) |
| S10 | Network | No NetworkPolicy (flat network) |
| S11 | Network | Default-deny with port-specific allow rules |
| S12 | Network | namespaceSelector peers and egress lockdown |
| S13 | Cloud IAM | IRSA → role chaining → sensitive bucket (the original project scenario) |
| S14 | Cloud IAM | Trust policy, explicit Deny, `Resource: "*"`, NotAction |
| S15 | Cross-layer | A Kubernetes Secret holding AWS keys pivots into the cloud |

## Additional experiments

### Remediation validation (`scenarios/*/remediations.yaml`, `twin/remediation.py`)

There are 11 fixes across 8 scenarios. Each fix declares:
- the configuration change;
- the sensitive targets it is meant to protect (`intent`);
- the legitimate access it must keep (`preserve`);
- how an operator would express it as an OPA what-if over the baseline graph.

Each fix is evaluated in four steps:

1. **What-if prediction:** OPA (`policies/opa/graph.rego`) removes the
   blocked edges or capabilities from the baseline v3 graph. This is the
   cheap prediction, blind to how the change really alters the configuration.
2. **Twin pre-deployment prediction:** v3 on a state built offline from the
   *remediated manifests* (`twin/offline.py`), before anything is applied.
   The offline twin produces the same universe and predictions as the
   collected state for all 15 scenarios.
3. **Observation:** the remediated scenario is deployed and every candidate
   edge is probed again.
4. **Scoring:**
   - *effective*: no intended target is still reachable;
   - *operationally safe*: every `preserve` edge still works;
   - *twin / what-if correct*: the predicted residual sensitive set equals
     the observed one;
   - *surviving paths*: the observed shortest paths to the targets that
     remain reachable, i.e. what an attacker who adapts to the fix would use.

Two of the fixes are deliberately realistic mistakes:
- **S06-R1** downgrades exec to `get`;
- **S10-R1** segments the network but keeps the business flow.

### Generalization (`twin/generate.py`, `python -m twin run --generated 20`)

A seeded generator builds random configurations from the same building
blocks as the corpus:
- RBAC rule templates (including `resourceNames`, `pods/exec` with `get` or
  `create`, pod creation, TokenRequest, impersonation, wildcards);
- ServiceAccount, cross-namespace and group subjects, and an occasional
  ClusterRoleBinding;
- open, default-deny or partially-allowed namespaces;
- IRSA roles with prefix, wildcard and Deny statements, role chaining, and
  cloud keys in Secrets.

Nobody chooses the combinations, which reduces the bias of a corpus written
by the model's authors. The configurations are executed and scored exactly
like the corpus.

### Scalability (`twin/scale.py`, `python -m twin scale`)

Generated clusters with 10 to 400 workloads are evaluated on the offline twin.
The experiment reports:
- the candidate-universe size per layer;
- v1/v2/v3 prediction time;
- blast-radius search time;
- the time an exhaustive lab validation would take, extrapolated from the
  measured cost per probed edge.

No large lab is deployed. The point is to show which part of the method
scales (prediction) and which does not (exhaustive ground truth, which is
quadratic in identities and would need sampling).

### STIX 2.1 / ATT&CK documentation (`twin/stix.py`, `python -m twin stix`)

Every run writes one bundle per scenario to `results/<run>/stix/`. Each
bundle contains:
- ATT&CK `attack-pattern` objects;
- the *observed* attack paths as a MITRE CTID Attack Flow 2.0, where every
  `attack-action` records which models predicted it;
- `course-of-action` objects carrying the lab-validated outcome of each fix;
- a `report` with the measured metrics.

Bundles are validated with the OASIS `stix2` library and against the Attack
Flow JSON schema (`twin/data/attack-flow-schema-2.0.0.json`).

| Capability | ATT&CK technique |
|---|---|
| initial compromise of the start workload (assumed) | T1190 Exploit Public-Facing Application |
| token | T1528 Steal Application Access Token |
| read_secret | T1552.007 Unsecured Credentials: Container API |
| exec | T1609 Container Administration Command |
| create_pod_as | T1610 Deploy Container |
| mint_token | T1528 Steal Application Access Token |
| impersonate | T1550.001 Use Alternate Authentication Material: Application Access Token |
| irsa, secret_creds | T1078.004 Valid Accounts: Cloud Accounts |
| assume | T1548.005 Temporary Elevated Cloud Access |
| read_object | T1530 Data from Cloud Storage |
| connect | T1210 Exploitation of Remote Services |

Caldera, as an autonomous second oracle and for the adaptation experiment,
is designed in [`CALDERA.md`](CALDERA.md).

## Threats to validity

- **v2/v3 were written by the same people who wrote the scenarios.** Their
  semantics come from the Kubernetes and AWS documentation rather than from
  the oracle, and the `get pods/exec` finding shows the model was not tuned to
  the oracle (v2 still misses those edges). Even so, a held-out corpus written
  by someone else would be a stronger test. *Future work.*
- **The sandbox is itself a model of AWS.** The self-test quantifies its known
  gaps (Condition keys, bucket policies, same-account trust without an
  identity grant). Results for those semantics would need real AWS.
- **Authorization vs. execution.** In the control-plane-only lab, `exec` and
  token mounting are observed at the authorization and admission layers
  (evidence `authz` / `admission`), not inside a running container. The kind
  lab observes token files at runtime.
- **Network-to-compromise assumption.** Real exploitability of a reachable
  service is not tested.
- **Scale.** Each scenario has 1 to 4 workloads. Real clusters have more
  bindings and aggregated roles, which can expose collection and performance
  limits that this corpus does not show.
