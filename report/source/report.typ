// Cloud Security Digital Twin: final report (Typst).
// Build:  python -c "import typst; typst.compile('report/source/report.typ', output='report/report.pdf')"
// Figures: python report/source/figures/make_figures.py

#set document(title: "Cloud Security Digital Twin: Predicting Attack Paths in a Simulated Cloud Environment",
  author: ("Abd Alwahed Haj Omar", "Avner Sehayek", "Dallas Thompson"))
#set page(paper: "us-letter", margin: (x: 2.2cm, y: 2.3cm), numbering: "1",
  header: context { if counter(page).get().first() > 1 [
    #set text(8pt, fill: luma(110))
    Cloud Security Digital Twin #h(1fr) INFS676 Cloud Security and Virtualization — Research Project
  ] })
#set text(font: ("Libertinus Serif", "DejaVu Serif"), size: 10.5pt, lang: "en")
#set par(justify: true, leading: 0.62em, spacing: 0.95em)
#set heading(numbering: "1.1")
#show heading.where(level: 1): it => { v(0.6em); text(14pt, it); v(0.2em) }
#show heading.where(level: 2): it => { v(0.3em); text(11.5pt, it) }
#show raw: set text(font: ("DejaVu Sans Mono"), size: 8.8pt)
#show figure.caption: set text(9pt)
#show link: set text(fill: rgb("#1d5fae"))
#set table(stroke: (x, y) => if y == 0 { (bottom: 0.7pt) } else { (bottom: 0.3pt + luma(215)) },
  inset: (x: 5pt, y: 3.6pt), align: left + horizon)
#show table: set text(8.8pt)
#show table.cell.where(y: 0): set text(weight: "bold")

#let accent = rgb("#257de0")
#let note(body) = block(fill: luma(246), inset: 9pt, radius: 3pt, width: 100%, body)
#let box2(title, body) = rect(width: 100%, inset: 6pt, radius: 3pt, stroke: 0.6pt + luma(150))[
  #set par(justify: false)
  #set align(center)
  #text(weight: "bold", size: 8.6pt, title) \ #text(size: 8.2pt, body)]

// ------------------------------------------------------------------ title
#align(center)[
  #v(1.2cm)
  #text(19pt, weight: "bold")[Cloud Security Digital Twin] \
  #v(0.15em)
  #text(13pt)[Predicting Attack Paths in a Simulated Cloud Environment — \ and Measuring How Often the Predictions Are Right]
  #v(0.8em)
  Abd Alwahed Haj Omar · Avner Sehayek · Dallas Thompson \
  #text(9.5pt, fill: luma(90))[INFS676 Cloud Security and Virtualization — Research Project · 29 November 2026] \
  #text(9.5pt)[Repository: #link("https://github.com/Abdoul111/INFS-676-project")[github.com/Abdoul111/INFS-676-project]]
  #v(0.6em)
]

#note[
  *Executive summary.* When one cloud workload is compromised, defenders need to know how far an
  attacker can go. We built a _security digital twin_ of a Kubernetes + AWS-style environment: a
  graph generated automatically from live configuration that predicts every attack step and the
  blast radius from a compromised workload. Unlike most attack-graph work, *every prediction was
  checked against attacks executed in a lab*: for each scenario we enumerated every possible attack
  step and tried it with the attacker's own credentials against a real Kubernetes API server, an
  IAM-enforcing AWS emulator and a real pod network.

  Over 15 hand-written scenarios (443 measured edges, 3 identical repetitions), the project's
  original graph builder (*v1*) reached precision 0.86 but recall 0.43. A model with documented
  RBAC and IAM semantics (*v2*) reached precision 1.00 and recall 0.62, and adding Kubernetes
  NetworkPolicy reachability (*v3*) reached precision 1.00, recall 0.98 and an *exactly correct
  sensitive blast radius in 15 of 15 scenarios*. The same ranking holds on 20 randomly generated
  configurations nobody hand-wrote (F1 0.32 / 0.48 / 0.96). Prediction accuracy breaks down in
  three places: permission _semantics_ (where v1 fails), the _network layer_ (where identity-only
  models fail), and one undocumented behaviour we discovered — on Kubernetes 1.33, the `get` verb
  on `pods/exec` is enough to execute commands in a pod.

  We also validated 11 remediations end to end: the twin predicted the residual blast radius of
  every fix *before deployment* (11/11), every fix kept legitimate access, but only 4 removed all
  intended targets — in 7 cases an attacker adapts through a path that survives the fix. A
  CIS-style scanner built with Open Policy Agent raised 59 findings but, restricted to severe
  rules, detected only 8 of 14 scenarios with a real attack path. All results are reproducible
  with one command and are re-generated automatically in CI.
]

// ------------------------------------------------------------------ 1
= Introduction

In cloud computing, a single compromised component — a web server, a user credential, a storage
bucket — can create a cascade of security failures. The question that matters to defenders is
not "is this component secure?" but *"if this component is breached, how far can an attacker go,
and what can they reach next?"*

Our first submission (16 September 2026) proposed to answer that question with a *Cloud Security
Digital Twin*: a prototype that models a cloud environment as a graph of identities, permissions,
workloads and network paths, and uses that graph to predict the blast radius of a compromised
workload before an attacker gets there. It also proposed the part that we consider the actual
research contribution: _the core contribution is not the act of drawing a graph, but the
empirical validation of its predictive power_ — reporting both the successful predictions and the
cases where the model is wrong. This report delivers on that plan.

== Research question

#note[
  *Can a security graph, automatically generated from a cloud environment's live configuration,
  accurately predict the attack paths and blast radius of a compromised workload, and where does
  its predictive accuracy break down?*

  + *Semantics vs. traversal* — how much of the accuracy depends on modelling RBAC/IAM evaluation
    semantics correctly, rather than on the graph search?
  + *Network layer* — does adding NetworkPolicy reachability to an identity graph materially
    change the predicted blast radius?
  + *Isolated findings vs. paths* — does path prediction detect risky configurations better than a
    scanner that checks each misconfiguration on its own?
  + *Response* — can the twin predict the effect of a fix before deployment, are fixes
    operationally safe, and which paths survive for an attacker who adapts?
  + *Generalization and scale* — does accuracy hold on configurations nobody hand-wrote, and how
    does the cost grow with cluster size?
]

*Environment and assumptions.* A Kubernetes cluster (kind, Kubernetes 1.33) and an AWS-compatible
IAM/STS/S3 sandbox run locally; an attacker controls one internet-facing workload and acts only
through documented APIs with the credentials that workload holds (or can obtain). *Evaluation
criteria*: edge-level precision, recall and F1 against executed attacks; blast-radius Jaccard
similarity and exact recovery of sensitive targets; scenario-level detection; remediation
effectiveness and operational safety; stability across repetitions; runtime.

== Contributions

+ An *executable ground-truth oracle* for Kubernetes + AWS attack edges (RBAC, token theft, pod
  exec/creation, impersonation, role chaining, object access, pod-to-pod network), with a
  self-test that measures the fidelity of the lab itself.
+ A *corpus of 15 attack scenarios* plus a seeded random-configuration generator, each mapped to
  MITRE ATT&CK and exported as validated STIX 2.1 / MITRE Attack Flow.
+ A *three-model ablation* (v1/v2/v3) that attributes every prediction error to a cause
  (unmodelled capability, policy semantics, network layer, or lab fidelity).
+ *Empirical findings*: the `get pods/exec` behaviour; LocalStack Community not enforcing IAM;
  two role-trust bugs in the moto sandbox; and identity-only remediations that fail on flat networks.
+ A reproducible pipeline (one command, CI on every change) and a dashboard for demonstration.

// ------------------------------------------------------------------ 2
= Background and related work

*Classical attack graphs.* Automated attack-graph generation predates the cloud. Sheyner et al.
generated attack graphs by model checking @sheyner2002, and MulVAL @ou2006mulval made the approach
scalable by encoding vulnerabilities, configuration and network topology as Datalog facts and
deriving multi-stage attack paths. Our pipeline follows the same idea — configuration facts in,
attack paths out — but the domain differs: MulVAL reasons about host vulnerabilities and network
reachability, whereas cloud-native attacks are dominated by identities and permissions, and by
the relationship between a host (a pod) and the credentials it carries (its ServiceAccount token
and the cloud role mapped to it).

*Identity-driven cloud attack modelling.* CloudLens @kazdagli2024cloudlens models cloud IAM as
identities, resources and permissions and finds multi-step attacks with automated planning; it
shows that chaining individually innocuous permissions exposes attacks that rule-based scanners
miss. Hu et al. @hu2023maxsat start from such privilege-escalation graphs and use MaxSAT and graph
neural networks to find minimal policy repairs. Tools such as PMapper @pmapper (AWS IAM graphs)
and Cartography @cartography (an asset graph in Neo4j) apply the same graph idea in practice. Our
work differs in two ways: we start from a compromised workload and enumerate the whole blast
radius instead of planning toward one goal, and we validate every edge against an executing
oracle. The repair literature motivates our remediation experiment: an automated fix is only as
trustworthy as the graph it is computed from.

*Practice: graph-based identity tools.* BloodHound @bloodhound popularized the architecture
_collect → graph → query_ for Active Directory privilege escalation and turned attack paths into a
metric tracked over time @robbins2018. KubeHound @kubehound brings attack-graph computation to
Kubernetes (including pod exec and token theft), and OSAKA @osaka (ANSSI) visualizes Kubernetes
security data in Neo4j. Configuration scanners such as Kubescape @kubescape and Prowler @prowler,
and the CIS Kubernetes Benchmark @cis-k8s they implement, check objects _in isolation_. None of
these tools reports how often its predicted paths are actually executable — the gap this project
addresses.

*Digital twins for security.* Alcaraz and Lopez @alcaraz2022dt distinguish three uses of a security
digital twin: _simulation_ (attack the twin instead of the system), _replication_ (mirror the
system for monitoring) and _analytics_ (analyse the twin to predict risk). Our twin is analytic
(predict the blast radius from configuration) and is also used for "what-if" simulation of
remediations before deployment (§6.5). Digital-twin security research rarely targets identity and
permission graphs, while cloud attack-graph research rarely frames itself as a twin; the common
missing piece is empirical validation.

#figure(table(columns: (1.5fr, 1fr, 1fr, 1fr, 1fr),
  [Approach], [Domain], [Identity semantics], [Network layer], [Validated against executed attacks],
  [MulVAL @ou2006mulval], [hosts, vulns], [—], [yes], [no (formal)],
  [CloudLens @kazdagli2024cloudlens], [cloud IAM], [yes], [—], [no],
  [PMapper / Cartography], [AWS], [partial], [—], [no],
  [BloodHound / KubeHound / OSAKA], [AD / K8s], [yes], [partial], [no],
  [CIS scanners (Kubescape, Prowler)], [K8s / cloud], [per object], [per object], [no],
  [*This project*], [*K8s + AWS*], [*yes (v2)*], [*yes (v3)*], [*yes: every candidate edge*],
), caption: [Positioning against related work.]) <tab-related>

// ------------------------------------------------------------------ 3
= Attack description, ATT&CK positioning and STIX documentation

*Threat model.* The attacker has achieved code execution in one internet-facing workload (initial
access, ATT&CK T1190) and wants to reach sensitive data: Kubernetes Secrets and objects in S3
buckets tagged `classification=sensitive`. The attacker uses only documented APIs and the
credentials available inside the compromised pod, and can chain steps: steal the pod's
ServiceAccount token, use its RBAC permissions to read Secrets or move into other pods, assume
cloud roles mapped to those identities, and connect to other pods over the network. A reachable
network service is assumed exploitable (T1210) — an explicit upper-bound assumption applied
identically to predictions and observations.

*Attack vocabulary.* Every attack step in the twin is an edge _(source, capability, target)_.
@tab-attack lists the eleven capabilities and their ATT&CK techniques @attack; the STIX export uses
exactly this mapping.

#figure(table(columns: (auto, 1.2fr, 1.6fr),
  [Capability], [Meaning], [ATT&CK technique],
  [`token`], [workload holds its ServiceAccount token], [T1528 Steal Application Access Token],
  [`read_secret`], [get / list / watch returns Secret data], [T1552.007 Unsecured Credentials: Container API],
  [`exec`], [run commands in another pod], [T1609 Container Administration Command],
  [`create_pod_as`], [start a pod running as another ServiceAccount], [T1610 Deploy Container],
  [`mint_token`], [TokenRequest for another ServiceAccount], [T1528 Steal Application Access Token],
  [`impersonate`], [act as another ServiceAccount], [T1550.001 Application Access Token],
  [`irsa`], [ServiceAccount mapped to a cloud role (platform-given)], [T1078.004 Valid Accounts: Cloud Accounts],
  [`secret_creds`], [Secret holds a cloud user's access keys], [T1078.004 Valid Accounts: Cloud Accounts],
  [`assume`], [`sts:AssumeRole` succeeds], [T1548.005 Temporary Elevated Cloud Access],
  [`read_object`], [`s3:GetObject` succeeds], [T1530 Data from Cloud Storage],
  [`connect:<port>`], [TCP/HTTP connection to another pod], [T1210 Exploitation of Remote Services],
), caption: [Attack-edge vocabulary and MITRE ATT&CK mapping. Initial access is T1190.]) <tab-attack>

*STIX documentation.* Every experiment run exports one STIX 2.1 @stix21 bundle per scenario
(`experimentation/results/<run>/stix/`). A bundle contains the ATT&CK `attack-pattern` objects, the attack paths
the oracle actually observed as a MITRE CTID *Attack Flow 2.0* @attackflow (`attack-flow`,
`attack-action`, `attack-asset`), `course-of-action` objects for each validated remediation with
its lab outcome, and a `report` carrying the measured metrics. Each `attack-action` records which
models predicted that step, so the threat intelligence and the evaluation are linked. Bundles are
validated with the OASIS `stix2` library and against the official Attack Flow JSON schema.
@fig-flow shows the observed flow of scenario S06 as encoded in its bundle.

#figure(
  grid(columns: (1fr, auto, 1fr, auto, 1fr, auto, 1fr, auto, 1fr), align: horizon, column-gutter: 3pt,
    box2("T1190 initial access", [web pod compromised]), [→],
    box2("T1528 token", [web pod → web-sa token \ predicted by v1, v2, v3]), [→],
    box2("T1609 exec", [web-sa execs into api pod \ predicted by v2, v3]), [→],
    box2("T1528 token", [api pod → api-sa token \ v1, v2, v3]), [→],
    box2("T1552.007 Secret", [api-sa reads db-credentials \ v1, v2, v3]),
  ), kind: image, supplement: [Figure],
  caption: [Observed Attack Flow for S06 (from `experimentation/results/ci-kind/stix/S06-k8s-exec-lateral.json`). v1 has no
  notion of `exec` and therefore misses the pivot that makes the database Secret reachable.]) <fig-flow>

// ------------------------------------------------------------------ 4
= Design and implementation

== From the first submission to the final system

The first submission planned five phases. All five were implemented; @tab-phases shows how, and
what changed along the way and why.

#figure(table(columns: (1fr, 2.2fr, 1.8fr),
  [Planned phase], [Final implementation], [Change and reason],
  [1. Environment simulation (Kubernetes + LocalStack)],
  [kind cluster (real pods, NetworkPolicy enforcement) or a k3s control plane; AWS IAM/STS/S3
   emulated by *moto* with IAM enforcement on],
  [LocalStack Community does *not* enforce IAM: a user with an explicit `Deny s3:*` still read
   objects, even with `ENFORCE_IAM=1`. It cannot produce negative ground truth.],
  [2. Digital twin creation],
  [Python collector (read APIs only, no Secret values) → canonical state → candidate universe →
   graph models v1/v2/v3],
  [A first visualization layer on OSAKA/Neo4j was tried and retired: heavy stack, and its
   "validation" compared the model with hand-written expectations.],
  [3. Attack prediction],
  [Edge prediction + breadth-first blast radius from the compromised workload],
  [Three model versions to attribute errors to causes],
  [4. Controlled attacks],
  [Oracle executes *every* candidate edge with the source's credentials; 3 repetitions],
  [Exhaustive probing instead of a few scripts, so missed paths are measurable],
  [5. Comparative analysis],
  [Precision, recall, F1, blast-radius Jaccard, error causes, stability, runtime; scanner,
   remediation, generalization and scale experiments],
  [Added the experiments required for detection/response projects],
), caption: [The five phases of the first submission and their realisation.]) <tab-phases>

*Why kind.* kind ("Kubernetes in Docker") @kind is the Kubernetes project's tool for running a
real, multi-component Kubernetes cluster inside Docker containers on one machine. It was listed
in our proposal as an option next to Minikube; we chose it because it runs unchanged in GitHub
Actions (so every result is re-produced in CI) and its default network plugin enforces
NetworkPolicy, which the network experiment requires. Where nested containers are unavailable,
the harness falls back to a k3s control plane (real API server, RBAC and admission, but no pods);
network probes are then reported as _not measured_ rather than guessed.

== Architecture

#figure(
  grid(columns: (1fr, auto, 1fr, auto, 1fr, auto, 1fr, auto, 1fr), align: horizon, column-gutter: 3pt,
    box2("Scenario", [`scenario.yaml`, `k8s.yaml`, `cloud.yaml`]), [→],
    box2("Lab", [kind / k3s cluster + moto IAM sandbox]), [→],
    box2("Collector", [state.json: RBAC, pods, Secrets (no values), NetworkPolicies, IAM, S3]), [→],
    box2("Twin models", [v1 · v2 · v3 predict edges P; blast radius]), [→],
    box2("Oracle", [executes every candidate edge → observed A]),
  ), kind: image, supplement: [Figure],
  caption: [Pipeline (`python -m twin run`). Metrics compare P and A over the same candidate universe; OPA
  posture rules, remediation validation and STIX export run on the same data.]) <fig-arch>

*Candidate universe.* From the inventory alone (which identities, pods, Secrets, roles and objects
exist — never from permissions), the harness enumerates every edge that _could_ exist: every
ServiceAccount × every Secret for `read_secret`, every pair of ServiceAccounts for pod creation,
token minting and impersonation, every principal × role and principal × object in the cloud, and
every pod × pod × port for the network. Models predict a subset; the oracle observes a subset; both
are scored over the same universe, which makes false negatives measurable.

== The three models (v1, v2, v3)

- *v1 — original builder.* The project's first graph builder, imported and run unchanged through an
  adapter that feeds it the same input format as the original PowerShell collectors. It matches
  permission statements literally: it ignores `resourceNames`, group subjects and role trust
  policies, treats a bucket permission as access to every object, assumes every pod holds its
  token, does not model IAM users, and has no notion of exec, pod creation, token minting,
  impersonation or the network.
- *v2 — documented semantics.* Implements the Kubernetes RBAC authorizer @k8s-rbac (binding scope,
  ServiceAccount/user/group subjects, subresources, `resourceNames`, token automount precedence)
  and AWS policy evaluation @aws-eval (explicit Deny, Allow, wildcards, `NotAction`, object ARNs,
  trust policies), plus the escalation capabilities above. Identity layer only.
- *v3 — v2 plus network.* Adds Kubernetes NetworkPolicy semantics @k8s-netpol (pod and namespace
  selectors, ingress and egress isolation, ports) so the twin knows which pods can reach which.

Comparing v1 with v2 isolates the effect of permission _semantics_ (sub-question 1); comparing v2
with v3 isolates the effect of the _network layer_ (sub-question 2). Errors are classified
automatically as _unmodelled capability_, _policy semantics_, or _oracle-fidelity gap_.

== Ground truth: what the predictions are tested against

The ground truth is *what actually happened when each candidate attack step was attempted in the
lab* — not a label written by the authors. The earlier OSAKA-based "validation lab" compared
predictions with hand-written expectations, which is circular; the oracle replaces it.

- *Kubernetes steps* are real requests to the Kubernetes API server carrying the _source_
  ServiceAccount's bearer token, so authentication, RBAC and admission decide. Secret reads try
  `get`, `list` and `watch`; pod creation uses server-side dry-run; `pods/exec` is probed with both
  `create` (POST) and `get` (WebSocket upgrade) verbs; token automount is read from the admitted
  pod or the running container.
- *Cloud steps* are `sts:AssumeRole` and `s3:GetObject` calls with the source principal's own
  credentials against moto @moto with IAM enforcement switched on.
- *Network steps* are HTTP connections from inside the source pod to the target pod's IP and port.

*Validating the validator.* The lab is itself a model, so it is tested before it is trusted.
Before every run an *oracle self-test* checks the cloud sandbox against 11 AWS-documented outcomes
(Appendix B): 8 agree after two compatibility patches we wrote for moto (role-session principals
in trust policies, which broke role chaining, and a crash on `Service`-only trust statements); the
3 that disagree (Condition keys, bucket policies, same-account trust without an identity grant) are
avoided by the hand-written scenarios and labelled when they occur in generated ones. On kind, a
NetworkPolicy self-test confirms that a deny-all policy actually blocks a working connection
before any network result is recorded.

== Open Policy Agent

OPA @opa was suggested by the instructor and plays two measurable roles. First, as the
*isolated-misconfiguration baseline*: `posture.rego` implements CIS-Kubernetes-Benchmark-style
@cis-k8s and IAM checks (Secret access, wildcards, pod creation, exec, escalation verbs, broad
group bindings, token automount, namespaces without NetworkPolicy, cloud keys in Secrets,
wildcard IAM) and is scored against the same ground truth as the graph models. Second, as a
*what-if engine*: `graph.rego` removes edges or capabilities from the predicted graph to estimate
the effect of a control; the dashboard draws OPA's decision directly on the graph, and the
remediation experiment compares OPA's estimate with reality.

== Reproducibility and demonstration

`python -m twin run` (or `./run.sh experiment`, `.\run.ps1 experiment` on Windows) performs the
whole experiment; `python -m twin run --generated 20` runs the random configurations and
`python -m twin scale` the scalability sweep. A GitHub Actions workflow re-runs the Python and Rego unit
tests, the corpus with remediation, the generated configurations and the scale sweep on
kind for every change to the harness, and commits the results to `experimentation/results/`. Each run writes a
Markdown report, CSV, per-edge evidence, the collected state and STIX bundles. A Flask dashboard
shows the model comparison, each scenario's graph with correct, false and missed edges, OPA
findings and what-if controls, and the remediation results.

// ------------------------------------------------------------------ 5
= Experimental design

*Scenario corpus.* Fifteen scenarios, each targeting one modelling question (@tab-scenarios). They
replace the earlier ten Kubernetes testcases, two of which were identical and two of which (low
replicas, missing resource limits) concern availability rather than attack paths; the
attack-relevant ideas of those testcases (excessive RBAC, lateral movement, Secret exposure, token
automount, a broad NetworkPolicy) are rebuilt as executable scenarios.

#figure(table(columns: (auto, auto, 1fr),
  [ID], [Family], [What it tests],
  [S01], [RBAC], [positive control: a Role grants Secret read to the web tier],
  [S02], [RBAC], [negative control: least privilege (identity layer)],
  [S03], [RBAC], [`resourceNames` restriction],
  [S04], [RBAC], [ClusterRoleBinding vs. RoleBinding-to-ClusterRole scope],
  [S05], [RBAC], [group subject `system:serviceaccounts:<ns>`],
  [S06], [lateral], [`pods/exec` pivot; is `get` on `pods/exec` harmless?],
  [S07], [lateral], [pod creation as a privileged ServiceAccount],
  [S08], [lateral], [TokenRequest and impersonation],
  [S09], [lateral], [token automount precedence (pod vs. ServiceAccount)],
  [S10], [network], [no NetworkPolicy (flat network)],
  [S11], [network], [default-deny with port-specific allow rules],
  [S12], [network], [namespaceSelector peers and egress lockdown],
  [S13], [cloud IAM], [IRSA → role chaining → sensitive bucket (the original project scenario)],
  [S14], [cloud IAM], [trust policy, explicit Deny, `Resource: "*"`, `NotAction`],
  [S15], [cross-layer], [a Kubernetes Secret holding AWS keys pivots into the cloud],
), caption: [Hand-written scenario corpus. Each scenario has an ATT&CK mapping and a STIX bundle.]) <tab-scenarios>

*Random configurations (generalization).* Because the same people wrote the scenarios and model
v2, we also test on configurations nobody chose. A seeded generator builds 3 namespaces with 3
workloads each and, per namespace, picks 1–2 Roles from a pool of ten realistic RBAC rule
templates (Secret get/list, `resourceNames`, `pods/exec` with `get` or `create`, pod creation,
TokenRequest, impersonation, wildcards), binds them to random ServiceAccounts (occasionally a
namespace group or a cross-namespace subject, sometimes a ClusterRoleBinding), makes each
namespace open, default-deny or partially allowed, and adds two IRSA roles with random S3
prefix/wildcard/Deny statements, optional role chaining and optional cloud keys stored in a
Secret. Twenty seeds were executed exactly like the corpus.

*Remediation validation.* Eleven fixes across eight scenarios, each declaring the configuration
change, the targets it should protect and the legitimate access it must preserve. Two are
deliberately realistic mistakes (downgrading exec to `get`; segmenting the network but keeping the
business flow). For each fix: (1) OPA estimates the effect on the baseline graph; (2) the twin
predicts the residual blast radius from the *remediated manifests before deployment*; (3) the fix
is applied and every edge is attacked again. A fix is _effective_ if no intended target remains
reachable and _operationally safe_ if all preserved access still works; the shortest observed
paths to targets that remain reachable are what an adapting attacker would use.

*Scalability.* Generated clusters of 10 to 400 workloads are evaluated on the offline twin (built
from manifests without deploying), measuring the candidate-universe size and prediction time; the
time an exhaustive lab validation would need is extrapolated from the measured cost per probed
edge (0.042 s).

// ------------------------------------------------------------------ 6
= Results

All numbers are from the full kind lab (run `ci-kind`, Kubernetes 1.33.1, NetworkPolicy
enforcement verified) unless stated otherwise. Every candidate edge had the same outcome in all
three repetitions (stability 1.00 in all scenarios).

== Prediction accuracy (main result)

#figure(image("figures/fig-models.svg", width: 92%),
  caption: [Edge-level precision, recall and F1, and mean blast-radius Jaccard similarity, per model.]) <fig-models>

#figure(table(columns: (auto, auto, auto, auto, auto, auto, auto, auto),
  [Model], [TP], [FP], [FN], [Precision], [Recall], [F1], [Exact sensitive blast radius],
  [v1], [54], [9], [71], [0.86], [0.43], [0.57], [3 / 15],
  [v2], [77], [0], [48], [1.00], [0.62], [0.76], [11 / 15],
  [v3], [122], [0], [3], [1.00], [0.98], [0.99], [15 / 15],
), caption: [Micro-averaged results over 443 measured candidate edges (125 observed attack edges).]) <tab-overall>

#figure(table(columns: (auto, auto, auto, auto),
  [Layer], [v1 precision / recall], [v2 precision / recall], [v3 precision / recall],
  [Kubernetes (60 observed edges)], [0.87 / 0.75], [1.00 / 0.95], [1.00 / 0.95],
  [Cloud (20 observed edges)], [0.82 / 0.45], [1.00 / 1.00], [1.00 / 1.00],
  [Network (45 observed edges)], [— / 0.00], [— / 0.00], [1.00 / 1.00],
), caption: [Accuracy by layer.]) <tab-layers>

*Where v1 breaks down (semantics).* On the identity layers v1 makes 35 edge errors: 25 are
_policy-semantics_ errors — ignoring `resourceNames` (S03, S15), group subjects (S05), token
automount (S09), trust policies and prefix Denies (S14), `Resource: "*"` and IAM users — and 10
are capabilities v1 does not model at all (exec, pod creation, TokenRequest, impersonation,
cloud keys in Secrets). They are not random: each maps to one documented rule. v2 removes all of
them.

*Where v2 breaks down (network).* v2 misses all 45 pod-to-pod edges that actually work. This is
not a minor effect: in S02 — written as the _least-privilege negative control_ — the web
ServiceAccount cannot read any Secret, yet the flat network lets the compromised web pod reach the
API pod, whose ServiceAccount legitimately reads the database Secret. Identity-only models declare
S02 safe; v3 predicts the observed blast radius exactly, in S02 and in all 14 other scenarios.

== Discovered behaviour: `get` on `pods/exec` executes commands

v3's only three misses are in S06: a ServiceAccount whose Role allows only `get` on `pods/exec`
passes authorization for exec, because WebSocket-based exec is an HTTP GET (the probe received
`400 Upgrade request required` rather than `403 Forbidden`, while the POST form without `create`
was refused). The usual rule "exec needs `create`" — implemented by our model, by the scanner's
`rbac-pod-exec` check and by much documentation — is therefore insufficient on Kubernetes 1.33. We
deliberately did not patch v2 after discovering this, so that it is reported as a finding rather
than tuned away; the same edges reappear on their own in the random configurations (§6.6).

== Isolated-misconfiguration scanner vs. attack-path prediction

#figure(table(columns: (1.6fr, auto, auto, auto, auto, auto),
  [Method (scenario level)], [TP], [FP], [FN], [Precision], [Recall],
  [OPA scanner, any finding], [14], [1], [0], [0.93], [1.00],
  [OPA scanner, severe rules only], [8], [1], [6], [0.89], [0.57],
  [graph v1], [6], [1], [8], [0.86], [0.43],
  [graph v2], [10], [0], [4], [1.00], [0.71],
  [graph v3], [14], [0], [0], [1.00], [1.00],
), caption: [Does the method flag the scenarios in which an attack path to sensitive data was observed
(14 of 15)?]) <tab-scanner>

With all rules on, the scanner flags every scenario but cannot prioritize: it raised 59 findings,
31 of which are the same token-automount warning. Restricted to severe rules, it misses 6 of the
14 scenarios with a real path — notably the role chain of S13, where every individual policy looks
reasonable and only the chain is dangerous. v3 detects all 14 with no false alarm and explains each
with a concrete path.

== Remediation, operational safety and attacker adaptation

#figure(table(columns: (auto, 2.2fr, auto, auto, auto),
  [Fix], [Change], [Effective], [Safe], [Twin correct],
  [S01-R1], [scope web Role to one Secret (`resourceNames`)], [yes], [yes], [yes],
  [S05-R1], [bind reader to `api-sa` instead of the namespace group], [*no*], [yes], [yes],
  [S06-R1], [downgrade exec `create` → `get` ("read-only")], [*no*], [yes], [yes],
  [S06-R2], [remove `pods/exec` from the web tier], [*no*], [yes], [yes],
  [S07-R1], [remove pod creation from the web tier], [yes], [yes], [yes],
  [S10-R1], [default-deny, but keep web → api:8080], [*no*], [yes], [yes],
  [S10-R2], [least-privilege cloud role for the api tier], [yes], [yes], [yes],
  [S12-R1], [restrict platform access to the web tier], [*no*], [yes], [yes],
  [S13-R1], [remove web role from the api role's trust policy], [*no*], [yes], [yes],
  [S14-R1], [stop web assuming the reports role], [*no*], [yes], [yes],
  [S15-R1], [remove cloud keys from the cluster], [yes], [yes], [yes],
), caption: [Remediation validation in the full lab. The OPA what-if estimate was correct for 10/11
(it predicted S10-R1 effective).]) <tab-remediation>

The twin predicted the residual sensitive blast radius of *all 11 fixes before deployment*, and
all 11 preserved the legitimate access they declared. But only 4 removed every intended target. In
the other 7 the attacker adapts: identity fixes (S05-R1, S06-R2, S13-R1) cut their path, yet the
flat network lets the web pod reach the API pod, which _legitimately_ holds the access — e.g. after
S13-R1 the surviving path is web → `connect:8080` api → api-sa token → IRSA api-role →
`customers.csv`. Network segmentation that keeps the business flow (S10-R1, S12-R1) fails for the
same reason in reverse. Without the network layer (control-plane run), 6 of the 8 identity fixes
look effective — an operator using an identity-only twin would ship fixes that do not work. Two
fixes fail even there: the "read-only exec" downgrade (S06-R1, the finding of §6.2) and S14-R1,
where a parallel direct grant keeps the target reachable.

== Generalization to random configurations

#figure(image("figures/fig-generalization.svg", width: 88%),
  caption: [Edge-level F1 on the hand-written corpus and on 20 random configurations (14,308 measured
  edges).]) <fig-generalization>

The ranking holds on configurations nobody hand-wrote: v3 reaches precision 0.99, recall 0.93 and
an exactly correct sensitive blast radius in 20/20 configurations. It makes no new _kind_ of
error: all 105 misses are the `get pods/exec` behaviour (here produced by a random wildcard Role
`resources: ["*"], verbs: ["get"]`), and all 10 false positives are role assumptions where the
trust policy names the caller but no identity policy grants it — allowed by AWS, refused by the
sandbox, and labelled as an oracle-fidelity gap by the self-test.

== Scalability

#figure(image("figures/fig-scale.svg", width: 92%),
  caption: [Offline twin on generated clusters (mean of 3 seeds, log–log).]) <fig-scale>

#figure(table(columns: (auto, auto, auto, auto, auto),
  [Workloads], [Candidate edges], [v1 (s)], [v3 (s)], [Exhaustive lab validation (est.)],
  [10], [711], [\<0.001], [0.001], [0.5 min],
  [50], [18,565], [0.001], [0.054], [13 min],
  [100], [74,697], [0.001], [0.27], [52 min],
  [200], [299,140], [0.002], [1.5], [3.5 h],
  [400], [1,195,423], [0.006], [10.8], [14 h],
), caption: [Cost growth. Lab validation is extrapolated from 0.042 s per probed edge.]) <tab-scale>

Prediction stays cheap — v3 needs 11 s for 400 workloads. The candidate space, however, grows
quadratically with the number of identities (every ServiceAccount pair is a potential pivot), so
exhaustive validation becomes impractical beyond about 100 workloads: ground truth at scale must
be _sampled_. In the lab itself, one scenario takes on average 1.3 s to deploy, 0.5 s to collect,
under 0.01 s to predict and 0.8 s to probe.

// ------------------------------------------------------------------ 7
= Discussion

*Answer to the research question.* Yes — within the modelled attack surface, a graph generated
from live configuration predicted the executed attack edges with precision 1.00 and recall 0.98,
and the sensitive blast radius exactly in every scenario, on hand-written and random
configurations alike. Its accuracy breaks down in three identifiable places:
(1) *permission semantics* — a literal matcher (v1) is wrong on a third of the observed edges;
(2) *the network layer* — identity-only models miss a large share of the real blast radius
(recall 0.62 for v2), and the network edges are what make "safe" configurations unsafe; and
(3) *undocumented platform behaviour* — `get pods/exec`. A fourth limit concerns the lab rather
than the model: three AWS semantics the sandbox does not reproduce.

*Sub-questions.* (1) Semantics, not traversal, dominates: all three models share the same
breadth-first search, yet F1 rises from 0.57 to 0.76 through semantics alone. (2) The network layer
materially changes the blast radius: v2 → v3 raises recall from 0.62 to 0.98 and the number of
exactly predicted blast radii from 11 to 15. (3) Path prediction beats isolated checks on both
noise and coverage. (4) The twin's _pre-deployment_ prediction of a fix was correct 11/11 times,
and that is exactly what exposes ineffective fixes before they ship. (5) Accuracy generalizes;
prediction scales, exhaustive validation does not.

*Operational safety and adaptation.* The remediation results show why a response must be checked
against the whole graph: removing one edge (the one a scanner or an analyst points at) often
leaves a parallel path, and the attacker does not need to be clever to find it — the shortest
surviving path is usually one hop through a workload that legitimately holds the access. The
safest fixes we measured remove the _privilege at its source_ (S07-R1, S10-R2, S15-R1) rather than
one route to it.

*Threats to validity.* _Author bias_: v2 and the scenarios share authors; the random
configurations and the `get pods/exec` miss (left unpatched) mitigate this, and a corpus written
by someone else would be stronger. _Lab fidelity_: moto is a model of AWS; the self-test bounds
the gaps, but Condition keys and resource policies would need real AWS. _Authorization vs.
execution_: `exec` is observed at the authorization layer, not by running commands through the
WebSocket. _Network-to-compromise_: reachable services are assumed exploitable. _Scale_: scenarios
have 1–4 workloads; real clusters add aggregated roles and many more bindings.

// ------------------------------------------------------------------ 8
= Future work

*Caldera as a second, autonomous oracle.* MITRE Caldera @caldera (suggested by the instructor) is
designed but deliberately not built yet (`CALDERA.md`). A `twin` Caldera plugin would provide one
ability per capability in @tab-attack (e.g. `read_secret` runs `kubectl --token=… get secret`, `exec`
spreads a new Sandcat agent into the target pod, `assume` calls `aws sts assume-role`), tagged with
the same ATT&CK techniques. The twin would export each predicted path as a Caldera adversary
profile and fact source, run the operation through the Caldera REST API from an agent in the
compromised pod, and import the operation report back into the same metrics. This enables
end-to-end path execution, autonomous discovery without being told the path, and a stronger
adaptation experiment (re-running the adversary after each fix). It complements rather than
replaces the current oracle, which is the only one that can produce exhaustive _negative_ ground
truth. Other directions: a held-out corpus written by people who did not write the model;
sampling-based validation for large clusters; enforcing validated controls with OPA Gatekeeper;
and repeating the cloud experiment on a real AWS account for the semantics the sandbox cannot
reproduce.

// ------------------------------------------------------------------ 9
= Conclusion

We set out to measure, not just draw, a cloud security digital twin. Generated automatically from
live configuration and validated against every executable attack step in a Kubernetes + AWS lab,
the twin predicted attack paths and blast radius almost perfectly once it modelled permission
semantics and the network together — and each of its remaining errors traces to a specific,
explainable cause. The same twin predicted, before deployment, which of eleven fixes would
actually work, exposing seven that an attacker could route around. The main lesson for defenders
is that blast radius is a property of the whole graph: identity, permissions _and_ network, checked
against reality.

#bibliography("references.yml", style: "ieee", title: "References")

#pagebreak()
#counter(heading).update(0)
#set heading(numbering: "A.1")
= Reproducing the experiment

Full instructions: `instructions/README.md`. Requirements: Python 3.11+, Docker, `kubectl`, `kind`; OPA is optional (binary or container image).

```
cd code
./run.sh setup              # Windows: .\run.ps1 setup
./run.sh experiment         # 15 scenarios x 3 repetitions + remediation + STIX
python -m twin run --generated 20 -r 1     # random configurations
python -m twin scale        # offline scalability sweep
./run.sh dashboard          # http://127.0.0.1:5000
./run.sh test               # pytest + opa test
```

Results are written to `experimentation/results/<run>/` (`report.md`, `summary.json`, CSV,
per-edge evidence, collected state, STIX bundles). The same steps run in GitHub Actions on every
change to the harness (`.github/workflows/experiment.yml`). Figures in this report are generated by
`report/source/figures/make_figures.py` from the committed results.

= Oracle fidelity self-test

#table(columns: (auto, 2fr, auto, auto),
  [Check], [AWS-documented behaviour], [AWS], [Sandbox],
  [prefix-allow], [Allow on `bucket/prefix/*` grants an object under the prefix], [allow], [allow],
  [prefix-outside], [object outside the allowed prefix is implicitly denied], [deny], [deny],
  [explicit-deny], [explicit Deny overrides a matching Allow], [deny], [deny],
  [notaction-allow], [Allow with `NotAction` grants actions not listed], [allow], [allow],
  [notaction-excluded], [Allow with `NotAction` does not grant the listed action], [deny], [deny],
  [trust-refuses], [identity allows AssumeRole but trust does not admit the caller], [deny], [deny],
  [role-chaining], [trust naming a role admits that role's sessions], [allow], [allow \*],
  [service-trust], [Service-only trust does not admit an IAM caller], [deny], [deny \*],
  [condition-bool], [Allow conditioned on `aws:SecureTransport`, request over HTTP], [deny], [*allow*],
  [bucket-policy], [bucket policy grants a user without identity permission], [allow], [*deny*],
  [trust-named-only], [same-account trust names the caller; no identity permission], [allow], [*deny*],
)
#text(8.5pt)[\* after the two compatibility patches in `code/twin/moto_server.py`.]

= Repository map

#table(columns: (auto, 1fr),
  [Path], [Contents],
  [`code/twin/`], [collector, candidate universe, models v1–v3, oracle, metrics, remediation, generator, scale, STIX],
  [`code/policies/opa/`], [`posture.rego` (scanner baseline), `graph.rego` (what-if), Rego tests],
  [`code/web/`], [dashboard],
  [`code/archive/`], [retired iterations (OSAKA, still runnable; LocalStack pipeline; first dashboard) with reasons],
  [`experimentation/scenarios/`], [15 scenarios (`scenario.yaml`, `k8s.yaml`, `cloud.yaml`, `remediations.yaml`)],
  [`experimentation/results/`], [committed runs: `ci-kind`, `ci-kind-generated`, `controlplane-k3s`, `scale`],
  [`experimentation/EXPERIMENT.md`, `CALDERA.md`], [experiment design; Caldera design],
  [`instructions/`], [installation, execution and reproduction],
  [`report/`, `presentation/`], [this report (Typst source and PDF); slides (source and PDF)],
)
