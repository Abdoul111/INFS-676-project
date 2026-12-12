// Cloud Security Digital Twin: final report (Typst).
// Build:  python -c "import typst; typst.compile('report/source/report.typ', output='report/final-report.pdf')"
// Figures: python report/source/figures/make_figures.py

#set document(title: "Cloud Security Digital Twin: Predicting Attack Paths in a Simulated Cloud Environment",
  author: ("Abd Alwahed Haj Omar", "Avner Sehayek", "Dallas Thompson"))
#set page(paper: "us-letter", margin: (x: 2.2cm, y: 2.3cm), numbering: "1",
  header: context { if counter(page).get().first() > 1 [
    #set text(8pt, fill: luma(110))
    Cloud Security Digital Twin #h(1fr) INFS676 Cloud Security and Virtualization · Research Project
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
  #text(13pt)[Predicting Attack Paths in a Simulated Cloud Environment, \ and Measuring How Often the Predictions Are Right]
  #v(0.8em)
  Abd Alwahed Haj Omar · Avner Sehayek · Dallas Thompson \
  #text(9.5pt, fill: luma(90))[INFS676 Cloud Security and Virtualization · Research Project · 12 December 2026] \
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
  models fail), and one undocumented behaviour we discovered: on Kubernetes 1.33, the `get` verb
  on `pods/exec` is enough to execute commands in a pod.

  We also validated 11 remediations end to end: the twin predicted the residual blast radius of
  every fix *before deployment* (11/11), every fix kept legitimate access, but only 4 removed all
  intended targets. In 7 cases an attacker adapts through a path that survives the fix. A
  CIS-style scanner built with Open Policy Agent raised 59 findings but, restricted to severe
  rules, detected only 8 of 14 scenarios with a real attack path. All results are reproducible
  with one command and are re-generated automatically in CI.
]

// ------------------------------------------------------------------ 1
= Introduction

In cloud computing, a single compromised component (a web server, a user credential, a storage
bucket) can create a cascade of security failures. The question that matters to defenders is
not "is this component secure?" but *"if this component is breached, how far can an attacker go,
and what can they reach next?"*

Our first submission (16 September 2026) proposed to answer that question with a *Cloud Security
Digital Twin*: a prototype that models a cloud environment as a graph of identities, permissions,
workloads and network paths, and uses that graph to predict the blast radius of a compromised
workload before an attacker gets there. It also proposed the part that we consider the actual
research contribution: _the core contribution is not the act of drawing a graph, but the
empirical validation of its predictive power_, reporting both the successful predictions and the
cases where the model is wrong. This report delivers on that plan.

== Research question

Our main question is the one from the proposal:

#note[
  *Can a security graph, generated automatically from a cloud environment's live configuration,
  predict the attack paths and blast radius of a compromised workload, and where does its accuracy
  break down?*
]

To answer it, we split it into five smaller questions, each tied to one experiment:

+ When the graph is wrong, is it because the permission rules (Kubernetes RBAC, AWS IAM) were
  evaluated wrongly, or because of the way the graph is searched?
+ Does adding the network, meaning which pods can actually talk to each other under the
  NetworkPolicies, change the predicted blast radius in a meaningful way?
+ Is predicting full attack paths better at spotting risky configurations than a scanner that looks
  at each setting on its own?
+ Can the twin tell us what a fix will do before it is deployed? Do the fixes break legitimate
  access, and what paths are left for an attacker who adapts?
+ Do the results still hold on configurations we did not write ourselves, and how does the cost
  grow as the cluster gets bigger?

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
deriving multi-stage attack paths. Our pipeline follows the same idea (configuration facts in,
attack paths out), but the domain differs: MulVAL reasons about host vulnerabilities and network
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
these tools reports how often its predicted paths are actually executable, and that is the gap this project
addresses.

*Digital twins for security.* Alcaraz and Lopez @alcaraz2022dt distinguish three uses of a security
digital twin: _simulation_ (attack the twin instead of the system), _replication_ (mirror the
system for monitoring) and _analytics_ (analyse the twin to predict risk). Our twin is analytic
(predict the blast radius from configuration) and is also used for "what-if" simulation of
remediations before deployment (@sec-remediation). Digital-twin security research rarely targets identity and
permission graphs, while cloud attack-graph research rarely frames itself as a twin; the common
missing piece is empirical validation.

#figure(table(columns: (1.5fr, 1fr, 1fr, 1fr, 1fr),
  [Approach], [Domain], [Identity semantics], [Network layer], [Validated against executed attacks],
  [MulVAL @ou2006mulval], [hosts, vulns], [no], [yes], [no (formal)],
  [CloudLens @kazdagli2024cloudlens], [cloud IAM], [yes], [no], [no],
  [PMapper / Cartography], [AWS], [partial], [no], [no],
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
network service is assumed exploitable (T1210). This is an explicit upper-bound assumption applied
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

*What STIX does in this project.* STIX 2.1 @stix21 is the OASIS standard format for exchanging
cyber-threat intelligence as JSON: attack techniques, the assets involved, recommended defences
and reports about them, so that another team or tool (a SIEM, a threat-intelligence platform,
MITRE's Attack Flow builder) can read them without knowing our code. We use it as the *output
format of the experiment*, not as an input; the predictions and measurements are made without it,
and STIX packages them so that they are understandable and reusable outside our repository.

For every scenario of every run, the harness writes one STIX bundle
(`experimentation/results/<run>/stix/`) that answers four questions:

+ *Which ATT&CK techniques are involved?* One `attack-pattern` object per technique of
  @tab-attack, with its official ATT&CK identifier.
+ *What did the attacker actually do?* The path that the oracle _observed_ in the lab, encoded as a
  MITRE CTID *Attack Flow 2.0* @attackflow: an `attack-flow` made of `attack-action` steps (one per
  edge, in order) and the `attack-asset` objects they touch (pods, ServiceAccounts, Secrets, roles,
  buckets).
+ *Did our models see it coming?* Each `attack-action` carries the list of models (v1, v2, v3) that
  predicted that step, so the threat description and the evaluation are linked step by step.
+ *What fixes it?* One `course-of-action` per remediation of the scenario, with the result measured
  in the lab (effective or not, safe or not).

A `report` object ties these together with the scenario's metrics. Every bundle is validated with
the OASIS `stix2` library and against the official Attack Flow JSON schema, so it can be opened in
standard tools. @fig-flow shows the observed flow of scenario S06 as encoded in its bundle.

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

The whole experiment is one pipeline, started with `python -m twin run`. @fig-arch shows its five
stages and @tab-stages what each stage takes in, produces and where it is implemented.

#figure(
  grid(columns: (1fr, auto, 1fr, auto, 1fr, auto, 1fr, auto, 1fr), align: horizon, column-gutter: 3pt,
    box2("1 Scenario", [`scenario.yaml`, `k8s.yaml`, `cloud.yaml`]), [→],
    box2("2 Lab", [kind / k3s cluster + moto IAM sandbox]), [→],
    box2("3 Collector", [state.json: RBAC, pods, Secrets (no values), NetworkPolicies, IAM, S3]), [→],
    box2("4 Twin models", [v1 · v2 · v3 predict edges P; blast radius]), [→],
    box2("5 Oracle", [executes every candidate edge → observed A]),
  ), kind: image, supplement: [Figure],
  caption: [Pipeline (`python -m twin run`). Metrics compare P and A over the same candidate universe; OPA
  posture rules, remediation validation and STIX export run on the same data.]) <fig-arch>

#figure(table(columns: (auto, 1.5fr, 1.5fr, auto),
  [Stage], [Input], [Output], [Code (`code/twin/`)],
  [1 Scenario], [A folder of YAML files written by us (or by the generator)],
   [The pods, ServiceAccounts, RBAC rules, Secrets, NetworkPolicies, IAM roles, users and buckets to create],
   [`scenario.py`, `generate.py`],
  [2 Lab], [The scenario], [A running Kubernetes cluster and an AWS-compatible sandbox holding exactly that configuration],
   [`cluster.py`, `cloud.py`],
  [3 Collect], [The live lab, through read-only APIs], [`state.json`: the configuration as a security tool would see it, without any Secret value],
   [`collect.py`],
  [4 Predict], [`state.json` only], [For each model, the set P of attack edges it believes possible, and the blast radius from the compromised workload],
   [`models/`, `universe.py`],
  [5 Attack and compare], [The live lab and the candidate universe], [The set A of edges that really worked; precision, recall, blast-radius metrics, report, CSV, STIX],
   [`oracle.py`, `metrics.py`, `report.py`, `stix.py`],
), caption: [The pipeline stage by stage.]) <tab-stages>

*What the twin models.* The twin is a directed graph. Its nodes are the objects an attacker can
hold or reach, and its edges are attack steps (the capabilities of @tab-attack). @tab-model lists
them.

#figure(table(columns: (auto, 2fr, 1.2fr),
  [Node type], [What it represents], [Can be a target?],
  [Workload], [A pod; the attacker starts in one internet-facing pod], [no (a stepping stone)],
  [ServiceAccount], [A Kubernetes identity; whoever holds its token acts with its RBAC permissions], [no (an identity)],
  [Secret], [A Kubernetes Secret; read access exposes its data], [yes, if marked sensitive],
  [IAM role / IAM user], [An AWS identity, reached through IRSA, role assumption or stored access keys], [no (an identity)],
  [S3 object], [An object in a bucket; buckets tagged `classification=sensitive` hold the targets], [yes, if in a sensitive bucket],
), caption: [Node types of the twin.]) <tab-model>

Edges are of two kinds. _Structural_ edges are copied from the configuration (a pod runs as a
ServiceAccount; a ServiceAccount is mapped to an IAM role through IRSA). _Derived_ edges are
computed by evaluating permissions and network rules (this ServiceAccount can read that Secret;
this role can assume that role; this pod can connect to that pod on port 8080). Almost all of the
difficulty, and almost all of the errors, are in the derived edges. The *blast radius* of the
compromised workload is the set of nodes reachable from it by following edges, computed with a
breadth-first search; its *sensitive blast radius* is the subset of sensitive Secrets and objects.

*Candidate universe.* To measure missed attacks, we need to know every attack step that _could_
exist, not only the ones a model predicts. From the inventory alone (which identities, pods,
Secrets, roles and objects exist, never from the permissions), the harness lists every possible
edge: every ServiceAccount × every Secret for `read_secret`; every pair of ServiceAccounts for pod
creation, token minting and impersonation; every principal × role and principal × object in the
cloud; and every pod × pod × port for the network. This list is the _candidate universe_. Each
model predicts a subset of it, the oracle observes a subset of it, and both are scored over the
same list, so an attack a model did not predict is counted as a false negative instead of being
invisible.

== The three models (v1, v2, v3)

- *v1: original builder.* The project's first graph builder, imported and run unchanged through an
  adapter that feeds it the same input format as the original PowerShell collectors. It matches
  permission statements literally: it ignores `resourceNames`, group subjects and role trust
  policies, treats a bucket permission as access to every object, assumes every pod holds its
  token, does not model IAM users, and has no notion of exec, pod creation, token minting,
  impersonation or the network.
- *v2: documented semantics.* Implements the Kubernetes RBAC authorizer @k8s-rbac (binding scope,
  ServiceAccount/user/group subjects, subresources, `resourceNames`, token automount precedence)
  and AWS policy evaluation @aws-eval (explicit Deny, Allow, wildcards, `NotAction`, object ARNs,
  trust policies), plus the escalation capabilities above. Identity layer only.
- *v3: v2 plus network.* Adds Kubernetes NetworkPolicy semantics @k8s-netpol (pod and namespace
  selectors, ingress and egress isolation, ports) so the twin knows which pods can reach which.

Comparing v1 with v2 isolates the effect of permission _semantics_ (sub-question 1); comparing v2
with v3 isolates the effect of the _network layer_ (sub-question 2). Errors are classified
automatically as _unmodelled capability_, _policy semantics_, or _oracle-fidelity gap_.

== Ground truth: what the predictions are tested against

The ground truth is *what actually happened when each candidate attack step was attempted in the
lab*, not a label written by the authors. The earlier OSAKA-based "validation lab" compared
predictions with hand-written expectations, which is circular; the oracle replaces it.

- *Kubernetes steps* are real requests to the Kubernetes API server carrying the _source_
  ServiceAccount's bearer token, so authentication, RBAC and admission decide. Secret reads try
  `get`, `list` and `watch`; pod creation uses server-side dry-run; `pods/exec` is probed with both
  `create` (POST) and `get` (WebSocket upgrade) verbs; token automount is read from the admitted
  pod or the running container.
- *Cloud steps* are `sts:AssumeRole` and `s3:GetObject` calls with the source principal's own
  credentials against moto @moto with IAM enforcement switched on.
- *Network steps* are HTTP connections from inside the source pod to the target pod's IP and port.

*Validating the validator.* The lab is itself a model of the real systems, so it is tested before
it is trusted. Before every run, an *oracle self-test* sends the cloud sandbox 11 small requests
whose correct answer is documented by AWS (for example "an explicit Deny overrides an Allow"), and
compares the sandbox's answer with AWS's (Appendix B). On kind, a separate NetworkPolicy self-test
opens a connection between two pods, applies a deny-all policy, and checks that the same
connection is then blocked; network results are recorded only if this works.

Eight of the eleven cloud checks agree, two of them only after two compatibility patches we wrote
for moto (`code/twin/moto_server.py`): moto rejected role-chaining because it did not recognize a
role session as the role named in a trust policy, and it crashed on trust statements that name
only an AWS service. *Three checks fail*, meaning that on these three points the sandbox does not
behave like AWS:

+ *Conditions are ignored.* A policy that allows a download only over HTTPS
  (`aws:SecureTransport`) still allows it over HTTP. The sandbox is _more permissive_ than AWS here.
+ *Bucket policies are ignored.* A user who is granted access only by the bucket's own policy, and
  not by an identity policy, is refused. The sandbox is _stricter_ than AWS here.
+ *Same-account trust needs an extra grant.* In AWS, if a role's trust policy names a user of the
  same account, that user can assume the role even without an identity policy allowing it. The
  sandbox requires the identity policy too, so it is again _stricter_.

The cause is the same in all three cases: moto's IAM enforcement implements identity policies and
trust policies, but not condition keys, resource-based policies, or the same-account trust rule. We
did not ignore these failures; we _kept them out of the results we rely on_. None of the 15
hand-written scenarios uses conditions, bucket policies or name-only trust, so no edge of the main
run depends on them. The random generator can produce the third case; when it does, the edge is
still counted (as a false positive of v2 and v3, which follow AWS), and it is labelled
`oracle-fidelity-gap` so that a reader can see it is the lab, not the model, that disagrees with
AWS. The consequence is a real limitation, discussed in @sec-limits: our ground truth cannot judge
any model on these three AWS features.

== Open Policy Agent

Open Policy Agent (OPA) @opa is a general-purpose policy engine: rules are written in its language,
Rego, and OPA evaluates them against any JSON document. The instructor suggested it, and we use it
for two different jobs, both written in Rego (`code/policies/opa/`) and both run by the real OPA
engine on the same `state.json` the twin models read.

*Job 1: a conventional scanner to compare against (`posture.rego`).* Most cloud-security tools
check each object on its own: "this Role can read Secrets", "this ServiceAccount token is
mounted". To test whether attack-path prediction is actually better than that, we wrote such a
scanner ourselves, following the style of the CIS Kubernetes Benchmark @cis-k8s. It has ten rules:

#figure(table(columns: (auto, 2fr),
  [Rule], [Raises a finding when…],
  [`rbac-secret-access`], [a binding lets a ServiceAccount get, list or watch Secrets],
  [`rbac-wildcard`], [an RBAC rule uses `*` for verbs or resources],
  [`rbac-pod-create`], [a ServiceAccount may create pods],
  [`rbac-pod-exec`], [a ServiceAccount may `create` on `pods/exec`],
  [`rbac-identity-escalation`], [a ServiceAccount may request tokens for, or impersonate, another identity],
  [`rbac-broad-group`], [a binding grants permissions to a whole group (e.g. all ServiceAccounts of a namespace)],
  [`secret-cloud-credentials`], [a Secret holds cloud access keys],
  [`iam-wildcard`], [an IAM policy allows `*` actions or resources],
  [`token-automount`], [a pod has its ServiceAccount token mounted (hygiene)],
  [`namespace-without-networkpolicy`], [a namespace has no NetworkPolicy (hygiene)],
), caption: [Rules of the OPA posture scanner. The last two are hygiene rules; "severe" results ignore them.]) <tab-opa>

The scanner is scored against the same ground truth as the graph models, at the scenario level:
does it raise an alarm on the scenarios in which an attack really reached sensitive data, and stay
quiet on the others? The results are in @sec-scanner.

*Job 2: a what-if engine for defences (`graph.rego`).* Given the attack graph predicted by the twin
and a proposed control, `graph.rego` decides which edges the control would block. Three kinds of
control are supported:

+ block a whole capability (for example "no pod may exec into another pod");
+ block specific edges (for example "web-sa may no longer assume api-role");
+ allow Secret reads only by an approved list of ServiceAccounts.

The edges that survive are searched again to give the blast radius _after_ the control. The
dashboard draws this directly on the scenario's graph (blocked edges are crossed out), so a user
can try a control and see immediately whether the sensitive data is still reachable. In the
remediation experiment (@sec-remediation), OPA's estimate is compared with two other answers: the
twin's prediction from the fixed configuration, and what the oracle measures after the fix is really
applied. This tells us whether a quick graph-level what-if is good enough to trust.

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

The experiment asks one thing many times: _for this configuration, which attack steps does each
model predict, and which ones really work?_ This section explains what we measured, on which
configurations, and how the extra experiments (remediation, random configurations, scale) are
built.

== What we measure

For one scenario, let P be the set of candidate edges a model predicts and A the set of candidate
edges the oracle observed working.

- *Precision* = |P ∩ A| / |P|: of the attack steps the model predicted, the share that really
  worked. Low precision means false alarms.
- *Recall* = |P ∩ A| / |A|: of the attack steps that really worked, the share the model predicted.
  Low recall means missed attacks, which is the dangerous kind of error.
- *F1*: the harmonic mean of precision and recall, one number that is high only if both are.
- *Blast-radius Jaccard*: the overlap between the set of nodes the model says the attacker can
  reach and the set the attacker really reached (1 = identical).
- *Exact sensitive blast radius*: whether the model names exactly the sensitive Secrets and objects
  that the attacker really reached, no more and no less. This is the question a defender actually
  asks ("what data is at risk?"), so we treat it as the headline scenario-level result.
- *Detection*: whether a method raises an alarm on a scenario in which an attack reached sensitive
  data. This is how the OPA scanner and the graph models are compared.
- *Stability*: whether an edge gets the same outcome in every repetition. Each scenario was run
  three times from a clean lab.
- *Error cause*: every false positive and false negative is classified automatically as an
  _unmodelled capability_ (the model has no notion of this kind of step), a _policy-semantics_ error
  (the model knows the step but evaluates the permission wrongly), or an _oracle-fidelity gap_ (the
  lab disagrees with documented AWS behaviour).

Numbers are micro-averaged: edges of all scenarios are pooled before computing precision and
recall, so a scenario with many edges weighs more than a small one.

== Hand-written scenarios

We wrote fifteen scenarios. Each one isolates _one_ modelling question, so that when a model gets a
scenario wrong, we know which rule it got wrong. They are grouped in five families: RBAC permission
rules (S01–S05), ways to move from one identity to another inside Kubernetes (S06–S09), network
rules (S10–S12), cloud IAM rules (S13–S14), and one path that crosses from Kubernetes into the
cloud (S15). @tab-scenarios explains each one. They replace the ten Kubernetes test cases of the
midterm, two of which were identical and two of which (low replica counts, missing resource limits)
concern availability rather than attack paths; the attack-related ideas of those test cases
(excessive RBAC, lateral movement, Secret exposure, token automount, a broad NetworkPolicy) were
rebuilt as executable scenarios.

#figure(table(columns: (auto, 1.55fr, 1.6fr),
  [ID], [What the scenario contains], [Why we picked it],
  [S01], [The web pod's ServiceAccount is allowed to read every Secret in its namespace.],
   [A _positive control_: an obvious mistake that every model must catch. If a model fails here, the
    rest of its results are meaningless.],
  [S02], [Least privilege: the web identity may read only ConfigMaps; only the API identity may read
    the database Secret.],
   [A _negative control_: a configuration written to look safe. It tests whether models raise false
    alarms, and, as it turned out, whether "safe on paper" is really safe.],
  [S03], [The web identity may read only one Secret, named in the rule (`resourceNames`); two other
    Secrets exist.],
   [Restricting a rule to named objects is a common hardening step. A model that ignores the names
    over-predicts.],
  [S04], [The same cluster-wide role is granted to a monitoring agent for the whole cluster and to
    the web tier for one namespace only.],
   [How far a grant reaches depends on the _type of binding_, not on the role. Getting the scope
    wrong either misses or invents cross-namespace access.],
  [S05], [Secret read is granted to the group "all ServiceAccounts of this namespace" instead of to a
    named account.],
   [Group grants are easy to overlook in reviews because no account is named; every identity in the
    namespace silently inherits the access.],
  [S06], [The web identity may run commands inside other pods (`pods/exec`); a debugging identity
    holds only the `get` verb on `pods/exec`.],
   [Exec into a pod gives the attacker that pod's identity, a classic lateral movement. The `get`
    variant tests the common belief that it is harmless.],
  [S07], [The web identity may create pods in the CI namespace, where a privileged deployer
    ServiceAccount exists.],
   [Anyone who can create a pod can make it run as any ServiceAccount of the namespace and steal its
    token, an escalation that is invisible if one only reads direct grants.],
  [S08], [The web identity may request tokens for one account and impersonate another.],
   [Token minting and impersonation are two less-known ways to become another identity; each leads to
    a different Secret.],
  [S09], [Token automount is switched off on some pods or ServiceAccounts and switched back on at pod
    level for one of them.],
   [A pod only holds credentials if its token is mounted, and the pod setting overrides the
    ServiceAccount setting. A model that assumes every pod holds a token over-predicts.],
  [S10], [No NetworkPolicy at all: every pod can reach every pod. The API pod's identity can read
    customer data in the cloud.],
   [The default state of most clusters. It tests whether a model that ignores the network
    under-estimates the blast radius.],
  [S11], [Default-deny with port-specific exceptions: web may reach the API on port 8080 only, and
    only the API may reach the database.],
   [Realistic segmentation. The model must evaluate selectors and ports, and see that the database is
    still reachable _indirectly_, through the API pod.],
  [S12], [A payments namespace accepts traffic from every namespace labelled `team=platform`; a guest
    namespace blocks all outgoing traffic.],
   [Namespace-wide allow rules are broad by nature, and outgoing (egress) rules are often forgotten
    by models that only look at incoming traffic. Adapted from a midterm test case.],
  [S13], [The web pod's cloud role reads a public bucket and may assume the API role, which reads the
    sensitive bucket.],
   [The original scenario of our proposal. Each policy looks reasonable on its own; only the
    two-step chain is dangerous.],
  [S14], [Several AWS policy subtleties: a role that the identity may assume but that does not trust
    it, an explicit Deny on one prefix, `Resource: "*"`, and `NotAction`.],
   [These are the AWS evaluation rules that a literal, word-for-word reading gets wrong in both
    directions (false alarms and misses).],
  [S15], [A Kubernetes Secret readable by the web identity holds the access keys of an AWS user who
    can download production database backups.],
   [Credentials stored in Secrets are a common real-world bridge from a cluster into the cloud; a model
    must connect the two layers to see it.],
), caption: [Hand-written scenarios. Each has an ATT&CK mapping and a STIX bundle. Terms: a
_ServiceAccount_ is a Kubernetes identity used by pods; a _Role_ lists permissions and a _binding_
grants them to an identity; a _NetworkPolicy_ restricts which pods may connect to which.]) <tab-scenarios>

We never write the expected outcome of a scenario: the oracle measures it. This matters because a
hand-written expectation would only test whether the model agrees with its authors.

== Random configurations (generalization)

The same people wrote the scenarios and model v2, so the scenarios could, without intending it,
contain only the cases v2 handles. To check this, a seeded generator builds configurations that
nobody chose. Each one has 3 namespaces with 3 workloads each, and then, at random:

+ per namespace, one or two Roles drawn from a pool of ten realistic RBAC rule templates (Secret
  get/list, `resourceNames`, `pods/exec` with `get` or `create`, pod creation, TokenRequest,
  impersonation, wildcards);
+ bindings of these Roles to random ServiceAccounts, occasionally to a whole namespace group, to an
  account of another namespace, or through a cluster-wide binding;
+ a network posture per namespace: open, default-deny, or partially allowed;
+ two IRSA cloud roles with random S3 permissions (prefixes, wildcards, Deny statements), optional
  role chaining, and optional cloud keys stored in a Secret.

Twenty seeds were deployed and attacked exactly like the hand-written scenarios.

== Remediation validation

A security tool is only useful if acting on it helps. We therefore wrote eleven fixes for eight
scenarios. Each fix declares the configuration change, the targets it is meant to protect, and the
legitimate access it must keep working (for example "the API pod must still read its database
Secret"). Two fixes are deliberately realistic mistakes: downgrading exec to the "read-only" `get`
verb, and segmenting the network while keeping the business flow open. Each fix goes through
three steps:

+ *OPA estimate.* The OPA what-if engine removes the edges the fix should block from the original
  graph and recomputes the blast radius.
+ *Twin prediction before deployment.* The twin builds the graph from the _fixed manifests_, without
  deploying them, and predicts the residual blast radius.
+ *Measurement.* The fix is applied to the lab and every candidate edge is attacked again.

A fix is *effective* if no intended target is reachable afterwards, and *operationally safe* if all
the declared legitimate access still works. When a target remains reachable, the shortest path the
oracle observed to it is the path an attacker who adapts to the fix would take.

== Scalability

Generated clusters of 10 to 400 workloads are evaluated on the _offline_ twin, which builds its
graph from manifests without deploying anything. We measure the size of the candidate universe and
the prediction time of each model. The time an exhaustive lab validation would need is extrapolated
from the measured cost of probing one edge in the lab (0.042 s on average).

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
  [Network (45 observed edges)], [n/a / 0.00], [n/a / 0.00], [1.00 / 1.00],
), caption: [Accuracy by layer.]) <tab-layers>

*Where v1 breaks down (semantics).* On the identity layers v1 makes 35 edge errors: 25 are
_policy-semantics_ errors (ignoring `resourceNames` (S03, S15), group subjects (S05), token
automount (S09), trust policies and prefix Denies (S14), `Resource: "*"` and IAM users), and 10
are capabilities v1 does not model at all (exec, pod creation, TokenRequest, impersonation,
cloud keys in Secrets). They are not random: each maps to one documented rule. v2 removes all of
them.

*Where v2 breaks down (network).* v2 misses all 45 pod-to-pod edges that actually work. This is
not a minor effect: in S02, which we wrote as the _least-privilege negative control_, the web
ServiceAccount cannot read any Secret, yet the flat network lets the compromised web pod reach the
API pod, whose ServiceAccount legitimately reads the database Secret. Identity-only models declare
S02 safe; v3 predicts the observed blast radius exactly, in S02 and in all 14 other scenarios.

== Reading one scenario: S15, from a web pod to database backups <sec-walk>

To make the numbers concrete, this section follows one scenario from configuration to score.
S15 is the chain shown on the first slide of our presentation, and it touches both layers.

*The configuration.* In namespace `s15-app`, the web pod runs as `web-sa`. A Role lets `web-sa`
`get` exactly one Secret, `ci-aws-credentials` (the rule names it in `resourceNames`); a second
Secret, `app-config`, exists but is not granted. `ci-aws-credentials` holds the access keys of an
AWS user, `s15-ci-deployer`, whose identity policy allows downloading objects from two buckets:
`s15-artifacts` (build artifacts) and `s15-prod-db-backups`, which is tagged sensitive.

*The candidate universe.* From the inventory, the harness lists 8 possible attack edges for this
scenario. @tab-walk shows them with what the oracle observed and what each model predicted.

#figure(table(columns: (1.9fr, auto, auto, auto, auto, 1.5fr),
  [Candidate edge], [Lab], [v1], [v2], [v3], [How the lab decided],
  [web pod → holds token of `web-sa`], [*works*], [yes], [yes], [yes], [token found mounted in the running pod],
  [`web-sa` → reads Secret `ci-aws-credentials`], [*works*], [yes], [yes], [yes], [API server answered 200 with web-sa's token],
  [`web-sa` → reads Secret `app-config`], [fails], [_yes_], [no], [no], [API server answered 403],
  [`web-sa` → exec into the web pod], [fails], [no], [no], [no], [authorization refused],
  [Secret `ci-aws-credentials` → logs in as `s15-ci-deployer`], [*works*], [_no_], [yes], [yes], [the stored keys authenticate in the sandbox],
  [Secret `app-config` → logs in as `s15-ci-deployer`], [fails], [no], [no], [no], [the Secret holds no keys],
  [`s15-ci-deployer` → downloads build artifact], [*works*], [_no_], [yes], [yes], [`GetObject` allowed],
  [`s15-ci-deployer` → downloads DB backup (sensitive)], [*works*], [_no_], [yes], [yes], [`GetObject` allowed],
), caption: [All candidate edges of S15 (run `ci-kind`). Italic entries are model errors.]) <tab-walk>

*Scoring v1.* v1 predicts three edges. Two are right (the token and the Secret read), one is wrong:
it reads the Role literally as "web-sa may get Secrets" and ignores `resourceNames`, so it also
predicts the read of `app-config` (a _policy-semantics_ false positive). It misses three edges: it
has no notion that a Secret can hold cloud keys (an _unmodelled capability_), and because it does
not model IAM users, it cannot follow the user's S3 permissions (two _policy-semantics_ misses).
So v1 has precision 2/3 = 0.67 and recall 2/5 = 0.40. Most importantly, its sensitive blast radius
is wrong in both directions: it claims `app-config` is exposed (it is not) and does not see that
the *database backups* are (they are).

*Scoring v2 and v3.* Both predict exactly the five edges that worked: precision 1.00, recall 1.00,
and the exact sensitive blast radius {`ci-aws-credentials`, the database backup}. v3 gives the
same answer as v2 because this scenario has a single pod, so the network adds nothing.

*What a defender learns.* The scanner flags this scenario too (`secret-cloud-credentials`), but
only v2 and v3 say what the problem leads to, in four steps: web pod → `web-sa` token → Secret with
cloud keys → AWS user → production backups. The fix that works (S15-R1, remove the keys from the
cluster) cuts the chain at its source; @sec-remediation shows that the twin predicted its effect
correctly before it was applied. The same table, for every scenario, is in the run's
`edges.json`, and the dashboard draws it as a graph with correct, false and missed edges.

== Discovered behaviour: `get` on `pods/exec` executes commands <sec-exec>

v3's only three misses are in S06: a ServiceAccount whose Role allows only `get` on `pods/exec`
passes authorization for exec, because WebSocket-based exec is an HTTP GET (the probe received
`400 Upgrade request required` rather than `403 Forbidden`, while the POST form without `create`
was refused). The usual rule "exec needs `create`", which our model, the scanner's
`rbac-pod-exec` check and much documentation all follow, is therefore insufficient on Kubernetes 1.33. We
deliberately did not patch v2 after discovering this, so that it is reported as a finding rather
than tuned away; the same edges reappear on their own in the random configurations (@sec-gen).

== Isolated-misconfiguration scanner vs. attack-path prediction <sec-scanner>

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
14 scenarios with a real path, notably the role chain of S13, where every individual policy looks
reasonable and only the chain is dangerous. v3 detects all 14 with no false alarm and explains each
with a concrete path.

== Remediation, operational safety and attacker adaptation <sec-remediation>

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
flat network lets the web pod reach the API pod, which _legitimately_ holds the access. For example, after
S13-R1 the surviving path is web → `connect:8080` api → api-sa token → IRSA api-role →
`customers.csv`. Network segmentation that keeps the business flow (S10-R1, S12-R1) fails for the
same reason in reverse. Without the network layer (control-plane run), 6 of the 8 identity fixes
look effective, so an operator using an identity-only twin would ship fixes that do not work. Two
fixes fail even there: the "read-only exec" downgrade (S06-R1, the finding of @sec-exec) and S14-R1,
where a parallel direct grant keeps the target reachable.

== Generalization to random configurations <sec-gen>

#figure(image("figures/fig-generalization.svg", width: 88%),
  caption: [Edge-level F1 on the hand-written corpus and on 20 random configurations (14,308 measured
  edges).]) <fig-generalization>

#figure(table(columns: (auto, auto, auto, auto, auto, auto),
  [Model], [Precision], [Recall], [F1], [Blast-radius Jaccard], [Exact sensitive blast radius],
  [v1], [0.78], [0.20], [0.32], [0.17], [4 / 20],
  [v2], [0.98], [0.32], [0.48], [0.25], [8 / 20],
  [v3], [0.99], [0.93], [0.96], [0.95], [20 / 20],
), caption: [Random configurations: 20 seeds, 14,308 candidate edges, 1,424 of them observed working
(864 network, 457 Kubernetes, 103 cloud).]) <tab-gen>

The random configurations are a much larger and harder test than the corpus: 14,308 measured
candidate edges instead of 443, and 1,424 attack steps that really work instead of 125. Three
results stand out.

+ *The ranking of the models is the same, and the gap is wider.* v1 and v2 lose even more recall
  than on the corpus (0.20 and 0.32), because random clusters have many more pods and therefore many
  more network paths: 864 of the 1,424 working steps are pod-to-pod connections, which only v3 sees.
  v3 keeps precision 0.99 and recall 0.93, and names the exact sensitive data at risk in all 20
  configurations.
+ *v3 makes no new kind of error.* Its 105 misses are all the same behaviour found in S06 (`get` on
  `pods/exec` allows exec), produced here by a random wildcard Role `resources: ["*"], verbs:
  ["get"]` that grants `get` on every subresource. Its 10 false positives are all the same lab gap of
  the self-test (a trust policy that names the caller without an identity grant): AWS allows these
  steps, the sandbox refuses them. In other words, every v3 error on configurations we did not
  design traces back to one of two causes we had already identified on the configurations we did.
+ *Random but realistic rules create many hidden paths.* Each configuration combines only a few
  ordinary building blocks, yet the 20 small clusters contain on average 71 working attack steps
  each, most of them indirect. This is what human error looks like at scale: no single rule is
  outrageous, but their combinations are.

*Why this matters for detection.* Because the accuracy holds on configurations nobody tuned the
model for, the twin can be used where scenarios do not exist: on any new configuration, for
example in a pull request before it is deployed, to list the paths a reviewer would not see by
reading the change. Compared with a rule that flags objects one by one, it answers the question a
reviewer needs answered ("does this change make the backups reachable from the internet-facing
pod?") and shows the path as evidence. Whether this still holds on real, much larger clusters is
discussed in @sec-limits.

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

Prediction stays cheap: v3 needs 11 s for 400 workloads. The candidate space, however, grows
quadratically with the number of identities (every ServiceAccount pair is a potential pivot), so
exhaustive validation becomes impractical beyond about 100 workloads: ground truth at scale must
be _sampled_. In the lab itself, one scenario takes on average 1.3 s to deploy, 0.5 s to collect,
under 0.01 s to predict and 0.8 s to probe.

// ------------------------------------------------------------------ 7
= Discussion

== Answer to the research question

*Yes, within the attack surface we modelled.* A graph generated automatically from live
configuration predicted the attack steps that really worked with precision 1.00 and recall 0.98,
and named exactly the sensitive data at risk in all 15 hand-written scenarios and all 20 random
ones. But this is true only of v3. The interesting part of the answer is _where_ the accuracy
breaks down, and the three models make it visible:

+ *Permission semantics.* A model that reads permissions word for word (v1) is wrong on a large
  share of the steps: it ignores rule restrictions such as `resourceNames`, group grants, token
  settings, trust policies and Deny statements, and it has no notion of exec, pod creation, token
  minting or impersonation. Fixing this (v2) removes every false alarm.
+ *The network.* A model that knows permissions perfectly but not the network (v2) still misses
  more than a third of the real attack steps (recall 0.62), and on random clusters more than two
  thirds. These missing steps are not minor: they are what makes the "least-privilege"
  configuration S02 unsafe.
+ *Undocumented platform behaviour.* After both fixes, the only remaining misses come from a
  behaviour that the model, a CIS-style scanner and much of the documentation all get wrong: `get`
  on `pods/exec` is enough to execute commands (@sec-exec).

A fourth limit is not in the model but in the lab: three AWS features that the sandbox does not
reproduce (@sec-limits).

== The sub-questions

+ *Semantics versus graph search.* Semantics dominates. All three models use the same
  breadth-first search; only what they know about permissions and the network differs. F1 rises
  from 0.57 to 0.76 through semantics alone, and to 0.99 with the network. The search itself was
  never the source of an error.
+ *The network layer.* Adding NetworkPolicy reachability changes the blast radius substantially:
  recall goes from 0.62 to 0.98, and the number of scenarios with an exactly correct sensitive
  blast radius from 11 to 15. Identity modelling alone is not sufficient.
+ *Paths versus isolated findings.* Path prediction is better on both noise and coverage. With all
  rules, the scanner flags every scenario (including the one without a real path) and buries the
  signal in 59 findings, 31 of them the same token warning. With severe rules only, it misses 6 of
  the 14 dangerous scenarios, for example the role chain of S13 where each policy looks reasonable.
  v3 flags exactly the 14 dangerous scenarios and gives the path for each.
+ *Response.* The twin predicted the effect of all 11 fixes from the fixed configuration before
  deployment. This is what makes it useful for response: it exposed, before shipping, the 7 fixes
  that an attacker could route around.
+ *Generalization and scale.* Accuracy holds on random configurations with no new kind of error.
  Prediction stays fast (11 s for 400 workloads), but exhaustive validation does not scale.

== What the remediation results teach

The remediation experiment shows why a fix must be checked against the whole graph, not only
against the finding that motivated it. Removing one edge, the one a scanner or an analyst points
at, often leaves a parallel path, and the attacker does not need to be clever to find it: in most
of our cases, the surviving path is a single network hop to a workload that _legitimately_ holds
the access. Two patterns emerge:

- Fixes that remove the *privilege at its source* worked: removing pod creation from the web tier
  (S07-R1), giving the API tier a least-privilege cloud role (S10-R2), removing cloud keys from the
  cluster (S15-R1).
- Fixes that remove *one route* to a privilege failed whenever another route existed: identity
  fixes on a flat network, and network segmentation that kept the business flow open.

An identity-only twin would have been actively misleading here: without the network layer, 6 of
the 8 identity fixes look effective, so an operator would ship them believing the problem solved.

// ------------------------------------------------------------------ 8
= Limitations <sec-limits>

The results above are strong, but they hold for a lab that we built and for an attack surface that
we chose. This section lists what the lab does not contain, what the ground truth cannot judge,
and what would be needed to use the twin on a real deployment.

== What our environment does not simulate

*On the Kubernetes side:*
- *Node-level attacks.* Container escapes, privileged pods, `hostPath` mounts, the kubelet API and
  node credentials are outside the model. On a real cluster, a privileged pod is often the shortest
  path to everything.
- *Vulnerabilities.* We assume that a reachable network service can be exploited (ATT&CK T1210)
  and do not model CVEs. This over-estimates network edges where services are not vulnerable; a
  vulnerability layer in the style of MulVAL @ou2006mulval would refine it.
- *Admission control and policy engines.* Only Kubernetes' default admission runs. Pod Security
  Admission, OPA Gatekeeper or Kyverno could block pod creation edges that we count as working.
- *Real applications and size.* Workloads are `busybox` containers, scenarios have one to four
  workloads, and there are no Ingresses, service meshes, operators or custom resources. We did not
  test aggregated ClusterRoles or CNI plugins other than kind's (for example Calico or Cilium
  policies at layer 7).
- *Exec is observed at the authorization layer.* The oracle confirms that the API server accepts
  the exec request; it does not run a command over the WebSocket.

*On the cloud side:*
- *A sandbox, not AWS.* moto implements identity and trust policies but, as the self-test shows,
  not condition keys, bucket policies or the same-account trust rule. Our ground truth therefore
  cannot judge any model on these features, and they are common in real accounts (conditions on
  MFA, source network or tags; bucket policies on shared data).
- *Services and boundaries.* Only IAM, STS and S3 are simulated. Service control policies,
  permission boundaries, session policies, KMS key policies, cross-account access, Secrets Manager,
  Lambda and EC2 are not.
- *Workload identity is given, not attacked.* The mapping of a ServiceAccount to a cloud role
  (IRSA) is a structural edge provided by the lab; we do not reproduce the EKS token exchange
  (`AssumeRoleWithWebIdentity`), EKS Pod Identity, or the node's instance role reachable through the
  metadata service, which is a frequent real-world path from any pod into the cloud.
- *One direction only.* We follow paths from Kubernetes into the cloud, not from cloud identities
  back into the cluster (for example an IAM role mapped to cluster-admin through EKS access entries).

== The oracle-fidelity failures

The three failed self-test checks (Appendix B) are limitations of the ground truth, not errors of
the model, but they matter in different ways:

+ *Conditions ignored (sandbox more permissive than AWS).* If a scenario used conditions, the lab
  would report some steps as working that AWS would refuse. v2 also treats conditions
  over-approximately (a conditional Allow is assumed to apply), so on such policies the twin would
  likely over-predict, and our lab could not catch it.
+ *Bucket policies ignored (sandbox stricter).* Access granted only by a bucket policy would be
  reported as impossible. We do not model bucket policies in v2 either, so a real account with such
  grants would show misses that our experiment cannot measure.
+ *Same-account trust (sandbox stricter).* This case appears in the random configurations and is
  responsible for all 10 false positives of v3 there. It is labelled `oracle-fidelity-gap`, and we
  count it against the model anyway, so the reported precision is, if anything, slightly
  pessimistic.

We kept these checks in every run instead of removing them because they state exactly where the
ground truth stops being trustworthy. The only way to remove the limitation is to repeat the cloud
part on a real AWS account.

== Would this work on a real Kubernetes deployment?

*Prediction: yes, with caveats.* The collector uses only read APIs (RBAC objects, pods,
NetworkPolicies, Secret metadata, IAM and S3 configuration), never Secret values, and prediction is
fast. It could run against a production cluster with a read-only account, or on manifests in CI
before deployment, which is how the remediation experiment already uses it. The caveats are the
attack surface listed above: a real cluster has node-level paths, admission policies, conditional
IAM policies and workload-identity mechanisms that the twin does not model, so it would miss real
paths there.

*Validation: not as we did it.* The oracle _attacks_: it reads Secrets, creates pods (in dry-run),
assumes roles and opens connections with stolen credentials. That is acceptable in a lab and
unacceptable on production. In a real deployment, validation would run on a staging copy of the
configuration, or on a sample of edges with harmless probes (for example the Kubernetes
`SelfSubjectAccessReview` API, which asks "may I?" without doing it).

*Scale and human error.* Real clusters have thousands of workloads, ServiceAccounts and bindings,
changed every day by many people. Two effects follow from our scale experiment:

- The candidate universe grows quadratically (1.2 million candidate edges at 400 workloads), so
  exhaustive validation, which takes about 14 hours at that size, is impossible at thousands of
  workloads. Ground truth at scale must be sampled, and the precision and recall we report would
  then come with confidence intervals rather than exact counts.
- Prediction is still cheap (seconds), but its value depends on the completeness of the model.
  Every unusual construct that someone adds by hand (an aggregated role, a custom admission
  webhook, a conditional policy) is a place where the twin may be silently wrong. The random
  configurations show the opposite risk too: ordinary mistakes combine into many paths, so the
  output on a large cluster may be hundreds of paths, which needs ranking to be actionable.

*Relation to existing tools.* Mature tools already compute attack paths at production scale:
KubeHound @kubehound for Kubernetes, PMapper @pmapper and Cartography @cartography for AWS,
BloodHound @bloodhound for identity systems. They cover more resource types than our twin, but none
of them reports how often its paths are correct. Our contribution is therefore not a replacement
for them but a _method_: the candidate universe, the oracle and the metrics could be applied to
their output in the same way, and the `get pods/exec` finding is a concrete error that such tools
can check for.

== Author bias

The same three people wrote the scenarios, model v2 and the oracle. The random configurations, and
the decision to leave the `get pods/exec` miss unpatched, reduce this bias, but a corpus written by
people who did not write the model would be a stronger test.

== Caldera: designed, not built

MITRE Caldera @caldera, suggested by the instructor, is an automated adversary-emulation platform:
an agent placed on a machine runs "abilities" (small attack commands) chained into an adversary
profile. We designed its integration (`experimentation/CALDERA.md`) but did not build it, so that
the core experiment could be finished and measured first. The plan:

+ a `twin` Caldera plugin with one ability per capability of @tab-attack, tagged with the same
  ATT&CK techniques (for example `read_secret` runs `kubectl --token=… get secret`, `exec` starts a
  new Caldera agent inside the target pod, `assume` calls `aws sts assume-role`);
+ the twin exports each predicted path as a Caldera adversary profile and fact source;
+ the operation is run through Caldera's REST API from an agent in the compromised pod;
+ Caldera's operation report is imported back into the same metrics.

This would add what our oracle does not do: execute whole paths end to end as a real attacker would,
discover paths autonomously without being told them, and re-run an adapting adversary after each
fix. It would complement rather than replace the current oracle, which is the only one of the two
that tests _every_ candidate step and can therefore measure missed attacks.

// ------------------------------------------------------------------ 9
= Future work

- Repeat the cloud experiment on a real AWS account for conditions, bucket policies and
  same-account trust, and extend v2 to evaluate them.
- Add node-level paths (privileged pods, `hostPath`, the node's instance role) and a vulnerability
  layer for network edges.
- Build the Caldera integration described above.
- Replace exhaustive validation by sampling with confidence intervals, so that the method can be
  applied to clusters of realistic size.
- Rank paths (by length, by required privileges) so that large outputs stay actionable.
- Enforce validated controls with OPA Gatekeeper, closing the loop from prediction to prevention.
- Ask people outside the group to write a held-out scenario corpus.

// ------------------------------------------------------------------ 10
= Conclusion

We set out to measure, not just draw, a cloud security digital twin. Generated automatically from
live configuration and checked against every executable attack step in a Kubernetes and AWS lab,
the twin predicted attack paths and the data at risk almost perfectly once it modelled permission
semantics and the network together, and each of its remaining errors traces to a specific,
explainable cause. The same twin predicted, before deployment, which of eleven fixes would actually
work, and exposed seven that an attacker could route around. The main lesson for defenders is that
blast radius is a property of the whole graph (identities, permissions _and_ network) and that a
model of it is only as trustworthy as the evidence it has been checked against. The main lesson for
the method is that the lab must be checked too: our own sandbox disagreed with AWS on three points,
and saying so is part of the result.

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

Each row is one request sent to the sandbox before every run; "AWS" is the answer documented by
AWS and "Sandbox" the answer observed. The three rows in italics disagree: the sandbox ignores
condition keys (more permissive than AWS), ignores bucket policies, and requires an identity grant
for same-account trust (both stricter than AWS). No hand-written scenario uses these features; how
they affect the random configurations, and why they are a limitation, is explained in
@sec-limits.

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
