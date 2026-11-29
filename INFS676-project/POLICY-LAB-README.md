# OPA Policy Lab: Class Demo Guide

This guide is for presenting the Cloud Security Digital Twin's Policy Lab in
class. It explains the scenario first, then the modeled policy response, what
to compare, and how to run each demonstration. The lab is designed to make
different security controls visibly different in the same graph.

> **Scope:** These are OPA-backed what-if evaluations over local graph
> fixtures. They do not enforce policy in a live Kubernetes cluster or AWS
> account, read Secret values, or perform an attack. Dashboard results are
> model predictions; observed validation is still **NOT RUN** until separately
> collected and recorded.

## What the graph represents

The graph is a compact view of identity and access relationships:

- A workload **runs as** a Kubernetes ServiceAccount.
- A ServiceAccount can inherit Kubernetes permissions through a RoleBinding.
- A ServiceAccount can map to an IAM role.
- IAM roles can assume other roles and access S3 buckets and objects.
- Kubernetes Secret nodes contain fixture metadata only; no Secret values are
  loaded.

For example, the cross-cloud path is modeled as:

```text
web-pod → web-sa → cloud-twin-web-role
        → cloud-twin-api-role → cloud-twin-sensitive
        → sensitive-object.txt
```

OPA evaluates the graph edges, not a live request. Allowed links stay in the
graph; links denied by the selected rule are shown as blocked. The Policy
section compares paths before and after the decision. **Show reachable**
highlights paths from the selected identity, and the Validation section shows
the graph's **After OPA** prediction when the selected validation case matches
the active environment.

## Set up the demo

### Requirements

- Windows PowerShell, Python, and the web dependencies in
  `web/requirements.txt`.
- Docker Desktop running. Docker is needed for the local OPA service.
- No Kubernetes cluster or AWS account is required for the fixture demos.

The current graph and all Kubernetes demo scenarios are local fixtures. The
dashboard does not need LocalStack to run those demonstrations. **Rebuild
snapshot** is a separate workflow that collects LocalStack state; do not use it
during the fixture walkthrough.

### Start the dashboard and OPA

From the project directory, install the web dependency once if it is not
already installed:

```powershell
pip install -r .\web\requirements.txt
```

Start the dashboard in one terminal:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\web\run-visualization.ps1
```

Open [http://127.0.0.1:5000](http://127.0.0.1:5000). In the Policy section,
choose **Start OPA** if OPA is not ready. Alternatively, start it from another
terminal at the project root:

```powershell
docker compose -f .\docker\docker-compose.opa.yml up -d
```

OPA listens on `127.0.0.1:8181`. The compose file starts only the OPA service
for this lab; it does not install Gatekeeper or change cluster resources. To
stop it after class:

```powershell
docker compose -f .\docker\docker-compose.opa.yml down
```

## How to operate the controls

1. Use **Active environment** to select a graph fixture. The matching
   Validation case follows automatically.
2. In **Choose a guardrail**, select the OPA policy profile. Each profile has a
   different matching condition and a short explanation.
3. Use the profile's suggested **Load ... case** button if the current graph
   does not contain an edge that the selected rule can affect.
4. Toggle the guardrail or change its approved-reader list where shown. The
   graph is reevaluated automatically; **Apply policy** can also rerun it.
5. Compare path counts, blocked links, the graph, and the **Before / after
   paths** panel. A blocked link is not the same as proof that an external
   system denied a request.
6. If needed, use **Show reachable** to highlight the remaining paths from the
   selected workload or identity. **Reset** clears the highlight.

Changing the environment resets the approved-reader selection to the demo's
default. In the approved-reader profile, `api-sa` is approved by default while
the fixture's `web-sa` Secret path is denied. Select `web-sa` in the allow-list
to demonstrate restoring that modeled path.

## The scenario environments

An **environment** selects the graph data; a **policy profile** selects the
rule applied to that data. They are independent controls. Pairing the same
environment with different profiles is how to show that controls solve
different problems.

| Environment | Baseline configuration | What to notice before policy |
|---|---|---|
| Current snapshot | Checked-in LocalStack/IAM/S3 graph combined with the current collected graph snapshot. | No modeled Kubernetes Secret-reader path is present. `web-pod` has a modeled role-chaining route to the sensitive S3 object and a separate public S3 route. |
| Environment A · Vulnerable | `web-sa` is bound to a namespaced Role with `get` and `list` on Secrets. | Positive control: one Secret path reaches `sensitive-config`. |
| Environment B · Restricted | `web-sa` can `get` ConfigMaps but has no Secret permission. | Negative control: no Secret path is predicted. |
| Environment C · Mixed | `web-sa` has `get` on Secrets, but not `list`. | Intentional problematic case: removing `list` does not stop reading Secret contents; one Secret path remains. |
| Environment D · Wildcard Secret access | A Role grants wildcard API groups, resources, and verbs to `web-sa`. | Three named Secret metadata records become reachable: `sensitive-config`, `database-credentials`, and `registry-auth`. |
| Environment E · Cross-namespace access | A RoleBinding in `shared-secrets` binds the `cloud-twin/web-sa` ServiceAccount to a Role that grants `get` on Secrets. | Two Secrets in `shared-secrets` are reachable. `local-only-config` in `cloud-twin` is not granted by this namespaced binding. |

## The six policy profiles

### 1. Approved Secret readers: identity allow-list

**Problem.** A ServiceAccount has a path to Kubernetes Secrets, but not every
workload identity should be allowed to read them.

**What the rule does.** The profile allows `can_read_secret` edges only when
their ServiceAccount is in the approved list. Unapproved edges are filtered
from the graph; approving an identity restores its modeled path.

**Class demo.**

1. Choose **Environment A · Vulnerable**.
2. Select **Approved Secret readers**.
3. Leave `web-sa` unapproved. The Secret path should change from **1 → 0**.
4. Approve `web-sa`. The path should return to **1 → 1**.
5. Optionally select **Environment B · Restricted**. There is no Secret path
   before the rule, so the rule has nothing to remove.

**Compare with other fixes.** An allow-list is an identity-based control. It
does not check whether a grant is wildcarded or cross-namespace, and it does
not restrict IAM or S3. Least-privilege RBAC role rules and namespace-scoped
bindings address different properties; use them in addition to identity
approval rather than treating one control as a replacement for the others.

### 2. Block wildcard RBAC: reject broad grants

**Problem.** A Role with wildcard verbs or resources can grant more access than
the workload needs. In the wildcard fixture, `web-sa` can reach three modeled
Secrets.

**What the rule does.** It blocks Secret-read edges whose Role contains `*` in
its verbs or resources. It does not reject a narrow `get` grant just because
the resource is sensitive.

**Class demo.**

1. Select **Block wildcard RBAC**. If the current environment has no wildcard
   grant, use **Load wildcard case**.
2. In **Environment D · Wildcard Secret access**, compare **3 → 0** Secret
   paths and the blocked links.
3. Turn the guardrail off and on to compare the original and filtered graph.
4. Select **Environment C · Mixed**. The rule should leave the one Secret path
   reachable because the remaining permission is narrow `get`, not a wildcard.

**Compare with other fixes.** The durable fix is to replace wildcard rules
with explicit verbs, API groups, and resources. A wildcard-specific guardrail
is a useful safety net, but it does not prove that a narrow permission is
necessary. The approved-reader profile blocks by identity instead, while the
namespace profile blocks by scope.

### 3. Enforce namespace boundary: contain Secret access

**Problem.** A RoleBinding in `shared-secrets` names `cloud-twin/web-sa` as a
subject. Kubernetes permits a ServiceAccount subject from another namespace;
the binding grants permissions in the RoleBinding's namespace.

**What the rule does.** It blocks only Secret edges marked cross-namespace.
Same-namespace Secret access is unaffected.

**Class demo.**

1. Select **Enforce namespace boundary**.
2. Use **Load cross-namespace case** if the current graph is not
   **Environment E · Cross-namespace access**.
3. Compare **2 → 0** Secret paths. The path details identify the identity and
   the `shared-secrets` targets.
4. Switch to **Environment A · Vulnerable**. The same-namespace Secret path
   should remain reachable under this profile.

**Compare with other fixes.** Keep namespaced Roles and RoleBindings scoped to
the namespace that owns the workload's data, and review cross-namespace
subjects explicitly. A cluster-wide deny-all or removing every Secret grant
would be broader and could break legitimate workloads. The demo rule is a
graph guardrail, not Kubernetes admission enforcement.

### 4. Stop IAM role chaining: break the escalation hop

**Problem.** The LocalStack snapshot models `web-pod` reaching its IAM role,
which can assume `cloud-twin-api-role`; that role has access to a sensitive S3
object.

**What the rule does.** It removes modeled `can_assume_role` edges. It
therefore cuts the modeled route to the API role and sensitive S3 while
preserving unrelated direct access, such as the public S3 route.

**Class demo.**

1. Select **Stop IAM role chaining** and **Current snapshot · LocalStack and
   Kubernetes**.
2. Compare the sensitive S3 paths: the checked-in graph currently predicts
   **4 → 0** from `web-pod`; the role-assumption link is blocked.
3. Confirm that public S3 routes remain and the Validation panel's **After
   OPA** prediction for the cross-cloud case becomes **Blocked**.

**Compare with other fixes.** Remove unnecessary `sts:AssumeRole` permission
from the source role and restrict the target role's trust policy to the
required principals and conditions. AWS IAM policies, trust policies, and
permissions boundaries are the enforcement mechanisms; this profile filters
the graph's modeled transition. The graph builder does not fully evaluate IAM
trust-policy conditions, so the original predicted path still requires
controlled validation.

### 5. Protect sensitive S3: add a data boundary

**Problem.** A role can reach a bucket marked sensitive, even though access to
a separate public bucket may be intended.

**What the rule does.** It blocks modeled `can_access` edges whose target is an
S3 bucket with `sensitive` in its name. It leaves access to the public bucket
untouched.

**Class demo.**

1. Select **Protect sensitive S3** on the current snapshot.
2. Compare the sensitive S3 paths: currently **4 → 0**.
3. Check the impact message and graph: four public S3 routes remain in this
   snapshot.
4. Compare with **Stop IAM role chaining**. One blocks the privilege hop;
   this profile blocks access to the sensitive destination. Both cut the
   current sensitive route but at different points.

**Compare with other fixes.** Use narrowly scoped IAM resource ARNs and
appropriate S3 bucket policies or explicit denies. Blocking a bucket based on
a name marker is only a clear teaching example; production policy should use
trusted resource identity and account/organization context, not naming
conventions alone.

### 6. Layer all guardrails: defense in depth

**Problem.** A workload may have more than one independent route or risk:
overbroad Kubernetes permissions, cross-namespace access, IAM role chaining,
and sensitive S3 access can coexist.

**What the rule does.** It combines the five previous controls. For example,
on the wildcard fixture it blocks three wildcard Secret edges, the modeled
role-assumption edge, and four sensitive-S3 access edges. The combined profile
is intentionally stricter than each individual profile.

**Class demo.**

1. Select **Layer all guardrails** and load the wildcard case.
2. Compare the blocked links and remaining graph against each single-profile
   run.
3. Toggle the guardrail off. The baseline graph returns; re-enable it to
   reapply the combined decision.

**Compare with other fixes.** Defense in depth is not a single replacement
control. It combines independent checks so that fixing one route does not
leave another type of route unexamined. In a real deployment, enforce each
control in its owning system and test for legitimate application behavior.

## Suggested 8-minute presentation

| Time | Demo | Teaching point |
|---:|---|---|
| 0:00–1:00 | Explain workload → identity → role → data in the graph. | The graph is an access-path model, not an observed attack. |
| 1:00–2:30 | Mixed environment + Block wildcard RBAC. | Removing `list` is insufficient; narrow `get` still reads a Secret, and wildcard denial correctly does not catch it. |
| 2:30–3:30 | Load wildcard case and apply Block wildcard RBAC. | The policy blocks the overbroad grant and reduces three Secret paths to zero. |
| 3:30–4:30 | Cross-namespace environment + namespace boundary. | A different rule blocks only the cross-namespace edges. |
| 4:30–6:00 | Snapshot + Stop IAM role chaining. | The blocked hop is IAM role assumption, not Kubernetes RBAC; the sensitive route disappears while public S3 remains. |
| 6:00–7:00 | Protect sensitive S3, then compare the blocked edge. | A data-boundary rule cuts the path at the destination instead. |
| 7:00–8:00 | Layer all guardrails and discuss validation status. | Multiple controls can be combined; model checks are not live observations. |

## How to validate and explain the result

The checked-in Python tests exercise each profile against the graph fixtures;
the Rego tests verify individual edge-level decisions. With OPA running, these
commands can be used from the project root:

```powershell
python -m unittest tests.test_policy_lab
docker exec cloud-twin-opa /opa test /policies -v
```

Use the dashboard's Before/after path counts and blocked links to validate the
**model behavior**. For a live empirical result, an authorized test environment
would need controlled actions and captured observations recorded separately
in `data/validation/observations.json`. Do not describe the fixture output as
an observed access denial; the Validation panel should continue to show
observations as **NOT RUN** and accuracy as **NOT SCORED** until such evidence
exists.

## Quick comparison of the profiles

| Profile | Edge condition | Best matching demo | What remains intentionally unaffected |
|---|---|---|---|
| Approved Secret readers | Unapproved `can_read_secret` | Vulnerable RBAC | Approved identities and all IAM/S3 edges |
| Block wildcard RBAC | `can_read_secret` with wildcard verb/resource | Wildcard RBAC | Narrow Secret grants, IAM, and S3 |
| Enforce namespace boundary | Cross-namespace `can_read_secret` | Cross-namespace RoleBinding | Same-namespace Secret grants and cloud edges |
| Stop IAM role chaining | `can_assume_role` | Current LocalStack snapshot | Direct workload permissions and public S3 |
| Protect sensitive S3 | `can_access` to a bucket marked sensitive | Current LocalStack snapshot | Public-bucket access and Kubernetes edges |
| Layer all guardrails | Union of the five conditions | Wildcard or cross-namespace fixture | Only edges matching at least one configured condition |

## Related implementation and data

- OPA policy: `policies/opa/graph.rego`
- OPA unit tests: `policies/opa/graph_test.rego`
- Dashboard policy profiles and evaluation API: `web/app.py`
- UI and graph synchronization: `web/static/app.js`
- Scenario expectations and limitations: `data/validation/scenario-catalog.json`
- Kubernetes fixtures: `data/scenarios/`
- Broader validation methodology: `VALIDATION-METHODOLOGY.md`
