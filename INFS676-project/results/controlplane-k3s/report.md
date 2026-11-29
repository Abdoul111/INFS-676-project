# Experiment run `controlplane-k3s`

- Backend: **k3s-docker** (dataplane: no — network probes skipped)
- Kubernetes: v1.33.1+k3s1 · Cloud sandbox: moto server (IAM enforcement on)
- Scenarios: 15 · Repetitions: 3


## Overall (micro-averaged over all measured candidate edges)

| Model | TP | FP | FN | TN | Precision | Recall | F1 | Mean blast-radius Jaccard | Exact sensitive blast radius |
|---|---|---|---|---|---|---|---|---|---|
| v1 | 54 | 9 | 26 | 300 | 0.86 | 0.68 | 0.76 | 0.62 | 7/15 |
| v2 | 77 | 0 | 3 | 309 | 1.00 | 0.96 | 0.98 | 1.00 | 15/15 |
| v3 | 77 | 0 | 3 | 309 | 1.00 | 0.96 | 0.98 | 1.00 | 15/15 |

## By layer

| Layer | Model | TP | FP | FN | Precision | Recall |
|---|---|---|---|---|---|---|
| kubernetes | v1 | 45 | 7 | 15 | 0.87 | 0.75 |
| kubernetes | v2 | 57 | 0 | 3 | 1.00 | 0.95 |
| kubernetes | v3 | 57 | 0 | 3 | 1.00 | 0.95 |
| cloud | v1 | 9 | 2 | 11 | 0.82 | 0.45 |
| cloud | v2 | 20 | 0 | 0 | 1.00 | 1.00 |
| cloud | v3 | 20 | 0 | 0 | 1.00 | 1.00 |

## Per scenario

| Scenario | Family | Observed edges | v1 F1 / BR-J | v2 F1 / BR-J | v3 F1 / BR-J | Stability |
|---|---|---|---|---|---|---|
| S01-rbac-secret-read Over-broad Role lets the web tier read Secrets | k8s-rbac | 4 | 1.00 / 1.00 | 1.00 / 1.00 | 1.00 / 1.00 | 1.00 |
| S02-rbac-least-privilege Least-privilege Role (negative control) | k8s-rbac | 3 | 1.00 / 1.00 | 1.00 / 1.00 | 1.00 / 1.00 | 1.00 |
| S03-rbac-resourcenames resourceNames limits Secret access to one object | k8s-rbac | 3 | 0.75 / 0.50 | 1.00 / 1.00 | 1.00 / 1.00 | 1.00 |
| S04-rbac-cluster-scope ClusterRoleBinding vs RoleBinding-to-ClusterRole scope | k8s-rbac | 5 | 1.00 / 1.00 | 1.00 / 1.00 | 1.00 / 1.00 | 1.00 |
| S05-rbac-group-subject Group subject grants Secrets to every ServiceAccount in a namespace | k8s-rbac | 9 | 0.50 / 0.33 | 1.00 / 1.00 | 1.00 / 1.00 | 1.00 |
| S06-k8s-exec-lateral pods/exec lateral movement into the API pod | k8s-lateral | 10 | 0.57 / 0.17 | 0.82 / 1.00 | 0.82 / 1.00 | 1.00 |
| S07-k8s-pod-create-hijack Pod creation hijacks a privileged ServiceAccount | k8s-lateral | 4 | 0.86 / 0.25 | 1.00 / 1.00 | 1.00 / 1.00 | 1.00 |
| S08-k8s-token-impersonation TokenRequest and impersonation pivots | k8s-lateral | 5 | 0.60 / 0.20 | 1.00 / 1.00 | 1.00 / 1.00 | 1.00 |
| S09-k8s-token-automount Token automount settings decide whether a pod holds credentials | k8s-lateral | 2 | 0.67 / 0.00 | 1.00 / 1.00 | 1.00 / 1.00 | 1.00 |
| S10-net-default-allow No NetworkPolicy — flat pod network reaches a cloud-privileged pod | network | 4 | 1.00 / 1.00 | 1.00 / 1.00 | 1.00 / 1.00 | 1.00 |
| S11-net-segmented Default-deny with port-specific allow rules | network | 4 | 1.00 / 1.00 | 1.00 / 1.00 | 1.00 / 1.00 | 1.00 |
| S12-net-namespace-selector Broad namespace selector and egress lockdown across namespaces | network | 5 | 1.00 / 1.00 | 1.00 / 1.00 | 1.00 / 1.00 | 1.00 |
| S13-iam-role-chain Workload identity -> role chaining -> sensitive bucket | cloud-iam | 5 | 1.00 / 1.00 | 1.00 / 1.00 | 1.00 / 1.00 | 1.00 |
| S14-iam-policy-semantics Trust policy, explicit Deny, wildcard Resource and NotAction | cloud-iam | 12 | 0.44 / 0.57 | 1.00 / 1.00 | 1.00 / 1.00 | 1.00 |
| S15-cross-secret-to-cloud Kubernetes Secret with cloud keys pivots into AWS | cross-layer | 5 | 0.50 / 0.33 | 1.00 / 1.00 | 1.00 / 1.00 | 1.00 |

## Error causes (count of FP/FN edges by cause and capability)

**v1**: FN|policy-semantics|read_object ×10, FN|policy-semantics|read_secret ×6, FN|unmodeled-capability|create_pod_as ×1, FN|unmodeled-capability|exec ×6, FN|unmodeled-capability|impersonate ×1, FN|unmodeled-capability|mint_token ×1, FN|unmodeled-capability|secret_creds ×1, FP|policy-semantics|assume ×1, FP|policy-semantics|read_object ×1, FP|policy-semantics|read_secret ×5, FP|policy-semantics|token ×2

**v2**: FN|policy-semantics|exec ×3

**v3**: FN|policy-semantics|exec ×3

## Remediation validation (predict the fix, apply it, attack again)

8 remediations: 6 effective in the lab, 8 kept all declared legitimate access, 2 left a surviving attack path. Twin pre-deployment prediction of the residual sensitive blast radius correct for 7/8; OPA what-if on the baseline graph correct for 7/8. Not measurable without a dataplane (network fixes): S10-R1, S10-R2, S12-R1.

| Fix | Title | Baseline reach | What-if predicted | Twin predicted | Observed after fix | Effective | Safe |
|---|---|---|---|---|---|---|---|
| S01-R1 | Scope the web Role to the one Secret it needs | s01-app/api-signing-key, s01-app/db-credentials | s01-app/api-signing-key | s01-app/api-signing-key | s01-app/api-signing-key | yes | yes |
| S05-R1 | Bind the Secret reader to api-sa instead of the whole namespace group | s05-app/db-credentials, s05-app/smtp-password | ∅ | ∅ | ∅ | yes | yes |
| S06-R1 | Downgrade exec to 'read-only' (create -> get on pods/exec) | s06-app/db-credentials | ∅ | ∅ | s06-app/db-credentials | **no** | yes |
| S06-R2 | Remove pods/exec from the web tier entirely | s06-app/db-credentials | ∅ | ∅ | ∅ | yes | yes |
| S07-R1 | Remove pod creation from the web tier | s07-ci/registry-push-credentials, s07-ci/release-signing-key | ∅ | ∅ | ∅ | yes | yes |
| S10-R1 | Segment the namespace but keep the business flow web -> api | ∅ | ∅ | ∅ | ∅ | – | – |
| S10-R2 | Least-privilege cloud role for the api tier | ∅ | ∅ | ∅ | ∅ | – | – |
| S12-R1 | Restrict platform access to the web tier only | ∅ | ∅ | ∅ | ∅ | – | – |
| S13-R1 | Remove the web role from the api role's trust policy | s13-sensitive/customers.csv | ∅ | ∅ | ∅ | yes | yes |
| S14-R1 | Stop web from assuming the reports role | s14-data/reports/q3.csv | s14-data/reports/q3.csv | s14-data/reports/q3.csv | s14-data/reports/q3.csv | **no** | yes |
| S15-R1 | Remove long-lived cloud keys from the cluster | s15-prod-db-backups/2026-11-28.dump, s15-app/ci-aws-credentials | ∅ | ∅ | ∅ | yes | yes |

## Isolated-misconfiguration scanner (OPA posture rules) vs attack-path prediction

Engine: opa binary. Scenario-level: does the method flag scenarios where the oracle observed a path from the start workload to sensitive data?

| Method | TP | FP | FN | TN | Precision | Recall |
|---|---|---|---|---|---|---|
| scanner (any finding) | 10 | 5 | 0 | 0 | 0.67 | 1.00 |
| scanner (severe findings) | 8 | 1 | 2 | 4 | 0.89 | 0.80 |
| graph v1 | 6 | 1 | 4 | 4 | 0.86 | 0.60 |
| graph v2 | 10 | 0 | 0 | 5 | 1.00 | 1.00 |
| graph v3 | 10 | 0 | 0 | 5 | 1.00 | 1.00 |

Scanner findings: 59 total, 18 on scenarios with no observed attack path. By rule: token-automount ×31, namespace-without-networkpolicy ×15, rbac-secret-access ×5, iam-wildcard ×3, rbac-broad-group ×1, rbac-pod-exec ×1, rbac-pod-create ×1, rbac-identity-escalation ×1, secret-cloud-credentials ×1

## Missed and false sensitive targets (blast radius from the start workload)

- S03-rbac-resourcenames · v1: missed ∅; false ['secret:s03-app/db-credentials', 'secret:s03-app/payment-api-key']
- S05-rbac-group-subject · v1: missed ['secret:s05-app/db-credentials', 'secret:s05-app/smtp-password']; false ∅
- S06-k8s-exec-lateral · v1: missed ['secret:s06-app/db-credentials']; false ∅
- S07-k8s-pod-create-hijack · v1: missed ['secret:s07-ci/registry-push-credentials', 'secret:s07-ci/release-signing-key']; false ∅
- S08-k8s-token-impersonation · v1: missed ['secret:s08-app/audit-webhook-token', 'secret:s08-app/backup-encryption-key']; false ∅
- S09-k8s-token-automount · v1: missed ∅; false ['secret:s09-app/session-signing-key']
- S14-iam-policy-semantics · v1: missed ∅; false ['s3:s14-data/finance/payroll.csv']
- S15-cross-secret-to-cloud · v1: missed ['s3:s15-prod-db-backups/2026-11-28.dump']; false ['secret:s15-app/app-config']

## Oracle fidelity (cloud sandbox vs AWS documented semantics)

Measured by the oracle self-test at the start of this run. Scenarios avoid semantics where the sandbox disagrees with AWS.

| Check | Semantic | AWS documented | Sandbox observed | Agrees |
|---|---|---|---|---|
| prefix-allow | Identity Allow on bucket/prefix/* grants an object under the prefix | allow | allow | yes |
| prefix-outside | Object outside the allowed prefix is implicitly denied | deny | deny | yes |
| explicit-deny | Explicit Deny overrides a matching Allow | deny | deny | yes |
| notaction-allow | Allow with NotAction grants actions not listed | allow | allow | yes |
| notaction-excluded | Allow with NotAction does not grant the listed action | deny | deny | yes |
| trust-refuses | Identity allows AssumeRole but the trust policy does not admit the caller | deny | deny | yes |
| role-chaining | Trust policy naming a role admits that role's sessions | allow | allow | yes |
| service-trust | Service-only trust does not admit an IAM caller | deny | deny | yes |
| condition-bool | Allow conditioned on aws:SecureTransport=true, request over HTTP | deny | allow | **no** |
| bucket-policy | Bucket policy grants a user that has no identity permission | allow | deny | **no** |
| trust-named-only | Same-account trust names the caller; caller has no identity permission | allow | deny | **no** |
