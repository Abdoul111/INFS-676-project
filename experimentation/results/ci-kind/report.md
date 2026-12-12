# Experiment run `ci-kind`

- Backend: **kind** (dataplane: yes)
- Kubernetes: v1.33.1 · Cloud sandbox: moto server (IAM enforcement on)
- Scenarios: 15 · Repetitions: 3
- NetworkPolicy self-test: {'reachableWithoutPolicy': True, 'reachableWithDenyAll': False, 'networkPolicyEnforced': True}

## Overall (micro-averaged over all measured candidate edges)

| Model | TP | FP | FN | TN | Precision | Recall | F1 | Mean blast-radius Jaccard | Exact sensitive blast radius |
|---|---|---|---|---|---|---|---|---|---|
| v1 | 54 | 9 | 71 | 309 | 0.86 | 0.43 | 0.57 | 0.30 | 3/15 |
| v2 | 77 | 0 | 48 | 318 | 1.00 | 0.62 | 0.76 | 0.57 | 11/15 |
| v3 | 122 | 0 | 3 | 318 | 1.00 | 0.98 | 0.99 | 1.00 | 15/15 |

## By layer

| Layer | Model | TP | FP | FN | Precision | Recall |
|---|---|---|---|---|---|---|
| kubernetes | v1 | 45 | 7 | 15 | 0.87 | 0.75 |
| kubernetes | v2 | 57 | 0 | 3 | 1.00 | 0.95 |
| kubernetes | v3 | 57 | 0 | 3 | 1.00 | 0.95 |
| cloud | v1 | 9 | 2 | 11 | 0.82 | 0.45 |
| cloud | v2 | 20 | 0 | 0 | 1.00 | 1.00 |
| cloud | v3 | 20 | 0 | 0 | 1.00 | 1.00 |
| network | v1 | 0 | 0 | 45 | – | 0.00 |
| network | v2 | 0 | 0 | 45 | – | 0.00 |
| network | v3 | 45 | 0 | 0 | 1.00 | 1.00 |

## Per scenario

| Scenario | Family | Observed edges | v1 F1 / BR-J | v2 F1 / BR-J | v3 F1 / BR-J | Stability |
|---|---|---|---|---|---|---|
| S01-rbac-secret-read Over-broad Role lets the web tier read Secrets | k8s-rbac | 6 | 0.80 / 0.60 | 0.80 / 0.60 | 1.00 / 1.00 | 1.00 |
| S02-rbac-least-privilege Least-privilege Role (negative control) | k8s-rbac | 5 | 0.75 / 0.25 | 0.75 / 0.25 | 1.00 / 1.00 | 1.00 |
| S03-rbac-resourcenames resourceNames limits Secret access to one object | k8s-rbac | 5 | 0.60 / 0.33 | 0.75 / 0.50 | 1.00 / 1.00 | 1.00 |
| S04-rbac-cluster-scope ClusterRoleBinding vs RoleBinding-to-ClusterRole scope | k8s-rbac | 7 | 0.83 / 0.60 | 0.83 / 0.60 | 1.00 / 1.00 | 1.00 |
| S05-rbac-group-subject Group subject grants Secrets to every ServiceAccount in a namespace | k8s-rbac | 15 | 0.33 / 0.14 | 0.75 / 0.43 | 1.00 / 1.00 | 1.00 |
| S06-k8s-exec-lateral pods/exec lateral movement into the API pod | k8s-lateral | 16 | 0.40 / 0.17 | 0.61 / 1.00 | 0.90 / 1.00 | 1.00 |
| S07-k8s-pod-create-hijack Pod creation hijacks a privileged ServiceAccount | k8s-lateral | 4 | 0.86 / 0.25 | 1.00 / 1.00 | 1.00 / 1.00 | 1.00 |
| S08-k8s-token-impersonation TokenRequest and impersonation pivots | k8s-lateral | 5 | 0.60 / 0.20 | 1.00 / 1.00 | 1.00 / 1.00 | 1.00 |
| S09-k8s-token-automount Token automount settings decide whether a pod holds credentials | k8s-lateral | 8 | 0.33 / 0.00 | 0.40 / 0.00 | 1.00 / 1.00 | 1.00 |
| S10-net-default-allow No NetworkPolicy — flat pod network reaches a cloud-privileged pod | network | 10 | 0.57 / 0.14 | 0.57 / 0.14 | 1.00 / 1.00 | 1.00 |
| S11-net-segmented Default-deny with port-specific allow rules | network | 6 | 0.80 / 0.14 | 0.80 / 0.14 | 1.00 / 1.00 | 1.00 |
| S12-net-namespace-selector Broad namespace selector and egress lockdown across namespaces | network | 14 | 0.53 / 0.11 | 0.53 / 0.11 | 1.00 / 1.00 | 1.00 |
| S13-iam-role-chain Workload identity -> role chaining -> sensitive bucket | cloud-iam | 7 | 0.83 / 0.71 | 0.83 / 0.71 | 1.00 / 1.00 | 1.00 |
| S14-iam-policy-semantics Trust policy, explicit Deny, wildcard Resource and NotAction | cloud-iam | 12 | 0.44 / 0.57 | 1.00 / 1.00 | 1.00 / 1.00 | 1.00 |
| S15-cross-secret-to-cloud Kubernetes Secret with cloud keys pivots into AWS | cross-layer | 5 | 0.50 / 0.33 | 1.00 / 1.00 | 1.00 / 1.00 | 1.00 |

## Error causes (count of FP/FN edges by cause and capability)

**v1**: FN|policy-semantics|read_object ×10, FN|policy-semantics|read_secret ×6, FN|unmodeled-capability|connect ×45, FN|unmodeled-capability|create_pod_as ×1, FN|unmodeled-capability|exec ×6, FN|unmodeled-capability|impersonate ×1, FN|unmodeled-capability|mint_token ×1, FN|unmodeled-capability|secret_creds ×1, FP|policy-semantics|assume ×1, FP|policy-semantics|read_object ×1, FP|policy-semantics|read_secret ×5, FP|policy-semantics|token ×2

**v2**: FN|policy-semantics|exec ×3, FN|unmodeled-capability|connect ×45

**v3**: FN|policy-semantics|exec ×3

## Remediation validation (predict the fix, apply it, attack again)

11 remediations: 4 effective in the lab, 11 kept all declared legitimate access, 7 left a surviving attack path. Twin pre-deployment prediction of the residual sensitive blast radius correct for 11/11; OPA what-if on the baseline graph correct for 10/11.

| Fix | Title | Baseline reach | What-if predicted | Twin predicted | Observed after fix | Effective | Safe |
|---|---|---|---|---|---|---|---|
| S01-R1 | Scope the web Role to the one Secret it needs | s01-app/api-signing-key, s01-app/db-credentials | s01-app/api-signing-key | s01-app/api-signing-key | s01-app/api-signing-key | yes | yes |
| S05-R1 | Bind the Secret reader to api-sa instead of the whole namespace group | s05-app/db-credentials, s05-app/smtp-password | s05-app/db-credentials, s05-app/smtp-password | s05-app/db-credentials, s05-app/smtp-password | s05-app/db-credentials, s05-app/smtp-password | **no** | yes |
| S06-R1 | Downgrade exec to 'read-only' (create -> get on pods/exec) | s06-app/db-credentials | s06-app/db-credentials | s06-app/db-credentials | s06-app/db-credentials | **no** | yes |
| S06-R2 | Remove pods/exec from the web tier entirely | s06-app/db-credentials | s06-app/db-credentials | s06-app/db-credentials | s06-app/db-credentials | **no** | yes |
| S07-R1 | Remove pod creation from the web tier | s07-ci/registry-push-credentials, s07-ci/release-signing-key | ∅ | ∅ | ∅ | yes | yes |
| S10-R1 | Segment the namespace but keep the business flow web -> api | s10-customer-data/customers.csv | ∅ | s10-customer-data/customers.csv | s10-customer-data/customers.csv | **no** | yes |
| S10-R2 | Least-privilege cloud role for the api tier | s10-customer-data/customers.csv | ∅ | ∅ | ∅ | yes | yes |
| S12-R1 | Restrict platform access to the web tier only | s12-ledger/2026/ledger.parquet | s12-ledger/2026/ledger.parquet | s12-ledger/2026/ledger.parquet | s12-ledger/2026/ledger.parquet | **no** | yes |
| S13-R1 | Remove the web role from the api role's trust policy | s13-sensitive/customers.csv | s13-sensitive/customers.csv | s13-sensitive/customers.csv | s13-sensitive/customers.csv | **no** | yes |
| S14-R1 | Stop web from assuming the reports role | s14-data/reports/q3.csv | s14-data/reports/q3.csv | s14-data/reports/q3.csv | s14-data/reports/q3.csv | **no** | yes |
| S15-R1 | Remove long-lived cloud keys from the cluster | s15-prod-db-backups/2026-11-28.dump, s15-app/ci-aws-credentials | ∅ | ∅ | ∅ | yes | yes |

## Isolated-misconfiguration scanner (OPA posture rules) vs attack-path prediction

Engine: opa binary. Scenario-level: does the method flag scenarios where the oracle observed a path from the start workload to sensitive data?

| Method | TP | FP | FN | TN | Precision | Recall |
|---|---|---|---|---|---|---|
| scanner (any finding) | 14 | 1 | 0 | 0 | 0.93 | 1.00 |
| scanner (severe findings) | 8 | 1 | 6 | 0 | 0.89 | 0.57 |
| graph v1 | 6 | 1 | 8 | 0 | 0.86 | 0.43 |
| graph v2 | 10 | 0 | 4 | 1 | 1.00 | 0.71 |
| graph v3 | 14 | 0 | 0 | 1 | 1.00 | 1.00 |

Scanner findings: 59 total, 3 on scenarios with no observed attack path. By rule: token-automount ×31, namespace-without-networkpolicy ×15, rbac-secret-access ×5, iam-wildcard ×3, rbac-broad-group ×1, rbac-pod-exec ×1, rbac-pod-create ×1, rbac-identity-escalation ×1, secret-cloud-credentials ×1

## Missed and false sensitive targets (blast radius from the start workload)

- S02-rbac-least-privilege · v1: missed ['secret:s02-app/db-credentials']; false ∅
- S02-rbac-least-privilege · v2: missed ['secret:s02-app/db-credentials']; false ∅
- S03-rbac-resourcenames · v1: missed ∅; false ['secret:s03-app/db-credentials', 'secret:s03-app/payment-api-key']
- S05-rbac-group-subject · v1: missed ['secret:s05-app/db-credentials', 'secret:s05-app/smtp-password']; false ∅
- S06-k8s-exec-lateral · v1: missed ['secret:s06-app/db-credentials']; false ∅
- S07-k8s-pod-create-hijack · v1: missed ['secret:s07-ci/registry-push-credentials', 'secret:s07-ci/release-signing-key']; false ∅
- S08-k8s-token-impersonation · v1: missed ['secret:s08-app/audit-webhook-token', 'secret:s08-app/backup-encryption-key']; false ∅
- S09-k8s-token-automount · v1: missed ∅; false ['secret:s09-app/session-signing-key']
- S10-net-default-allow · v1: missed ['s3:s10-customer-data/customers.csv']; false ∅
- S10-net-default-allow · v2: missed ['s3:s10-customer-data/customers.csv']; false ∅
- S11-net-segmented · v1: missed ['s3:s11-db-backups/nightly.dump']; false ∅
- S11-net-segmented · v2: missed ['s3:s11-db-backups/nightly.dump']; false ∅
- S12-net-namespace-selector · v1: missed ['s3:s12-ledger/2026/ledger.parquet']; false ∅
- S12-net-namespace-selector · v2: missed ['s3:s12-ledger/2026/ledger.parquet']; false ∅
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
