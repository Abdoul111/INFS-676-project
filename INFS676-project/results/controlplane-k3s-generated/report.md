# Experiment run `controlplane-k3s-generated`

- Backend: **k3s-docker** (dataplane: no — network probes skipped)
- Kubernetes: v1.33.1+k3s1 · Cloud sandbox: moto server (IAM enforcement on)
- Scenarios: 20 · Repetitions: 1


## Overall (micro-averaged over all measured candidate edges)

| Model | TP | FP | FN | TN | Precision | Recall | F1 | Mean blast-radius Jaccard | Exact sensitive blast radius |
|---|---|---|---|---|---|---|---|---|---|
| v1 | 286 | 81 | 274 | 11435 | 0.78 | 0.51 | 0.62 | 0.61 | 14/20 |
| v2 | 455 | 10 | 105 | 11506 | 0.98 | 0.81 | 0.89 | 0.96 | 20/20 |
| v3 | 455 | 10 | 105 | 11506 | 0.98 | 0.81 | 0.89 | 0.96 | 20/20 |

## By layer

| Layer | Model | TP | FP | FN | Precision | Recall |
|---|---|---|---|---|---|---|
| kubernetes | v1 | 239 | 59 | 218 | 0.80 | 0.52 |
| kubernetes | v2 | 352 | 0 | 105 | 1.00 | 0.77 |
| kubernetes | v3 | 352 | 0 | 105 | 1.00 | 0.77 |
| cloud | v1 | 47 | 22 | 56 | 0.68 | 0.46 |
| cloud | v2 | 103 | 10 | 0 | 0.91 | 1.00 |
| cloud | v3 | 103 | 10 | 0 | 0.91 | 1.00 |

## Per scenario

| Scenario | Family | Observed edges | v1 F1 / BR-J | v2 F1 / BR-J | v3 F1 / BR-J | Stability |
|---|---|---|---|---|---|---|
| G001-generated Generated configuration (seed 1) | generated | 24 | 0.65 / 1.00 | 0.93 / 1.00 | 0.93 / 1.00 | 1.00 |
| G002-generated Generated configuration (seed 2) | generated | 29 | 0.63 / 1.00 | 0.88 / 1.00 | 0.88 / 1.00 | 1.00 |
| G003-generated Generated configuration (seed 3) | generated | 30 | 0.58 / 0.50 | 0.87 / 1.00 | 0.87 / 1.00 | 1.00 |
| G004-generated Generated configuration (seed 4) | generated | 36 | 0.44 / 0.00 | 0.72 / 1.00 | 0.72 / 1.00 | 1.00 |
| G005-generated Generated configuration (seed 5) | generated | 21 | 0.61 / 1.00 | 0.98 / 1.00 | 0.98 / 1.00 | 1.00 |
| G006-generated Generated configuration (seed 6) | generated | 26 | 0.81 / 1.00 | 0.87 / 1.00 | 0.87 / 1.00 | 1.00 |
| G007-generated Generated configuration (seed 7) | generated | 39 | 0.46 / 0.00 | 0.81 / 1.00 | 0.81 / 1.00 | 1.00 |
| G008-generated Generated configuration (seed 8) | generated | 27 | 0.50 / 0.00 | 0.88 / 1.00 | 0.88 / 1.00 | 1.00 |
| G009-generated Generated configuration (seed 9) | generated | 35 | 0.65 / 0.00 | 0.79 / 1.00 | 0.79 / 1.00 | 1.00 |
| G010-generated Generated configuration (seed 10) | generated | 28 | 0.73 / 1.00 | 0.98 / 1.00 | 0.98 / 1.00 | 1.00 |
| G011-generated Generated configuration (seed 11) | generated | 28 | 0.67 / 0.83 | 1.00 / 1.00 | 1.00 / 1.00 | 1.00 |
| G012-generated Generated configuration (seed 12) | generated | 34 | 0.74 / 0.36 | 0.89 / 0.64 | 0.89 / 0.64 | 1.00 |
| G013-generated Generated configuration (seed 13) | generated | 32 | 0.42 / 1.00 | 0.68 / 1.00 | 0.68 / 1.00 | 1.00 |
| G014-generated Generated configuration (seed 14) | generated | 31 | 0.41 / 1.00 | 1.00 / 1.00 | 1.00 / 1.00 | 1.00 |
| G015-generated Generated configuration (seed 15) | generated | 20 | 0.61 / 0.00 | 0.92 / 1.00 | 0.92 / 1.00 | 1.00 |
| G016-generated Generated configuration (seed 16) | generated | 19 | 0.69 / 0.00 | 0.89 / 1.00 | 0.89 / 1.00 | 1.00 |
| G017-generated Generated configuration (seed 17) | generated | 28 | 0.84 / 1.00 | 0.94 / 1.00 | 0.94 / 1.00 | 1.00 |
| G018-generated Generated configuration (seed 18) | generated | 16 | 0.65 / 1.00 | 0.90 / 1.00 | 0.90 / 1.00 | 1.00 |
| G019-generated Generated configuration (seed 19) | generated | 20 | 0.60 / 1.00 | 0.87 / 1.00 | 0.87 / 1.00 | 1.00 |
| G020-generated Generated configuration (seed 20) | generated | 37 | 0.64 / 0.55 | 0.96 / 0.60 | 0.96 / 0.60 | 1.00 |

## Error causes (count of FP/FN edges by cause and capability)

**v1**: FN|policy-semantics|read_object ×47, FN|policy-semantics|read_secret ×22, FN|unmodeled-capability|create_pod_as ×22, FN|unmodeled-capability|exec ×156, FN|unmodeled-capability|impersonate ×10, FN|unmodeled-capability|mint_token ×8, FN|unmodeled-capability|secret_creds ×9, FP|policy-semantics|assume ×12, FP|policy-semantics|read_object ×10, FP|policy-semantics|read_secret ×10, FP|policy-semantics|token ×49

**v2**: FN|policy-semantics|exec ×105, FP|oracle-fidelity-gap|assume ×10

**v3**: FN|policy-semantics|exec ×105, FP|oracle-fidelity-gap|assume ×10

## Isolated-misconfiguration scanner (OPA posture rules) vs attack-path prediction

Engine: opa binary. Scenario-level: does the method flag scenarios where the oracle observed a path from the start workload to sensitive data?

| Method | TP | FP | FN | TN | Precision | Recall |
|---|---|---|---|---|---|---|
| scanner (any finding) | 4 | 16 | 0 | 0 | 0.20 | 1.00 |
| scanner (severe findings) | 4 | 16 | 0 | 0 | 0.20 | 1.00 |
| graph v1 | 3 | 3 | 1 | 13 | 0.50 | 0.75 |
| graph v2 | 4 | 0 | 0 | 16 | 1.00 | 1.00 |
| graph v3 | 4 | 0 | 0 | 16 | 1.00 | 1.00 |

Scanner findings: 269 total, 212 on scenarios with no observed attack path. By rule: token-automount ×131, rbac-secret-access ×34, namespace-without-networkpolicy ×21, rbac-identity-escalation ×19, rbac-wildcard ×13, rbac-broad-group ×13, rbac-pod-exec ×11, iam-wildcard ×11, secret-cloud-credentials ×9, rbac-pod-create ×7

## Missed and false sensitive targets (blast radius from the start workload)

- G003-generated · v1: missed ['secret:gen-3-n0/secret-1']; false ∅
- G004-generated · v1: missed ∅; false ['secret:gen-4-n0/cloud-keys', 'secret:gen-4-n0/secret-0', 'secret:gen-4-n0/secret-1']
- G008-generated · v1: missed ∅; false ['secret:gen-8-n0/cloud-keys', 'secret:gen-8-n0/secret-0', 'secret:gen-8-n0/secret-1']
- G009-generated · v1: missed ∅; false ['secret:gen-9-n0/secret-0', 'secret:gen-9-n0/secret-1']
- G011-generated · v1: missed ∅; false ['s3:gen-11-data/finance/a.csv']
- G012-generated · v1: missed ['s3:gen-12-data/finance/a.csv', 's3:gen-12-data/ops/b.csv']; false ∅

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
