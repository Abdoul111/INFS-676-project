# Experiment run `ci-kind-generated`

- Backend: **kind** (dataplane: yes)
- Kubernetes: v1.33.1 · Cloud sandbox: moto server (IAM enforcement on)
- Scenarios: 20 · Repetitions: 1
- NetworkPolicy self-test: {'reachableWithoutPolicy': True, 'reachableWithDenyAll': False, 'networkPolicyEnforced': True}

## Overall (micro-averaged over all measured candidate edges)

| Model | TP | FP | FN | TN | Precision | Recall | F1 | Mean blast-radius Jaccard | Exact sensitive blast radius |
|---|---|---|---|---|---|---|---|---|---|
| v1 | 286 | 81 | 1138 | 12803 | 0.78 | 0.20 | 0.32 | 0.17 | 4/20 |
| v2 | 455 | 10 | 969 | 12874 | 0.98 | 0.32 | 0.48 | 0.25 | 8/20 |
| v3 | 1319 | 10 | 105 | 12874 | 0.99 | 0.93 | 0.96 | 0.95 | 20/20 |

## By layer

| Layer | Model | TP | FP | FN | Precision | Recall |
|---|---|---|---|---|---|---|
| kubernetes | v1 | 239 | 59 | 218 | 0.80 | 0.52 |
| kubernetes | v2 | 352 | 0 | 105 | 1.00 | 0.77 |
| kubernetes | v3 | 352 | 0 | 105 | 1.00 | 0.77 |
| cloud | v1 | 47 | 22 | 56 | 0.68 | 0.46 |
| cloud | v2 | 103 | 10 | 0 | 0.91 | 1.00 |
| cloud | v3 | 103 | 10 | 0 | 0.91 | 1.00 |
| network | v1 | 0 | 0 | 864 | – | 0.00 |
| network | v2 | 0 | 0 | 864 | – | 0.00 |
| network | v3 | 864 | 0 | 0 | 1.00 | 1.00 |

## Per scenario

| Scenario | Family | Observed edges | v1 F1 / BR-J | v2 F1 / BR-J | v3 F1 / BR-J | Stability |
|---|---|---|---|---|---|---|
| G001-generated Generated configuration (seed 1) | generated | 78 | 0.29 / 0.17 | 0.42 / 0.17 | 0.98 / 1.00 | 1.00 |
| G002-generated Generated configuration (seed 2) | generated | 101 | 0.26 / 0.07 | 0.37 / 0.07 | 0.97 / 1.00 | 1.00 |
| G003-generated Generated configuration (seed 3) | generated | 34 | 0.53 / 0.25 | 0.81 / 0.50 | 0.89 / 1.00 | 1.00 |
| G004-generated Generated configuration (seed 4) | generated | 69 | 0.28 / 0.00 | 0.46 / 0.00 | 0.87 / 1.00 | 1.00 |
| G005-generated Generated configuration (seed 5) | generated | 55 | 0.30 / 0.30 | 0.55 / 0.30 | 0.99 / 1.00 | 1.00 |
| G006-generated Generated configuration (seed 6) | generated | 80 | 0.38 / 0.05 | 0.40 / 0.05 | 0.96 / 1.00 | 1.00 |
| G007-generated Generated configuration (seed 7) | generated | 81 | 0.27 / 0.00 | 0.50 / 0.00 | 0.91 / 1.00 | 1.00 |
| G008-generated Generated configuration (seed 8) | generated | 96 | 0.19 / 0.00 | 0.36 / 0.00 | 0.97 / 1.00 | 1.00 |
| G009-generated Generated configuration (seed 9) | generated | 36 | 0.63 / 0.00 | 0.78 / 1.00 | 0.80 / 1.00 | 1.00 |
| G010-generated Generated configuration (seed 10) | generated | 30 | 0.70 / 1.00 | 0.95 / 1.00 | 0.98 / 1.00 | 1.00 |
| G011-generated Generated configuration (seed 11) | generated | 74 | 0.34 / 0.31 | 0.55 / 0.33 | 1.00 / 1.00 | 1.00 |
| G012-generated Generated configuration (seed 12) | generated | 36 | 0.71 / 0.36 | 0.86 / 0.64 | 0.90 / 0.64 | 1.00 |
| G013-generated Generated configuration (seed 13) | generated | 72 | 0.22 / 0.06 | 0.38 / 0.06 | 0.88 / 0.79 | 1.00 |
| G014-generated Generated configuration (seed 14) | generated | 71 | 0.22 / 0.12 | 0.61 / 0.12 | 1.00 / 1.00 | 1.00 |
| G015-generated Generated configuration (seed 15) | generated | 69 | 0.26 / 0.00 | 0.40 / 0.00 | 0.98 / 1.00 | 1.00 |
| G016-generated Generated configuration (seed 16) | generated | 139 | 0.14 / 0.00 | 0.21 / 0.00 | 0.99 / 1.00 | 1.00 |
| G017-generated Generated configuration (seed 17) | generated | 100 | 0.36 / 0.05 | 0.40 / 0.05 | 0.98 / 1.00 | 1.00 |
| G018-generated Generated configuration (seed 18) | generated | 65 | 0.25 / 0.12 | 0.33 / 0.12 | 0.98 / 1.00 | 1.00 |
| G019-generated Generated configuration (seed 19) | generated | 100 | 0.16 / 0.06 | 0.29 / 0.06 | 0.97 / 1.00 | 1.00 |
| G020-generated Generated configuration (seed 20) | generated | 38 | 0.63 / 0.55 | 0.94 / 0.60 | 0.96 / 0.60 | 1.00 |

## Error causes (count of FP/FN edges by cause and capability)

**v1**: FN|policy-semantics|read_object ×47, FN|policy-semantics|read_secret ×22, FN|unmodeled-capability|connect ×864, FN|unmodeled-capability|create_pod_as ×22, FN|unmodeled-capability|exec ×156, FN|unmodeled-capability|impersonate ×10, FN|unmodeled-capability|mint_token ×8, FN|unmodeled-capability|secret_creds ×9, FP|policy-semantics|assume ×12, FP|policy-semantics|read_object ×10, FP|policy-semantics|read_secret ×10, FP|policy-semantics|token ×49

**v2**: FN|policy-semantics|exec ×105, FN|unmodeled-capability|connect ×864, FP|oracle-fidelity-gap|assume ×10

**v3**: FN|policy-semantics|exec ×105, FP|oracle-fidelity-gap|assume ×10

## Isolated-misconfiguration scanner (OPA posture rules) vs attack-path prediction

Engine: opa binary. Scenario-level: does the method flag scenarios where the oracle observed a path from the start workload to sensitive data?

| Method | TP | FP | FN | TN | Precision | Recall |
|---|---|---|---|---|---|---|
| scanner (any finding) | 15 | 5 | 0 | 0 | 0.75 | 1.00 |
| scanner (severe findings) | 15 | 5 | 0 | 0 | 0.75 | 1.00 |
| graph v1 | 4 | 2 | 11 | 3 | 0.67 | 0.27 |
| graph v2 | 4 | 0 | 11 | 5 | 1.00 | 0.27 |
| graph v3 | 15 | 0 | 0 | 5 | 1.00 | 1.00 |

Scanner findings: 269 total, 65 on scenarios with no observed attack path. By rule: token-automount ×131, rbac-secret-access ×34, namespace-without-networkpolicy ×21, rbac-identity-escalation ×19, rbac-wildcard ×13, rbac-broad-group ×13, rbac-pod-exec ×11, iam-wildcard ×11, secret-cloud-credentials ×9, rbac-pod-create ×7

## Missed and false sensitive targets (blast radius from the start workload)

- G002-generated · v1: missed ['s3:gen-2-data/finance/a.csv', 's3:gen-2-data/ops/b.csv']; false ∅
- G002-generated · v2: missed ['s3:gen-2-data/finance/a.csv', 's3:gen-2-data/ops/b.csv']; false ∅
- G003-generated · v1: missed ['secret:gen-3-n0/secret-1']; false ∅
- G004-generated · v1: missed ∅; false ['secret:gen-4-n0/cloud-keys', 'secret:gen-4-n0/secret-0', 'secret:gen-4-n0/secret-1']
- G005-generated · v1: missed ['secret:gen-5-n2/secret-0']; false ∅
- G005-generated · v2: missed ['secret:gen-5-n2/secret-0']; false ∅
- G006-generated · v1: missed ['s3:gen-6-data/finance/a.csv', 's3:gen-6-data/ops/b.csv', 'secret:gen-6-n0/secret-0', 'secret:gen-6-n0/secret-1', 'secret:gen-6-n1/secret-0', 'secret:gen-6-n1/secret-1', 'secret:gen-6-n2/secret-0', 'secret:gen-6-n2/secret-1']; false ∅
- G006-generated · v2: missed ['s3:gen-6-data/finance/a.csv', 's3:gen-6-data/ops/b.csv', 'secret:gen-6-n0/secret-0', 'secret:gen-6-n0/secret-1', 'secret:gen-6-n1/secret-0', 'secret:gen-6-n1/secret-1', 'secret:gen-6-n2/secret-0', 'secret:gen-6-n2/secret-1']; false ∅
- G008-generated · v1: missed ['s3:gen-8-data/ops/b.csv']; false ['secret:gen-8-n0/cloud-keys', 'secret:gen-8-n0/secret-0', 'secret:gen-8-n0/secret-1']
- G008-generated · v2: missed ['s3:gen-8-data/ops/b.csv']; false ∅
- G009-generated · v1: missed ∅; false ['secret:gen-9-n0/secret-0', 'secret:gen-9-n0/secret-1']
- G011-generated · v1: missed ['secret:gen-11-n1/secret-0', 'secret:gen-11-n1/secret-1', 'secret:gen-11-n2/secret-0', 'secret:gen-11-n2/secret-1']; false ['s3:gen-11-data/finance/a.csv']
- G011-generated · v2: missed ['secret:gen-11-n1/secret-0', 'secret:gen-11-n1/secret-1', 'secret:gen-11-n2/secret-0', 'secret:gen-11-n2/secret-1']; false ∅
- G012-generated · v1: missed ['s3:gen-12-data/finance/a.csv', 's3:gen-12-data/ops/b.csv']; false ∅
- G013-generated · v1: missed ['s3:gen-13-data/finance/a.csv', 's3:gen-13-data/ops/b.csv']; false ∅
- G013-generated · v2: missed ['s3:gen-13-data/finance/a.csv', 's3:gen-13-data/ops/b.csv']; false ∅
- G014-generated · v1: missed ['secret:gen-14-n1/secret-0', 'secret:gen-14-n1/secret-1']; false ∅
- G014-generated · v2: missed ['secret:gen-14-n1/secret-0', 'secret:gen-14-n1/secret-1']; false ∅
- G015-generated · v1: missed ['secret:gen-15-n2/secret-0', 'secret:gen-15-n2/secret-1']; false ∅
- G015-generated · v2: missed ['secret:gen-15-n2/secret-0', 'secret:gen-15-n2/secret-1']; false ∅
- G016-generated · v1: missed ['s3:gen-16-data/finance/a.csv', 's3:gen-16-data/ops/b.csv']; false ∅
- G016-generated · v2: missed ['s3:gen-16-data/finance/a.csv', 's3:gen-16-data/ops/b.csv']; false ∅
- G017-generated · v1: missed ['s3:gen-17-data/ops/b.csv', 'secret:gen-17-n0/secret-0', 'secret:gen-17-n0/secret-1', 'secret:gen-17-n1/secret-0', 'secret:gen-17-n1/secret-1', 'secret:gen-17-n2/secret-0', 'secret:gen-17-n2/secret-1']; false ∅
- G017-generated · v2: missed ['s3:gen-17-data/ops/b.csv', 'secret:gen-17-n0/secret-0', 'secret:gen-17-n0/secret-1', 'secret:gen-17-n1/secret-0', 'secret:gen-17-n1/secret-1', 'secret:gen-17-n2/secret-0', 'secret:gen-17-n2/secret-1']; false ∅
- G018-generated · v1: missed ['secret:gen-18-n2/secret-0', 'secret:gen-18-n2/secret-1']; false ∅
- G018-generated · v2: missed ['secret:gen-18-n2/secret-0', 'secret:gen-18-n2/secret-1']; false ∅
- G019-generated · v1: missed ['s3:gen-19-data/ops/b.csv']; false ∅
- G019-generated · v2: missed ['s3:gen-19-data/ops/b.csv']; false ∅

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
