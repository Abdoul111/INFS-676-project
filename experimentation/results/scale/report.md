# Scalability (offline twin)

Synthetic clusters from the seeded generator (5 workloads per namespace, mean of 3 seeds). Prediction runs on the offline twin; lab validation time is extrapolated from the measured 0.0421 s per probed edge in run `ci-kind-generated`.

| Workloads | ServiceAccounts | Bindings | Candidate edges (K8s / cloud / net) | v1 s | v2 s | v3 s | Blast-radius search s | Est. lab validation |
|---|---|---|---|---|---|---|---|---|
| 10 | 14 | 4 | 711 (574 / 8 / 117) | 0.000 | 0.001 | 0.001 | 0.0000 | 0.5 min |
| 25 | 35 | 7 | 4635 (3715 / 24 / 912) | 0.000 | 0.007 | 0.009 | 0.0001 | 3.3 min |
| 50 | 70 | 17 | 18565 (14870 / 8 / 3822) | 0.001 | 0.039 | 0.054 | 0.0003 | 13.0 min |
| 100 | 140 | 32 | 74697 (59740 / 8 / 15444) | 0.001 | 0.192 | 0.268 | 0.0012 | 52.4 min |
| 200 | 280 | 60 | 299140 (239480 / 8 / 60098) | 0.002 | 1.047 | 1.526 | 0.0089 | 209.9 min |
| 400 | 560 | 122 | 1195423 (959440 / 174 / 237405) | 0.006 | 7.250 | 10.814 | 0.0430 | 838.6 min |
