# Scalability (offline twin)

Synthetic clusters from the seeded generator (5 workloads per namespace, mean of 3 seeds). Prediction runs on the offline twin; lab validation time is extrapolated from the measured 0.0439 s per probed edge in run `ci-kind-generated`.

| Workloads | ServiceAccounts | Bindings | Candidate edges (K8s / cloud / net) | v1 s | v2 s | v3 s | Blast-radius search s | Est. lab validation |
|---|---|---|---|---|---|---|---|---|
| 10 | 14 | 4 | 711 (574 / 8 / 117) | 0.001 | 0.002 | 0.003 | 0.0000 | 0.5 min |
| 25 | 35 | 7 | 4635 (3715 / 24 / 912) | 0.001 | 0.013 | 0.016 | 0.0001 | 3.4 min |
| 50 | 70 | 17 | 18565 (14870 / 8 / 3822) | 0.001 | 0.070 | 0.092 | 0.0005 | 13.6 min |
| 100 | 140 | 32 | 74697 (59740 / 8 / 15444) | 0.002 | 0.342 | 0.481 | 0.0017 | 54.7 min |
| 200 | 280 | 60 | 299140 (239480 / 8 / 60098) | 0.003 | 1.963 | 2.837 | 0.0103 | 219.0 min |
| 400 | 560 | 122 | 1195423 (959440 / 174 / 237405) | 0.009 | 13.423 | 19.726 | 0.0464 | 875.3 min |
