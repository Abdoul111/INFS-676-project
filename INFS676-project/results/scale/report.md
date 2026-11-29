# Scalability (offline twin)

Synthetic clusters from the seeded generator (5 workloads per namespace, mean of 3 seeds). Prediction runs on the offline twin; lab validation time is extrapolated from the measured 0.0032 s per probed edge in run `controlplane-k3s-generated`.

| Workloads | ServiceAccounts | Bindings | Candidate edges (K8s / cloud / net) | v1 s | v2 s | v3 s | Blast-radius search s | Est. lab validation |
|---|---|---|---|---|---|---|---|---|
| 10 | 14 | 4 | 711 (574 / 8 / 117) | 0.001 | 0.002 | 0.002 | 0.0000 | 0.0 min |
| 25 | 35 | 7 | 4635 (3715 / 24 / 912) | 0.002 | 0.010 | 0.013 | 0.0001 | 0.2 min |
| 50 | 70 | 17 | 18565 (14870 / 8 / 3822) | 0.001 | 0.060 | 0.076 | 0.0006 | 1.0 min |
| 100 | 140 | 32 | 74697 (59740 / 8 / 15444) | 0.001 | 0.318 | 0.401 | 0.0019 | 3.9 min |
| 200 | 280 | 60 | 299140 (239480 / 8 / 60098) | 0.003 | 1.796 | 2.358 | 0.0120 | 15.7 min |
| 400 | 560 | 122 | 1195423 (959440 / 174 / 237405) | 0.007 | 13.270 | 18.260 | 0.0691 | 62.9 min |
