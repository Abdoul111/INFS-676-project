# Archive

Earlier iterations of the project, kept for the report's narrative and for
reference. Nothing here is used by the current experiment (`python -m twin`)
or the dashboard (`web/`).

| Folder | What it was | Why it was retired |
|---|---|---|
| `osaka/` | Integration with ANSSI's OSAKA (Neo4j + NeoDash) as the visualization layer, plus the first "Validation Lab". Self-contained and still runnable for demos: `osaka/demo-osaka.ps1` (see `osaka/OSAKA-START.md`). It also holds the midterm-era graph and raw snapshots under `osaka/data/` | Heavy stack (Neo4j, loader, editor, NeoDash) for a small graph; its validation compared the model with hand-written expectations, not with observed outcomes. |
| `legacy-dashboard/` | First Flask/Cytoscape dashboard with five hand-made RBAC fixtures (vulnerable, restricted, mixed, wildcard, cross-namespace) | The five fixtures all asked the same question ("can web-sa read a Secret?") and were never executed. Superseded by the 15 executed scenarios in `scenarios/`. |
| `legacy-localstack-pipeline/` | Minikube + LocalStack environment, IAM fixtures, collected snapshots and status documents | LocalStack Community does not enforce IAM (verified: a user with an explicit `Deny s3:*` still reads objects, even with `ENFORCE_IAM=1`), so it cannot provide negative ground truth. Replaced by an IAM-enforcing moto sandbox. The original graph builder itself is still used, unchanged, as baseline model v1 (`scripts/pipeline/build-attack-graph.py`). |
| `legacy-k8s-testcases/` | Ten Kubernetes testcase folders and notes | Scenarios 1 and 2 were identical; 3 (low replicas) and 9 (no resource limits) are availability concerns, not attack paths. The attack-path ideas (excessive RBAC, lateral movement, secret exposure, token automount, broad NetworkPolicy) were rebuilt as executable scenarios S01–S15. |

The PowerShell scripts that drove the LocalStack pipeline were removed; they
remain in the git history (commit `860b990`). The OSAKA scripts are kept and
runnable from `osaka/`.
