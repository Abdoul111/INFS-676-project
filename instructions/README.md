# Instructions: installation, execution and reproduction

All commands run from the [`code/`](../code/) folder. For what the experiment
measures, see [`experimentation/EXPERIMENT.md`](../experimentation/EXPERIMENT.md).

## 1. Install

Requirements:

- Python 3.11+
- Docker (Docker Desktop on Windows/macOS), running
- `kubectl` and [`kind`](https://kind.sigs.k8s.io/) for the full lab (real pods and network probes)
- OPA is optional: the `opa` binary is used if present, otherwise the official OPA container image

```bash
cd code
./run.sh setup               # pip install -r requirements.txt
```

Windows (PowerShell): `powershell -ExecutionPolicy Bypass -File .\run.ps1 setup`, and the same
pattern for every command below.

## 2. Look at the committed results (no lab needed)

```bash
./run.sh dashboard           # http://127.0.0.1:5000
```

The dashboard reads the runs already committed under
[`experimentation/results/`](../experimentation/results/): model comparison,
predicted-vs-observed graph per scenario, remediation results and the OPA what-if.

## 3. Reproduce the experiment

```bash
./run.sh setup               # Python dependencies
./run.sh quick               # smoke test: S01, S06, S13 × 1 repetition
./run.sh experiment          # all scenarios × 3 repetitions
./run.sh dashboard           # http://127.0.0.1:5000
./run.sh test                # pytest + opa test
```

Windows: `.\run.ps1 <same command>`. Every command is a thin wrapper around:

```bash
python -m twin list                                   # scenario catalog
python -m twin run [-s S01 S13] [-r 3] [-b auto|kind|k3s-docker|existing] [-o NAME]
python -m twin run --generated 20 -r 1                # random configurations (generalization)
python -m twin scale                                  # offline scalability experiment
python -m twin stix --run ci-kind                     # (re)export STIX 2.1 / Attack Flow bundles
python -m twin lab up|down -b kind                    # manage the lab cluster yourself
```

`python -m twin run` also validates every remediation in `experimentation/scenarios/*/remediations.yaml`
(skip with `--no-remediation`) and writes validated STIX bundles.
Scenarios are read from `experimentation/scenarios/`; results are written to
`experimentation/results/<run>/`.


The same experiment runs automatically in GitHub Actions on a kind cluster
([`.github/workflows/experiment.yml`](../.github/workflows/experiment.yml)) on every
change to the harness, the scenarios or the policies, and commits its results to
`experimentation/results/ci-kind`, `ci-kind-generated` and `scale`.

Expected numbers (main run `ci-kind`): v1 F1 0.57, v2 0.76, v3 0.99; v3 predicts
the sensitive blast radius exactly in 15/15 scenarios. Every repetition gives the
same outcomes.

## 4. Lab backends

| Backend | What is real | When it is used |
|---|---|---|
| `kind` | Everything: API server, RBAC, admission, kubelet (pods run), kindnet NetworkPolicy enforcement | Developer machines with Docker; GitHub Actions |
| `k3s-docker` | API server, authentication, RBAC, admission. Pods are admitted but never run, so network probes are skipped and `exec` is observed at authorization level | Hosts where nested containers do not work |
| `existing` | Whatever the given kubeconfig points to (`--kubeconfig`, `--context`) | Your own cluster |

`auto` picks `kind` when nested containers work and `k3s-docker` otherwise.
In every mode the cloud side is a local moto server with IAM enforcement
switched on (`code/twin/cloud.py`, `code/twin/moto_server.py`). No real AWS account is
used. Only `busybox` workloads are deployed, and every Secret holds clearly
fake lab values.

## 5. OSAKA demo (archived first version)

The first visualization layer (ANSSI's OSAKA, Neo4j + NeoDash) is kept runnable
in [`code/archive/osaka/`](../code/archive/osaka/). Windows, Docker Desktop running:

```powershell
cd code\archive\osaka
powershell -ExecutionPolicy Bypass -File .\demo-osaka.ps1        # http://127.0.0.1:8082
powershell -ExecutionPolicy Bypass -File .\demo-osaka.ps1 -Stop
```

Details in [`OSAKA-START.md`](../code/archive/osaka/OSAKA-START.md).

## 6. Rebuild the report

```bash
python report/source/figures/make_figures.py      # figures from experimentation/results
typst compile report/source/report.typ report/final-report.pdf
```
