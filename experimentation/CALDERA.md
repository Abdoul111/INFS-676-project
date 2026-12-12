# Caldera integration: design (future work)

This document specifies how MITRE Caldera would plug into the existing
harness. It is not implemented. The current oracle already gives exhaustive
ground truth for single attack edges. Caldera would add **end-to-end,
autonomous attack execution from inside a compromised pod**, which closes two
threats to validity listed in `EXPERIMENT.md`:

- In the control-plane lab, `exec` and token theft are observed at the
  authorization layer, not executed. Caldera executes them for real.
- The oracle tests edges one at a time with admin-minted tokens. Caldera
  chains them the way an attacker does, so it tests whether predicted *paths*
  compose. It also answers the assignment's question of whether an attacker
  who observes a remediation adapts and finds another path.

## What changes and what stays

| Piece | Today | With Caldera |
|---|---|---|
| Ground truth for single edges | `twin/oracle.py`: every candidate edge is probed with the source's credentials | Unchanged. Caldera cannot give exhaustive negatives, because it only tries what its planner chooses. |
| Ground truth for paths | Composed from observed single edges | **Second oracle**: an operation run by an autonomous Caldera agent starting in the compromised pod |
| Attacker adaptation | Surviving paths computed from re-probed edges after a fix | Caldera re-runs the operation after the fix, with a planner that is free to pick any ability |

## Components

1. **Caldera server.** `mitre/caldera` 5.x is built from its Dockerfile and runs
   as a container on the `kind` Docker network, so pods reach it at
   `http://caldera:8888`. Plugins: `sandcat` (agent), `stockpile`,
   `response` (not needed), and a new `twin` plugin (below). Start and stop it with
   `python -m twin lab up -b kind --with-caldera`, a new flag in `twin/cluster.py`.

2. **Workload image.** Scenarios use `busybox`, which lacks TLS-capable
   `curl`, `kubectl` and the AWS CLI. A small `twin-workload` image
   (alpine + curl + jq + kubectl + aws-cli, plus a `busybox httpd` equivalent)
   would be built once and loaded into kind with `kind load docker-image`.
   `twin/scenario.py` would select it when `--with-caldera` is set. The
   probes and metrics do not change.

3. **`twin` Caldera plugin** (`caldera/plugins/twin/`). It contains one
   Caldera *ability* per capability in the twin's edge vocabulary, tagged with
   the same ATT&CK technique as the STIX export (`twin/stix.py`):

   | Capability | Ability command (sh executor, inside the agent's pod) | Output fact |
   |---|---|---|
   | `token` | `cat /var/run/secrets/kubernetes.io/serviceaccount/token` | `k8s.token` |
   | `read_secret` | `kubectl --token=#{k8s.token} -n #{k8s.ns} get secret #{k8s.secret} -o json` | `k8s.secret.data` (and `aws.key` if it looks like an access key) |
   | `exec` | `kubectl --token=#{k8s.token} -n #{k8s.ns} exec #{k8s.pod} -- sh -c "<download and start sandcat>"` | a **new agent** in the target pod (lateral movement) |
   | `create_pod_as` | `kubectl --token=#{k8s.token} run p --image=twin-workload --overrides='{"spec":{"serviceAccountName":"#{k8s.sa}"}}' -- sh -c "<sandcat>"` | new agent running as that ServiceAccount |
   | `mint_token` | `kubectl --token=#{k8s.token} create token #{k8s.sa} -n #{k8s.ns}` | `k8s.token` (new identity) |
   | `impersonate` | `kubectl --token=#{k8s.token} --as=system:serviceaccount:#{k8s.ns}:#{k8s.sa} get secrets` | — |
   | `assume` | `aws --endpoint-url #{cloud.endpoint} sts assume-role --role-arn #{aws.role}` | `aws.creds` |
   | `read_object` | `aws --endpoint-url #{cloud.endpoint} s3 cp s3://#{s3.object} -` | `s3.object.read` |
   | `connect` | `curl -m 3 http://#{net.ip}:#{net.port}/` | `net.reachable` |

   Abilities use Caldera *requirements* (for example, `read_secret` needs a
   `k8s.token` fact), so a planner can chain them on its own.

4. **Exporter and importer** (`twin/caldera.py`, `python -m twin caldera …`):
   - `export --scenario S06 --model v3` writes a Caldera *fact source*
     (namespaces, pod names, Secret names, role ARNs from `state.json`), and
     an *adversary profile* whose ability order follows the model's predicted
     path to each sensitive target. The prediction becomes an executable plan.
   - `run` deploys the scenario, starts sandcat in the start workload with
     `kubectl exec` (the "initial compromise"), starts the operation through
     the Caldera REST API (`POST /api/v2/operations`), and polls it until it
     finishes.
   - `import` reads the operation report (`GET /api/v2/operations/{id}/report`).
     It maps each executed *link* (ability, agent, status, exit code, facts)
     back to a canonical edge `(source, capability, target)` and writes
     `results/<run>/<scenario>/caldera.json` in the same format as the
     oracle's probes.

## Experiments it enables

| Experiment | Planner | Measures |
|---|---|---|
| **Path execution** | `atomic` with the exported adversary (the predicted path) | Fraction of predicted paths that execute end to end; the step where a path breaks |
| **Autonomous discovery** | `batch` or `buckets` with *all* twin abilities and only the start pod's facts | Sensitive targets Caldera reaches without being told the path, compared with the twin's predicted blast radius (recall from the attacker's side) |
| **Adaptation after remediation** | Same as autonomous, re-run after each fix in `remediations.yaml` | Whether the adversary finds the surviving path the twin predicted (e.g. S06-R1, S10-R1, S14-R1), how many extra steps that takes, and whether it finds a path the twin missed |

Metrics plug into `twin/metrics.py` unchanged: Caldera's successful links
form a second observed-edge set, scored with the same precision, recall and
blast-radius Jaccard.

## Known pitfalls

- **Command-and-control traffic versus NetworkPolicy.** Sandcat beacons to
  the server over HTTP. Scenarios with egress lockdown (S12 guest) would cut
  the agent off. The lab needs an egress allowance to the Caldera IP, and
  that exception must be excluded from the network-edge metrics.
- **Agent spread needs `exec` or pod creation.** Paths that pivot through
  network reachability only (S10–S12) cannot move an agent without an
  exploit. Caldera would record the `connect` step but stop there, which is
  the same "reachable ≠ compromised" assumption the twin states openly.
- **Non-determinism.** Autonomous planners vary between runs, so they need
  repetitions and should report the distribution, not a single run.
- **Effort.** About 3–5 days: the image build, the plugin with 11 abilities
  and parsers, the exporter/importer, and debugging agent deployment inside
  kind.

## Why it is not built yet

The project's research question is about the *twin's predictive accuracy*,
and that needs exhaustive ground truth, including the edges that do **not**
work. The current oracle provides that, and Caldera cannot. Caldera's added
value is realism (real tools, real chains) and the adaptation experiment, so
it is the natural next step after the report.
