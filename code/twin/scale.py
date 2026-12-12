"""Scalability experiment (offline twin, no lab).

For synthetic clusters of increasing size, measure what the twin's cost
depends on: candidate-universe size, collection-shaped state size, model
prediction time (v1/v2/v3) and blast-radius search time.  The cost of
*validating* every candidate edge in a lab is extrapolated from the measured
per-probe time of a real run, which shows where exhaustive ground truth
stops being practical and sampling would be needed.

    python -m twin scale [--sizes 10 25 50 100 200] [--seeds 3]
"""

import json
import statistics
import time

from . import RESULTS_DIR
from .generate import generate
from .models import MODELS
from .offline import scenario_state
from .universe import build_universe, capability_family, reachable

WORKLOADS_PER_NAMESPACE = 5


def _probe_seconds_per_edge():
    index = RESULTS_DIR / "index.json"
    if not index.exists():
        return None, None
    for run in reversed(json.loads(index.read_text())["runs"]):
        summary = json.loads((RESULTS_DIR / run["runId"] / "summary.json").read_text())
        edges = sum(s["candidateEdges"] for s in summary["scenarios"])
        seconds = sum(s["timings"]["probe"] for s in summary["scenarios"])
        if edges:
            return seconds / edges, run["runId"]
    return None, None


def measure(size, seed):
    namespaces = max(1, size // WORKLOADS_PER_NAMESPACE)
    scenario = generate(seed, namespaces=namespaces, workloads=min(size, WORKLOADS_PER_NAMESPACE))
    started = time.perf_counter()
    state = scenario_state(scenario)
    build_state = time.perf_counter() - started
    started = time.perf_counter()
    universe = build_universe(state, include_network=True)
    build_universe_s = time.perf_counter() - started
    row = {"workloads": len(state["kubernetes"]["pods"]), "namespaces": namespaces, "seed": seed,
           "serviceAccounts": len(state["kubernetes"]["serviceAccounts"]),
           "bindings": len(state["kubernetes"]["bindings"]), "secrets": len(state["kubernetes"]["secrets"]),
           "candidateEdges": len(universe),
           "candidateByLayer": {layer: sum(1 for e in universe if capability_family(e[1]) == layer)
                                for layer in ("kubernetes", "cloud", "network")},
           "stateSeconds": build_state, "universeSeconds": build_universe_s}
    for name, model in MODELS.items():
        started = time.perf_counter()
        predicted = model(state, universe)
        row[f"predict_{name}"] = time.perf_counter() - started
        row[f"predictedEdges_{name}"] = len(predicted)
        if name == "v3":
            started = time.perf_counter()
            reach = reachable(predicted, scenario.start)
            row["blastRadiusSeconds"] = time.perf_counter() - started
            row["blastRadiusNodes"] = len(reach)
    return row


def run(sizes, seeds, log=print):
    per_probe, source_run = _probe_seconds_per_edge()
    rows = []
    for size in sizes:
        samples = [measure(size, seed) for seed in range(1, seeds + 1)]
        row = {key: statistics.mean(s[key] for s in samples) if isinstance(samples[0][key], (int, float)) else samples[0][key]
               for key in samples[0] if key != "seed"}
        if per_probe:
            row["estimatedProbeSeconds"] = row["candidateEdges"] * per_probe
        rows.append(row)
        log(f"[scale] {row['workloads']:.0f} workloads: {row['candidateEdges']:.0f} candidate edges, "
            f"v1 {row['predict_v1']:.3f}s, v2 {row['predict_v2']:.3f}s, v3 {row['predict_v3']:.3f}s, "
            f"estimated lab validation {row.get('estimatedProbeSeconds', 0) / 60:.1f} min")
    out = RESULTS_DIR / "scale"
    out.mkdir(parents=True, exist_ok=True)
    result = {"sizes": sizes, "seeds": seeds, "perProbeSeconds": per_probe, "perProbeSource": source_run,
              "workloadsPerNamespace": WORKLOADS_PER_NAMESPACE, "rows": rows}
    (out / "scale.json").write_text(json.dumps(result, indent=2))
    lines = ["# Scalability (offline twin)", "",
             f"Synthetic clusters from the seeded generator ({WORKLOADS_PER_NAMESPACE} workloads per namespace, "
             f"mean of {seeds} seeds). Prediction runs on the offline twin; lab validation time is extrapolated "
             f"from the measured {per_probe:.4f} s per probed edge in run `{source_run}`." if per_probe else "",
             "", "| Workloads | ServiceAccounts | Bindings | Candidate edges (K8s / cloud / net) | v1 s | v2 s | v3 s | "
             "Blast-radius search s | Est. lab validation |", "|---|---|---|---|---|---|---|---|---|"]
    for r in rows:
        layers = r["candidateByLayer"]
        estimate = f"{r['estimatedProbeSeconds'] / 60:.1f} min" if "estimatedProbeSeconds" in r else "–"
        lines.append(f"| {r['workloads']:.0f} | {r['serviceAccounts']:.0f} | {r['bindings']:.0f} | {r['candidateEdges']:.0f} "
                     f"({layers['kubernetes']:.0f} / {layers['cloud']:.0f} / {layers['network']:.0f}) | "
                     f"{r['predict_v1']:.3f} | {r['predict_v2']:.3f} | {r['predict_v3']:.3f} | "
                     f"{r['blastRadiusSeconds']:.4f} | {estimate} |")
    (out / "report.md").write_text("\n".join(lines) + "\n")
    return out
