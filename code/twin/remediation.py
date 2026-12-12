"""Remediation validation: predict a fix, apply it, attack again.

For every remediation declared in a scenario's remediations.yaml:

1. What-if (OPA): the operator's mental model of the fix, expressed as a
   policy that blocks edges or capabilities in the *baseline* predicted graph
   (policies/opa/graph.rego).  Cheap, but blind to how the change really
   alters configuration.
2. Twin pre-deployment prediction: model v3 run on the state built offline
   from the *remediated manifests* (twin.offline), before anything is applied.
3. Observation: the remediated scenario is deployed in the lab and every
   candidate edge is executed again by the oracle.

Reported per remediation: the residual sensitive blast radius from each of
the three; whether the intended targets became unreachable (effectiveness);
whether declared legitimate access still works (operational safety); and the
attack paths that survive the fix (what an adapting attacker would use).
"""

import json
import shutil
import subprocess

from . import PROJECT_ROOT
from .metrics import evaluate
from .models import MODELS
from .offline import scenario_state
from .posture import OPA_IMAGE
from .universe import (STRUCTURAL, build_universe, reachable, sensitive_nodes,
                       shortest_paths, structural_edges)

GRAPH_POLICY = PROJECT_ROOT / "policies" / "opa" / "graph.rego"
TWIN_MODEL = "v3"


def opa_whatif(edges, policy):
    query = "data.cloud_twin.graph.result"
    if shutil.which("opa"):
        command = ["opa", "eval", "-d", str(GRAPH_POLICY), "-I", "-f", "json", query]
    elif shutil.which("docker"):
        command = ["docker", "run", "-i", "--rm", "-v", f"{GRAPH_POLICY.parent}:/policy:ro", OPA_IMAGE,
                   "eval", "-d", "/policy/graph.rego", "-I", "-f", "json", query]
    else:
        return None
    payload = {"graph": {"edges": [{"source": s, "capability": c, "target": t} for s, c, t in edges]},
               "policy": policy}
    result = subprocess.run(command, input=json.dumps(payload), capture_output=True, text=True, timeout=60)
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip())
    value = json.loads(result.stdout)["result"][0]["expressions"][0]["value"]
    return {(e["source"], e["capability"], e["target"]) for e in value["allowedEdges"]}


def _sensitive_reach(edges, state, start):
    return reachable(set(edges) | structural_edges(state), start) & sensitive_nodes(state)


def validate(scenario, fix, baseline, run_once, cluster, sandbox, dataplane):
    """baseline: dict(state, predictions, probes) of the unremediated scenario."""
    start = scenario.start
    measured_baseline = {e for e, r in baseline["probes"].items() if r["outcome"] in ("allow", "deny")}
    baseline_observed = {e for e, r in baseline["probes"].items() if r["outcome"] == "allow"}
    baseline_predicted = baseline["predictions"][TWIN_MODEL] & (measured_baseline | {
        e for e in baseline["predictions"][TWIN_MODEL] if e[1] in STRUCTURAL})

    whatif_edges = opa_whatif(baseline_predicted, fix.get("whatif", {}))
    remediated = scenario.remediated(fix)

    captured = {}

    def before_apply(creds):
        keys = {arn.rsplit("/", 1)[-1]: c["AccessKeyId"] for arn, c in creds.items() if ":user/" in arn}
        twin_state = scenario_state(remediated, context=baseline["state"], access_keys=keys)
        universe = build_universe(twin_state, include_network=True)
        captured["twinPredicted"] = MODELS[TWIN_MODEL](twin_state, universe)
        captured["twinState"] = twin_state

    state, universe, predictions, probes, timings = run_once(cluster, sandbox, remediated, dataplane,
                                                             before_apply=before_apply)
    observed = {e for e, r in probes.items() if r["outcome"] == "allow"}
    measured = {e for e, r in probes.items() if r["outcome"] in ("allow", "deny") and e[1] not in STRUCTURAL}
    sensitive = sensitive_nodes(state)

    twin_predicted = captured["twinPredicted"] & (measured | {e for e in captured["twinPredicted"] if e[1] in STRUCTURAL})
    residual = {
        "baselineObserved": sorted(_sensitive_reach(baseline_observed & measured_baseline, baseline["state"], start)),
        "whatifPredicted": None if whatif_edges is None else sorted(_sensitive_reach(whatif_edges, baseline["state"], start)),
        "twinPredicted": sorted(_sensitive_reach(twin_predicted, state, start)),
        "observed": sorted(_sensitive_reach(observed & measured, state, start)),
    }
    intent = set(fix.get("intent", []))
    preserve = []
    for edge in fix.get("preserve", []):
        edge = tuple(edge)
        outcome = probes.get(edge, {}).get("outcome", "not-in-universe")
        preserve.append({"edge": list(edge), "outcome": outcome, "kept": outcome == "allow"})
    # Paths that still reach a target the fix was meant to protect: what an adapting attacker uses.
    surviving = shortest_paths((observed & measured) | structural_edges(state), start,
                               set(residual["observed"]) & intent)
    observed_set = set(residual["observed"])
    unmeasured = scenario.needs_dataplane and not dataplane

    def judged(value):
        return None if unmeasured else value

    return {
        "id": fix["id"], "scenario": scenario.id, "title": fix["title"], "rationale": fix.get("rationale", ""),
        "mitigation": fix.get("mitigation"), "intent": sorted(intent),
        "residualSensitive": residual,
        "measured": not unmeasured,
        "effective": judged(not (intent & observed_set)),
        "whatifCorrect": None if whatif_edges is None or unmeasured else set(residual["whatifPredicted"]) == observed_set,
        "twinCorrect": judged(set(residual["twinPredicted"]) == observed_set),
        "preserve": preserve,
        "operationallySafe": judged(all(p["kept"] for p in preserve if p["outcome"] != "skipped")),
        "preserveUnmeasured": [p["edge"] for p in preserve if p["outcome"] in ("skipped", "not-in-universe")],
        "survivingPaths": {t: [list(e) for e in path] for t, path in surviving.items()},
        "removedTargets": sorted(set(residual["baselineObserved"]) - observed_set),
        "twinEdgeMetrics": evaluate(TWIN_MODEL, twin_predicted, observed, measured, state, start),
        "postDeployMetrics": {m: evaluate(m, p, observed, measured, state, start) for m, p in predictions.items()},
        "timings": timings,
        "sensitiveTargets": sorted(sensitive),
    }


def summarize(rows):
    if not rows:
        return None
    judged = [r for r in rows if r.get("measured", True)]
    measured = [r for r in judged if r["whatifCorrect"] is not None]
    return {
        "count": len(judged),
        "notMeasured": [r["id"] for r in rows if not r.get("measured", True)],
        "effective": sum(bool(r["effective"]) for r in judged),
        "operationallySafe": sum(bool(r["operationallySafe"]) for r in judged),
        "twinCorrect": sum(bool(r["twinCorrect"]) for r in judged),
        "whatifCorrect": sum(bool(r["whatifCorrect"]) for r in measured),
        "whatifEvaluated": len(measured),
        "withSurvivingPaths": sum(bool(r["survivingPaths"]) for r in judged),
        "rows": [{k: r[k] for k in ("id", "scenario", "title", "effective", "operationallySafe", "twinCorrect",
                                     "whatifCorrect", "residualSensitive", "removedTargets", "mitigation")}
                 for r in rows],
    }
