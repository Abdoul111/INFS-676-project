"""Isolated-misconfiguration baseline: OPA posture rules vs observed attack paths.

Runs ``policies/opa/posture.rego`` with the real OPA engine (``opa`` binary,
or the official container image via Docker) on each scenario's collected
state.  At scenario level the scanner "detects" a scenario when it raises at
least one finding; the "severe" variant ignores the two hygiene rules that
fire on almost every workload.  Ground truth is whether the oracle observed a
path from the start workload to any sensitive node.
"""

import json
import shutil
import subprocess

from . import PROJECT_ROOT

POLICY = PROJECT_ROOT / "policies" / "opa" / "posture.rego"
QUERY = "data.cloud_twin.posture.findings"
HYGIENE_RULES = {"token-automount", "namespace-without-networkpolicy"}
OPA_IMAGE = "openpolicyagent/opa:1.4.2"


def _command():
    if shutil.which("opa"):
        return ["opa", "eval", "-d", str(POLICY), "-I", "-f", "json", QUERY], "opa binary"
    if shutil.which("docker"):
        return ["docker", "run", "-i", "--rm", "-v", f"{POLICY.parent}:/policy:ro", OPA_IMAGE,
                "eval", "-d", "/policy/posture.rego", "-I", "-f", "json", QUERY], f"docker {OPA_IMAGE}"
    return None, None


def engine():
    return _command()[1]


def evaluate_state(state):
    command, _ = _command()
    if command is None:
        return None
    result = subprocess.run(command, input=json.dumps(state), capture_output=True, text=True, timeout=120)
    if result.returncode != 0:
        raise RuntimeError(f"opa eval failed: {result.stderr.strip()}")
    output = json.loads(result.stdout)
    findings = output["result"][0]["expressions"][0]["value"] if output.get("result") else []
    return sorted(findings, key=lambda f: (f["rule"], f["object"]))


def scenario_posture(state, observed_sensitive):
    findings = evaluate_state(state)
    if findings is None:
        return None
    severe = [f for f in findings if f["rule"] not in HYGIENE_RULES]
    return {
        "findings": findings,
        "findingCount": len(findings),
        "severeFindingCount": len(severe),
        "flagged": bool(findings),
        "flaggedSevere": bool(severe),
        "attackObserved": bool(observed_sensitive),
    }


def summarize(scenarios, models):
    rows = [s for s in scenarios if s.get("posture")]
    if not rows:
        return None

    def table(verdict):
        tp = sum(1 for s in rows if verdict(s) and s["posture"]["attackObserved"])
        fp = sum(1 for s in rows if verdict(s) and not s["posture"]["attackObserved"])
        fn = sum(1 for s in rows if not verdict(s) and s["posture"]["attackObserved"])
        tn = len(rows) - tp - fp - fn
        return {"tp": tp, "fp": fp, "fn": fn, "tn": tn,
                "precision": round(tp / (tp + fp), 4) if tp + fp else None,
                "recall": round(tp / (tp + fn), 4) if tp + fn else None}

    comparison = {
        "scanner (any finding)": table(lambda s: s["posture"]["flagged"]),
        "scanner (severe findings)": table(lambda s: s["posture"]["flaggedSevere"]),
    }
    for model in models:
        comparison[f"graph {model}"] = table(lambda s, m=model: bool(s["metrics"][m]["blastRadius"]["predictedSensitive"]))
    return {
        "engine": engine(),
        "scenarioLevel": comparison,
        "totalFindings": sum(s["posture"]["findingCount"] for s in rows),
        "findingsOnScenariosWithoutAttack": sum(s["posture"]["findingCount"] for s in rows
                                                if not s["posture"]["attackObserved"]),
        "ruleCounts": _rule_counts(rows),
    }


def _rule_counts(rows):
    counts = {}
    for s in rows:
        for finding in s["posture"]["findings"]:
            counts[finding["rule"]] = counts.get(finding["rule"], 0) + 1
    return dict(sorted(counts.items(), key=lambda item: -item[1]))
