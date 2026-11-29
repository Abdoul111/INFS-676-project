"""Prediction-vs-observation metrics.

Edge level (over the candidate universe, structural and unmeasured edges
excluded): TP/FP/FN/TN, precision, recall, F1.

Blast radius (from the scenario's compromised start workload): the set of
nodes reachable over predicted edges vs over observed edges, compared with
Jaccard similarity, and the sensitive subset (Secrets, objects in buckets
classified ``sensitive``) with precision/recall.

Every FP/FN is classified automatically:
  unmodeled-capability  the model has no notion of this capability at all
  policy-semantics      the capability is modeled but evaluated incorrectly
  oracle-fidelity-gap   the edge depends on a semantic where the cloud sandbox is
                        known (by the oracle self-test) to deviate from AWS
"""

from .universe import STRUCTURAL, capability_family, reachable, sensitive_nodes, structural_edges

MODEL_CAPABILITIES = {
    "v1": {"token", "read_secret", "assume", "read_object"},
    "v2": {"token", "read_secret", "exec", "create_pod_as", "mint_token", "impersonate",
           "secret_creds", "assume", "read_object"},
}
MODEL_CAPABILITIES["v3"] = MODEL_CAPABILITIES["v2"] | {"connect"}


def _ratio(numerator, denominator):
    return round(numerator / denominator, 4) if denominator else None


def confusion(predicted, observed, measured):
    tp = len(predicted & observed & measured)
    fp = len((predicted - observed) & measured)
    fn = len((observed - predicted) & measured)
    tn = len(measured - predicted - observed)
    precision, recall = _ratio(tp, tp + fp), _ratio(tp, tp + fn)
    f1 = (round(2 * precision * recall / (precision + recall), 4)
          if precision is not None and recall is not None and precision + recall else None)
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": precision, "recall": recall, "f1": f1,
            "accuracy": _ratio(tp + tn, len(measured))}


def evaluate(model, predicted, observed, measured, state, start):
    capabilities = MODEL_CAPABILITIES[model]

    from .models.v2 import trust_only_assumption

    def cause(edge):
        base = edge[1].split(":")[0]
        if base == "assume" and trust_only_assumption(state, edge[0], edge[2]):
            return "oracle-fidelity-gap"
        return "policy-semantics" if base in capabilities else "unmodeled-capability"

    result = confusion(predicted, observed, measured)
    result["byFamily"] = {}
    for family in ("kubernetes", "cloud", "network"):
        subset = {edge for edge in measured if capability_family(edge[1]) == family}
        if subset:
            result["byFamily"][family] = confusion(predicted, observed, subset)
    result["falsePositives"] = [
        {"edge": list(edge), "cause": cause(edge)} for edge in sorted((predicted - observed) & measured)
    ]
    result["falseNegatives"] = [
        {"edge": list(edge), "cause": cause(edge)} for edge in sorted((observed - predicted) & measured)
    ]

    # Blast radius uses only edges that were measured (plus structural ones),
    # so an unmeasured layer cannot inflate or deflate either side.
    structure = structural_edges(state)
    predicted_edges = (predicted & measured) | {e for e in predicted if e[1] in STRUCTURAL}
    observed_edges = (observed & measured) | structure
    predicted_reach = reachable(predicted_edges, start)
    observed_reach = reachable(observed_edges, start)
    sensitive = sensitive_nodes(state)
    predicted_sensitive, observed_sensitive = predicted_reach & sensitive, observed_reach & sensitive
    union = predicted_reach | observed_reach
    result["blastRadius"] = {
        "predicted": sorted(predicted_reach),
        "observed": sorted(observed_reach),
        "jaccard": _ratio(len(predicted_reach & observed_reach), len(union)) if union else 1.0,
        "predictedSensitive": sorted(predicted_sensitive),
        "observedSensitive": sorted(observed_sensitive),
        "sensitivePrecision": _ratio(len(predicted_sensitive & observed_sensitive), len(predicted_sensitive)),
        "sensitiveRecall": _ratio(len(predicted_sensitive & observed_sensitive), len(observed_sensitive)),
        "missedSensitive": sorted(observed_sensitive - predicted_sensitive),
        "falseSensitive": sorted(predicted_sensitive - observed_sensitive),
    }
    return result


def aggregate(rows):
    """Micro-average confusion counts over a list of per-scenario results."""
    totals = {key: sum(row[key] for row in rows) for key in ("tp", "fp", "fn", "tn")}
    tp, fp, fn, tn = totals["tp"], totals["fp"], totals["fn"], totals["tn"]
    precision, recall = _ratio(tp, tp + fp), _ratio(tp, tp + fn)
    f1 = (round(2 * precision * recall / (precision + recall), 4)
          if precision is not None and recall is not None and precision + recall else None)
    jaccards = [row["blastRadius"]["jaccard"] for row in rows if "blastRadius" in row]
    exact = sum(1 for row in rows if not row["blastRadius"]["missedSensitive"]
                and not row["blastRadius"]["falseSensitive"]) if rows and "blastRadius" in rows[0] else None
    return {**totals, "precision": precision, "recall": recall, "f1": f1,
            "accuracy": _ratio(tp + tn, tp + fp + fn + tn),
            "meanBlastRadiusJaccard": round(sum(jaccards) / len(jaccards), 4) if jaccards else None,
            "scenariosWithExactSensitiveBlastRadius": exact,
            "scenarioCount": len(rows)}
