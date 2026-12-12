"""Prediction models compared in the experiment.

v1  original project graph builder (scripts/pipeline/build-attack-graph.py),
    used unchanged through an input/output adapter.
v2  semantic identity model: documented Kubernetes RBAC and AWS IAM
    evaluation semantics, but no network layer.
v3  v2 plus Kubernetes NetworkPolicy reachability.
"""

from . import v1, v2

MODELS = {
    "v1": lambda state, universe: v1.predict(state),
    "v2": lambda state, universe: v2.predict(state, universe, network=False),
    "v3": lambda state, universe: v2.predict(state, universe, network=True),
}

DESCRIPTIONS = {
    "v1": "Original builder (identity-only, naive policy matching)",
    "v2": "Documented RBAC + IAM semantics, identity layer only",
    "v3": "v2 + Kubernetes NetworkPolicy reachability",
}
