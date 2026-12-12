"""Adapter for the original graph builder (baseline model v1).

The builder in ``scripts/pipeline/build-attack-graph.py`` is imported and run
unchanged.  This module only (a) reshapes collected state into the input
format the original PowerShell collectors produced (inline role policies,
Deployments-as-workloads, ClusterRoleBindings with an empty namespace,
ConfigMap-style identity mappings) and (b) translates the resulting graph
into canonical attack edges, using the same traversal semantics as the
original blast-radius search (role -can_access-> bucket -contains-> object).
"""

import importlib.util

from .. import PROJECT_ROOT
from ..universe import iam_id, object_id, sa_id, secret_id, workload_id

BUILDER_PATH = PROJECT_ROOT / "scripts" / "pipeline" / "build-attack-graph.py"
_builder = None


def builder():
    global _builder
    if _builder is None:
        spec = importlib.util.spec_from_file_location("twin_v1_builder", BUILDER_PATH)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        _builder = module
    return _builder


def to_v1_state(state):
    kubernetes, cloud = state["kubernetes"], state["cloud"]
    annotations = {
        (a["namespace"], a["name"]): (a.get("annotations") or {}).get("eks.amazonaws.com/role-arn")
        for a in kubernetes["serviceAccounts"]
    }
    mappings = [
        {
            "workload": pod["name"],
            "namespace": pod["namespace"],
            "serviceAccount": pod["serviceAccount"],
            "roleArn": annotations[(pod["namespace"], pod["serviceAccount"])],
        }
        for pod in kubernetes["pods"]
        if annotations.get((pod["namespace"], pod["serviceAccount"]))
    ]
    return {
        "identityMappings": mappings,
        "roles": [
            {
                "roleName": role["name"],
                "roleArn": role["arn"],
                "trustPolicy": role["trustPolicy"],
                "inlinePolicies": [
                    {"name": f"policy-{index}", "document": document}
                    for index, document in enumerate(role["policies"])
                ],
            }
            for role in cloud["roles"]
        ],
        "buckets": [
            {"name": bucket["name"], "objects": [{"key": key} for key in bucket["objects"]]}
            for bucket in cloud["buckets"]
        ],
        "kubernetes": {
            "serviceAccounts": [
                {"name": a["name"], "namespace": a["namespace"], "annotations": a.get("annotations")}
                for a in kubernetes["serviceAccounts"]
            ],
            "workloads": [
                {"name": p["name"], "namespace": p["namespace"], "serviceAccount": p["serviceAccount"],
                 "tier": p["labels"].get("tier")}
                for p in kubernetes["pods"]
            ],
            "roles": [
                {"kind": r["kind"], "name": r["name"], "rules": r["rules"],
                 **({"namespace": r["namespace"]} if r["kind"] == "Role" else {})}
                for r in kubernetes["roles"]
            ],
            "roleBindings": [
                {"name": b["name"], "namespace": b.get("namespace", ""),
                 "roleRef": {"kind": b["roleRef"]["kind"], "name": b["roleRef"]["name"]},
                 "subjects": b["subjects"]}
                for b in kubernetes["bindings"]
            ],
            "secrets": [
                {"name": s["name"], "namespace": s["namespace"], "type": s["type"]}
                for s in kubernetes["secrets"]
            ],
        },
    }


def _k8s_node(node):
    # v1 ids look like "workload:<ns>:<name>" / "service-account:<ns>:<name>"
    _kind, namespace, name = node.split(":", 2)
    return namespace, name


def predict(state):
    graph = builder().build_graph(to_v1_state(state))
    objects_in = {}
    for edge in graph["edges"]:
        if edge["relation"] == "contains":
            objects_in.setdefault(edge["source"], []).append(edge["target"])
    predicted = set()
    for edge in graph["edges"]:
        relation, source, target = edge["relation"], edge["source"], edge["target"]
        if relation == "uses_service_account" and source.count(":") == 2:
            predicted.add((workload_id(*_k8s_node(source)), "token", sa_id(*_k8s_node(target))))
        elif relation == "can_read_secret":
            predicted.add((sa_id(*_k8s_node(source)), "read_secret", secret_id(*_k8s_node(target))))
        elif relation == "maps_to_role":
            predicted.add((sa_id(*_k8s_node(source)), "irsa", iam_id(target[len("iam-role:"):])))
        elif relation == "can_assume_role":
            predicted.add((iam_id(source[len("iam-role:"):]), "assume", iam_id(target[len("iam-role:"):])))
        elif relation == "can_access":
            for object_node in objects_in.get(target, []):
                bucket, key = object_node[len("s3-object:"):].split("/", 1)
                predicted.add((iam_id(source[len("iam-role:"):]), "read_object", object_id(bucket, key)))
    return predicted
