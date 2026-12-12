"""Build a twin state from manifests, without deploying anything.

This is the digital twin's "what if" path: the same state format the
collector produces, built from proposed Kubernetes manifests and a cloud
spec.  It lets the models predict the effect of a change *before* it is
applied (remediation experiment) and lets synthetic clusters of any size be
evaluated (scaling experiment).

Cluster-scoped context that is not part of a scenario (built-in ClusterRoles
and ClusterRoleBindings) can be copied from a previously collected state.
"""

import base64
import hashlib
import json

from .cloud import ACCOUNT, expand, trust_statements
from .collect import ACCESS_KEY_PATTERN


def offline_access_key(user_name):
    return "AKIAOFFLINE" + hashlib.sha1(user_name.encode()).hexdigest()[:9].upper()


def _secret_keys(doc):
    values = dict(doc.get("stringData") or {})
    for key, value in (doc.get("data") or {}).items():
        values[key] = base64.b64decode(value).decode(errors="replace")
    return values


def state_from_documents(documents, cloud_spec, namespaces, context=None, access_keys=None):
    """Mimic twin.collect.collect() for manifests that have not been applied."""
    access_keys = access_keys or {}
    kubernetes = {"namespaces": [], "serviceAccounts": [], "pods": [], "roles": [], "bindings": [],
                  "secrets": [], "networkPolicies": []}
    scenario_cluster_objects = set()
    for doc in documents:
        kind, meta = doc["kind"], doc["metadata"]
        namespace = meta.get("namespace")
        if kind == "Namespace":
            labels = {**meta.get("labels", {}), "kubernetes.io/metadata.name": meta["name"]}
            labels.pop("twin.scenario", None)
            kubernetes["namespaces"].append({"name": meta["name"], "labels": labels})
            kubernetes["serviceAccounts"].append({"namespace": meta["name"], "name": "default",
                                                  "annotations": {}, "automountServiceAccountToken": None})
        elif kind == "ServiceAccount":
            kubernetes["serviceAccounts"].append({
                "namespace": namespace, "name": meta["name"], "annotations": meta.get("annotations", {}),
                "automountServiceAccountToken": doc.get("automountServiceAccountToken")})
        elif kind == "Pod":
            spec = doc["spec"]
            kubernetes["pods"].append({
                "namespace": namespace, "name": meta["name"],
                "labels": {k: v for k, v in meta.get("labels", {}).items() if k != "twin.scenario"},
                "serviceAccount": spec.get("serviceAccountName", "default"),
                "automountServiceAccountToken": spec.get("automountServiceAccountToken"),
                "privileged": any((c.get("securityContext") or {}).get("privileged") for c in spec["containers"]),
                "ports": sorted({p["containerPort"] for c in spec["containers"] for p in c.get("ports", [])}),
                "ip": None, "phase": None})
        elif kind in ("Role", "ClusterRole"):
            role = {"kind": kind, "name": meta["name"], "rules": doc.get("rules") or []}
            if kind == "Role":
                role["namespace"] = namespace
            else:
                scenario_cluster_objects.add(("ClusterRole", meta["name"]))
            kubernetes["roles"].append(role)
        elif kind in ("RoleBinding", "ClusterRoleBinding"):
            binding = {"kind": kind, "name": meta["name"], "roleRef": doc["roleRef"],
                       "subjects": doc.get("subjects") or []}
            if kind == "RoleBinding":
                binding["namespace"] = namespace
            else:
                scenario_cluster_objects.add(("ClusterRoleBinding", meta["name"]))
            kubernetes["bindings"].append(binding)
        elif kind == "Secret":
            values = _secret_keys(doc)
            secret = {"namespace": namespace, "name": meta["name"], "type": doc.get("type", "Opaque"),
                      "keys": sorted(values)}
            for key, value in values.items():
                if ACCESS_KEY_PATTERN.search(key):
                    secret["awsAccessKeyId"] = value
            kubernetes["secrets"].append(secret)
        elif kind == "NetworkPolicy":
            kubernetes["networkPolicies"].append({"namespace": namespace, "name": meta["name"], "spec": doc["spec"]})
    if context:  # built-in cluster-scoped RBAC observed in a real cluster
        for role in context["kubernetes"]["roles"]:
            if role["kind"] == "ClusterRole" and ("ClusterRole", role["name"]) not in scenario_cluster_objects \
                    and not role["name"].startswith(("s0", "s1", "gen-")):
                kubernetes["roles"].append(role)
        for binding in context["kubernetes"]["bindings"]:
            if binding["kind"] == "ClusterRoleBinding" \
                    and ("ClusterRoleBinding", binding["name"]) not in scenario_cluster_objects \
                    and not binding["name"].startswith(("s0", "s1", "gen-")):
                kubernetes["bindings"].append(binding)

    cloud = {"roles": [], "users": [], "buckets": []}
    for role in cloud_spec.get("roles", []):
        cloud["roles"].append({
            "name": role["name"], "arn": f"arn:aws:iam::{ACCOUNT}:role/{role['name']}",
            "trustPolicy": {"Version": "2012-10-17", "Statement": trust_statements(role)},
            "policies": [{"Version": "2012-10-17", "Statement": expand(p)} for p in role.get("policies", [])]})
    for user in cloud_spec.get("users", []):
        key = access_keys.get(user["name"], offline_access_key(user["name"]))
        cloud["users"].append({
            "name": user["name"], "arn": f"arn:aws:iam::{ACCOUNT}:user/{user['name']}",
            "policies": [{"Version": "2012-10-17", "Statement": expand(p)} for p in user.get("policies", [])],
            "accessKeyIds": [key]})
    for bucket in cloud_spec.get("buckets", []):
        cloud["buckets"].append({"name": bucket["name"],
                                 "classification": "sensitive" if bucket.get("sensitive") else "internal",
                                 "objects": list(bucket.get("objects", []))})
    return {"collectedAt": "offline", "scope": {"namespaces": sorted(namespaces)},
            "kubernetes": json.loads(json.dumps(kubernetes)), "cloud": cloud}


def credential_secret_docs(scenario, access_keys):
    """Credential Secrets the runner would create, with offline or real key IDs."""
    docs = []
    for user in scenario.cloud.get("users", []):
        target = user.get("credentialsSecret")
        if target:
            docs.append({"apiVersion": "v1", "kind": "Secret",
                         "metadata": {"name": target["name"], "namespace": target["namespace"]},
                         "type": "Opaque",
                         "stringData": {"aws_access_key_id": access_keys.get(user["name"], offline_access_key(user["name"])),
                                        "aws_secret_access_key": "OFFLINE"}})
    return docs


def scenario_state(scenario, context=None, access_keys=None):
    access_keys = access_keys or {}
    docs = scenario.documents(credential_secret_docs(scenario, access_keys))
    return state_from_documents(docs, scenario.cloud, scenario.namespaces, context, access_keys)
