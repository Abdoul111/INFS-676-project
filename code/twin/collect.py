"""Configuration collector: live cluster + cloud sandbox -> state.json.

Secret values are never stored.  For keys that look like an AWS access key ID
the ID itself is recorded (it is an identifier, not a secret) so that a Secret
can be linked to the IAM user that owns the key.
"""

import base64
import re
import time
from datetime import datetime, timezone

ACCESS_KEY_PATTERN = re.compile(r"access[_-]?key[_-]?id", re.IGNORECASE)


def collect_kubernetes(cluster, namespaces):
    state = {
        "namespaces": [],
        "serviceAccounts": [],
        "pods": [],
        "roles": [],
        "bindings": [],
        "secrets": [],
        "networkPolicies": [],
    }
    for item in cluster.get_json("namespaces")["items"]:
        if item["metadata"]["name"] in namespaces:
            state["namespaces"].append(
                {"name": item["metadata"]["name"], "labels": item["metadata"].get("labels", {})}
            )
    for namespace in namespaces:
        for item in cluster.get_json("-n", namespace, "serviceaccounts")["items"]:
            state["serviceAccounts"].append(
                {
                    "namespace": namespace,
                    "name": item["metadata"]["name"],
                    "annotations": item["metadata"].get("annotations", {}),
                    "automountServiceAccountToken": item.get("automountServiceAccountToken"),
                }
            )
        for item in cluster.get_json("-n", namespace, "pods")["items"]:
            spec = item["spec"]
            state["pods"].append(
                {
                    "namespace": namespace,
                    "name": item["metadata"]["name"],
                    "labels": item["metadata"].get("labels", {}),
                    "serviceAccount": spec.get("serviceAccountName", "default"),
                    "automountServiceAccountToken": spec.get("automountServiceAccountToken"),
                    "privileged": any(
                        (c.get("securityContext") or {}).get("privileged") for c in spec["containers"]
                    ),
                    "ports": sorted(
                        {p["containerPort"] for c in spec["containers"] for p in c.get("ports", [])}
                    ),
                    "ip": item.get("status", {}).get("podIP"),
                    "phase": item.get("status", {}).get("phase"),
                }
            )
        for item in cluster.get_json("-n", namespace, "roles")["items"]:
            state["roles"].append(
                {"kind": "Role", "namespace": namespace, "name": item["metadata"]["name"],
                 "rules": item.get("rules") or []}
            )
        for item in cluster.get_json("-n", namespace, "rolebindings")["items"]:
            state["bindings"].append(
                {"kind": "RoleBinding", "namespace": namespace, "name": item["metadata"]["name"],
                 "roleRef": item["roleRef"], "subjects": item.get("subjects") or []}
            )
        for item in cluster.get_json("-n", namespace, "secrets")["items"]:
            if item.get("type") == "kubernetes.io/service-account-token":
                continue
            data = item.get("data") or {}
            secret = {
                "namespace": namespace,
                "name": item["metadata"]["name"],
                "type": item.get("type"),
                "keys": sorted(data),
            }
            for key, value in data.items():
                if ACCESS_KEY_PATTERN.search(key):
                    secret["awsAccessKeyId"] = base64.b64decode(value).decode().strip()
            state["secrets"].append(secret)
        for item in cluster.get_json("-n", namespace, "networkpolicies")["items"]:
            state["networkPolicies"].append(
                {"namespace": namespace, "name": item["metadata"]["name"], "spec": item["spec"]}
            )
    for item in cluster.get_json("clusterroles")["items"]:
        state["roles"].append(
            {"kind": "ClusterRole", "name": item["metadata"]["name"], "rules": item.get("rules") or []}
        )
    for item in cluster.get_json("clusterrolebindings")["items"]:
        state["bindings"].append(
            {"kind": "ClusterRoleBinding", "name": item["metadata"]["name"],
             "roleRef": item["roleRef"], "subjects": item.get("subjects") or []}
        )
    return state


def collect_cloud(sandbox):
    from .cloud import ADMIN_USER

    iam = sandbox.client("iam", sandbox.admin)
    s3 = sandbox.client("s3", sandbox.admin)
    state = {"roles": [], "users": [], "buckets": []}
    for role in iam.list_roles()["Roles"]:
        name = role["RoleName"]
        state["roles"].append(
            {
                "name": name,
                "arn": role["Arn"],
                "trustPolicy": role["AssumeRolePolicyDocument"],
                "policies": [
                    iam.get_role_policy(RoleName=name, PolicyName=policy)["PolicyDocument"]
                    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]
                ],
            }
        )
    for user in iam.list_users()["Users"]:
        name = user["UserName"]
        if name == ADMIN_USER:
            continue
        state["users"].append(
            {
                "name": name,
                "arn": user["Arn"],
                "policies": [
                    iam.get_user_policy(UserName=name, PolicyName=policy)["PolicyDocument"]
                    for policy in iam.list_user_policies(UserName=name)["PolicyNames"]
                ],
                "accessKeyIds": [
                    key["AccessKeyId"]
                    for key in iam.list_access_keys(UserName=name)["AccessKeyMetadata"]
                ],
            }
        )
    for bucket in s3.list_buckets()["Buckets"]:
        name = bucket["Name"]
        tags = {
            tag["Key"]: tag["Value"]
            for tag in s3.get_bucket_tagging(Bucket=name).get("TagSet", [])
        }
        objects = s3.list_objects_v2(Bucket=name).get("Contents", [])
        state["buckets"].append(
            {
                "name": name,
                "classification": tags.get("classification", "internal"),
                "objects": [obj["Key"] for obj in objects],
            }
        )
    return state


def collect(cluster, sandbox, namespaces):
    started = time.perf_counter()
    state = {
        "collectedAt": datetime.now(timezone.utc).isoformat(),
        "scope": {"namespaces": sorted(namespaces)},
        "kubernetes": collect_kubernetes(cluster, namespaces),
        "cloud": collect_cloud(sandbox),
    }
    state["collectionSeconds"] = round(time.perf_counter() - started, 3)
    return state
