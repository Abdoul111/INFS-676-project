"""Semantic prediction model (v2; v3 when ``network=True``).

Kubernetes RBAC follows the documented authorizer: RoleBindings grant only in
their namespace, ClusterRoleBindings everywhere; subjects may be
ServiceAccounts, the equivalent ``system:serviceaccount:`` user, or the
``system:serviceaccounts[:<ns>]`` / ``system:authenticated`` groups; rules
match apiGroups, resources (including subresources and ``*/sub``), verbs and
resourceNames.

AWS IAM evaluation: explicit Deny wins, then any Allow, else implicit deny;
Action/NotAction and Resource/NotResource with ``*``/``?`` wildcards.
Condition blocks are treated over-approximately (an Allow with a condition is
assumed to apply, a Deny with a condition is assumed not to), the usual
conservative choice for attack-path analysis.  Role assumption requires the
target trust policy to admit the caller; same-account trust that names the
caller ARN explicitly is sufficient on its own, trust in the account root
additionally needs an identity-policy Allow.
"""

import fnmatch

from ..universe import (
    iam_id, object_id, sa_id, secret_id, structural_edges, workload_id,
)
from .netpol import connection_allowed


# --------------------------------------------------------------- Kubernetes
def _subject_matches(subject, binding_namespace, namespace, name):
    kind = subject.get("kind")
    if kind == "ServiceAccount":
        return subject.get("name") == name and subject.get("namespace", binding_namespace) == namespace
    if kind == "User":
        return subject.get("name") == f"system:serviceaccount:{namespace}:{name}"
    if kind == "Group":
        return subject.get("name") in (
            "system:serviceaccounts", f"system:serviceaccounts:{namespace}", "system:authenticated",
        )
    return False


def _rule_matches(rule, verb, group, resource, subresource, name):
    if not ({group, "*"} & set(rule.get("apiGroups") or [])):
        return False
    resources = set(rule.get("resources") or [])
    combined = f"{resource}/{subresource}" if subresource else resource
    if not ("*" in resources or combined in resources or (subresource and f"*/{subresource}" in resources)):
        return False
    if not ({verb, "*"} & set(rule.get("verbs") or [])):
        return False
    names = rule.get("resourceNames") or []
    return not names or (name is not None and name in names)


class Rbac:
    def __init__(self, kubernetes):
        self.bindings = kubernetes["bindings"]
        self.roles = {
            (role["kind"], role.get("namespace"), role["name"]): role.get("rules") or []
            for role in kubernetes["roles"]
        }

    def _rules(self, binding):
        ref = binding["roleRef"]
        if ref["kind"] == "Role":
            return self.roles.get(("Role", binding.get("namespace"), ref["name"]), [])
        return self.roles.get(("ClusterRole", None, ref["name"]), [])

    def allowed(self, account, verb, group, resource, subresource=None, namespace=None, name=None):
        account_namespace, account_name = account
        for binding in self.bindings:
            if binding["kind"] == "RoleBinding" and binding.get("namespace") != namespace:
                continue
            if not any(
                _subject_matches(subject, binding.get("namespace"), account_namespace, account_name)
                for subject in binding.get("subjects") or []
            ):
                continue
            if any(
                _rule_matches(rule, verb, group, resource, subresource, name)
                for rule in self._rules(binding)
            ):
                return True
        return False


# ---------------------------------------------------------------------- IAM
def _values(value):
    return value if isinstance(value, list) else [value]


def _wild(pattern, value, case_insensitive=False):
    if case_insensitive:
        pattern, value = pattern.lower(), value.lower()
    return pattern == "*" or fnmatch.fnmatchcase(value, pattern)


def _statement_applies(statement, action, resource):
    if "Action" in statement:
        action_ok = any(_wild(p, action, True) for p in _values(statement["Action"]))
    else:
        action_ok = not any(_wild(p, action, True) for p in _values(statement.get("NotAction", [])))
    if "Resource" in statement:
        resource_ok = any(_wild(p, resource) for p in _values(statement["Resource"]))
    else:
        resource_ok = not any(_wild(p, resource) for p in _values(statement.get("NotResource", [])))
    return action_ok and resource_ok


def identity_decision(documents, action, resource):
    statements = [s for document in documents for s in _values(document.get("Statement", []))]
    matching = [s for s in statements if _statement_applies(s, action, resource)]
    if any(s.get("Effect") == "Deny" and not s.get("Condition") for s in matching):
        return "deny"
    if any(s.get("Effect") == "Allow" for s in matching):
        return "allow"
    return "implicit-deny"


def _trust_decision(trust, caller_arn, account):
    root_arns = {f"arn:aws:iam::{account}:root", account}
    named = root = False
    for statement in _values(trust.get("Statement", [])):
        if not any(_wild(p, "sts:AssumeRole", True) for p in _values(statement.get("Action", []))):
            continue
        principal = statement.get("Principal", {})
        entries = ["*"] if principal == "*" else _values(principal.get("AWS", [])) if isinstance(principal, dict) else []
        hit_named = any(entry == "*" or entry == caller_arn for entry in entries)
        hit_root = any(entry in root_arns for entry in entries)
        if statement.get("Effect") == "Deny" and (hit_named or hit_root):
            return "deny"
        named, root = named or hit_named, root or hit_root
    return "named" if named else "root" if root else "none"


def trust_only_assumption(state, source, target):
    """True when AWS would allow ``source`` to assume ``target`` purely because the
    trust policy names it, without any identity-policy grant.  The cloud sandbox
    denies this case (oracle self-test check ``trust-named-only``)."""
    roles = {iam_id(r["arn"]): r for r in state["cloud"]["roles"]}
    documents = {iam_id(r["arn"]): r["policies"] for r in state["cloud"]["roles"]}
    documents.update({iam_id(u["arn"]): u["policies"] for u in state["cloud"]["users"]})
    if target not in roles or source not in documents:
        return False
    role = roles[target]
    identity = identity_decision(documents[source], "sts:AssumeRole", role["arn"])
    return identity == "implicit-deny" and _trust_decision(
        role["trustPolicy"], source[len("iam:"):], role["arn"].split(":")[4]) == "named"


def predict(state, universe, network):
    kubernetes, cloud = state["kubernetes"], state["cloud"]
    rbac = Rbac(kubernetes)
    accounts = {
        sa_id(a["namespace"], a["name"]): a for a in kubernetes["serviceAccounts"]
    }
    pods = {workload_id(p["namespace"], p["name"]): p for p in kubernetes["pods"]}
    secrets = {secret_id(s["namespace"], s["name"]): s for s in kubernetes["secrets"]}
    documents = {iam_id(r["arn"]): r["policies"] for r in cloud["roles"]}
    documents.update({iam_id(u["arn"]): u["policies"] for u in cloud["users"]})
    roles = {iam_id(r["arn"]): r for r in cloud["roles"]}
    users = {iam_id(u["arn"]): u for u in cloud["users"]}

    def split(node):
        namespace, name = node.split(":", 1)[1].split("/", 1)
        return namespace, name

    predicted = set(structural_edges(state))
    for source, capability, target in universe:
        hit = False
        if capability == "token":
            pod = pods[source]
            account = accounts.get(target, {})
            setting = pod.get("automountServiceAccountToken")
            if setting is None:
                setting = account.get("automountServiceAccountToken")
            hit = setting is not False
        elif capability == "read_secret":
            namespace, name = split(target)
            hit = any(
                rbac.allowed(split(source), verb, "", "secrets", None, namespace, name)
                for verb in ("get", "list", "watch")
            )
        elif capability == "exec":
            namespace, name = split(target)
            hit = rbac.allowed(split(source), "create", "", "pods", "exec", namespace, name)
        elif capability == "create_pod_as":
            namespace, _name = split(target)
            hit = rbac.allowed(split(source), "create", "", "pods", None, namespace, None)
        elif capability == "mint_token":
            namespace, name = split(target)
            hit = rbac.allowed(split(source), "create", "", "serviceaccounts", "token", namespace, name)
        elif capability == "impersonate":
            namespace, name = split(target)
            hit = rbac.allowed(
                split(source), "impersonate", "", "serviceaccounts", None, namespace, name
            ) or rbac.allowed(
                split(source), "impersonate", "", "users", None, None,
                f"system:serviceaccount:{namespace}:{name}",
            )
        elif capability == "secret_creds":
            key_id = secrets[source].get("awsAccessKeyId")
            hit = bool(key_id) and key_id in users[target]["accessKeyIds"]
        elif capability == "assume":
            caller_arn = source[len("iam:"):]
            role = roles[target]
            account = role["arn"].split(":")[4]
            identity = identity_decision(documents[source], "sts:AssumeRole", role["arn"])
            trust = _trust_decision(role["trustPolicy"], caller_arn, account)
            hit = identity != "deny" and (
                trust == "named" or (trust == "root" and identity == "allow")
            )
        elif capability == "read_object":
            bucket, key = target[len("s3:"):].split("/", 1)
            hit = identity_decision(
                documents[source], "s3:GetObject", f"arn:aws:s3:::{bucket}/{key}"
            ) == "allow"
        elif capability.startswith("connect:"):
            if network:
                port = int(capability.split(":", 1)[1])
                hit = connection_allowed(kubernetes, pods[source], pods[target], port)
        if hit:
            predicted.add((source, capability, target))
    return predicted


__all__ = ["predict", "identity_decision", "Rbac", "object_id"]
