"""Unit tests for the experiment harness (no cluster or cloud needed)."""

import yaml

from twin.metrics import confusion, evaluate
from twin.models import v1, v2
from twin.models.netpol import connection_allowed
from twin.scenario import LABEL, load_all
from twin.universe import build_universe, reachable

ACCT = "123456789012"


def state(**kubernetes):
    base = {"namespaces": [], "serviceAccounts": [], "pods": [], "roles": [], "bindings": [],
            "secrets": [], "networkPolicies": []}
    base.update(kubernetes)
    return {"kubernetes": base, "cloud": {"roles": [], "users": [], "buckets": []}}


def pod(ns, name, sa="default", labels=None, ports=(8080,), automount=None):
    return {"namespace": ns, "name": name, "serviceAccount": sa, "labels": {"app": name, **(labels or {})},
            "ports": list(ports), "automountServiceAccountToken": automount}


def sa(ns, name, automount=None):
    return {"namespace": ns, "name": name, "annotations": {}, "automountServiceAccountToken": automount}


def secret(ns, name):
    return {"namespace": ns, "name": name, "type": "Opaque", "keys": ["k"]}


def predicted(s):
    return v2.predict(s, build_universe(s, include_network=True), network=True)


# ------------------------------------------------------------------ RBAC
def test_resource_names_limit_secret_reads():
    s = state(
        serviceAccounts=[sa("a", "web")], pods=[pod("a", "web", "web")],
        secrets=[secret("a", "tls"), secret("a", "db")],
        roles=[{"kind": "Role", "namespace": "a", "name": "r",
                "rules": [{"apiGroups": [""], "resources": ["secrets"], "resourceNames": ["tls"], "verbs": ["get"]}]}],
        bindings=[{"kind": "RoleBinding", "namespace": "a", "name": "b", "roleRef": {"kind": "Role", "name": "r"},
                   "subjects": [{"kind": "ServiceAccount", "name": "web", "namespace": "a"}]}],
    )
    edges = predicted(s)
    assert ("sa:a/web", "read_secret", "secret:a/tls") in edges
    assert ("sa:a/web", "read_secret", "secret:a/db") not in edges
    # the original builder ignores resourceNames
    assert ("sa:a/web", "read_secret", "secret:a/db") in v1.predict(s)


def test_group_subject_and_rolebinding_scope_of_clusterrole():
    cluster_role = {"kind": "ClusterRole", "name": "reader",
                    "rules": [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["list"]}]}
    s = state(
        serviceAccounts=[sa("a", "x"), sa("b", "y")], pods=[pod("a", "x", "x"), pod("b", "y", "y")],
        secrets=[secret("a", "s1"), secret("b", "s2")], roles=[cluster_role],
        bindings=[{"kind": "RoleBinding", "namespace": "a", "name": "g", "roleRef": {"kind": "ClusterRole", "name": "reader"},
                   "subjects": [{"kind": "Group", "name": "system:serviceaccounts:a"}]}],
    )
    edges = predicted(s)
    assert ("sa:a/x", "read_secret", "secret:a/s1") in edges
    assert ("sa:a/x", "read_secret", "secret:b/s2") not in edges  # RoleBinding is namespaced
    assert ("sa:b/y", "read_secret", "secret:a/s1") not in edges  # group is namespace-specific


def test_automount_precedence_pod_overrides_service_account():
    s = state(serviceAccounts=[sa("a", "off", automount=False)],
              pods=[pod("a", "p1", "off"), pod("a", "p2", "off", automount=True)])
    edges = predicted(s)
    assert ("workload:a/p1", "token", "sa:a/off") not in edges
    assert ("workload:a/p2", "token", "sa:a/off") in edges


# ------------------------------------------------------------------- IAM
def test_identity_policy_semantics():
    docs = [{"Statement": [
        {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::d/*"},
        {"Effect": "Deny", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::d/fin/*"},
        {"Effect": "Allow", "NotAction": "s3:DeleteObject", "Resource": "arn:aws:s3:::e/*"},
    ]}]
    assert v2.identity_decision(docs, "s3:GetObject", "arn:aws:s3:::d/x") == "allow"
    assert v2.identity_decision(docs, "s3:GetObject", "arn:aws:s3:::d/fin/x") == "deny"
    assert v2.identity_decision(docs, "s3:GetObject", "arn:aws:s3:::e/x") == "allow"
    assert v2.identity_decision(docs, "s3:DeleteObject", "arn:aws:s3:::e/x") == "implicit-deny"


def test_assume_role_requires_trust():
    web, admin, ci = (f"arn:aws:iam::{ACCT}:role/{n}" for n in ("web", "admin", "ci"))
    allow_assume = [{"Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": admin}]}]
    s = state()
    s["cloud"]["roles"] = [
        {"name": "web", "arn": web, "trustPolicy": {"Statement": []}, "policies": allow_assume},
        {"name": "ci", "arn": ci, "trustPolicy": {"Statement": []}, "policies": allow_assume},
        {"name": "admin", "arn": admin, "policies": [],
         "trustPolicy": {"Statement": [{"Effect": "Allow", "Principal": {"AWS": ci}, "Action": "sts:AssumeRole"}]}},
    ]
    edges = predicted(s)
    assert (f"iam:{ci}", "assume", f"iam:{admin}") in edges
    assert (f"iam:{web}", "assume", f"iam:{admin}") not in edges


# --------------------------------------------------------------- network
def test_network_policy_ports_selectors_and_egress():
    pods = [pod("p", "web", ports=[8080]), pod("p", "api", ports=[8080, 9090]),
            pod("t", "jump", ports=[22]), pod("g", "guest", ports=[80])]
    kubernetes = {
        "namespaces": [{"name": "p", "labels": {}}, {"name": "t", "labels": {"team": "platform"}},
                       {"name": "g", "labels": {}}],
        "networkPolicies": [
            {"namespace": "p", "name": "deny", "spec": {"podSelector": {}, "policyTypes": ["Ingress"]}},
            {"namespace": "p", "name": "api", "spec": {
                "podSelector": {"matchLabels": {"app": "api"}}, "policyTypes": ["Ingress"],
                "ingress": [{"from": [{"podSelector": {"matchLabels": {"app": "web"}}},
                                      {"namespaceSelector": {"matchLabels": {"team": "platform"}}}],
                             "ports": [{"port": 8080}]}]}},
            {"namespace": "g", "name": "egress", "spec": {"podSelector": {}, "policyTypes": ["Egress"]}},
        ],
    }
    web, api, jump, guest = pods
    assert connection_allowed(kubernetes, web, api, 8080)
    assert not connection_allowed(kubernetes, web, api, 9090)
    assert connection_allowed(kubernetes, jump, api, 8080)
    assert not connection_allowed(kubernetes, api, web, 8080)
    assert connection_allowed(kubernetes, web, guest, 80)
    assert not connection_allowed(kubernetes, guest, jump, 22)


# --------------------------------------------------------------- metrics
def test_confusion_and_blast_radius():
    a, b, c = ("x", "read_secret", "s1"), ("x", "read_secret", "s2"), ("x", "exec", "w")
    result = confusion({a, b}, {a, c}, {a, b, c})
    assert (result["tp"], result["fp"], result["fn"]) == (1, 1, 1)
    assert reachable({("w", "token", "x"), ("x", "exec", "y"), ("y", "token", "z")}, "w") == {"x", "y", "z"}


def test_evaluate_classifies_unmodeled_capabilities():
    s = state(serviceAccounts=[sa("a", "x")], pods=[pod("a", "w", "x")])
    edge = ("sa:a/x", "exec", "workload:a/w")
    result = evaluate("v1", set(), {edge}, {edge}, s, "workload:a/w")
    assert result["falseNegatives"][0]["cause"] == "unmodeled-capability"


# ------------------------------------------------------------- scenarios
def test_all_scenarios_render_with_labels():
    scenarios = load_all()
    assert len(scenarios) >= 15
    for scenario in scenarios:
        documents = list(yaml.safe_load_all(scenario.manifest()))
        assert all(doc["metadata"]["labels"][LABEL] == scenario.id for doc in documents)
        assert scenario.meta["start"] in {f"{w['namespace']}/{w['name']}" for w in scenario.meta["workloads"]}
        assert scenario.meta.get("mitre"), scenario.id


# ------------------------------------------------------------------ STIX
def test_stix_bundle_is_valid_and_contains_attack_flow():
    from twin.stix import scenario_bundle, validate_bundle

    result = {"id": "S99-test", "title": "t", "family": "k8s-rbac", "description": "d", "hypothesis": "h",
              "mitre": ["T1552.007"], "startNode": "workload:a/web",
              "metrics": {m: {"precision": 1.0, "recall": 1.0,
                              "blastRadius": {"jaccard": 1.0, "observedSensitive": ["secret:a/db"]}}
                          for m in ("v1", "v2", "v3")},
              "remediations": [{"id": "S99-R1", "title": "fix", "rationale": "r", "effective": True,
                                "operationallySafe": True, "twinCorrect": True, "mitigation": {"id": "M1026"},
                                "residualSensitive": {"observed": []}, "whatifBlocked": ["read_secret"]}]}
    edges = {"edges": [
        {"source": "workload:a/web", "capability": "token", "target": "sa:a/web", "observed": "allow",
         "predicted_v1": True, "predicted_v2": True, "predicted_v3": True},
        {"source": "sa:a/web", "capability": "read_secret", "target": "secret:a/db", "observed": "allow",
         "predicted_v1": False, "predicted_v2": True, "predicted_v3": True}], "structural": []}
    bundle = scenario_bundle(result, edges, "2026-01-01T00:00:00.000Z", "test")
    validate_bundle(bundle)
    types = [o["type"] for o in bundle["objects"]]
    assert {"attack-flow", "attack-action", "attack-pattern", "course-of-action", "report"} <= set(types)
    actions = [o for o in bundle["objects"] if o["type"] == "attack-action"]
    assert [a["technique_id"] for a in actions] == ["T1190", "T1528", "T1552.007"]


def test_offline_twin_matches_rendered_scenarios():
    from twin.offline import scenario_state

    for scenario in load_all():
        state = scenario_state(scenario)
        names = {p["name"] for p in state["kubernetes"]["pods"]}
        assert names == {w["name"] for w in scenario.meta["workloads"]}
        for fix in scenario.remediations:
            scenario_state(scenario.remediated(fix))
