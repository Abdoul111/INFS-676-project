"""Kubernetes NetworkPolicy evaluation (pod-to-pod, TCP, pod IPs).

A connection is allowed when the source pod's egress and the destination
pod's ingress both allow it.  A pod is isolated in a direction only when at
least one policy selects it for that direction; then traffic must match at
least one rule of one selecting policy.  ipBlock peers and named ports are not
modeled (documented limitation; the corpus does not rely on them).
"""


def _selector_matches(selector, labels):
    if selector is None:
        return False
    for key, value in (selector.get("matchLabels") or {}).items():
        if labels.get(key) != value:
            return False
    for expression in selector.get("matchExpressions") or []:
        key, operator, values = expression["key"], expression["operator"], expression.get("values", [])
        if operator == "In" and labels.get(key) not in values:
            return False
        if operator == "NotIn" and labels.get(key) in values:
            return False
        if operator == "Exists" and key not in labels:
            return False
        if operator == "DoesNotExist" and key in labels:
            return False
    return True


def _policy_types(spec):
    types = spec.get("policyTypes")
    if types:
        return set(types)
    return {"Ingress", "Egress"} if "egress" in spec else {"Ingress"}


def _peer_matches(peer, policy_namespace, other_pod, namespace_labels):
    pod_selector = peer.get("podSelector")
    namespace_selector = peer.get("namespaceSelector")
    if pod_selector is None and namespace_selector is None:
        return False  # ipBlock-only peer: not modeled
    if namespace_selector is not None:
        if not _selector_matches(namespace_selector, namespace_labels.get(other_pod["namespace"], {})):
            return False
    elif other_pod["namespace"] != policy_namespace:
        return False
    if pod_selector is not None and not _selector_matches(pod_selector, other_pod["labels"]):
        return False
    return True


def _port_matches(ports, port):
    if not ports:
        return True
    for entry in ports:
        if entry.get("protocol", "TCP") != "TCP":
            continue
        start = entry.get("port")
        if start is None:
            return True
        if isinstance(start, int) and start <= port <= entry.get("endPort", start):
            return True
    return False


def _direction_allowed(kubernetes, selected_pod, other_pod, port, direction):
    namespace_labels = {ns["name"]: ns.get("labels", {}) for ns in kubernetes["namespaces"]}
    policy_type, rules_key, peers_key = (
        ("Ingress", "ingress", "from") if direction == "ingress" else ("Egress", "egress", "to")
    )
    selecting = [
        policy for policy in kubernetes["networkPolicies"]
        if policy["namespace"] == selected_pod["namespace"]
        and _selector_matches(policy["spec"].get("podSelector", {}), selected_pod["labels"])
        and policy_type in _policy_types(policy["spec"])
    ]
    if not selecting:
        return True
    for policy in selecting:
        for rule in policy["spec"].get(rules_key) or []:
            peers = rule.get(peers_key)
            if peers and not any(
                _peer_matches(peer, policy["namespace"], other_pod, namespace_labels) for peer in peers
            ):
                continue
            if _port_matches(rule.get("ports"), port):
                return True
    return False


def connection_allowed(kubernetes, source_pod, target_pod, port):
    return _direction_allowed(kubernetes, source_pod, target_pod, port, "egress") and _direction_allowed(
        kubernetes, target_pod, source_pod, port, "ingress"
    )
