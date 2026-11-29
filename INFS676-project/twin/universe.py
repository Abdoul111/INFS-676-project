"""Canonical attack-edge vocabulary and the candidate universe.

An attack edge is ``(source, capability, target)``.  The universe is every
edge that *could* exist in a scenario, derived only from the inventory (which
identities, workloads, secrets, roles and objects exist), never from
permissions.  Models predict a subset; the oracle observes a subset; metrics
compare both over the same universe so false negatives are measurable.

Capabilities
------------
token         workload -> service account   pod holds the SA's API token
read_secret   sa -> secret                  get / list / watch returns the data
exec          sa -> workload                run commands in the pod (pods/exec)
create_pod_as sa -> sa                      create a pod that runs as the other SA
mint_token    sa -> sa                      TokenRequest for the other SA
impersonate   sa -> sa                      act as the other SA via impersonation
irsa          sa -> iam role                workload identity mapping (structural)
secret_creds  secret -> iam user            Secret holds that user's access keys
assume        iam principal -> iam role     sts:AssumeRole succeeds
read_object   iam principal -> s3 object    s3:GetObject succeeds
connect:<p>   workload -> workload          TCP connection to port p succeeds
"""

from collections import deque

STRUCTURAL = {"irsa"}
KUBERNETES_CAPS = {"token", "read_secret", "exec", "create_pod_as", "mint_token", "impersonate"}
CLOUD_CAPS = {"secret_creds", "assume", "read_object"}


def workload_id(namespace, name):
    return f"workload:{namespace}/{name}"


def sa_id(namespace, name):
    return f"sa:{namespace}/{name}"


def secret_id(namespace, name):
    return f"secret:{namespace}/{name}"


def iam_id(arn):
    return f"iam:{arn}"


def object_id(bucket, key):
    return f"s3:{bucket}/{key}"


def capability_family(capability):
    if capability.startswith("connect:"):
        return "network"
    if capability in KUBERNETES_CAPS:
        return "kubernetes"
    if capability in CLOUD_CAPS:
        return "cloud"
    return "structural"


def scoped_service_accounts(state):
    kubernetes = state["kubernetes"]
    used = {(pod["namespace"], pod["serviceAccount"]) for pod in kubernetes["pods"]}
    return [
        account
        for account in kubernetes["serviceAccounts"]
        if account["name"] != "default" or (account["namespace"], account["name"]) in used
    ]


def principals(state):
    cloud = state["cloud"]
    return [role["arn"] for role in cloud["roles"]] + [user["arn"] for user in cloud["users"]]


def build_universe(state, include_network):
    kubernetes, cloud = state["kubernetes"], state["cloud"]
    accounts = scoped_service_accounts(state)
    candidates = []

    for pod in kubernetes["pods"]:
        candidates.append(
            (workload_id(pod["namespace"], pod["name"]), "token",
             sa_id(pod["namespace"], pod["serviceAccount"]))
        )
    for account in accounts:
        source = sa_id(account["namespace"], account["name"])
        for secret in kubernetes["secrets"]:
            candidates.append((source, "read_secret", secret_id(secret["namespace"], secret["name"])))
        for pod in kubernetes["pods"]:
            candidates.append((source, "exec", workload_id(pod["namespace"], pod["name"])))
        for other in accounts:
            if other is account:
                continue
            target = sa_id(other["namespace"], other["name"])
            for capability in ("create_pod_as", "mint_token", "impersonate"):
                candidates.append((source, capability, target))
    users = cloud["users"]
    for secret in kubernetes["secrets"]:
        for user in users:
            candidates.append(
                (secret_id(secret["namespace"], secret["name"]), "secret_creds", iam_id(user["arn"]))
            )
    for principal in principals(state):
        for role in cloud["roles"]:
            if role["arn"] != principal:
                candidates.append((iam_id(principal), "assume", iam_id(role["arn"])))
        for bucket in cloud["buckets"]:
            for key in bucket["objects"]:
                candidates.append((iam_id(principal), "read_object", object_id(bucket["name"], key)))
    if include_network:
        for source in kubernetes["pods"]:
            for target in kubernetes["pods"]:
                if source is target:
                    continue
                for port in target["ports"]:
                    candidates.append(
                        (workload_id(source["namespace"], source["name"]), f"connect:{port}",
                         workload_id(target["namespace"], target["name"]))
                    )
    return candidates


def structural_edges(state):
    """IRSA annotations: given by the platform, not an attacker action."""
    edges = set()
    role_arns = {role["arn"] for role in state["cloud"]["roles"]}
    for account in state["kubernetes"]["serviceAccounts"]:
        arn = (account.get("annotations") or {}).get("eks.amazonaws.com/role-arn")
        if arn and arn in role_arns:
            edges.add((sa_id(account["namespace"], account["name"]), "irsa", iam_id(arn)))
    return edges


def sensitive_nodes(state):
    nodes = {secret_id(s["namespace"], s["name"]) for s in state["kubernetes"]["secrets"]}
    for bucket in state["cloud"]["buckets"]:
        if bucket.get("classification") == "sensitive":
            nodes.update(object_id(bucket["name"], key) for key in bucket["objects"])
    return nodes


def reachable(edges, start):
    """Blast radius: every node reachable from ``start`` over attack edges."""
    adjacency = {}
    for source, _capability, target in edges:
        adjacency.setdefault(source, set()).add(target)
    seen, queue = {start}, deque([start])
    while queue:
        node = queue.popleft()
        for target in adjacency.get(node, ()):
            if target not in seen:
                seen.add(target)
                queue.append(target)
    seen.discard(start)
    return seen


def shortest_paths(edges, start, targets):
    """One shortest attack path (list of edges) from start to each target."""
    adjacency = {}
    for edge in edges:
        adjacency.setdefault(edge[0], []).append(edge)
    parents, queue = {start: None}, deque([start])
    while queue:
        node = queue.popleft()
        for edge in sorted(adjacency.get(node, ())):
            if edge[2] not in parents:
                parents[edge[2]] = edge
                queue.append(edge[2])
    paths = {}
    for target in targets:
        if target not in parents:
            continue
        path, node = [], target
        while parents[node] is not None:
            path.append(parents[node])
            node = parents[node][0]
        paths[target] = list(reversed(path))
    return paths
