"""Seeded random scenario generator.

Used for two experiments:

* generalization: small random configurations executed against the real
  oracle (``python -m twin run --generated 20``), so the models are tested on
  configurations nobody hand-wrote;
* scalability: large synthetic clusters evaluated offline with the twin
  (``python -m twin scale``), measuring how prediction cost grows.

Every random choice comes from a pool of realistic building blocks (RBAC rule
templates, binding subject kinds, NetworkPolicy shapes, IAM statements) so a
generated configuration mixes the same semantics as the hand-written corpus
in combinations nobody chose.
"""

import copy
import random

from .scenario import Scenario

RULE_TEMPLATES = [
    [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["get"]}],
    [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["list"]}],
    [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["get"], "resourceNames": ["{secret}"]}],
    [{"apiGroups": [""], "resources": ["configmaps", "pods"], "verbs": ["get", "list"]}],
    [{"apiGroups": [""], "resources": ["pods/exec"], "verbs": ["create"]}],
    [{"apiGroups": [""], "resources": ["pods/exec"], "verbs": ["get"]}],
    [{"apiGroups": [""], "resources": ["pods"], "verbs": ["create"]}],
    [{"apiGroups": [""], "resources": ["serviceaccounts/token"], "verbs": ["create"], "resourceNames": ["{sa}"]}],
    [{"apiGroups": [""], "resources": ["serviceaccounts"], "verbs": ["impersonate"], "resourceNames": ["{sa}"]}],
    [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["get"]}],
]
PORTS = [8080, 9090, 5432]


class GeneratedScenario(Scenario):
    def __init__(self, meta, extra, cloud):  # noqa: super().__init__ reads files; build directly
        self.path = None
        self.meta, self.extra, self.cloud = meta, extra, cloud
        self.id = meta["id"]
        self.remediations, self.remediation = [], None


def generate(seed, namespaces=3, workloads=3, extra_accounts=1, secrets=2, cloud=True):
    rng = random.Random(seed)
    sid = f"G{seed:03d}-generated"
    prefix = f"gen-{seed}"
    ns_names = [f"{prefix}-n{i}" for i in range(namespaces)]
    meta = {"id": sid, "title": f"Generated configuration (seed {seed})", "family": "generated",
            "classification": "generated", "requires": [],
            "description": f"Random configuration: {namespaces} namespaces, {workloads} workloads each, seed {seed}.",
            "hypothesis": "Model accuracy on configurations nobody hand-wrote.",
            "mitre": ["T1552.007", "T1609", "T1210", "T1530"],
            "namespaces": [{"name": n, "labels": {"team": rng.choice(["payments", "platform", "guest"])}}
                           for n in ns_names],
            "serviceAccounts": [], "workloads": []}
    extra, accounts, secret_names, pods = [], [], [], []
    for ns in ns_names:
        for w in range(workloads):
            sa = f"w{w}-sa"
            meta["serviceAccounts"].append({"namespace": ns, "name": sa})
            workload = {"namespace": ns, "name": f"w{w}", "serviceAccount": sa,
                        "ports": rng.sample(PORTS, rng.randint(1, 2)),
                        "labels": {"tier": rng.choice(["public", "private", "data"])}}
            if rng.random() < 0.25:
                workload["automountServiceAccountToken"] = False
            meta["workloads"].append(workload)
            accounts.append((ns, sa))
            pods.append((ns, f"w{w}"))
        for a in range(extra_accounts):
            meta["serviceAccounts"].append({"namespace": ns, "name": f"idle{a}-sa"})
            accounts.append((ns, f"idle{a}-sa"))
        for s in range(secrets):
            name = f"secret-{s}"
            extra.append({"apiVersion": "v1", "kind": "Secret", "metadata": {"name": name, "namespace": ns},
                          "stringData": {"value": "LAB-ONLY"}})
            secret_names.append((ns, name))
    meta["start"] = f"{ns_names[0]}/w0"

    # RBAC: one or two Roles per namespace, bound to random subjects
    for ns in ns_names:
        local_accounts = [a for a in accounts if a[0] == ns]
        local_secrets = [s for s in secret_names if s[0] == ns]
        for r in range(rng.randint(1, 2)):
            template = copy.deepcopy(rng.choice(RULE_TEMPLATES))
            for rule in template:
                rule["resourceNames"] = [n.replace("{secret}", rng.choice(local_secrets)[1])
                                         .replace("{sa}", rng.choice(local_accounts)[1])
                                         for n in rule.get("resourceNames", [])] or None
                if rule["resourceNames"] is None:
                    del rule["resourceNames"]
            role = f"role-{r}"
            extra.append({"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role",
                          "metadata": {"name": role, "namespace": ns}, "rules": template})
            subject_kind = rng.random()
            if subject_kind < 0.15:
                subjects = [{"kind": "Group", "name": f"system:serviceaccounts:{ns}",
                             "apiGroup": "rbac.authorization.k8s.io"}]
            else:
                target = rng.choice(accounts if subject_kind > 0.85 else local_accounts)
                subjects = [{"kind": "ServiceAccount", "name": target[1], "namespace": target[0]}]
            extra.append({"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding",
                          "metadata": {"name": f"bind-{r}", "namespace": ns}, "subjects": subjects,
                          "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": role}})
    if rng.random() < 0.4:
        extra.append({"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole",
                      "metadata": {"name": f"{prefix}-reader"},
                      "rules": [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["list"]}]})
        holder = rng.choice(accounts)
        extra.append({"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding",
                      "metadata": {"name": f"{prefix}-reader"},
                      "subjects": [{"kind": "ServiceAccount", "name": holder[1], "namespace": holder[0]}],
                      "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole",
                                  "name": f"{prefix}-reader"}})

    # Network: each namespace is open, default-deny, or default-deny with random allows
    for ns in ns_names:
        shape = rng.random()
        if shape < 0.35:
            continue
        extra.append({"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
                      "metadata": {"name": "default-deny", "namespace": ns},
                      "spec": {"podSelector": {}, "policyTypes": ["Ingress"]}})
        if shape < 0.8:
            local = [w for w in meta["workloads"] if w["namespace"] == ns]
            target, source = rng.choice(local), rng.choice(local)
            peer = ({"podSelector": {"matchLabels": {"app": source["name"]}}} if rng.random() < 0.6 else
                    {"namespaceSelector": {"matchLabels": {"team": rng.choice(["payments", "platform"])}}})
            extra.append({"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
                          "metadata": {"name": "allow", "namespace": ns},
                          "spec": {"podSelector": {"matchLabels": {"app": target["name"]}}, "policyTypes": ["Ingress"],
                                   "ingress": [{"from": [peer], "ports": [{"protocol": "TCP",
                                                                           "port": rng.choice(target["ports"])}]}]}})

    cloud_spec = {"buckets": [], "roles": [], "users": []}
    if cloud:
        cloud_spec["buckets"] = [{"name": f"{prefix}-data", "sensitive": True, "objects": ["finance/a.csv", "ops/b.csv"]},
                                 {"name": f"{prefix}-public", "objects": ["index.html"]}]
        mapped = rng.sample(accounts, min(2, len(accounts)))
        role_names = [f"{prefix}-r{i}" for i in range(len(mapped))]
        for i, (ns, sa) in enumerate(mapped):
            meta_sa = next(a for a in meta["serviceAccounts"] if a["namespace"] == ns and a["name"] == sa)
            meta_sa["iamRole"] = role_names[i]
            statements = [rng.choice([
                {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{prefix}-data/*"},
                {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{prefix}-data/ops/*"},
                {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"},
                {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{prefix}-public/*"},
            ])]
            if rng.random() < 0.4:
                statements.append({"Effect": "Deny", "Action": "s3:GetObject",
                                   "Resource": f"arn:aws:s3:::{prefix}-data/finance/*"})
            other = role_names[1 - i] if len(role_names) > 1 else None
            if other and rng.random() < 0.6:
                statements.append({"Effect": "Allow", "Action": "sts:AssumeRole",
                                   "Resource": f"arn:aws:iam::${{ACCOUNT}}:role/{other}"})
            trust = []
            if other and rng.random() < 0.5:
                trust.append({"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::${{ACCOUNT}}:role/{other}"},
                              "Action": "sts:AssumeRole"})
            cloud_spec["roles"].append({"name": role_names[i], "irsa": {"namespace": ns, "serviceAccount": sa},
                                        "trust": trust, "policies": [statements]})
        if rng.random() < 0.5:
            ns = rng.choice(ns_names)
            cloud_spec["users"].append({"name": f"{prefix}-ci", "credentialsSecret": {"namespace": ns, "name": "cloud-keys"},
                                        "policies": [[{"Effect": "Allow", "Action": "s3:GetObject",
                                                       "Resource": f"arn:aws:s3:::{prefix}-data/*"}]]})
    return GeneratedScenario(meta, extra, cloud_spec)
