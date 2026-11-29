"""Scenario loading and manifest rendering.

A scenario directory contains:
  scenario.yaml  metadata, namespaces, service accounts and workloads
  k8s.yaml       extra Kubernetes objects (RBAC, Secrets, NetworkPolicies)
  cloud.yaml     IAM roles/users and S3 buckets for the cloud sandbox

Workloads are rendered as bare Pods running ``busybox httpd`` on the listed
ports (serving /etc, so ``GET /hostname`` returns 200) plus a Service.
Every rendered object carries the label ``twin.scenario=<id>``.
"""

import copy
from pathlib import Path

import yaml

from . import SCENARIO_DIR

IMAGE = "busybox:1.36"
LABEL = "twin.scenario"


class Scenario:
    def __init__(self, path):
        self.path = Path(path)
        self.meta = yaml.safe_load((self.path / "scenario.yaml").read_text())
        self.id = self.meta["id"]
        extra = self.path / "k8s.yaml"
        self.extra = [d for d in yaml.safe_load_all(extra.read_text()) if d] if extra.exists() else []
        cloud = self.path / "cloud.yaml"
        self.cloud = (yaml.safe_load(cloud.read_text()) or {}) if cloud.exists() else {}
        fixes = self.path / "remediations.yaml"
        self.remediations = (yaml.safe_load(fixes.read_text()) or []) if fixes.exists() else []
        self.remediation = None

    def remediated(self, fix):
        """A copy of this scenario with one remediation applied to its definition.

        fix keys: k8s.delete [{kind, namespace?, name}], k8s.replace (YAML documents
        that replace objects with the same kind/namespace/name or are added),
        workloads / serviceAccounts (field updates matched by namespace+name),
        cloud (top-level keys of cloud.yaml replaced).
        """
        clone = copy.copy(self)
        clone.meta = copy.deepcopy(self.meta)
        clone.cloud = copy.deepcopy(self.cloud)
        clone.remediation = fix
        clone.remediations = []

        def ident(doc):
            meta = doc.get("metadata", {})
            return (doc.get("kind"), meta.get("namespace"), meta.get("name"))

        k8s = fix.get("k8s", {})
        removed = {(d["kind"], d.get("namespace"), d["name"]) for d in k8s.get("delete", [])}
        replacements = [d for d in yaml.safe_load_all(k8s.get("replace", "")) if d]
        replaced = {ident(d) for d in replacements}
        clone.extra = [copy.deepcopy(d) for d in self.extra if ident(d) not in removed | replaced] + replacements
        for section in ("workloads", "serviceAccounts"):
            for patch in fix.get(section, []):
                for item in clone.meta.get(section, []):
                    if item["namespace"] == patch["namespace"] and item["name"] == patch["name"]:
                        item.update(patch.get("set", {}))
                        for key in patch.get("unset", []):
                            item.pop(key, None)
        clone.cloud.update(copy.deepcopy(fix.get("cloud", {})))
        return clone

    @property
    def namespaces(self):
        return [ns["name"] for ns in self.meta["namespaces"]]

    @property
    def needs_dataplane(self):
        return "dataplane" in self.meta.get("requires", [])

    @property
    def start(self):
        return f"workload:{self.meta['start']}"

    def _label(self, obj):
        obj = copy.deepcopy(obj)
        obj.setdefault("metadata", {}).setdefault("labels", {})[LABEL] = self.id
        return obj

    def documents(self, credential_secrets=None):
        from .cloud import ACCOUNT

        docs = []
        for ns in self.meta["namespaces"]:
            docs.append({"apiVersion": "v1", "kind": "Namespace",
                         "metadata": {"name": ns["name"], "labels": dict(ns.get("labels", {}))}})
        for account in self.meta.get("serviceAccounts", []):
            doc = {"apiVersion": "v1", "kind": "ServiceAccount",
                   "metadata": {"name": account["name"], "namespace": account["namespace"]}}
            if account.get("iamRole"):
                doc["metadata"]["annotations"] = {
                    "eks.amazonaws.com/role-arn": f"arn:aws:iam::{ACCOUNT}:role/{account['iamRole']}"
                }
            if "automountServiceAccountToken" in account:
                doc["automountServiceAccountToken"] = account["automountServiceAccountToken"]
            docs.append(doc)
        for workload in self.meta.get("workloads", []):
            ports = workload.get("ports", [8080])
            labels = {"app": workload["name"], **workload.get("labels", {})}
            starts = "; ".join(f"httpd -p {port} -h /etc" for port in ports)
            spec = {
                "serviceAccountName": workload["serviceAccount"],
                "terminationGracePeriodSeconds": 0,
                "containers": [{
                    "name": "app",
                    "image": IMAGE,
                    "imagePullPolicy": "IfNotPresent",
                    "command": ["sh", "-c", f"{starts}; exec sleep 2147483647"],
                    "ports": [{"containerPort": port} for port in ports],
                    **({"securityContext": {"privileged": True}} if workload.get("privileged") else {}),
                }],
            }
            if "automountServiceAccountToken" in workload:
                spec["automountServiceAccountToken"] = workload["automountServiceAccountToken"]
            docs.append({"apiVersion": "v1", "kind": "Pod",
                         "metadata": {"name": workload["name"], "namespace": workload["namespace"],
                                      "labels": labels},
                         "spec": spec})
            docs.append({"apiVersion": "v1", "kind": "Service",
                         "metadata": {"name": workload["name"], "namespace": workload["namespace"]},
                         "spec": {"selector": {"app": workload["name"]},
                                  "ports": [{"name": f"p{p}", "port": p, "targetPort": p} for p in ports]}})
        docs.extend(self.extra)
        for secret in credential_secrets or []:
            docs.append(secret)
        return [self._label(doc) for doc in docs]

    def manifest(self, credential_secrets=None):
        return yaml.safe_dump_all(self.documents(credential_secrets), sort_keys=False)

    def summary(self):
        return {key: self.meta.get(key) for key in
                ("id", "title", "family", "description", "hypothesis", "mitre", "start", "requires")}


def load_all(selection=None, directory=SCENARIO_DIR):
    scenarios = [Scenario(path) for path in sorted(Path(directory).iterdir())
                 if (path / "scenario.yaml").exists()]
    if selection:
        wanted = set(selection)
        scenarios = [s for s in scenarios if s.id in wanted or s.id.split("-")[0] in wanted]
    return scenarios
