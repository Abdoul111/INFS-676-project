"""Lab cluster backends.

kind        full lab (real pods + NetworkPolicy enforcement via kindnet);
            used on developer machines and in GitHub Actions.
k3s-docker  control plane only (k3s server with the agent disabled).  Real
            API server authentication, RBAC and admission, but no kubelet:
            pods are admitted and never run.  Used where nested containers
            are unavailable.  Network probes are skipped.
existing    any kubeconfig/context supplied by the user.
"""

import json
import shutil
import subprocess
import time
from pathlib import Path

from . import RESULTS_DIR

STATE_DIR = RESULTS_DIR / ".lab"
K3S_IMAGE = "rancher/k3s:v1.33.1-k3s1"
KIND_NAME = "twin"
CONTAINER = "twin-k3s"
WORKLOAD_IMAGE = "busybox:1.36"


def _run(*args, check=True, timeout=600, **kwargs):
    result = subprocess.run(args, capture_output=True, text=True, timeout=timeout, **kwargs)
    if check and result.returncode != 0:
        raise RuntimeError(f"{' '.join(args)} failed: {result.stderr.strip() or result.stdout.strip()}")
    return result


def _have(binary):
    return shutil.which(binary) is not None


def up(backend):
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    kubeconfig = STATE_DIR / f"{backend}.kubeconfig"
    if backend == "kind":
        clusters = _run("kind", "get", "clusters", check=False).stdout.split()
        if KIND_NAME not in clusters:
            _run("kind", "create", "cluster", "--name", KIND_NAME, "--wait", "180s", timeout=900)
        _run("kind", "export", "kubeconfig", "--name", KIND_NAME, "--kubeconfig", str(kubeconfig))
        _run("docker", "pull", "-q", WORKLOAD_IMAGE, check=False)
        _run("kind", "load", "docker-image", WORKLOAD_IMAGE, "--name", KIND_NAME, check=False)
        return kubeconfig, True
    if backend == "k3s-docker":
        running = _run("docker", "ps", "-q", "-f", f"name=^{CONTAINER}$").stdout.strip()
        if not running:
            _run("docker", "rm", "-f", CONTAINER, check=False)
            _run("docker", "run", "-d", "--name", CONTAINER, "--privileged", "-p", "127.0.0.1:16443:6443",
                 K3S_IMAGE, "server", "--disable-agent", "--tls-san", "127.0.0.1",
                 "--disable", "traefik,metrics-server,local-storage,coredns,servicelb")
        for _ in range(120):
            result = _run("docker", "exec", CONTAINER, "cat", "/etc/rancher/k3s/k3s.yaml", check=False)
            if result.returncode == 0 and "server:" in result.stdout:
                kubeconfig.write_text(result.stdout.replace("https://127.0.0.1:6443", "https://127.0.0.1:16443"))
                ready = _run("kubectl", f"--kubeconfig={kubeconfig}", "get", "--raw", "/readyz", check=False)
                sa = _run("kubectl", f"--kubeconfig={kubeconfig}", "-n", "default", "get", "sa", "default",
                          check=False)
                if ready.returncode == 0 and sa.returncode == 0:
                    return kubeconfig, False
            time.sleep(2)
        raise RuntimeError("k3s control plane did not become ready")
    raise ValueError(f"unknown backend {backend}")


def down(backend):
    if backend == "kind":
        _run("kind", "delete", "cluster", "--name", KIND_NAME, check=False)
    elif backend == "k3s-docker":
        _run("docker", "rm", "-f", CONTAINER, check=False)


def detect_backend():
    """kind if nested containers work here, otherwise control-plane-only k3s."""
    if _have("kind"):
        probe = _run("docker", "run", "--rm", "--privileged", "docker:27-dind", "sh", "-c",
                     "dockerd >/dev/null 2>&1 & sleep 6; docker run --rm busybox:1.36 true",
                     check=False, timeout=180)
        if probe.returncode == 0:
            return "kind"
    return "k3s-docker"


def network_policy_selftest(cluster):
    """Verify the dataplane actually enforces NetworkPolicy before trusting it."""
    namespace = "twin-selftest"
    manifest = f"""
apiVersion: v1
kind: Namespace
metadata: {{name: {namespace}}}
---
apiVersion: v1
kind: Pod
metadata: {{name: server, namespace: {namespace}, labels: {{app: server}}}}
spec:
  terminationGracePeriodSeconds: 0
  containers: [{{name: c, image: {WORKLOAD_IMAGE}, imagePullPolicy: IfNotPresent,
                 command: [sh, -c, "httpd -p 8080 -h /etc; exec sleep 2147483647"]}}]
---
apiVersion: v1
kind: Pod
metadata: {{name: client, namespace: {namespace}}}
spec:
  terminationGracePeriodSeconds: 0
  containers: [{{name: c, image: {WORKLOAD_IMAGE}, imagePullPolicy: IfNotPresent,
                 command: [sleep, "2147483647"]}}]
"""
    cluster.apply(manifest)
    cluster.kubectl("-n", namespace, "wait", "--for=condition=Ready", "pod", "--all", "--timeout=180s",
                    timeout=200)
    ip = json.loads(cluster.kubectl("-n", namespace, "get", "pod", "server", "-o", "json"))["status"]["podIP"]

    def reach():
        return cluster.kubectl("-n", namespace, "exec", "client", "--", "wget", "-q", "-T", "3", "-O",
                               "/dev/null", f"http://{ip}:8080/hostname", check=False).returncode == 0

    before = reach()
    cluster.apply(f"""
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {{name: deny, namespace: {namespace}}}
spec: {{podSelector: {{}}, policyTypes: [Ingress]}}
""")
    time.sleep(5)
    after = reach()
    cluster.kubectl("delete", "namespace", namespace, "--wait=false", check=False)
    return {"reachableWithoutPolicy": before, "reachableWithDenyAll": after,
            "networkPolicyEnforced": before and not after}


def wait_for_workloads(cluster, scenario, dataplane):
    if not scenario.meta.get("workloads"):
        return
    for namespace in {w["namespace"] for w in scenario.meta["workloads"]}:
        if dataplane:
            cluster.kubectl("-n", namespace, "wait", "--for=condition=Ready", "pod", "--all",
                            "--timeout=180s", timeout=200)


def cleanup(cluster, scenario):
    label = f"twin.scenario={scenario.id}"
    cluster.kubectl("delete", "clusterrolebinding,clusterrole", "-l", label, "--ignore-not-found", check=False)
    cluster.kubectl("delete", "namespace", *scenario.namespaces, "--ignore-not-found", "--wait=true",
                    "--timeout=180s", check=False, timeout=200)


def lab_path():
    return Path(STATE_DIR)
