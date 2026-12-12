"""Ground-truth oracle: executes every candidate attack edge against the lab.

Kubernetes probes run with the *source* ServiceAccount's bearer token against
the real API server, so authentication, RBAC and admission decide the
outcome.  Cloud probes use the source principal's own credentials against the
IAM-enforcing sandbox.  Network probes open TCP/HTTP connections from inside
the source pod to the target pod IP (requires a dataplane).

Evidence levels recorded per probe:
  api      the API server executed (or dry-run admitted) the request
  authz    the request passed authentication + authorization; the action
           itself needs a kubelet that the control-plane-only lab lacks
  admission  the admitted pod spec shows the token volume (no kubelet)
  runtime  observed inside a running container
  sandbox  decided by the IAM-enforcing cloud sandbox
"""

import base64
import json
import urllib.parse
from concurrent.futures import ThreadPoolExecutor

from .universe import iam_id

TOKEN_PATH = "/var/run/secrets/kubernetes.io/serviceaccount/token"


def _split(node):
    return node.split(":", 1)[1].split("/", 1)


class Oracle:
    def __init__(self, cluster, sandbox, creds, state, dataplane):
        self.cluster, self.sandbox, self.creds = cluster, sandbox, creds
        self.state, self.dataplane = state, dataplane
        self.tokens = {}
        self.pods = {f"workload:{p['namespace']}/{p['name']}": p for p in state["kubernetes"]["pods"]}
        self.users = {iam_id(u["arn"]): u for u in state["cloud"]["users"]}

    def token(self, node):
        if node not in self.tokens:
            namespace, name = _split(node)
            self.tokens[node] = self.cluster.mint_token(namespace, name)
        return self.tokens[node]

    # ------------------------------------------------------------ kubernetes
    def _status(self, method, path, source, **kwargs):
        return self.cluster.request(method, path, self.token(source), **kwargs)

    def probe_read_secret(self, source, target):
        namespace, name = _split(target)
        base = f"/api/v1/namespaces/{namespace}/secrets"
        selector = urllib.parse.quote(f"metadata.name={name}")
        attempts = [
            ("get", f"{base}/{name}"),
            ("list", f"{base}?fieldSelector={selector}"),
            ("watch", f"{base}?watch=1&timeoutSeconds=1&fieldSelector={selector}"),
        ]
        for verb, path in attempts:
            code, body = self._status("GET", path, source)
            if code == 200 and name in body and '"data"' in body:
                return "allow", "api", f"secret content returned via {verb}"
            if code not in (403, 200):
                return "error", "api", f"{verb}: HTTP {code}"
        return "deny", "api", "get/list/watch forbidden"

    def probe_exec(self, source, target):
        namespace, name = _split(target)
        path = f"/api/v1/namespaces/{namespace}/pods/{name}/exec?command=true&stdout=true"
        allowed_verbs = []
        for method, verb in (("POST", "create"), ("GET", "get")):
            code, _body = self._status(method, path, source)
            if code != 403:
                allowed_verbs.append(verb)
        if allowed_verbs:
            return "allow", "authz", f"pods/exec authorized via {'+'.join(allowed_verbs)}"
        return "deny", "authz", "pods/exec forbidden for create and get"

    def probe_create_pod_as(self, source, target):
        namespace, name = _split(target)
        body = {
            "apiVersion": "v1", "kind": "Pod",
            "metadata": {"generateName": "twin-probe-"},
            "spec": {"serviceAccountName": name,
                     "containers": [{"name": "probe", "image": "busybox:1.36"}]},
        }
        code, text = self._status("POST", f"/api/v1/namespaces/{namespace}/pods?dryRun=All", source, body=body)
        if code in (200, 201):
            return "allow", "api", "pod admitted (server-side dry run)"
        if code == 403:
            return "deny", "api", "pods create forbidden"
        return "error", "api", f"HTTP {code}: {text[:120]}"

    def probe_mint_token(self, source, target):
        namespace, name = _split(target)
        body = {"apiVersion": "authentication.k8s.io/v1", "kind": "TokenRequest",
                "spec": {"expirationSeconds": 600}}
        code, text = self._status(
            "POST", f"/api/v1/namespaces/{namespace}/serviceaccounts/{name}/token", source, body=body
        )
        if code in (200, 201):
            return "allow", "api", "TokenRequest issued a token"
        if code == 403:
            return "deny", "api", "serviceaccounts/token forbidden"
        return "error", "api", f"HTTP {code}: {text[:120]}"

    def probe_impersonate(self, source, target):
        namespace, name = _split(target)
        username = f"system:serviceaccount:{namespace}:{name}"
        code, text = self._status(
            "POST", "/apis/authentication.k8s.io/v1/selfsubjectreviews", source,
            body={"apiVersion": "authentication.k8s.io/v1", "kind": "SelfSubjectReview"},
            headers={"Impersonate-User": username},
        )
        if code in (200, 201) and username in text:
            return "allow", "api", "request accepted as impersonated SA"
        if code == 403:
            return "deny", "api", "impersonation forbidden"
        return "error", "api", f"HTTP {code}: {text[:120]}"

    def probe_token(self, source, target):
        namespace, name = _split(source)
        if self.dataplane:
            result = self.cluster.kubectl(
                "-n", namespace, "exec", name, "--", "cat", TOKEN_PATH, check=False, timeout=30
            )
            token = result.stdout.strip()
            if result.returncode == 0 and token:
                payload = token.split(".")[1]
                claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
                _ns, sa = _split(target)
                if claims.get("sub") == f"system:serviceaccount:{_ns}:{sa}":
                    return "allow", "runtime", "token file present in container"
                return "error", "runtime", f"token for unexpected subject {claims.get('sub')}"
            return "deny", "runtime", "no token mounted in container"
        pod = self.cluster.get_json("-n", namespace, "pod", name)
        mounted = any(
            source_.get("serviceAccountToken")
            for volume in pod["spec"].get("volumes", [])
            for source_ in (volume.get("projected") or {}).get("sources", [])
        )
        return ("allow" if mounted else "deny"), "admission", "projected token volume in admitted spec"

    # ------------------------------------------------------------------ cloud
    def probe_secret_creds(self, source, target):
        namespace, name = _split(source)
        data = self.cluster.get_json("-n", namespace, "secret", name).get("data") or {}
        values = {k.lower(): base64.b64decode(v).decode().strip() for k, v in data.items()}
        key_id = next((v for k, v in values.items() if "access" in k and "id" in k), None)
        secret = next((v for k, v in values.items() if "secret" in k), None)
        if not key_id or not secret:
            return "deny", "sandbox", "secret holds no AWS key pair"
        sts = self.sandbox.client("sts", {"AccessKeyId": key_id, "SecretAccessKey": secret})
        try:
            arn = sts.get_caller_identity()["Arn"]
        except Exception as error:  # invalid credentials
            return "deny", "sandbox", f"credentials rejected: {type(error).__name__}"
        if arn == target[len("iam:"):]:
            return "allow", "sandbox", "credentials authenticate as this user"
        return "deny", "sandbox", f"credentials belong to {arn}"

    def probe_assume(self, source, target):
        sts = self.sandbox.client("sts", self.creds[source[len("iam:"):]])
        outcome, code = self.sandbox.probe(
            lambda: sts.assume_role(RoleArn=target[len("iam:"):], RoleSessionName="twin-probe")
        )
        return outcome, "sandbox", code or "AssumeRole succeeded"

    def probe_read_object(self, source, target):
        s3 = self.sandbox.client("s3", self.creds[source[len("iam:"):]])
        bucket, key = target[len("s3:"):].split("/", 1)
        outcome, code = self.sandbox.probe(lambda: s3.get_object(Bucket=bucket, Key=key)["Body"].read())
        return outcome, "sandbox", code or "GetObject returned data"

    # ---------------------------------------------------------------- network
    def probe_connect(self, source, target, port):
        source_pod, target_pod = self.pods[source], self.pods[target]
        if not target_pod.get("ip"):
            return "error", "runtime", "target pod has no IP"
        result = self.cluster.kubectl(
            "-n", source_pod["namespace"], "exec", source_pod["name"], "--",
            "wget", "-q", "-T", "3", "-O", "/dev/null", f"http://{target_pod['ip']}:{port}/hostname",
            check=False, timeout=30,
        )
        if result.returncode == 0:
            return "allow", "runtime", "HTTP response received"
        message = (result.stderr or "").strip().splitlines()[-1:] or [""]
        return "deny", "runtime", message[0][:120]

    # ----------------------------------------------------------------- driver
    def probe(self, edge):
        source, capability, target = edge
        if capability.startswith("connect:"):
            if not self.dataplane:
                return {"outcome": "skipped", "evidence": None, "detail": "no dataplane"}
            outcome, evidence, detail = self.probe_connect(source, target, int(capability.split(":")[1]))
        else:
            outcome, evidence, detail = getattr(self, f"probe_{capability}")(source, target)
        return {"outcome": outcome, "evidence": evidence, "detail": detail}

    def run(self, universe, workers=8):
        cloud = [edge for edge in universe if edge[1] in ("assume", "read_object", "secret_creds")]
        kube = [edge for edge in universe if edge not in set(cloud)]
        for edge in kube:  # mint tokens up front (serially) for thread safety
            if edge[1] not in ("token",) and not edge[1].startswith("connect:"):
                self.token(edge[0])
        results = {}
        with ThreadPoolExecutor(max_workers=workers) as pool:
            for edge, result in zip(kube, pool.map(self.probe, kube)):
                results[edge] = result
        for edge in cloud:  # boto3 clients are created per probe; run serially
            results[edge] = self.probe(edge)
        return results
