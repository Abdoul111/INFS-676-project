"""Minimal Kubernetes access layer.

Administrative actions (apply, collect, cleanup) use ``kubectl`` with the
cluster-admin kubeconfig.  Attacker-side probes use raw HTTPS requests that
carry a ServiceAccount bearer token, so the API server's real authentication,
RBAC authorization and admission chain decide every observed outcome.
"""

import base64
import json
import ssl
import subprocess
import tempfile
import urllib.error
import urllib.request
from pathlib import Path


class KubeError(RuntimeError):
    pass


class Cluster:
    def __init__(self, kubeconfig, context=None):
        self.kubeconfig = str(kubeconfig)
        self.context = context
        raw = json.loads(self.kubectl("config", "view", "--raw", "--minify", "-o", "json"))
        cluster = raw["clusters"][0]["cluster"]
        self.server = cluster["server"]
        ca_data = cluster.get("certificate-authority-data")
        self._ca_file = tempfile.NamedTemporaryFile(prefix="twin-ca-", suffix=".crt", delete=False)
        if ca_data:
            self._ca_file.write(base64.b64decode(ca_data))
        else:
            self._ca_file.write(Path(cluster["certificate-authority"]).read_bytes())
        self._ca_file.close()
        self.ssl = ssl.create_default_context(cafile=self._ca_file.name)
        # Never route lab traffic through an HTTP proxy.
        self._opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=self.ssl)
        )

    # ------------------------------------------------------------ admin side
    def kubectl(self, *args, stdin=None, check=True, timeout=120):
        command = ["kubectl", f"--kubeconfig={self.kubeconfig}"]
        if self.context:
            command.append(f"--context={self.context}")
        command.extend(args)
        result = subprocess.run(
            command, input=stdin, capture_output=True, text=True, timeout=timeout
        )
        if check and result.returncode != 0:
            raise KubeError(f"kubectl {' '.join(args)} failed: {result.stderr.strip()}")
        return result.stdout if check else result

    def get_json(self, *args):
        return json.loads(self.kubectl("get", *args, "-o", "json"))

    def apply(self, manifest_text):
        return self.kubectl("apply", "-f", "-", stdin=manifest_text)

    def version(self):
        data = json.loads(self.kubectl("version", "-o", "json"))
        return data.get("serverVersion", {}).get("gitVersion", "unknown")

    def mint_token(self, namespace, service_account, seconds=3600):
        """Admin-issued token: emulates an attacker who stole the SA token."""
        return self.kubectl(
            "-n", namespace, "create", "token", service_account, f"--duration={seconds}s"
        ).strip()

    # ---------------------------------------------------------- attacker side
    def request(self, method, path, token, body=None, headers=None, timeout=15):
        data = json.dumps(body).encode() if body is not None else None
        request = urllib.request.Request(self.server + path, data=data, method=method)
        request.add_header("Authorization", f"Bearer {token}")
        request.add_header("Accept", "application/json")
        if data is not None:
            request.add_header("Content-Type", "application/json")
        for key, value in (headers or {}).items():
            request.add_header(key, value)
        try:
            with self._opener.open(request, timeout=timeout) as response:
                return response.status, response.read().decode(errors="replace")
        except urllib.error.HTTPError as error:
            return error.code, error.read().decode(errors="replace")

    def close(self):
        Path(self._ca_file.name).unlink(missing_ok=True)
