"""AWS-compatible sandbox with IAM enforcement (moto server).

LocalStack Community does not enforce IAM (verified: an identity with an
explicit ``Deny s3:*`` still reads objects even with ``ENFORCE_IAM=1``), so it
cannot produce negative ground truth.  moto evaluates identity policies,
explicit deny, wildcards, NotAction, object ARNs and role trust policies on
``AssumeRole`` (with two compatibility patches, see ``twin/moto_server.py``).
``selftest()`` measures the sandbox against AWS-documented outcomes before
every experiment, so remaining fidelity gaps are reported, not assumed.

Lifecycle per scenario: reset -> provision with auth disabled -> mint the
credentials each principal legitimately owns -> enable enforcement -> probe.
"""

import json
import os
import socket
import subprocess
import sys
import time
import urllib.request

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

from . import PROJECT_ROOT

ACCOUNT = "123456789012"
REGION = "us-east-1"
ADMIN_USER = "twin-admin"
OIDC_PROVIDER = f"arn:aws:iam::{ACCOUNT}:oidc-provider/kubernetes.default.svc"



def _free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class CloudSandbox:
    def __init__(self, port=None):
        self.port = port or _free_port()
        self.endpoint = f"http://127.0.0.1:{self.port}"
        self.process = None
        self.admin = None
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    # ------------------------------------------------------------ lifecycle
    def start(self):
        env = {**os.environ, "INITIAL_NO_AUTH_ACTION_COUNT": "1000000000"}
        self.process = subprocess.Popen(
            [sys.executable, "-m", "twin.moto_server", str(self.port)],
            env=env,
            cwd=str(PROJECT_ROOT),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        for _ in range(100):
            try:
                self._post("/moto-api/reset", b"")
                return self
            except OSError:
                time.sleep(0.1)
        raise RuntimeError("moto server did not start")

    def stop(self):
        if self.process:
            self.process.terminate()
            self.process.wait(timeout=10)

    def _post(self, path, data, content_type="text/plain"):
        request = urllib.request.Request(
            self.endpoint + path, data=data, method="POST", headers={"Content-Type": content_type}
        )
        with self._opener.open(request, timeout=10) as response:
            return response.read()

    def enforce(self, enabled):
        self._post("/moto-api/reset-auth", b"0" if enabled else b"1000000000")

    def client(self, service, creds=None):
        creds = creds or {"AccessKeyId": "test", "SecretAccessKey": "test"}
        return boto3.client(
            service,
            endpoint_url=self.endpoint,
            region_name=REGION,
            aws_access_key_id=creds["AccessKeyId"],
            aws_secret_access_key=creds["SecretAccessKey"],
            aws_session_token=creds.get("SessionToken"),
            config=Config(retries={"max_attempts": 1}, proxies={}),
        )

    # ---------------------------------------------------------- provisioning
    def provision(self, spec):
        """Create the scenario's cloud resources. Returns {principal_arn: creds}."""
        self._post("/moto-api/reset", b"")
        self.enforce(False)
        iam, s3 = self.client("iam"), self.client("s3")

        iam.create_user(UserName=ADMIN_USER)
        iam.put_user_policy(
            UserName=ADMIN_USER,
            PolicyName="admin",
            PolicyDocument=_doc([{"Effect": "Allow", "Action": "*", "Resource": "*"}]),
        )
        self.admin = iam.create_access_key(UserName=ADMIN_USER)["AccessKey"]

        for bucket in spec.get("buckets", []):
            s3.create_bucket(Bucket=bucket["name"])
            classification = "sensitive" if bucket.get("sensitive") else "internal"
            s3.put_bucket_tagging(
                Bucket=bucket["name"],
                Tagging={"TagSet": [{"Key": "classification", "Value": classification}]},
            )
            for key in bucket.get("objects", []):
                s3.put_object(Bucket=bucket["name"], Key=key, Body=f"lab data: {key}".encode())

        creds = {}
        for role in spec.get("roles", []):
            statements = list(role.get("trust", []))
            if role.get("irsa"):
                namespace, account = role["irsa"]["namespace"], role["irsa"]["serviceAccount"]
                statements.append(
                    {
                        "Effect": "Allow",
                        "Principal": {"Federated": OIDC_PROVIDER},
                        "Action": "sts:AssumeRoleWithWebIdentity",
                        "Condition": {
                            "StringEquals": {
                                "kubernetes.default.svc:sub": f"system:serviceaccount:{namespace}:{account}"
                            }
                        },
                    }
                )
            arn = iam.create_role(
                RoleName=role["name"], AssumeRolePolicyDocument=_doc(_expand(statements))
            )["Role"]["Arn"]
            for index, policy in enumerate(role.get("policies", [])):
                iam.put_role_policy(
                    RoleName=role["name"], PolicyName=f"{role['name']}-p{index}",
                    PolicyDocument=_doc(_expand(policy)),
                )
        for user in spec.get("users", []):
            arn = iam.create_user(UserName=user["name"])["User"]["Arn"]
            for index, policy in enumerate(user.get("policies", [])):
                iam.put_user_policy(
                    UserName=user["name"], PolicyName=f"{user['name']}-p{index}",
                    PolicyDocument=_doc(_expand(policy)),
                )
            creds[arn] = iam.create_access_key(UserName=user["name"])["AccessKey"]
        # Role sessions are minted before enforcement, emulating the identity
        # webhook (IRSA) or instance metadata that hands a workload its role.
        sts = self.client("sts")
        for role in spec.get("roles", []):
            arn = f"arn:aws:iam::{ACCOUNT}:role/{role['name']}"
            creds[arn] = sts.assume_role(RoleArn=arn, RoleSessionName="twin")["Credentials"]
        self.enforce(True)
        return creds

    # ---------------------------------------------------------------- probes
    def probe(self, call):
        try:
            call()
            return "allow", None
        except ClientError as error:
            code = error.response["Error"]["Code"]
            if code in ("AccessDenied", "AccessDeniedException", "InvalidClientTokenId"):
                return "deny", code
            return "error", code


def _expand(statements):
    return json.loads(json.dumps(statements).replace("${ACCOUNT}", ACCOUNT))


def _doc(statements):
    return json.dumps({"Version": "2012-10-17", "Statement": statements})


FIDELITY_CHECKS = [
    # (id, semantic, AWS-documented outcome)
    ("prefix-allow", "Identity Allow on bucket/prefix/* grants an object under the prefix", "allow"),
    ("prefix-outside", "Object outside the allowed prefix is implicitly denied", "deny"),
    ("explicit-deny", "Explicit Deny overrides a matching Allow", "deny"),
    ("notaction-allow", "Allow with NotAction grants actions not listed", "allow"),
    ("notaction-excluded", "Allow with NotAction does not grant the listed action", "deny"),
    ("trust-refuses", "Identity allows AssumeRole but the trust policy does not admit the caller", "deny"),
    ("role-chaining", "Trust policy naming a role admits that role's sessions", "allow"),
    ("service-trust", "Service-only trust does not admit an IAM caller", "deny"),
    ("condition-bool", "Allow conditioned on aws:SecureTransport=true, request over HTTP", "deny"),
    ("bucket-policy", "Bucket policy grants a user that has no identity permission", "allow"),
    ("trust-named-only", "Same-account trust names the caller; caller has no identity permission", "allow"),
]


def selftest(sandbox):
    """Run each fidelity check against the sandbox; returns a list of results."""
    A = ACCOUNT
    spec = {
        "buckets": [{"name": "fid-data", "objects": ["a/x", "b/y", "secret/z"]},
                    {"name": "fid-bpol", "objects": ["k"]}],
        "users": [
            {"name": "fid-user", "policies": [[
                {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::fid-data/a/*"},
                {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::fid-data/secret/*"},
                {"Effect": "Deny", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::fid-data/secret/*"},
                {"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": "*"}]]},
            {"name": "fid-notaction", "policies": [[
                {"Effect": "Allow", "NotAction": ["s3:DeleteObject", "iam:*"], "Resource": "*"}]]},
            {"name": "fid-cond", "policies": [[
                {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*",
                 "Condition": {"Bool": {"aws:SecureTransport": "true"}}}]]},
            {"name": "fid-nobody", "policies": [[
                {"Effect": "Allow", "Action": "ec2:DescribeRegions", "Resource": "*"}]]},
        ],
        "roles": [
            {"name": "fid-refuses", "trust": [{"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{A}:user/fid-nobody"},
                                               "Action": "sts:AssumeRole"}]},
            {"name": "fid-first", "policies": [[{"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": "*"}]],
             "trust": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}]},
            {"name": "fid-second", "trust": [{"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{A}:role/fid-first"},
                                              "Action": "sts:AssumeRole"}]},
        ],
    }
    creds = sandbox.provision(spec)
    sandbox.enforce(False)
    sandbox.client("s3").put_bucket_policy(Bucket="fid-bpol", Policy=json.dumps({
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{A}:user/fid-nobody"},
                                                "Action": "s3:GetObject", "Resource": "arn:aws:s3:::fid-bpol/*"}]}))
    sandbox.enforce(True)
    user = lambda name: creds[f"arn:aws:iam::{A}:user/{name}"]
    role = lambda name: creds[f"arn:aws:iam::{A}:role/{name}"]
    s3 = lambda c: sandbox.client("s3", c)
    sts = lambda c: sandbox.client("sts", c)
    assume = lambda c, name: sts(c).assume_role(RoleArn=f"arn:aws:iam::{A}:role/{name}", RoleSessionName="fid")
    calls = {
        "prefix-allow": lambda: s3(user("fid-user")).get_object(Bucket="fid-data", Key="a/x"),
        "prefix-outside": lambda: s3(user("fid-user")).get_object(Bucket="fid-data", Key="b/y"),
        "explicit-deny": lambda: s3(user("fid-user")).get_object(Bucket="fid-data", Key="secret/z"),
        "notaction-allow": lambda: s3(user("fid-notaction")).get_object(Bucket="fid-data", Key="b/y"),
        "notaction-excluded": lambda: s3(user("fid-notaction")).delete_object(Bucket="fid-data", Key="b/y"),
        "trust-refuses": lambda: assume(user("fid-user"), "fid-refuses"),
        "role-chaining": lambda: assume(role("fid-first"), "fid-second"),
        "service-trust": lambda: assume(user("fid-user"), "fid-first"),
        "condition-bool": lambda: s3(user("fid-cond")).get_object(Bucket="fid-data", Key="a/x"),
        "bucket-policy": lambda: s3(user("fid-nobody")).get_object(Bucket="fid-bpol", Key="k"),
        "trust-named-only": lambda: assume(user("fid-nobody"), "fid-refuses"),
    }
    results = []
    for check_id, semantic, expected in FIDELITY_CHECKS:
        observed, _code = sandbox.probe(calls[check_id])
        results.append({"id": check_id, "semantic": semantic, "aws": expected, "sandbox": observed,
                        "agrees": observed == expected})
    return results
