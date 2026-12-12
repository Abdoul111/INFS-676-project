"""moto server with two documented AWS-compatibility patches.

1. Role-session principals.  AWS: a trust policy that names a role ARN admits
   sessions of that role ("arn:aws:sts::<acct>:assumed-role/<role>/<session>").
   moto 5.x compares the literal session ARN, so role chaining always fails.
2. Non-AWS principals.  A trust statement whose Principal has no "AWS" key
   (e.g. only "Service") makes moto raise ``TypeError`` (HTTP 500).  AWS
   simply does not match such a statement for an IAM caller.

Both patches only make the oracle closer to documented AWS behaviour; they are
exercised by the oracle self-test that runs before every experiment.

Usage: python -m twin.moto_server <port>
"""

import re
import sys

from moto.iam import access_control

SESSION = re.compile(r"^arn:(?P<p>[^:]+):sts::(?P<a>\d+):assumed-role/(?P<role>[^/]+)/[^/]+$")

_original_trust = access_control.IAMRequestBase._check_role_trust_relationship


def _check_role_trust_relationship(self, role_arn):
    key = self._access_key
    match = SESSION.match(getattr(key, "arn", "") or "")
    if not match:
        return _original_trust(self, role_arn)
    role_principal = f"arn:{match['p']}:iam::{match['a']}:role/{match['role']}"
    role = self.backend.get_role_by_arn(role_arn)
    policy = access_control.IAMPolicy(role.assume_role_policy_document)
    incoming = access_control.format_incoming_conditional_values(self._data)
    for principal in (key.arn, role_principal):
        result = policy.is_action_permitted(self._action, role_arn, principal, incoming)
        if result == access_control.PermissionResult.PERMITTED:
            return True
    return False


def _check_principal(self, principal):
    expected = self._statement.get("Principal")
    if not expected:
        return True
    if expected == "*":
        return True
    aws = expected.get("AWS") if isinstance(expected, dict) else None
    if aws is None:
        return False
    return aws == "*" or principal == aws or (isinstance(aws, list) and principal in aws)


access_control.IAMRequestBase._check_role_trust_relationship = _check_role_trust_relationship
access_control.IAMPolicyStatement._check_principal = _check_principal


def main():
    from moto.server import main as moto_main

    port = sys.argv[1] if len(sys.argv) > 1 else "5000"
    moto_main(["-H", "127.0.0.1", "-p", port])


if __name__ == "__main__":
    main()
