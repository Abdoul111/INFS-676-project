import argparse
import json
from pathlib import Path


def scenario(name):
    rules = {
        "vulnerable": [
            {"apiGroups": [""], "resources": ["secrets"], "verbs": ["get", "list"]}
        ],
        "restricted": [
            {"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get"]}
        ],
        "mixed": [
            {"apiGroups": [""], "resources": ["secrets"], "verbs": ["get"]}
        ],
        "wildcard": [
            {"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}
        ],
        "cross-namespace": [
            {"apiGroups": [""], "resources": ["secrets"], "verbs": ["get"]}
        ],
    }
    role_namespace = "shared-secrets" if name == "cross-namespace" else "cloud-twin"
    role_names = {
        "vulnerable": "vulnerable-role",
        "restricted": "restricted-role",
        "mixed": "mixed-role",
        "wildcard": "wildcard-reader",
        "cross-namespace": "shared-secret-reader",
    }
    binding_names = {
        "vulnerable": "vulnerable-binding",
        "restricted": "restricted-binding",
        "mixed": "mixed-binding",
        "wildcard": "wildcard-reader-binding",
        "cross-namespace": "shared-secret-reader-binding",
    }
    secret_fixtures = {
        "wildcard": [
            {"name": "sensitive-config", "namespace": "cloud-twin", "type": "Opaque"},
            {"name": "database-credentials", "namespace": "cloud-twin", "type": "Opaque"},
            {
                "name": "registry-auth",
                "namespace": "cloud-twin",
                "type": "kubernetes.io/dockerconfigjson",
            },
        ],
        "cross-namespace": [
            {"name": "production-config", "namespace": "shared-secrets", "type": "Opaque"},
            {
                "name": "billing-db-credentials",
                "namespace": "shared-secrets",
                "type": "Opaque",
            },
            {"name": "local-only-config", "namespace": "cloud-twin", "type": "Opaque"},
        ],
    }
    role_name = role_names[name]
    binding_name = binding_names[name]
    return {
        "collectedAt": "scenario",
        "context": "scenario",
        "kubernetes": {
            "serviceAccounts": [
                {"name": "web-sa", "namespace": "cloud-twin", "annotations": {}},
                {"name": "api-sa", "namespace": "cloud-twin", "annotations": {}},
            ],
            "workloads": [
                {
                    "name": "web-pod",
                    "namespace": "cloud-twin",
                    "serviceAccount": "web-sa",
                    "tier": "public",
                },
                {
                    "name": "api-pod",
                    "namespace": "cloud-twin",
                    "serviceAccount": "api-sa",
                    "tier": "private",
                },
            ],
            "roles": [
                {
                    "kind": "Role",
                    "name": role_name,
                    "namespace": role_namespace,
                    "rules": rules[name],
                }
            ],
            "roleBindings": [
                {
                    "name": binding_name,
                    "namespace": role_namespace,
                    "roleRef": {"kind": "Role", "name": role_name},
                    "subjects": [
                        {
                            "kind": "ServiceAccount",
                            "name": "web-sa",
                            "namespace": "cloud-twin",
                        }
                    ],
                }
            ],
            "secrets": secret_fixtures.get(
                name,
                [
                    {
                        "name": "sensitive-config",
                        "namespace": "cloud-twin",
                        "type": "Opaque",
                    }
                ],
            ),
        },
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("data/scenarios"),
        help="Directory receiving one JSON snapshot per scenario",
    )
    args = parser.parse_args()
    for name in ("vulnerable", "restricted", "mixed", "wildcard", "cross-namespace"):
        scenario_dir = args.output / name
        scenario_dir.mkdir(parents=True, exist_ok=True)
        path = scenario_dir / "kubernetes-state.json"
        path.write_text(json.dumps(scenario(name), indent=2), encoding="utf-8")
        print(f"Generated {name}: {path}")


if __name__ == "__main__":
    main()
