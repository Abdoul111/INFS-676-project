import importlib.util
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
BUILDER_PATH = ROOT / "scripts" / "pipeline" / "build-attack-graph.py"
SPEC = importlib.util.spec_from_file_location("attack_graph_builder", BUILDER_PATH)
BUILDER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BUILDER)


class AttackGraphTests(unittest.TestCase):
    def test_namespaced_role_binding_only_reaches_secrets_in_its_namespace(self):
        state = {
            "kubernetes": {
                "serviceAccounts": [
                    {"namespace": "cloud-twin", "name": "web-sa"}
                ],
                "workloads": [
                    {
                        "namespace": "cloud-twin",
                        "name": "web-pod",
                        "serviceAccount": "web-sa",
                    }
                ],
                "roles": [
                    {
                        "kind": "Role",
                        "namespace": "shared-secrets",
                        "name": "shared-secret-reader",
                        "rules": [
                            {
                                "apiGroups": [""],
                                "resources": ["secrets"],
                                "verbs": ["get"],
                            }
                        ],
                    }
                ],
                "roleBindings": [
                    {
                        "namespace": "shared-secrets",
                        "name": "shared-secret-reader-binding",
                        "roleRef": {
                            "kind": "Role",
                            "name": "shared-secret-reader",
                        },
                        "subjects": [
                            {
                                "kind": "ServiceAccount",
                                "name": "web-sa",
                                "namespace": "cloud-twin",
                            }
                        ],
                    }
                ],
                "secrets": [
                    {"namespace": "shared-secrets", "name": "shared-config"},
                    {"namespace": "cloud-twin", "name": "local-config"},
                ],
            }
        }
        nodes = []
        edges = []

        BUILDER.build_kubernetes_graph(state, nodes, edges)

        secret_edges = [
            edge for edge in edges if edge["relation"] == "can_read_secret"
        ]
        self.assertEqual(
            [edge["target"] for edge in secret_edges],
            ["secret:shared-secrets:shared-config"],
        )
        self.assertTrue(secret_edges[0]["crossNamespace"])
        self.assertEqual(secret_edges[0]["verbs"], ["get"])

    def test_missing_service_account_references_have_placeholder_nodes(self):
        state = {
            "kubernetes": {
                "workloads": [
                    {
                        "namespace": "kube-system",
                        "name": "kindnet",
                        "serviceAccount": "kindnet",
                    }
                ],
                "serviceAccounts": [],
                "roles": [
                    {
                        "kind": "ClusterRole",
                        "name": "secret-reader",
                        "rules": [
                            {
                                "verbs": ["get"],
                                "resources": ["secrets"],
                            }
                        ],
                    }
                ],
                "roleBindings": [
                    {
                        "namespace": "",
                        "name": "secret-reader",
                        "roleRef": {
                            "kind": "ClusterRole",
                            "name": "secret-reader",
                        },
                        "subjects": [
                            {
                                "kind": "ServiceAccount",
                                "name": "kindnet",
                                "namespace": "kube-system",
                            }
                        ],
                    }
                ],
                "secrets": [{"namespace": "kube-system", "name": "config"}],
            }
        }
        nodes = []
        edges = []

        BUILDER.build_kubernetes_graph(state, nodes, edges)

        node_ids = {node["id"] for node in nodes}
        service_account_id = "service-account:kube-system:kindnet"
        service_account_nodes = [
            node for node in nodes if node["id"] == service_account_id
        ]
        paths = BUILDER.find_paths(
            {"nodes": nodes, "edges": edges},
            "workload:kube-system:kindnet",
            8,
        )

        self.assertEqual(len(service_account_nodes), 1)
        self.assertFalse(service_account_nodes[0]["observed"])
        self.assertTrue(
            all(
                edge["source"] in node_ids and edge["target"] in node_ids
                for edge in edges
            )
        )
        self.assertTrue(
            any(path["nodes"][-1] == "secret:kube-system:config" for path in paths)
        )


if __name__ == "__main__":
    unittest.main()
