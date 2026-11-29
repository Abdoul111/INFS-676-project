import unittest
from unittest.mock import patch

from web.app import app


def evaluate_graph(graph, policy):
    blocked = [
        edge
        for edge in graph["edges"]
        if policy["enforceApprovedSecretReaders"]
        and edge.get("relation") == "can_read_secret"
        and edge.get("serviceAccount") not in policy["approvedServiceAccounts"]
    ]
    blocked_signatures = {
        (edge["source"], edge["relation"], edge["target"], edge.get("roleBinding"))
        for edge in blocked
    }
    allowed = [
        edge
        for edge in graph["edges"]
        if (
            edge["source"],
            edge["relation"],
            edge["target"],
            edge.get("roleBinding"),
        )
        not in blocked_signatures
    ]
    return allowed, blocked


class PolicyLabTests(unittest.TestCase):
    def setUp(self):
        app.config["TESTING"] = True
        self.client = app.test_client()

    def request_policy(self, scenario_id, approved_accounts):
        return self.client.post(
            "/api/policy/evaluate",
            json={
                "scenarioId": scenario_id,
                "enforceApprovedSecretReaders": True,
                "approvedServiceAccounts": approved_accounts,
            },
        )

    @patch("web.app.evaluate_opa", side_effect=evaluate_graph)
    def test_vulnerable_policy_blocks_secret_path_but_keeps_independent_s3_path(self, _evaluate):
        response = self.request_policy(
            "vulnerable", ["service-account:cloud-twin:api-sa"]
        )

        self.assertEqual(response.status_code, 200)
        report = response.get_json()
        self.assertGreater(report["before"]["secretPathCount"], 0)
        self.assertEqual(report["after"]["secretPathCount"], 0)
        self.assertGreater(report["before"]["s3ObjectPathCount"], 0)
        self.assertEqual(
            report["before"]["s3ObjectPathCount"],
            report["after"]["s3ObjectPathCount"],
        )
        self.assertEqual(len(report["graph"]["blockedEdges"]), 1)
        secret_edge = report["before"]["secretPaths"][0]["edges"][-1]
        self.assertEqual(secret_edge["role"], "vulnerable-role")
        self.assertEqual(secret_edge["roleBinding"], "vulnerable-binding")
        after_secret_edges = [
            edge
            for edge in report["graph"]["after"]["edges"]
            if edge.get("relation") == "can_read_secret"
        ]
        self.assertGreater(report["before"]["secretPathCount"], 0)
        self.assertFalse(after_secret_edges)
        self.assertTrue(_evaluate.called)

    @patch("web.app.evaluate_opa", side_effect=evaluate_graph)
    def test_approving_web_service_account_restores_secret_path(self, _evaluate):
        response = self.request_policy(
            "vulnerable", ["service-account:cloud-twin:web-sa"]
        )

        self.assertEqual(response.status_code, 200)
        report = response.get_json()
        self.assertGreater(report["after"]["secretPathCount"], 0)
        self.assertEqual(report["graph"]["blockedEdges"], [])
        self.assertTrue(_evaluate.called)

    @patch("web.app.evaluate_opa", side_effect=evaluate_graph)
    def test_restricted_scenario_has_no_secret_path_before_or_after_policy(self, _evaluate):
        response = self.request_policy(
            "restricted", ["service-account:cloud-twin:api-sa"]
        )

        self.assertEqual(response.status_code, 200)
        report = response.get_json()
        self.assertEqual(report["before"]["secretPathCount"], 0)
        self.assertEqual(report["after"]["secretPathCount"], 0)
        self.assertEqual(report["graph"]["blockedEdges"], [])
        self.assertTrue(_evaluate.called)

    @patch("web.app.evaluate_opa", side_effect=evaluate_graph)
    def test_mixed_scenario_blocks_kubernetes_secret_but_keeps_sensitive_s3(self, _evaluate):
        response = self.request_policy(
            "mixed", ["service-account:cloud-twin:api-sa"]
        )

        self.assertEqual(response.status_code, 200)
        report = response.get_json()
        self.assertEqual(report["before"]["secretPathCount"], 1)
        self.assertEqual(report["after"]["secretPathCount"], 0)
        self.assertGreater(report["after"]["s3ObjectPathCount"], 0)
        self.assertTrue(_evaluate.called)

    @patch("web.app.evaluate_opa", side_effect=evaluate_graph)
    def test_wildcard_rbac_blocks_all_modeled_secrets_until_web_account_is_approved(self, _evaluate):
        blocked = self.request_policy(
            "wildcard", ["service-account:cloud-twin:api-sa"]
        )

        self.assertEqual(blocked.status_code, 200)
        blocked_report = blocked.get_json()
        self.assertEqual(blocked_report["before"]["secretPathCount"], 3)
        self.assertEqual(blocked_report["after"]["secretPathCount"], 0)
        self.assertEqual(len(blocked_report["graph"]["blockedEdges"]), 3)

        allowed = self.request_policy(
            "wildcard", ["service-account:cloud-twin:web-sa"]
        )

        self.assertEqual(allowed.status_code, 200)
        allowed_report = allowed.get_json()
        self.assertEqual(allowed_report["after"]["secretPathCount"], 3)
        self.assertEqual(allowed_report["graph"]["blockedEdges"], [])
        self.assertTrue(_evaluate.called)

    @patch("web.app.evaluate_opa", side_effect=evaluate_graph)
    def test_cross_namespace_binding_only_exposes_shared_namespace_secrets(self, _evaluate):
        response = self.request_policy(
            "cross-namespace", ["service-account:cloud-twin:api-sa"]
        )

        self.assertEqual(response.status_code, 200)
        report = response.get_json()
        self.assertEqual(report["before"]["secretPathCount"], 2)
        self.assertEqual(report["after"]["secretPathCount"], 0)
        self.assertEqual(len(report["graph"]["blockedEdges"]), 2)
        self.assertTrue(
            all(
                path["nodes"][-1].startswith("secret:shared-secrets:")
                for path in report["before"]["secretPaths"]
            )
        )
        self.assertTrue(
            all(
                path["edges"][-1]["crossNamespace"]
                for path in report["before"]["secretPaths"]
            )
        )
        self.assertTrue(_evaluate.called)

    def test_policy_scenarios_include_the_new_vulnerability_fixtures(self):
        response = self.client.get("/api/policy/scenarios")

        self.assertEqual(response.status_code, 200)
        scenarios = {
            scenario["scenarioId"]: scenario
            for scenario in response.get_json()["scenarios"]
        }
        self.assertIn("wildcard", scenarios)
        self.assertIn("cross-namespace", scenarios)
        self.assertIn(
            "service-account:cloud-twin:web-sa",
            scenarios["cross-namespace"]["serviceAccounts"],
        )

    def test_rejects_approved_service_account_not_in_scenario(self):
        response = self.request_policy(
            "vulnerable", ["service-account:other:unknown"]
        )

        self.assertEqual(response.status_code, 400)
        self.assertIn("selected scenario", response.get_json()["error"])

    def test_rejects_non_string_scenario_id(self):
        response = self.client.post(
            "/api/policy/evaluate",
            json={"scenarioId": ["vulnerable"]},
        )

        self.assertEqual(response.status_code, 400)

    def test_scenario_graph_endpoint_returns_reachability_for_active_environment(self):
        response = self.client.get("/api/policy/graph?scenarioId=restricted")

        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        graph = payload["graph"]
        source = graph["reachability"]["workload:cloud-twin:web-pod"]
        self.assertEqual(payload["scenarioId"], "restricted")
        self.assertFalse(
            any(
                path["nodes"][-1].startswith("secret:")
                for path in source["paths"]
            )
        )

    @patch(
        "web.app.load_graph",
        return_value={
            "nodes": [
                {"id": "service-account:team:reader", "type": "service_account"},
                {"id": "service-account:kube-system:controller", "type": "service_account"},
            ],
            "edges": [
                {
                    "source": "service-account:team:reader",
                    "target": "secret:team:settings",
                    "relation": "can_read_secret",
                    "serviceAccount": "service-account:team:reader",
                }
            ],
        },
    )
    def test_snapshot_allow_list_contains_only_modeled_secret_readers(self, _load_graph):
        response = self.client.get("/api/policy/scenarios")

        self.assertEqual(response.status_code, 200)
        snapshot = next(
            scenario
            for scenario in response.get_json()["scenarios"]
            if scenario["scenarioId"] == "snapshot"
        )
        self.assertEqual(snapshot["serviceAccounts"], ["service-account:team:reader"])


if __name__ == "__main__":
    unittest.main()
