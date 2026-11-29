import unittest
from unittest.mock import patch

from web.app import app


def evaluate_graph(graph, policy):
    profile_id = policy.get("profileId", "approved-readers")
    enabled = policy.get("enabled", policy.get("enforceApprovedSecretReaders", True))
    approved_readers = profile_id in {"approved-readers", "defense-in-depth"}
    deny_wildcards = profile_id in {"deny-wildcard-rbac", "defense-in-depth"}
    namespace_boundary = profile_id in {"namespace-boundary", "defense-in-depth"}
    stop_role_chaining = profile_id in {"stop-role-chaining", "defense-in-depth"}
    sensitive_s3_boundary = profile_id in {"sensitive-s3-boundary", "defense-in-depth"}
    nodes = {node["id"]: node for node in graph["nodes"]}

    blocked = [
        edge
        for edge in graph["edges"]
        if enabled
        and (
            (
                approved_readers
                and edge.get("relation") == "can_read_secret"
                and edge.get("serviceAccount") not in policy["approvedServiceAccounts"]
            )
            or (
                deny_wildcards
                and edge.get("relation") == "can_read_secret"
                and (
                    "*" in edge.get("verbs", [])
                    or "*" in edge.get("resources", [])
                )
            )
            or (
                namespace_boundary
                and edge.get("relation") == "can_read_secret"
                and edge.get("crossNamespace") is True
            )
            or (stop_role_chaining and edge.get("relation") == "can_assume_role")
            or (
                sensitive_s3_boundary
                and edge.get("relation") == "can_access"
                and nodes.get(edge.get("target"), {}).get("type") == "s3_bucket"
                and "sensitive"
                in nodes.get(edge.get("target"), {}).get("name", "").lower()
            )
        )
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

    def request_policy(
        self,
        scenario_id,
        approved_accounts,
        profile_id="approved-readers",
        enabled=True,
    ):
        return self.client.post(
            "/api/policy/evaluate",
            json={
                "scenarioId": scenario_id,
                "profileId": profile_id,
                "enabled": enabled,
                "enforceApprovedSecretReaders": enabled,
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

    @patch("web.app.evaluate_opa", side_effect=evaluate_graph)
    def test_wildcard_guardrail_differs_from_identity_allow_list(self, _evaluate):
        baseline = self.request_policy(
            "mixed",
            ["service-account:cloud-twin:api-sa"],
            profile_id="deny-wildcard-rbac",
        )
        self.assertEqual(baseline.status_code, 200)
        self.assertEqual(baseline.get_json()["after"]["secretPathCount"], 1)
        self.assertEqual(baseline.get_json()["graph"]["blockedEdges"], [])

        wildcard = self.request_policy(
            "wildcard",
            ["service-account:cloud-twin:api-sa"],
            profile_id="deny-wildcard-rbac",
        )
        self.assertEqual(wildcard.status_code, 200)
        report = wildcard.get_json()
        self.assertEqual(report["before"]["secretPathCount"], 3)
        self.assertEqual(report["after"]["secretPathCount"], 0)
        self.assertEqual(
            {edge["relation"] for edge in report["graph"]["blockedEdges"]},
            {"can_read_secret"},
        )
        self.assertTrue(_evaluate.called)

    @patch("web.app.evaluate_opa", side_effect=evaluate_graph)
    def test_namespace_guardrail_blocks_cross_namespace_but_keeps_local_reads(self, _evaluate):
        cross_namespace = self.request_policy(
            "cross-namespace",
            ["service-account:cloud-twin:api-sa"],
            profile_id="namespace-boundary",
        )
        self.assertEqual(cross_namespace.status_code, 200)
        self.assertEqual(cross_namespace.get_json()["after"]["secretPathCount"], 0)
        self.assertEqual(len(cross_namespace.get_json()["graph"]["blockedEdges"]), 2)

        local = self.request_policy(
            "vulnerable",
            ["service-account:cloud-twin:api-sa"],
            profile_id="namespace-boundary",
        )
        self.assertEqual(local.status_code, 200)
        self.assertEqual(local.get_json()["after"]["secretPathCount"], 1)
        self.assertEqual(local.get_json()["graph"]["blockedEdges"], [])
        self.assertTrue(_evaluate.called)

    @patch("web.app.evaluate_opa", side_effect=evaluate_graph)
    def test_role_chaining_guardrail_cuts_sensitive_route_but_keeps_public_s3(self, _evaluate):
        response = self.request_policy(
            "snapshot",
            [],
            profile_id="stop-role-chaining",
        )

        self.assertEqual(response.status_code, 200)
        report = response.get_json()
        self.assertGreater(report["before"]["s3ObjectPathCount"], 0)
        self.assertEqual(report["after"]["s3ObjectPathCount"], 0)
        self.assertGreater(report["after"]["publicS3ObjectPathCount"], 0)
        self.assertGreater(report["before"]["roleAssumptionPathCount"], 0)
        self.assertEqual(report["after"]["roleAssumptionPathCount"], 0)
        self.assertTrue(
            all(
                edge["relation"] == "can_assume_role"
                for edge in report["graph"]["blockedEdges"]
            )
        )
        self.assertTrue(_evaluate.called)

    @patch("web.app.evaluate_opa", side_effect=evaluate_graph)
    def test_sensitive_s3_guardrail_keeps_public_bucket_route(self, _evaluate):
        response = self.request_policy(
            "snapshot",
            [],
            profile_id="sensitive-s3-boundary",
        )

        self.assertEqual(response.status_code, 200)
        report = response.get_json()
        self.assertGreater(report["before"]["s3ObjectPathCount"], 0)
        self.assertEqual(report["after"]["s3ObjectPathCount"], 0)
        self.assertGreater(report["after"]["publicS3ObjectPathCount"], 0)
        self.assertTrue(
            all(
                edge["relation"] == "can_access"
                for edge in report["graph"]["blockedEdges"]
            )
        )
        self.assertTrue(_evaluate.called)

    @patch("web.app.evaluate_opa", side_effect=evaluate_graph)
    def test_layered_profile_applies_kubernetes_and_cloud_guardrails(self, _evaluate):
        response = self.request_policy(
            "wildcard",
            ["service-account:cloud-twin:api-sa"],
            profile_id="defense-in-depth",
        )

        self.assertEqual(response.status_code, 200)
        report = response.get_json()
        blocked_relations = {edge["relation"] for edge in report["graph"]["blockedEdges"]}
        self.assertIn("can_read_secret", blocked_relations)
        self.assertIn("can_assume_role", blocked_relations)
        self.assertIn("can_access", blocked_relations)
        self.assertEqual(report["after"]["secretPathCount"], 0)
        self.assertEqual(report["after"]["s3ObjectPathCount"], 0)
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

    def test_policy_profile_catalog_describes_distinct_guardrails(self):
        response = self.client.get("/api/policy/profiles")

        self.assertEqual(response.status_code, 200)
        profiles = {
            profile["profileId"]: profile
            for profile in response.get_json()["profiles"]
        }
        self.assertEqual(
            set(profiles),
            {
                "approved-readers",
                "deny-wildcard-rbac",
                "namespace-boundary",
                "stop-role-chaining",
                "sensitive-s3-boundary",
                "defense-in-depth",
            },
        )
        self.assertNotEqual(
            profiles["deny-wildcard-rbac"]["description"],
            profiles["approved-readers"]["description"],
        )

    def test_rejects_unknown_policy_profile(self):
        response = self.client.post(
            "/api/policy/evaluate",
            json={
                "scenarioId": "vulnerable",
                "profileId": "not-a-policy",
                "enabled": True,
                "approvedServiceAccounts": [],
            },
        )

        self.assertEqual(response.status_code, 400)
        self.assertIn("policy profile", response.get_json()["error"])

    @patch("web.app.evaluate_opa", side_effect=evaluate_graph)
    def test_disabling_a_guardrail_preserves_the_baseline_graph(self, _evaluate):
        response = self.request_policy(
            "wildcard",
            ["service-account:cloud-twin:api-sa"],
            profile_id="deny-wildcard-rbac",
            enabled=False,
        )

        self.assertEqual(response.status_code, 200)
        report = response.get_json()
        self.assertEqual(
            report["before"]["secretPathCount"],
            report["after"]["secretPathCount"],
        )
        self.assertEqual(report["graph"]["blockedEdges"], [])
        self.assertFalse(report["policy"]["enabled"])
        self.assertTrue(_evaluate.called)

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
