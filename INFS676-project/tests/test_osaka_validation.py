import importlib.util
import json
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = ROOT / "scripts" / "pipeline" / "validate-osaka-scenarios.py"
SPEC = importlib.util.spec_from_file_location("osaka_validation", SCRIPT_PATH)
validation = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(validation)


class OsakaValidationTests(unittest.TestCase):
    def test_repository_scenarios_are_model_only_and_flag_known_problems(self):
        builder = validation.load_builder(
            ROOT / "scripts" / "pipeline" / "build-attack-graph.py"
        )
        report = validation.build_report(
            validation.read_json(ROOT / "data" / "raw" / "localstack-state.json"),
            validation.read_json(
                ROOT / "data" / "validation" / "scenario-catalog.json"
            ),
            ROOT / "data" / "scenarios",
            ROOT / "data" / "validation" / "observations.json",
            builder,
            run_id="test-model-only",
        )
        scenarios = {item["scenarioId"]: item for item in report["scenarios"]}

        self.assertEqual(report["evidenceLevel"], "MODEL_ONLY")
        self.assertIsNone(report["metrics"]["precision"])
        self.assertEqual(
            scenarios["k8s-vulnerable-rbac"]["predictedReachable"], True
        )
        self.assertEqual(
            scenarios["k8s-restricted-rbac"]["predictedReachable"], False
        )
        self.assertEqual(
            scenarios["k8s-mixed-rbac"]["predictedReachable"], True
        )
        self.assertTrue(scenarios["k8s-mixed-rbac"]["problematic"])
        self.assertTrue(scenarios["cloud-twin-cross-cloud-path"]["problematic"])

    def test_observed_outcomes_score_reachability_and_each_check(self):
        scenarios = [
            {
                "id": "reachable",
                "checks": [
                    {
                        "id": "read",
                        "action": "get",
                        "resource": "secrets",
                        "expectedOutcome": "allow",
                        "requiredForPath": True,
                    }
                ],
                "pathCheckIds": ["read"],
            },
            {
                "id": "blocked",
                "checks": [
                    {
                        "id": "read",
                        "action": "get",
                        "resource": "secrets",
                        "expectedOutcome": "deny",
                        "requiredForPath": True,
                    }
                ],
                "pathCheckIds": ["read"],
            },
        ]
        observations = {
            "schemaVersion": "1.0",
            "observations": [
                {
                    "scenarioId": "reachable",
                    "executedAt": "2026-11-28T12:00:00Z",
                    "environment": "isolated-local-test",
                    "method": "test-runner",
                    "checks": [
                        {
                            "checkId": "read",
                            "observedOutcome": "allow",
                            "evidence": "command exit code 0",
                        }
                    ],
                },
                {
                    "scenarioId": "blocked",
                    "executedAt": "2026-11-28T12:01:00Z",
                    "environment": "isolated-local-test",
                    "method": "test-runner",
                    "checks": [
                        {
                            "checkId": "read",
                            "observedOutcome": "deny",
                            "evidence": "AccessDenied response",
                        }
                    ],
                },
            ],
        }
        with tempfile.TemporaryDirectory() as temp_dir:
            observations_path = Path(temp_dir) / "observations.json"
            observations_path.write_text(json.dumps(observations), encoding="utf-8")
            observations_by_id = validation.load_observations(
                observations_path, scenarios
            )

        self.assertEqual(
            observations_by_id["reachable"]["checksById"]["read"]["observedOutcome"],
            "allow",
        )
        metrics = validation.score_observations(
            [
                {
                    "predictedReachable": True,
                    "observedReachable": True,
                },
                {
                    "predictedReachable": False,
                    "observedReachable": False,
                },
            ]
        )
        self.assertEqual(metrics["truePositive"], 1)
        self.assertEqual(metrics["trueNegative"], 1)
        self.assertEqual(metrics["accuracy"], 1.0)

    def test_partial_observation_is_not_scored_as_a_false_result(self):
        class FakeBuilder:
            @staticmethod
            def build_graph(_state):
                return {
                    "nodes": [
                        {"id": "start", "type": "workload"},
                        {"id": "target", "type": "secret"},
                    ],
                    "edges": [],
                }

            @staticmethod
            def find_paths(_graph, _start, _max_depth):
                return [{"nodes": ["start", "target"], "edges": []}]

        scenario = {
            "id": "partial",
            "title": "Partial evidence",
            "classification": "positive-control",
            "environment": "unit-test",
            "description": "A required path check is missing.",
            "startNode": "start",
            "target": {"types": ["secret"]},
            "expectedReachable": True,
            "checks": [
                {
                    "id": "first",
                    "action": "get",
                    "resource": "secrets",
                    "expectedOutcome": "allow",
                    "requiredForPath": True,
                },
                {
                    "id": "second",
                    "action": "read",
                    "resource": "sensitive-object",
                    "expectedOutcome": "allow",
                    "requiredForPath": True,
                },
            ],
        }
        observation = {
            "checksById": {
                "first": {
                    "observedOutcome": "allow",
                    "evidence": "sanitized success result",
                }
            },
            "executedAt": "2026-11-28T12:00:00Z",
            "environment": "isolated-local-test",
            "method": "test-runner",
        }
        with tempfile.TemporaryDirectory() as temp_dir:
            result = validation.evaluate_scenario(
                scenario,
                {},
                Path(temp_dir),
                {"partial": observation},
                FakeBuilder,
                8,
            )

        self.assertEqual(result["observedStatus"], "PARTIAL")
        self.assertIsNone(result["observedReachable"])
        metrics = validation.score_observations([result])
        self.assertEqual(metrics["observedScenarioCount"], 0)
        self.assertIsNone(metrics["precision"])


if __name__ == "__main__":
    unittest.main()
