import argparse
import copy
import importlib.util
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def load_builder(path):
    spec = importlib.util.spec_from_file_location("attack_graph_builder", path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load graph builder: {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def target_matches(node_id, node, target):
    if node_id in target.get("nodeIds", []):
        return True
    return node.get("type") in target.get("types", [])


def load_observations(path, scenarios):
    if not path.exists():
        raise FileNotFoundError(f"Observation file not found: {path}")
    document = read_json(path)
    if document.get("schemaVersion") != "1.0":
        raise ValueError(f"Unsupported observation schema in {path}")

    scenarios_by_id = {scenario["id"]: scenario for scenario in scenarios}
    observations = {}
    for observation in document.get("observations", []):
        scenario_id = observation.get("scenarioId")
        if scenario_id not in scenarios_by_id:
            raise ValueError(f"Observation references unknown scenario: {scenario_id}")
        if scenario_id in observations:
            raise ValueError(f"Duplicate observation for scenario: {scenario_id}")
        if not observation.get("executedAt") or not observation.get("environment"):
            raise ValueError(
                f"Observation {scenario_id} must include executedAt and environment"
            )
        if not observation.get("method"):
            raise ValueError(f"Observation {scenario_id} must include a method")

        scenario_checks = {
            check["id"]: check for check in scenarios_by_id[scenario_id].get("checks", [])
        }
        observed_checks = {}
        for check in observation.get("checks", []):
            check_id = check.get("checkId")
            if check_id not in scenario_checks:
                raise ValueError(
                    f"Observation {scenario_id} references unknown check: {check_id}"
                )
            if check_id in observed_checks:
                raise ValueError(
                    f"Observation {scenario_id} repeats check: {check_id}"
                )
            if check.get("observedOutcome") not in {"allow", "deny"}:
                raise ValueError(
                    f"Observation {scenario_id}/{check_id} needs observedOutcome "
                    "of 'allow' or 'deny'"
                )
            if not check.get("evidence"):
                raise ValueError(
                    f"Observation {scenario_id}/{check_id} must include evidence"
                )
            observed_checks[check_id] = check
        observations[scenario_id] = {
            **observation,
            "checksById": observed_checks,
        }
    return observations


def score_observations(scenarios):
    observed = [
        scenario
        for scenario in scenarios
        if scenario["observedReachable"] is not None
    ]
    true_positive = sum(
        scenario["predictedReachable"] and scenario["observedReachable"]
        for scenario in observed
    )
    false_positive = sum(
        scenario["predictedReachable"] and not scenario["observedReachable"]
        for scenario in observed
    )
    false_negative = sum(
        not scenario["predictedReachable"] and scenario["observedReachable"]
        for scenario in observed
    )
    true_negative = sum(
        not scenario["predictedReachable"] and not scenario["observedReachable"]
        for scenario in observed
    )

    def ratio(numerator, denominator):
        return round(numerator / denominator, 4) if denominator else None

    total = len(observed)
    return {
        "observedScenarioCount": total,
        "truePositive": true_positive,
        "falsePositive": false_positive,
        "falseNegative": false_negative,
        "trueNegative": true_negative,
        "precision": ratio(true_positive, true_positive + false_positive),
        "recall": ratio(true_positive, true_positive + false_negative),
        "accuracy": ratio(true_positive + true_negative, total),
    }


def evaluate_scenario(
    scenario, base_state, scenario_dir, observations_by_id, builder, max_depth
):
    state = copy.deepcopy(base_state)
    fixture = scenario.get("fixture")
    if fixture:
        fixture_path = scenario_dir / fixture
        fixture_state = read_json(fixture_path)
        state["kubernetes"] = fixture_state.get("kubernetes", {})

    graph = builder.build_graph(state)
    nodes = {node["id"]: node for node in graph.get("nodes", [])}
    start_node = scenario["startNode"]
    if start_node not in nodes:
        raise ValueError(
            f"Scenario {scenario['id']} start node is missing from its graph: "
            f"{start_node}"
        )

    target = scenario["target"]
    paths = builder.find_paths(graph, start_node, max_depth)
    target_paths = [
        path
        for path in paths
        if path["nodes"][-1] in nodes
        and target_matches(path["nodes"][-1], nodes[path["nodes"][-1]], target)
    ]
    predicted_reachable = bool(target_paths)
    expected_reachable = scenario["expectedReachable"]

    observation = observations_by_id.get(scenario["id"])
    observed_checks = observation["checksById"] if observation else {}
    check_results = []
    for check in scenario.get("checks", []):
        observed_check = observed_checks.get(check["id"])
        observed_outcome = (
            observed_check["observedOutcome"] if observed_check else None
        )
        check_results.append(
            {
                "checkId": check["id"],
                "action": check["action"],
                "resource": check["resource"],
                "expectedOutcome": check["expectedOutcome"],
                "observedOutcome": observed_outcome,
                "status": (
                    "NOT_RUN"
                    if observed_outcome is None
                    else "MATCH"
                    if observed_outcome == check["expectedOutcome"]
                    else "MISMATCH"
                ),
                "evidence": observed_check.get("evidence", "") if observed_check else "",
                "requiredForPath": check.get("requiredForPath", False),
            }
        )

    required_checks = [
        check
        for check in scenario.get("checks", [])
        if check.get("requiredForPath", False)
    ]
    required_outcomes = [
        observed_checks.get(check["id"], {}).get("observedOutcome")
        for check in required_checks
    ]
    if not required_checks or all(outcome is not None for outcome in required_outcomes):
        observed_reachable = bool(
            required_checks
            and all(outcome == "allow" for outcome in required_outcomes)
        )
        observed_status = (
            "MATCH" if observed_reachable == predicted_reachable else "MISMATCH"
        )
    elif any(outcome is not None for outcome in required_outcomes) or any(
        check["observedOutcome"] is not None for check in check_results
    ):
        observed_reachable = None
        observed_status = "PARTIAL"
    else:
        observed_reachable = None
        observed_status = "NOT_RUN"

    return {
        "scenarioId": scenario["id"],
        "title": scenario["title"],
        "classification": scenario["classification"],
        "environment": scenario["environment"],
        "description": scenario["description"],
        "startNode": start_node,
        "target": target,
        "expectedReachable": expected_reachable,
        "predictedReachable": predicted_reachable,
        "modelStatus": "PASS" if predicted_reachable == expected_reachable else "FAIL",
        "observedReachable": observed_reachable,
        "observedStatus": observed_status,
        "evidenceStatus": (
            "OBSERVED"
            if observed_status in {"MATCH", "MISMATCH"}
            else observed_status
        ),
        "problematic": scenario.get("problematic", False),
        "problemNotes": scenario.get("problemNotes", []),
        "predictedPathCount": len(target_paths),
        "predictedPaths": [
            {
                "nodes": path["nodes"],
                "relations": [edge["relation"] for edge in path["edges"]],
            }
            for path in target_paths[:5]
        ],
        "checks": check_results,
        "observation": (
            {
                "executedAt": observation["executedAt"],
                "environment": observation["environment"],
                "method": observation["method"],
            }
            if observation
            else None
        ),
    }


def build_report(
    base_state,
    catalog,
    scenario_dir,
    observations_document,
    builder,
    max_depth=8,
    run_id=None,
):
    scenarios_catalog = catalog.get("scenarios", [])
    if not scenarios_catalog:
        raise ValueError("Scenario catalog must contain at least one scenario")
    scenario_ids = [scenario["id"] for scenario in scenarios_catalog]
    if len(scenario_ids) != len(set(scenario_ids)):
        raise ValueError("Scenario catalog contains duplicate scenario IDs")
    observations_path = observations_document
    observations_by_id = load_observations(observations_path, scenarios_catalog)
    evaluated = [
        evaluate_scenario(
            scenario,
            base_state,
            scenario_dir,
            observations_by_id,
            builder,
            max_depth,
        )
        for scenario in scenarios_catalog
    ]

    model_pass_count = sum(item["modelStatus"] == "PASS" for item in evaluated)
    model_fail_count = len(evaluated) - model_pass_count
    observed_count = sum(
        item["observedStatus"] in {"MATCH", "MISMATCH"} for item in evaluated
    )
    partial_count = sum(item["observedStatus"] == "PARTIAL" for item in evaluated)
    if observed_count == 0 and partial_count == 0:
        evidence_level = "MODEL_ONLY"
    elif observed_count + partial_count < len(evaluated):
        evidence_level = "PARTIAL_OBSERVATIONS"
    elif partial_count:
        evidence_level = "MIXED"
    elif observed_count < len(evaluated):
        evidence_level = "MIXED"
    else:
        evidence_level = "OBSERVED_ALL_SCENARIOS"

    generated_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    if run_id is None:
        run_id = (
            "validation-"
            + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            + "-"
            + uuid.uuid4().hex[:8]
        )
    return {
        "schemaVersion": "1.0",
        "runId": run_id,
        "generatedAt": generated_at,
        "baseSnapshot": {
            "collectedAt": base_state.get("collectedAt"),
            "region": base_state.get("region"),
            "endpoint": base_state.get("endpoint"),
        },
        "evidenceLevel": evidence_level,
        "overallModelStatus": "PASS" if model_fail_count == 0 else "FAIL",
        "summary": {
            "scenarioCount": len(evaluated),
            "modelPassCount": model_pass_count,
            "modelFailCount": model_fail_count,
            "problematicScenarioCount": sum(
                item["problematic"] for item in evaluated
            ),
            "fullyObservedScenarioCount": observed_count,
            "partiallyObservedScenarioCount": partial_count,
            "notExecutedScenarioCount": len(evaluated) - observed_count - partial_count,
            "observedMatchesPrediction": sum(
                item["observedStatus"] == "MATCH" for item in evaluated
            ),
            "observedMismatchesPrediction": sum(
                item["observedStatus"] == "MISMATCH" for item in evaluated
            ),
        },
        "metrics": score_observations(evaluated),
        "scenarios": evaluated,
        "dataSources": catalog.get("dataSources", []),
    }


def main():
    project_root = Path(__file__).resolve().parents[2]
    parser = argparse.ArgumentParser(
        description="Evaluate the documented OSAKA scenario catalog against the graph model."
    )
    parser.add_argument(
        "--state",
        type=Path,
        default=project_root / "data" / "raw" / "localstack-state.json",
        help="Collected LocalStack state used as the base for scenario graphs",
    )
    parser.add_argument(
        "--scenario-catalog",
        type=Path,
        default=project_root / "data" / "validation" / "scenario-catalog.json",
    )
    parser.add_argument(
        "--scenario-dir",
        type=Path,
        default=project_root / "data" / "scenarios",
    )
    parser.add_argument(
        "--observations",
        type=Path,
        default=project_root / "data" / "validation" / "observations.json",
        help="Optional observed-action records; empty records are not treated as results",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=project_root / "data" / "validation" / "latest.json",
    )
    parser.add_argument(
        "--builder",
        type=Path,
        default=project_root / "scripts" / "pipeline" / "build-attack-graph.py",
    )
    parser.add_argument("--max-depth", type=int, default=8)
    parser.add_argument("--run-id")
    parser.add_argument(
        "--fail-on-model-mismatch",
        action="store_true",
        help="Return a non-zero exit code if any model prediction misses its scenario oracle",
    )
    args = parser.parse_args()
    if args.max_depth < 1:
        parser.error("--max-depth must be greater than zero")
    for input_path in (args.state, args.scenario_catalog):
        if not input_path.is_file():
            raise FileNotFoundError(f"Required validation input not found: {input_path}")

    builder = load_builder(args.builder)
    report = build_report(
        read_json(args.state),
        read_json(args.scenario_catalog),
        args.scenario_dir,
        args.observations,
        builder,
        args.max_depth,
        args.run_id,
    )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2), encoding="utf-8")
    summary = report["summary"]
    print(
        f"Validation report {report['runId']}: "
        f"{summary['modelPassCount']}/{summary['scenarioCount']} model checks pass; "
        f"{summary['fullyObservedScenarioCount']} fully observed; "
        f"{summary['problematicScenarioCount']} flagged scenarios; "
        f"evidence={report['evidenceLevel']}."
    )
    print(f"Report: {args.output}")
    for scenario in report["scenarios"]:
        print(
            f"{scenario['modelStatus']}: {scenario['scenarioId']} "
            f"expected={scenario['expectedReachable']} "
            f"predicted={scenario['predictedReachable']} "
            f"observed={scenario['observedReachable']} "
            f"({scenario['observedStatus']})"
        )
    if args.fail_on_model_mismatch and report["overallModelStatus"] != "PASS":
        raise SystemExit(1)


if __name__ == "__main__":
    main()
