import argparse
import json
from pathlib import Path

from neo4j_http import Neo4jHttpClient


def main():
    parser = argparse.ArgumentParser(
        description="Import a structured validation report into OSAKA's Neo4j database."
    )
    parser.add_argument("report", type=Path)
    parser.add_argument("--neo4j-url", default="http://127.0.0.1:7474")
    parser.add_argument("--username", default="neo4j")
    parser.add_argument("--password", required=True)
    args = parser.parse_args()

    report = json.loads(args.report.read_text(encoding="utf-8-sig"))
    if report.get("schemaVersion") != "1.0":
        raise ValueError(f"Unsupported validation report schema: {args.report}")

    client = Neo4jHttpClient(args.neo4j_url, args.username, args.password)
    client.run(
        """
        MERGE (run:CloudTwinValidationRun {runId: $runId})
        SET run.generatedAt = $generatedAt,
            run.title = "Cloud Twin Validation",
            run.snapshotCollectedAt = $snapshotCollectedAt,
            run.snapshotRegion = $snapshotRegion,
            run.snapshotEndpoint = $snapshotEndpoint,
            run.evidenceLevel = $evidenceLevel,
            run.overallModelStatus = $overallModelStatus,
            run.current = false,
            run.scenarioCount = $scenarioCount,
            run.modelPassCount = $modelPassCount,
            run.modelFailCount = $modelFailCount,
            run.problematicScenarioCount = $problematicScenarioCount,
            run.fullyObservedScenarioCount = $fullyObservedScenarioCount,
            run.partiallyObservedScenarioCount = $partiallyObservedScenarioCount,
            run.notExecutedScenarioCount = $notExecutedScenarioCount,
            run.observedMatchesPrediction = $observedMatchesPrediction,
            run.observedMismatchesPrediction = $observedMismatchesPrediction,
            run.truePositive = $truePositive,
            run.falsePositive = $falsePositive,
            run.falseNegative = $falseNegative,
            run.trueNegative = $trueNegative,
            run.precision = $precision,
            run.recall = $recall,
            run.accuracy = $accuracy
        """,
        {
            "runId": report["runId"],
            "generatedAt": report["generatedAt"],
            "snapshotCollectedAt": report["baseSnapshot"]["collectedAt"],
            "snapshotRegion": report["baseSnapshot"]["region"],
            "snapshotEndpoint": report["baseSnapshot"]["endpoint"],
            "evidenceLevel": report["evidenceLevel"],
            "overallModelStatus": report["overallModelStatus"],
            **report["summary"],
            **report["metrics"],
        },
    )

    for scenario in report.get("scenarios", []):
        client.run(
            """
            MATCH (run:CloudTwinValidationRun {runId: $runId})
            MERGE (scenario:CloudTwinValidationScenario {
                runId: $runId,
                scenarioId: $scenarioId
            })
            SET scenario.title = $title,
                scenario.classification = $classification,
                scenario.environment = $environment,
                scenario.description = $description,
                scenario.startNode = $startNode,
                scenario.target = $target,
                scenario.expectedReachable = $expectedReachable,
                scenario.predictedReachable = $predictedReachable,
                scenario.modelStatus = $modelStatus,
                scenario.observedReachable = $observedReachable,
                scenario.observedStatus = $observedStatus,
                scenario.evidenceStatus = $evidenceStatus,
                scenario.problematic = $problematic,
                scenario.problemNotes = $problemNotes,
                scenario.predictedPathCount = $predictedPathCount,
                scenario.predictedPaths = $predictedPaths,
                scenario.observation = $observation
            MERGE (run)-[:HAS_SCENARIO]->(scenario)
            """,
            {
                "runId": report["runId"],
                "scenarioId": scenario["scenarioId"],
                "title": scenario["title"],
                "classification": scenario["classification"],
                "environment": scenario["environment"],
                "description": scenario["description"],
                "startNode": scenario["startNode"],
                "target": json.dumps(scenario["target"], sort_keys=True),
                "expectedReachable": scenario["expectedReachable"],
                "predictedReachable": scenario["predictedReachable"],
                "modelStatus": scenario["modelStatus"],
                "observedReachable": scenario["observedReachable"],
                "observedStatus": scenario["observedStatus"],
                "evidenceStatus": scenario["evidenceStatus"],
                "problematic": scenario["problematic"],
                "problemNotes": "\n".join(scenario["problemNotes"]),
                "predictedPathCount": scenario["predictedPathCount"],
                "predictedPaths": json.dumps(scenario["predictedPaths"]),
                "observation": json.dumps(scenario["observation"])
                if scenario["observation"]
                else "",
            },
        )
        for check in scenario.get("checks", []):
            client.run(
                """
                MATCH (scenario:CloudTwinValidationScenario {
                    runId: $runId,
                    scenarioId: $scenarioId
                })
                MERGE (check:CloudTwinValidationCheck {
                    runId: $runId,
                    scenarioId: $scenarioId,
                    checkId: $checkId
                })
                SET check.action = $action,
                    check.resource = $resource,
                    check.expectedOutcome = $expectedOutcome,
                    check.observedOutcome = $observedOutcome,
                    check.status = $status,
                    check.evidence = $evidence,
                    check.requiredForPath = $requiredForPath
                MERGE (scenario)-[:HAS_CHECK]->(check)
                """,
                {
                    "runId": report["runId"],
                    "scenarioId": scenario["scenarioId"],
                    **check,
                },
            )

    for source in report.get("dataSources", []):
        client.run(
            """
            MATCH (run:CloudTwinValidationRun {runId: $runId})
            MERGE (dataset:CloudTwinValidationSource {sourceId: $sourceId})
            SET dataset.title = $title,
                dataset.url = $url,
                dataset.kind = $kind,
                dataset.fit = $fit,
                dataset.caveat = $caveat,
                dataset.license = $license
            MERGE (run)-[:REFERENCES_SOURCE]->(dataset)
            """,
            {"runId": report["runId"], **source, "sourceId": source["id"]},
        )

    client.run(
        """
        MATCH (previous:CloudTwinValidationRun)
        SET previous.current = false
        """
    )
    client.run(
        """
        MATCH (run:CloudTwinValidationRun {runId: $runId})
        SET run.current = true
        """,
        {"runId": report["runId"]},
    )
    print(
        f"Imported validation run {report['runId']} with "
        f"{len(report.get('scenarios', []))} scenarios and "
        f"{len(report.get('dataSources', []))} research sources."
    )


if __name__ == "__main__":
    main()
