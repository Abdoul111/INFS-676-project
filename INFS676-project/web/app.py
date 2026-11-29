import importlib.util
import json
import subprocess
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen
from pathlib import Path

from flask import Flask, jsonify, render_template, request


PROJECT_ROOT = Path(__file__).resolve().parent.parent
GRAPH_PATH = PROJECT_ROOT / "data" / "graph" / "attack-graph.json"
PIPELINE_PATH = PROJECT_ROOT / "scripts" / "pipeline" / "run-data-pipeline.ps1"
VALIDATION_PATH = PROJECT_ROOT / "data" / "validation" / "latest.json"
VALIDATION_SCRIPT_PATH = PROJECT_ROOT / "scripts" / "pipeline" / "validate-osaka-scenarios.py"
GRAPH_BUILDER_PATH = PROJECT_ROOT / "scripts" / "pipeline" / "build-attack-graph.py"
POLICY_SCENARIO_PATH = PROJECT_ROOT / "data" / "scenarios"
OPA_COMPOSE_PATH = PROJECT_ROOT / "docker" / "docker-compose.opa.yml"
OPA_URL = "http://127.0.0.1:8181"
POLICY_SCENARIOS = {
    "snapshot": "Current snapshot · LocalStack and Kubernetes",
    "vulnerable": "Environment A · Vulnerable",
    "restricted": "Environment B · Restricted",
    "mixed": "Environment C · Mixed",
    "wildcard": "Environment D · Wildcard Secret access",
    "cross-namespace": "Environment E · Cross-namespace access",
}
POLICY_PROFILES = {
    "approved-readers": {
        "label": "Approved Secret readers",
        "title": "Least-privilege identity gate",
        "description": "Allow Secret reads only for ServiceAccounts on the approved list. This is an identity-based control.",
        "toggleLabel": "Enforce the approved-reader allow-list",
        "usesApprovedReaders": True,
        "recommendedScenario": "vulnerable",
        "recommendedAction": "Load vulnerable case",
        "noEffectMessage": "No Secret-read edge matches this rule in the selected environment.",
    },
    "deny-wildcard-rbac": {
        "label": "Block wildcard RBAC",
        "title": "Reject overbroad Kubernetes grants",
        "description": "Block Secret-read edges whose Role grants wildcard verbs or resources. Narrow get access remains visible.",
        "toggleLabel": "Block wildcard Secret grants",
        "usesApprovedReaders": False,
        "recommendedScenario": "wildcard",
        "recommendedAction": "Load wildcard case",
        "noEffectMessage": "No wildcard Secret grant is present here; this rule leaves narrower permissions unchanged.",
    },
    "namespace-boundary": {
        "label": "Enforce namespace boundary",
        "title": "Keep Secret access in its namespace",
        "description": "Block only Secret-read edges where the ServiceAccount namespace differs from the Secret namespace.",
        "toggleLabel": "Block cross-namespace Secret access",
        "usesApprovedReaders": False,
        "recommendedScenario": "cross-namespace",
        "recommendedAction": "Load cross-namespace case",
        "noEffectMessage": "No cross-namespace Secret edge exists here; same-namespace access is unchanged.",
    },
    "stop-role-chaining": {
        "label": "Stop IAM role chaining",
        "title": "Break the privilege-escalation hop",
        "description": "Block sts:AssumeRole transitions while leaving direct workload permissions and public S3 paths intact.",
        "toggleLabel": "Block IAM role-assumption edges",
        "usesApprovedReaders": False,
        "recommendedScenario": "snapshot",
        "recommendedAction": "Load snapshot case",
        "noEffectMessage": "No modeled IAM role-assumption edge is present in this graph.",
    },
    "sensitive-s3-boundary": {
        "label": "Protect sensitive S3",
        "title": "Deny access to sensitive buckets",
        "description": "Block modeled IAM access edges into buckets named sensitive; unrelated public-bucket routes remain.",
        "toggleLabel": "Block sensitive S3 access",
        "usesApprovedReaders": False,
        "recommendedScenario": "snapshot",
        "recommendedAction": "Load snapshot case",
        "noEffectMessage": "No modeled access edge targets a sensitive S3 bucket in this graph.",
    },
    "defense-in-depth": {
        "label": "Layer all guardrails",
        "title": "Combine identity, namespace, and cloud controls",
        "description": "Apply the approved-reader, wildcard, namespace, role-chaining, and sensitive-S3 rules together.",
        "toggleLabel": "Enforce all guardrails",
        "usesApprovedReaders": True,
        "recommendedScenario": "wildcard",
        "recommendedAction": "Load wildcard case",
        "noEffectMessage": "No edge in this graph matches the layered guardrails.",
    },
}

app = Flask(__name__)
app.config["SEND_FILE_MAX_AGE_DEFAULT"] = 0


def load_graph():
    if not GRAPH_PATH.exists():
        raise FileNotFoundError(
            f"Attack graph not found at {GRAPH_PATH}. Run the data pipeline first."
        )
    return json.loads(GRAPH_PATH.read_text(encoding="utf-8"))


def graph_metadata():
    return {"updatedAt": GRAPH_PATH.stat().st_mtime_ns}


def load_validation():
    try:
        result = subprocess.run(
            [
                sys.executable,
                str(VALIDATION_SCRIPT_PATH),
                "--output",
                str(VALIDATION_PATH),
            ],
            cwd=PROJECT_ROOT,
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise RuntimeError(f"Scenario validation could not run: {error}") from error

    if result.returncode != 0:
        details = (result.stderr or result.stdout).strip()
        raise RuntimeError(f"Scenario validation failed: {details}")
    if not VALIDATION_PATH.exists():
        raise FileNotFoundError(
            f"Scenario report was not created at {VALIDATION_PATH}."
        )
    return json.loads(VALIDATION_PATH.read_text(encoding="utf-8-sig"))


def load_policy_scenario(scenario_id):
    if not isinstance(scenario_id, str) or scenario_id not in POLICY_SCENARIOS:
        raise ValueError(f"Unknown policy scenario: {scenario_id}")
    path = POLICY_SCENARIO_PATH / scenario_id / "kubernetes-state.json"
    scenario = json.loads(path.read_text(encoding="utf-8-sig"))
    kubernetes = scenario.get("kubernetes")
    if not isinstance(kubernetes, dict):
        raise RuntimeError(f"Kubernetes state is missing from {path}.")
    return kubernetes


def load_policy_graph(scenario_id):
    spec = importlib.util.spec_from_file_location(
        "cloud_twin_policy_graph_builder", GRAPH_BUILDER_PATH
    )
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load graph builder: {GRAPH_BUILDER_PATH}")
    builder = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(builder)

    if scenario_id == "snapshot":
        graph = load_graph()
        source_id = "workload:web-pod"
    else:
        localstack_path = PROJECT_ROOT / "data" / "raw" / "localstack-state.json"
        state = json.loads(localstack_path.read_text(encoding="utf-8-sig"))
        state["kubernetes"] = load_policy_scenario(scenario_id)
        graph = builder.build_graph(state)
        source_id = "workload:cloud-twin:web-pod"
    if not any(node.get("id") == source_id for node in graph["nodes"]):
        raise RuntimeError(f"Compromised workload is missing from scenario: {source_id}")
    return builder, graph, source_id


def graph_for_display(builder, graph):
    source_types = {"workload", "service_account", "iam_role"}
    reachability = {}
    for node in graph["nodes"]:
        if node.get("type") not in source_types:
            continue
        paths = builder.find_paths(graph, node["id"], 8)
        unique_paths = {tuple(path["nodes"]): path for path in paths}
        reachability[node["id"]] = {
            "reachableNodes": sorted(
                {path["nodes"][-1] for path in unique_paths.values()}
            ),
            "paths": list(unique_paths.values()),
        }
    return {
        "nodes": graph["nodes"],
        "edges": graph["edges"],
        "reachability": reachability,
    }


def secret_reader_accounts(graph):
    return sorted(
        {
            edge.get("serviceAccount") or edge["source"]
            for edge in graph["edges"]
            if edge.get("relation") == "can_read_secret"
        }
    )


def load_opa_status():
    with urlopen(f"{OPA_URL}/v1/policies", timeout=2) as response:
        payload = json.loads(response.read())
    policies = payload.get("result", [])
    policy_loaded = any(
        "package cloud_twin.graph" in policy.get("raw", "")
        for policy in policies
    )
    return {"connected": True, "policyLoaded": policy_loaded}


def start_opa():
    try:
        result = subprocess.run(
            ["docker", "compose", "-f", str(OPA_COMPOSE_PATH), "up", "-d"],
            cwd=PROJECT_ROOT,
            capture_output=True,
            text=True,
            check=False,
            timeout=90,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise RuntimeError(f"OPA could not be started: {error}") from error
    if result.returncode != 0:
        details = (result.stderr or result.stdout).strip()
        raise RuntimeError(f"OPA could not be started: {details}")

    for _ in range(45):
        try:
            status = load_opa_status()
            if status["policyLoaded"]:
                return status
        except (HTTPError, URLError, TimeoutError, json.JSONDecodeError):
            pass
        time.sleep(1)
    raise RuntimeError(
        "OPA did not load the graph policy at http://127.0.0.1:8181. "
        "Check the cloud-twin-opa container logs."
    )


def evaluate_opa(graph, policy):
    body = json.dumps({"input": {"graph": graph, "policy": policy}}).encode("utf-8")
    request_data = Request(
        f"{OPA_URL}/v1/data/cloud_twin/graph/result",
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urlopen(request_data, timeout=10) as response:
            payload = json.loads(response.read())
    except HTTPError as error:
        details = error.read().decode("utf-8", errors="replace").strip()
        raise RuntimeError(
            f"OPA policy evaluation failed (HTTP {error.code}): {details}"
        ) from error
    except (URLError, TimeoutError, json.JSONDecodeError) as error:
        raise RuntimeError(f"OPA policy evaluation failed: {error}") from error

    result = payload.get("result")
    if not isinstance(result, dict):
        raise RuntimeError("OPA returned no graph decision.")
    allowed_edges = result.get("allowedEdges")
    blocked_edges = result.get("blockedEdges")
    if (
        not isinstance(allowed_edges, list)
        or not isinstance(blocked_edges, list)
        or any(not isinstance(edge, dict) for edge in allowed_edges + blocked_edges)
    ):
        raise RuntimeError("OPA returned an invalid graph decision.")
    return allowed_edges, blocked_edges


def edge_signature(edge):
    return json.dumps(edge, sort_keys=True, separators=(",", ":"))


def summarize_policy_graph(builder, graph, source_id):
    paths = builder.find_paths(graph, source_id, 8)
    node_by_id = {node["id"]: node for node in graph["nodes"]}
    reachable_ids = {path["nodes"][-1] for path in paths}
    sensitive_ids = sorted(
        node_id
        for node_id in reachable_ids
        if node_id in node_by_id
        and (
            node_by_id[node_id].get("type") == "secret"
            or (
                node_by_id[node_id].get("type") == "s3_object"
                and node_by_id[node_id].get("bucket") == "cloud-twin-sensitive"
            )
        )
    )
    secret_paths = [
        path for path in paths if path["nodes"][-1].startswith("secret:")
    ]
    s3_paths = [
        path
        for path in paths
        if path["nodes"][-1] in node_by_id
        and node_by_id[path["nodes"][-1]].get("type") == "s3_object"
        and node_by_id[path["nodes"][-1]].get("bucket") == "cloud-twin-sensitive"
    ]
    public_s3_paths = [
        path
        for path in paths
        if path["nodes"][-1] in node_by_id
        and node_by_id[path["nodes"][-1]].get("type") == "s3_object"
        and node_by_id[path["nodes"][-1]].get("bucket") == "cloud-twin-public"
    ]
    return {
        "pathCount": len(paths),
        "reachableNodeCount": len(reachable_ids),
        "sensitiveTargetCount": len(sensitive_ids),
        "sensitiveTargets": sensitive_ids,
        "secretPathCount": len(secret_paths),
        "s3ObjectPathCount": len(s3_paths),
        "publicS3ObjectPathCount": len(public_s3_paths),
        "roleAssumptionPathCount": sum(
            any(edge.get("relation") == "can_assume_role" for edge in path["edges"])
            for path in paths
        ),
        "maximumPathDepth": max(
            (len(path["edges"]) for path in paths),
            default=0,
        ),
        "secretPaths": secret_paths[:3],
        "s3Paths": s3_paths[:3],
    }


def ensure_localstack():
    try:
        result = subprocess.run(
            [
                "docker",
                "compose",
                "-f",
                str(PROJECT_ROOT / "docker" / "docker-compose.localstack.yml"),
                "up",
                "-d",
            ],
            cwd=PROJECT_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as error:
        raise RuntimeError(f"Docker could not be started: {error}") from error

    if result.returncode != 0:
        details = (result.stderr or result.stdout).strip()
        raise RuntimeError(f"Docker could not start LocalStack: {details}")

    health_url = "http://localhost:4566/_localstack/health"
    for _ in range(45):
        try:
            with urlopen(health_url, timeout=2) as response:
                health = json.loads(response.read())
                services = health.get("services", {})
                if services.get("iam") in {"available", "running"} and services.get("s3") in {"available", "running"}:
                    return
        except (URLError, TimeoutError):
            pass
        time.sleep(1)
    raise RuntimeError(
        "LocalStack did not become available at http://localhost:4566. "
        "Check Docker Desktop and the cloud-twin-localstack container."
    )


@app.get("/")
def index():
    return render_template("index.html")


@app.get("/api/graph")
def graph():
    payload = load_graph()
    payload["_metadata"] = graph_metadata()
    return jsonify(payload)


@app.get("/api/validation")
def validation():
    try:
        payload = load_validation()
    except (FileNotFoundError, json.JSONDecodeError, RuntimeError) as error:
        return jsonify({"error": str(error)}), 503
    return jsonify(payload)


@app.get("/api/policy/scenarios")
def policy_scenarios():
    try:
        scenarios = []
        for scenario_id, label in POLICY_SCENARIOS.items():
            if scenario_id == "snapshot":
                graph = load_graph()
                service_accounts = secret_reader_accounts(graph)
            else:
                kubernetes = load_policy_scenario(scenario_id)
                service_accounts = sorted(
                    {
                        f'service-account:{account["namespace"]}:{account["name"]}'
                        for account in kubernetes.get("serviceAccounts", [])
                    }
                )
            scenarios.append(
                {
                    "scenarioId": scenario_id,
                    "label": label,
                    "serviceAccounts": service_accounts,
                }
            )
    except (FileNotFoundError, json.JSONDecodeError, RuntimeError) as error:
        return jsonify({"error": str(error)}), 503
    return jsonify({"scenarios": scenarios})


@app.get("/api/policy/profiles")
def policy_profiles():
    return jsonify(
        {
            "profiles": [
                {"profileId": profile_id, **profile}
                for profile_id, profile in POLICY_PROFILES.items()
            ]
        }
    )


@app.get("/api/policy/graph")
def policy_graph():
    scenario_id = request.args.get("scenarioId", "snapshot")
    if scenario_id not in POLICY_SCENARIOS:
        return jsonify({"error": "Choose a supported policy scenario."}), 400
    try:
        builder, graph, _ = load_policy_graph(scenario_id)
        return jsonify(
            {
                "scenarioId": scenario_id,
                "graph": graph_for_display(builder, graph),
            }
        )
    except (FileNotFoundError, json.JSONDecodeError, RuntimeError) as error:
        return jsonify({"error": str(error)}), 503


@app.get("/api/policy/status")
def policy_status():
    try:
        return jsonify(load_opa_status())
    except (HTTPError, URLError, TimeoutError, json.JSONDecodeError):
        return jsonify({"connected": False, "policyLoaded": False})


@app.post("/api/policy/start")
def policy_start():
    try:
        status = start_opa()
    except RuntimeError as error:
        return jsonify({"error": str(error)}), 503
    return jsonify(status)


@app.post("/api/policy/evaluate")
def policy_evaluate():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "A JSON policy request is required."}), 400

    scenario_id = payload.get("scenarioId")
    if not isinstance(scenario_id, str) or scenario_id not in POLICY_SCENARIOS:
        return jsonify({"error": "Choose a supported policy scenario."}), 400

    profile_id = payload.get("profileId", "approved-readers")
    if not isinstance(profile_id, str) or profile_id not in POLICY_PROFILES:
        return jsonify({"error": "Choose a supported policy profile."}), 400

    enforce_policy = payload.get(
        "enabled", payload.get("enforceApprovedSecretReaders", True)
    )
    approved_accounts = payload.get("approvedServiceAccounts", [])
    if not isinstance(enforce_policy, bool):
        return jsonify({"error": "enabled must be a boolean."}), 400
    if not isinstance(approved_accounts, list) or any(
        not isinstance(account, str) for account in approved_accounts
    ):
        return jsonify({"error": "approvedServiceAccounts must be a list of strings."}), 400

    try:
        builder, graph, source_id = load_policy_graph(scenario_id)
        kubernetes = (
            load_policy_scenario(scenario_id) if scenario_id != "snapshot" else None
        )
    except ValueError as error:
        return jsonify({"error": str(error)}), 400
    except (FileNotFoundError, json.JSONDecodeError, RuntimeError) as error:
        return jsonify({"error": str(error)}), 503

    if kubernetes is None:
        available_accounts = set(secret_reader_accounts(graph))
    else:
        available_accounts = {
            f'service-account:{account["namespace"]}:{account["name"]}'
            for account in kubernetes.get("serviceAccounts", [])
        }
    if not set(approved_accounts).issubset(available_accounts):
        return jsonify(
            {"error": "Approved ServiceAccounts must come from the selected scenario."}
        ), 400

    policy = {
        "profileId": profile_id,
        "enabled": enforce_policy,
        "enforceApprovedSecretReaders": enforce_policy,
        "approvedServiceAccounts": sorted(set(approved_accounts)),
    }
    try:
        allowed_edges, blocked_edges = evaluate_opa(graph, policy)
    except RuntimeError as error:
        return jsonify({"error": str(error)}), 503

    original_signatures = {edge_signature(edge) for edge in graph["edges"]}
    allowed_signatures = {edge_signature(edge) for edge in allowed_edges}
    blocked_signatures = {edge_signature(edge) for edge in blocked_edges}
    if (
        len(allowed_edges) + len(blocked_edges) != len(graph["edges"])
        or allowed_signatures.intersection(blocked_signatures)
        or allowed_signatures.union(blocked_signatures) != original_signatures
    ):
        return jsonify({"error": "OPA returned an incomplete graph decision."}), 502

    filtered_graph = {**graph, "edges": allowed_edges}
    baseline_display_graph = graph_for_display(builder, graph)
    filtered_display_graph = graph_for_display(builder, filtered_graph)
    return jsonify(
        {
            "scenarioId": scenario_id,
            "scenarioLabel": POLICY_SCENARIOS[scenario_id],
            "source": source_id,
            "profile": {"profileId": profile_id, **POLICY_PROFILES[profile_id]},
            "policy": policy,
            "opa": {"connected": True, "policyLoaded": True},
            "before": summarize_policy_graph(builder, graph, source_id),
            "after": summarize_policy_graph(builder, filtered_graph, source_id),
            "graph": {
                "nodes": baseline_display_graph["nodes"],
                "nodeCount": len(graph["nodes"]),
                "edgeCountBefore": len(graph["edges"]),
                "edgeCountAfter": len(allowed_edges),
                "blockedEdges": blocked_edges,
                "after": filtered_display_graph,
            },
        }
    )


@app.post("/api/regenerate")
def regenerate():
    try:
        ensure_localstack()
    except RuntimeError as error:
        return jsonify({"error": str(error)}), 503

    provision_result = subprocess.run(
        [
            "powershell",
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(PROJECT_ROOT / "scripts" / "localstack" / "provision-localstack.ps1"),
        ],
        cwd=PROJECT_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    if provision_result.returncode != 0:
        details = (provision_result.stderr or provision_result.stdout).strip()
        return jsonify({"error": f"LocalStack fixture provisioning failed: {details}"}), 500

    result = subprocess.run(
        [
            "powershell",
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(PIPELINE_PATH),
        ],
        cwd=PROJECT_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        details = (result.stderr or result.stdout).strip()
        return jsonify({"error": f"Graph regeneration failed: {details}"}), 500

    payload = load_graph()
    payload["_metadata"] = graph_metadata()
    return jsonify({"graph": payload, "message": "Graph regenerated from LocalStack state."})


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
