"""Experiment dashboard.

    python web/app.py            # http://127.0.0.1:5000

Reads experiment runs from results/, shows prediction-vs-observation per
model and scenario, evaluates OPA what-if controls, and can launch new runs.
"""

import json
import subprocess
import sys
import threading
from pathlib import Path

from flask import Flask, abort, jsonify, render_template, request

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from twin import RESULTS_DIR  # noqa: E402
from twin.scenario import load_all  # noqa: E402
from twin.universe import reachable, sensitive_nodes, shortest_paths  # noqa: E402

GRAPH_POLICY = PROJECT_ROOT / "policies" / "opa" / "graph.rego"
RUN_LOG = RESULTS_DIR / ".lab" / "dashboard-run.log"
NODE_TYPES = {"workload": "workload", "sa": "service account", "secret": "secret",
              "iam": "iam", "s3": "s3 object"}

app = Flask(__name__)
app.config["SEND_FILE_MAX_AGE_DEFAULT"] = 0
_job = {"process": None}


def _run_dir(run_id):
    path = (RESULTS_DIR / run_id).resolve()
    if path.parent != RESULTS_DIR.resolve() or not (path / "summary.json").exists():
        abort(404, f"unknown run {run_id}")
    return path


def _runs():
    index = RESULTS_DIR / "index.json"
    runs = json.loads(index.read_text())["runs"] if index.exists() else []
    return [r for r in runs if (RESULTS_DIR / r["runId"] / "summary.json").exists()]


def _label(node):
    kind, rest = node.split(":", 1)
    if kind == "iam":
        return rest.rsplit("/", 1)[-1] + (" (user)" if ":user/" in rest else "")
    if kind == "s3":
        return rest
    return rest.split("/", 1)[1] if "/" in rest else rest


@app.get("/")
def index():
    return render_template("index.html")


@app.get("/api/runs")
def runs():
    return jsonify({"runs": _runs()})


@app.get("/api/runs/<run_id>")
def run_summary(run_id):
    return jsonify(json.loads((_run_dir(run_id) / "summary.json").read_text()))


@app.get("/api/runs/<run_id>/scenarios/<scenario_id>")
def scenario_detail(run_id, scenario_id):
    directory = _run_dir(run_id) / scenario_id
    if not (directory / "result.json").exists():
        abort(404)
    result = json.loads((directory / "result.json").read_text())
    edges = json.loads((directory / "edges.json").read_text())
    state = json.loads((directory / "state.json").read_text())
    sensitive = sensitive_nodes(state)
    node_ids = {result["startNode"]}
    for edge in edges["edges"]:
        node_ids.update((edge["source"], edge["target"]))
    for source, _cap, target in edges["structural"]:
        node_ids.update((source, target))
    nodes = [{"id": n, "label": _label(n), "kind": n.split(":", 1)[0],
              "type": NODE_TYPES.get(n.split(":", 1)[0], n.split(":", 1)[0]),
              "sensitive": n in sensitive, "start": n == result["startNode"]} for n in sorted(node_ids)]
    observed = {(e["source"], e["capability"], e["target"]) for e in edges["edges"] if e["observed"] == "allow"}
    structural = {tuple(e) for e in edges["structural"]}
    observed_paths = shortest_paths(observed | structural, result["startNode"],
                                    sensitive & reachable(observed | structural, result["startNode"]))
    remediation = directory / "remediation.json"
    result["remediations"] = json.loads(remediation.read_text()) if remediation.exists() else []
    return jsonify({"result": result, "edges": edges["edges"], "structural": edges["structural"],
                    "nodes": nodes,
                    "observedPaths": {t: [list(e) for e in p] for t, p in observed_paths.items()}})


def _opa_eval(policy_input):
    from twin.posture import OPA_IMAGE
    import shutil

    query = "data.cloud_twin.graph.result"
    if shutil.which("opa"):
        command = ["opa", "eval", "-d", str(GRAPH_POLICY), "-I", "-f", "json", query]
    elif shutil.which("docker"):
        command = ["docker", "run", "-i", "--rm", "-v", f"{GRAPH_POLICY.parent}:/policy:ro", OPA_IMAGE,
                   "eval", "-d", "/policy/graph.rego", "-I", "-f", "json", query]
    else:
        raise RuntimeError("OPA is not available (install the opa binary or Docker)")
    result = subprocess.run(command, input=json.dumps(policy_input), capture_output=True, text=True, timeout=60)
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip())
    return json.loads(result.stdout)["result"][0]["expressions"][0]["value"]


@app.post("/api/whatif")
def whatif():
    body = request.get_json(force=True)
    directory = _run_dir(body["run"]) / body["scenario"]
    result = json.loads((directory / "result.json").read_text())
    edges = json.loads((directory / "edges.json").read_text())
    state = json.loads((directory / "state.json").read_text())
    model = body.get("model", "v3")
    predicted = [{"source": e["source"], "capability": e["capability"], "target": e["target"]}
                 for e in edges["edges"] if e.get(f"predicted_{model}") and e["observed"] != "skipped"]
    try:
        decision = _opa_eval({"graph": {"edges": predicted}, "policy": body.get("policy", {})})
    except RuntimeError as error:
        return jsonify({"error": str(error)}), 503
    structural = {tuple(e) for e in edges["structural"]}
    sensitive = sensitive_nodes(state)

    def reach(edge_dicts):
        edge_set = {(e["source"], e["capability"], e["target"]) for e in edge_dicts} | structural
        return sorted(reachable(edge_set, result["startNode"]) & sensitive)

    return jsonify({"before": reach(predicted), "after": reach(decision["allowedEdges"]),
                    "blockedEdges": decision["blockedEdges"], "engine": "OPA"})


@app.get("/api/scale")
def scale():
    path = RESULTS_DIR / "scale" / "scale.json"
    return jsonify(json.loads(path.read_text()) if path.exists() else {})


@app.get("/api/scenarios")
def scenarios():
    return jsonify({"scenarios": [s.summary() for s in load_all()]})


@app.post("/api/experiment")
def start_experiment():
    if _job["process"] and _job["process"].poll() is None:
        return jsonify({"error": "an experiment is already running"}), 409
    body = request.get_json(force=True) or {}
    command = [sys.executable, "-m", "twin", "run", "-r", str(int(body.get("repetitions", 1))),
               "-b", body.get("backend", "auto")]
    if body.get("scenarios"):
        command += ["-s", *[str(s) for s in body["scenarios"]]]
    RUN_LOG.parent.mkdir(parents=True, exist_ok=True)
    log = open(RUN_LOG, "w")
    _job["process"] = subprocess.Popen(command, cwd=PROJECT_ROOT, stdout=log, stderr=subprocess.STDOUT)
    threading.Thread(target=lambda: (_job["process"].wait(), log.close()), daemon=True).start()
    return jsonify({"started": True, "command": " ".join(command[1:])})


@app.get("/api/experiment")
def experiment_status():
    process = _job["process"]
    lines = RUN_LOG.read_text().splitlines()[-40:] if RUN_LOG.exists() else []
    return jsonify({"running": bool(process and process.poll() is None),
                    "exitCode": None if not process else process.poll(), "log": lines})


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
