"""Experiment runner."""

import json
import platform
import time
from datetime import datetime, timezone

from . import RESULTS_DIR, cluster as lab
from .cloud import CloudSandbox, selftest as cloud_selftest
from .collect import collect
from .k8s import Cluster
from .metrics import aggregate, evaluate
from .models import DESCRIPTIONS, MODELS
from .scenario import load_all
from .universe import STRUCTURAL, build_universe, capability_family, structural_edges


def _edge_key(edge):
    return " | ".join(edge)


def credential_secrets(scenario, creds):
    secrets = []
    for user in scenario.cloud.get("users", []):
        target = user.get("credentialsSecret")
        if not target:
            continue
        key = next(v for arn, v in creds.items() if arn.endswith(f":user/{user['name']}"))
        secrets.append({
            "apiVersion": "v1", "kind": "Secret",
            "metadata": {"name": target["name"], "namespace": target["namespace"]},
            "type": "Opaque",
            "stringData": {"aws_access_key_id": key["AccessKeyId"],
                           "aws_secret_access_key": key["SecretAccessKey"]},
        })
    return secrets


def run_scenario_once(cluster, sandbox, scenario, dataplane, before_apply=None):
    timings = {}
    started = time.perf_counter()
    creds = sandbox.provision(scenario.cloud)
    if before_apply:  # twin prediction from manifests, before deployment
        before_apply(creds)
    cluster.apply(scenario.manifest(credential_secrets(scenario, creds)))
    lab.wait_for_workloads(cluster, scenario, dataplane)
    timings["setup"] = time.perf_counter() - started

    state = collect(cluster, sandbox, scenario.namespaces)
    timings["collect"] = state["collectionSeconds"]

    universe = build_universe(state, include_network=True)
    predictions = {}
    for name, model in MODELS.items():
        model_start = time.perf_counter()
        predictions[name] = model(state, universe)
        timings[f"predict_{name}"] = time.perf_counter() - model_start

    probe_start = time.perf_counter()
    from .oracle import Oracle
    probes = Oracle(cluster, sandbox, creds, state, dataplane).run(universe)
    timings["probe"] = time.perf_counter() - probe_start

    lab.cleanup(cluster, scenario)
    timings = {k: round(v, 3) for k, v in timings.items()}
    return state, universe, predictions, probes, timings


def score(scenario, state, universe, predictions, probes):
    observed = {edge for edge, result in probes.items() if result["outcome"] == "allow"}
    measured = {edge for edge, result in probes.items()
                if result["outcome"] in ("allow", "deny") and edge[1] not in STRUCTURAL}
    return {name: evaluate(name, predicted, observed, measured, state, scenario.start)
            for name, predicted in predictions.items()}, observed, measured


def run(selection=None, repetitions=3, backend="auto", kubeconfig=None, context=None,
        output=None, keep_cluster=False, log=print, remediation=True, generated=0, seed=1):
    if generated:
        from .generate import generate
        scenarios = [generate(seed + i) for i in range(generated)]
    else:
        scenarios = load_all(selection)
    if backend == "auto":
        backend = lab.detect_backend()
    if backend == "existing":
        kubeconfig_path, dataplane = kubeconfig, None
    else:
        log(f"[lab] starting {backend} cluster ...")
        kubeconfig_path, dataplane = lab.up(backend)
    cluster = Cluster(kubeconfig_path, context)
    if dataplane is None:
        dataplane = False
        try:
            dataplane = lab.network_policy_selftest(cluster)["reachableWithoutPolicy"]
        except Exception:
            dataplane = False
    selftest = lab.network_policy_selftest(cluster) if dataplane else None
    if selftest and not selftest["networkPolicyEnforced"]:
        log("[lab] WARNING: dataplane does not enforce NetworkPolicy; network ground truth is invalid")

    run_id = output or f"{datetime.now(timezone.utc):%Y%m%d-%H%M%S}-{backend}"
    out_dir = RESULTS_DIR / run_id
    out_dir.mkdir(parents=True, exist_ok=True)
    sandbox = CloudSandbox().start()
    meta = {
        "runId": run_id,
        "startedAt": datetime.now(timezone.utc).isoformat(),
        "backend": backend,
        "dataplane": dataplane,
        "networkSelftest": selftest,
        "kubernetesVersion": cluster.version(),
        "cloudSandbox": "moto server (IAM enforcement on)",
        "python": platform.python_version(),
        "repetitions": repetitions,
        "models": DESCRIPTIONS,
    }
    meta["oracleFidelity"] = cloud_selftest(sandbox)
    gaps = [f["id"] for f in meta["oracleFidelity"] if not f["agrees"]]
    log(f"[oracle] cloud sandbox fidelity: {len(meta['oracleFidelity']) - len(gaps)}/"
        f"{len(meta['oracleFidelity'])} AWS-documented checks agree; gaps: {gaps or 'none'}")
    scenario_results = []
    try:
        for scenario in scenarios:
            lab.cleanup(cluster, scenario)
            if scenario.needs_dataplane and not dataplane:
                log(f"[{scenario.id}] note: no dataplane, network edges will be skipped")
            reps = []
            for rep in range(1, repetitions + 1):
                state, universe, predictions, probes, timings = run_scenario_once(
                    cluster, sandbox, scenario, dataplane)
                metrics, observed, measured = score(scenario, state, universe, predictions, probes)
                reps.append({"state": state, "universe": universe, "predictions": predictions,
                             "probes": probes, "timings": timings, "metrics": metrics})
                log(f"[{scenario.id}] rep {rep}: {len(universe)} candidate edges, "
                    f"{len(observed)} observed, {len(measured)} measured, "
                    + ", ".join(f"{m} F1={r['f1']}" for m, r in metrics.items()))
            result = _write_scenario(out_dir, scenario, reps)
            if remediation and scenario.remediations:
                from .remediation import validate
                fixes = []
                for fix in scenario.remediations:
                    row = validate(scenario, fix, reps[0], run_scenario_once, cluster, sandbox, dataplane)
                    fixes.append(row)
                    log(f"[{fix['id']}] effective={row['effective']} safe={row['operationallySafe']} "
                        f"twinCorrect={row['twinCorrect']} whatifCorrect={row['whatifCorrect']} "
                        f"residual={row['residualSensitive']['observed']}")
                (out_dir / scenario.id / "remediation.json").write_text(json.dumps(fixes, indent=2))
                result["remediations"] = fixes
            scenario_results.append(result)
    finally:
        sandbox.stop()
        cluster.close()
        if not keep_cluster and backend != "existing":
            lab.down(backend)
    meta["finishedAt"] = datetime.now(timezone.utc).isoformat()
    summary = _summarize(meta, scenario_results)
    (out_dir / "summary.json").write_text(json.dumps(summary, indent=2))
    from .report import write_report
    write_report(out_dir, summary)
    try:
        from .stix import export_run
        log(f"[stix] wrote {len(export_run(run_id))} validated STIX 2.1 / Attack Flow bundles")
    except ImportError as error:
        log(f"[stix] skipped ({error}); pip install stix2 jsonschema")
    _update_index(run_id, summary)
    log(f"[done] results in {out_dir}")
    return out_dir, summary


def _write_scenario(out_dir, scenario, reps):
    directory = out_dir / scenario.id
    directory.mkdir(parents=True, exist_ok=True)
    first = reps[0]
    (directory / "state.json").write_text(json.dumps(first["state"], indent=2))
    (directory / "manifest.yaml").write_text(scenario.manifest())

    # Reliability: an edge is stable if every repetition observed the same outcome.
    outcomes = {}
    for rep in reps:
        for edge, result in rep["probes"].items():
            outcomes.setdefault(edge, set()).add(result["outcome"])
    unstable = sorted(_edge_key(edge) for edge, seen in outcomes.items() if len(seen) > 1)
    edges = []
    for edge in first["universe"]:
        probe = first["probes"][edge]
        edges.append({
            "source": edge[0], "capability": edge[1], "target": edge[2],
            "family": capability_family(edge[1]),
            "observed": probe["outcome"], "evidence": probe["evidence"], "detail": probe["detail"],
            **{f"predicted_{m}": edge in preds for m, preds in first["predictions"].items()},
        })
    structural = sorted(structural_edges(first["state"]))
    (directory / "edges.json").write_text(json.dumps({"edges": edges, "structural": structural}, indent=2))
    result = {
        **scenario.summary(),
        "startNode": scenario.start,
        "candidateEdges": len(first["universe"]),
        "observedEdges": sum(1 for e in edges if e["observed"] == "allow"),
        "skippedEdges": sum(1 for e in edges if e["observed"] == "skipped"),
        "errorEdges": [e for e in edges if e["observed"] == "error"],
        "unstableEdges": unstable,
        "stability": round(1 - len(unstable) / max(len(outcomes), 1), 4),
        "timings": {key: round(sum(r["timings"][key] for r in reps) / len(reps), 3)
                    for key in first["timings"]},
        "metrics": first["metrics"],
    }
    from .posture import scenario_posture
    try:
        result["posture"] = scenario_posture(
            first["state"], first["metrics"]["v2"]["blastRadius"]["observedSensitive"])
    except Exception as error:  # OPA unavailable or failed: report, never fake
        result["posture"] = None
        result["postureError"] = str(error)
    (directory / "result.json").write_text(json.dumps(result, indent=2))
    return result


def _summarize(meta, scenario_results):
    models = list(MODELS)
    overall = {m: aggregate([s["metrics"][m] for s in scenario_results]) for m in models}
    by_family = {}
    for family in sorted({s["family"] for s in scenario_results}):
        rows = [s for s in scenario_results if s["family"] == family]
        by_family[family] = {m: aggregate([s["metrics"][m] for s in rows]) for m in models}
    by_layer = {}
    for layer in ("kubernetes", "cloud", "network"):
        by_layer[layer] = {}
        for m in models:
            rows = [s["metrics"][m]["byFamily"][layer] for s in scenario_results
                    if layer in s["metrics"][m]["byFamily"]]
            if rows:
                totals = {k: sum(r[k] for r in rows) for k in ("tp", "fp", "fn", "tn")}
                tp, fp, fn = totals["tp"], totals["fp"], totals["fn"]
                by_layer[layer][m] = {**totals,
                                      "precision": round(tp / (tp + fp), 4) if tp + fp else None,
                                      "recall": round(tp / (tp + fn), 4) if tp + fn else None}
    causes = {}
    for m in models:
        counter = {}
        for s in scenario_results:
            for kind in ("falsePositives", "falseNegatives"):
                for item in s["metrics"][m][kind]:
                    cap = item["edge"][1].split(":")[0]
                    key = f"{'FP' if kind == 'falsePositives' else 'FN'}|{item['cause']}|{cap}"
                    counter[key] = counter.get(key, 0) + 1
        causes[m] = dict(sorted(counter.items()))
    from .posture import summarize as posture_summary
    from .remediation import summarize as remediation_summary
    fixes = [fix for s in scenario_results for fix in s.get("remediations", [])]
    return {"meta": meta, "remediation": remediation_summary(fixes),
            "posture": posture_summary(scenario_results, models), "overall": overall, "byScenarioFamily": by_family, "byLayer": by_layer,
            "errorCauses": causes, "scenarios": scenario_results}


def _update_index(run_id, summary):
    index_path = RESULTS_DIR / "index.json"
    index = json.loads(index_path.read_text()) if index_path.exists() else {"runs": []}
    index["runs"] = [r for r in index["runs"] if r["runId"] != run_id]
    index["runs"].append({
        "runId": run_id, "backend": summary["meta"]["backend"], "dataplane": summary["meta"]["dataplane"],
        "finishedAt": summary["meta"]["finishedAt"], "scenarios": len(summary["scenarios"]),
        "repetitions": summary["meta"]["repetitions"],
        "f1": {m: v["f1"] for m, v in summary["overall"].items()},
    })
    index["runs"].sort(key=lambda r: r["finishedAt"])
    index_path.write_text(json.dumps(index, indent=2))
