"""Human-readable outputs for a run: report.md and CSV tables."""

import csv


def _fmt(value):
    return "–" if value is None else f"{value:.2f}" if isinstance(value, float) else str(value)


def write_report(out_dir, summary):
    meta, models = summary["meta"], list(summary["overall"])
    lines = [
        f"# Experiment run `{meta['runId']}`",
        "",
        f"- Backend: **{meta['backend']}** (dataplane: {'yes' if meta['dataplane'] else 'no — network probes skipped'})",
        f"- Kubernetes: {meta['kubernetesVersion']} · Cloud sandbox: {meta['cloudSandbox']}",
        f"- Scenarios: {len(summary['scenarios'])} · Repetitions: {meta['repetitions']}",
        f"- NetworkPolicy self-test: {meta['networkSelftest']}" if meta["networkSelftest"] else "",
        "",
        "## Overall (micro-averaged over all measured candidate edges)",
        "",
        "| Model | TP | FP | FN | TN | Precision | Recall | F1 | Mean blast-radius Jaccard | Exact sensitive blast radius |",
        "|---|---|---|---|---|---|---|---|---|---|",
    ]
    for m in models:
        o = summary["overall"][m]
        lines.append(f"| {m} | {o['tp']} | {o['fp']} | {o['fn']} | {o['tn']} | {_fmt(o['precision'])} | "
                     f"{_fmt(o['recall'])} | {_fmt(o['f1'])} | {_fmt(o['meanBlastRadiusJaccard'])} | "
                     f"{o['scenariosWithExactSensitiveBlastRadius']}/{o['scenarioCount']} |")
    lines += ["", "## By layer", "", "| Layer | Model | TP | FP | FN | Precision | Recall |", "|---|---|---|---|---|---|---|"]
    for layer, rows in summary["byLayer"].items():
        for m, o in rows.items():
            lines.append(f"| {layer} | {m} | {o['tp']} | {o['fp']} | {o['fn']} | {_fmt(o['precision'])} | {_fmt(o['recall'])} |")
    lines += ["", "## Per scenario", "",
              "| Scenario | Family | Observed edges | " + " | ".join(f"{m} F1 / BR-J" for m in models) + " | Stability |",
              "|---|---|---|" + "---|" * len(models) + "---|"]
    for s in summary["scenarios"]:
        cells = " | ".join(f"{_fmt(s['metrics'][m]['f1'])} / {_fmt(s['metrics'][m]['blastRadius']['jaccard'])}"
                           for m in models)
        lines.append(f"| {s['id']} {s['title']} | {s['family']} | {s['observedEdges']} | {cells} | {_fmt(s['stability'])} |")
    lines += ["", "## Error causes (count of FP/FN edges by cause and capability)", ""]
    for m, counter in summary["errorCauses"].items():
        lines.append(f"**{m}**: " + (", ".join(f"{k} ×{v}" for k, v in counter.items()) or "none"))
        lines.append("")
    fixes = summary.get("remediation")
    if fixes:
        def names(items):
            return ", ".join(n.split(":", 1)[1] for n in items) if items else "∅"

        lines += ["## Remediation validation (predict the fix, apply it, attack again)", "",
                  f"{fixes['count']} remediations: {fixes['effective']} effective in the lab, "
                  f"{fixes['operationallySafe']} kept all declared legitimate access, "
                  f"{fixes['withSurvivingPaths']} left a surviving attack path. "
                  f"Twin pre-deployment prediction of the residual sensitive blast radius correct for "
                  f"{fixes['twinCorrect']}/{fixes['count']}; OPA what-if on the baseline graph correct for "
                  f"{fixes['whatifCorrect']}/{fixes['whatifEvaluated']}."
                  + (f" Not measurable without a dataplane (network fixes): {', '.join(fixes['notMeasured'])}."
                     if fixes.get("notMeasured") else ""), "",
                  "| Fix | Title | Baseline reach | What-if predicted | Twin predicted | Observed after fix | Effective | Safe |",
                  "|---|---|---|---|---|---|---|---|"]
        for row in fixes["rows"]:
            r = row["residualSensitive"]
            whatif = "–" if r["whatifPredicted"] is None else names(r["whatifPredicted"])
            lines.append(f"| {row['id']} | {row['title']} | {names(r['baselineObserved'])} | {whatif} | "
                         f"{names(r['twinPredicted'])} | {names(r['observed'])} | "
                         f"{'–' if row['effective'] is None else 'yes' if row['effective'] else '**no**'} | "
                         f"{'–' if row['operationallySafe'] is None else 'yes' if row['operationallySafe'] else '**no**'} |")
        lines.append("")
    posture = summary.get("posture")
    if posture:
        lines += ["## Isolated-misconfiguration scanner (OPA posture rules) vs attack-path prediction", "",
                  f"Engine: {posture['engine']}. Scenario-level: does the method flag scenarios where the oracle "
                  "observed a path from the start workload to sensitive data?", "",
                  "| Method | TP | FP | FN | TN | Precision | Recall |", "|---|---|---|---|---|---|---|"]
        for name, row in posture["scenarioLevel"].items():
            lines.append(f"| {name} | {row['tp']} | {row['fp']} | {row['fn']} | {row['tn']} | "
                         f"{_fmt(row['precision'])} | {_fmt(row['recall'])} |")
        lines += ["", f"Scanner findings: {posture['totalFindings']} total, "
                  f"{posture['findingsOnScenariosWithoutAttack']} on scenarios with no observed attack path. "
                  f"By rule: " + ", ".join(f"{k} ×{v}" for k, v in posture["ruleCounts"].items()), ""]
    lines += ["## Missed and false sensitive targets (blast radius from the start workload)", ""]
    for s in summary["scenarios"]:
        for m in models:
            br = s["metrics"][m]["blastRadius"]
            if br["missedSensitive"] or br["falseSensitive"]:
                lines.append(f"- {s['id']} · {m}: missed {br['missedSensitive'] or '∅'}; false {br['falseSensitive'] or '∅'}")
    lines += ["", "## Oracle fidelity (cloud sandbox vs AWS documented semantics)", "",
              "Measured by the oracle self-test at the start of this run. Scenarios avoid semantics where the sandbox disagrees with AWS.", "",
              "| Check | Semantic | AWS documented | Sandbox observed | Agrees |", "|---|---|---|---|---|"]
    lines += [f"| {f['id']} | {f['semantic']} | {f['aws']} | {f['sandbox']} | {'yes' if f['agrees'] else '**no**'} |"
              for f in meta["oracleFidelity"]]
    (out_dir / "report.md").write_text("\n".join(line for line in lines if line is not None) + "\n")

    with open(out_dir / "scenario-metrics.csv", "w", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(["scenario", "family", "model", "tp", "fp", "fn", "tn", "precision", "recall", "f1",
                         "blast_jaccard", "sensitive_precision", "sensitive_recall", "stability"])
        for s in summary["scenarios"]:
            for m in models:
                r = s["metrics"][m]
                writer.writerow([s["id"], s["family"], m, r["tp"], r["fp"], r["fn"], r["tn"], r["precision"],
                                 r["recall"], r["f1"], r["blastRadius"]["jaccard"],
                                 r["blastRadius"]["sensitivePrecision"], r["blastRadius"]["sensitiveRecall"],
                                 s["stability"]])
