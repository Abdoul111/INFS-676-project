"""Regenerate the report figures from the committed experiment results.

    python Report/source/figures/make_figures.py
"""
import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

HERE = Path(__file__).resolve().parent
RESULTS = HERE.parents[2] / "INFS676-project" / "results"
MODELS = ["v1", "v2", "v3"]
NAMES = {"v1": "v1 original builder", "v2": "v2 RBAC + IAM semantics", "v3": "v3 + network layer"}
COLORS = {"v1": "#257de0", "v2": "#f47230", "v3": "#00b894"}  # validated categorical slots 1-3
TEXT, MUTED, GRID = "#191919", "#666666", "#e6e6e6"

plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 9, "svg.fonttype": "path",
                     "axes.edgecolor": MUTED, "axes.labelcolor": TEXT, "xtick.color": MUTED, "ytick.color": MUTED,
                     "axes.spines.top": False, "axes.spines.right": False})


def load(run):
    return json.loads((RESULTS / run / "summary.json").read_text())


def grouped_bars(ax, groups, values, title):
    width = 0.26
    for i, model in enumerate(MODELS):
        xs = [g + (i - 1) * (width + 0.02) for g in range(len(groups))]
        bars = ax.bar(xs, values[model], width, color=COLORS[model], label=NAMES[model], zorder=3)
        for x, v in zip(xs, values[model]):
            ax.text(x, v + 0.015, f"{v:.2f}", ha="center", va="bottom", fontsize=7, color=TEXT)
    ax.set_xticks(range(len(groups)), groups)
    ax.set_ylim(0, 1.1)
    ax.set_yticks([0, 0.25, 0.5, 0.75, 1.0])
    ax.grid(axis="y", color=GRID, zorder=0)
    ax.set_title(title, loc="left", fontsize=10, color=TEXT)


def fig_models():
    summary = load("ci-kind")
    metrics = [("precision", "Precision"), ("recall", "Recall"), ("f1", "F1"), ("meanBlastRadiusJaccard", "Blast-radius\nJaccard")]
    values = {m: [summary["overall"][m][k] for k, _ in metrics] for m in MODELS}
    fig, ax = plt.subplots(figsize=(6.4, 2.8))
    grouped_bars(ax, [label for _, label in metrics], values, "Hand-written corpus, full lab (15 scenarios × 3 runs, 443 measured edges)")
    ax.legend(frameon=False, ncol=3, loc="upper center", bbox_to_anchor=(0.5, -0.18), fontsize=8)
    fig.tight_layout()
    fig.savefig(HERE / "fig-models.svg")


def fig_generalization():
    corpus, generated = load("ci-kind"), load("ci-kind-generated")
    values = {m: [corpus["overall"][m]["f1"], generated["overall"][m]["f1"]] for m in MODELS}
    fig, ax = plt.subplots(figsize=(6.4, 2.5))
    grouped_bars(ax, ["Hand-written corpus (15)", "Random configurations (20)"], values, "Edge-level F1, full lab")
    ax.legend(frameon=False, ncol=3, loc="upper center", bbox_to_anchor=(0.5, -0.14), fontsize=8)
    fig.tight_layout()
    fig.savefig(HERE / "fig-generalization.svg")


def fig_scale():
    rows = json.loads((RESULTS / "scale" / "scale.json").read_text())["rows"]
    workloads = [r["workloads"] for r in rows]
    fig, (left, right) = plt.subplots(1, 2, figsize=(6.4, 2.5))
    left.plot(workloads, [r["candidateEdges"] for r in rows], marker="o", color=COLORS["v1"], lw=2)
    left.set_yscale("log"); left.set_xscale("log")
    left.set_title("Candidate attack edges", loc="left", fontsize=10, color=TEXT)
    left.set_xlabel("workloads"); left.grid(color=GRID)
    for model in MODELS:
        right.plot(workloads, [r[f"predict_{model}"] for r in rows], marker="o", lw=2, color=COLORS[model], label=model)
    right.set_xscale("log"); right.set_yscale("log")
    right.set_title("Prediction time (s)", loc="left", fontsize=10, color=TEXT)
    right.set_xlabel("workloads"); right.grid(color=GRID)
    right.legend(frameon=False, fontsize=8)
    fig.tight_layout()
    fig.savefig(HERE / "fig-scale.svg")


if __name__ == "__main__":
    fig_models()
    fig_generalization()
    fig_scale()
    print("figures written to", HERE)
