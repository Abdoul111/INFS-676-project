"""Cloud Security Digital Twin: prediction models, ground-truth oracle and experiment runner."""

from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
EXPERIMENT_DIR = PROJECT_ROOT.parent / "experimentation"
SCENARIO_DIR = EXPERIMENT_DIR / "scenarios"
RESULTS_DIR = EXPERIMENT_DIR / "results"
