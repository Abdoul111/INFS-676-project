#!/usr/bin/env bash
# One-command entry point (macOS / Linux). Windows: use run.ps1.
#   ./run.sh setup                 install Python dependencies
#   ./run.sh experiment [args]     run the experiment (args go to `python -m twin run`)
#   ./run.sh quick                 3 scenarios, 1 repetition (smoke test)
#   ./run.sh dashboard             open the results dashboard on http://127.0.0.1:5000
#   ./run.sh test                  unit tests (Python + Rego)
#   ./run.sh all                   setup + experiment + dashboard
set -euo pipefail
cd "$(dirname "$0")"
PY="${PYTHON:-python3}"
case "${1:-all}" in
  setup)      "$PY" -m pip install -r requirements.txt ;;
  experiment) shift; "$PY" -m twin run "$@" ;;
  quick)      "$PY" -m twin run -s S01 S06 S13 -r 1 ;;
  dashboard)  "$PY" web/app.py ;;
  test)       "$PY" -m pytest -q tests; if command -v opa >/dev/null; then opa test policies/opa; fi ;;
  all)        "$0" setup && "$0" experiment && "$0" dashboard ;;
  *)          sed -n '2,9p' "$0"; exit 1 ;;
esac
