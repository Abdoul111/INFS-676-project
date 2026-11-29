# One-command entry point (Windows PowerShell). macOS / Linux: use run.sh.
#   .\run.ps1 setup                 install Python dependencies
#   .\run.ps1 experiment [args]     run the experiment (args go to `python -m twin run`)
#   .\run.ps1 quick                 3 scenarios, 1 repetition (smoke test)
#   .\run.ps1 dashboard             open the results dashboard on http://127.0.0.1:5000
#   .\run.ps1 test                  unit tests (Python + Rego)
#   .\run.ps1 all                   setup + experiment + dashboard
# Requires Python 3.11+, Docker Desktop, kubectl and kind on PATH.
param([string]$Command = "all", [Parameter(ValueFromRemainingArguments = $true)][string[]]$Rest)
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
$py = if ($env:PYTHON) { $env:PYTHON } else { "python" }
function Invoke-Checked { & $args[0] $args[1..($args.Length - 1)]; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE } }
switch ($Command) {
  "setup"      { Invoke-Checked $py -m pip install -r requirements.txt }
  "experiment" { Invoke-Checked $py -m twin run @Rest }
  "quick"      { Invoke-Checked $py -m twin run -s S01 S06 S13 -r 1 }
  "dashboard"  { Start-Process "http://127.0.0.1:5000"; Invoke-Checked $py web/app.py }
  "test"       { Invoke-Checked $py -m pytest -q tests; if (Get-Command opa -ErrorAction SilentlyContinue) { Invoke-Checked opa test policies/opa } }
  "all"        { & $PSCommandPath setup; & $PSCommandPath experiment; & $PSCommandPath dashboard }
  default      { Get-Content $PSCommandPath -TotalCount 8 | Select-Object -Skip 1; exit 1 }
}
