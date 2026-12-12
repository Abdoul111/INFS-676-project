# One-command OSAKA demo (Windows PowerShell, Docker Desktop running).
#   .\demo-osaka.ps1          start OSAKA, load the archived graph, open the dashboard
#   .\demo-osaka.ps1 -Stop    stop the OSAKA containers
# The first run downloads and builds OSAKA (a few minutes); later runs take seconds.
param([switch]$Stop)
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

if ($Stop) {
    & powershell -ExecutionPolicy Bypass -File .\scripts\osaka\stop-osaka.ps1
    exit $LASTEXITCODE
}

& powershell -ExecutionPolicy Bypass -File .\scripts\osaka\sync-osaka.ps1
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host ""
Write-Host "OSAKA dashboard: http://127.0.0.1:8082"
Write-Host "If asked to connect: bolt://127.0.0.1:7687  user neo4j  password OsakaLocalOnly-ChangeMe"
Start-Process "http://127.0.0.1:8082"
