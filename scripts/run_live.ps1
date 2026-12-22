param([switch]$ConfigurePublicProfile)
$ErrorActionPreference = "Stop"
Set-Location (Split-Path -Parent $PSScriptRoot)
if ($ConfigurePublicProfile) {
    & '.\.venv\Scripts\python.exe' -m scripts.configure_live
    if ($LASTEXITCODE -ne 0) { throw "Live configuration failed" }
}
& "$PSScriptRoot\run_demo.ps1"
