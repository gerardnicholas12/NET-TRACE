$ErrorActionPreference = "Stop"
Set-Location (Split-Path -Parent $PSScriptRoot)
$python = Join-Path (Get-Location) ".venv\Scripts\python.exe"
$owned = Get-CimInstance Win32_Process | Where-Object {
    $_.Name -eq 'python.exe' -and $_.CommandLine -like "*$python*" -and
    $_.CommandLine -match 'backend\.main:app|backend\.workers\.monitoring_worker|dashboard/app\.py'
}
foreach ($process in $owned) {
    Stop-Process -Id $process.ProcessId -ErrorAction SilentlyContinue
}
Write-Output "Stopped the local NET-TRACE processes."
