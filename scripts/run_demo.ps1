$ErrorActionPreference = "Stop"
Set-Location (Split-Path -Parent $PSScriptRoot)
$python = Join-Path (Get-Location) ".venv\Scripts\python.exe"
if (-not (Test-Path -LiteralPath $python)) { throw "Create .venv and install requirements first." }
$existing = Get-CimInstance Win32_Process | Where-Object {
    $_.Name -eq 'python.exe' -and $_.CommandLine -like "*$python*" -and
    $_.CommandLine -match 'backend\.main:app|backend\.workers\.monitoring_worker|dashboard/app\.py'
}
if ($existing) { throw "NET-TRACE is already running. Run scripts\stop.ps1 before starting again." }
& $python -m alembic upgrade head
if ($LASTEXITCODE -ne 0) { throw "Migration failed" }
& $python -m scripts.initialize_demo
if ($LASTEXITCODE -ne 0) { throw "Initialization failed" }
$logs = Join-Path (Get-Location) "logs"
New-Item -ItemType Directory -Force -Path $logs | Out-Null
Start-Process -FilePath $python -ArgumentList '-m','uvicorn','backend.main:app','--host','127.0.0.1','--port','8000' -WindowStyle Hidden -RedirectStandardOutput "$logs\api.out.log" -RedirectStandardError "$logs\api.err.log"
Start-Process -FilePath $python -ArgumentList '-m','backend.workers.monitoring_worker' -WindowStyle Hidden -RedirectStandardOutput "$logs\worker.out.log" -RedirectStandardError "$logs\worker.err.log"
Start-Process -FilePath $python -ArgumentList '-m','streamlit','run','dashboard/app.py','--server.address','127.0.0.1','--server.port','8501','--server.headless','true' -WindowStyle Hidden -RedirectStandardOutput "$logs\dashboard.out.log" -RedirectStandardError "$logs\dashboard.err.log"
Write-Output "Dashboard: http://127.0.0.1:8501 | API docs: http://127.0.0.1:8000/docs"

