# Restart WEBAUDIT API (fixes stuck uvicorn --reload on :8000)
$ErrorActionPreference = "Continue"
$root = Split-Path $PSScriptRoot -Parent
Set-Location "$root\backend"

Write-Host "Stopping uvicorn/python workers..."
Get-CimInstance Win32_Process -Filter "Name='python.exe'" -ErrorAction SilentlyContinue |
    Where-Object { $_.CommandLine -match "uvicorn" } |
    ForEach-Object {
        Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue
        Write-Host "  stopped PID $($_.ProcessId)"
    }
Start-Sleep -Seconds 2

function Test-ApiPort([int]$Port) {
    try {
        $r = Invoke-WebRequest -Uri "http://127.0.0.1:$Port/api/v1/health" -UseBasicParsing -TimeoutSec 2
        return $r.StatusCode -eq 200
    } catch {
        return $false
    }
}

$port = 0
foreach ($candidate in 8000, 8001, 8002) {
    $inUse = Get-NetTCPConnection -LocalPort $candidate -State Listen -ErrorAction SilentlyContinue
    if ($inUse -and (Test-ApiPort $candidate)) {
        Write-Host "API already healthy on http://127.0.0.1:$candidate"
        Write-Host "Set frontend/.env.local: NEXT_PUBLIC_API_URL=http://127.0.0.1:$candidate"
        exit 0
    }
}

foreach ($candidate in 8000, 8001, 8002) {
    Write-Host "Trying port $candidate ..."
    $proc = Start-Process -FilePath ".\.venv\Scripts\python.exe" `
        -ArgumentList "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", "$candidate" `
        -PassThru -WindowStyle Normal
    Start-Sleep -Seconds 3
    if (Test-ApiPort $candidate) {
        $port = $candidate
        Write-Host ""
        Write-Host "OK: http://127.0.0.1:$port/api/v1/health"
        Write-Host "Update frontend/.env.local:"
        Write-Host "  NEXT_PUBLIC_API_URL=http://127.0.0.1:$port"
        Write-Host "Then restart: cd frontend; npm run dev"
        exit 0
    }
    Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 1
}

Write-Host "Failed to bind API. Close all terminals with uvicorn or reboot Windows (port 8000 may be a zombie socket)."
exit 1
