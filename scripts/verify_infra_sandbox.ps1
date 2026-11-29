# Verify infra sandbox for WEBAUDIT (run from repo root)
$ErrorActionPreference = "Stop"
$container = "webaudit-red-sandbox"

Write-Host "=== Docker container ===" -ForegroundColor Cyan
docker ps -a --filter "name=$container" --format "table {{.Names}}\t{{.Status}}\t{{.Image}}"

$running = docker ps -q --filter "name=$container" --filter "status=running"
if (-not $running) {
    Write-Host "Container not running. Start:" -ForegroundColor Yellow
    Write-Host "  docker compose -f docker-compose.red.yml up -d red-sandbox"
    exit 1
}

Write-Host ""
Write-Host "=== Tools in sandbox ===" -ForegroundColor Cyan
$tools = @("nmap", "nuclei", "sqlmap", "ffuf", "msfconsole")
foreach ($t in $tools) {
    $path = docker exec $container which $t 2>$null
    if ($path) {
        Write-Host "  OK  $t -> $path" -ForegroundColor Green
    } else {
        Write-Host "  MISS $t" -ForegroundColor Red
    }
}

Write-Host ""
Write-Host "=== Ping ===" -ForegroundColor Cyan
$ping = docker exec $container bash -lc "echo WEBAUDIT_INFRA_OK"
if ($ping -match "WEBAUDIT_INFRA_OK") {
    Write-Host "  OK  docker exec" -ForegroundColor Green
} else {
    Write-Host "  FAIL ping" -ForegroundColor Red
}

Write-Host ""
Write-Host "=== API (optional) ===" -ForegroundColor Cyan
try {
    $opts = Invoke-RestMethod -Uri "http://localhost:8000/api/v1/scans/options" -TimeoutSec 10
    if ($null -ne $opts.infra) {
        $sa = $opts.infra.sandbox_available
        Write-Host "  infra.sandbox_available = $sa"
        if ($opts.nuclei) {
            Write-Host "  nuclei.available = $($opts.nuclei.available)"
        }
    } else {
        Write-Host "  Restart backend - old API without infra in /scans/options" -ForegroundColor Yellow
    }
}
catch {
    Write-Host "  API not reachable on :8000" -ForegroundColor Yellow
}

Write-Host ""
Write-Host "Done." -ForegroundColor Cyan
