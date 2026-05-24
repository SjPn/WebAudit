# WEBAUDIT Windows Installation Script
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)

Write-Host "=== WEBAUDIT Installation ===" -ForegroundColor Cyan

# Backend
Set-Location "$Root\backend"
python -m venv .venv
& .\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
try { playwright install chromium } catch { Write-Host "Playwright install skipped" }

New-Item -ItemType Directory -Force -Path "$Root\data\screenshots", "$Root\data\reports", "$Root\data\har", "$Root\data\wordlists" | Out-Null
if (-not (Test-Path "$Root\.env")) { Copy-Item "$Root\.env.example" "$Root\.env" }

# Frontend
Set-Location "$Root\frontend"
npm install

Write-Host ""
Write-Host "Installation complete!" -ForegroundColor Green
Write-Host "  Backend:  cd backend; .\.venv\Scripts\Activate.ps1; uvicorn app.main:app --reload"
Write-Host "  Frontend: cd frontend; npm run dev   (http://127.0.0.1:4000)"
Write-Host "  Note: ports 2916-3115 may be reserved by Hyper-V on Windows"
