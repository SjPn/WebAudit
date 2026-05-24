#!/usr/bin/env bash
set -euo pipefail

echo "=== WEBAUDIT Installation ==="

# Backend
cd "$(dirname "$0")/../backend"
python3.12 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
playwright install chromium 2>/dev/null || echo "Playwright install skipped (optional)"

mkdir -p ../data/{screenshots,reports,har,wordlists}
cp ../.env.example ../.env 2>/dev/null || true

# Frontend
cd ../frontend
npm install

echo ""
echo "Installation complete!"
echo "  Backend:  cd backend && source .venv/bin/activate && uvicorn app.main:app --reload"
echo "  Frontend: cd frontend && npm run dev"
