# Full sync: Vault + SecLists wordlists, clean, methodology, playbooks
$ErrorActionPreference = "Stop"
$Root = Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
Set-Location $Root

$Vault = "E:\Other\PenTest\Vault"
$SecLists = "E:\SecLists-master"

Write-Host "=== Vault wordlists ==="
python backend/scripts/import_vault_wordlists.py --vault $Vault

Write-Host "=== SecLists merge ==="
python backend/scripts/import_seclists_wordlists.py --seclists $SecLists

Write-Host "=== Clean sqli/lfi ==="
python backend/scripts/clean_wordlists.py

Write-Host "=== Methodology checklist ==="
python backend/scripts/import_methodology_checklist.py --vault "$Vault\METHODOLOGY\Checklist.md"

Write-Host "=== HTB playbooks ==="
python backend/scripts/import_vault_playbooks.py --vault $Vault

Write-Host "=== Vault RAG index ==="
python backend/scripts/build_vault_rag_index.py --vault $Vault

Write-Host "Done. Restart backend: cd backend; uvicorn app.main:app --reload"
