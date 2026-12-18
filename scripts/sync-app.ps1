# Recopie les sources de l'application dans l'add-on (le contexte de build ne peut pas sortir de atom/).
# Usage : scripts\sync-app.ps1 [-App chemin\vers\le\depot\app]   (par défaut : ..\Atom, à côté de ce dépôt)
param([string]$App)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
if (-not $App) { $App = Join-Path (Split-Path -Parent $root) "Atom" }
if (-not (Test-Path (Join-Path $App "Cargo.toml"))) { throw "Application introuvable : $App" }
$dst = Join-Path $root "atom\app"
if (Test-Path $dst) { Remove-Item $dst -Recurse -Force }
New-Item -ItemType Directory -Path $dst | Out-Null
Copy-Item (Join-Path $App "Cargo.toml"), (Join-Path $App "Cargo.lock") $dst
Copy-Item (Join-Path $App "src"), (Join-Path $App "ui") $dst -Recurse
$v = (Select-String -Path (Join-Path $dst "Cargo.toml") -Pattern '^version = "(.+)"').Matches[0].Groups[1].Value
Write-Host "Sources $v copiées dans atom\app. Vérifie que atom\config.yaml porte la même version."
