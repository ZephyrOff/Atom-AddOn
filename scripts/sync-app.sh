#!/bin/sh
# Recopie les sources de l'application dans l'add-on (le contexte de build ne peut pas sortir de atom/).
# Usage : scripts/sync-app.sh [chemin/vers/le/depot/app]   (par défaut : ../Atom, à côté de ce dépôt)
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
app=${1:-"$root/../Atom"}
[ -f "$app/Cargo.toml" ] || { echo "Application introuvable : $app" >&2; exit 1; }
rm -rf "$root/atom/app"
mkdir -p "$root/atom/app"
cp -R "$app/Cargo.toml" "$app/Cargo.lock" "$app/src" "$app/ui" "$root/atom/app/"
v=$(sed -n 's/^version = "\(.*\)"/\1/p' "$root/atom/app/Cargo.toml" | head -n 1)
echo "Sources $v copiées dans atom/app. Vérifie que atom/config.yaml porte la même version."
