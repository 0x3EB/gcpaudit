#!/usr/bin/env bash
# Construit les exécutables Go (aucune dépendance, un seul fichier) depuis Linux, sans Docker ni Wine :
#   dist-go/gcpaudit.exe             Windows x64        dist-go/gcpaudit-arm64.exe       Windows ARM64
#   dist-go/gcpaudit-linux           Linux x64          dist-go/gcpaudit-linux-arm64     Linux ARM64
#   dist-go/gcpaudit-darwin-amd64    macOS Intel        dist-go/gcpaudit-darwin-arm64    macOS Apple Silicon
#   dist-go/SHA256SUMS
# Prérequis : Go >= 1.23 (GO=chemin du binaire go ; défaut : ~/.local/go/bin/go, sinon go du PATH).
# Tests : parité du moteur Go avec le moteur Python + tests unitaires, avant compilation.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(dirname "$here")
GO=${GO:-$HOME/.local/go/bin/go}
[ -x "$GO" ] || GO=$(command -v go)
cd "$root/go"
ver=$(sed -n 's/^const Version = "\(.*\)"/\1/p' internal/version/version.go)
echo "[*] gcpaudit $ver — tests"
"$GO" vet ./...
"$GO" test ./... 2>&1 | grep -v "no test files"
out="$root/dist-go"
rm -rf "$out" && mkdir -p "$out"
flags=(-trimpath -buildvcs=false -ldflags "-s -w")
echo "[*] Compilation"
for t in windows/amd64/gcpaudit.exe windows/arm64/gcpaudit-arm64.exe linux/amd64/gcpaudit-linux \
         linux/arm64/gcpaudit-linux-arm64 darwin/amd64/gcpaudit-darwin-amd64 darwin/arm64/gcpaudit-darwin-arm64; do
  os=${t%%/*}; rest=${t#*/}; arch=${rest%%/*}; name=${rest#*/}
  CGO_ENABLED=0 GOOS=$os GOARCH=$arch "$GO" build "${flags[@]}" -o "$out/$name" .
done
(cd "$out" && sha256sum gcpaudit* > SHA256SUMS)
ls -l "$out"
