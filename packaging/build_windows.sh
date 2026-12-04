#!/usr/bin/env bash
# Construit les livrables Windows depuis Linux (Docker requis, aucun poste Windows nécessaire) :
#   dist/gcpaudit.exe                          exécutable autonome (PyInstaller, un seul fichier)
#   dist/gcpaudit-<v>-portable-win64.zip       dossier portable : Python officiel embarqué + gcpaudit.cmd
#   dist/SHA256SUMS.txt, dist/BUILDINFO.txt    empreintes et versions des composants embarqués
# Les deux livrables sont testés sous Wine avant d'être copiés dans dist/.
# GCPAUDIT_BUILD_OFFLINE=1 packaging/build_windows.sh : sans réseau (image déjà construite).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(dirname "$here")
ver=$(sed -n 's/^__version__ = "\(.*\)"/\1/p' "$root/gcpaudit/__init__.py")
# GCPAUDIT_BUILD_OFFLINE=1 : image existante réutilisée, conteneur sans réseau (test HTTPS réel vers Google sauté).
net=()
if [ "${GCPAUDIT_BUILD_OFFLINE:-0}" = 1 ]; then
  docker image inspect gcpaudit-winbuild >/dev/null || { echo "[!] image gcpaudit-winbuild absente" >&2; exit 1; }
  net=(--network none -e OFFLINE=1)
else
  docker build -t gcpaudit-winbuild -f "$here/Dockerfile.wine" "$here"
fi
rm -rf "$root/dist"
mkdir -p "$root/dist"
docker run --rm "${net[@]}" -e VERSION="$ver" -e HOST_UID="$(id -u)" -e HOST_GID="$(id -g)" \
  -v "$root:/src:ro" -v "$root/dist:/out" gcpaudit-winbuild bash /src/packaging/build_in_container.sh
ls -l "$root/dist"
