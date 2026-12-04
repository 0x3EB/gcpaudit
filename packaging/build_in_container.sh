#!/usr/bin/env bash
# Exécuté dans l'image gcpaudit-winbuild (voir build_windows.sh). /src en lecture seule, /out = dist/.
set -euo pipefail
v=${VERSION:?}
W=/tmp/b
P=$W/portable/gcpaudit-$v-portable-win64
crlf() { sed -e "s/@VERSION@/$v/g" -e "s/@PYV@/$PYV/g" -e 's/\r$//' -e 's/$/\r/' "$1" > "$2"; }
py() { wine 'C:\py\python.exe' "$@"; }          # Python 3.13 livré
py312() { wine 'C:\py312\python.exe' "$@"; }    # outil de construction (voir Dockerfile.wine)
fail() { echo "[!] $*" >&2; exit 1; }

rm -rf "$W" && mkdir -p "$W/t"
cp -r /src/gcpaudit /src/packaging "$W/"
find "$W" -name __pycache__ -prune -exec rm -rf {} +

# ---------------------------------------------------------------- exécutable unique (PyInstaller)
IFS=. read -r a b c <<< "$v"
cat > "$W/version_info.txt" <<EOF
VSVersionInfo(
  ffi=FixedFileInfo(filevers=($a, $b, $c, 0), prodvers=($a, $b, $c, 0), mask=0x3f, flags=0x0, OS=0x40004,
                    fileType=0x1, subtype=0x0, date=(0, 0)),
  kids=[
    StringFileInfo([StringTable('040C04B0', [
      StringStruct('FileDescription', 'gcpaudit - audit de configuration Google Cloud (lecture seule)'),
      StringStruct('FileVersion', '$v'), StringStruct('InternalName', 'gcpaudit'),
      StringStruct('OriginalFilename', 'gcpaudit.exe'), StringStruct('ProductName', 'gcpaudit'),
      StringStruct('ProductVersion', '$v')])]),
    VarFileInfo([VarStruct('Translation', [1036, 1200])])
  ]
)
EOF
echo "[*] PyInstaller"
py -m PyInstaller --noconfirm --clean --log-level WARN --onefile --console --name gcpaudit \
   --version-file "Z:$W/version_info.txt" --paths "Z:$W" --collect-submodules gcpaudit \
   --distpath "Z:$W/dist" --workpath "Z:$W/work" --specpath "Z:$W/spec" "Z:$W/packaging/entry.py"
EXE=$W/dist/gcpaudit.exe
[ -f "$EXE" ] || fail "gcpaudit.exe non produit"

# ---------------------------------------------------------------- dossier portable (Python embarqué)
echo "[*] Dossier portable"
mkdir -p "$P/python"
unzip -q /opt/python-embed.zip -d "$P/python"
pth=$(cd "$P/python" && ls ./*._pth | head -1)
zipname=$(cd "$P/python" && ls python3*.zip | head -1)
printf '%s\r\n.\r\n..\\app\r\n' "$zipname" > "$P/python/$pth"   # pas de « import site » : Python isolé
# shellcheck disable=SC2086
py312 -m pip install --disable-pip-version-check --quiet --no-compile --no-index --find-links 'C:\wheels' $PIPT \
   --target "Z:$P/app" "google-auth>=2.15" "requests>=2.28" "truststore>=0.9"
rm -rf "$P/app/bin"
cp -r "$W/gcpaudit" "$P/app/"
crlf "$W/packaging/gcpaudit.cmd" "$P/gcpaudit.cmd"
{ printf '\xef\xbb\xbf'; crlf "$W/packaging/LISEZMOI.txt" /dev/stdout; } > "$P/LISEZMOI.txt"
{
  echo "gcpaudit $v - construit le $(date -u +%Y-%m-%dT%H:%MZ)"
  echo "Python $PYV (python-$PYV-embed-amd64.zip, SHA-256 vérifiée)"
  echo
  echo "Composants embarqués :"
  py312 -m pip list --path "Z:$P/app" --format freeze --disable-pip-version-check 2>/dev/null | tr -d '\r'
  echo
  echo "Construction de l'exécutable : $(py -m PyInstaller --version | tr -d '\r') (PyInstaller)"
} > "$W/BUILDINFO.txt"

# ---------------------------------------------------------------- tests sous Wine
echo "[*] Tests"
PPY="$P/python/python.exe"
wine "$EXE" --version | tr -d '\r' | grep -q "gcpaudit $v" || fail "exe --version"
wine "$PPY" -X utf8 -m gcpaudit --version | tr -d '\r' | grep -q "gcpaudit $v" || fail "portable --version"
(cd "$P" && wine cmd /c gcpaudit.cmd --version) | tr -d '\r' | grep -q "gcpaudit $v" || fail "gcpaudit.cmd"
wine "$EXE" demo --out "Z:$W/t/exe" > "$W/t/exe.log" 2>&1 || { cat "$W/t/exe.log"; fail "exe demo"; }
wine "$PPY" -X utf8 -m gcpaudit demo --out "Z:$W/t/port" > "$W/t/port.log" 2>&1 || { cat "$W/t/port.log"; fail "portable demo"; }
for d in exe port; do
  [ -s "$W/t/$d/index.html" ] && [ -s "$W/t/$d/gcpaudit-demo-shop-prod/report.html" ] || fail "rapport $d absent"
done
# tests unitaires sur le Python 3.13 embarqué (ceux qui exigent TLS sont sautés : OpenSSL 3.5 sous Wine)
cp -r /src/tests "$W/tests" && : > "$W/tests/__init__.py"   # paquet importable pour la découverte avec -t
wine "$PPY" -X utf8 -m unittest discover -s "Z:$W/tests" -t "Z:$W" > "$W/t/unit.log" 2>&1 \
  || { cat "$W/t/unit.log"; fail "tests unitaires (3.13)"; }
u313=$(tail -1 "$W/t/unit.log" | tr -d '\r')
# tests unitaires complets + chaîne TLS Windows (truststore -> crypt32) avec le même code sous Python 3.12
export PYTHONPATH="Z:$W;C:\deps312"
py312 -X utf8 -m unittest discover -s "Z:$W/tests" -t "Z:$W" > "$W/t/unit312.log" 2>&1 \
  || { cat "$W/t/unit312.log"; fail "tests unitaires (3.12)"; }
u312=$(tail -1 "$W/t/unit312.log" | tr -d '\r')
# un jeton invalide doit être REFUSÉ par Google (HTTP 401) : preuve que la chaîne requests / TLS / API passe.
# --no-system-ca : le magasin Windows (truststore -> crypt32) n'est pas utilisable sous Wine.
# OFFLINE=1 (construction sans réseau) : test sauté, signalé dans BUILDINFO.txt.
if [ "${OFFLINE:-0}" = 1 ]; then
  live="appel HTTPS réel vers googleapis.com NON effectué (construction hors ligne)"
else
  out=$(py312 -X utf8 -m gcpaudit projects --auth token --token invalide --no-system-ca 2>&1 | tr -d '\r' || true)
  echo "$out" | grep -qi "ssl\|certificat" && { echo "$out"; fail "erreur TLS"; }
  echo "$out" | grep -q "denied" || { echo "$out"; fail "appel API (jeton invalide) : réponse inattendue"; }
  live="appel HTTPS réel vers googleapis.com OK (bundle certifi ; magasin Windows non testable sous Wine)"
fi
unset PYTHONPATH
echo "[+] Tests OK : 3.13 embarqué = $u313 ; 3.12 = $u312 ; $live"
{ echo; echo "Tests sous Wine : Python 3.13 embarqué : $u313 (tests TLS sautés : OpenSSL 3.5 ne s'initialise pas sous Wine) ;"
  echo "Python 3.12 : $u312 ; $live"; } >> "$W/BUILDINFO.txt"
sed 's/$/\r/' "$W/BUILDINFO.txt" > "$P/BUILDINFO.txt"

# ---------------------------------------------------------------- livrables
(cd "$W/portable" && zip -qr -9 "/out/gcpaudit-$v-portable-win64.zip" "gcpaudit-$v-portable-win64")
cp "$EXE" /out/gcpaudit.exe
cp "$W/BUILDINFO.txt" /out/BUILDINFO.txt
(cd /out && sha256sum gcpaudit.exe "gcpaudit-$v-portable-win64.zip" > SHA256SUMS.txt)
chown -R "${HOST_UID:-0}:${HOST_GID:-0}" /out
