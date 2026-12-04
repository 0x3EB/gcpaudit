@echo off
setlocal
set "PY=%~dp0python\python.exe"
"%PY%" -c "" >nul 2>&1 || goto :blocked
"%PY%" -X utf8 -m gcpaudit %*
exit /b %errorlevel%

:blocked
echo [!] Impossible de lancer "%PY%".
echo     Le poste bloque peut-etre les programmes lances depuis ce dossier : AppLocker, antivirus.
echo     Essayer un autre dossier, ou lancer gcpaudit depuis Cloud Shell.
if "%~1"=="" pause
exit /b 1
