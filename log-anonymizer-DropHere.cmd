@echo off
setlocal EnableExtensions
chcp 65001 >nul

set "PS_SCRIPT=%~dp0log-anonymizer.ps1"
if not exist "%PS_SCRIPT%" (
    echo [FEHLER] PowerShell-Script nicht gefunden: "%PS_SCRIPT%"
    pause
    exit /b 1
)

if "%~1"=="" (
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%PS_SCRIPT%"
) else (
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%PS_SCRIPT%" %*
)

set "EXIT_CODE=%ERRORLEVEL%"
echo.
if not "%EXIT_CODE%"=="0" (
    echo [FEHLER] Verarbeitung mit Fehlercode %EXIT_CODE% beendet.
)
pause
exit /b %EXIT_CODE%
