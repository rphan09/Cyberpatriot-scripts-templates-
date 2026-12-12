@echo off
REM ============================================================================
REM  CyberPatriot Windows SERVER hardening launcher
REM  Right-click this file and choose "Run as administrator".
REM
REM  Arguments are passed to Server-Hardening.ps1, for example:
REM     Start-ServerHardening.bat -DryRun
REM     Start-ServerHardening.bat -Only Shares,IIS
REM     Start-ServerHardening.bat -ListSteps
REM ============================================================================
net session >nul 2>&1
if errorlevel 1 (
    echo.
    echo  This must be run as Administrator. Right-click the file and choose "Run as administrator".
    echo.
    pause
    exit /b 1
)
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Get-ChildItem -LiteralPath '%~dp0' -Recurse -File | Unblock-File; & '%~dp0Server-Hardening.ps1' %*"
pause
