@echo off
setlocal
title Tenant Security Assessment
rem Starts the guided assessment in PowerShell 7. Keep this file next to the app folder.
set "HERE=%~dp0"
set "SCRIPT=%HERE%app\Start-Assessment.ps1"
if not exist "%SCRIPT%" set "SCRIPT=%HERE%Start-Assessment.ps1"
if not exist "%SCRIPT%" goto incomplete

set "PWSH="
for %%P in (pwsh.exe) do set "PWSH=%%~$PATH:P"
if not defined PWSH if exist "%ProgramW6432%\PowerShell\7\pwsh.exe" set "PWSH=%ProgramW6432%\PowerShell\7\pwsh.exe"
if not defined PWSH if exist "%ProgramFiles%\PowerShell\7\pwsh.exe" set "PWSH=%ProgramFiles%\PowerShell\7\pwsh.exe"
if not defined PWSH if exist "%LOCALAPPDATA%\Microsoft\WindowsApps\pwsh.exe" set "PWSH=%LOCALAPPDATA%\Microsoft\WindowsApps\pwsh.exe"
if not defined PWSH goto nopwsh

rem The policy applies to this one process. A policy set by your organization still wins.
"%PWSH%" -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%SCRIPT%"
set "CODE=%ERRORLEVEL%"
echo.
pause
exit /b %CODE%

:incomplete
echo.
echo  The package is incomplete.
echo  If you opened this file from inside the zip, extract the whole zip first:
echo  right-click the zip, choose Extract All, then start Start-Assessment.cmd
echo  from the extracted folder.
echo.
pause
exit /b 3

:nopwsh
echo.
echo  PowerShell 7 is required and was not found on this computer.
echo  Install it with:   winget install --id Microsoft.PowerShell
echo  or from:           https://aka.ms/powershell
echo  Then start Start-Assessment.cmd again.
echo.
pause
exit /b 2
