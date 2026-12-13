@echo off
rem Runs every check in this window and saves an HTML report in the Reports folder (no GUI).
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0TidyGearsPC.ps1" -Cli
echo.
pause
