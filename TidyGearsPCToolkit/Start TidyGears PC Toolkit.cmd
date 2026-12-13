@echo off
rem TidyGears PC Toolkit - portable launcher. Asks for admin rights (UAC), nothing is installed.
start "" powershell.exe -NoProfile -ExecutionPolicy Bypass -STA -WindowStyle Hidden -File "%~dp0TidyGearsPC.ps1"
