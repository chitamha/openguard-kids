@echo off
title OpenGuard Kids - HTTPS local
echo OpenGuard Kids - https://127.0.0.1:8443/dashboard
echo Keep this window open while testing. Press Ctrl+C to stop.
powershell.exe -NoProfile -File "%~dp0start_local_https.ps1"
if errorlevel 1 pause
