@echo off
setlocal
title Network Analyzer v43.2 - STOP
echo Stopping Network Analyzer v43.2...
taskkill /FI "WINDOWTITLE eq Network Analyzer v43.2 - ALL" /T /F >nul 2>&1
taskkill /FI "WINDOWTITLE eq Network Analyzer v43.2 - ALL*" /T /F >nul 2>&1
echo Done.
timeout /t 2 /nobreak >nul
