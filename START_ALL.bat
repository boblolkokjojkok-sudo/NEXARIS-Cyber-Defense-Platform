@echo off
setlocal
title Network Analyzer v43.2 - ALL
cd /d "%~dp0"
echo ==============================================
echo      NETWORK ANALYZER v43.2 - ALL
echo ==============================================
echo.
where py >nul 2>&1
if errorlevel 1 (
  echo [ERROR] Python launcher ^(py^) not found.
  pause
  exit /b 1
)
py -3.13 -c "import scapy, psutil; print('Dependencies: OK')" >nul 2>&1
if errorlevel 1 (
  echo [ERROR] Scapy/psutil missing for Python 3.13.
  echo Run: py -3.13 -m pip install scapy psutil
  pause
  exit /b 1
)
echo [OK] Python 3.13 and dependencies detected.
echo [START] Analyzer + Web SOC...
start "" /min cmd /c "timeout /t 3 /nobreak >nul & start http://127.0.0.1:8765/api/v1/soc"
py -3.13 main.py --all
echo.
echo Network Analyzer stopped.
pause
