@echo off
setlocal
cd /d "%~dp0"
title NEXARIS Cyber Defense Platform - WPF
where dotnet >nul 2>&1
if errorlevel 1 (
  echo .NET SDK not found.
  echo Install the .NET 10 SDK for Windows.
  pause
  exit /b 1
)
for /f "tokens=1" %%v in ('dotnet --version') do set DOTNET_VERSION=%%v
echo .NET SDK: %DOTNET_VERSION%
echo Starting NEXARIS C# WPF Workbench...
dotnet run --project "desktop\NEXARIS.Desktop\NEXARIS.Desktop.csproj"
if errorlevel 1 pause
endlocal
