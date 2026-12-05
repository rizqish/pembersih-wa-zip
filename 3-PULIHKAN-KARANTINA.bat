@echo off
title Pembersih Malware ZIP WhatsApp - Pulihkan Karantina
cd /d "%~dp0"
net session >nul 2>&1 || (powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs" & exit /b)
echo Tempel jalur lengkap file manifest.json yang ingin dipulihkan
echo Contoh: C:\WAZipKarantina\20261205-090000\manifest.json
set /p MANIFES=^> 
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0pembersih-wa-zip.ps1" -Pulihkan -Manifes "%MANIFES%"
pause
