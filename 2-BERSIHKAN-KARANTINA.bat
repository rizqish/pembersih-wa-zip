@echo off
title Pembersih Malware ZIP WhatsApp - Bersihkan dan Karantina
cd /d "%~dp0"
net session >nul 2>&1 || (powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs" & exit /b)
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0pembersih-wa-zip.ps1" -Perbaiki
pause
