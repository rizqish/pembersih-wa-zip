@echo off
title Pembersih Malware ZIP WhatsApp - Pindai dan Bersihkan
cd /d "%~dp0"

net session >nul 2>&1 || (powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs" & exit /b)

cls
echo   ________________________________________________________________
echo.
echo       PEMBERSIH MALWARE ZIP WHATSAPP (100%% LOKAL / OFFLINE)
echo   ________________________________________________________________
echo.
echo   Tahap pertama: memindai komputer (sekitar 2 sampai 10 menit).
echo   Jangan tutup jendela ini selama pemindaian berlangsung.
echo.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0pembersih-wa-zip.ps1"
set HASIL=%errorlevel%

echo.
if "%HASIL%"=="0" (
  echo   ________________________________________________________________
  echo.
  echo       PC BERSIH: tidak ditemukan malware ZIP WhatsApp.
  echo   ________________________________________________________________
  echo.
  pause
  exit /b
)

if "%HASIL%"=="3" (
  echo   ________________________________________________________________
  echo.
  echo       Hanya ada PERINGATAN di atas, tanpa penghapusan otomatis.
  echo       Baca penjelasan dan saran pada tiap peringatan tersebut.
  echo   ________________________________________________________________
  echo.
  pause
  exit /b
)

echo   ________________________________________________________________
echo.
echo       TEMUAN BAHAYA TERDETEKSI DI ATAS.
echo   ________________________________________________________________
echo.
echo   File berbahaya tidak dihapus permanen, melainkan dipindahkan ke
echo   C:\WAZipKarantina lengkap dengan cadangan pemulihan.
echo.
set /p JAWAB=  Ketik Y lalu tekan Enter untuk BERSIHKAN sekarang (atau Enter untuk batal): 

if /i not "%JAWAB%"=="Y" (
  echo.
  echo   Dibatalkan. Tidak ada perubahan pada sistem.
  pause
  exit /b
)

echo.
echo   Menjalankan proses karantina dan pembersihan...
echo.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0pembersih-wa-zip.ps1" -Perbaiki

echo.
echo   ________________________________________________________________
echo.
echo       PROSES PEMBERSIHAN SELESAI.
echo   ________________________________________________________________
echo.
echo   Wajib lakukan langkah berikut sekarang:
echo     1. Restart komputer Anda.
echo     2. Setelah menyala kembali, jalankan MULAI-DI-SINI.bat sekali
echo        lagi sampai muncul keterangan PC BERSIH.
echo     3. Dari HP: buka WhatsApp ^> Perangkat tertaut ^> Keluar dari semua.
echo     4. Dari HP: ganti password email, akun Google, dan perbankan.
echo.
pause
