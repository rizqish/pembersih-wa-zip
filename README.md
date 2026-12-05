# Pembersih Malware ZIP WhatsApp (Edisi Bahasa Indonesia)

Alat pemindai dan pembersih portabel untuk PC atau laptop Windows yang tidak sengaja membuka file `.zip`, `.iso`, `pdf.iso`, `.vhd`, `.vbs`, atau `.lnk` berbahaya dari pesan WhatsApp (keluarga malware ValleyRAT, Winos 4.0, Silver Fox, TankRAT, Overlord, dan SORVEPOTEL).

Seluruh kode pada edisi ini berjalan 100% lokal (offline) di komputer Anda. Program tidak mengunduh skrip dari internet dan tidak mengirim laporan, nama akun, maupun sampel file ke server luar mana pun.

Jika file jebakan tersebut hanya dibuka di HP (Android atau iPhone) maupun MacBook, perangkat Anda aman karena varian malware ini hanya berjalan di sistem operasi Windows. Namun tetap waspada apabila HP Anda menyinkronkan unduhan otomatis ke Google Drive atau OneDrive yang terhubung ke PC Windows.

## Cara 1: Salin dan tempel 1 baris perintah (tanpa ekstrak manual)

Cara ini paling praktis karena Windows akan mengunduh paket lengkap dari repositori ini ke folder sementara lalu langsung memulai pemindaian:

1. Tekan dan tahan tombol **Windows** di keyboard, lalu tekan huruf **X**.
2. Klik **Terminal (Admin)** pada menu yang muncul (di Windows 10 pilih **Windows PowerShell (Admin)**), lalu klik **Yes** saat diminta izin.
3. Salin seluruh baris perintah di bawah ini, klik kanan di dalam jendela Terminal untuk menempelkannya, lalu tekan **Enter**:

```powershell
[Net.ServicePointManager]::SecurityProtocol="Tls12"; $z="$env:TEMP\wazip-id.zip"; $d="$env:TEMP\wazip-id"; Invoke-WebRequest "https://github.com/rizqish/pembersih-wa-zip/archive/refs/heads/main.zip" -OutFile $z -UseBasicParsing; Expand-Archive $z -DestinationPath $d -Force; $s="$d\pembersih-wa-zip-main\pembersih-wa-zip.ps1"; powershell -NoProfile -ExecutionPolicy Bypass -File $s; if ($LASTEXITCODE -eq 1 -and (Read-Host "Ketik Y lalu Enter untuk bersihkan") -eq "Y") { powershell -NoProfile -ExecutionPolicy Bypass -File $s -Perbaiki }
```

4. Jawab pertanyaan kepemilikan PC (`1` untuk kantor, `2` untuk pribadi, atau `Enter` jika ragu), lalu tunggu pemindaian delapan tahap selesai (sekitar 2 sampai 10 menit).
5. Jika hasilnya merah (**BAHAYA**), ketik `Y` lalu tekan `Enter` untuk mengarantina semua temuan berbahaya, kemudian **restart PC Anda** dan jalankan ulang perintah di atas hingga muncul **PC BERSIH**.

Jika Anda tidak sengaja menekan `Enter` sebelum mengetik `Y`, tempel perintah ini di jendela Terminal yang sama untuk menjalankan pembersihannya:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File "$env:TEMP\wazip-id\pembersih-wa-zip-main\pembersih-wa-zip.ps1" -Perbaiki
```

## Cara 2: Unduh ZIP dan klik dua kali (100% offline setelah diunduh)

Gunakan cara ini jika Anda ingin menyimpan salinan alat di flashdisk atau memindai PC yang internetnya sudah dicabut:

1. Klik tombol hijau **Code** di bagian atas halaman GitHub ini, lalu pilih **Download ZIP**.
2. Buka folder **Downloads**, klik kanan file `pembersih-wa-zip-main.zip`, pilih **Extract All**, lalu klik **Extract**.
3. Di dalam folder hasil ekstrak, klik dua kali file `MULAI-DI-SINI.bat` (atau klik kanan lalu pilih **Run as administrator**):
   - Jika muncul kotak biru **Windows protected your PC** (*Microsoft Defender SmartScreen*), klik tulisan **More info** (*Info selengkapnya*), lalu klik tombol **Run anyway** (*Tetap jalankan*). Peringatan ini normal muncul karena file `.bat` sumber terbuka tidak memakai sertifikat komersial berbayar.
   - Saat muncul jendela konfirmasi *Do you want to allow this app to make changes to your device?*, klik **Yes**.
4. Jawab pertanyaan kepemilikan PC:
   - Ketik `1` lalu `Enter` jika PC milik kantor yang dikelola tim IT perusahaan.
   - Ketik `2` lalu `Enter` jika PC atau laptop milik pribadi.
   - Tekan `Enter` langsung jika tidak yakin.
5. Tunggu proses pemindaian delapan tahap selesai (sekitar 2 sampai 10 menit):
   - **PC BERSIH** (hijau): tidak ditemukan malware kampanye ZIP WhatsApp yang dikenali.
   - **PERINGATAN** (kuning): tidak ada file yang dihapus otomatis. Baca penjelasan dan saran tindakan di bawah tiap baris kuning.
   - **BAHAYA** (merah): ketik `Y` lalu tekan `Enter` untuk mengarantina semua temuan berbahaya. Browser akan ditutup sementara agar sesi WhatsApp Web lokal di PC ini keluar.
6. Setelah karantina selesai, **restart PC Anda**, lalu jalankan `MULAI-DI-SINI.bat` sekali lagi hingga hasilnya **PC BERSIH**.

Semua file yang dibersihkan tidak dihapus permanen, melainkan dipindahkan ke `C:\WAZipKarantina\<tanggal-waktu>\` beserta cadangan registry (`.reg`), scheduled task (`.xml`), dan `manifest.json`. Jika ada file yang keliru dikarantina, jalankan `3-PULIHKAN-KARANTINA.bat` untuk mengembalikannya.

## Langkah wajib lewat HP jika Anda telanjur membuka file malware di PC

Malware seperti ValleyRAT dan pencuri data pendampingnya dapat mengambil sesi login browser serta kata sandi yang tersimpan di Chrome atau Edge. Sekalipun PC sudah dibersihkan atau diinstal ulang, sesi yang telanjur disalin peretas tetap aktif sampai Anda memutusnya dari sisi akun.

Lakukan urutan ini menggunakan **HP Anda** (jangan dari PC yang baru terinfeksi):

1. Buka WhatsApp di HP, masuk ke menu **Perangkat tertaut** (*Linked devices*), lalu pilih **Keluar** (*Log out*) pada semua perangkat tanpa terkecuali.
2. Masuk ke WhatsApp > **Setelan** > **Akun** > **Verifikasi dua langkah**, lalu aktifkan PIN 6 digit dan daftarkan alamat email pemulihan.
3. Buka pengaturan keamanan akun Google (`myaccount.google.com` > **Keamanan** > **Perangkat Anda**), keluarkan sesi PC yang mencurigakan, ganti kata sandi akun Google, dan aktifkan verifikasi dua langkah.
4. Ganti semua kata sandi penting yang pernah tersimpan di browser PC tersebut, dimulai dari mobile banking, email utama, dan akun kerja.
5. Jangan menautkan ulang WhatsApp Web ke PC sebelum hasil pemindaian pasca-restart menunjukkan **PC BERSIH** dan Anda sudah menjalankan **Full scan** lewat Windows Security (Windows Defender).

## Penggunaan lewat baris perintah (untuk tim IT)

Buka **Terminal (Admin)** atau **Windows PowerShell (Admin)**, masuk ke folder proyek, lalu jalankan perintah sesuai kebutuhan:

```powershell
# Hanya memindai (read-only, tidak mengubah sistem)
powershell -NoProfile -ExecutionPolicy Bypass -File .\pembersih-wa-zip.ps1

# Mengarantina seluruh temuan BAHAYA
powershell -NoProfile -ExecutionPolicy Bypass -File .\pembersih-wa-zip.ps1 -Perbaiki

# Menentukan kepemilikan PC secara langsung (Pribadi atau Kantor)
powershell -NoProfile -ExecutionPolicy Bypass -File .\pembersih-wa-zip.ps1 -Pemilik Pribadi -Perbaiki
powershell -NoProfile -ExecutionPolicy Bypass -File .\pembersih-wa-zip.ps1 -Pemilik Kantor

# Menghapus paksa agen ManageEngine tanpa konfirmasi interaktif
powershell -NoProfile -ExecutionPolicy Bypass -File .\pembersih-wa-zip.ps1 -HapusManageEngine

# Menyimpan daftar temuan ke file JSON tertentu
powershell -NoProfile -ExecutionPolicy Bypass -File .\pembersih-wa-zip.ps1 -FileLaporan .\hasil-scan.json

# Memulihkan hasil karantina sebelumnya menggunakan manifest.json
powershell -NoProfile -ExecutionPolicy Bypass -File .\pembersih-wa-zip.ps1 -Pulihkan -Manifes "C:\WAZipKarantina\<tanggal>\manifest.json"
```

Kode keluar (*exit code*):
- `0`: bersih tanpa temuan.
- `1`: ditemukan ancaman tingkat `BAHAYA` (`HIGH`).
- `2`: kesalahan argumen atau belum dijalankan sebagai Administrator.
- `3`: hanya ditemukan `PERINGATAN` (`WARN`).

## Struktur proyek

- `pembersih-wa-zip.ps1`: skrip utama pengatur alur pemindaian, pelaporan lokal, dan pemulihan.
- `modul/ioc.ps1`: basis data ratusan hash SHA-256 malware, pola nama file umpan regional (Indonesia, Malaysia, dan internasional), penyamaran ekstensi ganda seperti `pdf.iso` atau `*.pdf.exe`, alamat IP/domain C2, serta kamus panduan peringatan.
- `modul/utilitas.ps1`: fungsi tampilan konsol, pembacaan pohon direktori anti-loop symlink, pemeriksaan tanda tangan digital Microsoft, pembaca LOLDrivers lokal, hak akses registry Admin, dan penyamaran data pribadi pada log lokal.
- `modul/pemindai.ps1`: delapan tahap pemeriksaan (proses & koneksi jaringan, disk virtual VHD/ISO/IMG beserta jembatan `.lnk`/`.bat` ke sub-folder tersembunyi, registry, driver & riwayat servis Event 7045, persistensi/task/WMI/WinRE/pengecualian Defender, file & arsip ZIP baik bertanda WhatsApp maupun hasil ekstrak manual, agen RMM, serta profil/ekstensi browser).
- `modul/tindakan.ps1`: logika karantina terstruktur, pembatalan karantina, pembuatan skrip pemulihan offline (`HAPUS-OFFLINE.bat`) untuk Windows Recovery Environment, serta otomasi Safe Mode dengan jeda sementara BitLocker.
- `data/loldrivers.csv`: basis data sekitar 2.200 hash driver kernel berbahaya dan rentan dari proyek LOLDrivers yang dibaca secara offline.
- `aturan-yara/winos4-whatsapp.yar`: aturan YARA untuk triase forensik dan pemindaian server file.
- `tes/uji-mandiri.ps1`: pengujian otomatis sintaks AST, akurasi deteksi IOC/regex/ZIP, sanitasi data pribadi, dan audit kepatuhan kode.

## Menangani servis yang mengunci diri (Safe Mode & WinRE)

Beberapa komponen seperti `MEARWService` pada ManageEngine atau driver `IP-guard` memiliki proteksi diri yang menolak penghentian saat Windows berjalan normal:

1. Saat `pembersih-wa-zip.ps1 -Perbaiki` mendeteksi servis yang terkunci, pilih opsi `1` untuk menjalankan **Safe Mode otomatis**. Program akan menjeda BitLocker selama 2 kali restart agar tidak meminta kunci pemulihan 48 digit, masuk ke Safe Mode, menghapus komponen yang terkunci, lalu me-restart kembali ke Windows normal. Pastikan Anda hafal **kata sandi (password) akun Windows** Anda (bukan PIN) untuk masuk ke layar Safe Mode.
2. Apabila komponen tetap mengunci diri di dalam Safe Mode, program membuat file `C:\WAZipKarantina\HAPUS-OFFLINE.bat`. Masuk ke **Settings > System > Recovery > Advanced startup > Restart now > Troubleshoot > Advanced options > Command Prompt**, lalu jalankan `C:\WAZipKarantina\HAPUS-OFFLINE.bat` (ganti `C:` menjadi `D:` bila partisi Windows berubah di mode pemulihan).

## Batasan alat

Alat ini dibuat khusus untuk mendeteksi dan membersihkan keluarga malware yang disebarkan lewat kampanye file WhatsApp di Windows, bukan pengganti antivirus penuh. Setelah pembersihan selesai dan PC di-restart, tetap jalankan **Full scan** melalui Windows Security. Apabila ditemukan driver pemati antivirus tingkat kernel atau program pengintai yang menempel pada filter perangkat keras, langkah paling tuntas adalah mencadangkan dokumen kerja murni (hindari menyalin `.exe`, `.dll`, `.zip`, `.bat`, `.vbs`, atau `.vhd`) lalu menginstal ulang Windows dari media resmi.

## Lisensi

Dirilis di bawah lisensi MIT. Lihat file `LICENSE` untuk ketentuan lengkap penggunaan.
