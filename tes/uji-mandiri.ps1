$ErrorActionPreference = 'Stop'
$akarProyek = Split-Path -Parent $PSScriptRoot
$gagal = 0

function Uji([bool]$kondisi, [string]$namaTes) {
  if ($kondisi) {
    Write-Host "  LULUS  $namaTes" -ForegroundColor Green
  } else {
    Write-Host "  GAGAL  $namaTes" -ForegroundColor Red
    $script:gagal++
  }
}

Write-Host "`n[1/5] Memeriksa sintaks AST seluruh skrip PowerShell" -ForegroundColor Cyan
$daftarPs1 = Get-ChildItem -Path $akarProyek -Recurse -Filter *.ps1
foreach ($f in $daftarPs1) {
  $err = $null
  $null = [System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$null, [ref]$err)
  Uji (@($err).Count -eq 0) "Sintaks valid: $($f.FullName.Substring($akarProyek.Length + 1))"
}

Write-Host "`n[2/5] Memastikan jaminan 100% lokal/offline dan kebersihan teks (antislop)" -ForegroundColor Cyan
$kodeRuntime = Get-ChildItem -Path $akarProyek -Include *.ps1, *.bat -Recurse | Where-Object { $_.FullName -notlike '*\tes\*' }
foreach ($f in $kodeRuntime) {
  $isi = [IO.File]::ReadAllText($f.FullName)
  $rel = $f.FullName.Substring($akarProyek.Length + 1)
  $polaJaringan = 'Invoke-WebRequest|Invoke-RestMethod|Net\.WebClient|HttpClient|afuit\.dev|go\.microsoft\.com'
  Uji ($isi -notmatch $polaJaringan) "Bebas panggilan jaringan keluar: $rel"
}

$semuaTeks = Get-ChildItem -Path $akarProyek -Include *.ps1, *.bat, *.py, *.yar, *.md -Recurse
foreach ($f in $semuaTeks) {
  $isi = [IO.File]::ReadAllText($f.FullName)
  $rel = $f.FullName.Substring($akarProyek.Length + 1)
  $polaGarisGanda = ' -' + '- '
  $adaEmDash = $isi.IndexOf([char]0x2014) -ge 0 -or $isi.IndexOf([char]0x2013) -ge 0 -or ($isi -match $polaGarisGanda)
  Uji (-not $adaEmDash) "Bebas em/en dash (R-02): $rel"
  if ($f.Extension -eq '.ps1') {
    $adaBannerKomentar = $isi -match '(?m)^\s*#\s*[-=]{4,}'
    Uji (-not $adaBannerKomentar) "Bebas komentar dekoratif: $rel"
  }
}

Write-Host "`n[3/5] Memuat modul inti dan memverifikasi basis data IOC & LOLDrivers lokal" -ForegroundColor Cyan
$env:WAZIP_LOAD_ONLY = '1'
try {
  . (Join-Path $akarProyek 'pembersih-wa-zip.ps1')
} finally {
  Remove-Item Env:\WAZIP_LOAD_ONLY -ErrorAction SilentlyContinue
}

Uji ($KnownBad.Count -ge 200) "Basis data KnownBad termuat ($($KnownBad.Count) entri SHA-256)"
$hashRusak = @($KnownBad + $AbusedLegit | Where-Object { $_.Sha -notmatch '^[0-9a-f]{64}$' })
Uji ($hashRusak.Count -eq 0) "Seluruh hash SHA-256 sepanjang 64 karakter heksadesimal valid"

$lol = Muat-LolDriversLokal
Uji ($null -ne $lol -and $lol.Count -ge 2000) "Basis data LOLDrivers lokal termuat ($($lol.Count) hash driver)"

Write-Host "`n[4/5] Menguji deteksi pola umpan Indonesia/regional, skrip VBS/JS, dan inspeksi ZIP" -ForegroundColor Cyan
$umpanJahat = @(
  'Click here to view10.6_9999.zip',
  'PDF_5GWM8L_20261019142659.zip',
  'Rekonsiliasi Akun.zip',
  'Faktur_Pajak_Oktober_2026.vhd',
  'Bukti_Transfer_BCA.iso',
  'Coretax_DJP_2026.vhdx',
  'DOC-50998906_17774E7A.lnk'
)
foreach ($nama in $umpanJahat) {
  Uji ($nama -match $LureRegex) "Mendeteksi nama umpan berbahaya: $nama"
}

$fileAman = @(
  'Laporan_Keuangan_2026.pdf',
  'Faktur_Pajak_2026.pdf',
  'Bukti_Transfer_Maret.jpg',
  'Dokumen_Kantor.zip'
)
foreach ($nama in $fileAman) {
  Uji ($nama -notmatch $LureRegex) "Tidak salah tangkap file dokumen wajar: $nama"
}

$tmpTes = Join-Path $env:TEMP ('uji-wazip-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force -Path $tmpTes | Out-Null
try {
  $vbsJahat = Join-Path $tmpTes 'Faktur Pajak Oktober.vbs'
  Set-Content -LiteralPath $vbsJahat -Value 'CreateObject("WScript.Shell").Run "cmd.exe"'
  Uji (Cek-SkripUmpan (Get-Item -LiteralPath $vbsJahat)) 'Mendeteksi skrip umpan Faktur Pajak Oktober.vbs'

  $jsJahat = Join-Path $tmpTes 'Bukti Transfer.js'
  Set-Content -LiteralPath $jsJahat -Value 'var s = new ActiveXObject("WScript.Shell");'
  Uji (Cek-SkripUmpan (Get-Item -LiteralPath $jsJahat)) 'Mendeteksi skrip WSH Bukti Transfer.js'

  $jsAman = Join-Path $tmpTes 'Tagihan.js'
  Set-Content -LiteralPath $jsAman -Value 'export function hitungTagihan(total) { return total * 1.11; }'
  Uji (-not (Cek-SkripUmpan (Get-Item -LiteralPath $jsAman))) 'Mengabaikan file JavaScript murni tanpa Windows Script Host'

  Add-Type -AssemblyName System.IO.Compression.FileSystem
  $dirAman = Join-Path $tmpTes 'isi-aman'; New-Item -ItemType Directory -Path $dirAman | Out-Null
  Set-Content -LiteralPath (Join-Path $dirAman 'Invois.pdf') -Value 'PDF biasa'
  $zipAman = Join-Path $tmpTes 'dokumen-wa.zip'
  [IO.Compression.ZipFile]::CreateFromDirectory($dirAman, $zipAman)
  $cekAman = Periksa-RisikoArsip (Get-Item -LiteralPath $zipAman)
  Uji ($cekAman.Listed -and $cekAman.Risky.Count -eq 0 -and $cekAman.Count -eq 1) 'ZIP berisi PDF saja dikenali aman'

  $dirBahaya = Join-Path $tmpTes 'isi-bahaya'; New-Item -ItemType Directory -Path $dirBahaya | Out-Null
  Set-Content -LiteralPath (Join-Path $dirBahaya 'Tagihan.vhd') -Value 'VHD palsu'
  $zipBahaya = Join-Path $tmpTes 'umpan-wa.zip'
  [IO.Compression.ZipFile]::CreateFromDirectory($dirBahaya, $zipBahaya)
  $cekBahaya = Periksa-RisikoArsip (Get-Item -LiteralPath $zipBahaya)
  Uji ($cekBahaya.Listed -and $cekBahaya.Risky.Count -eq 1) 'ZIP berisi VHD dikenali berbahaya tanpa perlu diekstrak'

  $ekstensiGandaJahat = @(
    'pdf.iso',
    'docx.exe',
    'Tagihan_Oktober.pdf.iso',
    'Surat_Jalan_JNE.pdf.exe',
    'Undangan_Rapat.docx.scr',
    'Faktur_Pajak.xlsx.bat',
    'Nota_Pembayaran.pdf   .iso'
  )
  foreach ($nama in $ekstensiGandaJahat) {
    Uji ($nama -match $DoubleExtRegex) "Mendeteksi penyamaran ekstensi ganda / pdf.iso: $nama"
  }

  $namaBukanGanda = @(
    'Laporan_Keuangan.pdf',
    'Dokumen.v2.pdf',
    'ubuntu-24.04-desktop-amd64.iso',
    'Win11_24H2_Indonesian_x64.iso'
  )
  foreach ($nama in $namaBukanGanda) {
    Uji ($nama -notmatch $DoubleExtRegex) "Tidak salah tangkap file sah pada cek ekstensi ganda: $nama"
  }

  $dirZipPdfIso = Join-Path $tmpTes 'isi-pdfiso'; New-Item -ItemType Directory -Path $dirZipPdfIso | Out-Null
  Set-Content -LiteralPath (Join-Path $dirZipPdfIso 'pdf.iso') -Value 'ISO palsu'
  $zipPdfIso = Join-Path $tmpTes 'Lampiran_Email.zip'
  [IO.Compression.ZipFile]::CreateFromDirectory($dirZipPdfIso, $zipPdfIso)
  $hasilZipPdfIso = Periksa-ZipTanpaTandaWa (Periksa-RisikoArsip (Get-Item -LiteralPath $zipPdfIso))
  Uji ($null -ne $hasilZipPdfIso -and $hasilZipPdfIso.Severity -eq 'HIGH') 'ZIP tanpa tanda WhatsApp berisi pdf.iso tetap tertangkap sebagai HIGH'

  $dirZipIsoUmum = Join-Path $tmpTes 'isi-isoumum'; New-Item -ItemType Directory -Path $dirZipIsoUmum | Out-Null
  Set-Content -LiteralPath (Join-Path $dirZipIsoUmum 'Berkas_Klien.iso') -Value 'ISO umum'
  $zipIsoUmum = Join-Path $tmpTes 'Arsip_Klien.zip'
  [IO.Compression.ZipFile]::CreateFromDirectory($dirZipIsoUmum, $zipIsoUmum)
  $hasilZipIsoUmum = Periksa-ZipTanpaTandaWa (Periksa-RisikoArsip (Get-Item -LiteralPath $zipIsoUmum))
  Uji ($null -ne $hasilZipIsoUmum -and $hasilZipIsoUmum.Severity -eq 'WARN') 'ZIP tanpa tanda WhatsApp berisi .iso umum ditandai WARN'

  $dirZipAppSah = Join-Path $tmpTes 'isi-appsah'; New-Item -ItemType Directory -Path $dirZipAppSah | Out-Null
  Set-Content -LiteralPath (Join-Path $dirZipAppSah 'putty.exe') -Value 'biner sah'
  Set-Content -LiteralPath (Join-Path $dirZipAppSah 'readme.txt') -Value 'panduan'
  $zipAppSah = Join-Path $tmpTes 'putty-portable.zip'
  [IO.Compression.ZipFile]::CreateFromDirectory($dirZipAppSah, $zipAppSah)
  $hasilZipAppSah = Periksa-ZipTanpaTandaWa (Periksa-RisikoArsip (Get-Item -LiteralPath $zipAppSah))
  Uji ($null -eq $hasilZipAppSah) 'ZIP aplikasi portabel sah (putty.exe) tidak dianggap umpan'

  $simIso = Join-Path $tmpTes 'simulasi-dvd-iso'
  $subSembunyi = Join-Path $simIso '_data'
  New-Item -ItemType Directory -Force -Path $subSembunyi | Out-Null
  (Get-Item -LiteralPath $subSembunyi).Attributes = [IO.FileAttributes]::Directory -bor [IO.FileAttributes]::Hidden
  Set-Content -LiteralPath (Join-Path $simIso 'Buka_Dokumen.bat') -Value '@echo off & start "" "%~dp0_data\loader.exe"'
  Set-Content -LiteralPath (Join-Path $subSembunyi 'loader.exe') -Value 'MZ'
  $ancamanIso1 = Cari-AncamanFolderImage $simIso
  Uji ([bool]($ancamanIso1 -match 'jembatan peluncur')) 'Mendeteksi jembatan .bat di drive .iso menuju .exe di sub-folder tersembunyi'

  $simIso2 = Join-Path $tmpTes 'simulasi-dvd-lnk'
  New-Item -ItemType Directory -Force -Path $simIso2 | Out-Null
  $wshTes = New-Object -ComObject WScript.Shell
  $sc = $wshTes.CreateShortcut((Join-Path $simIso2 'Faktur_Pajak.lnk'))
  $sc.TargetPath = "$env:SystemRoot\System32\cmd.exe"
  $sc.Arguments = '/c powershell -enc SQBFAFgA'
  $sc.Save()
  $ancamanIso2 = Cari-AncamanFolderImage $simIso2
  Uji ([bool]($ancamanIso2 -match 'shortcut menjalankan interpreter')) 'Mendeteksi shortcut .lnk berbahaya di dalam drive .iso'

  Write-Host "`n[5/5] Menguji penyamaran data pribadi (PII) dan alias parameter Bahasa Indonesia" -ForegroundColor Cyan
  $contohLog = "Path: C:\Users\AndiWijaya\Downloads\Rekening_Pribadi.pdf | C:\Users\AndiWijaya\Downloads\Click here to view.zip | IP: 192.168.10.45 | Kontak: +62 812-3456-7890 dan andi@perusahaan.co.id"
  $hasilSensor = Samarkan-DataPribadi $contohLog
  Uji ($hasilSensor -match '<pengguna>\\Downloads\\<file>\.pdf') 'Menyamarkan nama akun dan nama dokumen pribadi di Downloads'
  Uji ($hasilSensor -match 'Click here to view\.zip') 'Mempertahankan nama file umpan malware sebagai bukti diagnostik'
  Uji ($hasilSensor -match '<ip-lokal>' -and $hasilSensor -notmatch '192\.168\.10\.45') 'Menyamarkan alamat IP jaringan lokal'
  Uji ($hasilSensor -match '<telepon>' -and $hasilSensor -notmatch '812-3456-7890') 'Menyamarkan nomor telepon format Indonesia (+62)'
  Uji ($hasilSensor -match '<email>' -and $hasilSensor -notmatch 'andi@perusahaan\.co\.id') 'Menyamarkan alamat email'

  $cmdInfo = Get-Command (Join-Path $akarProyek 'pembersih-wa-zip.ps1')
  $semuaAlias = $cmdInfo.Parameters.Values | ForEach-Object { $_.Aliases }
  foreach ($al in 'Perbaiki', 'HapusManageEngine', 'Pemilik', 'Pulihkan', 'Manifes', 'FolderKarantina', 'FileLaporan') {
    Uji ($semuaAlias -contains $al) "Alias parameter Indonesia tersedia: -$al"
  }
} finally {
  Remove-Item -LiteralPath $tmpTes -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host ''
if ($gagal -gt 0) {
  Write-Host "PENGUJIAN GAGAL: $gagal pemeriksaan tidak lulus." -ForegroundColor Red
  exit 1
}
Write-Host 'SELURUH PENGUJIAN LULUS DENGAN SEMPURNA.' -ForegroundColor Green
exit 0
