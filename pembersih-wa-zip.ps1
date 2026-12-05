<#
.SYNOPSIS
  Pembersih Malware ZIP WhatsApp (edisi Bahasa Indonesia, 100% lokal/offline).
  Memindai dan mengarantina keluarga malware ValleyRAT, Winos 4.0, Silver Fox, TankRAT, Overlord, dan SORVEPOTEL di Windows.

.DESCRIPTION
  Mode bawaan hanya memindai (read-only) tanpa mengubah atau menghapus apa pun di komputer.
  Gunakan -Perbaiki untuk memindahkan temuan berbahaya ke folder karantina beserta cadangan pemulihan.
  Gunakan -Pulihkan bersama -Manifes untuk membatalkan karantina sebelumnya.

.EXAMPLE
  powershell -NoProfile -ExecutionPolicy Bypass -File .\pembersih-wa-zip.ps1
  powershell -NoProfile -ExecutionPolicy Bypass -File .\pembersih-wa-zip.ps1 -Perbaiki
  powershell -NoProfile -ExecutionPolicy Bypass -File .\pembersih-wa-zip.ps1 -Pemilik Pribadi -Perbaiki
  powershell -NoProfile -ExecutionPolicy Bypass -File .\pembersih-wa-zip.ps1 -Pulihkan -Manifes C:\WAZipKarantina\20261205-090000\manifest.json
#>
[CmdletBinding()]
param(
  [Alias('Perbaiki')][switch]$Fix,
  [Alias('HapusManageEngine')][switch]$RemoveManageEngine,
  [Alias('Pemilik')][ValidateSet('', 'Office', 'Personal', 'Kantor', 'Pribadi')][string]$Owner = '',
  [Alias('Pulihkan')][switch]$Restore,
  [Alias('Manifes')][string]$Manifest,
  [Alias('FolderKarantina')][string]$QuarantineRoot = "$env:SystemDrive\WAZipKarantina",
  [Alias('FileLaporan')][string]$ReportPath,
  [switch]$SafeAuto
)

$ErrorActionPreference = 'Continue'
$script:Version = '1.0.0-id'
$script:AppRoot = $PSScriptRoot

# PowerShell 32-bit pada Windows 64-bit mengarahkan System32 ke SysWOW64 sehingga bcdedit.exe dan netcfg.exe tidak terlihat.
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess -and $PSCommandPath) {
  $ps64 = Join-Path $env:windir 'Sysnative\WindowsPowerShell\v1.0\powershell.exe'
  if (Test-Path -LiteralPath $ps64) {
    $a = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $PSCommandPath)
    foreach ($k in $PSBoundParameters.Keys) {
      $v = $PSBoundParameters[$k]
      if ($v -is [System.Management.Automation.SwitchParameter]) { if ($v.IsPresent) { $a += "-$k" } } else { $a += "-$k"; $a += "$v" }
    }
    & $ps64 @a
    exit $LASTEXITCODE
  }
}

$Owner = switch ($Owner) {
  'Kantor'  { 'Office' }
  'Pribadi' { 'Personal' }
  default   { $Owner }
}
if ($env:WAZIP_TEST_BITNESS) { Set-Content -LiteralPath $env:WAZIP_TEST_BITNESS -Value "$([Environment]::Is64BitProcess) $Owner $Fix"; exit 0 }

$script:Fix = [bool]$Fix
$script:RemoveManageEngine = [bool]$RemoveManageEngine
$script:Owner = $Owner
$script:QuarantineRoot = $QuarantineRoot
$script:SafeAuto = [bool]$SafeAuto

. (Join-Path $script:AppRoot 'modul\ioc.ps1')
. (Join-Path $script:AppRoot 'modul\utilitas.ps1')
. (Join-Path $script:AppRoot 'modul\pemindai.ps1')
. (Join-Path $script:AppRoot 'modul\tindakan.ps1')

$script:Findings = New-Object System.Collections.Generic.List[object]
$script:DefExclLeft = @()
$script:StepErr = New-Object System.Collections.Generic.List[string]
$script:NotChecked = New-Object System.Collections.Generic.List[string]
$script:HideUnits = @()
$script:ProcCache = $null
$script:BadSvcHist = @()
$script:MeTimes = @(); $script:SvcEvents = @()
$script:MeNearBad = $null
$script:ActiveKiller = $false
$script:KillerWaves = $false
$script:LogonScripts = @()
$script:PiiFileNames = @{}
$script:PiiNames = $null
$script:SvcLeft = @()
$script:MeLeft = @()
$script:FileLeft = @()
$script:NeedRestart = $false
$script:SafeQueued = $false
$script:ExclRescan = @()
$script:WuOff = $false
$script:DefMissing = $false
$script:IpgHigh = $false
$script:IpgNoAuto = $false
$script:IpgPending = $false
$script:IpgParts = $null
$script:IpgSip = $null
$script:IpgNetLeft = @()
$script:IpgWasRunning = $false
$script:IpgFail = @()
$script:IpgAgain = $false
$script:IpgBlocked = $false
$script:IpgSysSvc = @{}

if ($env:WAZIP_TEST_PII) {
  [IO.File]::WriteAllText("$($env:WAZIP_TEST_PII).out", (Samarkan-DataPribadi ([IO.File]::ReadAllText($env:WAZIP_TEST_PII))))
  exit 0
}
if ($env:WAZIP_LOAD_ONLY) { return }

try { $Host.UI.RawUI.WindowTitle = "Pembersih Malware ZIP WhatsApp v$($script:Version)" } catch {}
Write-Host ''
Write-Host $script:Rule -ForegroundColor DarkCyan
Write-Host ''
Write-Host "      Pembersih Malware ZIP WhatsApp  v$($script:Version)" -ForegroundColor White
Write-Host '      Pemindai & karantina lokal untuk Windows (100% offline)' -ForegroundColor Gray
Write-Host $script:Rule -ForegroundColor DarkCyan

if (-not (Cek-Admin)) {
  Tulis-Pesan 'Harap jalankan sebagai Administrator (klik kanan > Run as administrator).' Red
  exit 2
}

# Matikan pengaturan safeboot lebih dulu saat dijalankan di dalam Safe Mode agar PC tidak terjebak jika terjadi gangguan.
if ($script:SafeAuto) {
  & bcdedit.exe /deletevalue '{current}' safeboot | Out-Null
  $script:Fix = $true
}

$script:SafeQFile = Join-Path $script:QuarantineRoot 'safeauto-queued.txt'
$script:SafeRFile = Join-Path $script:QuarantineRoot 'safeauto-ran.txt'
$script:SafeMissed = $null
if ($script:SafeAuto) {
  New-Item -ItemType Directory -Force -Path $script:QuarantineRoot -ErrorAction SilentlyContinue | Out-Null
  Set-Content -LiteralPath $script:SafeRFile -Value (Get-Date -Format o) -ErrorAction SilentlyContinue
} elseif (Test-Path -LiteralPath $script:SafeQFile) {
  $qItem = Get-Item -LiteralPath $script:SafeQFile
  $rTime = if (Test-Path -LiteralPath $script:SafeRFile) { (Get-Item -LiteralPath $script:SafeRFile).LastWriteTime } else { [datetime]::MinValue }
  if ($rTime -lt $qItem.LastWriteTime) {
    $script:SafeMissed = ([string](Get-Content -LiteralPath $script:SafeQFile -Raw -ErrorAction SilentlyContinue)).Trim()
    Tambah-Temuan 'Info' 'WARN' 'Safe Mode otomatis sebelumnya tidak berjalan' "Dijadwalkan pada pemindaian sebelumnya ($($script:SafeMissed)), tetapi pembersihan Safe Mode tidak sempat tereksekusi."
  }
  if ($script:Fix) { Remove-Item -LiteralPath $script:SafeQFile -Force -ErrorAction SilentlyContinue }
}

$elSvc = Get-CimInstance Win32_Service -Filter "Name='EventLog'" -ErrorAction SilentlyContinue
if ($elSvc -and ($env:WAZIP_TEST_EVENTLOG_OFF -or $elSvc.State -ne 'Running')) {
  $elWas = if ($env:WAZIP_TEST_EVENTLOG_OFF) { 'Stopped, Disabled (simulasi)' } else { "$($elSvc.State), $($elSvc.StartMode)" }
  $elOk = $false
  if ($script:Fix) {
    try {
      if ($elSvc.StartMode -eq 'Disabled') { Set-Service -Name EventLog -StartupType Automatic -ErrorAction Stop }
      Start-Service -Name EventLog -ErrorAction Stop
      $elOk = $true
      Tulis-Pesan "  OK  Servis Windows Event Log diaktifkan kembali (sebelumnya: $elWas)" Green
    } catch { Tulis-Pesan "  GAGAL menyalakan Windows Event Log: $($_.Exception.Message)" Red }
  }
  if ($elOk) { Tambah-Temuan 'Info' 'OLD' 'Servis Windows Event Log sempat mati dan sudah dinyalakan kembali' "Kondisi sebelumnya: $elWas." }
  else { Tambah-Temuan 'Info' 'WARN' 'Servis Windows Event Log mati' "Kondisi saat ini: $elWas. Malware sering mematikannya agar jejak pemasangan servis tidak terbaca." }
}

if ($Restore) {
  if (-not $Manifest -or -not (Test-Path -LiteralPath $Manifest)) {
    Tulis-Pesan 'Sertakan jalur file manifest.json, misalnya: -Pulihkan -Manifes C:\WAZipKarantina\<tanggal>\manifest.json' Red
    exit 2
  }
  Jalankan-Pemulihan $Manifest
  exit 0
}

$script:Stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
New-Item -ItemType Directory -Force -Path $script:QuarantineRoot | Out-Null

$script:HistorySince = (Get-Date).AddDays(-30)
$lastFix = Join-Path $script:QuarantineRoot 'last-fix.txt'
if (Test-Path -LiteralPath $lastFix) {
  $t = [datetime]::MinValue
  if ([datetime]::TryParse((Get-Content -Raw -LiteralPath $lastFix).Trim(), [ref]$t) -and $t -gt $script:HistorySince) { $script:HistorySince = $t }
}

$ownerFile = Join-Path $script:QuarantineRoot 'owner.txt'
if (-not $script:Owner -and $script:Fix -and (Test-Path -LiteralPath $ownerFile) -and
    (Get-Item -LiteralPath $ownerFile).LastWriteTime -gt (Get-Date).AddHours(-2)) {
  $saved = (Get-Content -Raw -LiteralPath $ownerFile).Trim()
  if ($saved -in 'Office', 'Personal') { $script:Owner = $saved }
}

if (-not $script:Owner -and -not $env:WAZIP_NO_PROMPT) {
  Write-Host ''
  Tulis-Pesan 'Pertanyaan singkat sebelum memindai: apakah PC/laptop ini milik kantor atau milik pribadi?' White
  Tulis-Pesan '  Ketik 1 = milik kantor (dikelola IT perusahaan), 2 = milik pribadi, lalu tekan Enter.' Gray
  Tulis-Pesan '  Jika ragu, langsung tekan Enter saja.' DarkGray
  $ans = [string](Read-Host '  Pilihan Anda')
  $o = switch ($ans.Trim()) { '1' { 'Office' } '2' { 'Personal' } }
  if ($o) { $script:Owner = $o; Set-Content -LiteralPath $ownerFile -Value $script:Owner }
}
if ($script:Owner -eq 'Office')   { Tulis-Pesan '  Mode dipilih: PC kantor.' Gray }
if ($script:Owner -eq 'Personal') { Tulis-Pesan '  Mode dipilih: PC pribadi.' Gray }

Start-Transcript -Path (Join-Path $script:QuarantineRoot "scan-$($script:Stamp).log") | Out-Null
$script:LolDrivers = Muat-LolDriversLokal
if (-not $script:LolDrivers) {
  Tulis-Pesan '  (File lokal data\loldrivers.csv tidak ditemukan; pemeriksaan hash driver LOLDrivers dilewati.)' DarkGray
}

Tampil-Judul 'PEMINDAIAN SISTEM'
Write-Host ''
Jalankan-Tahap 1 'Proses aktif & koneksi jaringan'       { Pindai-Proses }
Jalankan-Tahap 2 'Disk virtual terpasang (VHD, ISO)'     { Pindai-Vhd }
Jalankan-Tahap 3 'Registry Windows'                      { Pindai-Registry }
Jalankan-Tahap 4 'Driver & servis sistem'                { Pindai-Servis }
Jalankan-Tahap 5 'Auto-start & pengecualian antivirus'   { Pindai-Persistensi }
Jalankan-Tahap 6 'File & unduhan WhatsApp (2-10 menit)'  { Pindai-File }
Jalankan-Tahap 7 'Aplikasi remote & keamanan sistem'     { Pindai-ManageEngine }
Jalankan-Tahap 8 'Profil & ekstensi browser'             { Pindai-Browser }
Tambah-TemuanTerkait

$hsOther = @($script:Findings | Where-Object { $_.Severity -eq 'HIGH' -and -not $_.Extra.Tidy -and $_.Kind -ne 'WaSession' -and "$($_.Target)" -notmatch '(?i)\.(zip|rar|7z)$' -and "$($_.Target) $($_.Detail)" -notmatch 'ManageEngine' })
if ($hsOther.Count) {
  $script:Findings | Where-Object { $_.Kind -eq 'File' -and $_.Severity -eq 'WARN' -and "$($_.Detail)" -like 'Program Hidden+System di folder pengguna*' } | ForEach-Object {
    $_.Severity = 'HIGH'
    $_.Detail = "Program Hidden+System di folder pengguna pada PC yang terdeteksi memiliki malware lain ($($hsOther[0].Kind): $($hsOther[0].Target))."
  }
}

$me = $script:Findings | Where-Object { $_.Kind -eq 'Info' -and $_.Target -match 'ManageEngine' }
$meRemove = $false
$meOther = @($script:Findings | Where-Object { $_.Severity -eq 'HIGH' -and -not $_.Extra.Tidy -and $_.Kind -ne 'WaSession' -and "$($_.Target)" -notmatch '(?i)\.(zip|rar|7z)$' -and "$($_.Target) $($_.Detail)" -notmatch 'ManageEngine' })
$meInfected = $false
$meRemovedBefore = $false
if ($me -and -not (Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | Where-Object { "$($_.PathName)" -match '(?i)\\dcagentservice\.exe' -and (Test-Path -LiteralPath (Ambil-FileImage $_.PathName) -PathType Leaf) })) {
  $meRemovedBefore = [bool](Get-ChildItem -LiteralPath $script:QuarantineRoot -Recurse -Filter manifest.json -ErrorAction SilentlyContinue |
    Where-Object { $_.LastWriteTime -gt (Get-Date).AddDays(-30) -and (Select-String -LiteralPath $_.FullName -Pattern 'ManageEngine|AdventNet' -Quiet) })
}
if ($me) {
  $meInfected = -not $script:MeAttacker -and ($meOther.Count -gt 0 -or $script:MeNearBad -or $meRemovedBefore)
  if ($meInfected -and $script:MeNearBad) {
    $me | ForEach-Object { $_.Detail = "Agen kendali jarak jauh dipasang kurang dari satu jam dari pemasangan servis malware ($($script:MeNearBad)). Hampir pasti milik peretas dan akan dihapus paksa." }
  } elseif ($meInfected -and $meOther.Count) {
    $me | ForEach-Object { $_.Detail = "Agen kendali jarak jauh pada PC yang positif terinfeksi malware lain ($($meOther.Count) temuan). Hampir pasti milik peretas dan akan dihapus paksa." }
  } elseif ($meInfected) {
    $me | ForEach-Object { $_.Detail = "Sisa komponen ManageEngine dari pembersihan sebelumnya yang belum terangkat habis." }
  }
  $meRemove = [bool]$script:RemoveManageEngine -or $script:Owner -eq 'Personal' -or $script:MeAttacker -or $meInfected
  if (-not $meRemove -and $script:Fix -and -not $script:Owner -and -not $env:WAZIP_NO_PROMPT) {
    Write-Host ''
    Tulis-Pesan 'ManageEngine ditemukan. Jika dipasang resmi oleh IT kantor, JANGAN dihapus. Jika Anda tidak pernah memasangnya, ketik HAPUS lalu tekan Enter:' Yellow
    try { $Host.UI.RawUI.FlushInputBuffer() } catch {}
    $ansB = [string](Read-Host '  Konfirmasi')
    $meRemove = $ansB -ceq 'HAPUS'
    if (-not $meRemove) {
      $why = if ($ansB.Trim()) { 'jawaban bukan HAPUS' } else { 'tanpa jawaban' }
      $me | ForEach-Object { $_.Detail += " Tidak dihapus ($why)." }
      Tulis-Pesan "  ManageEngine dibiarkan tetap ada ($why)." Yellow
    }
  }
  if ($meRemove) {
    $me.Severity = 'HIGH'
    Tambah-PenghapusanManageEngine
    if ($script:RemoveManageEngine) { $script:Fix = $true }
  }
}

if ($me -and $meRemove -and $script:MeTimes.Count) {
  $nearSeen = @{}
  foreach ($e in $script:SvcEvents) {
    $mt = @($script:MeTimes | Where-Object { [math]::Abs(($e.Time - $_).TotalMinutes) -le 60 } | Select-Object -First 1)
    if (-not $mt.Count) { continue }
    $p = Ambil-FileImage $e.Img
    if (-not $p -or $nearSeen[$p.ToLower()] -or -not (Test-Path -LiteralPath $p -PathType Leaf)) { continue }
    $nearSeen[$p.ToLower()] = $true
    if ($script:Findings | Where-Object { "$($_.Target)" -ieq $p -or "$($_.Target)" -ieq $e.Name -or ($_.Extra -is [hashtable] -and "$($_.Extra.Image)" -ieq $p) }) { continue }
    if ($p -match '(?i)\\System32\\drivers\\' -and $p -match '(?i)\.sys$') { continue }
    $sig = Get-AuthenticodeSignature -LiteralPath $p -ErrorAction SilentlyContinue
    if ($sig -and $sig.Status -eq 'Valid' -and [string]$sig.SignerCertificate.Subject -match '(?i)O="?(Microsoft Corporation|Zoho Corporation)') { continue }
    $min = [int][math]::Round(($e.Time - $mt[0]).TotalMinutes)
    $rel = if ($min -ge 0) { "$min menit setelah" } else { "$(-$min) menit sebelum" }
    Tambah-Temuan 'File' 'WARN' $p "Program dipasang sebagai servis $($e.Name) pada $($e.Time.ToString('yyyy-MM-dd HH:mm')), $rel ManageEngine milik peretas."
  }
}

if ($meRemove -or -not $me) {
  foreach ($c in Get-ChildItem Cert:\LocalMachine\Root -ErrorAction SilentlyContinue | Where-Object { $_.Subject -match 'CN=ManageEngineCA' }) {
    Tambah-Temuan 'Cert' 'HIGH' "Cert:\LocalMachine\Root\$($c.Thumbprint)" "Sertifikat akar ManageEngineCA ($($c.Subject)) yang ditanam umpan WhatsApp agar server peretas dipercaya sistem." @{ Thumb = $c.Thumbprint }
  }
}

if ($script:IpgHigh) { Tambah-PenghapusanIpGuard }

$uacPol = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -ErrorAction SilentlyContinue
if ($uacPol -and ($uacPol.ConsentPromptBehaviorAdmin -eq 0 -or $uacPol.EnableLUA -eq 0)) {
  $uacSign = @($script:Findings | Where-Object { ($_.Severity -eq 'HIGH' -and -not $_.Extra.Tidy -and $_.Kind -ne 'WaSession') -or $_.Kind -eq 'DefExcl' -or
    "$($_.Target)" -match '^Program kendali jarak jauh:|ManageEngine' } | Select-Object -First 1)
  if ($uacSign.Count) {
    Tambah-Temuan 'Info' 'HIGH' 'Konfirmasi izin Admin (UAC) dimatikan' "UAC dimatikan pada PC yang memiliki tanda serangan lain ($($uacSign[0].Target)). Mode pembersihan akan menyalakannya kembali."
  } else {
    Tambah-Temuan 'Info' 'HIGH' 'Konfirmasi izin Admin (UAC) dimatikan' 'Program dapat mengubah sistem tanpa meminta izin Anda. Mode pembersihan akan menyalakan kembali UAC (restart setelahnya).' @{ Tidy = $true }
  }
}

$extRand = @($script:Findings | Where-Object { $_.Extra -is [hashtable] -and $_.Extra.RandExt })
if ($extRand.Count) {
  $extSign = @($script:Findings | Where-Object { $_.Severity -eq 'HIGH' -and -not $_.Extra.Tidy -and $_.Kind -ne 'WaSession' } | Select-Object -First 1)
  if ($extSign.Count) {
    foreach ($f in $extRand) {
      $f.Severity = 'HIGH'
      $f.Detail = "Ekstensi browser dari folder bernama acak pada PC yang terinfeksi ($($extSign[0].Target)). Folder ekstensi akan dikarantina."
    }
  }
}

$fwBlock = @($script:Findings | Where-Object { $_.Extra -is [hashtable] -and $_.Extra.FwProfile })
if ($fwBlock.Count) {
  $fwSign = @($script:Findings | Where-Object { $_.Severity -eq 'HIGH' -and -not $_.Extra.Tidy -and $_.Kind -ne 'WaSession' } | Select-Object -First 1)
  $fwPast = [bool](Get-ChildItem -LiteralPath $script:QuarantineRoot -Recurse -Filter manifest.json -ErrorAction SilentlyContinue |
    Where-Object { $_.LastWriteTime -gt (Get-Date).AddDays(-30) -and (Select-String -LiteralPath $_.FullName -Pattern 'ManageEngine|AdventNet|Ocular' -Quiet) })
  if ($fwSign.Count -or $fwPast) {
    $why = if ($fwSign.Count) { "ditemukan tanda serangan lain di PC ini ($($fwSign[0].Target))" } else { 'ManageEngine atau IP-guard peretas pernah dihapus dari PC ini' }
    foreach ($f in $fwBlock) {
      $f.Severity = 'HIGH'
      if (-not $fwSign.Count) { $f.Extra.Tidy = $true }
      $f.Detail = "Diatur oleh malware ($why) untuk memblokir koneksi keluar antivirus. Mode pembersihan akan mengembalikannya ke pengaturan normal Windows."
    }
  }
}

if ($script:Findings | Where-Object { $_.Severity -eq 'HIGH' -and -not $_.Extra.Tidy }) { Tambah-SesiWhatsAppWeb }

if ($ReportPath) {
  @($script:Findings | Select-Object Kind, Severity, Target, Detail) | ConvertTo-Json -Depth 3 | Out-File -Encoding UTF8 $ReportPath
}

$high = @($script:Findings | Where-Object Severity -eq 'HIGH')
$infected = @($high | Where-Object { -not $_.Extra.Tidy })
$warn = @($script:Findings | Where-Object Severity -eq 'WARN')
$oldRec = @($script:Findings | Where-Object Severity -eq 'OLD')

function Tampilkan-CatatanLama {
  if (-not $oldRec.Count) { return }
  Write-Host ''
  Tulis-Pesan '  Catatan riwayat (tidak memerlukan tindakan):' DarkGray
  foreach ($f in $oldRec) {
    Write-Host ("   - {0}{1}" -f $f.Target, $(if ($f.Extra.Note) { " ($($f.Extra.Note))" })) -ForegroundColor DarkGray
  }
}

Tampil-Judul 'HASIL PEMINDAIAN'
Write-Host ''
if (-not ($high.Count + $warn.Count)) {
  Write-Host '      ' -NoNewline; Tampil-Label 'PC BERSIH' Black DarkGreen
  Tampilkan-CatatanLama
  Write-Host ''
  if ($script:NotChecked.Count) {
    Tulis-Pesan "Tidak ada tanda malware ZIP WhatsApp yang ditemukan, namun $($script:NotChecked.Count) pemeriksaan gagal dijalankan (lihat keterangan di atas). Restart PC lalu pindai ulang." Yellow
  } else {
    Tulis-Pesan 'BERSIH: tidak ditemukan tanda-tanda malware ZIP WhatsApp yang dikenali di PC ini.' Green
  }
  Stop-Transcript | Out-Null
  exit 0
}

foreach ($f in $script:Findings | Where-Object Severity -ne 'OLD') {
  if ($f.Severity -eq 'HIGH') { $c = 'Red'; $fg = 'White'; $bg = 'DarkRed'; $t = 'BAHAYA' }
  else { $c = 'Yellow'; $fg = 'Black'; $bg = 'DarkYellow'; $t = 'PERINGATAN' }
  Write-Host '  ' -NoNewline
  Write-Host " $t " -ForegroundColor $fg -BackgroundColor $bg -NoNewline
  Write-Host (" {0}: {1}" -f $f.Kind, $f.Target) -ForegroundColor $c
  if ($f.Severity -eq 'WARN' -and ($h = Ambil-BantuanPeringatan $f)) {
    Write-Host ("        Arti:  {0}" -f $h[1]) -ForegroundColor White
    Write-Host ("        Saran: {0}" -f $h[2]) -ForegroundColor Cyan
  }
  Write-Host ("        {0}" -f $f.Detail) -ForegroundColor DarkGray
}
Write-Host ''
Write-Host '      ' -NoNewline
if ($high.Count) { Tampil-Label "$($high.Count) BAHAYA, $($warn.Count) PERINGATAN" White DarkRed }
else { Tampil-Label "$($warn.Count) PERINGATAN" Black DarkYellow }
Tulis-Pesan "      Ringkasan temuan: $($high.Count) bahaya, $($warn.Count) peringatan." White
Tampilkan-CatatanLama

Tampil-Judul 'LANGKAH SELANJUTNYA'
Write-Host ''

$skipRe = '(?i)ManageEngine|IP-guard|UltraViewer|Ping32'
$loaderHits = @($high | Where-Object { "$($_.Detail)" -notmatch $skipRe -and (
  $_.Kind -eq 'Process' -or
  ($_.Kind -eq 'Service' -and "$($_.Detail)" -match '(?i)pemati antivirus|file data|folder Temp|lokasi persembunyian') -or
  ($_.Kind -eq 'RegValue' -and "$($_.Detail)" -match 'Hidden\+System')
) })
$script:Recur = $null
if ($script:Fix -and -not $script:SafeAuto -and $loaderHits.Count) {
  $liveProc = @($loaderHits | Where-Object { $_.Kind -eq 'Process' })
  $avKill = @($high | Where-Object { $_.Kind -eq 'Service' -and ("$($_.Target)" -match '(?i)^(BOOTREPAIR|ardrv|PEx\d+)$' -or "$($_.Detail)" -match '(?i)pemati antivirus') })
  $prior = $false
  foreach ($d in @(Get-ChildItem -LiteralPath $script:QuarantineRoot -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne $script:Stamp })) {
    $pm = Join-Path $d.FullName 'manifest.json'
    if (-not (Test-Path -LiteralPath $pm)) { continue }
    $old = @(try { Get-Content -Raw -LiteralPath $pm -ErrorAction Stop | ConvertFrom-Json | ForEach-Object { $_ } } catch { @() })
    if ($old | Where-Object { $_.Kind -eq 'Process' -or ($_.Kind -eq 'Reg' -and "$($_.Target)" -match '(?i)\\Services\\|\\CurrentVersion\\Run') }) { $prior = $true; break }
  }
  if ($prior) { $script:Recur = 'muncul kembali setelah pembersihan sebelumnya' }
  elseif ($liveProc.Count -and $avKill.Count) { $script:Recur = 'loader aktif bersamaan dengan driver pemati antivirus' }
}
if ($script:Fix -and -not $script:SafeAuto -and -not $script:Recur -and $script:KillerWaves) {
  $script:Recur = 'pemati antivirus dipasang berulang kali'
}

if ($script:Fix -and $high.Count) {
  $qdir = Join-Path $script:QuarantineRoot $script:Stamp
  $mf = @(Jalankan-Perbaikan $qdir)[-1]
  $script:MidLine = $false
  Write-Host ''
  Write-Host ' KARANTINA SELESAI ' -ForegroundColor Black -BackgroundColor DarkGreen
  Write-Host "Cadangan pemulihan & daftar manifes tersimpan di: $mf" -ForegroundColor Green
  Write-Host ''
  Tulis-Pesan 'Langkah berikutnya: RESTART PC Anda, lalu jalankan pemindaian sekali lagi hingga muncul PC BERSIH.' Cyan
} elseif ($high.Count) {
  Tulis-Pesan 'Untuk mengarantina semua temuan BAHAYA di atas, ketik Y saat diminta (atau jalankan ulang dengan parameter -Perbaiki / klik 2-BERSIHKAN-KARANTINA.bat).' Cyan
  if ($PSCommandPath) {
    Tulis-Pesan "Perintah langsung: powershell -NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -Perbaiki" DarkGray
  }
} else {
  Tulis-Pesan 'Hanya ditemukan peringatan (kuning), tidak ada file yang dihapus otomatis. Baca saran pada setiap peringatan di atas.' Cyan
}

if (-not $infected.Count -and ($script:Findings | Where-Object { $_.Kind -eq 'Info' -and $_.Severity -eq 'WARN' -and $_.Target -match '^Defender mendeteksi: (Trojan|Backdoor|Behavior|Exploit|HackTool|Ransom)' })) {
  Write-Host ''
  Tulis-Pesan 'PERHATIAN: Windows Defender pernah mendeteksi trojan di PC ini. Putuskan semua Perangkat tertaut di WhatsApp HP, ganti password email dan perbankan dari HP, serta pertimbangkan instal ulang Windows jika masih ragu.' Red
}

$IpgRoundFile = Join-Path $script:QuarantineRoot 'ipguard-safe-round.txt'
if ($script:Fix -and ($script:SafeAuto -or $env:WAZIP_TEST_IPG_SAFE)) {
  if ($script:IpgParts -and $script:IpgHigh -and -not $script:IpgNoAuto -and -not $script:IpgPending) {
    $rev = @($script:IpgParts.Services | Where-Object { $script:IpgNetLeft -notcontains $_.Name } | Where-Object { $pr = Get-ItemProperty -LiteralPath $_.RegPath -ErrorAction SilentlyContinue; $pr -and $pr.Start -ne 4 } | ForEach-Object { $_.Name })
    $ipgLeftAll = @(@($script:IpgFail) + $rev | Select-Object -Unique)
    if ($ipgLeftAll.Count -or $script:IpgWasRunning) {
      $round = 1
      try { $round = [int](Get-Content -LiteralPath $IpgRoundFile -ErrorAction Stop | Select-Object -First 1) } catch {}
      if ($round -lt 2) {
        Set-Content -LiteralPath $IpgRoundFile -Value 2
        $script:IpgAgain = $true
        Tulis-Pesan 'IP-guard masih bertahan di Safe Mode putaran pertama. Servisnya kini sudah dimatikan, dan PC akan masuk Safe Mode sekali lagi untuk menuntaskan pembersihan.' Yellow
      } elseif ($ipgLeftAll.Count) {
        $script:IpgBlocked = $true
        Tulis-Pesan "IP-guard masih menyisakan komponen setelah 2 putaran Safe Mode: $($ipgLeftAll -join ', ')." Red
      } else { Remove-Item -LiteralPath $IpgRoundFile -ErrorAction SilentlyContinue }
    } else { Remove-Item -LiteralPath $IpgRoundFile -ErrorAction SilentlyContinue }
  } elseif (-not $script:IpgHigh) { Remove-Item -LiteralPath $IpgRoundFile -ErrorAction SilentlyContinue }
}

$winreBat = $null
$ipgSvcOff = @(); $ipgFileOff = @()
if ($script:Fix -and ($script:IpgPending -or $script:IpgBlocked)) {
  $netLeft = @($script:IpgNetSvc.Keys | Where-Object { Test-Path -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$_" })
  $ipgSvcOff = @($script:IpgParts.Services | ForEach-Object { $_.Name } | Where-Object { $netLeft -notcontains $_ -and (Test-Path -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$_") })
  $skip = @($netLeft | ForEach-Object { $script:IpgNetSvc[$_] -split ' ' })
  $ipgFileOff = @($script:IpgParts.Files | Where-Object { $skip -notcontains (Split-Path $_ -Leaf) -and (Test-Path -LiteralPath $_) })
}
if ($script:Fix -and ($script:SvcLeft -or $script:MeLeft -or $ipgSvcOff -or $ipgFileOff)) {
  try { $winreBat = Buat-SkripWinRe $ipgSvcOff $ipgFileOff }
  catch { $winreBat = $null; Tulis-Pesan "  GAGAL membuat skrip HAPUS-OFFLINE.bat: $($_.Exception.Message)" Red }
}

$jalurRecovery = 'Settings > System > Recovery > Advanced startup > Restart now > Troubleshoot > Advanced options'
$pesanPemulihan = if ($winreBat) {
  "Hapus lewat Command Prompt layar pemulihan Windows ($jalurRecovery > Command Prompt): ketik $winreBat lalu Enter (jika drive berbeda, ganti C: menjadi D:). Setelah selesai, ketik exit lalu pilih Continue."
} else {
  "Masuk ke Safe Mode ($jalurRecovery > Startup Settings > Restart > tekan 4 atau 5), lalu jalankan ulang alat pembersih ini sebagai Administrator."
}

if ($infected.Count) {
  Write-Host ''
  Tulis-Pesan 'PENTING (lakukan lewat HP Anda, bukan dari PC ini):' Yellow
  Tulis-Pesan '  1. Buka WhatsApp > Perangkat tertaut > Keluar (Log out) dari semua perangkat.' White
  Tulis-Pesan '  2. Aktifkan Verifikasi dua langkah di WhatsApp > Setelan > Akun > Verifikasi dua langkah.' White
  Tulis-Pesan '  3. Ganti password email, akun Google/Microsoft, dan perbankan yang pernah tersimpan di browser PC ini.' White
  if ($script:Findings | Where-Object { $_.Kind -eq 'WaSession' }) {
    if ($script:Fix) {
      Tulis-Pesan 'Sesi WhatsApp Web lokal di browser PC ini sudah diputus. Namun salinan sesi yang telanjur dicuri peretas tetap aktif sampai Anda memutus Perangkat tertaut dari HP.' Yellow
    } else {
      Tulis-Pesan 'Saat pembersihan dijalankan, browser akan ditutup sebentar untuk memutus sesi WhatsApp Web lokal di PC ini.' Yellow
    }
  }
  if ($script:DefExclLeft) {
    Tulis-Pesan "Windows menolak penghapusan otomatis pengecualian antivirus berikut: $($script:DefExclLeft -join ', '). Hapus manual lewat Windows Security > Virus & threat protection > Manage settings > Exclusions, lalu restart." Red
  }
  $exclF = @($script:Findings | Where-Object { $_.Kind -eq 'DefExcl' -or $_.Detail -match 'mengabaikan' -or $_.Target -match '^Pengecualian Defender ditambahkan' })
  $crackRx = '(?i)KMS|SppExtComObj|AAct|Re-?Loader|Microsoft Toolkit|HWID|activat'
  if ($exclF.Count -and -not @($exclF | Where-Object { "$($_.Target)" -notmatch $crackRx }).Count) {
    Tulis-Pesan 'Pengecualian antivirus di atas dibuat oleh alat aktivator/crack Windows atau Office (seperti KMSAuto), bukan malware ZIP WhatsApp.' Yellow
  } elseif ($exclF.Count) {
    Tulis-Pesan 'Malware sempat memerintahkan Windows Defender mengabaikan dirinya. Setelah restart, jalankan Full scan di Windows Security.' Yellow
  }
  $svcOnly = @($script:SvcLeft | Where-Object { $script:MeLeft -notcontains $_ })
  if ($svcOnly) {
    Tulis-Pesan "Windows menahan penghapusan servis berikut: $($svcOnly -join ', '). $pesanPemulihan" Red
  } elseif ($script:NeedRestart -and -not $script:SvcLeft) {
    Tulis-Pesan 'Servis berbahaya sudah dihapus dan akan hilang sepenuhnya setelah PC di-restart.' Yellow
  }
  if ($script:Findings | Where-Object { $_.Kind -eq 'Service' -and $_.Severity -eq 'HIGH' -and $_.Detail -ne 'Servis ManageEngine' -and $_.Detail -ne 'Servis IP-guard' -and $_.Detail -notmatch '^(Servis kendali jarak jauh Ping32|Program kendali jarak jauh UltraViewer)' }) {
    Tulis-Pesan 'Driver pemati antivirus tingkat kernel ditemukan. Opsi paling aman setelah mencadangkan dokumen penting adalah menginstal ulang Windows.' Yellow
  }
}

if ($me -and $meRemove -and $script:Fix -and $script:MeLeft) {
  Tulis-Pesan "ManageEngine belum terhapus seluruhnya karena dikunci proteksi diri ($($script:MeLeft -join ', ')). $pesanPemulihan" Red
} elseif ($me -and $meRemove -and $script:Fix) {
  Tulis-Pesan 'ManageEngine berhasil dikarantina. Karena peretas sempat memegang akses kendali penuh, ganti semua password penting dari HP dan pertimbangkan instal ulang Windows.' Yellow
} elseif ($me -and $meInfected) {
  Tulis-Pesan 'PC ini memiliki malware lain, sehingga ManageEngine yang terpasang hampir pasti milik peretas. Jalankan pembersihan (-Perbaiki) untuk menghapusnya.' Yellow
} elseif ($me -and $meRemove) {
  Tulis-Pesan 'PC pribadi tidak semestinya memiliki ManageEngine. Jalankan pembersihan (-Perbaiki) untuk menghapusnya.' Yellow
} elseif ($me -and $script:Owner -eq 'Office') {
  if ($script:MeOrigin -and ($script:MeOrigin.Installed -or $script:MeOrigin.Server)) {
    $mo = $script:MeOrigin
    $info = @()
    if ($mo.Installed) { $info += "dipasang $($mo.Installed.ToString('dd/MM/yyyy HH:mm'))" }
    if ($mo.Server)    { $info += "server $($mo.Server)" }
    Tulis-Pesan "Detail ManageEngine: $($info -join ', '). Tunjukkan informasi ini kepada tim IT kantor." Yellow
  }
  Tulis-Pesan 'Pada PC kantor, ManageEngine dibiarkan utuh. Jika tim IT kantor menyatakan bukan mereka yang memasangnya, jalankan ulang alat ini dan pilih 2 (PC pribadi).' Yellow
} elseif ($me) {
  $mo = $script:MeOrigin
  if ($mo -and $mo.Installed -and $mo.Days -le 7) {
    Tulis-Pesan "PERHATIAN: ManageEngine ini baru dipasang $($mo.Installed.ToString('dd/MM/yyyy HH:mm')) ($($mo.Days) hari lalu). Jika bukan dipasang IT kantor, jalankan ulang alat ini dengan memilih 2 (PC pribadi) dan ketik Y." Red
  }
  if ($mo -and $mo.Server) { Tulis-Pesan "Server ManageEngine tercatat: $($mo.Server). Konfirmasikan ke tim IT kantor." Yellow }
  Tulis-Pesan 'ManageEngine ditemukan. Jika ini PC pribadi, jalankan ulang dengan memilih 2 (PC pribadi) agar dihapus otomatis, atau gunakan Bulk Crap Uninstaller (Uninstall manually).' Yellow
}

if ($script:Findings | Where-Object { $_.Target -match '^Agen pemantau IP-guard' -and $_.Severity -eq 'HIGH' }) {
  if ($script:IpgNoAuto) {
    Tulis-Pesan 'IP-guard ditemukan menempel pada filter perangkat keras sehingga tidak dicabut otomatis. Putuskan internet sekarang, cadangkan dokumen, dan instal ulang Windows.' Red
  } elseif ($script:SafeAuto -or $env:WAZIP_TEST_IPG_SAFE) {
    if ($script:Fix -and -not ($script:IpgAgain -or $script:IpgBlocked)) {
      Tulis-Pesan 'IP-guard berhasil dibersihkan. Setelah masuk Windows normal, buka beberapa dokumen kerja lama untuk memastikan isinya terbaca normal.' Yellow
      if ($script:IpgNetLeft) { Tulis-Pesan "Filter jaringan IP-guard tersisa: $($script:IpgNetLeft -join ', '). Jalankan ulang pembersih di Windows normal." Yellow }
    }
  } elseif ($script:Fix) {
    Tulis-Pesan 'Server IP-guard sudah diblokir. Pilih opsi 1 di bawah agar PC masuk ke Safe Mode dan menghapusnya tuntas (siapkan PASSWORD akun Windows, bukan PIN).' Yellow
  } else {
    Tulis-Pesan 'Program pengintai IP-guard ditemukan. Jalankan pembersihan (-Perbaiki) untuk memblokir servernya dan menghapusnya lewat Safe Mode.' Red
  }
}

$blocked = $script:Fix -and ($script:SvcLeft -or $script:MeLeft -or $script:IpgPending -or $script:IpgBlocked)
$meStuck = @(@($script:MeLeft) + @($script:SvcLeft) + @($env:WAZIP_TEST_MELEFT) | Where-Object { "$_" -match '(?i)MEARW' })
if ($script:Fix -and -not $script:SafeAuto -and -not $script:Recur -and $meStuck.Count) {
  $script:Recur = 'proteksi diri ManageEngine menahan penghapusan di Windows normal'
}

if ($script:SafeAuto -and $script:IpgAgain) {
  Mulai-SafeModeOtomatis $meRemove $pesanPemulihan
} elseif ($script:SafeAuto) {
  Write-Host ''
  if ($blocked -and $winreBat) {
    Tulis-Pesan "Safe Mode belum cukup karena komponen masih terkunci. FOTO LAYAR INI SEKARANG, lalu jalankan $winreBat lewat Command Prompt pemulihan Windows." Yellow
    Read-Host 'Tekan Enter untuk restart langsung ke menu pemulihan Windows' | Out-Null
    Jeda-BitLockerSementara
    & shutdown.exe /r /o /f /t 0
  } else {
    Tulis-Pesan 'Pembersihan Safe Mode selesai. PC akan restart ke Windows normal dalam 60 detik; jalankan pemindaian sekali lagi setelah masuk.' Green
    & shutdown.exe /r /t 60
  }
} elseif ($script:Fix -and $script:Recur) {
  Tampil-Judul 'SAFE MODE OTOMATIS'
  Write-Host ''
  Tulis-Pesan "Alasan: $($script:Recur). PC akan restart otomatis ke Safe Mode agar malware tidak aktif saat dihapus." Yellow
  Tulis-Pesan 'Jangan menekan apa pun selain memasukkan PASSWORD akun Windows Anda (bukan PIN) saat diminta masuk Safe Mode.' Yellow
  Mulai-SafeModeOtomatis $meRemove $pesanPemulihan
} elseif ($blocked -and -not $env:WAZIP_NO_PROMPT) {
  Tampil-Judul 'PENGHAPUSAN PAKSA VIA SAFE MODE'
  Write-Host ''
  Tulis-Pesan 'Sebagian komponen mengunci dirinya saat Windows normal berjalan. Ketik 1 agar alat ini me-restart PC ke Safe Mode, menghapus sisanya otomatis, lalu kembali ke Windows normal.' White
  if ($script:SafeMissed) {
    Tulis-Pesan "Catatan: percobaan Safe Mode otomatis sebelumnya tidak berjalan. Jika kembali gagal, ikuti langkah Command Prompt pemulihan di atas." Yellow
  }
  Write-Host ''
  Tulis-Pesan '  [1] Jalankan Safe Mode otomatis (disarankan; siapkan PASSWORD akun Windows, bukan PIN)' White
  Write-Host ''
  try { $Host.UI.RawUI.FlushInputBuffer() } catch {}
  $ans = ([string](Read-Host '  Ketik 1 lalu Enter (atau Enter saja untuk batal)')).Trim()
  if ($ans -eq '1') { Mulai-SafeModeOtomatis $meRemove $pesanPemulihan }
}

if ($script:Fix -or -not $high.Count -or $env:WAZIP_TEST_WUFIX) { Tawarkan-AktifkanWindowsUpdate }
if ($script:Fix -or -not $high.Count) { Tampilkan-PanduanDefenderHilang }
Simpan-RingkasanDiagnostikLokal
Stop-Transcript | Out-Null
if (-not $script:Fix) { try { $Host.UI.RawUI.FlushInputBuffer() } catch {} }
if ($high.Count) { exit 1 }
exit 3
