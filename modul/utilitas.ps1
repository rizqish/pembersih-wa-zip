$script:MidLine = $false
$script:Rule = '  ' + ('_' * 64)
$script:ProgSlice = @(0, 4, 4, 6, 8, 8, 60, 5, 5)
$script:Prog = @{ On = $false; Base = 0; Span = 0; Frac = 0.0; Step = ''; Sub = ''; Files = 0; Last = [Diagnostics.Stopwatch]::StartNew() }

function Tulis-Pesan([string]$teks, [string]$warna = 'Gray') {
  if ($script:MidLine) { Write-Host ''; $script:MidLine = $false }
  Write-Host $teks -ForegroundColor $warna
}

function Tampil-Judul([string]$judul) {
  Write-Host ''
  Write-Host $script:Rule -ForegroundColor DarkCyan
  Write-Host ''
  Write-Host "      $judul" -ForegroundColor White
}

function Tampil-Label([string]$teks, [string]$fg, [string]$bg) {
  Write-Host ' ' -NoNewline
  Write-Host " $teks " -ForegroundColor $fg -BackgroundColor $bg
}

function Tampil-Progres([switch]$Force) {
  $p = $script:Prog
  if (-not $p.On -or (-not $Force -and $p.Last.ElapsedMilliseconds -lt 200)) { return }
  $p.Last.Restart()
  $pct = [int][Math]::Min(100, [Math]::Floor($p.Base + $p.Span * [Math]::Min(1.0, $p.Frac)))
  $st = "$pct%  $($p.Step)"
  if ($p.Sub) { $st += "  |  $($p.Sub)" }
  if ($p.Files) { $st += "  ($($p.Files.ToString('N0')) file)" }
  try { Write-Progress -Id 1 -Activity 'Memindai PC Windows' -Status $st -PercentComplete $pct } catch {}
}

function Atur-Progres([double]$frac, [string]$sub) {
  $script:Prog.Frac = $frac
  if ($PSBoundParameters.ContainsKey('sub')) { $script:Prog.Sub = $sub }
  Tampil-Progres
}

function Jalankan-Tahap([int]$n, [string]$nama, [scriptblock]$aksi) {
  $sebelum = $script:Findings.Count
  $label = "  [$n/8] $nama"
  $script:Prog.On = $true
  $script:Prog.Base = ($script:ProgSlice[0..($n - 1)] | Measure-Object -Sum).Sum
  $script:Prog.Span = $script:ProgSlice[$n]
  $script:Prog.Frac = 0.0; $script:Prog.Sub = ''; $script:Prog.Files = 0
  $script:Prog.Step = "Tahap $n/8: $nama"
  Tampil-Progres -Force
  Write-Host $label -ForegroundColor Gray -NoNewline
  Write-Host (' ' + ('.' * [Math]::Max(3, 48 - $label.Length))) -ForegroundColor DarkGray -NoNewline
  $script:MidLine = $true
  $script:StepErr = New-Object System.Collections.Generic.List[string]
  if ($env:WAZIP_TEST_STEPERR -eq "$n") { Tambah-ErrorTahap 'simulasi error tahap pengujian' }
  try {
    & $aksi 2>&1 | ForEach-Object {
      if ($_ -is [System.Management.Automation.ErrorRecord]) { Tambah-ErrorTahap ("$($_.Exception.Message)" -replace '\s+', ' ') }
      else { $_ }
    }
  } catch { Tambah-ErrorTahap ("$($_.Exception.Message)" -replace '\s+', ' ') }
  $script:Prog.Frac = 1.0; $script:Prog.Sub = ''; Tampil-Progres -Force
  if ($n -ge 8) {
    $script:Prog.On = $false
    try { Write-Progress -Id 1 -Activity 'Memindai PC Windows' -Completed } catch {}
  }
  if (-not $script:MidLine) { Write-Host (' ' * 50) -NoNewline }
  $script:MidLine = $false
  $baru = @($script:Findings | Select-Object -Skip $sebelum | Where-Object Severity -ne 'OLD')
  $jmlBahaya = @($baru | Where-Object Severity -eq 'HIGH').Count
  if ($jmlBahaya) { Tampil-Label "BAHAYA $jmlBahaya" White DarkRed }
  elseif ($baru.Count) { Tampil-Label "PERIKSA $($baru.Count)" Black DarkYellow }
  elseif ($script:StepErr.Count) { Tampil-Label 'GAGAL CEK' Black DarkYellow }
  else { Tampil-Label 'BERSIH' Black DarkGreen }
  foreach ($e in @($script:StepErr | Select-Object -Unique -First 3)) {
    $ringkas = if ($e.Length -gt 160) { $e.Substring(0, 160) + '...' } else { $e }
    Write-Host "        tidak dapat diperiksa: $ringkas" -ForegroundColor DarkGray
    $script:NotChecked.Add("[$n/8] $($nama): $ringkas")
  }
}

function Tambah-ErrorTahap([string]$pesan) {
  $script:StepErr.Add($pesan)
}

function Cek-Admin {
  $id = [Security.Principal.WindowsIdentity]::GetCurrent()
  (New-Object Security.Principal.WindowsPrincipal $id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Cek-BertandaTanganMicrosoft([string]$path) {
  $s = Get-AuthenticodeSignature -LiteralPath $path -ErrorAction SilentlyContinue
  [bool]($s -and $s.Status -eq 'Valid' -and [string]$s.SignerCertificate.Subject -match 'O=Microsoft Corporation')
}

# Mematikan proses bertanda BreakOnTermination akan memicu Blue Screen pada Windows.
function Cek-ProsesKritis($procId) {
  try {
    if (-not ('WaZipId.Nt' -as [type])) {
      Add-Type -Namespace WaZipId -Name Nt -MemberDefinition '[DllImport("ntdll.dll")] public static extern int NtQueryInformationProcess(IntPtr h, int c, ref int v, int l, out int r);'
    }
    $h = (Get-Process -Id $procId -ErrorAction Stop).Handle
    $v = 0; $r = 0
    ([WaZipId.Nt]::NtQueryInformationProcess($h, 29, [ref]$v, 4, [ref]$r) -eq 0) -and $v -ne 0
  } catch { $false }
}

function Ambil-WaktuPerbaikanTerakhir {
  $t = [datetime]::MinValue
  $lf = Join-Path $script:QuarantineRoot 'last-fix.txt'
  if (Test-Path -LiteralPath $lf) { [void][datetime]::TryParse((Get-Content -Raw -LiteralPath $lf).Trim(), [ref]$t) }
  $t
}

# Menelusuri folder dengan tumpukan manual karena Get-ChildItem -Recurse di PowerShell 5.1 mengikuti junction/symlink melingkar.
function Ambil-FilePohon([string]$akar) {
  $tumpukan = New-Object System.Collections.Stack
  $tumpukan.Push((New-Object IO.DirectoryInfo $akar))
  while ($tumpukan.Count) {
    $d = $tumpukan.Pop()
    $daftar = try { $d.GetFileSystemInfos() } catch { @() }
    if ($script:Prog.On) { $script:Prog.Files += $daftar.Count; Tampil-Progres }
    foreach ($item in $daftar) {
      if ($item -is [IO.DirectoryInfo]) {
        if (-not ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -and $item.FullName -notmatch '(?i)\\ProgramData\\Microsoft\\Windows\\Containers$') {
          $tumpukan.Push($item)
        }
      } else { $item }
    }
  }
}

function Cari-Ioc([System.IO.FileInfo]$f) {
  if (-not $script:SizeIndex.ContainsKey([long]$f.Length) -and -not $script:NameIndex.ContainsKey($f.Name.ToLower())) { return $null }
  $h = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash
  if (-not $h) { return $null }
  $h = $h.ToLower()
  foreach ($k in $script:KnownBad)    { if ($k.Sha -eq $h) { return @{ Bad = $true;  Name = $k.Name } } }
  foreach ($k in $script:AbusedLegit) { if ($k.Sha -eq $h) { return @{ Bad = $false; Name = $k.Name; Vendor = $k.Vendor } } }
  $null
}

function Ambil-HivePengguna {
  Get-ChildItem Registry::HKEY_USERS -ErrorAction SilentlyContinue |
    Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' } |
    ForEach-Object { "Registry::HKEY_USERS\$($_.PSChildName)" }
}

# Memeriksa penanda Zone.Identifier web.whatsapp.com dan folder transfer aplikasi WhatsApp Desktop Store.
function Cek-AsalWhatsApp([System.IO.FileInfo]$f) {
  if ($f.FullName -match '(?i)\\5319275A\.WhatsAppDesktop_[^\\]+\\LocalState\\Sessions\\[^\\]+\\Transfers\\') { return $true }
  if ($f.FullName -notmatch '(?i)^[a-z]:\\Users\\[^\\]+\\(Downloads|Desktop|Documents)\\') { return $false }
  $z = Get-Content -LiteralPath $f.FullName -Stream Zone.Identifier -ErrorAction SilentlyContinue
  [bool]($z | Where-Object { $_ -match '(?i)^(HostUrl|ReferrerUrl)=(blob:)?https?://web\.whatsapp\.com' })
}

function Urai-PathImage([string]$img) {
  $img = $img.Trim().Trim('"')
  ($img -replace '^\\\?\?\\', '' -replace '^\\SystemRoot', $env:SystemRoot -replace '^System32', "$env:SystemRoot\System32").Trim('"')
}

function Ambil-FileImage([string]$img) {
  $img = "$img".Trim()
  if ($img.StartsWith('"')) { $e = $img.IndexOf('"', 1); if ($e -gt 0) { $img = $img.Substring(1, $e - 1) } }
  elseif ($img -match '^(.+?\.(exe|sys|dll|dat|bin|tmp|bat|cmd|vbs|vbe|js|ps1))(\s|$)') { $img = $Matches[1] }
  Urai-PathImage $img
}

function Cek-PathSembunyi([string]$p) {
  if (-not $p) { return $false }
  if ($p -match '(?i)\\Users\\Public\\Libraries\\') { return $true }
  $dir = $p.Substring(0, [Math]::Max(0, $p.LastIndexOf('\')))
  foreach ($seg in @($dir -split '\\')) { if ($seg -match $script:SymNameRegex) { return $true } }
  [bool]($p -match '(?i)\\System32\\drivers\\[^\\.]+$')
}

function Ambil-FolderSembunyi([string]$p) {
  if (-not $p) { return $null }
  foreach ($base in "$env:SystemDrive\Users\Public\Libraries\", "$env:ProgramData\", "$env:SystemDrive\Users\Public\") {
    if (-not $p.StartsWith($base, [StringComparison]::OrdinalIgnoreCase)) { continue }
    $sisa = $p.Substring($base.Length)
    $atas = ($sisa -split '\\')[0]
    if (-not $atas -or $sisa -notmatch '\\') { continue }
    if ($base -like '*\Libraries\') { return (Join-Path $base.TrimEnd('\') $atas) }
    if ($base -like '*\Public\' -and $atas -match $script:PubSymRegex) { return (Join-Path $base.TrimEnd('\') $atas) }
    if ($base -notlike '*\Public\' -and $atas -match $script:SymNameRegex) { return (Join-Path $base.TrimEnd('\') $atas) }
  }
  $null
}

function Ambil-FolderAcak([string]$p) {
  if (-not $p) { return $null }
  $m = [regex]::Match($p, '(?i)^([a-z]:\\(?:Users\\[^\\]+\\AppData\\(?:Local\\Temp|Local|Roaming|LocalLow)|ProgramData|Windows\\Temp))\\([^\\]+)\\')
  if (-not $m.Success) { return $null }
  $nama = $m.Groups[2].Value
  if ($nama -notmatch $script:RandDirRegex) { return $null }
  $dir = Join-Path $m.Groups[1].Value $nama
  if (@(Ambil-FilePohon $dir | Select-Object -First 51).Count -gt 50) { return $null }
  $dir
}

function Ambil-CacheProses {
  if ($null -eq $script:ProcCache) { $script:ProcCache = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue) }
  $script:ProcCache
}

function Cek-ServisMenungguHapus($nama) {
  (Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$nama" -ErrorAction SilentlyContinue).DeleteFlag -eq 1
}

function Cek-FolderPengecualianProses([string]$v) {
  $v -match '\\' -and (Split-Path $v -Leaf) -match '^\*(\.\*|\.exe)?$'
}

function Cek-PengecualianProsesJahat([string]$v) {
  if (Cek-FolderPengecualianProses $v) {
    return [bool]($v -match $script:PersistRegex -or $v -match '(?i)\\(Temp|ProgramData)\\|\\AppData\\|^[a-z]:\\\*')
  }
  $l = Split-Path $v -Leaf
  [bool]($l -match $script:ExclProcRegex -or $l -match $script:ExclProcBadRegex -or $v -match $script:PersistRegex)
}

function Cek-SkripUmpan($f) {
  if ($f.Name -notmatch $script:VbsLureRegex -or $f.FullName -match $script:DevPathRegex) { return $false }
  if ($f.Extension -ine '.js') { return $true }
  try {
    $fs = [IO.File]::Open($f.FullName, 'Open', 'Read', 'ReadWrite')
    $buf = New-Object byte[] ([Math]::Min(65536, [int]$f.Length)); $n = $fs.Read($buf, 0, $buf.Length); $fs.Close()
    $txt = [Text.Encoding]::ASCII.GetString($buf, 0, $n)
    return [bool]($txt -match '(?i)WScript\.|ActiveXObject|GetObject\s*\(|\bWSH\b')
  } catch { return $false }
}

function Ambil-BantuanPeringatan($f) {
  $txt = "$($f.Kind)|$($f.Target)|$($f.Detail)"
  foreach ($h in $script:WarnHelp) { if ($txt -match $h[0]) { return $h } }
}

function Tambah-Temuan($Kind, $Severity, $Target, $Detail, $Extra = $null) {
  $key = "$Kind|$Target"
  # Jangan pernah menandai file sistem asli Microsoft di dalam C:\Windows untuk dikarantina.
  if ($Kind -eq 'File' -and "$Target".StartsWith($env:SystemRoot, [StringComparison]::OrdinalIgnoreCase) -and
      (Test-Path -LiteralPath $Target -PathType Leaf) -and (Cek-BertandaTanganMicrosoft $Target)) { return }
  $prev = @($script:Findings | Where-Object { "$($_.Kind)|$($_.Target)" -eq $key })
  if ($prev.Count) {
    if ($Detail -eq 'File IP-guard' -and $prev[0].Severity -ne 'HIGH') {
      $prev[0].Severity = 'HIGH'; $prev[0].Detail = $Detail; $prev[0].Extra = $Extra
    }
    return
  }
  if ($Kind -eq 'Process' -and $Extra -is [hashtable] -and $Extra.Pid) {
    try {
      $self = Get-CimInstance Win32_Process -Filter "ProcessId=$([int]$Extra.Pid)" -ErrorAction Stop
      $par = Get-CimInstance Win32_Process -Filter "ProcessId=$([int]$self.ParentProcessId)" -ErrorAction Stop
      if ($par) { $Extra.Parent = "$($par.Name) (PID $($par.ProcessId)): $($par.CommandLine)" }
    } catch {}
  }
  $script:Findings.Add([pscustomobject]@{ Kind = $Kind; Severity = $Severity; Target = $Target; Detail = $Detail; Extra = $Extra })
}

function Tambah-UnitSembunyi([string]$dir, [string]$alasan, [switch]$Rand) {
  if (-not $dir -or -not (Test-Path -LiteralPath $dir -PathType Container)) { return }
  if ($script:HideUnits -contains $dir) { return }
  $atas = try { (New-Object IO.DirectoryInfo $dir).GetFileSystemInfos() } catch { $null }
  $files = @()
  if ($null -ne $atas) {
    $files = @(Ambil-FilePohon $dir | Select-Object -First 50)
    if (-not $files.Count) { return }
  }
  $script:HideUnits += $dir
  $daftarNama = if ($null -eq $atas) { 'isi folder tidak dapat dibaca (akses dikunci)' } else {
    (@($files | Select-Object -First 3 | ForEach-Object { $_.Name }) -join ', ') + $(if ($files.Count -gt 3) { ", ... ($($files.Count)$(if ($files.Count -ge 50) { '+' }) file)" })
  }
  $det = if ($Rand) { "Folder bernama acak tempat loader ValleyRAT berjalan dan memasang ulang pembunuh antivirus. Seluruh folder akan dikarantina: $daftarNama." }
         else { "Folder tersembunyi di Public\Libraries atau folder bernama simbol tempat persembunyian Winos/ValleyRAT. Seluruh folder akan dikarantina: $daftarNama." }
  if ($alasan) { $det += " Terdeteksi dari: $alasan." }
  Tambah-Temuan 'File' 'HIGH' $dir $det @{ Unit = $true }
  foreach ($pr in Ambil-CacheProses) {
    $exe = [string]$pr.ExecutablePath; $cl = [string]$pr.CommandLine
    if ($exe.StartsWith("$dir\", [StringComparison]::OrdinalIgnoreCase) -or $cl.IndexOf("$dir\", [StringComparison]::OrdinalIgnoreCase) -ge 0) {
      Tambah-Temuan 'Process' 'HIGH' "$($pr.Name) (PID $($pr.ProcessId))" "Program berjalan dari folder persembunyian malware: $exe" @{ Pid = $pr.ProcessId; Path = $exe }
    }
  }
}

function Siapkan-HakRegistryAdmin {
  if (-not ('WazIdTokPriv' -as [type])) {
    Add-Type -TypeDefinition @'
using System; using System.Runtime.InteropServices;
public static class WazIdTokPriv {
  [StructLayout(LayoutKind.Sequential, Pack = 1)] struct TP { public int Count; public long Luid; public int Attr; }
  [DllImport("advapi32.dll", SetLastError = true)] static extern bool OpenProcessToken(IntPtr h, int acc, out IntPtr tok);
  [DllImport("advapi32.dll", SetLastError = true)] static extern bool LookupPrivilegeValue(string sys, string name, out long luid);
  [DllImport("advapi32.dll", SetLastError = true)] static extern bool AdjustTokenPrivileges(IntPtr tok, bool all, ref TP n, int len, IntPtr p, IntPtr r);
  [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
  [DllImport("advapi32.dll", CharSet = CharSet.Unicode)] static extern int RegOpenKeyEx(IntPtr k, string sub, int opt, int sam, out IntPtr res);
  [DllImport("advapi32.dll", CharSet = CharSet.Unicode)] static extern int RegDeleteKeyEx(IntPtr k, string sub, int sam, int res);
  [DllImport("advapi32.dll")] static extern int RegCloseKey(IntPtr k);
  public static int DeleteKey(string parent, string name) {
    IntPtr h; int r = RegOpenKeyEx(new IntPtr(unchecked((int)0x80000002)), parent, 0, 0x20119, out h);
    if (r != 0) return r;
    r = RegDeleteKeyEx(h, name, 0x100, 0); RegCloseKey(h); return r;
  }
  public static void Enable(string name) {
    IntPtr tok; if (!OpenProcessToken(GetCurrentProcess(), 0x28, out tok)) return;
    TP tp = new TP(); tp.Count = 1; tp.Attr = 2; LookupPrivilegeValue(null, name, out tp.Luid);
    AdjustTokenPrivileges(tok, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero);
  }
}
'@
  }
}

function Beri-AksesPenuhRegistry([string]$psPath) {
  Siapkan-HakRegistryAdmin
  [WazIdTokPriv]::Enable('SeTakeOwnershipPrivilege')
  [WazIdTokPriv]::Enable('SeRestorePrivilege')
  $sub = $psPath -replace '^HKLM:\\', ''
  $adm = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')
  $antrean = @($sub)
  while ($antrean.Count) {
    $k = $antrean[0]; $antrean = @($antrean | Select-Object -Skip 1)
    $rk = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($k, [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree, [System.Security.AccessControl.RegistryRights]::TakeOwnership)
    if (-not $rk) { continue }
    $acl = New-Object System.Security.AccessControl.RegistrySecurity; $acl.SetOwner($adm); $rk.SetAccessControl($acl); $rk.Close()
    $rk = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($k, [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree, [System.Security.AccessControl.RegistryRights]::ChangePermissions -bor [System.Security.AccessControl.RegistryRights]::ReadKey)
    $acl = $rk.GetAccessControl()
    $acl.AddAccessRule((New-Object System.Security.AccessControl.RegistryAccessRule($adm, 'FullControl', 'ContainerInherit', 'None', 'Allow')))
    $rk.SetAccessControl($acl)
    $antrean += @($rk.GetSubKeyNames() | ForEach-Object { "$k\$_" }); $rk.Close()
  }
}

function Hapus-KunciRegistryAdmin([string]$psPath) {
  Siapkan-HakRegistryAdmin
  $sub = $psPath -replace '^HKLM:\\', ''
  $rk = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($sub)
  if (-not $rk) { return }
  $anak = @($rk.GetSubKeyNames()); $rk.Close()
  foreach ($c in $anak) { Hapus-KunciRegistryAdmin "$psPath\$c" }
  $i = $sub.LastIndexOf('\')
  $r = [WazIdTokPriv]::DeleteKey($sub.Substring(0, $i), $sub.Substring($i + 1))
  if ($r -ne 0) { throw "kunci registry gagal dihapus (kode $r): $sub" }
}

# Di Safe Mode layanan Task Scheduler tidak aktif, sehingga file XML di System32\Tasks dibaca langsung sebagai cadangan.
function Ambil-DaftarTask {
  $list = @()
  if (-not $env:WAZIP_TEST_TASKFILES) { $list = @(Get-ScheduledTask -ErrorAction SilentlyContinue) }
  if ($list.Count) {
    return @($list | ForEach-Object {
      [pscustomobject]@{
        TaskPath = $_.TaskPath; TaskName = $_.TaskName; Author = $_.Author; Date = $_.Date
        Txt = ((@($_.Actions) | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join ' ; ')
        Exec = @(@($_.Actions) | Where-Object { $_.Execute } | ForEach-Object { [Environment]::ExpandEnvironmentVariables(([string]$_.Execute).Trim().Trim('"')) })
      }
    })
  }
  $root = Join-Path $env:SystemRoot 'System32\Tasks'
  @(foreach ($f in Ambil-FilePohon $root) {
    $x = try { [xml](Get-Content -Raw -LiteralPath $f.FullName -ErrorAction Stop) } catch { $null }
    if (-not $x -or -not $x.Task) { continue }
    $rel = $f.FullName.Substring($root.Length)
    $tp = $rel.Substring(0, $rel.LastIndexOf('\') + 1)
    $acts = @($x.Task.Actions.Exec | Where-Object { $_ })
    [pscustomobject]@{
      TaskPath = $tp; TaskName = $f.Name
      Author = [string]$x.Task.RegistrationInfo.Author; Date = [string]$x.Task.RegistrationInfo.Date
      Txt = ((@($acts) | ForEach-Object { "$($_.Command) $($_.Arguments)" }) -join ' ; ')
      Exec = @($acts | Where-Object { $_.Command } | ForEach-Object { [Environment]::ExpandEnvironmentVariables(([string]$_.Command).Trim().Trim('"')) })
    }
  })
}

# Membaca basis data driver rentan/berbahaya LOLDrivers murni dari file lokal tanpa koneksi internet.
function Muat-LolDriversLokal {
  $src = if ($env:WAZIP_TEST_LOLDRIVERS) { $env:WAZIP_TEST_LOLDRIVERS } else { Join-Path $script:AppRoot 'data\loldrivers.csv' }
  if (-not (Test-Path -LiteralPath $src)) { return $null }
  $idx = @{}
  foreach ($row in Import-Csv -LiteralPath $src) { $idx[$row.sha256.ToLower()] = $row }
  $idx
}

function Cari-LolDriver([string]$path) {
  if (-not $script:LolDrivers -or -not $path -or -not (Test-Path -LiteralPath $path -PathType Leaf)) { return $null }
  $h = (Get-FileHash -LiteralPath $path -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash
  if ($h) { $script:LolDrivers[$h.ToLower()] }
}

function Cek-NamaFolderAcak([string]$n) {
  $n -cmatch '^[A-Za-z]{12,24}$' -and [regex]::Matches($n, '[a-z][A-Z]').Count -ge 3 -and [regex]::Matches($n, '[A-Z]').Count -ge 4
}

function Ambil-IntiNamaDriver([string]$nama) {
  $s = ([IO.Path]::GetFileNameWithoutExtension($nama).ToLower() -replace '_?win\d*$', '') -replace '[^a-z0-9]', ''
  $s -replace '(x64|x86|64|32)?\d*$', ''
}

function Cek-NamaDriverSama([string]$file, [string]$lolName) {
  $a = Ambil-IntiNamaDriver $file; $b = Ambil-IntiNamaDriver $lolName
  if ($a.Length -lt 3 -or $b.Length -lt 3) { return $false }
  if ($a.Contains($b) -or $b.Contains($a)) { return $true }
  $p = $b.Substring(0, 3)
  $a.StartsWith($p) -and $p -notmatch '^(win|sys|drv|dri|mic|net|int|ser|upd|ker|nvi|amd)$'
}

# HWiNFO dan GPU-Z mengekstrak driver bertanda tangan resmi ke Temp setiap kali dibuka, sehingga tidak boleh dianggap malware.
function Cek-DriverAlatResmi([string]$img, [string]$svcName) {
  $p = ($img.Trim().Trim('"') -replace '^\\\?\?\\', '')
  if ((Split-Path $p -Leaf) -notmatch '(?i)^(HWiNFO(32|64)[A-Z]?_\d+|HWiNFO_x(64|86)_\d+|GPU-Z-v\d+)\.SYS$') { return $false }
  if (-not (Test-Path -LiteralPath $p -PathType Leaf)) {
    if (-not $svcName) { return $false }
    return [bool](@(& sc.exe query $svcName 2>$null) -match '^\s*STATE\s+:\s+1\s')
  }
  if (Cari-LolDriver $p) { return $false }
  (Get-AuthenticodeSignature -LiteralPath $p -ErrorAction SilentlyContinue).Status -eq 'Valid'
}

function UbahKe-PathRegExe([string]$psPath) {
  $p = $psPath -replace '^Registry::', '' -replace '^Microsoft\.PowerShell\.Core\\Registry::', ''
  $p = $p -replace '^HKEY_USERS', 'HKU' -replace '^HKEY_LOCAL_MACHINE', 'HKLM' -replace '^HKEY_CURRENT_USER', 'HKCU'
  $p -replace '^HKLM:', 'HKLM' -replace '^HKCU:', 'HKCU'
}

function Ambil-PathPerintah([string]$cmd) {
  $cmd = [Environment]::ExpandEnvironmentVariables("$cmd".Trim())
  if ($cmd -match '^"([^"]+)"') { return $Matches[1] }
  if ($cmd -match '^([A-Za-z]:\\.+?\.(exe|dll|scr|bat|cmd|vbs|js|ps1|com))(\s|$)') { return $Matches[1] }
  if ($cmd -match '^[A-Za-z]:\\') { return $cmd }
  $null
}

function Ambil-SemuaPathPerintah([string]$cmd) {
  $cmd = [Environment]::ExpandEnvironmentVariables("$cmd".Trim())
  $out = @()
  $pertama = Ambil-PathPerintah $cmd
  if ($pertama) { $out += $pertama }
  foreach ($m in [regex]::Matches($cmd, '(?i)([a-z]:\\[^",]+?\.(exe|dll|scr|bat|cmd|vbs|js|ps1|com|cpl|ocx|dat|tmp))(?=[",\s]|$)')) {
    $out += $m.Groups[1].Value
  }
  @($out | Select-Object -Unique)
}

# Menyensor nama pengguna, nama komputer, SID, IP lokal, email, dan nomor telepon pada laporan diagnostik lokal.
function Samarkan-DataPribadi([string]$s) {
  if (-not $s) { return $s }
  if ($null -eq $script:PiiNames) {
    $script:PiiNames = @(@($env:USERNAME, $env:COMPUTERNAME) + @(Get-ChildItem "$env:SystemDrive\Users" -Directory -Force -ErrorAction SilentlyContinue |
      Where-Object { $_.Name -notin 'Public', 'Default', 'Default User', 'All Users' } | ForEach-Object { $_.Name }) |
      Where-Object { $_ -and $_.Length -ge 3 } | Select-Object -Unique)
  }
  $s = $s -replace '(?i)(Users(?:\\\\|\\|/))(?!(?:Public|Default|All Users)(?:\\|/|"|$))[^\\/"|:*?<>\r\n]+', '$1<pengguna>'
  $s = [regex]::Replace($s, '(?i)(<pengguna>(\\{1,2})(?:Downloads|Desktop|Documents)\\{1,2})((?:[^\\\r\n"|<>:]+\\{1,2})*)([^\\\r\n"|<>:]+?)(\.[A-Za-z0-9]{1,5})(?=$|[\s"''|),;:]|\.quarantine)', [Text.RegularExpressions.MatchEvaluator]{
    param($m)
    $penuh = $m.Groups[4].Value + $m.Groups[5].Value
    if ($penuh -match $script:LureRegex -or $penuh -match $script:DoubleExtRegex -or $penuh -match $script:ExeLureRegex -or $penuh -match $script:VbsLureRegex) { return $m.Value }
    $script:PiiFileNames[$penuh.ToLower()] = $true
    $sep = $m.Groups[2].Value
    $m.Groups[1].Value + $(if ($m.Groups[3].Value) { "<folder>$sep" }) + '<file>' + $m.Groups[5].Value
  })
  $s = [regex]::Replace($s, '(?i)((?:file|wa)-\d+-)([^\\\r\n"|<>:]+?)(\.[A-Za-z0-9]{1,5})(?=\.quarantine)', [Text.RegularExpressions.MatchEvaluator]{
    param($m)
    if ($script:PiiFileNames.ContainsKey(($m.Groups[2].Value + $m.Groups[3].Value).ToLower())) { $m.Groups[1].Value + '<file>' + $m.Groups[3].Value } else { $m.Value }
  })
  $umum = '^(?i)(user|users|admin|administrator|owner|guest|dell|hp|lenovo|acer|asus|toshiba|samsung|microsoft|windows|pc|laptop|desktop|office|staff|home|test|temp|default|public|data|files|program|name|sid|file|folder|email|phone)$'
  foreach ($n in $script:PiiNames | Where-Object { $_ -notmatch $umum }) {
    $s = $s -replace ('(?i)(?<![<A-Za-z0-9])' + [regex]::Escape($n) + '(?![>A-Za-z0-9])'), '<nama>'
  }
  $s = $s -replace 'S-1-5-21-\d+-\d+-\d+(-\d+)?', '<sid>'
  $s = $s -replace '(?i)(?<![A-Za-z0-9])(LAPTOP|DESKTOP|PC)-[A-Z0-9]{5,10}(?![A-Za-z0-9])', '<nama-pc>'
  foreach ($n in $script:PiiNames | Where-Object { $_ -match $umum }) {
    $s = $s -replace ('(?i)(<nama>\\{1,2})' + [regex]::Escape($n) + '(?![A-Za-z0-9])'), '$1<nama>'
  }
  $s = $s -replace '(?<![\d.])(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}(?![\d.])', '<ip-lokal>'
  $s = $s -replace '[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+', '<email>'
  # Mencakup format nomor seluler Indonesia (+62/08) maupun Malaysia (+60/01).
  $s = $s -replace '(?<![\w.])\+?62[- ]?8\d{1,2}[- ]?\d{3,4}[- ]?\d{3,5}(?![\w.])', '<telepon>'
  $s = $s -replace '(?<![\w.])08\d{1,2}[- ]?\d{3,4}[- ]?\d{3,5}(?![\w.])', '<telepon>'
  $s = $s -replace '(?<![\w.])\+?6?01\d[- ]?\d{3,4}[- ]?\d{4}(?![\w.])', '<telepon>'
  $s
}
