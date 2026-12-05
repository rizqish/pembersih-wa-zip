function Pindai-Registry {
  foreach ($hive in Ambil-HivePengguna) {
    foreach ($sub in '0', '1') {
      $k = "$hive\Console\$sub"
      if (Test-Path -LiteralPath $k) {
        $item = Get-Item -LiteralPath $k
        $ukuran = foreach ($n in $item.GetValueNames()) {
          $v = $item.GetValue($n); if ($v -is [byte[]]) { $v.Length }
        }
        $besar = @($ukuran | Where-Object { $_ -gt 1024 }).Count
        $hex32 = [bool]($item.GetValueNames() | Where-Object { $_ -match '^[0-9a-fA-F]{32}$' })
        $sev = if ($besar -gt 0 -or $hex32) { 'HIGH' } else { 'WARN' }
        $ket = if ($hex32) { "nama entri 32-hex + $besar data biner > 1 KB" } else { "$besar data biner > 1 KB" }
        Tambah-Temuan 'RegKey' $sev $k "Kunci Console\$sub ($ket), lokasi penyimpanan modul Winos 4.0."
      }
    }
    $c = "$hive\Console"
    if (Test-Path -LiteralPath $c) {
      $cnames = (Get-Item -LiteralPath $c).GetValueNames()
      foreach ($marker in 'IpDate', 'IpDates_sun', 'Magisk', 'FaCai2024') {
        if ($cnames -contains $marker) {
          Tambah-Temuan 'RegValue' 'HIGH' "$c|$marker" "Penanda konfigurasi Winos 4.0 (Console\$marker)."
        }
      }
    }
    foreach ($k in "$hive\Software\IpDates_info", "$hive\Software\IpDates_sun", "$hive\Software\Magisk", "$hive\Software\FaCai2024") {
      if (Test-Path -LiteralPath $k) {
        Tambah-Temuan 'RegKey' 'HIGH' $k "Kunci konfigurasi Winos 4.0 ($(Split-Path $k -Leaf))."
      }
    }
  }
  foreach ($k in 'HKLM:\SOFTWARE\IpDates_info', 'HKLM:\SOFTWARE\WOW6432Node\IpDates_info') {
    if (Test-Path -LiteralPath $k) { Tambah-Temuan 'RegKey' 'HIGH' $k 'Konfigurasi tahap akhir Winos 4.0 (IpDates_info).' }
  }
  foreach ($k in 'HKLM:\SOFTWARE\JDBCC', 'HKLM:\SOFTWARE\WOW6432Node\JDBCC', 'HKLM:\SOFTWARE\SysConfigDate', 'HKLM:\SOFTWARE\WOW6432Node\SysConfigDate') {
    if (Test-Path -LiteralPath $k) { Tambah-Temuan 'RegKey' 'HIGH' $k 'Kunci pengaturan Silver Fox.' }
  }
}

function Pindai-RiwayatServis {
  $sejak = (Get-Date).AddDays(-60)
  $rx = '(?i)ManageEngine|UEMS|DesktopCentral|Endpoint Central'
  $ev = @(try { Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 7045; StartTime = $sejak } -MaxEvents 5000 -ErrorAction Stop } catch {
    if ("$($_.FullyQualifiedErrorId)" -notmatch 'NoMatchingEventsFound') { Tambah-ErrorTahap "riwayat pemasangan servis: $($_.Exception.Message)" }
  })
  $meTimes = @(); $jahat = [ordered]@{}
  foreach ($e in $ev) {
    $nm = [string]$e.Properties[0].Value; $img = [string]$e.Properties[1].Value
    if ("$nm $img" -match $rx) { $meTimes += $e.TimeCreated; continue }
    $p = Ambil-FileImage $img
    if (-not (Cek-PathSembunyi $p) -or $img -match 'OPSWAT') { continue }
    $k = $p.ToLower()
    if (-not $jahat.Contains($k)) { $jahat[$k] = @{ Path = $p; Name = $nm; N = 0; First = $e.TimeCreated; Last = $e.TimeCreated } }
    $b = $jahat[$k]; $b.N++
    if ($e.TimeCreated -lt $b.First) { $b.First = $e.TimeCreated }
    if ($e.TimeCreated -gt $b.Last) { $b.Last = $e.TimeCreated }
  }
  foreach ($e in @(try { Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'MsiInstaller'; Id = 1033, 11707; StartTime = $sejak } -MaxEvents 500 -ErrorAction Stop } catch {})) {
    if ("$($e.Message)" -match $rx) { $meTimes += $e.TimeCreated }
  }
  $script:MeTimes = $meTimes
  $script:SvcEvents = @(foreach ($e in $ev) {
    $nm = [string]$e.Properties[0].Value; $img = [string]$e.Properties[1].Value
    if ("$nm $img" -notmatch $rx) { [pscustomobject]@{ Name = $nm; Img = $img; Time = $e.TimeCreated } }
  })
  foreach ($b in $jahat.Values) {
    $p = $b.Path
    if ((Test-Path -LiteralPath $p -PathType Leaf) -and (Cek-BertandaTanganMicrosoft $p)) { continue }
    $kapan = "$($b.N) kali, $($b.First.ToString('yyyy-MM-dd HH:mm')) s.d. $($b.Last.ToString('yyyy-MM-dd HH:mm'))"
    $script:BadSvcHist += [pscustomobject]@{ Path = $p; Name = $b.Name; N = $b.N; First = $b.First; Last = $b.Last }
    $u = Ambil-FolderSembunyi $p
    if ($u -and (Test-Path -LiteralPath $u)) { Tambah-UnitSembunyi $u "dipasang sebagai servis $($b.Name) ($kapan)"; if ($script:HideUnits -contains $u) { continue } }
    if (Test-Path -LiteralPath $p -PathType Leaf) {
      Tambah-Temuan 'File' 'HIGH' $p "Program dipasang sebagai servis ($($b.Name), $kapan) dari folder persembunyian malware (driver pemati antivirus)."
    } elseif ($b.Last -ge (Get-Date).AddHours(-48) -and $b.Last -gt (Ambil-WaktuPerbaikanTerakhir)) {
      $script:ActiveKiller = $true
      if ($b.N -ge 5 -and $b.Last -ge (Get-Date).AddHours(-6)) { $script:KillerWaves = $true }
      Tambah-Temuan 'Info' 'HIGH' "Pemati antivirus masih aktif: $($b.Name)" "Catatan Windows menunjukkan $p dipasang sebagai servis $kapan (terakhir $($b.Last.ToString('yyyy-MM-dd HH:mm'))). File tersebut menghapus dirinya sendiri setiap selesai berjalan, artinya program induknya masih ada di PC ini. Putuskan internet, ganti password bank dan email lewat HP, cadangkan dokumen, dan instal ulang Windows."
    } elseif ($b.Last -le (Ambil-WaktuPerbaikanTerakhir)) {
      Tambah-Temuan 'Info' 'OLD' "Servis dipasang dari folder persembunyian: $($b.Name)" "Catatan lama sebelum pembersihan terakhir ($kapan). File dan servisnya sudah bersih."
    } else {
      Tambah-Temuan 'Info' 'WARN' "Servis dipasang dari folder persembunyian: $($b.Name)" "Catatan Windows menunjukkan $p pernah dipasang sebagai servis $kapan (pemati antivirus Winos/ValleyRAT). Filenya kini sudah tidak ada, namun anggap PC ini pernah terinfeksi."
    }
  }
  foreach ($b in $script:BadSvcHist) {
    foreach ($t in $meTimes) {
      if ($t -ge $b.First.AddMinutes(-60) -and $t -le $b.Last.AddMinutes(60)) {
        $script:MeNearBad = "$($b.Name) pada $($b.First.ToString('yyyy-MM-dd HH:mm'))"; break
      }
    }
    if ($script:MeNearBad) { break }
  }
}

function Pindai-Servis {
  $root = 'HKLM:\SYSTEM\CurrentControlSet\Services'
  foreach ($svc in Get-ChildItem $root -ErrorAction SilentlyContinue) {
    $p = Get-ItemProperty -LiteralPath $svc.PSPath -ErrorAction SilentlyContinue
    $img = [string]$p.ImagePath
    $name = $svc.PSChildName
    $hit = $null
    if ($name -match '^(ZyArk|ZyArkFilter)$' -or $img -match 'zyark') {
      $hit = 'Driver ZyArk (anti-rootkit Baidu yang disalahgunakan untuk mematikan antivirus).'
    } elseif (($name -eq 'ardrv' -or $img -match '\\ardrv\.sys') -and $img -notmatch 'OPSWAT') {
      $hit = 'ardrv.sys di luar folder OPSWAT (disalahgunakan untuk mematikan antivirus).'
    } elseif ($img -match $script:PersistRegex -and $img -notmatch 'OPSWAT') {
      $hit = "Servis mengarah ke jalur malware: $img"
    } elseif (($name -eq 'EmbeddedDriverService' -or $img -match '(?i)\\Temp\\[^\\]+\.sys"?$') -and -not (Cek-DriverAlatResmi $img $name)) {
      $hit = "Driver dimuat langsung dari folder Temp (pemati antivirus): $img"
    } elseif ($img -match '(?i)\\(ProgramData|Users|AppData)\\[^"]*\.(dat|bin|tmp|log|jpg|png|txt)"?$' -and
              -not ($name -eq 'WinRing0_1_2_0' -and $img -match '(?i)\\Temp\\tmp[0-9a-f]{1,8}\.tmp"?$')) {
      # OpenHardwareMonitor/LibreHardwareMonitor memuat WinRing0 dari Temp\tmpXXXX.tmp, sehingga dikecualikan dari HIGH.
      $hit = "Servis atau driver dimuat dari file data non-biner (rantai ValleyRAT MicroPoint): $img"
    } elseif ($img.IndexOf("$($script:QuarantineRoot)\", [StringComparison]::OrdinalIgnoreCase) -ge 0) {
      $hit = "Servis masih menjalankan program dari dalam folder karantina: $img"
    } elseif ($name -match '^(TCLService|Cndom6)$' -and $img -notmatch '(?i)\\Program Files') {
      $hit = "Servis Silver Fox: $img"
    } elseif ($img -and $img -notmatch 'OPSWAT' -and (Cek-PathSembunyi ($imf = Ambil-FileImage $img)) -and
              -not ((Test-Path -LiteralPath $imf -PathType Leaf) -and (Cek-BertandaTanganMicrosoft $imf))) {
      $hit = "Servis atau driver dimuat dari lokasi persembunyian malware: $img"
    }

    if ($hit) {
      Tambah-Temuan 'Service' 'HIGH' $name $hit @{ RegPath = $svc.PSPath; Image = $img }
      $u = Ambil-FolderSembunyi (Ambil-FileImage $img); if ($u) { Tambah-UnitSembunyi $u "dimuat oleh servis $name" }
    } elseif ($img -match '(?i)\b(cmd|powershell|pwsh|wscript|cscript|mshta|rundll32)\b' -and
              $img -match '(?i)\\(Users|ProgramData|AppData|Temp|Public)\\') {
      Tambah-Temuan 'Service' 'WARN' $name "Servis menjalankan interpreter skrip dari folder pengguna: $img" @{ RegPath = $svc.PSPath; Image = $img }
    } elseif ($p.Type -in 1, 2 -and ($lol = Cari-LolDriver (Urai-PathImage $img))) {
      if ($lol.kind -eq 'malicious') {
        Tambah-Temuan 'Service' 'HIGH' $name "Driver berbahaya dalam daftar LOLDrivers: $($lol.name)" @{ RegPath = $svc.PSPath; Image = $img }
      } else {
        Tambah-Temuan 'Service' 'WARN' $name "Driver rentan tercatat di LOLDrivers ($($lol.name)). Peretas sering memakai driver semacam ini untuk mematikan antivirus." @{ RegPath = $svc.PSPath; Image = $img }
      }
    }
  }
  $ci = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Config' -ErrorAction SilentlyContinue
  if ($ci -and $null -ne $ci.VulnerableDriverBlocklistEnable -and $ci.VulnerableDriverBlocklistEnable -eq 0) {
    Tambah-Temuan 'Info' 'WARN' 'Microsoft Vulnerable Driver Blocklist nonaktif' 'Nyalakan lewat Windows Security > Device security > Core isolation details > Microsoft Vulnerable Driver Blocklist, lalu restart.'
  }
  Pindai-RiwayatServis
  $drv = Join-Path $env:SystemRoot 'System32\drivers\ZyArk.dat'
  if (Test-Path -LiteralPath $drv) { Tambah-Temuan 'File' 'HIGH' $drv 'File data driver ZyArk.' }
  foreach ($t in Get-ChildItem -LiteralPath "$env:SystemRoot\System32\drivers" -Filter 'tp_*.tmp' -File -Force -ErrorAction SilentlyContinue) {
    Tambah-Temuan 'File' 'WARN' $t.FullName 'File driver sementara di folder driver Windows (pola nama VulcanRAT).'
  }
  foreach ($fp in Get-NetFirewallProfile -ErrorAction SilentlyContinue | Where-Object { [string]$_.DefaultOutboundAction -eq 'Block' }) {
    Tambah-Temuan 'Info' 'WARN' "Firewall memblokir semua koneksi keluar ($($fp.Name))" 'Silver Fox memblokir koneksi keluar agar antivirus gagal update. Jika bukan diatur tim IT, pulihkan pengaturan default Firewall Windows.' @{ FwProfile = [string]$fp.Name }
  }
}

function Pindai-Proses {
  foreach ($p in Get-CimInstance Win32_Process -ErrorAction SilentlyContinue) {
    $cl = [string]$p.CommandLine; $exe = [string]$p.ExecutablePath
    # Windows selalu menjalankan RuntimeBroker.exe asli dengan argumen -Embedding; TankRAT menyuntikkan salinan tanpa argumen tersebut.
    if ($cl -match '_vmclientcore@16' -or $cl -match '(?i)-m\s+appclient\b' -or $p.Name -eq 'KafanInputService.exe' -or
        $exe -match '\\H\d{8,}\.exe$' -or $exe -match $script:StageRegex -or $exe -match $script:OverlordRegex -or
        ($p.Name -ieq 'RuntimeBroker.exe' -and $cl -and $cl -notmatch '(?i)-Embedding')) {
      Tambah-Temuan 'Process' 'HIGH' "$($p.Name) (PID $($p.ProcessId))" "Proses malware aktif: $cl" @{ Pid = $p.ProcessId; Path = $exe }
    }
  }
  foreach ($c in Get-NetTCPConnection -ErrorAction SilentlyContinue | Where-Object { $script:C2Ips -contains $_.RemoteAddress }) {
    $pp = Get-Process -Id $c.OwningProcess -ErrorAction SilentlyContinue
    Tambah-Temuan 'Process' 'HIGH' "$($pp.ProcessName) (PID $($c.OwningProcess))" "Terhubung ke server peretas $($c.RemoteAddress):$($c.RemotePort)" @{ Pid = $c.OwningProcess; Path = $pp.Path }
  }
  foreach ($d in Get-DnsClientCache -ErrorAction SilentlyContinue | Where-Object { $_.Entry -match $script:C2Domains } | Select-Object -ExpandProperty Entry -Unique) {
    Tambah-Temuan 'Info' 'WARN' "Server peretas diakses: $d" 'PC ini baru saja menghubungi domain server Silver Fox / worm WhatsApp. Anggap PC terinfeksi: ganti password dari HP.'
  }
  foreach ($d in Get-DnsClientCache -ErrorAction SilentlyContinue | Where-Object { $_.Entry -match $script:RmmC2Domains } | Select-Object -ExpandProperty Entry -Unique) {
    Tambah-Temuan 'Info' 'WARN' "Server peretas diakses: $d" 'PC ini baru saja menghubungi server relai kendali jarak jauh mencurigakan. Hapus aplikasi remote yang tidak dikenal dan ganti password dari HP.'
  }
  foreach ($proc in Get-Process -ErrorAction SilentlyContinue) {
    try { $mods = $proc.Modules } catch { continue }
    foreach ($m in $mods) {
      if ($m.ModuleName -ieq 'rime.dll' -and $m.FileName -notmatch '\\Program Files( \(x86\))?\\') {
        Tambah-Temuan 'Process' 'HIGH' "$($proc.ProcessName) (PID $($proc.Id))" "Memuat rime.dll palsu dari $($m.FileName)" @{ Pid = $proc.Id; Path = $m.FileName }
      }
      if ($m.ModuleName -match '(?i)^(libvlc|arphaDump|CRClient)\.dll$' -and $m.FileName -notmatch '(?i)\\(Program Files( \(x86\))?|Windows)\\' -and $proc.ProcessName -notmatch '(?i)^vlc$') {
        Tambah-Temuan 'Process' 'HIGH' "$($proc.ProcessName) (PID $($proc.Id))" "Program samaran memuat $($m.ModuleName) dari $($m.FileName) (DLL sideloading)" @{ Pid = $proc.Id; Path = $proc.Path }
      }
      if ($m.ModuleName -match '(?i)^(tedutil|badata_x64)\.dll$' -and $m.FileName -notmatch '(?i)\\(Program Files( \(x86\))?|Windows)\\') {
        Tambah-Temuan 'Process' 'HIGH' "$($proc.ProcessName) (PID $($proc.Id))" "Program samaran memuat $($m.ModuleName) palsu dari $($m.FileName) (umpan TankRAT)" @{ Pid = $proc.Id; Path = $proc.Path }
      }
      if ($m.ModuleName -ieq 'msvbvm60.dll' -and $m.FileName -match '(?i)\\(AppData|ProgramData|Users\\Public)\\') {
        Tambah-Temuan 'Process' 'HIGH' "$($proc.ProcessName) (PID $($proc.Id))" "Program memuat msvbvm60.dll palsu dari $($m.FileName) (backdoor UltraViewer)" @{ Pid = $proc.Id; Path = $proc.Path }
      }
      if ($m.ModuleName -ieq 'libcef.dll' -and $m.FileName -match '(?i)^[a-z]:\\ProgramData\\[^\\]+\\libcef\.dll$') {
        Tambah-Temuan 'Process' 'HIGH' "$($proc.ProcessName) (PID $($proc.Id))" "Program samaran memuat libcef.dll palsu dari $($m.FileName)" @{ Pid = $proc.Id; Path = $proc.Path }
      }
    }
  }
}

function Pindai-PembajakanIfeo {
  foreach ($root in 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options',
                    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options') {
    foreach ($k in Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue) {
      $dbg = [string]$k.GetValue('Debugger')
      if (-not $dbg) { continue }
      $key = "$root\$($k.PSChildName)"
      if ($script:IfeoSecurity -contains $k.PSChildName) {
        Tambah-Temuan 'RegValue' 'HIGH' "$key|Debugger" "Pembajakan Debugger pada layanan keamanan: Windows dipaksa menjalankan $dbg alih-alih $($k.PSChildName) sehingga antivirus gagal aktif."
      } else {
        Tambah-Temuan 'RegValue' 'WARN' "$key|Debugger" "Pembajakan Debugger: Windows menjalankan $dbg saat $($k.PSChildName) dibuka."
      }
    }
  }
}

function Pindai-KebijakanDefenderMati {
  $pk = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender'
  $mati = @()
  foreach ($k in $pk, "$pk\Real-Time Protection") {
    $item = Get-Item -LiteralPath $k -ErrorAction SilentlyContinue
    if (-not $item) { continue }
    foreach ($n in $item.GetValueNames()) {
      $cocok = if ($k -eq $pk) { $n -in 'DisableAntiSpyware', 'DisableAntiVirus' } else { $n -like 'Disable*' }
      if ($cocok -and "$($item.GetValue($n))" -eq '1') { $mati += "$k|$n" }
    }
  }
  if (-not $mati.Count) { return }
  if ($script:Owner -eq 'Office') {
    Tambah-Temuan 'Info' 'WARN' 'Windows Defender dimatikan lewat kebijakan' "Kebijakan di bawah $pk menonaktifkan Defender ($(@($mati | ForEach-Object { ($_ -split '\|')[1] }) -join ', ')). Tanyakan ke tim IT kantor apakah mereka yang mengaturnya."
    return
  }
  foreach ($t in $mati) {
    Tambah-Temuan 'RegValue' 'HIGH' $t 'Windows Defender dimatikan lewat kebijakan registry. Program akan menghapus pembatasan ini (restart PC setelahnya).' @{ Tidy = $true }
  }
}

function Pindai-AntivirusMati {
  Pindai-KebijakanDefenderMati
  Pindai-PembajakanIfeo
  if ($script:SafeAuto) { return }
  $av = $null
  if ($env:WAZIP_TEST_AVSTATE) {
    $av = @($env:WAZIP_TEST_AVSTATE -split ';' | Where-Object { $_ -and $_ -ne 'none' } | ForEach-Object {
      $n, $st = $_ -split '=', 2; [pscustomobject]@{ displayName = $n; productState = [int]$st }
    })
  } else {
    try { $av = @(Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName AntiVirusProduct -ErrorAction Stop) } catch {}
  }
  $wdState = if ($env:WAZIP_TEST_WINDEFEND) { $env:WAZIP_TEST_WINDEFEND -replace '^missing$', '' } else { [string](Get-Service -Name WinDefend -ErrorAction SilentlyContinue).Status }
  $wdDead = $wdState -ne 'Running'
  $aktif = @($av | Where-Object { $_ -and (([int]$_.productState -shr 12) -band 0xF) -eq 1 -and -not ($wdDead -and $_.displayName -match '(?i)Windows Defender|Microsoft Defender') })
  if ($null -ne $av -and -not $aktif.Count) {
    $daftar = (@($av | ForEach-Object { $_.displayName }) | Select-Object -Unique) -join ', '
    if (-not $daftar) { $daftar = 'tidak ada' }
    Tambah-Temuan 'Info' 'WARN' 'Tidak ada antivirus yang aktif' "Security Center melaporkan tidak ada antivirus dengan perlindungan real-time aktif (terpasang: $daftar; servis Defender: $(if ($wdState) { $wdState } else { 'hilang' }))."
    if (-not $wdState) { $script:DefMissing = $true }
  }
}

function Pindai-PengecualianDefender {
  $policy = @{}
  $mp = if ($env:WAZIP_TEST_MPFAIL) { $null } else { try { Get-MpPreference -ErrorAction Stop } catch { $null } }
  if (-not $mp) {
    $ek = 'HKLM:\SOFTWARE\Microsoft\Windows Defender\Exclusions'
    try {
      $ep = @(if (Test-Path -LiteralPath "$ek\Paths") { (Get-Item -LiteralPath "$ek\Paths" -ErrorAction Stop).GetValueNames() })
      $ex = @(if (Test-Path -LiteralPath "$ek\Processes") { (Get-Item -LiteralPath "$ek\Processes" -ErrorAction Stop).GetValueNames() })
      $mp = [pscustomobject]@{ ExclusionPath = $ep; ExclusionProcess = $ex }
    } catch { Tambah-ErrorTahap "pengecualian Windows Defender: $($_.Exception.Message)" }
  }
  $driveRx = '^[A-Za-z]:\\?$'
  $pk = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Paths'
  $pnames = if (Test-Path -LiteralPath $pk) { @((Get-Item -LiteralPath $pk).GetValueNames()) } else { @() }
  $roots = @(@($pnames) + @($mp.ExclusionPath) | Where-Object { $_ -match $driveRx } | ForEach-Object { $_.Substring(0, 1).ToUpper() } | Sort-Object -Unique)
  $lolExcl = @($mp.ExclusionProcess) | Where-Object { $_ -and (Split-Path $_ -Leaf) -match '(?i)^(cmd|powershell|wscript|cscript|mshta)\.exe$' }
  $badRoot = { param($v) $v -match $driveRx -and ($roots.Count -ge 3 -or ($lolExcl -and $v.Substring(0, 1) -ieq $env:SystemDrive.Substring(0, 1))) }

  foreach ($kind in 'Processes', 'Paths') {
    $k = "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\$kind"
    if (-not (Test-Path -LiteralPath $k)) { continue }
    foreach ($n in (Get-Item -LiteralPath $k).GetValueNames()) {
      $policy[$n] = $true
      $jahat = if ($kind -eq 'Processes') { Cek-PengecualianProsesJahat $n } else {
        $n -match '(?i)\\AppData\\Roaming\\Microsoft\\Update' -or $n -match $script:PersistRegex -or $n -match $script:ExclPathBadRegex -or (& $badRoot $n)
      }
      if ($jahat) { Tambah-Temuan 'RegValue' 'HIGH' "$k|$n" 'Kebijakan Windows Defender dipaksa mengabaikan entri ini (malware bersembunyi dari antivirus).' }
    }
  }
  if (-not $mp) { return }
  foreach ($v in @($mp.ExclusionProcess) | Where-Object { $_ -and -not $policy[$_] }) {
    if (Cek-PengecualianProsesJahat $v) {
      Tambah-Temuan 'DefExcl' 'HIGH' "Process|$v" 'Windows Defender diatur mengabaikan proses ini (malware bersembunyi dari antivirus).' @{ Type = 'Process'; Value = $v }
    }
  }
  foreach ($v in @($mp.ExclusionPath) | Where-Object { $_ -and -not $policy[$_] }) {
    if ($v -match '(?i)\\AppData\\Roaming\\Microsoft\\Update' -or $v -match $script:PersistRegex -or $v -match $script:ExclPathBadRegex) {
      Tambah-Temuan 'DefExcl' 'HIGH' "Path|$v" 'Windows Defender diatur mengabaikan folder malware ini.' @{ Type = 'Path'; Value = $v }
    } elseif (& $badRoot $v) {
      Tambah-Temuan 'DefExcl' 'HIGH' "Path|$v" "Windows Defender diatur melewati seluruh drive $v." @{ Type = 'Path'; Value = $v }
    } elseif ($lolExcl -and $v -match '(?i)^[a-z]:\\Users\\|%(APPDATA|LOCALAPPDATA|TEMP|USERPROFILE)%') {
      Tambah-Temuan 'DefExcl' 'HIGH' "Path|$v" 'Windows Defender diatur melewati folder pengguna ini bersamaan dengan cmd/powershell/wscript.' @{ Type = 'Path'; Value = $v }
    } elseif ($v -match '(?i)^[a-z]:\\Users\\|%(APPDATA|LOCALAPPDATA|TEMP|USERPROFILE)%') {
      Tambah-Temuan 'DefExcl' 'WARN' "Path|$v" 'Windows Defender melewati folder pengguna ini. Hapus pengecualian kecuali Anda yang menambahkannya.' @{ Type = 'Path'; Value = $v }
    }
  }

  $winBig = '(?i)^' + [regex]::Escape($env:windir) + '(\\(System32|SysWOW64|WinSxS))?$'
  foreach ($v in @($mp.ExclusionPath) + @($pnames) | Where-Object { $_ } | Sort-Object -Unique) {
    $dir = [Environment]::ExpandEnvironmentVariables($v).TrimEnd('\')
    if ($dir -match $driveRx -or $dir -match $winBig) { continue }
    $hits = @(if ($dir -match '[*?]') { Get-Item -Path $dir -Force -ErrorAction SilentlyContinue } elseif (Test-Path -LiteralPath $dir) { Get-Item -LiteralPath $dir -Force -ErrorAction SilentlyContinue })
    if (-not $hits) { continue }
    $files = @($(foreach ($h in $hits) {
      if ($h.PSIsContainer) { if ($h.FullName -notmatch $winBig -and $h.FullName -notmatch $driveRx) { Ambil-FilePohon $h.FullName } } else { $h }
    }) | Where-Object { $_.Extension -match '(?i)^\.(exe|dll|scr|vbs|vbe|js|jse|wsf|ps1|bat|cmd|hta|lnk|msi|sys)$' } | Select-Object -First 2001)
    $user = $dir -match '(?i)^[a-z]:\\Users\\' -or $v -match $script:ExclPathBadRegex
    $f0 = $script:Findings | Where-Object { $_.Kind -eq 'DefExcl' -and $_.Target -eq "Path|$v" } | Select-Object -First 1
    if ($files.Count -gt 2000) {
      if ($f0) { $f0.Detail += ' Berisi lebih dari 2000 file program sehingga tidak diperiksa satu per satu.' }
      continue
    }
    $sus = @()
    foreach ($f in $files) {
      $ioc = Cari-Ioc $f
      if ($ioc -and $ioc.Bad) {
        Tambah-Temuan 'File' 'HIGH' $f.FullName "Malware dikenali ($($ioc.Name)) di dalam folder yang dikecualikan dari Windows Defender."
        $sus += $f; continue
      }
      if (-not $user) { continue }
      $isScript = $f.Extension -match '(?i)^\.(vbs|vbe|js|jse|wsf|ps1|bat|cmd|hta)$'
      $isBin = $f.Extension -match '(?i)^\.(exe|dll|scr|sys)$'
      if ($isScript -or ($isBin -and (Get-AuthenticodeSignature -LiteralPath $f.FullName -ErrorAction SilentlyContinue).Status -ne 'Valid')) {
        Tambah-Temuan 'File' 'HIGH' $f.FullName 'Program tanpa tanda tangan resmi atau skrip di dalam folder yang dikecualikan dari Windows Defender.'
        $sus += $f
      }
    }
    $names = (@($sus | Select-Object -First 5 | ForEach-Object { $_.Name }) -join ', ')
    if ($sus.Count -and $user -and -not $policy[$v]) {
      $d = "Antivirus diatur mengabaikan folder yang berisi program mencurigakan: $names$(if ($sus.Count -gt 5) { ', ...' })."
      if ($f0) { $f0.Severity = 'HIGH'; $f0.Detail = $d } else { Tambah-Temuan 'DefExcl' 'HIGH' "Path|$v" $d @{ Type = 'Path'; Value = $v } }
    } elseif ($f0 -and $files.Count) {
      $f0.Detail += " Berisi $($files.Count) file program tanpa temuan berbahaya."
    }
  }

  $exNames = @(@($mp.ExclusionProcess) | Where-Object { $_ } | Sort-Object -Unique)
  if ($exNames) {
    foreach ($pr in @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)) {
      $exe = [string]$pr.ExecutablePath; if (-not $exe) { continue }
      if ($exe -match '(?i)^[a-z]:\\Program Files\\WindowsApps\\') { continue }
      $leaf = Split-Path $exe -Leaf
      $m = $exNames | Where-Object { if ($_ -match '\\') { $exe -like $_ } else { $leaf -like $_ } } | Select-Object -First 1
      if (-not $m -or (Cek-BertandaTanganMicrosoft $exe)) { continue }
      $fi = Get-Item -LiteralPath $exe -Force -ErrorAction SilentlyContinue
      $ioc = if ($fi) { Cari-Ioc $fi }
      $kitName = ((Split-Path $m -Leaf) -notmatch '[*?]' -and (Split-Path $m -Leaf) -match $script:ExclProcBadRegex) -or $leaf -match $script:ExclProcBadRegex
      $userDir = $exe -match '(?i)\\(Users|ProgramData|Temp)\\|\\systemprofile\\'
      $unsigned = (Get-AuthenticodeSignature -LiteralPath $exe -ErrorAction SilentlyContinue).Status -ne 'Valid'
      if (($ioc -and $ioc.Bad) -or ($unsigned -and ($userDir -or $kitName))) {
        $why = "Program tanpa tanda tangan resmi yang diabaikan Windows Defender berdasarkan nama ($m): $exe"
        Tambah-Temuan 'Process' 'HIGH' "$($pr.Name) (PID $($pr.ProcessId))" $why @{ Pid = $pr.ProcessId; Path = $exe }
        Tambah-Temuan 'File' 'HIGH' $exe $why
      }
    }
  }
}

function Cari-ZipUmpanDefender($pairs) {
  $want = [ordered]@{}
  foreach ($pr in $pairs) {
    foreach ($pp in (("$($pr[1])" -split ';') -replace '^\w+:_', '')) {
      if ($pp -match '(?i)\\[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}_([^\\]+\.zip)\.[0-9a-f]+\\') { $want[$Matches[1]] = $pr[0] }
      elseif ($pp -match '(?i)^([A-Z]:\\[^>]+?\.zip)->') { $want[$Matches[1]] = $pr[0] }
    }
  }
  if (-not $want.Count) { return }
  $roots = @(foreach ($u in Get-ChildItem "$env:SystemDrive\Users" -Directory -Force -ErrorAction SilentlyContinue) {
    foreach ($sub in 'Downloads', 'Desktop', 'Documents') { Join-Path $u.FullName $sub }
    Get-ChildItem -LiteralPath (Join-Path $u.FullName 'AppData\Local\Packages') -Directory -Filter '*WhatsApp*' -Force -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName }
  }) | Where-Object { Test-Path -LiteralPath $_ }
  foreach ($k in $want.Keys) {
    $hits = if ($k -match '^[A-Za-z]:\\') { @(Get-Item -LiteralPath $k -Force -ErrorAction SilentlyContinue) } else {
      @(foreach ($r in $roots) { Get-ChildItem -LiteralPath $r -Recurse -Depth 8 -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq $k } })
    }
    foreach ($h in $hits) {
      Tambah-Temuan 'File' 'HIGH' $h.FullName "Arsip ZIP pembawa file yang ditandai berbahaya oleh Windows Defender ($($want[$k]))."
    }
  }
}

function Pindai-RiwayatDefender {
  $ev = @(try { Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Windows Defender/Operational'; Id = 1116, 1117, 5001, 5007; StartTime = $script:HistorySince } -MaxEvents 500 -ErrorAction Stop } catch {})
  $det = [ordered]@{}; $rtp = @(); $defPaths = @()
  if ($env:WAZIP_TEST_DEFDET) { $tt, $tp = $env:WAZIP_TEST_DEFDET -split '\|', 2; $defPaths += ,@($tt, $tp) }
  $recs = @(foreach ($e in $ev) {
    $d = @{}
    try { foreach ($n in ([xml]$e.ToXml()).Event.EventData.Data) { $d[[string]$n.Name] = [string]$n.'#text' } } catch { continue }
    [pscustomobject]@{ Id = $e.Id; When = $e.TimeCreated.ToString('yyyy-MM-dd'); D = $d }
  })
  if ($env:WAZIP_TEST_DEFEVT) {
    foreach ($x in $env:WAZIP_TEST_DEFEVT -split "`n") {
      $tt, $tp = $x -split '\|', 2
      $recs += [pscustomobject]@{ Id = 1116; When = (Get-Date).ToString('yyyy-MM-dd'); D = @{ 'Threat Name' = $tt; 'Path' = $tp } }
    }
  }
  foreach ($r in $recs) {
    $d = $r.D; $when = $r.When
    if ($r.Id -in 1116, 1117) {
      $t = $d['Threat Name']; if (-not $t) { continue }
      if ($d['Path'] -and $d['Path'].IndexOf("$($script:QuarantineRoot)\", [StringComparison]::OrdinalIgnoreCase) -ge 0) {
        $live = @(foreach ($one in @($d['Path'] -split ';')) {
          $lp = $one.Trim() -replace '^\w+:_', ''
          if ($lp -and $lp.IndexOf("$($script:QuarantineRoot)\", [StringComparison]::OrdinalIgnoreCase) -lt 0 -and (Test-Path -LiteralPath $lp)) { "file:_$lp" }
        })
        if (-not $live.Count) { continue }
        $d['Path'] = $live -join '; '
      }
      if (-not $det.Contains($t)) { $det[$t] = @{ Count = 0; Last = $when; Path = ($d['Path'] -replace '^\w+:_', ''); LureOnly = $true } }
      $lp = @("$($d['Path'])" -split ';' | ForEach-Object { ($_.Trim() -replace '^\w+:_', '') } | Where-Object { $_ })
      if (-not $lp.Count -or @($lp | Where-Object { -not ($_ -match '(?i)\.(vhdx?|iso|img)$' -or $_ -match '(?i)\.(zip|rar|7z)->') }).Count) { $det[$t].LureOnly = $false }
      $det[$t].Count++
      $defPaths += ,@($t, $d['Path'])
    } elseif ($r.Id -eq 5001) {
      $rtp += $when
    } elseif ($r.Id -eq 5007 -and -not $d['Old Value'] -and $d['New Value'] -match '(?i)\\Exclusions\\(Paths|Processes|Extensions)\\(.+?) = ') {
      Tambah-Temuan 'Info' 'WARN' "Pengecualian Defender ditambahkan: $($Matches[2])" "Ditambahkan pada $when."
    }
  }
  foreach ($t in $det.Keys) {
    if ($det[$t].LureOnly) {
      Tambah-Temuan 'Info' 'OLD' "Windows Defender memblokir file umpan WhatsApp sebelum sempat dijalankan ($t, $($det[$t].Last))" "Dihapus otomatis: $($det[$t].Path)"
      continue
    }
    Tambah-Temuan 'Info' 'WARN' "Defender mendeteksi: $t" "Windows Defender menemukan ancaman ini $($det[$t].Count) kali, terakhir $($det[$t].Last): $($det[$t].Path)"
  }
  Cari-ZipUmpanDefender $defPaths
  if ($rtp) {
    Tambah-Temuan 'Info' 'WARN' 'Defender perlindungan real-time pernah dimatikan' "Terakhir pada $($rtp[0]) ($($rtp.Count) kali sejak $($script:HistorySince.ToString('yyyy-MM-dd')))."
  }
}

function Cek-JejakMalwareBerjalan([string]$path) {
  $leaf = Split-Path $path -Leaf
  $path -match $script:PersistRegex -or $path -match $script:StageRegex -or $leaf -match $script:ExeLureRegex -or $leaf -match $script:LureRegex -or
  $leaf -match $script:DoubleExtRegex -or $path -match '(?i)\\Common Files\\vulkaninfo' -or
  $path -match '(?i)\\5319275A\.WhatsAppDesktop_[^\\]+\\LocalState\\Sessions\\[^\\]+\\Transfers\\[^\\]+\.(exe|scr)$'
}

function Pindai-RiwayatProgramJalan {
  $pca = if ($env:WAZIP_TEST_PCA) { $env:WAZIP_TEST_PCA } else { "$env:SystemRoot\appcompat\pca\PcaAppLaunchDic.txt" }
  foreach ($line in @(Get-Content -LiteralPath $pca -ErrorAction SilentlyContinue)) {
    $path, $ts = ([string]$line).Trim() -split '\|', 2
    if (-not $path -or -not (Cek-JejakMalwareBerjalan $path)) { continue }
    $when = [datetime]::MinValue
    if (-not [datetime]::TryParse([string]$ts, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$when)) { $when = Get-Date }
    if ($when -lt $script:HistorySince) { continue }
    Tambah-Temuan 'Info' 'WARN' "Program malware pernah berjalan: $path" "Rekam jejak Windows mencatat program ini berjalan pada $($when.ToString('yyyy-MM-dd'))."
  }
  $pf = if ($env:WAZIP_TEST_PREFETCH) { $env:WAZIP_TEST_PREFETCH } else { "$env:SystemRoot\Prefetch" }
  foreach ($f in Get-ChildItem -LiteralPath $pf -Filter *.pf -File -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $script:HistorySince }) {
    $exe = $f.Name -replace '-[0-9A-F]{8}\.pf$', ''
    if ($exe -match '(?i)\.(exe|scr)$' -and (Cek-JejakMalwareBerjalan "\$exe")) {
      Tambah-Temuan 'Info' 'WARN' "Program malware pernah berjalan: $exe" "Windows Prefetch mencatat eksekusi terakhir pada $($f.LastWriteTime.ToString('yyyy-MM-dd'))."
    }
  }
}

# C:\Windows\Resources hanya berisi tema visual; file program tersembunyi atau bernama proses sistem di sana adalah salinan dropper.
function Pindai-ResourcesWindows {
  $root = Join-Path $env:SystemRoot 'Resources'
  foreach ($f in @(Get-ChildItem -LiteralPath $root -Recurse -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Extension -match '(?i)^\.(exe|dll|scr|com|pif)$' })) {
    $hidden = ($f.Attributes -band [IO.FileAttributes]::Hidden) -or ($f.Attributes -band [IO.FileAttributes]::System)
    if (-not $hidden -and $f.Name -notmatch '(?i)^(explorer|svchost|spoolsv|lsass|csrss|winlogon|services|smss|taskhost\w*|conhost|dllhost|rundll32)\.exe$') { continue }
    Tambah-Temuan 'File' 'HIGH' $f.FullName 'Program mencurigakan disembunyikan di C:\Windows\Resources (seharusnya hanya berisi tema Windows).'
    foreach ($pr in @(Get-Process -ErrorAction SilentlyContinue | Where-Object { "$($_.Path)" -ieq $f.FullName })) {
      Tambah-Temuan 'Process' 'HIGH' "$($pr.ProcessName) (PID $($pr.Id))" "Program berjalan dari C:\Windows\Resources: $($f.FullName)" @{ Pid = $pr.Id; Path = $pr.Path }
    }
  }
}

function Pindai-Persistensi {
  $runKeys = @('HKLM:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
               'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce')
  foreach ($hive in Ambil-HivePengguna) {
    $runKeys += "$hive\Software\Microsoft\Windows\CurrentVersion\Run", "$hive\Software\Microsoft\Windows\CurrentVersion\RunOnce"
  }
  foreach ($k in $runKeys) {
    if (-not (Test-Path -LiteralPath $k)) { continue }
    $item = Get-Item -LiteralPath $k
    foreach ($n in $item.GetValueNames()) {
      $v = [string]$item.GetValue($n)
      if ($n -match '^OverlordAgent(-[0-9a-f]{8})?$' -or ($n -match '^WindowsUpdate_\w{4}$' -and $v -notmatch '(?i)\\Windows\\(System32|SysWOW64)\\')) {
        Tambah-Temuan 'RegValue' 'HIGH' "$k|$n" "Auto-start trojan Overlord / TankRAT: $v"; continue
      }
      if ($v -match $script:PersistRegex) { Tambah-Temuan 'RegValue' 'HIGH' "$k|$n" "Auto-start mencurigakan: $v"; continue }
      foreach ($target in @(Ambil-SemuaPathPerintah $v)) {
        if (-not (Test-Path -LiteralPath $target -PathType Leaf)) { continue }
        $a = (Get-Item -LiteralPath $target -Force -ErrorAction SilentlyContinue).Attributes
        if (($a -band [IO.FileAttributes]::Hidden) -and ($a -band [IO.FileAttributes]::System)) {
          Tambah-Temuan 'RegValue' 'HIGH' "$k|$n" "Auto-start mengarah ke file Hidden+System: $target"
          $hsDetail = "Program beratribut Hidden+System yang dijalankan oleh entri auto-start $n."
          Tambah-Temuan 'File' 'HIGH' $target $hsDetail
          foreach ($pf in @($script:Findings | Where-Object { $_.Kind -eq 'File' -and "$($_.Target)" -ieq $target -and $_.Severity -ne 'HIGH' })) {
            $pf.Severity = 'HIGH'; $pf.Detail = $hsDetail
          }
          foreach ($pr in @(Get-Process -ErrorAction SilentlyContinue | Where-Object { "$($_.Path)" -ieq $target })) {
            Tambah-Temuan 'Process' 'HIGH' "$($pr.ProcessName) (PID $($pr.Id))" "Program berjalan dari file Hidden+System $target (auto-start $n)" @{ Pid = $pr.Id; Path = $pr.Path }
          }
          break
        }
      }
    }
  }

  foreach ($t in Ambil-DaftarTask) {
    $txt = $t.Txt
    if ($t.TaskName -ieq 'WindowsUpdateSync' -and $t.TaskPath -eq '\' -and $txt -match '(?i)\\AppData\\Local\\|%LOCALAPPDATA%') {
      Tambah-Temuan 'Task' 'HIGH' "$($t.TaskPath)$($t.TaskName)" "Scheduled task Windows Update palsu yang menjalankan malware dari AppData\Local: $txt" @{ Path = $t.TaskPath; Name = $t.TaskName }
    }
    if ($txt -notmatch $script:PersistRegex -and $txt -notmatch '(?i)ManageEngine|IP-guard' -and $txt -match '(?i)\b(rundll32|regsvr32)(\.exe)?\b') {
      $dlls = @(Ambil-SemuaPathPerintah $txt | Where-Object { $_ -match '(?i)\.(dll|ocx|cpl|dat|tmp)$' -and $_ -match '(?i)\\(AppData|Temp|ProgramData|Users\\Public)\\' })
      $bad = @($dlls | Where-Object { -not (Test-Path -LiteralPath $_ -PathType Leaf) -or -not (Cek-BertandaTanganMicrosoft $_) })
      if ($bad.Count) {
        Tambah-Temuan 'Task' 'HIGH' "$($t.TaskPath)$($t.TaskName)" "Scheduled task memuat DLL dari folder pengguna/data via rundll32/regsvr32: $txt" @{ Path = $t.TaskPath; Name = $t.TaskName }
      }
    }
    if ($t.TaskName -match '^ovd_[0-9a-f]{8}$' -and $txt -notmatch $script:PersistRegex) {
      Tambah-Temuan 'Task' 'HIGH' "$($t.TaskPath)$($t.TaskName)" "Scheduled task Overlord RAT: $txt" @{ Path = $t.TaskPath; Name = $t.TaskName }
    }
    if ($txt -match $script:PersistRegex) {
      Tambah-Temuan 'Task' 'HIGH' "$($t.TaskPath)$($t.TaskName)" "Scheduled task malware: $txt" @{ Path = $t.TaskPath; Name = $t.TaskName }
    }
    if ($txt -notmatch $script:PersistRegex -and (($t.TaskPath -match '(?i)\\Microsoft\\Windows\\AppID\\$' -and $t.TaskName -match '^MicrosoftEdgeUpdateTaskUA') -or $t.TaskName -match '^(WindowsPowerShell\.WbemScripting\.WindowsData|RuntimeOptimizeService)$')) {
      Tambah-Temuan 'Task' 'HIGH' "$($t.TaskPath)$($t.TaskName)" "Scheduled task sistem palsu (Silver Fox): $txt" @{ Path = $t.TaskPath; Name = $t.TaskName }
    }
    if ($txt -notmatch $script:PersistRegex -and ($t.TaskName -match '^USOPrivate( Kit)?$' -or $txt -match '(?i)\\Common Files\\vulkaninfo')) {
      Tambah-Temuan 'Task' 'HIGH' "$($t.TaskPath)$($t.TaskName)" "Scheduled task pembaruan palsu (VulcanRAT): $txt" @{ Path = $t.TaskPath; Name = $t.TaskName }
    }
  }

  foreach ($c in @(Get-CimInstance -Namespace root\subscription -ClassName CommandLineEventConsumer -ErrorAction SilentlyContinue)) {
    $cmd = "$($c.ExecutablePath) $($c.CommandLineTemplate)"
    if ($c.Name -match '^ovd_c[0-9a-f]{8}$' -or $cmd -match $script:PersistRegex) {
      Tambah-Temuan 'Wmi' 'HIGH' "WMI consumer $($c.Name)" "Menjalankan malware lewat WMI (Overlord RAT): $cmd" @{ Name = $c.Name }
    }
  }

  $oem = Join-Path $env:SystemDrive 'Recovery\OEM'
  $hook = @(Get-ChildItem -LiteralPath $oem -Filter *.bat -File -Force -ErrorAction SilentlyContinue | Where-Object {
    $b = Get-Content -Raw -LiteralPath $_.FullName -ErrorAction SilentlyContinue; $b -match '(?i)reg load HKLM\\' -and $b -match '(?i)RecoveryEnvironment'
  })
  if ($hook -or (Test-Path -LiteralPath (Join-Path $oem 'XRSBackupData'))) {
    Tambah-Temuan 'WinRE' 'HIGH' $oem 'Kait persistensi Overlord RAT di folder pemulihan (memasang ulang RAT saat Reset this PC).' @{ Bats = @($hook | ForEach-Object { $_.Name }) }
  }

  if (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Win') {
    Tambah-Temuan 'RegKey' 'HIGH' 'HKLM:\SOFTWARE\Microsoft\Win' 'Kunci registry sisa dropper VBS WhatsApp.'
  }
  foreach ($v in 'vulkaninfo-64.exe', 'vulkan-1.bin', 'vulkan-1.dll') {
    $p = Join-Path $env:CommonProgramFiles $v
    if (Test-Path -LiteralPath $p) { Tambah-Temuan 'File' 'HIGH' $p 'File sideloading VulcanRAT di Common Files.' }
  }
  if ((Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\wuauserv' -ErrorAction SilentlyContinue).Start -eq 4) {
    Tambah-Temuan 'Info' 'WARN' 'Windows Update dimatikan' 'Silver Fox sering mematikan Windows Update. Aktifkan kembali kecuali memang Anda yang mematikannya.'
    $script:WuOff = $true
  }

  Pindai-AntivirusMati

  foreach ($hive in Ambil-HivePengguna) {
    $logon = [string](Get-ItemProperty -LiteralPath "$hive\Environment" -ErrorAction SilentlyContinue).UserInitMprLogonScript
    if ($logon) {
      $userDir = $logon -match '(?i)\\Users\\Public\\|\\ProgramData\\|\\Temp\\|\\AppData\\'
      $sev = if ($logon -match $script:PersistRegex -or $userDir) { 'HIGH' } else { 'WARN' }
      Tambah-Temuan 'RegValue' $sev "$hive\Environment|UserInitMprLogonScript" "Skrip logon berjalan setiap kali masuk Windows: $logon"
      $lf = Ambil-FileImage $logon
      if ($lf -and $lf.StartsWith($env:SystemRoot, [StringComparison]::OrdinalIgnoreCase)) {
        $lf = @([regex]::Matches($logon, '(?i)[A-Z]:\\[^"*?<>|]+?\.(exe|bat|cmd|vbs|vbe|js|ps1|dll)\b') | ForEach-Object { $_.Value } |
          Where-Object { -not $_.StartsWith($env:SystemRoot, [StringComparison]::OrdinalIgnoreCase) } | Select-Object -First 1)[0]
      }
      if ($userDir -and $lf -and (Test-Path -LiteralPath $lf -PathType Leaf)) {
        Tambah-Temuan 'File' 'HIGH' $lf 'File skrip logon otomatis di folder pengguna/data.'
        $script:LogonScripts += ,@($lf, @(Get-Content -LiteralPath $lf -TotalCount 20 -ErrorAction SilentlyContinue))
      }
    }
    if (Test-Path -LiteralPath "$hive\Software\CarEmu") { Tambah-Temuan 'RegKey' 'HIGH' "$hive\Software\CarEmu" 'Pengaturan backdoor ABCDoor (Silver Fox).' }
    foreach ($c in Get-ChildItem -LiteralPath "$hive\Software\Classes\CLSID" -ErrorAction SilentlyContinue) {
      $cmd = Get-Item -LiteralPath "$($c.PSPath)\Shell\Manage\command" -ErrorAction SilentlyContinue
      if (-not $cmd) { continue }
      $v = [string]$cmd.GetValue('')
      if ($v -match $script:PersistRegex -or $v -match '(?i)\\(ProgramData|Users|AppData|Temp)\\') {
        Tambah-Temuan 'RegKey' 'HIGH' ($c.PSPath -replace '^Microsoft\.PowerShell\.Core\\Registry::', 'Registry::') "Bypass UAC tersembunyi menjalankan: $v"
      }
    }
  }

  $fixed = [ordered]@{
    "$env:ProgramData\MicroPoint" = 'Folder instalasi ValleyRAT.'
    "$env:ProgramData\WindowsData" = 'Folder kerja Silver Fox.'
    "$env:ProgramFiles\QNWallpaper" = 'Program wallpaper palsu pembawa ValleyRAT.'
    "$env:SystemRoot\System32\CRClient.dll" = 'CRClient.dll palsu di System32 (ValleyRAT).'
    "$env:SystemDrive\XiaoH.sys" = 'Driver pemati antivirus Silver Fox.'
    "$env:SystemRoot\Temp\ranchserv.jpg" = 'Payload Silver Fox yang menyamar sebagai gambar.'
    "$env:SystemDrive\Users\Public\Download\bb.jpg" = 'Payload ValleyRAT yang menyamar sebagai gambar.'
    "$env:SystemDrive\WhatsAppBackup\WhatsAppData.zip" = 'Arsip pencurian data sesi WhatsApp.'
  }
  foreach ($p in $fixed.Keys) { if (Test-Path -LiteralPath $p) { Tambah-Temuan 'File' 'HIGH' $p $fixed[$p] } }

  foreach ($d in Get-ChildItem -LiteralPath $env:ProgramData -Directory -Force -ErrorAction SilentlyContinue) {
    if ($d.FullName -eq "$env:ProgramData\MicroPoint") { continue }
    $marks = @('WinCombo.exe', 'Security_Module.dat', 'EraseCode.dat', 'magic_xe_core.dll' | Where-Object { Test-Path -LiteralPath (Join-Path $d.FullName $_) })
    if ($marks.Count) { Tambah-Temuan 'File' 'HIGH' $d.FullName "Folder instalasi ValleyRAT (rantai MicroPoint): $($marks -join ', ')." }
  }

  foreach ($u in Get-ChildItem "$env:SystemDrive\Users" -Directory -ErrorAction SilentlyContinue) {
    $ac = Join-Path $u.FullName 'AppData\Local\appclient'
    if ((Test-Path -LiteralPath "$ac\python\pythonw.exe") -or (Test-Path -LiteralPath "$ac\update.bat")) {
      Tambah-Temuan 'File' 'HIGH' $ac 'Folder backdoor ABCDoor berbasis Python (Silver Fox).'
    }
    $el = Join-Path $u.FullName 'AppData\Local\applogs\exception_logs.zip'
    if (Test-Path -LiteralPath $el) { Tambah-Temuan 'File' 'HIGH' $el 'Log error backdoor ABCDoor.' }
    $wh = Join-Path $u.FullName 'AppData\Local\Toolkit\winhttp.dll'
    if (Test-Path -LiteralPath $wh) { Tambah-Temuan 'File' 'HIGH' $wh 'winhttp.dll palsu (ValleyRAT).' }
    $cache = Join-Path $u.FullName 'AppData\Local\Microsoft\Windows\Caches'
    foreach ($kit in @(Get-ChildItem -LiteralPath $cache -Recurse -Depth 1 -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '(?i)^(UEMSAgent\.msi|DCAgentServerInfo\.json)$' })) {
      $tgt = if ($kit.DirectoryName -ieq $cache) { $kit.FullName } else { $kit.DirectoryName }
      $srv = ''
      $js = Join-Path $kit.DirectoryName 'DCAgentServerInfo.json'
      try { $ip = [string](Get-Content -Raw -LiteralPath $js -ErrorAction Stop | ConvertFrom-Json).ServerInfoProps.SERVERIPADDRESS; if ($ip) { $srv = " Server: $ip." } } catch {}
      Tambah-Temuan 'File' 'HIGH' $tgt "Paket pemasang ManageEngine tersembunyi di folder Windows Caches.$srv"
    }
    $wl = Join-Path $u.FullName 'AppData\Local\Temp\whatsapp_backup.lock'
    if (Test-Path -LiteralPath $wl) { Tambah-Temuan 'File' 'HIGH' $wl 'File penanda pencurian data WhatsApp.' }
  }

  foreach ($d in @(Get-ChildItem -LiteralPath "$env:SystemDrive\Users\Public\Libraries" -Directory -Force -ErrorAction SilentlyContinue) +
                 @(Get-ChildItem -LiteralPath $env:ProgramData -Directory -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -match $script:SymNameRegex }) +
                 @(Get-ChildItem -LiteralPath "$env:SystemDrive\Users\Public" -Directory -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -match $script:PubSymRegex })) {
    Tambah-UnitSembunyi $d.FullName ''
  }

  Pindai-PengecualianDefender
  Pindai-RiwayatDefender
  Pindai-RiwayatProgramJalan
  Pindai-ResourcesWindows

  $startups = @("$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp")
  $startups += Get-ChildItem "$env:SystemDrive\Users" -Directory -ErrorAction SilentlyContinue |
    ForEach-Object { Join-Path $_.FullName 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup' }
  foreach ($s in $startups) {
    Get-ChildItem -LiteralPath $s -File -ErrorAction SilentlyContinue | ForEach-Object {
      $body = ''
      if ($_.Extension -match '\.(bat|cmd|vbs|js|ps1|lnk)$') { $body = [IO.File]::ReadAllText($_.FullName) -replace "`0", '' }
      if ("$($_.Name) $body" -match $script:PersistRegex) { Tambah-Temuan 'File' 'HIGH' $_.FullName 'File di folder Startup yang mengarah ke malware.' }
      elseif ($body -match '(?i)for\s+%{1,2}\w+\s+in' -and $body -match '[A-Za-z0-9+/]{40,}') {
        Tambah-Temuan 'File' 'HIGH' $_.FullName 'Skrip Startup penyembunyi perintah PowerShell terenkode (worm SORVEPOTEL).'
      }
    }
  }
}

# Memeriksa daftar nama file di dalam ZIP tanpa mengekstraknya ke disk.
function Periksa-RisikoArsip([IO.FileInfo]$f) {
  if ($f.Extension -ine '.zip') { return @{ Listed = $false } }
  try {
    Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction Stop
    $z = [IO.Compression.ZipFile]::OpenRead($f.FullName)
    try { $names = @($z.Entries | ForEach-Object { $_.FullName } | Where-Object { $_ -notmatch '/$' }) } finally { $z.Dispose() }
    @{ Listed = $true; Entries = $names; Risky = @($names | Where-Object { $_ -match $script:ArchRiskRegex }); Count = $names.Count }
  } catch { @{ Listed = $false } }
}

# Memeriksa arsip ZIP di folder unduhan/dokumen meskipun penanda Zone.Identifier WhatsApp sudah hilang.
function Periksa-ZipTanpaTandaWa([hashtable]$ar) {
  if (-not $ar.Listed -or -not $ar.Count) { return $null }
  $vbsTanpaJs = $script:VbsLureRegex -replace '\|js\|', '|'
  foreach ($entri in $ar.Entries) {
    $nama = Split-Path ($entri -replace '/', '\') -Leaf
    if ($nama -match $script:DoubleExtRegex -or $nama -match $script:LureRegex -or $nama -match $script:ExeLureRegex -or $nama -match $vbsTanpaJs) {
      return @{ Severity = 'HIGH'; Reason = "Arsip ZIP berisi file umpan berbahaya ($nama) meskipun tanpa penanda unduhan WhatsApp." }
    }
  }
  if ($ar.Count -le 3) {
    $vhd = @($ar.Entries | Where-Object { $_ -match '(?i)\.vhdx?$' })
    if ($vhd.Count) {
      return @{ Severity = 'HIGH'; Reason = "Arsip ZIP pembungkus disk virtual ($(Split-Path ($vhd[0] -replace '/', '\') -Leaf)) di folder pengguna." }
    }
    $iso = @($ar.Entries | Where-Object { $_ -match '(?i)\.(iso|img)$' })
    if ($iso.Count) {
      return @{ Severity = 'WARN'; Reason = "Arsip ZIP berisi image disk ($(Split-Path ($iso[0] -replace '/', '\') -Leaf)). Kampanye malware WhatsApp sering mengirim .iso di dalam .zip; jangan dibuka kecuali Anda mengenali sumbernya." }
    }
  }
  $null
}

function Pindai-File {
  $roots = @(Get-ChildItem -LiteralPath $env:ProgramData -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne 'docker' } | ForEach-Object { $_.FullName })
  $roots += "$env:ProgramData\docker\config", "$env:SystemDrive\Users\Public", "$env:SystemRoot\Temp", "$env:SystemRoot\Tasks"
  foreach ($u in Get-ChildItem "$env:SystemDrive\Users" -Directory -ErrorAction SilentlyContinue) {
    $roots += 'Downloads', 'Desktop', 'Documents', 'AppData\Roaming', 'AppData\Local\Temp', 'AppData\Local\Packages', 'AppData\Local\Toolkit',
              'AppData\Local\Microsoft\Windows\Explorer', 'AppData\Local\Overlord' |
      ForEach-Object { Join-Path $u.FullName $_ }
    $roots += @(Get-ChildItem -LiteralPath (Join-Path $u.FullName 'AppData\Local') -Directory -Force -ErrorAction SilentlyContinue |
      Where-Object { $_.Name -cmatch '^[0-9A-F]{16}$' -or $_.Name -match '(?i)^\{[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}$' } | ForEach-Object { $_.FullName })
  }
  $exts = '\.(zip|rar|7z|vhd|vhdx|img|iso|dll|exe|scr|com|pif|bat|cmd|hta|dat|cnf|sys|tar|vbs|vbe|js|jse|wsf|lnk|msi|mst|key)$|^DCAgentServerInfo\.json$|^UX64$'
  $wsh = New-Object -ComObject WScript.Shell
  $live = @($roots | Where-Object { Test-Path -LiteralPath $_ }); $ri = 0
  foreach ($r in $live) {
    Atur-Progres ($ri / [Math]::Max(1, $live.Count)) ($r -replace '^[A-Za-z]:\\Users\\[^\\]+\\', '' -replace '^[A-Za-z]:\\', '')
    $ri++
    Ambil-FilePohon $r | Where-Object { $_.Name -match $exts } | ForEach-Object {
      $f = $_
      $ioc = Cari-Ioc $f
      if ($ioc -and $ioc.Bad) { Tambah-Temuan 'File' 'HIGH' $f.FullName "Malware dikenali: $($ioc.Name)"; return }
      if ($ioc -and -not $ioc.Bad -and $f.FullName -notmatch [regex]::Escape($ioc.Vendor)) {
        Tambah-Temuan 'File' 'HIGH' $f.FullName "Program resmi disalahgunakan malware di luar folder aslinya: $($ioc.Name)"; return
      }
      if ($f.Extension -ieq '.lnk') {
        $l = try { $wsh.CreateShortcut($f.FullName) } catch { $null }
        if ($l -and $l.TargetPath -match '(?i)\\(cmd|powershell|pwsh|mshta|wscript|cscript)\.exe$' -and
            $l.Arguments -match '(?i)(-e(nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{20,}|for\s+%{1,2}\w+\s+in|DownloadString|\bIEX\b|https?://(?!(localhost|127\.0\.0\.1)[:/]))') {
          Tambah-Temuan 'File' 'HIGH' $f.FullName "Shortcut berkedok dokumen yang menjalankan perintah tersembunyi (SORVEPOTEL): $(Split-Path $l.TargetPath -Leaf) $($l.Arguments.Substring(0, [Math]::Min(80, $l.Arguments.Length)))"
        } elseif ($f.Name -match $script:DoubleExtRegex) {
          Tambah-Temuan 'File' 'HIGH' $f.FullName 'Shortcut berekstensi ganda yang menyamar sebagai dokumen.'
        } elseif ($f.Name -match $script:LureRegex) {
          Tambah-Temuan 'File' 'HIGH' $f.FullName 'Nama file umpan WhatsApp.'
        } elseif (Cek-AsalWhatsApp $f) {
          Tambah-Temuan 'File' 'HIGH' $f.FullName 'File shortcut (.lnk) diunduh dari WhatsApp Web. Dokumen asli tidak pernah berformat shortcut.'
        }
        return
      }
      if ($f.Name -match $script:DoubleExtRegex) {
        Tambah-Temuan 'File' 'HIGH' $f.FullName 'File berekstensi ganda atau penyamaran dokumen (seperti pdf.iso atau .pdf.exe).'; return
      }
      if ($f.Name -match $script:LureRegex) { Tambah-Temuan 'File' 'HIGH' $f.FullName 'Nama file umpan malware WhatsApp.'; return }
      if ($f.DirectoryName -match '(?i)\\AppData\\Local\\Toolkit$' -and $f.Name -match '(?i)^(unityplayer\.dll|UX64)$' -and
          (Test-Path -LiteralPath (Join-Path $f.DirectoryName 'Toolkit.exe')) -and (Test-Path -LiteralPath (Join-Path $f.DirectoryName 'unityplayer.dll'))) {
        Tambah-Temuan 'File' 'HIGH' $f.FullName 'Payload unityplayer.dll / UX64 palsu untuk DLL sideloading Toolkit.exe.'; return
      }
      if ($f.FullName -match $script:OverlordRegex) {
        Tambah-Temuan 'File' 'HIGH' $f.FullName 'File trojan Overlord / TankRAT.'; return
      }
      if ($f.Name -match '(?i)^(tedutil|badata_x64)\.dll$' -and $f.DirectoryName -notmatch '(?i)\\(Program Files( \(x86\))?|Windows)(\\|$)') {
        Tambah-Temuan 'File' 'HIGH' $f.FullName 'DLL palsu tedutil.dll / badata_x64.dll untuk sideloading TankRAT.'; return
      }
      if ($f.Name -ieq 'event.dll' -and $f.FullName -match '(?i)^[a-z]:\\Users\\' -and
          (Get-ChildItem -LiteralPath $f.DirectoryName -Filter *.exe -File -ErrorAction SilentlyContinue) -and
          (Get-AuthenticodeSignature -LiteralPath $f.FullName -ErrorAction SilentlyContinue).Status -ne 'Valid') {
        Tambah-Temuan 'File' 'HIGH' $f.FullName 'event.dll tanpa tanda tangan resmi di samping program dalam folder pengguna (Overlord DonutLoader).'; return
      }
      if ($f.Extension -match '(?i)^\.(exe|dll)$' -and $f.Directory.Name -cmatch '^[0-9A-F]{16}$' -and $f.Directory.Parent.FullName -match '(?i)\\AppData\\Local$') {
        Tambah-Temuan 'File' 'HIGH' $f.FullName 'Pasangan program sideloading di folder AppData\Local bernama 16 karakter heksadesimal.'; return
      }
      if ($f.FullName -match '(?i)\\AppData\\Roaming\\Microsoft\\Windows\\System\\[^\\]+\.(exe|dll)$') {
        Tambah-Temuan 'File' 'HIGH' $f.FullName 'Malware di dalam folder palsu AppData\Roaming\Microsoft\Windows\System.'; return
      }
      if ($f.FullName -match $script:StageRegex -or $f.Name -ieq 'active_desktop_render_x64.dll' -or $f.Name -ieq 'desk_compositor_x64.dll') {
        Tambah-Temuan 'File' 'HIGH' $f.FullName 'DLL loader Silver Fox.'; return
      }
      if ($f.Name -match '(?i)\.(iso|img)$') {
        if (Cek-AsalWhatsApp $f) { Tambah-Temuan 'File' 'HIGH' $f.FullName 'Image disk (.iso/.img) diunduh dari WhatsApp.'; return }
        if ($f.FullName -match $script:TempZipRegex) { Tambah-Temuan 'File' 'HIGH' $f.FullName 'Image disk (.iso/.img) dibuka langsung dari dalam file ZIP/arsip.'; return }
        # Installer OS/game resmi umumnya ratusan MB hingga GB; umpan malware .iso di folder unduhan berukuran kecil.
        if ($f.Length -le 250MB -and $f.FullName -match '(?i)^[a-z]:\\Users\\[^\\]+\\(Downloads|Desktop|Documents)\\') {
          Tambah-Temuan 'File' 'WARN' $f.FullName 'File image disk (.iso/.img) berukuran kecil di folder pengguna. Hapus kecuali Anda mengunduhnya dari situs resmi.'; return
        }
      }
      if ($f.Name -match '(?i)\.vhdx?$' -and $f.Name -ine 'ext4.vhdx' -and
          $f.FullName -match '(?i)^[a-z]:\\Users\\' -and
          $f.FullName -notmatch '(?i)\\AppData\\Local\\(Docker\\|Packages\\(?!5319275A\.WhatsAppDesktop))') {
        if (Cek-AsalWhatsApp $f) { Tambah-Temuan 'File' 'HIGH' $f.FullName 'Disk virtual (VHD) diunduh dari WhatsApp Web.'; return }
        if ($f.FullName -match $script:TempZipRegex) { Tambah-Temuan 'File' 'HIGH' $f.FullName 'Disk virtual (VHD) dibuka langsung dari dalam arsip ZIP.'; return }
        Tambah-Temuan 'File' 'WARN' $f.FullName 'Disk virtual (VHD) di folder pengguna. Hapus kecuali memang Anda yang membuatnya.'; return
      }
      if ($f.Name -ieq 'dbghelp.dll' -and $f.FullName -match '(?i)^[a-z]:\\Users\\' -and
          (Get-ChildItem -LiteralPath $f.DirectoryName -Filter *.exe -File -ErrorAction SilentlyContinue) -and
          (Get-AuthenticodeSignature -LiteralPath $f.FullName -ErrorAction SilentlyContinue).Status -ne 'Valid') {
        Tambah-Temuan 'File' 'HIGH' $f.FullName 'dbghelp.dll tanpa tanda tangan resmi di samping program dalam folder pengguna.'; return
      }
      if ($f.Name -ieq 'libexpat.dll' -and $f.DirectoryName -notmatch '\\Program Files( \(x86\))?\\' -and
          (Test-Path -LiteralPath (Join-Path $f.DirectoryName 'Thunder.exe'))) {
        Tambah-Temuan 'File' 'HIGH' $f.FullName 'libexpat.dll palsu di samping Thunder.exe (Silver Fox).'; return
      }
      if ($f.Name -ieq 'chromedriver.exe' -and $f.FullName -match '(?i)\\AppData\\Local\\Temp\\') {
        $sev = if (Get-ChildItem -LiteralPath $f.DirectoryName -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '(?i)^(WebDriver\.dll|wppconnect(-wa)?\.js)$' }) { 'HIGH' } else { 'WARN' }
        Tambah-Temuan 'File' $sev $f.FullName 'chromedriver di folder Temp (sering dipakai worm WhatsApp untuk membajak browser).'; return
      }
      if ($f.Name -match '(?i)^wppconnect(-wa)?\.js$') { Tambah-Temuan 'File' 'HIGH' $f.FullName 'Skrip otomatisasi pengiriman spam WhatsApp milik worm.'; return }
      if ($f.Name -match $script:ExeLureRegex) { Tambah-Temuan 'File' 'HIGH' $f.FullName 'Program eksekusi (.exe) yang menyamar sebagai dokumen (Silver Fox).'; return }
      if ($f.Extension -match '(?i)^\.(vbs|vbe|wsf)$' -and $f.FullName -match '(?i)\\5319275A\.WhatsAppDesktop_[^\\]+\\LocalState\\Sessions\\[^\\]+\\Transfers\\') {
        Tambah-Temuan 'File' 'HIGH' $f.FullName 'File skrip diterima lewat aplikasi WhatsApp Desktop.'; return
      }
      if ($f.FullName -match '(?i)(\\Users\\Public\\Documents\\[^\\]+|\\Windows\\Tasks)\\' -and $f.Name -match '(?i)(\.(vbs|vbe)|^UEMSAgent\.(msi|mst)|^DCAgentServerInfo\.json)$') {
        Tambah-Temuan 'File' 'HIGH' $f.FullName 'Skrip tersembunyi atau paket pemasang ManageEngine dari kampanye VBS WhatsApp.'; return
      }
      if ($f.FullName -match '(?i)\\Users\\Public\\Libraries\\' -and $f.Name -match '(?i)^(webview2_integration\.exe|encrashrep\.dll)$') {
        Tambah-Temuan 'File' 'HIGH' $f.FullName 'Loader ValleyRAT tersembunyi di Public\Libraries.'; return
      }
      if ($f.Extension -match '(?i)^\.(exe|dll|scr)$' -and ($f.FullName -match '(?i)\\Users\\Public\\Libraries\\' -or $f.Directory.Name -match '[{}()\[\]@#!%&+=~,][^\\]*[{}()\[\]@#!%&+=~,][^\\]*[{}()\[\]@#!%&+=~,][^\\]*[{}()\[\]@#!%&+=~,]')) {
        Tambah-Temuan 'File' 'HIGH' $f.FullName 'Program tersembunyi di Public\Libraries atau di folder bernama simbol.'; return
      }
      if ($f.Name -ieq 'ExceptCatch.dll') { Tambah-Temuan 'File' 'HIGH' $f.FullName 'DLL loader Silver Fox (ExceptCatch.dll).'; return }
      if ($f.Name -ieq 'CoreShield.msi' -and $f.FullName -match '(?i)^[a-z]:\\Users\\') { Tambah-Temuan 'File' 'HIGH' $f.FullName 'Pemasang Ping32 dari kampanye VBS WhatsApp.'; return }
      if ($f.Name -match '^\d{1,3}(\.\d{1,3}){3}ClientSetup\.exe$') { Tambah-Temuan 'File' 'HIGH' $f.FullName 'Pemasang remote SyncFuture bernama alamat IP server peretas.'; return }
      if ($f.FullName -match '(?i)\\msvc-rt14\\bin\\hostfxr\.exe$') { Tambah-Temuan 'File' 'HIGH' $f.FullName 'Loader TCLBANKER.'; return }
      if ($f.Name -match '(?i)^(rwdriver|kabuto|XiaoH)\.sys$') { Tambah-Temuan 'File' 'HIGH' $f.FullName 'Driver pemati antivirus Silver Fox.'; return }
      if ($f.FullName -match '(?i)\\Users\\Public\\Documents\\' -and $f.Name -match '(?i)^((funzip|men|KANG|kail|NtHandleCallback)\.exe|(edr|me)\.key)$') {
        Tambah-Temuan 'File' 'HIGH' $f.FullName 'Alat bantu Silver Fox di Public\Documents.'; return
      }
      if ($f.FullName -match '(?i)\\ProgramData\\EDS\d{4}\\') { Tambah-Temuan 'File' 'HIGH' $f.FullName 'Folder kerja tersembunyi dropper VBS WhatsApp.'; return }
      if (($f.Extension -ieq '.dll' -or $f.Name -ieq 'sc.exe') -and $f.Length -gt 150KB -and $f.Length -lt 1MB -and $f.FullName -match '(?i)\\(ProgramData|Users\\Public)\\' -and [string]$f.VersionInfo.OriginalFilename -match '(?i)^(curl|bitsadmin)\.exe') {
        Tambah-Temuan 'File' 'HIGH' $f.FullName 'Program curl/bitsadmin yang diganti namanya menyerupai DLL sistem untuk mengunduh malware.'; return
      }
      if (Cek-SkripUmpan $f) { Tambah-Temuan 'File' 'HIGH' $f.FullName 'Skrip berbahaya yang menyamar sebagai dokumen keuangan/pajak.'; return }
      if ($f.Name -match '^KV[0-9A-F]{8}\.sys$' -and $f.FullName -match '(?i)\\Temp\\') {
        Tambah-Temuan 'File' 'HIGH' $f.FullName 'Driver pemati antivirus di folder Temp.'; return
      }
      if ($f.Extension -ieq '.sys' -and ($lol = Cari-LolDriver $f.FullName)) {
        $sev = if ($lol.kind -eq 'malicious') { 'HIGH' } else { 'WARN' }
        if ($sev -eq 'WARN' -and $f.FullName -match '(?i)\\Temp\\' -and -not (Cek-NamaDriverSama $f.Name ([string]$lol.name)) -and (Ambil-IntiNamaDriver ([string]$lol.name)).Length -ge 3 -and -not (Cek-DriverAlatResmi $f.FullName '')) {
          Tambah-Temuan 'File' 'HIGH' $f.FullName "Driver rentan ($($lol.name), LOLDrivers) dengan nama samaran di folder Temp."; return
        }
        if ($sev -eq 'WARN' -and $f.DirectoryName -match '(?i)\\AppData\\Roaming\\Microsoft$') {
          Tambah-Temuan 'File' 'HIGH' $f.FullName "Driver rentan ($($lol.name), LOLDrivers) disembunyikan di AppData\Roaming\Microsoft."; return
        }
        Tambah-Temuan 'File' $sev $f.FullName "Driver tercatat di LOLDrivers ($($lol.kind)): $($lol.name)."; return
      }
      if ($f.Name -match '(?i)^(eneio64|plcc3a)\.dat$') { Tambah-Temuan 'File' 'HIGH' $f.FullName 'Payload terenkripsi malware ZIP WhatsApp.'; return }
      if ($f.Name -match '^dd_vcredist_x86_.*_vcRuntimeMinimum_x86\.exe$') { Tambah-Temuan 'File' 'HIGH' $f.FullName 'Pemasang Visual C++ palsu (tahap lanjutan Winos 4.0).'; return }
      if ($f.Name -ieq 'rime.dll' -and $f.DirectoryName -notmatch '\\Program Files( \(x86\))?\\') {
        $sev = if (Get-ChildItem -LiteralPath $f.DirectoryName -Filter *.exe -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^(KafanInputService|H\d{8,})\.exe$' }) { 'HIGH' } else { 'WARN' }
        Tambah-Temuan 'File' $sev $f.FullName 'rime.dll di luar Program Files (indikasi DLL sideloading).'
      }
      if ($f.Name -ieq 'libvlc.dll' -and $f.DirectoryName -notmatch '\\Program Files( \(x86\))?\\' -and
          $f.DirectoryName -notmatch '(?i)\\Tencent\\(xwechat|WeChat)[^\\]*\\XPlugin\\' -and
          -not (Test-Path -LiteralPath (Join-Path $f.DirectoryName 'vlc.exe')) -and
          @(Get-ChildItem -LiteralPath $f.DirectoryName -Filter *.exe -File -Force -ErrorAction SilentlyContinue).Count) {
        Tambah-Temuan 'File' 'HIGH' $f.FullName 'libvlc.dll mendampingi program samaran selain vlc.exe (DLL sideloading).'; return
      }
      if ($f.Name -ieq 'arphaDump.dll' -and $f.DirectoryName -notmatch '\\Program Files( \(x86\))?\\') {
        Tambah-Temuan 'File' 'HIGH' $f.FullName 'ARPHADUMP.DLL di luar Program Files (pemasang agen ManageEngine peretas).'; return
      }
      if ($f.Name -ieq 'msvbvm60.dll') {
        $sev = if ($f.FullName -match '(?i)\\AppData\\Local\\Toolkit\\' -or ($f.Attributes -band [IO.FileAttributes]::Hidden)) { 'HIGH' } else { 'WARN' }
        Tambah-Temuan 'File' $sev $f.FullName 'msvbvm60.dll di luar folder Windows (backdoor sideload UltraViewer).'; return
      }
      if ($f.Name -ieq 'libcef.dll' -and (($f.Attributes -band [IO.FileAttributes]::Hidden) -or $f.FullName -match '(?i)^[a-z]:\\ProgramData\\[^\\]+\\libcef\.dll$')) {
        Tambah-Temuan 'File' 'HIGH' $f.FullName 'libcef.dll tersembunyi untuk DLL sideloading.'; return
      }
      if ($f.Name -ieq 'hidserv.dll' -and $f.DirectoryName -notmatch '(?i)\\Windows\\(System32|SysWOW64|WinSxS)(\\|$)') {
        Tambah-Temuan 'File' 'HIGH' $f.FullName 'hidserv.dll di luar System32 (servis HID palsu untuk persistensi).'; return
      }
      if ($f.Name -match '(?i)\.(exe|dll|sys)$' -and
          ($f.Attributes -band [IO.FileAttributes]::Hidden) -and ($f.Attributes -band [IO.FileAttributes]::System)) {
        if ($f.Name -match '(?i)^hs_rt(32|64)_' -or $f.FullName -match '(?i)\\AppData\\Local\\Temp\\' -or
            $f.FullName -match '(?i)\\AppData\\(Local|Roaming|LocalLow)\\\{?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}?\\') {
          Tambah-Temuan 'File' 'HIGH' $f.FullName 'Program Hidden+System di folder Temp/GUID (payload Winos 4.0 / ValleyRAT).'; return
        }
        Tambah-Temuan 'File' 'WARN' $f.FullName 'Program Hidden+System di folder pengguna.'; return
      }
      if ($f.Extension -match '(?i)^\.(exe|scr|com|pif|bat|cmd|hta|vbs|vbe|js|jse|wsf|msi|img|iso)$' -and (Cek-AsalWhatsApp $f)) {
        Tambah-Temuan 'File' 'HIGH' $f.FullName 'Program, skrip, atau image disk yang diunduh dari WhatsApp Web.'; return
      }
      if ($f.Extension -match '(?i)^\.(zip|rar|7z)$' -and (Cek-AsalWhatsApp $f)) {
        $ar = Periksa-RisikoArsip $f
        if ($ar.Listed -and $ar.Risky.Count) {
          Tambah-Temuan 'File' 'HIGH' $f.FullName "Arsip diunduh dari WhatsApp Web yang berisi program, skrip, atau image disk ($(@($ar.Risky | Select-Object -First 3) -join ', '))." @{ Tidy = $true }
        } elseif ($ar.Listed -and -not $ar.Count) {
          Tambah-Temuan 'File' 'WARN' $f.FullName 'Arsip kosong diunduh dari WhatsApp Web.'
        } elseif ($ar.Listed) {
          Tambah-Temuan 'File' 'OLD' $f.FullName "Arsip dari WhatsApp Web berisi dokumen biasa ($($ar.Count) file), dibiarkan utuh." @{ Note = "ZIP WhatsApp hanya berisi dokumen ($($ar.Count) file): aman" }
        } else {
          Tambah-Temuan 'File' 'WARN' $f.FullName "Arsip diunduh dari WhatsApp Web yang isinya tidak dapat diperiksa otomatis ($($f.Extension)). Jangan jalankan file .exe, .vbs, .vhd, atau .iso di dalamnya."
        }
      } elseif ($f.Extension -ieq '.zip' -and $f.Length -le 150MB -and $f.FullName -match '(?i)^[a-z]:\\Users\\[^\\]+\\(Downloads|Desktop|Documents)\\') {
        $ar = Periksa-RisikoArsip $f
        $cekZip = Periksa-ZipTanpaTandaWa $ar
        if ($cekZip) {
          $ekstra = if ($cekZip.Severity -eq 'HIGH') { @{ Tidy = $true } } else { $null }
          Tambah-Temuan 'File' $cekZip.Severity $f.FullName $cekZip.Reason $ekstra
        }
      }
    }
  }
}

function Cari-AncamanFolderImage([string]$akar) {
  $files = @(Ambil-FilePohon $akar | Where-Object { $_.Name -match '(?i)\.(exe|dll|scr|com|pif|bat|cmd|hta|ps1|lnk|vbs|vbe|js|jse|wsf|msi)$' } | Select-Object -First 500)
  if (-not $files.Count) { return $null }
  $wsh = try { New-Object -ComObject WScript.Shell } catch { $null }
  foreach ($f in $files) {
    if ($ioc = Cari-Ioc $f) { return "$($f.Name): $($ioc.Name)" }
    if ($f.Name -match $script:DoubleExtRegex) { return "$($f.Name): ekstensi ganda penyamaran dokumen" }
    if ($f.Name -match $script:LureRegex -or $f.Name -match $script:ExeLureRegex -or (Cek-SkripUmpan $f)) { return "$($f.Name): nama umpan" }
    if ($wsh -and $f.Extension -ieq '.lnk') {
      $l = try { $wsh.CreateShortcut($f.FullName) } catch { $null }
      if ($l) {
        $tgt = [string]$l.TargetPath; $arg = [string]$l.Arguments
        if ($tgt -match '(?i)\\(cmd|powershell|pwsh|mshta|wscript|cscript|rundll32|regsvr32|conhost)\.exe$' -or
            $arg -match '(?i)(-e(nc|ncodedcommand)?\s+|\bIEX\b|DownloadString|\.dll\b|\.vbs\b|\.bat\b|\.cmd\b|\.ps1\b)') {
          return "$($f.Name): shortcut menjalankan interpreter sistem atau skrip ($(Split-Path $tgt -Leaf))"
        }
        if ($tgt -and (Test-Path -LiteralPath $tgt)) {
          $itemTgt = Get-Item -LiteralPath $tgt -Force -ErrorAction SilentlyContinue
          if ($itemTgt -and (($itemTgt.Attributes -band [IO.FileAttributes]::Hidden) -or ($itemTgt.Directory.Attributes -band [IO.FileAttributes]::Hidden))) {
            return "$($f.Name): shortcut mengarah ke program di folder tersembunyi ($($itemTgt.Name))"
          }
        }
      }
    }
  }
  foreach ($hidDll in @($files | Where-Object { $_.Extension -ieq '.dll' -and ($_.Attributes -band [IO.FileAttributes]::Hidden) })) {
    if ($files | Where-Object { $_.Extension -ieq '.exe' -and $_.DirectoryName -eq $hidDll.DirectoryName }) {
      return "$($hidDll.Name): DLL tersembunyi di samping program (DLL sideloading)"
    }
  }
  $peluncurTerlihat = @($files | Where-Object { $_.Extension -match '(?i)^\.(lnk|bat|cmd|hta|vbs|vbe|wsf|js)$' -and -not ($_.Attributes -band [IO.FileAttributes]::Hidden) })
  $binerSembunyi = @($files | Where-Object { $_.Extension -match '(?i)^\.(exe|dll|scr|com)$' -and (($_.Attributes -band [IO.FileAttributes]::Hidden) -or ($_.Directory.Attributes -band [IO.FileAttributes]::Hidden)) })
  if ($peluncurTerlihat.Count -and $binerSembunyi.Count) {
    return "$($peluncurTerlihat[0].Name): jembatan peluncur menuju program tersembunyi ($($binerSembunyi[0].Name))"
  }
  $null
}

function Cari-AncamanImageTerpasang([string[]]$Letters) {
  foreach ($l in $Letters) {
    if ($temuan = Cari-AncamanFolderImage "$($l):\") { return $temuan }
  }
}

function Pindai-Vhd {
  foreach ($d in Get-Disk -ErrorAction SilentlyContinue | Where-Object { $_.BusType -eq 'File Backed Virtual' }) {
    $loc = [string]$d.Location
    $leaf = Split-Path $loc -Leaf
    $bad = Cari-AncamanImageTerpasang @($d | Get-Partition -ErrorAction SilentlyContinue | Where-Object DriveLetter | ForEach-Object { [string]$_.DriveLetter })
    $vendor = $loc -match '(?i)^[a-z]:\\Program Files( \(x86\))?\\' -or ($env:WAZIP_TEST_VENDORVHD -and $loc -like "$env:WAZIP_TEST_VENDORVHD*")
    if ($vendor -and -not $bad -and $leaf -notmatch $script:LureRegex -and $leaf -notmatch $script:DoubleExtRegex) { continue }
    $sev = if ($leaf -match $script:LureRegex -or $leaf -match $script:DoubleExtRegex -or $bad) { 'HIGH' } else { 'WARN' }
    $det = 'Disk virtual sedang terpasang (mounted).'
    if ($bad) { $det += " Berisi malware: $bad"; Tambah-Temuan 'File' 'HIGH' $loc "Disk virtual berisi malware ($bad)." }
    Tambah-Temuan 'Vhd' $sev $loc $det
  }
  foreach ($v in Get-Volume -ErrorAction SilentlyContinue | Where-Object { $_.DriveType -eq 'CD-ROM' -and $_.DriveLetter }) {
    $loc = [string]($v | Get-DiskImage -ErrorAction SilentlyContinue).ImagePath
    if (-not $loc) { continue }
    $leaf = Split-Path $loc -Leaf
    $fi = Get-Item -LiteralPath $loc -Force -ErrorAction SilentlyContinue
    $bad = Cari-AncamanImageTerpasang @([string]$v.DriveLetter)
    $sev = if ($leaf -match $script:LureRegex -or $leaf -match $script:DoubleExtRegex -or $bad -or ($fi -and ((Cari-Ioc $fi) -or (Cek-AsalWhatsApp $fi)))) { 'HIGH' } else { 'WARN' }
    $det = "Image disk terpasang sebagai drive DVD ($($v.DriveLetter):)."
    if ($bad) { $det += " Berisi malware: $bad"; Tambah-Temuan 'File' 'HIGH' $loc "Image disk berisi malware ($bad)." }
    elseif ($leaf -match $script:DoubleExtRegex -or $leaf -match $script:LureRegex) { Tambah-Temuan 'File' 'HIGH' $loc "Image disk umpan terpasang ($leaf)." }
    Tambah-Temuan 'Vhd' $sev $loc $det
  }
}

function Ambil-AsalManageEngine($dirs) {
  $when = @(); $dirTime = @()
  foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*') {
    foreach ($u in @(Get-ItemProperty -Path $k -ErrorAction SilentlyContinue | Where-Object { "$($_.DisplayName)" -match 'ManageEngine|UEMS' })) {
      $d = [datetime]::MinValue
      if ([datetime]::TryParseExact("$($u.InstallDate)", 'yyyyMMdd', $null, 'None', [ref]$d)) { $when += $d }
    }
  }
  foreach ($p in $dirs) { try { $dirTime += (Get-Item -LiteralPath $p -Force -ErrorAction Stop).CreationTime } catch {} }
  $srv = @()
  foreach ($k in 'HKLM:\SOFTWARE\WOW6432Node\AdventNet\DesktopCentral\DCAgent', 'HKLM:\SOFTWARE\AdventNet\DesktopCentral\DCAgent') {
    $keys = @(Get-Item -LiteralPath $k -ErrorAction SilentlyContinue) + @(Get-ChildItem -LiteralPath $k -Recurse -ErrorAction SilentlyContinue)
    foreach ($rk in $keys) {
      foreach ($pr in (Get-ItemProperty -LiteralPath $rk.PSPath -ErrorAction SilentlyContinue).PSObject.Properties) {
        if ($pr.Name -match '(?i)server.*(name|ip|address|fqdn)' -and $pr.Name -notmatch '(?i)port|^PS' -and $pr.Value -is [string]) { $srv += $pr.Value.Trim() }
      }
    }
  }
  foreach ($p in $dirs) {
    foreach ($js in @(Get-ChildItem -LiteralPath $p -Recurse -File -Filter 'DCAgentServerInfo.json' -ErrorAction SilentlyContinue | Select-Object -First 3)) {
      try {
        $props = (Get-Content -Raw -LiteralPath $js.FullName -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop).ServerInfoProps
        foreach ($pr in $props.PSObject.Properties) {
          if ($pr.Name -match '(?i)server.*(name|ip|address|fqdn)' -and $pr.Name -notmatch '(?i)port' -and $pr.Value -is [string]) { $srv += $pr.Value.Trim() }
        }
      } catch {}
    }
  }
  $first = $dirTime | Sort-Object | Select-Object -First 1
  $day = $when | Sort-Object | Select-Object -First 1
  if ($day -and (-not $first -or $day -lt $first.Date)) { $first = $day }
  [pscustomobject]@{
    Installed = $first
    Days      = if ($first) { [int][Math]::Floor(((Get-Date) - $first).TotalDays) } else { $null }
    Server    = (@($srv | Where-Object { $_ -and $_ -notmatch '^(127\.0\.0\.1|localhost|0\.0\.0\.0)$' -and $_ -notmatch '(?i)^dummy' } | Select-Object -Unique) -join ', ')
  }
}

function Ambil-KunciSafeBootIpg($names) {
  foreach ($m in 'Minimal', 'Network') {
    foreach ($k in Get-ChildItem "HKLM:\SYSTEM\CurrentControlSet\Control\SafeBoot\$m" -ErrorAction SilentlyContinue) {
      if ($script:IpgSvcNames -contains $k.PSChildName -or $names -contains $k.PSChildName) {
        "HKLM:\SYSTEM\CurrentControlSet\Control\SafeBoot\$m\$($k.PSChildName)"
      }
    }
  }
}

function Ambil-KomponenIpGuard {
  $sys = $env:SystemRoot
  $cfs = if (${env:CommonProgramFiles(x86)}) { "${env:CommonProgramFiles(x86)}\System" } else { "$env:CommonProgramFiles\System" }
  $dirs = @{ S32 = "$sys\System32"; W64 = "$sys\SysWOW64"; DRV = "$sys\System32\drivers"; CFS = $cfs }
  $leaf = @{}
  $files = New-Object System.Collections.Generic.List[string]
  foreach ($k in $script:IpgFileNames.Keys) {
    foreach ($n in $script:IpgFileNames[$k] -split ' ' | Where-Object { $_ }) {
      $leaf[$n.ToLower()] = $true
      $p = Join-Path $dirs[$k] $n
      if ((Test-Path -LiteralPath $p -PathType Leaf) -and -not (Cek-BertandaTanganMicrosoft $p)) { $files.Add($p) }
    }
  }
  foreach ($d in "$sys\SysWOW64\Ocular", "$sys\System32\Ocular", "$env:ProgramData\Ocular") {
    if (Test-Path -LiteralPath $d) { $files.Add($d) }
  }
  $svcs = @()
  foreach ($s in Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' -ErrorAction SilentlyContinue) {
    $pr = Get-ItemProperty -LiteralPath $s.PSPath -ErrorAction SilentlyContinue
    if ($pr.DeleteFlag -eq 1) { continue }
    $img = if ($pr.ImagePath) { Urai-PathImage ([string]$pr.ImagePath) } else { '' }
    $byImg = $img -and $leaf.ContainsKey(([string]($img -split '\\')[-1]).ToLower())
    if (-not ($script:IpgSvcNames -contains $s.PSChildName -or $byImg)) { continue }
    if ($img -and (Test-Path -LiteralPath $img -PathType Leaf) -and (Cek-BertandaTanganMicrosoft $img)) { continue }
    $svcs += @{ Name = $s.PSChildName; RegPath = $s.PSPath }
  }
  $names = @($svcs | ForEach-Object { $_.Name })
  $filt = @()
  foreach ($c in Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\Class' -ErrorAction SilentlyContinue) {
    $cp = Get-ItemProperty -LiteralPath $c.PSPath -ErrorAction SilentlyContinue
    $filt += @(@($cp.UpperFilters) + @($cp.LowerFilters) | Where-Object { $_ -and $names -contains $_ })
  }
  @{ Files = @($files); Services = $svcs; Filters = @($filt | Select-Object -Unique); SafeBoot = @(Ambil-KunciSafeBootIpg $names) }
}

function Pindai-IpGuard {
  $sys = $env:SystemRoot
  $hits = @(@("$sys\SysWOW64\Ocular", "$sys\System32\Ocular", "$env:ProgramData\Ocular") | Where-Object { Test-Path -LiteralPath $_ })
  $hits += @('IPGuDll.dll', 'OAgentInfoEx.exe', 'SDGuarder.exe', 'wrdlv4.exe') | ForEach-Object { "$sys\SysWOW64\$_" } | Where-Object { Test-Path -LiteralPath $_ }
  $hits += @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { [string]$_.ExecutablePath -match '(?i)\\wrdlv4\.exe$' } | ForEach-Object { "proses $($_.Name) (PID $($_.ProcessId))" })
  $drv = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\THlpDrv' -ErrorAction SilentlyContinue
  if ($drv -and [string]$drv.Group -match 'Ocular' -and $drv.DeleteFlag -ne 1) { $hits += 'driver THlpDrv' }
  if (-not $hits.Count) {
    $cfs = if (${env:CommonProgramFiles(x86)}) { "${env:CommonProgramFiles(x86)}\System" } else { "$env:CommonProgramFiles\System" }
    if (-not @('winrdgv3.exe', 'winwdgsvr.exe' | Where-Object { Test-Path -LiteralPath (Join-Path $cfs $_) -PathType Leaf }).Count) { return }
    $left = Ambil-KomponenIpGuard
    if ($left.Services.Count) { return }
    foreach ($f in $left.Files) { Tambah-Temuan 'File' 'HIGH' $f 'Sisa file IP-guard setelah agen utamanya dihapus.' }
    return
  }
  $sip = $null
  foreach ($ini in "$sys\SysWOW64\Ocular\OAgent.ini", "$sys\System32\Ocular\OAgent.ini") {
    $line = @(Get-Content -LiteralPath $ini -ErrorAction SilentlyContinue | Where-Object { $_ -match '^\s*SIP\s*=\s*[0-9A-Fa-f]{8}\s*$' })[0]
    if ($line) { $h = ($line -split '=')[1].Trim(); $sip = (6, 4, 2, 0 | ForEach-Object { [Convert]::ToInt32($h.Substring($_, 2), 16) }) -join '.'; break }
  }
  $net = if ($sip) { $sip -replace '\.\d+$', '.' } else { $null }
  $bad = $sip -and (($script:C2Ips -contains $sip) -or @($script:C2Ips | Where-Object { $_.StartsWith($net) }).Count)
  $found = " Ditemukan: $($hits -join ', ')."
  $withMe = $script:MeAttacker -or [bool](Get-ChildItem -LiteralPath $script:QuarantineRoot -Recurse -Filter manifest.json -ErrorAction SilentlyContinue |
    Where-Object { $_.LastWriteTime -gt (Get-Date).AddDays(-30) -and (Select-String -LiteralPath $_.FullName -Pattern 'ManageEngine|AdventNet' -Quiet) })
  if ($script:Owner -eq 'Office' -and -not $bad -and -not $withMe) {
    $srv = if ($sip) { " Server: $sip." } else { '' }
    Tambah-Temuan 'Info' 'WARN' 'Agen pemantau IP-guard (OCular)' ("Agen pemantau IP-guard (OCular).$srv Tanyakan ke tim IT kantor apakah mereka yang memasangnya." + $found)
    return
  }
  $script:IpgHigh = $true
  if ($bad) { $script:IpgSip = $sip }
  $script:IpgParts = Ambil-KomponenIpGuard
  $script:IpgNoAuto = [bool]$script:IpgParts.Filters.Count
  $srv = if ($bad) { "Mengarah ke server peretas ($sip). " } elseif ($sip) { "Server: $sip. " } else { '' }
  if ($withMe -and -not $bad) { $srv += 'Terpasang di PC yang juga memiliki ManageEngine peretas. ' }
  $what = 'Program pengintai IP-guard (OCular) yang merekam layar, ketikan, email, browser, dan jaringan.'
  $how = if ($script:IpgNoAuto) {
    " Salah satu drivernya menempel pada filter perangkat keras ($($script:IpgParts.Filters -join ', ')), sehingga tidak dihapus otomatis agar perangkat tidak macet. Putuskan internet, cadangkan dokumen, dan instal ulang Windows."
  } else {
    ' Saat memilih bersihkan (ketik Y), program akan memblokir servernya lalu me-restart PC ke Safe Mode untuk menghapusnya.'
  }
  Tambah-Temuan 'Info' 'HIGH' 'Agen pemantau IP-guard (OCular)' ("$srv$what$how" + $found)
}

function Pindai-Ping32 {
  $rx = '(?i)\\NSecRTS\.exe|\\Ping32\\'
  $procs = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { [string]$_.ExecutablePath -match $rx })
  $bad = [bool](Get-NetTCPConnection -RemoteAddress '143.92.37.168' -ErrorAction SilentlyContinue | Where-Object { $procs.ProcessId -contains $_.OwningProcess })
  $sev = if ($script:Owner -eq 'Personal' -or $bad) { 'HIGH' } else { 'WARN' }
  $why = switch ($script:Owner) {
    'Office'   { 'Tanyakan ke tim IT kantor apakah mereka yang memasangnya.' }
    'Personal' { 'PC pribadi seharusnya tidak memiliki agen ini; program akan menghapusnya.' }
    default    { 'Aman jika dipasang resmi oleh kantor, namun dipakai peretas pada kampanye VBS WhatsApp.' }
  }
  $dirs = @()
  foreach ($svc in Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' -ErrorAction SilentlyContinue) {
    $pr = Get-ItemProperty -LiteralPath $svc.PSPath -ErrorAction SilentlyContinue
    $img = [string]$pr.ImagePath
    if ($img -notmatch $rx -or $pr.DeleteFlag -eq 1) { continue }
    Tambah-Temuan 'Service' $sev $svc.PSChildName "Servis kendali jarak jauh Ping32 ($img). $why" @{ RegPath = $svc.PSPath; Image = '' }
    $dirs += Split-Path (Urai-PathImage ($img -replace '^"([^"]+)".*', '$1' -replace '(?i)(\.exe)\s.*$', '$1'))
  }
  foreach ($p in $procs) {
    Tambah-Temuan 'Process' $sev "$($p.Name) (PID $($p.ProcessId))" "Program kendali jarak jauh Ping32. $why" @{ Pid = $p.ProcessId; Path = $p.ExecutablePath }
    $dirs += Split-Path $p.ExecutablePath
  }
  foreach ($d in $dirs | Sort-Object -Unique) {
    if ($d -and $d -notmatch '(?i)^[a-z]:\\Windows(\\|$)' -and (Test-Path -LiteralPath $d)) {
      Tambah-Temuan 'File' $sev $d "Folder program Ping32. $why"
    }
  }
}

function Pindai-UltraViewer {
  $rx = '(?i)\\UltraViewer[^\\]*\.exe$|\\UltraViewer\\'
  $why = 'Program kendali jarak jauh UltraViewer. Sering disisipi backdoor msvbvm60.dll pada umpan WhatsApp, sehingga dikarantina. Anda dapat menginstal ulang dari situs resminya jika memang membutuhkannya.'
  $dirs = @()
  foreach ($svc in Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' -ErrorAction SilentlyContinue) {
    $pr = Get-ItemProperty -LiteralPath $svc.PSPath -ErrorAction SilentlyContinue
    $img = [string]$pr.ImagePath
    if ($img -notmatch '(?i)UltraViewer' -or $pr.DeleteFlag -eq 1) { continue }
    Tambah-Temuan 'Service' 'HIGH' $svc.PSChildName "$why ($img)" @{ RegPath = $svc.PSPath; Image = '' }
    $dirs += Split-Path (Urai-PathImage ($img -replace '^"([^"]+)".*', '$1' -replace '(?i)(\.exe)\s.*$', '$1'))
  }
  foreach ($p in @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { [string]$_.ExecutablePath -match $rx })) {
    Tambah-Temuan 'Process' 'HIGH' "$($p.Name) (PID $($p.ProcessId))" $why @{ Pid = $p.ProcessId; Path = $p.ExecutablePath }
    $dirs += Split-Path $p.ExecutablePath
  }
  foreach ($root in @($env:ProgramFiles, ${env:ProgramFiles(x86)})) { if ($root) { $dirs += Join-Path $root 'UltraViewer' } }
  foreach ($d in $dirs | Where-Object { $_ } | Sort-Object -Unique) {
    if ($d -notmatch '(?i)^[a-z]:\\Windows(\\|$)' -and (Test-Path -LiteralPath $d)) { Tambah-Temuan 'File' 'HIGH' $d "Folder UltraViewer. $why" }
  }
  foreach ($u in Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall' -ErrorAction SilentlyContinue) {
    if ([string](Get-ItemProperty -LiteralPath $u.PSPath -ErrorAction SilentlyContinue).DisplayName -match '(?i)^UltraViewer') {
      Tambah-Temuan 'RegKey' 'HIGH' ($u.PSPath -replace '^Microsoft\.PowerShell\.Core\\Registry::', 'Registry::') 'Entri Uninstall UltraViewer'
    }
  }
}

function Pindai-RmmUmum {
  $paths = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | ForEach-Object { [string]$_.ExecutablePath })
  $paths += Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | ForEach-Object {
    $pn = [string]$_.PathName
    if ($pn -match '^"([^"]+)"') { $Matches[1] } elseif ($pn -match '^(\S+\.exe)') { $Matches[1] } else { $pn }
  }
  foreach ($tool in $script:RmmTools.Keys) {
    if ($tool -eq 'UltraViewer') { continue }
    $hit = $paths | Where-Object { $_ -and (($_ -split '\\')[-1] -match $script:RmmTools[$tool] -or $_ -match $script:RmmTools[$tool]) } | Select-Object -First 1
    if (-not $hit) { continue }
    $d = if ($script:Owner -eq 'Office') { "Aplikasi kendali jarak jauh ($hit). Tanyakan ke tim IT kantor apakah mereka yang memasangnya." }
         else { "Aplikasi kendali jarak jauh ($hit). Aman jika Anda sendiri yang memasangnya; jika bukan, segera uninstall dan ganti password dari HP." }
    Tambah-Temuan 'Info' 'WARN' "Program kendali jarak jauh: $tool" $d
  }
}

function Pindai-RmmTandaTangan {
  $procs = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { $_.ExecutablePath })
  $paths = @($procs | ForEach-Object { [string]$_.ExecutablePath })
  $paths += Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | ForEach-Object {
    $pn = [string]$_.PathName
    if ($pn -match '^"([^"]+)"') { $Matches[1] } elseif ($pn -match '^(\S+\.exe)') { $Matches[1] }
  }
  $c2 = @{}
  foreach ($c in Get-NetTCPConnection -ErrorAction SilentlyContinue | Where-Object { $script:C2Ips -contains $_.RemoteAddress }) {
    $c2[[int]$c.OwningProcess] = "$($c.RemoteAddress):$($c.RemotePort)"
  }
  $hits = [ordered]@{}
  $n = 0
  foreach ($p in $paths | Where-Object { $_ } | Sort-Object -Unique) {
    if ($n -ge 250) { break }
    $fi = Get-Item -LiteralPath $p -ErrorAction SilentlyContinue
    if (-not $fi -or $fi.PSIsContainer -or $fi.Length -gt 200MB -or [string]$fi.VersionInfo.CompanyName -match 'Microsoft') { continue }
    $n++
    $subj = try { [string][Security.Cryptography.X509Certificates.X509Certificate]::CreateFromSignedFile($p).Subject } catch { '' }
    if (-not $subj) { continue }
    foreach ($v in $script:CnRmmSigners.Keys) {
      if ($subj -notmatch $script:CnRmmSigners[$v]) { continue }
      $srv = ($procs | Where-Object { $_.ExecutablePath -eq $p -and $c2.ContainsKey([int]$_.ProcessId) } | ForEach-Object { $c2[[int]$_.ProcessId] } | Select-Object -First 1)
      if (-not $hits.Contains($v)) { $hits[$v] = @{ Path = $p; Signer = ($subj -replace '^CN=("?)([^",]+).*$', '$2'); Srv = $srv } }
      elseif ($srv -and -not $hits[$v].Srv) { $hits[$v].Srv = $srv; $hits[$v].Path = $p }
    }
  }
  foreach ($v in $hits.Keys) {
    $h = $hits[$v]
    if ($v -eq 'IP-guard' -and ($script:Findings | Where-Object { $_.Target -eq 'Agen pemantau IP-guard (OCular)' })) { continue }
    if ($v -eq 'Ping32' -and ($script:Findings | Where-Object { $_.Detail -match 'Ping32' })) { continue }
    $what = "Program kendali jarak jauh atau pemantau dari $($h.Signer) ($($h.Path))."
    if ($h.Srv) {
      Tambah-Temuan 'Info' 'HIGH' "Program kendali jarak jauh: $v" "$what Terhubung ke server peretas ($($h.Srv)). Hapus program ini dan ganti semua password lewat HP."
    } elseif ($script:Owner -eq 'Office') {
      Tambah-Temuan 'Info' 'WARN' "Program kendali jarak jauh: $v" "$what Tanyakan ke tim IT kantor apakah mereka yang memasangnya."
    } else {
      Tambah-Temuan 'Info' 'WARN' "Program kendali jarak jauh: $v" "$what Aman jika Anda sendiri yang memasangnya; jika tidak, segera uninstall."
    }
  }
}

function Pindai-ManageEngine {
  Pindai-RmmUmum
  $hits = @()
  $svcs = @(Get-Service -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -match 'ManageEngine|UEMS' })
  $pending = @($svcs | Where-Object { Cek-ServisMenungguHapus $_.Name })
  $hits += $svcs | Where-Object { $pending -notcontains $_ }
  if ($pending.Count) {
    Tulis-Pesan "  ManageEngine sudah ditandai hapus ($(@($pending.Name) -join ', ')). Restart PC untuk menuntaskannya." Yellow
  }
  foreach ($p in "${env:ProgramFiles(x86)}\ManageEngine\UEMS_Agent", "$env:ProgramFiles\ManageEngine\UEMS_Agent") {
    if (Test-Path -LiteralPath $p) { $hits += $p }
  }
  $hits += @(Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match $script:MeSvcRegex -and -not (Cek-ServisMenungguHapus $_.PSChildName) } | ForEach-Object { "servis $($_.PSChildName)" })
  $hits += @($script:MeRegKeys | Where-Object { Test-Path -LiteralPath $_ } | ForEach-Object { "registry $_" })
  $script:MeAttacker = $false
  foreach ($k in 'HKLM:\SOFTWARE\WOW6432Node\AdventNet\DesktopCentral\DCAgent', 'HKLM:\SOFTWARE\AdventNet\DesktopCentral\DCAgent') {
    $vals = Get-ChildItem -LiteralPath $k -Recurse -ErrorAction SilentlyContinue | ForEach-Object { (Get-ItemProperty -LiteralPath $_.PSPath -ErrorAction SilentlyContinue).PSObject.Properties.Value }
    $vals += (Get-ItemProperty -LiteralPath $k -ErrorAction SilentlyContinue).PSObject.Properties.Value
    if ($vals | Where-Object { $_ -is [string] -and ($_ -match '(?i)\\Users\\Public\\Documents\\' -or $script:C2Ips -contains ($_ -replace ':\d+$', '')) }) { $script:MeAttacker = $true }
  }
  foreach ($p in $hits | Where-Object { $_ -is [string] -and $_ -match '^[a-z]:\\' }) {
    $cfg = Get-ChildItem -LiteralPath $p -Recurse -File -Include *.json, *.conf, *.ini, *.xml, *.txt, *.props -ErrorAction SilentlyContinue | Where-Object { $_.Length -lt 2MB }
    if ($cfg -and ($cfg | Select-String -SimpleMatch -Pattern $script:C2Ips -List -ErrorAction SilentlyContinue)) { $script:MeAttacker = $true }
  }
  Pindai-Ping32
  Pindai-UltraViewer
  Pindai-RmmTandaTangan
  $drops = @("$env:SystemDrive\kouren", "$env:SystemDrive\cool")
  $drops += @(Get-ChildItem -LiteralPath $env:ProgramData -Directory -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^Office[0-9a-f]{4,6}$' } | ForEach-Object { $_.FullName })
  foreach ($d in $drops | Where-Object { Test-Path -LiteralPath $_ }) {
    if (Ambil-FilePohon $d | Where-Object { $_.Name -match '(?i)^(UEMSAgent\.(msi|mst)|DMRootCA(-Server)?\.crt|DCAgentServerInfo\.json|Agentinstalllog\.txt|setup1?\.(bat|vbs)|kouren\.zip)$' }) {
      Tambah-Temuan 'File' 'HIGH' $d 'Paket pemasang ManageEngine sisa umpan WhatsApp.'
      $script:MeAttacker = $true
    }
  }
  Pindai-IpGuard
  if ($hits.Count) {
    $d = if ($script:MeAttacker) { 'Agen kendali jarak jauh terhubung ke server peretas. Program akan menghapus paksa agen ini.' } else {
      switch ($script:Owner) {
        'Office'   { 'Agen kendali jarak jauh ditemukan. Kantor sering memasangnya secara resmi; konfirmasikan ke tim IT kantor.' }
        'Personal' { 'Agen kendali jarak jauh pada PC pribadi: dipasang kampanye WhatsApp untuk mengendalikan PC. Program akan menghapus paksa agen ini.' }
        default    { 'Agen kendali jarak jauh ditemukan. Jika bukan dipasang tim IT kantor, peretas menggunakannya untuk mengendalikan PC ini.' }
      }
    }
    $script:MeOrigin = Ambil-AsalManageEngine @($hits | Where-Object { $_ -is [string] -and $_ -match '^[a-z]:\\' })
    if ($script:MeOrigin.Installed) { $d += " Dipasang $($script:MeOrigin.Installed.ToString('yyyy-MM-dd HH:mm')) ($($script:MeOrigin.Days) hari lalu)." }
    if ($script:MeOrigin.Server) { $d += " Server: $($script:MeOrigin.Server)." }
    Tambah-Temuan 'Info' 'WARN' 'ManageEngine UEMS Agent' $d
  }
}

function Ambil-ProfilBrowser {
  foreach ($u in Get-ChildItem "$env:SystemDrive\Users" -Directory -ErrorAction SilentlyContinue) {
    foreach ($b in $script:BrowserRoots) {
      $ud = Join-Path $u.FullName $b.Dir
      if (-not (Test-Path -LiteralPath $ud)) { continue }
      $dirs = @(Get-ChildItem -LiteralPath $ud -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^(Default|Profile \d+)$' })
      if (Test-Path -LiteralPath (Join-Path $ud 'Preferences')) { $dirs += Get-Item -LiteralPath $ud }
      foreach ($d in $dirs) { [pscustomobject]@{ Browser = $b.Name; Proc = $b.Proc; Path = $d.FullName } }
    }
    foreach ($d in Get-ChildItem -LiteralPath (Join-Path $u.FullName 'AppData\Roaming\Mozilla\Firefox\Profiles') -Directory -ErrorAction SilentlyContinue) {
      [pscustomobject]@{ Browser = 'Firefox'; Proc = 'firefox'; Path = $d.FullName }
    }
  }
}

function Pindai-Browser {
  foreach ($h in @('HKLM:\SOFTWARE') + @(Ambil-HivePengguna | ForEach-Object { "$_\Software" })) {
    foreach ($b in $script:BrowserRoots | Where-Object { $_.Policy }) {
      $k = "$h\Policies\$($b.Policy)\ExtensionInstallForcelist"
      if (-not (Test-Path -LiteralPath $k)) { continue }
      $item = Get-Item -LiteralPath $k
      foreach ($n in $item.GetValueNames()) {
        $sev = if ($script:Owner -eq 'Personal') { 'HIGH' } else { 'WARN' }
        Tambah-Temuan 'RegValue' $sev "$k|$n" "$($b.Name) dipaksa memasang ekstensi $($item.GetValue($n)) lewat kebijakan registry."
      }
    }
  }
  $sh = New-Object -ComObject WScript.Shell
  $lnkDirs = @("$env:PUBLIC\Desktop", "$env:ProgramData\Microsoft\Windows\Start Menu\Programs")
  foreach ($u in Get-ChildItem "$env:SystemDrive\Users" -Directory -ErrorAction SilentlyContinue) {
    $lnkDirs += 'Desktop', 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs', 'AppData\Roaming\Microsoft\Internet Explorer\Quick Launch' |
      ForEach-Object { Join-Path $u.FullName $_ }
  }
  foreach ($d in $lnkDirs | Where-Object { Test-Path -LiteralPath $_ }) {
    Ambil-FilePohon $d | Where-Object { $_.Extension -ieq '.lnk' } | ForEach-Object {
      $l = try { $sh.CreateShortcut($_.FullName) } catch { $null }
      if ($l -and $l.TargetPath -match '(?i)\\(chrome|msedge|brave|opera|launcher)\.exe$' -and $l.Arguments -match '(?i)--load-extension') {
        Tambah-Temuan 'File' 'HIGH' $_.FullName "Shortcut browser memuat ekstensi tersembunyi: $($l.Arguments)"
      }
    }
  }
  foreach ($d in "$env:SystemDrive\temp", "$env:SystemDrive\tmp" | Where-Object { Test-Path -LiteralPath $_ }) {
    $wpp = Test-Path -LiteralPath "$d\wppconnect-wa.js"
    if (Test-Path -LiteralPath "$d\ChromeWpp") { Tambah-Temuan 'File' 'HIGH' "$d\ChromeWpp" 'Salinan profil Chrome (beserta sesi WhatsApp) yang dibuat worm untuk mengirim pesan spam.' }
    if ($wpp) { Tambah-Temuan 'File' 'HIGH' "$d\wppconnect-wa.js" 'Skrip otomatisasi pengiriman pesan massal WhatsApp milik worm.' }
    if ($wpp -and (Test-Path -LiteralPath "$d\chromedriver.exe")) { Tambah-Temuan 'File' 'HIGH' "$d\chromedriver.exe" 'Penggerak Chrome otomatis yang dipakai worm WhatsApp.' }
  }
  foreach ($p in Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^(chrome|chromedriver)\.exe$' -and [string]$_.CommandLine -match '(?i)ChromeWpp|wppconnect' }) {
    Tambah-Temuan 'Process' 'HIGH' "$($p.Name) (PID $($p.ProcessId))" 'Proses Chrome yang dikendalikan worm WhatsApp.' @{ Pid = $p.ProcessId; Path = $p.ExecutablePath }
  }
  foreach ($u in Get-ChildItem "$env:SystemDrive\Users" -Directory -ErrorAction SilentlyContinue) {
    $m = Join-Path $u.FullName 'Documents\WindowsPowerShell\Modules\Selenium'
    if (Test-Path -LiteralPath $m) { Tambah-Temuan 'Info' 'WARN' "Modul PowerShell Selenium: $m" 'Worm WhatsApp memasang modul ini untuk mengendalikan Chrome. Hapus jika Anda tidak memakai Selenium.' }
  }
  $extSeen = @{}
  $tambahEkstensi = {
    param($browser, $id, $path)
    Tambah-Temuan 'Info' 'WARN' "Ekstensi $browser $id" "Ekstensi dimuat dari folder lokal (bukan toko resmi): $path."
    $dir = ([string]$path).TrimEnd('\')
    if (-not $extSeen[$dir] -and $dir -match '(?i)^[A-Z]:\\Users\\[^\\]+\\AppData\\Local\\([^\\]+)$' -and (Cek-NamaFolderAcak $Matches[1]) -and (Test-Path -LiteralPath $dir -PathType Container)) {
      $extSeen[$dir] = $true
      Tambah-Temuan 'File' 'WARN' $dir "Ekstensi browser dimuat dari folder bernama acak ($browser)." @{ RandExt = $true }
    }
  }
  foreach ($p in Ambil-ProfilBrowser | Where-Object { $_.Browser -ne 'Firefox' }) {
    foreach ($pf in 'Secure Preferences', 'Preferences') {
      $file = Join-Path $p.Path $pf
      if (-not (Test-Path -LiteralPath $file)) { continue }
      $raw = try { [IO.File]::ReadAllText($file) } catch { $null }
      if (-not $raw) { continue }
      $json = try { $raw | ConvertFrom-Json -ErrorAction Stop } catch { $null }
      if (-not $json) {
        foreach ($ep in @([regex]::Matches($raw, '"path"\s*:\s*"([A-Za-z]:\\\\[^"]+)"') | ForEach-Object { $_.Groups[1].Value -replace '\\\\', '\' } | Select-Object -Unique)) {
          if ($ep -match '(?i)^[A-Z]:\\Program Files' -or -not (Test-Path -LiteralPath (Join-Path $ep 'manifest.json'))) { continue }
          & $tambahEkstensi $p.Browser (Split-Path $ep -Leaf) $ep
        }
        continue
      }
      if (-not $json.extensions.settings) { continue }
      foreach ($e in $json.extensions.settings.PSObject.Properties) {
        if ($e.Value.location -eq 4 -and $e.Value.path) { & $tambahEkstensi $p.Browser $e.Name $e.Value.path }
      }
    }
  }
}

function Tambah-TemuanTerkait {
  $skip = '(?i)ManageEngine|IP-guard|UltraViewer|Ping32|Defender dimatikan lewat kebijakan'
  $tasks = $null
  foreach ($f in @($script:Findings | Where-Object { $_.Severity -eq 'HIGH' -and $_.Kind -in 'Task', 'RegValue', 'Process' -and "$($_.Detail)" -notmatch $skip })) {
    $paths = @()
    if ($f.Kind -eq 'Task') {
      if ($null -eq $tasks) { $tasks = @(Ambil-DaftarTask) }
      $t = $tasks | Where-Object { "$($_.TaskPath)$($_.TaskName)" -eq $f.Target } | Select-Object -First 1
      if ($t) { $paths = @($t.Exec) + @(Ambil-SemuaPathPerintah $t.Txt) }
    } elseif ($f.Kind -eq 'Process') {
      if ($f.Extra -is [hashtable] -and $f.Extra.Path) { $paths = @([string]$f.Extra.Path) }
    } else {
      $key, $val = $f.Target -split '\|', 2
      $v = [string](Get-ItemProperty -LiteralPath $key -Name $val -ErrorAction SilentlyContinue).$val
      if ($v) { $paths = @(Ambil-SemuaPathPerintah $v) }
    }
    foreach ($p in $paths | Where-Object { $_ -and (Test-Path -LiteralPath $_ -PathType Leaf) } | Select-Object -Unique) {
      $u = Ambil-FolderSembunyi $p
      if ($u) { Tambah-UnitSembunyi $u "dijalankan oleh $($f.Kind) $($f.Target)"; if ($script:HideUnits -contains $u) { continue } }
      $r = Ambil-FolderAcak $p
      if ($r) { Tambah-UnitSembunyi $r "dijalankan oleh $($f.Kind) $($f.Target)" -Rand; if ($script:HideUnits -contains $r) { continue } }
      if ($p -match '(?i)\\(Users|ProgramData|AppData|Temp)\\' -and $p -notmatch '(?i)\\(Program Files( \(x86\))?|Windows)\\' -and
          ($f.Kind -eq 'Process' -or -not (Cek-BertandaTanganMicrosoft $p))) {
        Tambah-Temuan 'File' 'HIGH' $p "Program dijalankan oleh auto-start malware atau proses berbahaya ($($f.Kind) $($f.Target))."
      }
    }
  }
  foreach ($f in @($script:Findings | Where-Object { $_.Kind -eq 'File' -and $_.Severity -eq 'HIGH' -and -not ($_.Extra -is [hashtable] -and ($_.Extra.Tidy -or $_.Extra.Unit)) -and "$($_.Detail)" -notmatch $skip })) {
    $r = Ambil-FolderAcak ([string]$f.Target)
    if ($r -and (Split-Path $r -Leaf) -match '(?i)^(\{?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}?|hs[0-9a-f]{6,10})$') {
      Tambah-UnitSembunyi $r "menyimpan $(Split-Path ([string]$f.Target) -Leaf)" -Rand
    }
  }
  $targets = @($script:Findings | Where-Object { $_.Kind -eq 'File' -and $_.Severity -eq 'HIGH' -and -not ($_.Extra -is [hashtable] -and $_.Extra.Tidy) -and
    "$($_.Detail)" -notmatch $skip -and "$($_.Target)" -match '^[A-Za-z]:\\' -and "$($_.Target)" -notmatch '(?i)\.(zip|rar|7z)$' } | ForEach-Object {
      if (Test-Path -LiteralPath $_.Target -PathType Container) { "$($_.Target)\" } else { "$($_.Target)" }
    } | Select-Object -Unique)
  if (-not $targets.Count) { return }
  $hit = { param($txt) foreach ($tg in $targets) { if ("$txt".IndexOf($tg, [StringComparison]::OrdinalIgnoreCase) -ge 0) { return $tg } }; $null }
  if ($null -eq $tasks) { $tasks = @(Ambil-DaftarTask) }
  foreach ($t in $tasks) {
    $txt = [Environment]::ExpandEnvironmentVariables("$($t.Txt)")
    if ($m = & $hit $txt) { Tambah-Temuan 'Task' 'HIGH' "$($t.TaskPath)$($t.TaskName)" "Scheduled task menjalankan file malware yang dikarantina ($m): $txt" @{ Path = $t.TaskPath; Name = $t.TaskName } }
  }
  foreach ($svc in Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' -ErrorAction SilentlyContinue) {
    $pr = Get-ItemProperty -LiteralPath $svc.PSPath -ErrorAction SilentlyContinue
    if (-not $pr.ImagePath -or $pr.DeleteFlag -eq 1) { continue }
    $img = [string]$pr.ImagePath
    if ($m = & $hit (Ambil-FileImage $img)) { Tambah-Temuan 'Service' 'HIGH' $svc.PSChildName "Servis menjalankan file malware yang dikarantina ($m): $img" @{ RegPath = $svc.PSPath; Image = $img } }
  }
  $runKeys = @('HKLM:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run')
  foreach ($hv in Ambil-HivePengguna) { $runKeys += "$hv\Software\Microsoft\Windows\CurrentVersion\Run" }
  foreach ($k in $runKeys | Where-Object { Test-Path -LiteralPath $_ }) {
    $item = Get-Item -LiteralPath $k
    foreach ($n in $item.GetValueNames()) {
      $v = [Environment]::ExpandEnvironmentVariables([string]$item.GetValue($n))
      if ($m = & $hit $v) { Tambah-Temuan 'RegValue' 'HIGH' "$k|$n" "Auto-start menjalankan file malware yang dikarantina ($m): $v" }
    }
  }
}

function Tambah-SesiWhatsAppWeb {
  foreach ($p in Ambil-ProfilBrowser) {
    $dirs = if ($p.Browser -eq 'Firefox') { Join-Path $p.Path 'storage\default\https+++web.whatsapp.com' }
            else { Get-ChildItem -LiteralPath (Join-Path $p.Path 'IndexedDB') -Directory -Filter 'https_web.whatsapp.com_0*' -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName } }
    foreach ($d in @($dirs) | Where-Object { $_ -and (Test-Path -LiteralPath $_) }) {
      Tambah-Temuan 'WaSession' 'HIGH' $d "Sesi login WhatsApp Web di $($p.Browser). Dikarantina agar PC ini keluar dari WhatsApp Web." @{ Proc = $p.Proc }
    }
  }
}

function Tambah-PenghapusanManageEngine {
  $rx = '(?i)ManageEngine|UEMS|DesktopCentral|Endpoint Central'
  foreach ($p in Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { [string]$_.ExecutablePath -match $rx }) {
    Tambah-Temuan 'Process' 'HIGH' "$($p.Name) (PID $($p.ProcessId))" 'Proses ManageEngine' @{ Pid = $p.ProcessId; Path = $p.ExecutablePath }
  }
  foreach ($svc in Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' -ErrorAction SilentlyContinue) {
    $pr = Get-ItemProperty -LiteralPath $svc.PSPath -ErrorAction SilentlyContinue
    $zoho = $false
    if ($pr.Type -in 1, 2 -and $pr.ImagePath -and ($df = Urai-PathImage ([string]$pr.ImagePath)) -and (Test-Path -LiteralPath $df -PathType Leaf)) {
      $vi = try { (Get-Item -LiteralPath $df -Force -ErrorAction Stop).VersionInfo } catch { $null }
      $zoho = [bool]("$($vi.CompanyName) $($vi.ProductName)" -match '(?i)Zoho|ManageEngine|AdventNet')
    }
    if (("$($svc.PSChildName) $($pr.DisplayName) $($pr.ImagePath)" -match $rx -or $svc.PSChildName -match $script:MeSvcRegex -or $zoho) -and $pr.DeleteFlag -ne 1) {
      Tambah-Temuan 'Service' 'HIGH' $svc.PSChildName 'Servis ManageEngine' @{ RegPath = $svc.PSPath; Image = '' }
    }
  }
  foreach ($t in Ambil-DaftarTask) {
    $txt = "$($t.TaskPath)$($t.TaskName) $($t.Txt)"
    if ($txt -match $rx -or $t.TaskName -match '(?i)^(DCAgentUpdater|UEMSLogCollector)$') {
      Tambah-Temuan 'Task' 'HIGH' "$($t.TaskPath)$($t.TaskName)" 'Scheduled task ManageEngine' @{ Path = $t.TaskPath; Name = $t.TaskName }
    }
  }
  foreach ($k in 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall') {
    foreach ($u in Get-ChildItem -LiteralPath $k -ErrorAction SilentlyContinue) {
      if ((Get-ItemProperty -LiteralPath $u.PSPath -ErrorAction SilentlyContinue).DisplayName -match $rx) {
        Tambah-Temuan 'RegKey' 'HIGH' ($u.PSPath -replace '^Microsoft\.PowerShell\.Core\\Registry::', 'Registry::') 'Entri uninstall ManageEngine'
      }
    }
  }
  foreach ($d in "${env:ProgramFiles(x86)}\ManageEngine\UEMS_Agent", "$env:ProgramFiles\ManageEngine\UEMS_Agent") {
    if (Test-Path -LiteralPath $d) { Tambah-Temuan 'File' 'HIGH' $d 'Folder agen ManageEngine' }
  }
  foreach ($k in $script:MeRegKeys) {
    if (Test-Path -LiteralPath $k) { Tambah-Temuan 'RegKey' 'HIGH' $k 'Pengaturan registry ManageEngine' }
  }
  foreach ($u in Get-ChildItem -LiteralPath 'HKLM:\SOFTWARE\Classes\Installer\Products' -ErrorAction SilentlyContinue) {
    if ((Get-ItemProperty -LiteralPath $u.PSPath -ErrorAction SilentlyContinue).ProductName -match $rx) {
      Tambah-Temuan 'RegKey' 'HIGH' ($u.PSPath -replace '^Microsoft\.PowerShell\.Core\\Registry::', 'Registry::') 'Catatan installer ManageEngine'
    }
  }
  $fw = 'HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules'
  $fwp = Get-ItemProperty -LiteralPath $fw -ErrorAction SilentlyContinue
  if ($fwp) {
    foreach ($pp in $fwp.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS(Path|ParentPath|ChildName|Drive|Provider)$' -and [string]$_.Value -match $rx }) {
      Tambah-Temuan 'RegValue' 'HIGH' "$fw|$($pp.Name)" 'Aturan pengecualian firewall ManageEngine'
    }
  }
}

function Tambah-PenghapusanIpGuard {
  $parts = $script:IpgParts
  if (-not $parts -or $script:IpgNoAuto) { return }
  foreach ($k in $parts.SafeBoot) { Tambah-Temuan 'RegKey' 'HIGH' $k 'Entri Safe Mode yang ditambahkan oleh IP-guard.' }
  if ($env:WAZIP_TEST_PREWARN) { Tambah-Temuan 'File' 'WARN' $env:WAZIP_TEST_PREWARN 'Simulasi peringatan awal.' }
  if (-not ($script:SafeAuto -or $env:WAZIP_TEST_IPG_SAFE)) { $script:IpgPending = $true; return }
  $keep = @()
  foreach ($s in $parts.Services) {
    $img = Urai-PathImage ([string](Get-ItemProperty -LiteralPath $s.RegPath -ErrorAction SilentlyContinue).ImagePath)
    if ($img) { $script:IpgSysSvc[([string]($img -split '\\')[-1]).ToLower()] = $s.RegPath }
    if ($script:IpgNetSvc.ContainsKey($s.Name)) { $keep += $script:IpgNetSvc[$s.Name] -split ' '; $script:IpgNetLeft += $s.Name; continue }
    Tambah-Temuan 'Service' 'HIGH' $s.Name 'Servis IP-guard' @{ RegPath = $s.RegPath; Image = ''; Disable = $true }
  }
  foreach ($p in $parts.Files) {
    if ($keep -contains (Split-Path $p -Leaf)) { continue }
    Tambah-Temuan 'File' 'HIGH' $p 'File IP-guard'
  }
}
