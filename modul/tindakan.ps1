function Hapus-SafeBootIpg {
  foreach ($k in @(Ambil-KunciSafeBootIpg @($script:IpgParts.Services | ForEach-Object { $_.Name }))) {
    Remove-Item -LiteralPath $k -Recurse -Force -ErrorAction SilentlyContinue
  }
}

function Hentikan-ProsesIpGuard {
  $files = @($script:IpgParts.Files)
  foreach ($percobaan in 1..5) {
    foreach ($s in $script:IpgParts.Services) {
      $svc = Get-Service -Name $s.Name -ErrorAction SilentlyContinue
      if ($svc -and $svc.Status -eq 'Running' -and [string]$svc.ServiceType -notmatch 'Driver') {
        & sc.exe stop $s.Name | Out-Null; $script:IpgWasRunning = $true
      }
    }
    $procs = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object {
      $p = [string]$_.ExecutablePath; $p -and ($files -contains $p -or $p -match '(?i)\\Ocular\\')
    })
    if (-not $procs.Count) { break }
    $script:IpgWasRunning = $true
    foreach ($p in $procs) {
      try {
        Stop-Process -Id $p.ProcessId -Force -ErrorAction Stop
        Tulis-Pesan "  OK  Proses IP-guard dihentikan: $($p.Name) (PID $($p.ProcessId))" Green
      } catch {
        Tulis-Pesan "  GAGAL menghentikan IP-guard $($p.Name) (PID $($p.ProcessId)): $($_.Exception.Message)" Red
      }
    }
    Start-Sleep -Milliseconds 300
  }
}

function Hentikan-EksekusiDariKarantina {
  $qr = "$($script:QuarantineRoot)\"
  foreach ($k in Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' -ErrorAction SilentlyContinue) {
    $im = [string](Get-ItemProperty -LiteralPath $k.PSPath -Name ImagePath -ErrorAction SilentlyContinue).ImagePath
    if ($im.IndexOf($qr, [StringComparison]::OrdinalIgnoreCase) -lt 0) { continue }
    $n = $k.PSChildName
    & sc.exe config $n start= disabled | Out-Null
    & sc.exe failure $n reset= 0 actions= '""' | Out-Null
    & sc.exe stop $n | Out-Null
    & sc.exe delete $n | Out-Null
    $script:NeedRestart = $true
    Tulis-Pesan "  OK  Servis yang masih berjalan dari folder karantina dimatikan: $n" Green
  }
  foreach ($pr in @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)) {
    $ep = [string]$pr.ExecutablePath
    if (-not $ep -or $ep.IndexOf($qr, [StringComparison]::OrdinalIgnoreCase) -lt 0) { continue }
    try {
      Stop-Process -Id $pr.ProcessId -Force -ErrorAction Stop
      Tulis-Pesan "  OK  Proses yang masih berjalan dari folder karantina dihentikan: $($pr.Name) (PID $($pr.ProcessId))" Green
    } catch {}
  }
}

function Jalankan-Perbaikan([string]$qdir) {
  New-Item -ItemType Directory -Force -Path $qdir | Out-Null
  $log = New-Object System.Collections.Generic.List[object]
  $i = 0; $j = 0
  $closed = $false
  $exclScan = @()
  $ipgSafe = ($script:SafeAuto -or $env:WAZIP_TEST_IPG_SAFE) -and $script:IpgParts -and -not $script:IpgPending -and -not $script:IpgNoAuto
  if ($ipgSafe) { Hentikan-ProsesIpGuard }
  $ipgSwept = $false
  $unitDirs = @($script:Findings | Where-Object { $_.Kind -eq 'File' -and $_.Severity -eq 'HIGH' -and $_.Extra -is [hashtable] -and $_.Extra.Unit } | ForEach-Object { [string]$_.Target })

  foreach ($f in $script:Findings | Sort-Object { @('Process', 'WaSession', 'Vhd', 'Task', 'Wmi', 'DefExcl', 'RegValue', 'Service', 'RegKey', 'Cert', 'WinRE', 'File').IndexOf($_.Kind) }, { -([string]$_.Target).Length }) {
    if ($f.Severity -ne 'HIGH' -or $f.Kind -eq 'Info') { continue }
    $i++
    $done = $true
    try {
      switch ($f.Kind) {
        'Process' {
          if ($script:IpgPending -and [string]$f.Extra.Path -match '(?i)\\wrdlv4\.exe$') {
            Tulis-Pesan "  LEWATI $($f.Target): komponen IP-guard akan dihapus saat masuk Safe Mode." Yellow
            $done = $false
          } elseif (Cek-ProsesKritis $f.Extra.Pid) {
            $script:NeedRestart = $true
            Tulis-Pesan "  LEWATI $($f.Target): proses dikunci sebagai kritis (mematikannya paksa memicu Blue Screen). Akan berhenti setelah restart." Yellow
            $done = $false
          } else {
            $gp = Get-Process -Id $f.Extra.Pid -ErrorAction SilentlyContinue
            if ($gp) { Stop-Process -Id $f.Extra.Pid -Force -ErrorAction Stop }
            if ($gp) { try { $gp.WaitForExit(3000) | Out-Null } catch {} }
            $log.Add(@{ Kind = 'Process'; Target = $f.Target })
          }
        }
        'Wmi' {
          $ns = 'root\subscription'; $nm = $f.Extra.Name -replace "'", "\'"
          $con = @(Get-CimInstance -Namespace $ns -ClassName CommandLineEventConsumer -Filter "Name='$nm'" -ErrorAction Stop)
          $binds = @(Get-CimInstance -Namespace $ns -ClassName __FilterToConsumerBinding -ErrorAction SilentlyContinue | Where-Object { $_.Consumer.Name -eq $f.Extra.Name })
          $filters = @($binds | ForEach-Object { $fn = $_.Filter.Name -replace "'", "\'"; Get-CimInstance -Namespace $ns -ClassName __EventFilter -Filter "Name='$fn'" -ErrorAction SilentlyContinue })
          $bak = Join-Path $qdir "wmi-$i.json"
          @{ Consumer = @($con | Select-Object Name, ExecutablePath, CommandLineTemplate); Filters = @($filters | Select-Object Name, Query, QueryLanguage, EventNamespace) } | ConvertTo-Json -Depth 4 | Out-File -Encoding UTF8 $bak
          $binds | Remove-CimInstance -ErrorAction SilentlyContinue
          $filters | Remove-CimInstance -ErrorAction SilentlyContinue
          $con | Remove-CimInstance -ErrorAction Stop
          $log.Add(@{ Kind = 'Wmi'; Target = $f.Target; Backup = $bak })
        }
        'WinRE' {
          $bk = Join-Path $f.Target 'XRSBackupData'
          $names = @($f.Extra.Bats) + @(Get-Content -LiteralPath (Join-Path $bk 'DELETEME') -ErrorAction SilentlyContinue) | Where-Object { $_ -and $_.Trim() } | ForEach-Object { $_.Trim() } | Select-Object -Unique
          foreach ($n in $names) {
            $src = Join-Path $f.Target $n
            if (-not (Test-Path -LiteralPath $src)) { continue }
            $dest = Join-Path $qdir ("winre-$i-" + (Split-Path $n -Leaf) + '.quarantine')
            Move-Item -LiteralPath $src -Destination $dest -Force -ErrorAction Stop
            $log.Add(@{ Kind = 'File'; Target = $src; Backup = $dest })
          }
          $rc = Join-Path $f.Target 'ResetConfig.xml'
          if (Test-Path -LiteralPath $rc) {
            $dest = Join-Path $qdir "winre-$i-ResetConfig.xml.quarantine"
            Move-Item -LiteralPath $rc -Destination $dest -Force -ErrorAction Stop
            $log.Add(@{ Kind = 'File'; Target = $rc; Backup = $dest })
            if (Test-Path -LiteralPath (Join-Path $bk 'configBackup')) { Copy-Item -LiteralPath (Join-Path $bk 'configBackup') -Destination $rc -Force }
          }
          if (Test-Path -LiteralPath $bk) {
            $dest = Join-Path $qdir "winre-$i-XRSBackupData"
            Move-Item -LiteralPath $bk -Destination $dest -Force -ErrorAction Stop
            $log.Add(@{ Kind = 'File'; Target = $bk; Backup = $dest })
          }
        }
        'WaSession' {
          if (-not $closed) {
            Tulis-Pesan '  Menutup browser sementara untuk memutus sesi WhatsApp Web lokal (buka kembali setelah selesai).' Yellow
            Stop-Process -Name chrome, msedge, brave, opera, firefox -Force -ErrorAction SilentlyContinue
            Start-Sleep 2; $closed = $true
          }
          $dest = Join-Path $qdir ("wa-$i-" + (Split-Path $f.Target -Leaf))
          Move-Item -LiteralPath $f.Target -Destination $dest -Force -ErrorAction Stop
          $log.Add(@{ Kind = 'File'; Target = $f.Target; Backup = $dest })
        }
        'Cert' {
          $cer = Join-Path $qdir "cert-$i.cer"
          Export-Certificate -Cert (Get-Item -LiteralPath $f.Target -ErrorAction Stop) -FilePath $cer | Out-Null
          Remove-Item -LiteralPath $f.Target -Force -ErrorAction Stop
          $log.Add(@{ Kind = 'Cert'; Target = $f.Target; Backup = $cer })
        }
        'Vhd' {
          Dismount-DiskImage -ImagePath $f.Target -ErrorAction Stop | Out-Null
          $log.Add(@{ Kind = 'Vhd'; Target = $f.Target })
        }
        'Task' {
          $xml = Join-Path $qdir "task-$i.xml"
          $live = if ($env:WAZIP_TEST_TASKFILES) { $null } else { Get-ScheduledTask -TaskPath $f.Extra.Path -TaskName $f.Extra.Name -ErrorAction SilentlyContinue }
          if ($live) {
            Export-ScheduledTask -TaskPath $f.Extra.Path -TaskName $f.Extra.Name | Out-File -Encoding Unicode $xml
            Unregister-ScheduledTask -TaskPath $f.Extra.Path -TaskName $f.Extra.Name -Confirm:$false -ErrorAction Stop
          } else {
            $tf = Join-Path "$env:SystemRoot\System32\Tasks" ("$($f.Extra.Path)$($f.Extra.Name)".TrimStart('\'))
            if (-not (Test-Path -LiteralPath $tf)) { throw 'file task tidak ditemukan' }
            Copy-Item -LiteralPath $tf -Destination $xml -Force -ErrorAction Stop
            $tc = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache'
            $tree = "$tc\Tree$($f.Extra.Path)$($f.Extra.Name)"
            $id = [string](Get-ItemProperty -LiteralPath $tree -ErrorAction SilentlyContinue).Id
            foreach ($rk in @($tree) + @(if ($id) { 'Tasks', 'Plain', 'Logon', 'Boot', 'Maintenance' | ForEach-Object { "$tc\$_\$id" } })) {
              if (-not (Test-Path -LiteralPath $rk)) { continue }
              $j++; $reg = Join-Path $qdir "reg-$i-task-$j.reg"
              & reg.exe export (UbahKe-PathRegExe $rk) $reg /y | Out-Null
              try { Remove-Item -LiteralPath $rk -Recurse -Force -ErrorAction Stop }
              catch { Beri-AksesPenuhRegistry $rk; Hapus-KunciRegistryAdmin $rk }
              $log.Add(@{ Kind = 'Reg'; Target = $rk; Backup = $reg })
            }
            Remove-Item -LiteralPath $tf -Force -ErrorAction Stop
          }
          $log.Add(@{ Kind = 'Task'; Target = $f.Target; Backup = $xml; Path = $f.Extra.Path; Name = $f.Extra.Name })
        }
        'DefExcl' {
          try {
            if ($f.Extra.Type -eq 'Process') { Remove-MpPreference -ExclusionProcess $f.Extra.Value -ErrorAction Stop }
            else { Remove-MpPreference -ExclusionPath $f.Extra.Value -ErrorAction Stop }
          } catch {
            $ek = 'HKLM:\SOFTWARE\Microsoft\Windows Defender\Exclusions\' + $(if ($f.Extra.Type -eq 'Process') { 'Processes' } else { 'Paths' })
            try { Remove-ItemProperty -LiteralPath $ek -Name $f.Extra.Value -ErrorAction Stop }
            catch { $script:DefExclLeft += $f.Extra.Value; throw }
          }
          $log.Add(@{ Kind = 'DefExcl'; Target = $f.Target; Type = $f.Extra.Type; Value = $f.Extra.Value })
          if ($f.Extra.Type -eq 'Path') {
            $script:ExclRescan += $f.Extra.Value
            $exclScan += [Environment]::ExpandEnvironmentVariables($f.Extra.Value)
          }
        }
        'RegValue' {
          $key, $val = $f.Target -split '\|', 2
          $reg = Join-Path $qdir "reg-$i.reg"
          & reg.exe export (UbahKe-PathRegExe $key) $reg /y | Out-Null
          Remove-ItemProperty -LiteralPath $key -Name $val -ErrorAction Stop
          $log.Add(@{ Kind = 'Reg'; Target = $f.Target; Backup = $reg })
        }
        'RegKey' {
          $reg = Join-Path $qdir "reg-$i.reg"
          & reg.exe export (UbahKe-PathRegExe $f.Target) $reg /y | Out-Null
          try { Remove-Item -LiteralPath $f.Target -Recurse -Force -ErrorAction Stop }
          catch {
            if ("$($f.Target)" -match '^HKLM:\\') {
              try { Beri-AksesPenuhRegistry $f.Target } catch {}
              try { Hapus-KunciRegistryAdmin $f.Target } catch {}
            }
            if (Test-Path -LiteralPath $f.Target) { throw }
          }
          $log.Add(@{ Kind = 'Reg'; Target = $f.Target; Backup = $reg })
        }
        'Service' {
          $reg = Join-Path $qdir "reg-$i.reg"
          & reg.exe export (UbahKe-PathRegExe $f.Extra.RegPath) $reg /y | Out-Null
          if ($f.Extra.Disable) {
            Set-ItemProperty -LiteralPath $f.Extra.RegPath -Name Start -Value 4 -Type DWord -ErrorAction Stop
            if ((Get-ItemProperty -LiteralPath $f.Extra.RegPath -ErrorAction SilentlyContinue).Start -ne 4) { throw 'gagal menonaktifkan servis (Start=4)' }
          }
          & sc.exe config $f.Target start= disabled | Out-Null
          & sc.exe failure $f.Target reset= 0 actions= '""' | Out-Null
          & sc.exe stop $f.Target | Out-Null
          & sc.exe delete $f.Target | Out-Null
          if ($LASTEXITCODE -and $LASTEXITCODE -ne 1072) {
            try { Remove-Item -LiteralPath $f.Extra.RegPath -Recurse -Force -ErrorAction Stop }
            catch { $script:SvcLeft += $f.Target; throw }
          }
          $script:NeedRestart = $true
          $log.Add(@{ Kind = 'Reg'; Target = $f.Target; Backup = $reg })
          $img = Urai-PathImage $f.Extra.Image
          if ($img -and (Test-Path -LiteralPath $img)) { Tambah-Temuan 'File' 'HIGH' $img 'File driver dari servis yang dihapus.' }
        }
        'File' {
          if ($f.Target -match '(?i)\.(img|iso|vhdx?)$') { Dismount-DiskImage -ImagePath $f.Target -ErrorAction SilentlyContinue | Out-Null }
          if ($f.Detail -eq 'File IP-guard') {
            if ($ipgSafe -and -not $ipgSwept) { Hentikan-ProsesIpGuard; $ipgSwept = $true }
            $sr = $script:IpgSysSvc[([string](Split-Path $f.Target -Leaf)).ToLower()]
            if ($sr -and (Test-Path -LiteralPath $sr) -and (Get-ItemProperty -LiteralPath $sr -ErrorAction SilentlyContinue).Start -ne 4) {
              throw 'servis drivernya masih aktif sehingga file tidak dipindahkan agar Windows tetap bisa boot'
            }
          }
          $dest = Join-Path $qdir ("file-$i-" + ((Split-Path $f.Target -Leaf) -replace '[\[\]`*?]', '_') + '.quarantine')
          try { Move-Item -LiteralPath $f.Target -Destination $dest -Force -ErrorAction Stop }
          catch {
            $tg = [string]$f.Target
            if (-not $f.Extra.Unit -and @($unitDirs | Where-Object { $tg.StartsWith("$_\", [StringComparison]::OrdinalIgnoreCase) }).Count) { $done = $false; break }
            if (-not $f.Extra.Unit) { throw }
            & takeown.exe /f $f.Target /r /d y 2>&1 | Out-Null
            & icacls.exe $f.Target /reset /t /c /q 2>&1 | Out-Null
            Move-Item -LiteralPath $f.Target -Destination $dest -Force -ErrorAction Stop
          }
          $log.Add(@{ Kind = 'File'; Target = $f.Target; Backup = $dest })
        }
      }
      if ($done) { Tulis-Pesan "  OK  $($f.Kind): $($f.Target)" Green }
    } catch {
      $log.Add(@{ Kind = 'Failed'; Target = "$($f.Target)"; Item = $f.Kind; Error = "$($_.Exception.Message)" })
      if ($f.Detail -match 'ManageEngine') { $script:MeLeft += $f.Target }
      if ($f.Kind -eq 'File') { $script:FileLeft += $f.Target }
      if ($f.Detail -match '^File IP-guard$|^Servis IP-guard$') { $script:IpgFail += $f.Target }
      Tulis-Pesan "  GAGAL $($f.Kind): $($f.Target) ($($_.Exception.Message))" Red
    }
  }

  foreach ($f in $script:Findings | Where-Object { $_.Severity -eq 'HIGH' -and $_.Extra -is [hashtable] -and $_.Extra.Unit }) {
    if (Test-Path -LiteralPath $f.Target) {
      if ($script:FileLeft -notcontains $f.Target) { $script:FileLeft += $f.Target }
      Tulis-Pesan "  MASIH ADA folder malware: $($f.Target)" Red
    }
  }

  foreach ($f in $script:Findings | Where-Object { $_.Kind -eq 'File' -and $_.Detail -eq 'File driver dari servis yang dihapus.' }) {
    if ($log | Where-Object { $_.Target -eq $f.Target }) { continue }
    $i++
    $dest = Join-Path $qdir ("file-$i-" + (Split-Path $f.Target -Leaf) + '.quarantine')
    try { Move-Item -LiteralPath $f.Target -Destination $dest -Force -ErrorAction Stop; $log.Add(@{ Kind = 'File'; Target = $f.Target; Backup = $dest }) }
    catch { Tulis-Pesan "  File driver masih dikunci sistem, jalankan ulang setelah restart: $($f.Target)" Yellow }
  }

  if ($script:Findings | Where-Object { $_.Target -eq 'Konfirmasi izin Admin (UAC) dimatikan' }) {
    $uk = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    $i++
    $reg = Join-Path $qdir "reg-$i-uac.reg"
    try {
      & reg.exe export (UbahKe-PathRegExe $uk) $reg /y | Out-Null
      $lua = (Get-ItemProperty -LiteralPath $uk -ErrorAction SilentlyContinue).EnableLUA
      foreach ($n in 'ConsentPromptBehaviorAdmin', 'PromptOnSecureDesktop', 'EnableLUA') {
        $v = if ($n -eq 'ConsentPromptBehaviorAdmin') { 5 } else { 1 }
        Set-ItemProperty -LiteralPath $uk -Name $n -Value $v -Type DWord -ErrorAction Stop
      }
      $log.Add(@{ Kind = 'Reg'; Target = "$uk|ConsentPromptBehaviorAdmin"; Backup = $reg })
      Tulis-Pesan '  Konfirmasi izin Administrator (UAC) telah diaktifkan kembali. Restart PC agar berlaku.' Green
      if ($lua -eq 0) { Tulis-Pesan '  UAC sebelumnya mati total, sehingga PC wajib di-restart.' Yellow }
    } catch { Tulis-Pesan "  GAGAL mengaktifkan kembali UAC: $($_.Exception.Message)" Red }
  }

  $fwMap = @{ Domain = 'DomainProfile'; Private = 'StandardProfile'; Public = 'PublicProfile' }
  foreach ($f in @($script:Findings | Where-Object { $_.Severity -eq 'HIGH' -and $_.Extra -is [hashtable] -and $_.Extra.FwProfile })) {
    $pn = $f.Extra.FwProfile
    $i++
    $reg = Join-Path $qdir "reg-$i-fw.reg"
    $fk = "HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\$($fwMap[$pn])"
    try {
      & reg.exe export (UbahKe-PathRegExe $fk) $reg /y | Out-Null
      try { Set-NetFirewallProfile -Profile $pn -DefaultOutboundAction Allow -ErrorAction Stop } catch {}
      if (Test-Path -LiteralPath $fk) { Set-ItemProperty -LiteralPath $fk -Name DefaultOutboundAction -Value 0 -Type DWord -ErrorAction Stop }
      $pk = "HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\$($fwMap[$pn])"
      if ((Get-ItemProperty -LiteralPath $pk -ErrorAction SilentlyContinue).DefaultOutboundAction -eq 1) {
        Remove-ItemProperty -LiteralPath $pk -Name DefaultOutboundAction -ErrorAction Stop
      }
      $log.Add(@{ Kind = 'Reg'; Target = "$fk|DefaultOutboundAction"; Backup = $reg })
      Tulis-Pesan "  Firewall ($pn) dikembalikan ke pengaturan normal Windows (izinkan koneksi keluar)." Green
    } catch { Tulis-Pesan "  GAGAL memulihkan firewall ($pn): $($_.Exception.Message)" Red }
  }

  $fwOn = ((Get-Service MpsSvc -ErrorAction SilentlyContinue).Status -eq 'Running') -and ((Get-Service BFE -ErrorAction SilentlyContinue).Status -eq 'Running')
  if ($script:IpgHigh -and $fwOn -and -not ($script:SafeAuto -or $env:WAZIP_TEST_IPG_SAFE)) {
    $addr = @('27.124.41.0/24') + @($script:IpgSip | Where-Object { $_ -and $_ -notlike '27.124.41.*' })
    foreach ($dir in 'Outbound', 'Inbound') {
      $rn = "WAZip blokir server IP-guard ($dir)"
      if (Get-NetFirewallRule -DisplayName $rn -ErrorAction SilentlyContinue) { continue }
      try {
        New-NetFirewallRule -DisplayName $rn -Direction $dir -RemoteAddress $addr -Action Block -ErrorAction Stop | Out-Null
        $log.Add(@{ Kind = 'Firewall'; Target = $rn })
        Tulis-Pesan "  OK  Server IP-guard diblokir lewat Firewall ($dir): $($addr -join ', ')" Green
      } catch { Tulis-Pesan "  GAGAL memblokir server IP-guard: $($_.Exception.Message)" Red }
    }
  }

  if ($script:IpgPending) {
    $ncf = Join-Path $env:SystemRoot 'System32\netcfg.exe'
    if ($env:WAZIP_TEST_NO_NETCFG) { $ncf = Join-Path $env:SystemRoot 'WazNoSuchDir\netcfg.exe' }
    foreach ($n in $script:IpgNetSvc.Keys) {
      if (-not (Test-Path -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$n")) { continue }
      if (Test-Path -LiteralPath $ncf) {
        $out = [string](& $ncf -u $script:IpgNetComp[$n] 2>&1 | Out-String)
        if ($LASTEXITCODE) { Tulis-Pesan "  GAGAL melepas filter jaringan IP-guard $n ($($out.Trim()))" Yellow }
        else { Tulis-Pesan "  OK  Filter jaringan IP-guard dilepaskan: $n" Green }
        continue
      }
      try {
        $nb = @(try { Get-NetAdapterBinding -ComponentID $script:IpgNetComp[$n] -ErrorAction Stop | Where-Object { $_.Enabled } }
                catch { if ($_.CategoryInfo.Category -ne 'ObjectNotFound' -and "$_" -notmatch 'No MSFT_NetAdapterBinding') { throw } })
        if ($nb.Count) { $nb | Disable-NetAdapterBinding -ErrorAction Stop }
        Tulis-Pesan "  OK  Filter jaringan IP-guard dinonaktifkan pada semua koneksi: $n" Green
      } catch { Tulis-Pesan "  GAGAL menonaktifkan filter jaringan IP-guard $n" Yellow }
    }
  }

  Hentikan-EksekusiDariKarantina

  $mpc = Join-Path $env:ProgramFiles 'Windows Defender\MpCmdRun.exe'
  $semuaFolderScan = @(@($exclScan) + @($script:ExclRescan) | Where-Object { $_ } | Sort-Object -Unique)
  if ($semuaFolderScan.Count -and (Test-Path -LiteralPath $mpc)) {
    $n = 0
    foreach ($v in $semuaFolderScan) {
      $d = [Environment]::ExpandEnvironmentVariables($v).TrimEnd('\')
      if ($d -match '^[A-Za-z]:\\?$') { continue }
      foreach ($h in @(if ($d -match '[*?]') { Get-Item -Path $d -Force -ErrorAction SilentlyContinue } elseif (Test-Path -LiteralPath $d) { Get-Item -LiteralPath $d -Force -ErrorAction SilentlyContinue })) {
        try { Start-Process -FilePath $mpc -ArgumentList '-Scan', '-ScanType', '3', '-File', "`"$($h.FullName)`"" -WindowStyle Hidden -ErrorAction Stop; $n++ } catch {}
      }
    }
    if ($n) { Tulis-Pesan "  OK  Windows Defender diminta memindai $n lokasi yang sebelumnya dikecualikan." Green }
  }

  Set-Content -LiteralPath (Join-Path $script:QuarantineRoot 'last-fix.txt') -Value (Get-Date -Format o)
  $mf = Join-Path $qdir 'manifest.json'
  $log | ConvertTo-Json -Depth 4 | Out-File -Encoding UTF8 $mf
  $mf
}

function Jalankan-Pemulihan([string]$mf) {
  $items = Get-Content -Raw -LiteralPath $mf | ConvertFrom-Json
  $items = @($items | ForEach-Object { $_ })
  [array]::Reverse($items)
  foreach ($it in $items) {
    switch ($it.Kind) {
      'File' {
        try {
          if (Test-Path -LiteralPath $it.Target -PathType Leaf) { Remove-Item -LiteralPath $it.Target -Force }
          if (Test-Path -LiteralPath $it.Backup -PathType Container) { [IO.Directory]::Move($it.Backup, $it.Target) }
          else { [IO.File]::Move($it.Backup, $it.Target) }
          Tulis-Pesan "  Dipulihkan: $($it.Target)" Green
        } catch { Tulis-Pesan "  GAGAL memulihkan: $($it.Target) ($($_.Exception.Message))" Red }
      }
      'Reg'      { & reg.exe import $it.Backup | Out-Null; Tulis-Pesan "  Registry dipulihkan: $($it.Target)" Green }
      'DefExcl'  {
        if ($it.Type -eq 'Process') { Add-MpPreference -ExclusionProcess $it.Value } else { Add-MpPreference -ExclusionPath $it.Value }
        Tulis-Pesan "  Pengecualian Defender dipulihkan: $($it.Value)" Green
      }
      'Cert'     { Import-Certificate -FilePath $it.Backup -CertStoreLocation Cert:\LocalMachine\Root | Out-Null; Tulis-Pesan "  Sertifikat dipulihkan: $($it.Target)" Green }
      'Wmi'      { Tulis-Pesan "  Entri WMI tidak dipulihkan otomatis (salinan tersimpan di $($it.Backup)): $($it.Target)" Yellow }
      'Firewall' { Remove-NetFirewallRule -DisplayName $it.Target -ErrorAction SilentlyContinue; Tulis-Pesan "  Aturan blokir firewall dihapus: $($it.Target)" Green }
      'Task'     { Register-ScheduledTask -TaskPath $it.Path -TaskName $it.Name -Xml (Get-Content -Raw $it.Backup) | Out-Null; Tulis-Pesan "  Scheduled task dipulihkan: $($it.Target)" Green }
    }
  }
  Tulis-Pesan 'Pemulihan selesai. Silakan restart PC Anda.' Cyan
}

function Buat-SkripWinRe([string[]]$ipgSvcOff, [string[]]$ipgFileOff) {
  $b = New-Object System.Collections.Generic.List[string]
  foreach ($l in '@echo off', 'set D=%~d0', 'set CS=',
    'if not exist "%D%\Windows\System32\config\SYSTEM" (echo Instalasi Windows tidak ditemukan di %D% & pause & exit /b)',
    'reg load HKLM\WAZOFF "%D%\Windows\System32\config\SYSTEM" || (echo GAGAL membuka registry offline Windows. & pause & exit /b)',
    'for /f "tokens=3" %%a in (''reg query HKLM\WAZOFF\Select /v Current'') do set /a CS=%%a',
    'if not defined CS set CS=1',
    'set S=HKLM\WAZOFF\ControlSet00%CS%\Services') { $b.Add($l) }
  foreach ($n in @($script:SvcLeft) + $ipgSvcOff | Select-Object -Unique) { $b.Add("call :off `"$n`"") }
  if ($script:MeLeft) {
    foreach ($w in 'ManageEngine', 'UEMS', 'AdventNet', 'DesktopCentral', 'Zoho') {
      $b.Add("for /f `"tokens=5 delims=\`" %%a in ('reg query %S% /s /f $w /d ^| find `"HKEY_`"') do call :off `"%%a`"")
    }
    foreach ($w in 'MEARW', 'MEEDR', 'DCFA', 'uesAgent') {
      $b.Add("for /f `"tokens=5 delims=\`" %%a in ('reg query %S% /f $w /k ^| find `"HKEY_`"') do call :off `"%%a`"")
    }
  }
  $b.Add('reg unload HKLM\WAZOFF')
  $b.Add("mkdir `"%D%\$(Split-Path $script:QuarantineRoot -Leaf)\winre`" 2>nul")
  $namaKarantina = Split-Path $script:QuarantineRoot -Leaf
  $k = 0
  foreach ($t in @($script:FileLeft) + $ipgFileOff | Where-Object { $_ -match '^[A-Za-z]:\\' -and $_.Substring(0, 2) -ieq $env:SystemDrive } | Select-Object -Unique) {
    $k++; $rel = $t.Substring(2) -replace '%', '%%'
    $b.Add("move `"%D%$rel`" `"%D%\$namaKarantina\winre\$k-$((Split-Path $t -Leaf) -replace '%', '%%')`" && echo Dipindahkan: $rel")
  }
  if ($script:MeLeft) {
    $b.Add("if exist `"%D%\Program Files (x86)\ManageEngine`" move `"%D%\Program Files (x86)\ManageEngine`" `"%D%\$namaKarantina\winre\ManageEngine-x86`" && echo Dipindahkan: Program Files (x86)\ManageEngine")
    $b.Add("if exist `"%D%\Program Files\ManageEngine`" move `"%D%\Program Files\ManageEngine`" `"%D%\$namaKarantina\winre\ManageEngine-x64`" && echo Dipindahkan: Program Files\ManageEngine")
    $b.Add('reg load HKLM\WAZSW "%D%\Windows\System32\config\SOFTWARE" >nul && (call :delsw AdventNet & call :delsw ManageEngine & call :delsw WOW6432Node\AdventNet & call :delsw WOW6432Node\ManageEngine & reg unload HKLM\WAZSW)')
  }
  foreach ($l in 'echo.', 'echo SELESAI. Ketik exit, pilih Continue, lalu jalankan ulang pembersih di Windows normal.', 'pause', 'exit /b',
    ':off', "reg export `"%S%\%~1`" `"%D%\$namaKarantina\winre\svc-%~1.reg`" /y >nul 2>&1",
    'reg add "%S%\%~1" /v Start /t REG_DWORD /d 4 /f >nul && echo Dinonaktifkan: %~1', 'exit /b',
    ':delsw', 'reg query "HKLM\WAZSW\%~1" >nul 2>&1 || exit /b', 'set "N=%~1"', 'set "N=%N:\=-%"',
    "reg export `"HKLM\WAZSW\%~1`" `"%D%\$namaKarantina\winre\sw-%N%.reg`" /y >nul 2>&1",
    'reg delete "HKLM\WAZSW\%~1" /f >nul && echo Dihapus: %~1', 'exit /b') { $b.Add($l) }
  $winreBat = Join-Path $script:QuarantineRoot 'HAPUS-OFFLINE.bat'
  New-Item -ItemType Directory -Force -Path (Join-Path $script:QuarantineRoot 'winre') | Out-Null
  Set-Content -LiteralPath $winreBat -Encoding ASCII -Value $b -ErrorAction Stop
  $winreBat
}

# Menjeda BitLocker selama 2 kali reboot agar perubahan bcdedit Safe Mode tidak menjebak pengguna di layar kunci 48 digit.
function Jeda-BitLockerSementara {
  try {
    $v = Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop
    if ($v.ProtectionStatus -ne 'On') { return }
    Suspend-BitLocker -MountPoint $env:SystemDrive -RebootCount 2 -ErrorAction Stop | Out-Null
    Tulis-Pesan '  OK  BitLocker dijeda untuk 2 kali restart (aktif otomatis kembali setelahnya).' Green
  } catch {
    & manage-bde.exe -protectors -disable $env:SystemDrive -RebootCount 2 2>&1 | Out-Null
  }
}

function Cek-UpdateWindowsMenunggu {
  if ($env:WAZIP_TEST_SAFEAUTO_DRY) { return [bool]$env:WAZIP_TEST_UPDATEPENDING }
  $keys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending',
          'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\PackagesPending',
          'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
  foreach ($k in $keys) { if (Test-Path -LiteralPath $k) { return $true } }
  (Test-Path -LiteralPath (Join-Path $env:windir 'WinSxS\pending.xml'))
}

# Menyalin skrip utama beserta folder modul dan basis data driver lokal agar tetap utuh saat dijalankan dari RunOnce / Safe Mode.
function Salin-PaketKeKarantina {
  $tujuan = Join-Path $script:QuarantineRoot 'alat-pembersih'
  New-Item -ItemType Directory -Force -Path $tujuan | Out-Null
  if ($script:AppRoot -ne $tujuan) {
    Copy-Item -LiteralPath (Join-Path $script:AppRoot 'pembersih-wa-zip.ps1') -Destination (Join-Path $tujuan 'pembersih-wa-zip.ps1') -Force -ErrorAction Stop
    Copy-Item -Path (Join-Path $script:AppRoot 'modul') -Destination $tujuan -Recurse -Force -ErrorAction Stop
    if (Test-Path -LiteralPath (Join-Path $script:AppRoot 'data')) {
      Copy-Item -Path (Join-Path $script:AppRoot 'data') -Destination $tujuan -Recurse -Force -ErrorAction Stop
    }
  }
  Join-Path $tujuan 'pembersih-wa-zip.ps1'
}

function Tawarkan-RestartUpdate($meRemove) {
  $mark = Join-Path $script:QuarantineRoot 'update-restart.txt'
  $dry = $env:WAZIP_TEST_SAFEAUTO_DRY
  if (Test-Path -LiteralPath $mark) {
    Remove-Item -LiteralPath $mark -Force -ErrorAction SilentlyContinue
    if ($dry) { Add-Content -LiteralPath $dry -Value "update-still-pending $($script:Stamp)" }
    Tulis-Pesan 'Pembaruan Windows masih menunggu diselesaikan. Jendela Windows Update akan dibuka: klik Restart now, masuk ke Windows normal, lalu jalankan ulang alat ini.' Yellow
    if (-not $dry) { Start-Process 'ms-settings:windowsupdate' -ErrorAction SilentlyContinue }
    return
  }
  $ans = if ($dry -and $env:WAZIP_TEST_UPDRESTART) { $env:WAZIP_TEST_UPDRESTART } elseif ($env:WAZIP_NO_PROMPT) { '' } else {
    [string](Read-Host 'Ketik R lalu Enter untuk restart sekarang (alat ini akan lanjut berjalan otomatis setelah restart)')
  }
  if ("$ans".Trim() -ne 'R') {
    Tulis-Pesan 'INGAT: Safe Mode belum dijalankan. Pilih Start > Power > Update and restart terlebih dahulu, lalu jalankan ulang alat ini.' Yellow
    return
  }
  try {
    $copy = if ($dry) { Join-Path $script:QuarantineRoot 'alat-pembersih\pembersih-wa-zip.ps1' } else { Salin-PaketKeKarantina }
    $cmd = "powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$copy`" -Fix"
    if ($meRemove) { $cmd += ' -RemoveManageEngine' }
    if ($script:Owner) { $cmd += " -Owner $($script:Owner)" }
    if ($dry) { Add-Content -LiteralPath $dry -Value "update-restart $cmd"; Set-Content -LiteralPath $mark -Value $script:Stamp; return }
    Set-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce' -Name 'WAZipAfterUpdate' -Value $cmd -ErrorAction Stop
    Set-Content -LiteralPath $mark -Value $script:Stamp -ErrorAction Stop
  } catch {
    Tulis-Pesan "Gagal menyiapkan restart otomatis ($($_.Exception.Message)). Lakukan Start > Power > Update and restart secara manual." Red
    return
  }
  Tulis-Pesan 'PC akan restart untuk menuntaskan pembaruan Windows (5 sampai 20 menit, jangan matikan paksa). Setelah masuk kembali, alat ini otomatis melanjutkan pembersihan.' Yellow
  & "$env:windir\System32\UsoClient.exe" RestartDevice 2>&1 | Out-Null
  Start-Sleep -Seconds 30
  & shutdown.exe /r /t 30 2>&1 | Out-Null
}

function Mulai-SafeModeOtomatis($meRemove, [string]$pesanPemulihan) {
  $updPending = -not $script:SafeAuto -and (Cek-UpdateWindowsMenunggu)
  if (-not $updPending) { Remove-Item -LiteralPath (Join-Path $script:QuarantineRoot 'update-restart.txt') -Force -ErrorAction SilentlyContinue }
  if ($updPending) {
    Write-Host ''
    Tulis-Pesan 'Ada pembaruan Windows yang belum tuntas. Masuk ke Safe Mode saat update menggantung bisa memicu layar hitam pembatalan update.' Yellow
    if ($env:WAZIP_TEST_SAFEAUTO_DRY) { Add-Content -LiteralPath $env:WAZIP_TEST_SAFEAUTO_DRY -Value "update-pending $($script:Stamp)" }
    Tawarkan-RestartUpdate $meRemove
    return
  }
  $rk = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'
  $gagal = {
    param($sebab)
    Remove-ItemProperty -LiteralPath $rk -Name '*WAZipSafeMode' -ErrorAction SilentlyContinue
    Set-Content -LiteralPath $script:SafeQFile -Value "setup failed $(Get-Date -Format o): $sebab" -ErrorAction SilentlyContinue
    Tulis-Pesan "Gagal menyiapkan Safe Mode otomatis ($sebab). $pesanPemulihan" Red
  }
  if ($env:WAZIP_TEST_SAFEAUTO_FAIL) { & $gagal 'simulasi kegagalan bcdedit'; return }
  if ($env:WAZIP_TEST_SOPHOS -or (Get-Service -Name 'SophosED', 'Sophos Endpoint Defense Service' -ErrorAction SilentlyContinue)) {
    & $gagal 'diblokir proteksi Sophos Endpoint'; return
  }
  if ($env:WAZIP_TEST_SAFEAUTO_DRY) {
    Add-Content -LiteralPath $env:WAZIP_TEST_SAFEAUTO_DRY -Value "safeauto $($script:Stamp) $($script:Recur)"
    Set-Content -LiteralPath $script:SafeQFile -Value "queued $(Get-Date -Format o)" -ErrorAction SilentlyContinue
    return
  }
  try {
    $copy = Salin-PaketKeKarantina
    $cmd = "powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$copy`" -SafeAuto -Fix"
    if ($meRemove) { $cmd += ' -RemoveManageEngine' }
    if ($script:Owner) { $cmd += " -Owner $($script:Owner)" }
    if ($script:IpgPending) { Set-Content -LiteralPath (Join-Path $script:QuarantineRoot 'ipguard-safe-round.txt') -Value 1 -ErrorAction SilentlyContinue }
    # Awalan tanda bintang (*) membuat entri RunOnce dieksekusi juga saat di dalam Safe Mode.
    Set-ItemProperty -LiteralPath $rk -Name '*WAZipSafeMode' -Value $cmd -ErrorAction Stop
    Jeda-BitLockerSementara
    $bo = [string](& bcdedit.exe /set '{current}' safeboot minimal 2>&1 | Out-String)
    if ($LASTEXITCODE) { throw "bcdedit gagal: $($bo.Trim())" }
    $script:SafeQueued = $true
    Set-Content -LiteralPath $script:SafeQFile -Value "queued $(Get-Date -Format o)" -ErrorAction SilentlyContinue
  } catch {
    & $gagal ("$($_.Exception.Message)" -replace '\s+', ' ')
    return
  }
  $ipg = $script:IpgPending -or $script:IpgAgain
  $tunggu = if ($ipg) { 0 } else { 15 }
  Tulis-Pesan "PC akan restart ke Safe Mode dalam $tunggu detik. Masuk menggunakan PASSWORD akun Windows Anda (bukan PIN). Alat ini akan bekerja otomatis lalu kembali ke Windows normal." Yellow
  if (-not $ipg) { & shutdown.exe /r /f /t $tunggu; return }
  Hapus-SafeBootIpg
  & shutdown.exe /r /f /t 0
  $batas = (Get-Date).AddSeconds(10)
  while ((Get-Date) -lt $batas) { Hapus-SafeBootIpg; Start-Sleep -Milliseconds 100 }
}

function Tawarkan-AktifkanWindowsUpdate {
  if (-not $script:WuOff -or $script:SafeAuto -or $script:SafeQueued) { return }
  $test = $env:WAZIP_TEST_WUFIX
  if ($env:WAZIP_NO_PROMPT -and -not $test) { return }
  Tampil-Judul 'WINDOWS UPDATE NONAKTIF'
  Write-Host ''
  Tulis-Pesan 'Layanan Windows Update sedang dimatikan sehingga PC ini tidak menerima tambalan keamanan dari Microsoft.' White
  try { $Host.UI.RawUI.FlushInputBuffer() } catch {}
  $ans = if ($test) { 'Y' } else { [string](Read-Host '  Ketik Y lalu Enter untuk menyalakan kembali Windows Update (atau Enter untuk lewati)') }
  if ($ans.Trim() -ne 'Y') { return }
  $wp = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
  if (Test-Path -LiteralPath "Registry::$wp") {
    New-Item -ItemType Directory -Force -Path $script:QuarantineRoot | Out-Null
    $bak = Join-Path $script:QuarantineRoot ('windowsupdate-policies-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.reg')
    & reg.exe export $wp $bak /y 2>&1 | Out-Null
    $au = "Registry::$wp\AU"
    Remove-ItemProperty -LiteralPath $au -Name 'NoAutoUpdate' -ErrorAction SilentlyContinue
    foreach ($n in 'DisableWindowsUpdateAccess', 'DoNotConnectToWindowsUpdateInternetLocations', 'SetDisableUXWUAccess') {
      Remove-ItemProperty -LiteralPath "Registry::$wp" -Name $n -ErrorAction SilentlyContinue
    }
    $ws = [string](Get-ItemProperty -LiteralPath "Registry::$wp" -ErrorAction SilentlyContinue).WUServer
    if ($ws -match '(?i)^(https?://)?(127\.|localhost|0\.0\.0\.0|\[?::1)') {
      Remove-ItemProperty -LiteralPath $au -Name UseWUServer -ErrorAction SilentlyContinue
      foreach ($n in 'WUServer', 'WUStatusServer') { Remove-ItemProperty -LiteralPath "Registry::$wp" -Name $n -ErrorAction SilentlyContinue }
    }
    Tulis-Pesan "  Kebijakan pemblokir update dihapus (cadangan disimpan di: $bak)." Green
  }
  $gagal = @()
  foreach ($svc in 'wuauserv', 'BITS', 'UsoSvc', 'WaaSMedicSvc') {
    $key = "HKLM:\SYSTEM\CurrentControlSet\Services\$svc"
    $st = (Get-ItemProperty -LiteralPath $key -ErrorAction SilentlyContinue).Start
    if ($null -eq $st -or $st -ne 4) { continue }
    & sc.exe config $svc start= demand 2>&1 | Out-Null
    if ((Get-ItemProperty -LiteralPath $key -ErrorAction SilentlyContinue).Start -eq 4) {
      try { Set-ItemProperty -LiteralPath $key -Name Start -Value 3 -ErrorAction Stop } catch {}
    }
    if ((Get-ItemProperty -LiteralPath $key -ErrorAction SilentlyContinue).Start -eq 4 -and $svc -ne 'WaaSMedicSvc') { $gagal += $svc }
  }
  Start-Service -Name wuauserv -ErrorAction SilentlyContinue
  if ($gagal.Count) {
    Tulis-Pesan "  GAGAL mengaktifkan servis: $($gagal -join ', '). Restart PC lalu coba lagi." Red
  } else {
    Tulis-Pesan '  OK  Windows Update aktif kembali. Buka Settings > Windows Update > Check for updates.' Green
  }
}

# Panduan pemulihan 100% lokal (tanpa mengunduh installer eksternal) bila servis Windows Defender hilang total.
function Tampilkan-PanduanDefenderHilang {
  if (-not $script:DefMissing -or $script:SafeAuto -or $script:SafeQueued) { return }
  Tampil-Judul 'LAYANAN WINDOWS DEFENDER HILANG'
  Write-Host ''
  Tulis-Pesan 'Layanan antivirus bawaan Windows (WinDefend) tidak ditemukan di PC ini (sering terjadi pada Windows modifikasi/Lite atau dirusak malware).' Yellow
  Tulis-Pesan 'Untuk memperbaikinya secara lokal tanpa kehilangan data:' White
  Tulis-Pesan '  1. Jalankan perintah berikut di Terminal (Admin): DISM /Online /Cleanup-Image /RestoreHealth' Gray
  Tulis-Pesan '  2. Setelah selesai, jalankan: sfc /scannow' Gray
  Tulis-Pesan '  3. Restart PC dan jalankan semua pembaruan di Settings > Windows Update, atau pasang antivirus tepercaya.' Gray
}

function Simpan-RingkasanDiagnostikLokal {
  if (-not $script:Findings.Count) { return }
  try {
    $os = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
    $ringkasan = [ordered]@{
      versi       = $script:Version
      waktu       = (Get-Date -Format o)
      os          = "$($os.Caption) $($os.Version)".Trim()
      jenisPc     = if ($script:Owner) { $script:Owner } else { 'TidakDitentukan' }
      mode        = if ($script:SafeAuto) { 'SafeMode' } elseif ($script:Fix) { 'Perbaiki' } else { 'Pindai' }
      jumlah      = [ordered]@{
        bahaya     = @($script:Findings | Where-Object Severity -eq 'HIGH').Count
        peringatan = @($script:Findings | Where-Object Severity -eq 'WARN').Count
      }
      temuan      = @($script:Findings | ForEach-Object {
        [ordered]@{
          tingkat = $_.Severity
          jenis   = $_.Kind
          target  = (Samarkan-DataPribadi "$($_.Target)")
          detail  = (Samarkan-DataPribadi "$($_.Detail)")
        }
      })
      gagalPeriksa = @($script:NotChecked | ForEach-Object { Samarkan-DataPribadi $_ })
    }
    $outPath = Join-Path $script:QuarantineRoot "ringkasan-$($script:Stamp).json"
    $utf8 = New-Object Text.UTF8Encoding $false
    [IO.File]::WriteAllText($outPath, ($ringkasan | ConvertTo-Json -Depth 5), $utf8)
    Tulis-Pesan "Ringkasan diagnostik lokal (data pribadi disamarkan, tidak dikirim ke mana pun): $outPath" DarkGray
  } catch {}
}
