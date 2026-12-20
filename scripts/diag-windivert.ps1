<#
.SYNOPSIS
    Elevated WinDivert live-capture diagnosis for Byproc (Phase 2 follow-up).
    Run from an Administrator PowerShell (the caller script relaunches
    elevated). Writes everything to target\diag-report.txt:
      1) elevation self-check
      2) stale WinDivert service cleanup (SplitWire-Turkey leftovers)
      3) vendor DLL/SYS integrity, signatures, Mark-of-the-Web removal
      4) System/CodeIntegrity event log + Defender threat history (30 min)
      5) byproc-engine --diag-capture (per-layer raw Win32 error codes)
      6) nslookup discord.com (Phase 3 DoH planning data)
      7) live IPC check: capture_active + Toggle cycle + clean Shutdown
    Safe to re-run: every section is idempotent and failures are reported,
    never fatal to the remaining sections.
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent $PSScriptRoot
$reportPath = Join-Path $root 'target\diag-report.txt'
New-Item -ItemType Directory -Force -Path (Split-Path $reportPath) | Out-Null
'' | Set-Content -Path $reportPath -Encoding utf8

function Rep([string]$Text = '') {
    $Text | Out-File -FilePath $reportPath -Append -Encoding utf8
    Write-Host $Text
}

function RepCmd([string]$Title, [scriptblock]$Cmd) {
    Rep "--- $Title"
    try {
        $out = & $Cmd 2>&1
        foreach ($line in $out) { Rep "  $line" }
    }
    catch {
        Rep "  ERROR: $($_.Exception.Message)"
    }
}

Rep '=== Byproc WinDivert diagnosis ==='
Rep "time: $(Get-Date -Format o)"
Rep "root: $root"

# ---------------------------------------------------------------- 1. Elevation
Rep ''
Rep '## 1. Elevation'
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
Rep "IsElevatedAdmin=$isAdmin"
RepCmd 'whoami' { whoami.exe }

# ------------------------------------------------- 2. Stale WinDivert service
Rep ''
Rep '## 2. WinDivert service state / stale SplitWire cleanup'
RepCmd 'sc.exe query WinDivert (before)' { sc.exe query WinDivert }
RepCmd 'sc.exe qc WinDivert (before)' { sc.exe qc WinDivert }
$qcText = (& sc.exe qc WinDivert 2>&1 | Out-String)
if ($qcText -match 'SplitWire') {
    Rep 'FOUND: WinDivert service binary path points at SplitWire-Turkey -> stopping + deleting stale service.'
    RepCmd 'sc.exe stop WinDivert' { sc.exe stop WinDivert }
    Start-Sleep -Seconds 1
    RepCmd 'sc.exe delete WinDivert' { sc.exe delete WinDivert }
    Start-Sleep -Seconds 1
    RepCmd 'sc.exe query WinDivert (after delete, expect 1060)' { sc.exe query WinDivert }
}
else {
    Rep 'No SplitWire-pointing WinDivert service found (nothing deleted).'
}
RepCmd 'sc.exe query WinDivert1.4' { sc.exe query WinDivert1.4 }
RepCmd 'related processes' {
    Get-Process -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -like '*goodbye*' -or $_.Name -like '*splitwire*' -or $_.Name -like '*byproc*' } |
        Select-Object Id, ProcessName, Path | Format-Table -AutoSize | Out-String
}

# ------------------------------------------- 3. Vendor files: integrity/MOTW
Rep ''
Rep '## 3. Vendor DLL/SYS integrity + signatures + Mark-of-the-Web'
$vendor = Join-Path $root 'vendor\windivert'
foreach ($name in 'WinDivert.dll', 'WinDivert64.sys') {
    $f = Join-Path $vendor $name
    Rep "file: $f exists=$(Test-Path $f)"
    if (Test-Path $f) {
        $item = Get-Item $f
        Rep "  size=$($item.Length) fileVersion=$($item.VersionInfo.FileVersion) productVersion=$($item.VersionInfo.ProductVersion)"
        $sig = Get-AuthenticodeSignature $f
        Rep "  signatureStatus=$($sig.Status) signer=$($sig.SignerCertificate.Subject)"
        $zone = Get-Content -Path $f -Stream Zone.Identifier -ErrorAction SilentlyContinue
        Rep "  Zone.Identifier present=$([bool]$zone)"
        if ($zone) {
            Unblock-File -Path $f
            Rep '  -> Unblock-File applied'
        }
    }
}
$splitwireSys = Join-Path $env:LOCALAPPDATA 'SplitWire-Turkey\GoodbyeDPI\x86_64\WinDivert64.sys'
Rep "splitwire sys exists=$(Test-Path $splitwireSys) path=$splitwireSys"
if (Test-Path $splitwireSys) {
    $swItem = Get-Item $splitwireSys
    $swSig = Get-AuthenticodeSignature $splitwireSys
    Rep "  splitwire fileVersion=$($swItem.VersionInfo.FileVersion) signatureStatus=$($swSig.Status) signer=$($swSig.SignerCertificate.Subject)"
}

# ------------------------------------------------- 4. Event logs / Defender
Rep ''
Rep '## 4. System + CodeIntegrity events (last 30 min) / Defender history'
RepCmd 'System log SCM 7000/7026 (30 min)' {
    Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 7000, 7026; StartTime = (Get-Date).AddMinutes(-30) } -MaxEvents 10 -ErrorAction Stop |
        Select-Object TimeCreated, Id, ProviderName, Message | Format-List | Out-String
}
RepCmd 'CodeIntegrity operational (30 min)' {
    Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-CodeIntegrity/Operational'; StartTime = (Get-Date).AddMinutes(-30) } -MaxEvents 10 -ErrorAction Stop |
        Select-Object TimeCreated, Id, Message | Format-List | Out-String
}
RepCmd 'Get-MpThreatDetection (latest 5)' {
    Get-MpThreatDetection -ErrorAction Stop | Select-Object -First 5 InitialDetectionTime, ThreatID, Resources | Format-List | Out-String
}

# ------------------------------------------------------- 5. --diag-capture
Rep ''
Rep '## 5. byproc-engine --diag-capture (per-layer raw probe)'
$engineExe = Join-Path $root 'target\release\byproc-engine.exe'
RepCmd 'diag-capture' {
    & $engineExe --diag-capture --windivert-dir $vendor 2>&1
    Rep "  diag_exit_code=$LASTEXITCODE"
}

# ------------------------------------------------------------------- 6. DNS
Rep ''
Rep '## 6. DNS baseline'
RepCmd 'nslookup discord.com' { nslookup discord.com }

# ---------------------------------------------------------- 7. Live IPC check
Rep ''
Rep '## 7. Live capture_active check (elevated engine + IPC)'
RepCmd 'live engine + IPC flow' {
    $configExample = Join-Path $root 'config.example.toml'
    $outLog = Join-Path $root 'target\diag-engine-out.log'
    $errLog = Join-Path $root 'target\diag-engine-err.log'
    # Paths contain spaces (repo root) — Start-Process does not auto-quote.
    $eng = Start-Process -FilePath $engineExe -ArgumentList '--console', '--config', "`"$configExample`"", '--windivert-dir', "`"$vendor`"" -RedirectStandardOutput $outLog -RedirectStandardError $errLog -PassThru -NoNewWindow
    Start-Sleep -Seconds 3
    "engine_started pid=$($eng.Id) alive=$(-not $eng.HasExited)"
    $pipe = [System.IO.Pipes.NamedPipeClientStream]::new('.', 'byproc-ipc', [System.IO.Pipes.PipeDirection]::InOut)
    try {
        $pipe.Connect(5000)
        $reader = [System.IO.StreamReader]::new($pipe)
        $writer = [System.IO.StreamWriter]::new($pipe)
        $writer.AutoFlush = $true
        $writer.WriteLine('{"id":1,"request":{"type":"get_status"}}')
        $s1 = ($reader.ReadLine() | ConvertFrom-Json)
        "status backend=$($s1.response.payload.capture_backend) capture_active=$($s1.response.payload.capture_active) running=$($s1.response.payload.engine_running)"
        $writer.WriteLine('{"id":2,"request":{"type":"toggle_engine","payload":{"enabled":false}}}')
        $null = $reader.ReadLine()
        $writer.WriteLine('{"id":3,"request":{"type":"get_status"}}')
        $s2 = ($reader.ReadLine() | ConvertFrom-Json)
        "after_toggle_off capture_active=$($s2.response.payload.capture_active)"
        $writer.WriteLine('{"id":4,"request":{"type":"toggle_engine","payload":{"enabled":true}}}')
        $null = $reader.ReadLine()
        $writer.WriteLine('{"id":5,"request":{"type":"get_status"}}')
        $s3 = ($reader.ReadLine() | ConvertFrom-Json)
        "after_toggle_on capture_active=$($s3.response.payload.capture_active)"
        $writer.WriteLine('{"id":6,"request":{"type":"shutdown"}}')
        $null = $reader.ReadLine()
    }
    catch {
        "IPC_FLOW_ERROR: $($_.Exception.Message)"
    }
    finally {
        $pipe.Dispose()
        $exited = $eng.WaitForExit(10000)
        if ($exited) { "engine_exited=True code=$($eng.ExitCode)" } else { "engine_exited=False (killing)"; Stop-Process -Id $eng.Id -Force -ErrorAction SilentlyContinue }
    }
    '--- engine log (capture lines) ---'
    Get-Content $outLog, $errLog -ErrorAction SilentlyContinue |
        Select-String -Pattern 'capture|WinDivert|shutdown complete' | Select-Object -Last 8 | ForEach-Object { $_.Line }
}

Rep ''
Rep '=== DONE ==='
