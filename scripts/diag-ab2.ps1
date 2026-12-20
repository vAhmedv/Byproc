<#
.SYNOPSIS
    A/B packet comparison v2: GoodbyeDPI -5 vs Byproc (auto-tune probes +
    curl), observed with Byproc's own passive WinDivert sniffer
    (--diag-sniff) because pktmon cannot see WinDivert-reinjected Tx
    packets. Elevated only. Writes target\diag-ab2-report.txt and raw
    sniff logs target\ab-sniff-goodbyedpi.log / target\ab-sniff-byproc.log.
    Cleans up: GoodbyeDPI stopped, WinDivert service deleted (1060),
    Byproc engine shut down via IPC. Idempotent.
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent $PSScriptRoot
$report = Join-Path $root 'target\diag-ab2-report.txt'
New-Item -ItemType Directory -Force -Path (Split-Path $report) | Out-Null
'' | Set-Content -Path $report -Encoding utf8

function Rep([string]$Text = '') {
    $Text | Out-File -FilePath $report -Append -Encoding utf8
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

function Wait-WinDivertGone([int]$Seconds = 8) {
    for ($i = 0; $i -lt ($Seconds * 4); $i++) {
        $q = (& sc.exe query WinDivert 2>&1 | Out-String)
        if ($q -match '1060') { return $true }
        Start-Sleep -Milliseconds 250
    }
    return $false
}

function Clean-WinDivertService {
    & sc.exe stop WinDivert 2>&1 | Out-String | ForEach-Object { Rep "  $_" }
    & sc.exe delete WinDivert 2>&1 | Out-String | ForEach-Object { Rep "  $_" }
    Rep "WinDivert service gone (1060): $(Wait-WinDivertGone)"
}

function Append-SniffLog([string]$Path, [string]$Label) {
    Rep "--- sniff log $Label ($Path)"
    if (Test-Path $Path) {
        Get-Content $Path | ForEach-Object { Rep "  $_" }
    }
    else {
        Rep '  (missing)'
    }
}

$engineExe = Join-Path $root 'target\release\byproc-engine.exe'
$config = Join-Path $root 'config.example.toml'
$vendor = Join-Path $root 'vendor\windivert'
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
Rep '=== A/B v2: GoodbyeDPI -5 vs Byproc (sniffer) ==='
Rep "time: $(Get-Date -Format o) elevated=$isAdmin"

# ------------------------------------------------------------ Phase A: goodbye
Rep ''
Rep '## Phase A: GoodbyeDPI -5'
Clean-WinDivertService
RepCmd 'start GoodbyeDPI service' { Start-Service GoodbyeDPI; Get-Service GoodbyeDPI }
Start-Sleep -Seconds 2
$sniffA = Join-Path $root 'target\ab-sniff-goodbyedpi.log'
$snifferA = Start-Process -FilePath $engineExe -ArgumentList '--diag-sniff', '40', '--windivert-dir', "`"$vendor`"" -RedirectStandardOutput $sniffA -RedirectStandardError (Join-Path $root 'target\ab-sniff-goodbyedpi.err.log') -PassThru -NoNewWindow
Rep "sniffer A pid=$($snifferA.Id)"
Start-Sleep -Seconds 2
RepCmd 'curl discord.com under GoodbyeDPI' {
    & curl.exe -4 -sS -o NUL -w "HTTP=%{http_code} exit=%{exitcode} tls=%{time_appconnect}s`n" --max-time 6 https://discord.com
    "curl_exit=$LASTEXITCODE"
}
RepCmd 'curl gateway.discord.gg under GoodbyeDPI' {
    & curl.exe -4 -sS -o NUL -w "HTTP=%{http_code} exit=%{exitcode} tls=%{time_appconnect}s`n" --max-time 6 https://gateway.discord.gg
    "curl_exit2=$LASTEXITCODE"
}
Rep '--- interleave proof: stop GoodbyeDPI, curl again (expect RST), restart, curl again (expect 200) ---'
RepCmd 'stop GoodbyeDPI' { Stop-Service GoodbyeDPI -Force -ErrorAction SilentlyContinue; Get-Service GoodbyeDPI }
Start-Sleep -Seconds 2
RepCmd 'curl discord.com WITHOUT GoodbyeDPI (expect reset)' {
    & curl.exe -4 -sS -o NUL -w "HTTP=%{http_code} exit=%{exitcode} tls=%{time_appconnect}s`n" --max-time 6 https://discord.com
    "curl_exit_nogdpi=$LASTEXITCODE"
}
RepCmd 'restart GoodbyeDPI, curl again' {
    Start-Service GoodbyeDPI
    Start-Sleep -Seconds 2
    & curl.exe -4 -sS -o NUL -w "HTTP=%{http_code} exit=%{exitcode} tls=%{time_appconnect}s`n" --max-time 6 https://discord.com
    "curl_exit_gdpi2=$LASTEXITCODE"
}
$null = $snifferA.WaitForExit(50000)
Rep "sniffer A exited=$(-not $snifferA.HasExited -eq $false)"
Append-SniffLog $sniffA 'goodbyedpi'
RepCmd 'stop GoodbyeDPI service' { Stop-Service GoodbyeDPI -Force -ErrorAction SilentlyContinue; Get-Service GoodbyeDPI }
Clean-WinDivertService

# -------------------------------------------------------------- Phase B: byproc
Rep ''
Rep '## Phase B: Byproc (auto-tune probes + curl, sniffed)'
Get-Process byproc-engine -ErrorAction SilentlyContinue | ForEach-Object {
    Rep "stopping stale byproc-engine pid=$($_.Id)"
    Stop-Process -Id $_.Id -Force
}
Start-Sleep -Milliseconds 500
$sniffB = Join-Path $root 'target\ab-sniff-byproc.log'
$snifferB = Start-Process -FilePath $engineExe -ArgumentList '--diag-sniff', '40', '--windivert-dir', "`"$vendor`"" -RedirectStandardOutput $sniffB -RedirectStandardError (Join-Path $root 'target\ab-sniff-byproc.err.log') -PassThru -NoNewWindow
Rep "sniffer B pid=$($snifferB.Id)"
Start-Sleep -Seconds 2
$outLog = Join-Path $root 'target\diag-ab2-engine-out.log'
$errLog = Join-Path $root 'target\diag-ab2-engine-err.log'
$eng = Start-Process -FilePath $engineExe -ArgumentList '--console', '--config', "`"$config`"", '--windivert-dir', "`"$vendor`"" -RedirectStandardOutput $outLog -RedirectStandardError $errLog -PassThru -NoNewWindow
Rep "byproc engine pid=$($eng.Id)"
Start-Sleep -Seconds 4
function Send-Ipc2($pipe, $reader, $writer, $json) {
    $writer.WriteLine($json)
    return ($reader.ReadLine() | ConvertFrom-Json)
}
try {
    $pipe = [System.IO.Pipes.NamedPipeClientStream]::new('.', 'byproc-ipc', [System.IO.Pipes.PipeDirection]::InOut)
    $pipe.Connect(5000)
    $reader = [System.IO.StreamReader]::new($pipe)
    $writer = [System.IO.StreamWriter]::new($pipe)
    $writer.AutoFlush = $true
    $at = Send-Ipc2 $pipe $reader $writer '{"id":1,"request":{"type":"run_auto_tune"}}'
    Rep "AUTOTUNE type=$($at.response.type) msg=$($at.response.payload.message)"
    $m = Send-Ipc2 $pipe $reader $writer '{"id":2,"request":{"type":"get_metrics"}}'
    $m.response.payload.per_rule | ForEach-Object {
        Rep "metrics rule=$($_.rule_id) modified=$($_.packets_modified) quic=$($_.quic_dropped) udp_fakes=$($_.udp_fakes_sent) send_failures=$($_.send_failures) flows=$($_.active_flows)"
    }
    $pipe.Dispose()
}
catch {
    Rep "IPC autotune failed: $($_.Exception.Message)"
}
RepCmd 'curl discord.com under Byproc (passthrough expected: curl not in rules)' {
    & curl.exe -4 -sS -o NUL -w "HTTP=%{http_code} exit=%{exitcode} tls=%{time_appconnect}s`n" --max-time 6 https://discord.com
    "curl_exit=$LASTEXITCODE"
}
Start-Sleep -Seconds 1
$null = $snifferB.WaitForExit(45000)
Append-SniffLog $sniffB 'byproc'
RepCmd 'engine log (capture lines)' {
    Get-Content $outLog, $errLog -ErrorAction SilentlyContinue |
        Select-String -Pattern 'capture|WinDivert|auto-tune|diagnosis' | Select-Object -Last 12 | ForEach-Object { $_.Line }
}
# IPC shutdown (clean engine exit)
try {
    $pipe = [System.IO.Pipes.NamedPipeClientStream]::new('.', 'byproc-ipc', [System.IO.Pipes.PipeDirection]::InOut)
    $pipe.Connect(5000)
    $writer = [System.IO.StreamWriter]::new($pipe)
    $writer.AutoFlush = $true
    $writer.WriteLine('{"id":9,"request":{"type":"shutdown"}}')
    Start-Sleep -Milliseconds 300
    $pipe.Dispose()
    Rep 'IPC shutdown sent'
}
catch {
    Rep "IPC shutdown failed: $($_.Exception.Message) (killing engine)"
    Stop-Process -Id $eng.Id -Force -ErrorAction SilentlyContinue
}
$exited = $eng.WaitForExit(10000)
Rep "byproc engine exited=$exited"
if (-not $exited) { Stop-Process -Id $eng.Id -Force -ErrorAction SilentlyContinue }
Clean-WinDivertService
RepCmd 'final state' {
    "byproc-engine procs=$(@(Get-Process byproc-engine -ErrorAction SilentlyContinue).Count)"
    "GoodbyeDPI service: $((Get-Service GoodbyeDPI -ErrorAction SilentlyContinue).Status)"
    & sc.exe query WinDivert 2>&1
}
Rep ''
Rep '=== DONE ==='
