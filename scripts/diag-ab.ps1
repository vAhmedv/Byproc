<#
.SYNOPSIS
    A/B packet comparison: GoodbyeDPI -5 (reference) vs Byproc live capture,
    for the same curl to discord.com, captured with pktmon simultaneously.
    Elevated only. Writes target\diag-ab-report.txt and full packet text
    dumps target\ab-goodbyedpi.txt / target\ab-byproc.txt. Cleans up after
    itself: GoodbyeDPI service stopped, WinDivert service deleted (1060),
    Byproc engine shut down via IPC. Idempotent and failure-tolerant.
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent $PSScriptRoot
$report = Join-Path $root 'target\diag-ab-report.txt'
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
    $gone = Wait-WinDivertGone
    Rep "WinDivert service gone (1060): $gone"
}

function Start-PktCapture([string]$Tag) {
    & pktmon stop 2>&1 | Out-Null
    & pktmon filter remove 2>&1 | Out-Null
    $f = & pktmon filter add Discord443 -p 443 -t TCP 2>&1
    Rep "pktmon filter add: $f"
    $etl = Join-Path $root "target\ab-$Tag.etl"
    Remove-Item $etl -ErrorAction SilentlyContinue
    $s = & pktmon start --capture --pkt-size 256 --file-size 32 -f $etl 2>&1
    Rep "pktmon start ($Tag): $s"
    return $etl
}

function Stop-PktCapture([string]$Etl, [string]$Tag) {
    & pktmon stop 2>&1 | Out-Null
    $txt = Join-Path $root "target\ab-$Tag.txt"
    Remove-Item $txt -ErrorAction SilentlyContinue
    & pktmon etl2txt $Etl -o $txt 2>&1 | Out-Null
    Rep "pktmon text: $txt exists=$(Test-Path $txt)"
    if (Test-Path $txt) {
        $hits = Get-Content $txt | Select-String -Pattern '162\.159\.|443' | Select-Object -First 120
        foreach ($h in $hits) { Rep "  PKT $h" }
    }
    & pktmon filter remove 2>&1 | Out-Null
}

Rep '=== Byproc vs GoodbyeDPI -5 packet A/B ==='
Rep "time: $(Get-Date -Format o)"
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
Rep "IsElevatedAdmin=$isAdmin"

# ------------------------------------------------------------ Phase A: goodbye
Rep ''
Rep '## Phase A: GoodbyeDPI -5 reference'
Clean-WinDivertService
RepCmd 'start GoodbyeDPI service' { Start-Service GoodbyeDPI; Get-Service GoodbyeDPI }
Start-Sleep -Seconds 3
RepCmd 'curl discord.com under GoodbyeDPI (pre-capture sanity)' {
    & curl.exe -4 -sS -o NUL -w "HTTP=%{http_code} exit=%{exitcode} tls=%{time_appconnect}s`n" --max-time 6 https://discord.com
    "curl_exit=$LASTEXITCODE"
}
$etlA = Start-PktCapture 'goodbyedpi'
RepCmd 'curl discord.com under GoodbyeDPI (captured)' {
    & curl.exe -4 -sS -o NUL -w "HTTP=%{http_code} exit=%{exitcode} tls=%{time_appconnect}s`n" --max-time 6 https://discord.com
    "curl_exit=$LASTEXITCODE"
}
Start-Sleep -Seconds 1
Stop-PktCapture $etlA 'goodbyedpi'
RepCmd 'stop GoodbyeDPI service' { Stop-Service GoodbyeDPI -Force -ErrorAction SilentlyContinue; Get-Service GoodbyeDPI }
Clean-WinDivertService

# -------------------------------------------------------------- Phase B: byproc
Rep ''
Rep '## Phase B: Byproc live capture'
$engineExe = Join-Path $root 'target\release\byproc-engine.exe'
$config = Join-Path $root 'config.example.toml'
$vendor = Join-Path $root 'vendor\windivert'
Get-Process byproc-engine -ErrorAction SilentlyContinue | ForEach-Object {
    Rep "stopping stale byproc-engine pid=$($_.Id)"
    Stop-Process -Id $_.Id -Force
}
Start-Sleep -Milliseconds 500
$outLog = Join-Path $root 'target\diag-ab-engine-out.log'
$errLog = Join-Path $root 'target\diag-ab-engine-err.log'
$eng = Start-Process -FilePath $engineExe -ArgumentList '--console', '--config', "`"$config`"", '--windivert-dir', "`"$vendor`"" -RedirectStandardOutput $outLog -RedirectStandardError $errLog -PassThru -NoNewWindow
Rep "byproc engine started pid=$($eng.Id)"
Start-Sleep -Seconds 4
$etlB = Start-PktCapture 'byproc'
RepCmd 'curl discord.com under Byproc (captured)' {
    & curl.exe -4 -sS -o NUL -w "HTTP=%{http_code} exit=%{exitcode} tls=%{time_appconnect}s`n" --max-time 6 https://discord.com
    "curl_exit=$LASTEXITCODE"
}
Start-Sleep -Seconds 1
Stop-PktCapture $etlB 'byproc'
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
    $writer.WriteLine('{"id":1,"request":{"type":"shutdown"}}')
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
