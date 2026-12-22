<#
.SYNOPSIS
    Pre-release live smoke test for Byproc (ForceDoh + NODATA + Multi-Target Auto-Tune + Clean Teardown).
.DESCRIPTION
    Must run elevated (Administrator). Automatically pauses ByprocService during
    the test and restores it on exit. Exits non-zero if any assertion fails.
#>
param(
    [string]$RepoRoot = (Split-Path -Parent $PSScriptRoot),
    [string]$OutFile = ""
)

$ErrorActionPreference = 'Stop'
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$tmpDir = Join-Path $env:TEMP ("byproc-smoke-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null

$cfgPath   = Join-Path $tmpDir "config.toml"
$engOut    = Join-Path $tmpDir "engine.out.log"
$engErr    = Join-Path $tmpDir "engine.err.log"
$engineExe = Join-Path $RepoRoot "target\release\byproc-engine.exe"
$wdDir     = Join-Path $RepoRoot "vendor\windivert"
$pipeName  = "byproc-ipc"

$report = New-Object System.Collections.Generic.List[string]
$failures = 0

function Record([bool]$Ok, [string]$Name, [string]$Detail) {
    $tag = if ($Ok) { "PASS" } else { "FAIL" }
    $line = "[$tag] $Name - $Detail"
    $report.Add($line)
    Write-Host $line
    if (-not $Ok) { $script:failures++ }
}

$script:reqId = 0
function Send-Ipc([string]$ReqType, $PayloadObj = $null) {
    $script:reqId++
    $req = @{ type = $ReqType }
    if ($null -ne $PayloadObj) { $req.payload = $PayloadObj }
    $env = @{ id = $script:reqId; request = $req }
    $jsonLine = $env | ConvertTo-Json -Compress -Depth 8

    $pipe = New-Object System.IO.Pipes.NamedPipeClientStream(".", $pipeName, [System.IO.Pipes.PipeDirection]::InOut)
    try {
        $pipe.Connect(3000)
        $bytes = $utf8NoBom.GetBytes($jsonLine + "`n")
        $pipe.Write($bytes, 0, $bytes.Length)
        $pipe.Flush()
        $reader = New-Object System.IO.StreamReader($pipe, $utf8NoBom)
        return $reader.ReadLine()
    } finally {
        $pipe.Dispose()
    }
}

$restartByprocSvc = $false
$proc = $null
try {
    if (-not (Test-Path $engineExe)) {
        throw "Missing $engineExe (run cargo build --release --workspace first)"
    }

    $bs = (sc.exe query ByprocService 2>&1 | Out-String)
    if ($bs -match "RUNNING|STOP_PENDING") {
        $restartByprocSvc = $true
        sc.exe stop ByprocService 2>$null | Out-Null
        for ($i = 0; $i -lt 30; $i++) {
            $b = (sc.exe query ByprocService 2>&1 | Out-String)
            if ($b -match "STOPPED") { break }
            Start-Sleep -Milliseconds 250
        }
    }
    $gd = (sc.exe query GoodbyeDPI 2>&1 | Out-String)
    if ($gd -match "RUNNING") {
        sc.exe stop GoodbyeDPI 2>$null | Out-Null
        Start-Sleep -Milliseconds 800
    }
    sc.exe stop WinDivert 2>$null | Out-Null
    sc.exe delete WinDivert 2>$null | Out-Null
    for ($i = 0; $i -lt 30; $i++) {
        $q = (sc.exe query WinDivert 2>&1 | Out-String)
        if ($q -match "1060") { break }
        Start-Sleep -Milliseconds 250
    }

    # Legacy max_payload = 1200 ensures large ClientHello bypass stays verified.
    $cfg = @"
version = 1
dns_mode = "force_doh"

[[rules]]
id = "curl-test"
name = "curl"
enabled = true
include_children = false
match_criteria = { type = "exact_name", exe_name = "curl.exe" }
mode = { type = "dpi_bypass", config = { split_mode = { payload_offset = 2 }, reverse_order = true, seqovl = 1, max_payload = 1200, quic_policy = "drop_initial" } }
"@
    [System.IO.File]::WriteAllText($cfgPath, $cfg, $utf8NoBom)

    $argList = @("--console", "--config", "`"$cfgPath`"", "--windivert-dir", "`"$wdDir`"")
    $proc = Start-Process -FilePath $engineExe -ArgumentList $argList -PassThru -WindowStyle Hidden -RedirectStandardOutput $engOut -RedirectStandardError $engErr

    $statusObj = $null
    for ($i = 0; $i -lt 40; $i++) {
        if ($proc.HasExited) { throw "engine exited early with code $($proc.ExitCode)" }
        try {
            $resp = Send-Ipc "get_status"
            if ($resp) {
                $statusObj = ($resp | ConvertFrom-Json).response.payload
                break
            }
        } catch {
            Start-Sleep -Milliseconds 250
        }
    }
    Record ($null -ne $statusObj -and $statusObj.capture_active -and $statusObj.dns_status -eq "force_doh") "IPC & Capture" "version=$($statusObj.engine_version) dns=$($statusObj.dns_status)"
    Record (-not [string]::IsNullOrEmpty($statusObj.engine_version)) "Engine Version Field" "engine_version=$($statusObj.engine_version)"

    # Wait for startup multi-target Auto-Tune.
    $doneLines = @()
    for ($i = 0; $i -lt 60; $i++) {
        Start-Sleep -Milliseconds 300
        $logsObj = (Send-Ipc "get_logs" | ConvertFrom-Json).response.payload
        if (-not $logsObj.autotune_running -and ($logsObj.lines | Where-Object { $_ -like "*Auto-Tune done:*" })) {
            $doneLines = $logsObj.lines
            break
        }
    }
    $winnerLine = ($doneLines | Where-Object { $_ -like "*Auto-Tune done:*" } | Select-Object -Last 1)
    Record ($winnerLine -like "*winner*") "Multi-Target Auto-Tune" "$winnerLine"

    $quicLine = ($doneLines | Where-Object { $_ -like "*QUIC probe:*" } | Select-Object -Last 1)
    Record (-not [string]::IsNullOrEmpty($quicLine)) "QUIC Auto-Tune Probe" "$quicLine"

    $stunLine = ($doneLines | Where-Object { $_ -like "*UDP/STUN check:*" } | Select-Object -Last 1)
    Record (-not [string]::IsNullOrEmpty($stunLine)) "UDP/STUN Auto-Tune Probe" "$stunLine"

    $flushLine = ($doneLines | Where-Object { $_ -like "*DNS cache flush*" } | Select-Object -Last 1)
    Record ($flushLine -like "*ok=true*") "DNS Cache Flush" "$flushLine"

    $curlDiscord = & curl.exe -4 -s -o NUL -w "%{http_code}" --max-time 8 https://discord.com 2>&1
    Record ($LASTEXITCODE -eq 0 -and $curlDiscord -eq "200") "HTTPS discord.com" "HTTP=$curlDiscord exit=$LASTEXITCODE"

    $curlUpdates = & curl.exe -4 -s -o NUL -w "%{http_code}" --max-time 8 https://updates.discord.com 2>&1
    Record ($LASTEXITCODE -eq 0 -and [int]$curlUpdates -gt 0) "HTTPS updates.discord.com" "HTTP=$curlUpdates exit=$LASTEXITCODE"

    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    $null = & nslookup.exe -type=A updates.discord.com 1.1.1.1 2>&1
    $null = & nslookup.exe -type=AAAA updates.discord.com 1.1.1.1 2>&1
    $ErrorActionPreference = $prevEap

    $finalLogs = (Send-Ipc "get_logs" | ConvertFrom-Json).response.payload.lines
    $dohA = ($finalLogs | Where-Object { $_ -like "*DoH reply: updates.discord.com qtype=1 rcode=0*" } | Select-Object -First 1)
    $dohAAAA = ($finalLogs | Where-Object { $_ -like "*DoH reply: updates.discord.com qtype=28 rcode=0 an=0*" } | Select-Object -First 1)
    Record ($null -ne $dohA) "DoH A Answer" "$dohA"
    Record ($null -ne $dohAAAA) "DoH AAAA NODATA (no ISP leak)" "$dohAAAA"

    $metrics = (Send-Ipc "get_metrics" | ConvertFrom-Json).response.payload
    $sendFailSum = ($metrics.per_rule | Measure-Object -Property send_failures -Sum).Sum
    Record ($sendFailSum -eq 0) "Zero WinDivertSend Failures" "send_failures=$sendFailSum"

    $null = Send-Ipc "shutdown"
    if (-not $proc.WaitForExit(8000)) { $proc.Kill() }
} catch {
    Record $false "Smoke Test Exception" "$($_.Exception.Message)"
    if ($proc -and -not $proc.HasExited) {
        try { Send-Ipc "shutdown" | Out-Null } catch {}
        if (-not $proc.WaitForExit(4000)) { try { $proc.Kill() } catch {} }
    }
} finally {
    Start-Sleep -Milliseconds 500
    $wdAfter = (sc.exe query WinDivert 2>&1 | Out-String)
    Record ($wdAfter -match "1060") "Clean Teardown (WinDivert == 1060)" "gone=$($wdAfter -match '1060')"
    if ($restartByprocSvc) {
        sc.exe start ByprocService 2>$null | Out-Null
        $report.Add("[INFO] ByprocService restored")
    }
    Remove-Item -Recurse -Force $tmpDir -ErrorAction SilentlyContinue
    if ($OutFile -ne "") {
        [System.IO.File]::WriteAllLines($OutFile, $report, $utf8NoBom)
    }
}

if ($failures -gt 0) { exit 1 }
exit 0
