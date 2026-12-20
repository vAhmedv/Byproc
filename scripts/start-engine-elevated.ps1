<#
.SYNOPSIS
    Start byproc-engine elevated with live WinDivert capture (Phase 2 live test).
    Idempotent: removes any stale WinDivert driver service registration,
    stops stale byproc-engine instances, then launches the engine in the
    background with logs in target\live-engine.log. All paths are absolute
    (derived from $PSScriptRoot) so the elevated process never depends on
    the inherited C:\Windows\System32 working directory.
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent $PSScriptRoot
$exe = Join-Path $root 'target\release\byproc-engine.exe'
$config = Join-Path $root 'config.example.toml'
$vendor = Join-Path $root 'vendor\windivert'
$logOut = Join-Path $root 'target\live-engine.log'
$logErr = Join-Path $root 'target\live-engine.err.log'

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Host 'ERROR: this script must run elevated (Administrator).'
    exit 1
}
Write-Host "elevated engine start from $root"

# Stale WinDivert driver service (e.g. left by other DPI tools): stop + delete
# so WinDivertOpen registers OUR vendored driver instead of colliding with it.
$q = (& sc.exe query WinDivert 2>&1 | Out-String)
if ($q -notmatch '1060') {
    Write-Host 'stale WinDivert service present -> stop + delete'
    & sc.exe stop WinDivert 2>&1 | ForEach-Object { Write-Host "  $_" }
    Start-Sleep -Seconds 1
    & sc.exe delete WinDivert 2>&1 | ForEach-Object { Write-Host "  $_" }
    # Wait until SCM has fully dropped the service object; starting the
    # engine immediately can race the deletion (WinDivertOpen -> 433).
    for ($i = 0; $i -lt 20; $i++) {
        $still = (& sc.exe query WinDivert 2>&1 | Out-String)
        if ($still -match '1060') { break }
        Start-Sleep -Milliseconds 250
    }
    Write-Host 'WinDivert service gone (1060) or timeout; proceeding'
}
else {
    Write-Host 'no stale WinDivert service (1060)'
}

# Stale engine instances would hold the IPC pipe.
Get-Process byproc-engine -ErrorAction SilentlyContinue | ForEach-Object {
    Write-Host "stopping stale byproc-engine pid=$($_.Id)"
    Stop-Process -Id $_.Id -Force
}
Start-Sleep -Milliseconds 500

# Paths contain spaces (repo root) — Start-Process does not auto-quote.
$p = Start-Process -FilePath $exe -ArgumentList '--console', '--config', "`"$config`"", '--windivert-dir', "`"$vendor`"" -RedirectStandardOutput $logOut -RedirectStandardError $logErr -NoNewWindow -PassThru
Write-Host "engine_started pid=$($p.Id)"
