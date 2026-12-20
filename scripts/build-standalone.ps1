<#
.SYNOPSIS
    Builds the single-file standalone `dist\Byproc\Byproc.exe` containing
    `byproc-engine.exe`, `WinDivert.dll`, and `WinDivert64.sys` embedded inside.
    Users only need this one file — after clicking "Hizmet Olarak Kur" they can
    safely delete the downloaded `Byproc.exe`.
#>
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Push-Location $root
try {
    $wdDll = Join-Path $root "vendor\windivert\WinDivert.dll"
    $wdSys = Join-Path $root "vendor\windivert\WinDivert64.sys"
    if (-not (Test-Path $wdDll) -or -not (Test-Path $wdSys)) {
        throw "WinDivert files missing in vendor\windivert\. Run .\scripts\fetch-windivert.ps1 first."
    }

    Write-Host "[1/2] Building byproc-engine (release)..."
    cargo build --release -p byproc-engine
    if ($LASTEXITCODE -ne 0) { throw "byproc-engine release build failed" }

    Write-Host "[2/2] Building standalone single-file Byproc.exe (release, embedded-bundle)..."
    cargo build --release -p byproc-tray --features embedded-bundle
    if ($LASTEXITCODE -ne 0) { throw "standalone Byproc.exe release build failed" }

    $outDir = Join-Path $root "dist"
    New-Item -ItemType Directory -Path $outDir -Force | Out-Null
    $dst = Join-Path $outDir "Byproc.exe"
    Copy-Item (Join-Path $root "target\release\Byproc.exe") $dst -Force

    $sizeMb = [math]::Round((Get-Item $dst).Length / 1MB, 2)
    Write-Host "DONE: $dst ($sizeMb MiB, single self-contained file)"
}
finally {
    Pop-Location
}
