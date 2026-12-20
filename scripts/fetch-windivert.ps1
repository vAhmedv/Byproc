<#
.SYNOPSIS
    Downloads the official WinDivert 2.2.2 x64 binary package, verifies its
    SHA256 hash, and installs WinDivert.dll / WinDivert64.sys (plus the C
    header and license) into vendor\windivert.

.DESCRIPTION
    - Source of truth: the official ReQrypt download page
      (https://reqrypt.org/windivert.html -> download/WinDivert-2.2.2-A.zip).
    - The expected SHA256 below is pinned from that official artifact.
      Override with -ExpectedSha256 only after verifying a new release
      through the official channel, and update the pin in the same commit.
    - Binaries are git-ignored (.gitignore: /vendor/windivert/*.dll|*.sys);
      this script is the only supported way to populate that folder.
    - Aborts (non-zero exit) on any download, hash, or layout mismatch.
      Nothing is copied into the destination unless verification passes.

.PARAMETER Url
    Download URL of the WinDivert binary zip.

.PARAMETER ExpectedSha256
    SHA256 (hex) the downloaded zip must match.

.PARAMETER Destination
    Folder that receives WinDivert.dll, WinDivert64.sys, windivert.h, LICENSE*.

.EXAMPLE
    .\scripts\fetch-windivert.ps1
#>
[CmdletBinding()]
param(
    [string]$Url = "https://reqrypt.org/download/WinDivert-2.2.2-A.zip",
    [string]$ExpectedSha256 = "63cb41763bb4b20f600b6de04e991a9c2be73279e317d4d82f237b150c5f3f15",
    [string]$Destination = (Join-Path $PSScriptRoot "..\vendor\windivert")
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# Windows PowerShell 5.1 defaults to TLS 1.0/1.1; the download needs TLS 1.2.
[Net.ServicePointManager]::SecurityProtocol = `
    [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

$Destination = [System.IO.Path]::GetFullPath($Destination)
$work = Join-Path $env:TEMP ("byproc-windivert-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $work -Force | Out-Null

try {
    $zipPath = Join-Path $work "windivert.zip"
    Write-Host "Downloading $Url"
    Invoke-WebRequest -Uri $Url -OutFile $zipPath -UseBasicParsing

    $actual = (Get-FileHash -Algorithm SHA256 -Path $zipPath).Hash.ToLowerInvariant()
    $expected = $ExpectedSha256.ToLowerInvariant()
    if ($actual -ne $expected) {
        throw "SHA256 mismatch. Expected '$expected', actual '$actual'. Aborting; nothing was installed."
    }
    Write-Host "SHA256 verified: $actual"

    $extractPath = Join-Path $work "extract"
    Expand-Archive -Path $zipPath -DestinationPath $extractPath -Force

    # Zip layout: <root>\x64\WinDivert.dll, <root>\x64\WinDivert64.sys,
    # <root>\include\windivert.h, <root>\LICENSE. Locate by name so minor
    # layout changes fail loudly instead of copying the wrong files.
    $driver = Get-ChildItem -Path $extractPath -Recurse -Filter "WinDivert64.sys" |
        Select-Object -First 1
    if ($null -eq $driver) { throw "WinDivert64.sys not found in archive. Aborting." }
    $dll = Join-Path $driver.DirectoryName "WinDivert.dll"
    if (-not (Test-Path $dll)) { throw "WinDivert.dll not found next to the driver. Aborting." }
    $header = Get-ChildItem -Path $extractPath -Recurse -Filter "windivert.h" |
        Select-Object -First 1
    $licenses = @(Get-ChildItem -Path $extractPath -Recurse -Filter "LICENSE*" |
        Where-Object { -not $_.PSIsContainer })

    New-Item -ItemType Directory -Path $Destination -Force | Out-Null
    Copy-Item -Path $dll -Destination $Destination -Force
    Copy-Item -Path $driver.FullName -Destination $Destination -Force
    if ($null -ne $header) {
        Copy-Item -Path $header.FullName -Destination $Destination -Force
    }
    foreach ($license in $licenses) {
        Copy-Item -Path $license.FullName -Destination $Destination -Force
    }

    Write-Host "Installed into $Destination :"
    Get-ChildItem -Path $Destination -File |
        ForEach-Object { Write-Host ("  {0} ({1} bytes)" -f $_.Name, $_.Length) }
}
finally {
    if (Test-Path $work) {
        Remove-Item -Path $work -Recurse -Force
    }
}
