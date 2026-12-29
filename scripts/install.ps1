# RemMap standalone binary installer for Windows x86_64 (verifies SHA-256 checksum).
# Usage:
#   irm https://raw.githubusercontent.com/remmapai/remmap/main/scripts/install.ps1 | iex
$ErrorActionPreference = 'Stop'

$Repo = 'remmapai/remmap'
$Version = if ($env:REMMAP_VERSION) { $env:REMMAP_VERSION } else { 'latest' }
$InstallDir = if ($env:REMMAP_INSTALL_DIR) { $env:REMMAP_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA 'remmap' }
$Asset = 'remmap-windows-x86_64.exe'

if ($Version -eq 'latest') {
    $BaseUrl = "https://github.com/$Repo/releases/latest/download"
} else {
    if (-not $Version.StartsWith('v')) { $Version = "v$Version" }
    $BaseUrl = "https://github.com/$Repo/releases/download/$Version"
}

$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("remmap-install-" + [System.Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $TmpDir -Force | Out-Null

try {
    $BinTmp = Join-Path $TmpDir $Asset
    $SumsTmp = Join-Path $TmpDir 'SHA256SUMS.txt'

    Write-Host "Downloading $Asset and SHA256SUMS.txt..."
    Invoke-WebRequest -Uri "$BaseUrl/$Asset" -OutFile $BinTmp -UseBasicParsing
    Invoke-WebRequest -Uri "$BaseUrl/SHA256SUMS.txt" -OutFile $SumsTmp -UseBasicParsing

    $Expected = $null
    foreach ($line in Get-Content $SumsTmp) {
        if ($line -match '^([0-9a-fA-F]{64})\s+\*?(.+)$') {
            if ($Matches[2].Trim() -eq $Asset) {
                $Expected = $Matches[1].ToLowerInvariant()
                break
            }
        }
    }
    if (-not $Expected) {
        throw "Checksum entry for $Asset not found in SHA256SUMS.txt"
    }

    $Actual = (Get-FileHash -Path $BinTmp -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($Actual -ne $Expected) {
        throw "Checksum mismatch for $Asset! expected=$Expected actual=$Actual"
    }

    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    $Dest = Join-Path $InstallDir 'remmap.exe'
    Move-Item -Path $BinTmp -Destination $Dest -Force

    Write-Host "Verified SHA-256 and installed remmap to $Dest"
    & $Dest --version
} finally {
    Remove-Item -Path $TmpDir -Recurse -Force -ErrorAction SilentlyContinue
}
