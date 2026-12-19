# SPDX-License-Identifier: GPL-3.0-or-later

param(
    [Parameter(Mandatory = $true)]
    [string]$SevenZipExe,

    [Parameter(Mandatory = $true)]
    [string]$SfxModule,

    [Parameter(Mandatory = $true)]
    [ValidateSet("static", "dynamic")]
    [string]$Variant,

    [Parameter(Mandatory = $true)]
    [string]$Version,

    [Parameter(Mandatory = $true)]
    [string]$BinaryPath,

    [Parameter(Mandatory = $true)]
    [string]$OutputPath
)

$ErrorActionPreference = "Stop"
$repositoryRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$sevenZip = (Resolve-Path -LiteralPath $SevenZipExe).Path
$module = (Resolve-Path -LiteralPath $SfxModule).Path
$binary = (Resolve-Path -LiteralPath $BinaryPath).Path

$scratch = Join-Path ([System.IO.Path]::GetTempPath()) ("rnarchive-sfx-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $scratch | Out-Null
try {
    Copy-Item -LiteralPath $binary -Destination (Join-Path $scratch "rnarchive.exe") -Force
    foreach ($name in @("README.md", "LICENSE", "NOTICE", "THIRD_PARTY_LICENSES.md")) {
        Copy-Item -LiteralPath (Join-Path $repositoryRoot $name) -Destination (Join-Path $scratch $name) -Force
    }
    Copy-Item -LiteralPath (Join-Path $repositoryRoot "packaging\windows\7-Zip-LICENSE.txt") -Destination (Join-Path $scratch "7-Zip-LICENSE.txt") -Force

    $outputDirectory = Split-Path -Parent $OutputPath
    if ($outputDirectory -and -not (Test-Path -LiteralPath $outputDirectory)) {
        New-Item -ItemType Directory -Path $outputDirectory -Force | Out-Null
    }
    $output = [System.IO.Path]::GetFullPath($OutputPath)
    Push-Location $scratch
    try {
        & $sevenZip a -t7z "-sfx$module" $output "rnarchive.exe" "README.md" "LICENSE" "NOTICE" "THIRD_PARTY_LICENSES.md" "7-Zip-LICENSE.txt"
        if ($LASTEXITCODE -ne 0) {
            throw "7z.exe failed with exit code $LASTEXITCODE"
        }
    } finally {
        Pop-Location
    }
} finally {
    Remove-Item -LiteralPath $scratch -Recurse -Force -ErrorAction SilentlyContinue
}
