# SPDX-License-Identifier: GPL-3.0-or-later

param(
    [Parameter(Mandatory = $true)]
    [string]$WixBin,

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
$templatePath = Join-Path $PSScriptRoot "rnarchive.wxs"
$candle = Join-Path $WixBin "candle.exe"
$light = Join-Path $WixBin "light.exe"

if (-not (Test-Path -LiteralPath $candle) -or -not (Test-Path -LiteralPath $light)) {
    throw "WiX candle.exe/light.exe not found under $WixBin"
}

if ($Variant -eq "static") {
    $productName = "RNarchive Static CRT"
    $installDirName = "RNarchive Static CRT"
    $upgradeCode = "{89D04160-05AB-4287-8CF6-31970E7ED2BA}"
} else {
    $productName = "RNarchive Dynamic CRT"
    $installDirName = "RNarchive Dynamic CRT"
    $upgradeCode = "{D683A853-19BF-484A-A522-67F321A059EF}"
}

function ConvertTo-XmlText([string]$value) {
    return [System.Security.SecurityElement]::Escape($value)
}

$binary = (Resolve-Path -LiteralPath $BinaryPath).Path
$readme = (Resolve-Path -LiteralPath (Join-Path $repositoryRoot "README.md")).Path
$license = (Resolve-Path -LiteralPath (Join-Path $repositoryRoot "LICENSE")).Path
$notice = (Resolve-Path -LiteralPath (Join-Path $repositoryRoot "NOTICE")).Path
$thirdPartyLicenses = (Resolve-Path -LiteralPath (Join-Path $repositoryRoot "THIRD_PARTY_LICENSES.md")).Path

$content = Get-Content -LiteralPath $templatePath -Raw
$content = $content.Replace("@PRODUCT_NAME@", (ConvertTo-XmlText $productName))
$content = $content.Replace("@INSTALL_DIR_NAME@", (ConvertTo-XmlText $installDirName))
$content = $content.Replace("@VERSION@", (ConvertTo-XmlText $Version))
$content = $content.Replace("@UPGRADE_CODE@", (ConvertTo-XmlText $upgradeCode))
$content = $content.Replace("@BINARY_PATH@", (ConvertTo-XmlText $binary))
$content = $content.Replace("@README_PATH@", (ConvertTo-XmlText $readme))
$content = $content.Replace("@LICENSE_PATH@", (ConvertTo-XmlText $license))
$content = $content.Replace("@NOTICE_PATH@", (ConvertTo-XmlText $notice))
$content = $content.Replace("@THIRD_PARTY_LICENSES_PATH@", (ConvertTo-XmlText $thirdPartyLicenses))

$scratch = Join-Path ([System.IO.Path]::GetTempPath()) ("rnarchive-msi-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $scratch | Out-Null
try {
    $wxsPath = Join-Path $scratch "rnarchive.wxs"
    $wixobjPath = Join-Path $scratch "rnarchive.wixobj"
    Set-Content -LiteralPath $wxsPath -Value $content -Encoding utf8

    $outputDirectory = Split-Path -Parent $OutputPath
    if ($outputDirectory -and -not (Test-Path -LiteralPath $outputDirectory)) {
        New-Item -ItemType Directory -Path $outputDirectory -Force | Out-Null
    }

    & $candle $wxsPath -arch x64 -out $wixobjPath
    if ($LASTEXITCODE -ne 0) {
        throw "candle.exe failed with exit code $LASTEXITCODE"
    }
    & $light $wixobjPath -out $OutputPath
    if ($LASTEXITCODE -ne 0) {
        throw "light.exe failed with exit code $LASTEXITCODE"
    }
} finally {
    Remove-Item -LiteralPath $scratch -Recurse -Force -ErrorAction SilentlyContinue
}
