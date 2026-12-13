# Run in PowerShell 7 from a Windows x64 checkout.
#Requires -Version 7.3
[CmdletBinding()]
param(
    [switch]$SkipBuild,
    [string]$BinaryPath = 'target/release/waymark.exe'
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
if (!$IsWindows) { throw 'Windows packaging must run on Windows.' }
Push-Location (Join-Path $PSScriptRoot '..')
try {
    $match = [regex]::Match((Get-Content Cargo.toml -Raw), '(?m)^version\s*=\s*"(\d+\.\d+\.\d+)"\s*$')
    if (!$match.Success) { throw 'Expected a numeric MSI version in Cargo.toml.' }
    $version = $match.Groups[1].Value
    $parsedVersion = [version]$version
    if ($parsedVersion.Major -gt 255 -or $parsedVersion.Minor -gt 255 -or $parsedVersion.Build -gt 65535) {
        throw 'MSI version components must fit 255.255.65535.'
    }
    if (!$SkipBuild) {
        cargo build --locked --release
    }
    if (!(Test-Path $BinaryPath -PathType Leaf)) {
        throw "Missing release executable: $BinaryPath. Build it or provide -BinaryPath."
    }
    New-Item -ItemType Directory -Force dist | Out-Null
    Copy-Item $BinaryPath dist/Waymark.exe -Force
    Copy-Item README.md,LICENSE,NOTICE.md dist -Force

    # Cargo's CI cache trims target/, including files required by .NET tools.
    $wixDirectory = Join-Path $PWD '.wix/tools'
    $wix = Join-Path $wixDirectory 'wix.exe'
    if (!(Test-Path $wix -PathType Leaf)) {
        dotnet tool install wix --version 5.0.2 --tool-path $wixDirectory
    }
    $wixVersion = & $wix --version
    if ($wixVersion -notmatch '^5\.0\.2(?:[+ -]|$)') {
        throw "Expected WiX 5.0.2 at $wix, found $wixVersion."
    }
    if (!(Test-Path .wix/extensions/WixToolset.UI.wixext/5.0.2)) {
        & $wix extension add WixToolset.UI.wixext/5.0.2
    }
    & $wix build packaging/Waymark.wxs -ext WixToolset.UI.wixext/5.0.2 -arch x64 -d "Version=$version" -pdbtype none -o dist/Waymark.msi

    $hashes = foreach ($file in 'Waymark.exe','Waymark.msi','README.md','LICENSE','NOTICE.md') {
        $sha = (Get-FileHash "dist/$file" -Algorithm SHA256).Hash.ToLowerInvariant()
        "$sha  $file"
    }
    $hashes | Set-Content dist/SHA256SUMS.txt -Encoding ascii
    if ($env:GITHUB_OUTPUT) { "version=$version" | Add-Content $env:GITHUB_OUTPUT }
} finally {
    Pop-Location
}
