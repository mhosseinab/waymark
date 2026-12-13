#Requires -Version 7.3
$ErrorActionPreference = 'Stop'
if (!$IsWindows) { throw 'Windows package verification must run on Windows.' }
Push-Location (Join-Path $PSScriptRoot '..')
try {
    $destination = Join-Path $PWD "target\verify-$([guid]::NewGuid())"
    $argsList = '/a "{0}\dist\Waymark.msi" /qn TARGETDIR="{1}" /L*v "{0}\target\verify.log"' -f $PWD, $destination
    $process = Start-Process msiexec.exe -ArgumentList $argsList -WindowStyle Hidden -PassThru -Wait
    if ($process.ExitCode -ne 0) { throw "MSI extraction failed ($($process.ExitCode)). See target\verify.log." }
    $files = @(Get-ChildItem $destination -Recurse -Filter Waymark.exe)
    if ($files.Count -ne 1 -or (Get-FileHash $files[0].FullName).Hash -ne (Get-FileHash dist/Waymark.exe).Hash) {
        throw 'The installed executable does not match the portable executable.'
    }
    foreach ($document in 'README.md','LICENSE','NOTICE.md') {
        $installedDocument = Join-Path $files[0].DirectoryName $document
        if (!(Test-Path $installedDocument) -or (Get-FileHash $installedDocument).Hash -ne (Get-FileHash $document).Hash) {
            throw "Missing or changed package document: $document."
        }
    }
    Write-Output 'MSI payload and attribution verified.'

    $mt = Get-ChildItem 'C:\Program Files (x86)\Windows Kits\10\bin\*\x64\mt.exe' |
        Sort-Object { [version]$_.Directory.Parent.Name } -Descending |
        Select-Object -First 1
    if (!$mt) { throw 'Install the Windows SDK manifest tool (mt.exe).' }
    $manifest = Join-Path $destination 'Waymark.manifest'
    & $mt.FullName -nologo "-inputresource:$($files[0].FullName);#1" "-out:$manifest"
    if ($LASTEXITCODE -ne 0) { throw 'Cannot read Waymark.exe application manifest.' }
    $xml = [xml](Get-Content $manifest -Raw)
    $uac = $xml.assembly.trustInfo.security.requestedPrivileges.requestedExecutionLevel
    if ($uac.level -ne 'asInvoker' -or $uac.uiAccess -ne 'false') {
        throw 'Expected asInvoker with uiAccess disabled.'
    }
    Write-Output 'Standard-user application manifest verified.'
} finally {
    Pop-Location
}
