# Only run in an ephemeral Windows job.
#Requires -Version 7.3
$ErrorActionPreference = 'Stop'
if (!$IsWindows) { throw 'MSI installation tests must run on Windows.' }
if ($env:RUNNER_ENVIRONMENT -ne 'github-hosted') { throw 'This test requires a disposable GitHub-hosted runner.' }
Push-Location (Join-Path $PSScriptRoot '..')
try {
    $exe = Join-Path $env:ProgramFiles 'Waymark\Waymark.exe'
    $link = Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'Waymark.lnk'
    if ((Test-Path $exe) -or (Test-Path $link)) { throw 'Waymark is already installed.' }

    function Invoke-WaymarkMsi([string]$operation) {
        $log = Join-Path $PWD "target\msi-$operation.log"
        $arguments = '/{0} "{1}\dist\Waymark.msi" /qn /norestart /L*v "{2}"' -f $operation, $PWD, $log
        $result = Start-Process msiexec.exe -ArgumentList $arguments -WindowStyle Hidden -PassThru -Wait
        if ($result.ExitCode -ne 0) {
            Select-String -Path $log -Pattern 'Return value 3' -Context 12,2
            throw "MSI /$operation returned $($result.ExitCode)."
        }
    }

    Invoke-WaymarkMsi i
    try {
        if (!(Test-Path $link)) { throw 'Missing Start menu shortcut.' }
        if ((Get-FileHash $exe).Hash -ne (Get-FileHash dist/Waymark.exe).Hash) {
            throw 'Unexpected installed executable.'
        }
        foreach ($document in 'README.md','LICENSE','NOTICE.md') {
            if (!(Test-Path (Join-Path (Split-Path $exe) $document))) {
                throw "Missing installed document: $document."
            }
        }
        Write-Output 'Installed Waymark in Program Files and verified its Start menu shortcut and documents.'
    } finally {
        Invoke-WaymarkMsi x
    }
    if ((Test-Path $exe) -or (Test-Path $link)) { throw 'Uninstall left an executable or shortcut behind.' }
    Write-Output 'Uninstall verified.'
} finally {
    Pop-Location
}
