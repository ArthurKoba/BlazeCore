#requires -Version 7.0
[CmdletBinding()]
param([string]$BaseRevision, [string]$RemoteName)
. (Join-Path $PSScriptRoot 'common.ps1')
. (Join-Path $PSScriptRoot 'git-checks.ps1')
. (Join-Path $PSScriptRoot 'build-storage.ps1')
Push-Location $script:RepositoryRoot
try {
    $hostTarget = Get-HostTarget
    Assert-GitWhitespace -BaseRevision $BaseRevision -RemoteName $RemoteName
    Initialize-BlazeCoreBuildCache -TargetRoot (Get-BlazeCoreCargoTargetRoot) -Target $hostTarget -Profile debug
    & (Join-Path $PSScriptRoot 'architecture.ps1')
    Invoke-CargoChecked @('fmt', '--all', '--', '--check')
    Invoke-CargoChecked @('check', '--workspace', '--all-targets', '--all-features', '--locked', '--target', $hostTarget)
    & (Join-Path $PSScriptRoot 'complexity.ps1')
    Invoke-CargoChecked @('test', '--workspace', '--locked', '--features', 'ffi', '--target', $hostTarget, '--', '--test-threads=1')
    & (Join-Path $PSScriptRoot 'build.ps1') -Target $hostTarget
    Write-Output 'Full local verification passed.'
} finally { Pop-Location }
