#requires -Version 7.0
[CmdletBinding()]
param(
    [string]$BaseRevision,
    [string]$RemoteName,
    [ValidateRange(1, [int]::MaxValue)]
    [int]$TestThreads = [Math]::Min(4, [Environment]::ProcessorCount)
)
. (Join-Path $PSScriptRoot 'common.ps1')
. (Join-Path $PSScriptRoot 'git-checks.ps1')
. (Join-Path $PSScriptRoot 'build-storage.ps1')
Push-Location $script:RepositoryRoot
try {
    $hostTarget = Get-HostTarget
    Assert-GitWhitespace -BaseRevision $BaseRevision -RemoteName $RemoteName
    if ($RemoteName) {
        & (Join-Path $PSScriptRoot 'verify-c-header.ps1')
        if (!(Get-Command npm -ErrorAction SilentlyContinue)) { throw 'Install Node.js and npm for the documentation checks.' }
        Push-Location (Join-Path $script:RepositoryRoot 'docs')
        try {
            & npm ci
            if ($LASTEXITCODE -ne 0) { throw 'npm ci failed for the documentation site.' }
            & npm run check
            if ($LASTEXITCODE -ne 0) { throw 'Documentation verification failed.' }
        } finally { Pop-Location }
    }
    & (Join-Path $PSScriptRoot 'architecture.ps1')
    Invoke-CargoChecked @('fmt', '--all', '--', '--check')
    Invoke-CargoChecked @('check', '--workspace', '--all-targets', '--all-features', '--locked', '--target', $hostTarget)
    & (Join-Path $PSScriptRoot 'complexity.ps1')
    if ($IsWindows) {
        Restore-BlazeCoreWintun -Target $hostTarget -CargoTargetRoot (Get-BlazeCoreCargoTargetRoot)
    }
    Write-Output "Running workspace tests with $TestThreads test threads."
    $testDuration = [Diagnostics.Stopwatch]::StartNew()
    Invoke-CargoChecked @('test', '--workspace', '--no-fail-fast', '--locked', '--features', 'ffi', '--target', $hostTarget, '--', "--test-threads=$TestThreads")
    Write-Output ('Workspace test phase completed in {0:N1}s.' -f $testDuration.Elapsed.TotalSeconds)
    Write-Output 'Full local verification passed.'
} finally { Pop-Location }
