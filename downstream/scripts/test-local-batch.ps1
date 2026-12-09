#requires -Version 7.0
[CmdletBinding()]
param(
    [string]$Filter,
    [ValidateRange(1, [int]::MaxValue)]
    [int]$TestThreads = [Math]::Min(4, [Environment]::ProcessorCount)
)

. (Join-Path $PSScriptRoot 'common.ps1')
. (Join-Path $PSScriptRoot 'build-storage.ps1')
$previousPath = $env:Path
Push-Location $script:RepositoryRoot
try {
    $localNextest = Join-Path $script:RepositoryRoot 'target/local-tools/nextest'
    if (Test-Path -LiteralPath (Join-Path $localNextest 'cargo-nextest.exe')) {
        $env:Path = $localNextest + [IO.Path]::PathSeparator + $previousPath
    }
    if (!(Get-Command cargo-nextest -ErrorAction SilentlyContinue)) {
        throw 'Install cargo-nextest to run the isolated local test batch. See docs/development.md.'
    }

    $target = Get-HostTarget
    if ($IsWindows) {
        Restore-BlazeCoreWintun -Target $target -CargoTargetRoot (Get-BlazeCoreCargoTargetRoot)
    }
    $cargoArguments = @('--workspace', '--locked', '--features', 'ffi', '--target', $target,
        '--config', 'profile.dev.incremental=true')
    $filterArguments = if ($Filter) { @('-E', $Filter, '--no-tests=fail') } else { @() }
    & cargo "+$script:Toolchain" nextest run @cargoArguments --no-fail-fast --test-threads $TestThreads @filterArguments
    $nextestExit = $LASTEXITCODE

    $doctestExit = 0
    if (!$Filter) {
        & cargo "+$script:Toolchain" test @cargoArguments --doc --no-fail-fast -- "--test-threads=$TestThreads"
        $doctestExit = $LASTEXITCODE
    }
    if ($nextestExit -ne 0 -or $doctestExit -ne 0) {
        throw "Local tests failed (Nextest exit $nextestExit, doctest exit $doctestExit)."
    }
} finally {
    $env:Path = $previousPath
    Pop-Location
}
