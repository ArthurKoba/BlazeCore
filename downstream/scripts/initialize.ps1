#requires -Version 7.0
[CmdletBinding()]
param([switch]$InstallToolchain, [string]$ExpectedHostTarget)
. (Join-Path $PSScriptRoot 'common.ps1')
Push-Location $script:RepositoryRoot
try {
    [void](Get-Command git, rustup, cargo -ErrorAction Stop)
    if ($InstallToolchain) {
        $components = @('--component', 'rustfmt', '--component', 'clippy')
        if ($IsMacOS) { $components += @('--component', 'llvm-tools') }
        & rustup toolchain install $script:Toolchain --profile minimal @components
        if ($LASTEXITCODE -ne 0) { throw 'Toolchain installation failed.' }
    }
    $hostTarget = Get-HostTarget
    if ($ExpectedHostTarget -and $hostTarget -ne $ExpectedHostTarget) { throw "Expected $ExpectedHostTarget, but rustc reports $hostTarget." }
    & git config --local core.hooksPath .githooks
    if ($LASTEXITCODE -ne 0) { throw 'Could not activate repository hooks.' }
    $hooksPath = & git config --local --get core.hooksPath
    if ($hooksPath -ne '.githooks') { throw 'The pre-push hook path is inactive.' }
    if (-not (Test-Path -LiteralPath '.githooks/pre-push' -PathType Leaf)) { throw 'The pre-push hook is missing.' }
    if (-not $IsWindows) {
        & chmod +x .githooks/pre-push
        if ($LASTEXITCODE -ne 0) { throw 'Could not mark the hook executable.' }
    }
    Write-Output "Initialized Rust $script:Toolchain ($hostTarget); pre-push uses .githooks/pre-push."
    Write-Output 'Run the pre-push hook once after finishing the change to validate the complete gate.'
} finally { Pop-Location }
