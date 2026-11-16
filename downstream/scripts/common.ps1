#requires -Version 7.0
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$script:RepositoryRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
$toolchainText = Get-Content -LiteralPath (Join-Path $script:RepositoryRoot 'rust-toolchain.toml') -Raw
$channelMatch = [regex]::Match($toolchainText, '(?m)^channel\s*=\s*"([0-9.]+)"')
if (-not $channelMatch.Success) { throw 'rust-toolchain.toml must pin an exact Rust version.' }
$script:RustVersion = $channelMatch.Groups[1].Value
$script:Toolchain = $script:RustVersion
if ($IsWindows) {
    $architecture = if ([Runtime.InteropServices.RuntimeInformation]::OSArchitecture -eq 'Arm64') { 'aarch64' } else { 'x86_64' }
    $script:Toolchain += "-$architecture-pc-windows-msvc"
}

function Invoke-CargoChecked {
    param([Parameter(Mandatory)][string[]]$CargoArguments)
    & cargo "+$script:Toolchain" @CargoArguments
    if ($LASTEXITCODE -ne 0) {
        throw "cargo $($CargoArguments -join ' ') failed (exit $LASTEXITCODE)."
    }
}

function Get-HostTarget {
    $version = & rustc "+$script:Toolchain" -vV
    if ($LASTEXITCODE -ne 0) { throw 'The pinned Rust toolchain is unavailable. Run initialize.ps1 -InstallToolchain.' }
    $hostLine = $version | Where-Object { $_ -like 'host: *' }
    if (-not $hostLine) { throw 'rustc did not report a host target.' }
    return $hostLine.Substring(6).Trim()
}

function Get-ArtifactDirectory {
    $path = Join-Path $script:RepositoryRoot 'downstream/artifacts'
    [void](New-Item -ItemType Directory -Path $path -Force)
    return $path
}
