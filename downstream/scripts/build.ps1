#requires -Version 7.0
[CmdletBinding()]
param(
    [ValidateSet('native', 'x86_64-pc-windows-msvc', 'aarch64-pc-windows-msvc', 'x86_64-unknown-linux-gnu', 'aarch64-unknown-linux-gnu', 'x86_64-apple-darwin', 'aarch64-apple-darwin')]
    [string]$Target = 'native',
    [switch]$Release
)
. (Join-Path $PSScriptRoot 'common.ps1')
. (Join-Path $PSScriptRoot 'build-storage.ps1')
Push-Location $script:RepositoryRoot
$staged = $null
$lease = $null
try {
    if ($Target -eq 'native') { $Target = Get-HostTarget }
    $arguments = @('build', '--workspace', '--locked', '--features', 'ffi', '--target', $Target)
    $profile = 'debug'
    if ($Release) { $arguments += '--release'; $profile = 'release' }
    $targetRoot = Get-BlazeCoreCargoTargetRoot
    $artifactRoot = Get-ArtifactDirectory
    $slotRoot = Join-Path $artifactRoot $Target
    $destination = Join-Path $slotRoot $profile
    Assert-BlazeCoreBuildPath -Root $artifactRoot -Path $destination
    $lock = Join-Path $artifactRoot '.blazecore-build.lock'
    Assert-BlazeCoreBuildPath -Root $artifactRoot -Path $lock
    $lease = [IO.File]::Open($lock, [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
    $slotStage = Join-Path $slotRoot ".$profile.staging"
    Repair-BlazeCoreArtifactSlot -ArtifactRoot $artifactRoot -Destination $destination -Staged $slotStage
    Invoke-CargoChecked $arguments
    $source = Join-Path $targetRoot "$Target/$profile"
    $names = if ($Target -like '*windows*') { @('blazecore.exe', 'blazecore.dll', 'blazecore.lib', 'blazecore.dll.lib') }
        elseif ($Target -like '*apple*') { @('blazecore', 'libblazecore.dylib', 'libblazecore.a') }
        else { @('blazecore', 'libblazecore.so', 'libblazecore.a') }
    $requiredNames = @($names[0..1])
    if ($Target -like '*apple-darwin') { $requiredNames += 'libblazecore.a' }
    if ($Target -like '*windows*') {
        Restore-BlazeCoreWintun -Target $Target -CargoTargetRoot $targetRoot -Profile $profile
        $names += 'wintun.dll'
        $requiredNames += 'wintun.dll'
    }
    foreach ($required in $requiredNames) {
        if (-not (Test-Path -LiteralPath (Join-Path $source $required) -PathType Leaf)) { throw "Expected build artifact is missing: $required" }
    }
    if ($IsMacOS -and $Target -like '*apple-darwin') {
        $archive = Join-Path $source 'libblazecore.a'
        $hostTarget = Get-HostTarget
        $sysroot = & rustc "+$script:Toolchain" --print sysroot
        if ($LASTEXITCODE -ne 0) { throw 'Could not locate the pinned Rust sysroot.' }
        $llvmNm = Join-Path $sysroot "lib/rustlib/$hostTarget/bin/llvm-nm"
        if (-not (Test-Path -LiteralPath $llvmNm -PathType Leaf)) {
            throw 'Rust llvm-nm is missing. Run initialize.ps1 -InstallToolchain.'
        }
        $exports = & $llvmNm --extern-only --defined-only --format=just-symbols --quiet $archive |
            Where-Object { $_ -like '_blazecore_*' }
        if ($LASTEXITCODE -ne 0) { throw "Could not inspect the Packet Tunnel library: $archive" }
        foreach ($entry in @('init', 'start', 'start_packet_flow', 'submit_packets', 'stop', 'is_running', 'get_version', 'get_capabilities', 'select_outbound', 'set_log_file')) {
            if ($exports -cnotcontains "_blazecore_$entry") { throw "Missing Packet Tunnel export: blazecore_$entry" }
        }
    }
    $staged = $slotStage
    Assert-BlazeCoreBuildPath -Root $artifactRoot -Path $staged
    [void](New-Item -ItemType Directory -Path $slotRoot -Force)
    [void](New-Item -ItemType Directory -Path $staged)
    $copied = @()
    foreach ($name in $names) {
        $path = Join-Path $source $name
        if (Test-Path -LiteralPath $path -PathType Leaf) {
            Copy-Item -LiteralPath $path -Destination $staged
            $copied += $name
        }
    }
    if ($copied.Count -eq 0) { throw 'The build produced no expected BlazeCore artifacts.' }
    foreach ($notice in @('LICENSE', 'THIRD_PARTY_NOTICES.md')) {
        Copy-Item -LiteralPath (Join-Path $script:RepositoryRoot $notice) -Destination $staged
    }
    if ($Target -like '*apple-darwin') {
        Copy-Item -LiteralPath (Join-Path $script:RepositoryRoot 'include/blazecore.h') -Destination $staged
        $copied += 'blazecore.h'
    }
    if ($Target -like '*windows*') {
        $installer = 'install-windows-tun.ps1'
        Copy-Item -LiteralPath (Join-Path $PSScriptRoot $installer) -Destination $staged
        $copied += $installer
    }
    Copy-Item -LiteralPath (Join-Path $script:RepositoryRoot 'licenses') -Destination $staged -Recurse
    $copied += @('LICENSE', 'THIRD_PARTY_NOTICES.md')
    $copied += Get-ChildItem -LiteralPath (Join-Path $staged 'licenses') -File -Recurse |
        ForEach-Object { [IO.Path]::GetRelativePath($staged, $_.FullName).Replace('\', '/') }
    $checksums = foreach ($name in ($copied | Sort-Object)) {
        $hash = (Get-FileHash -LiteralPath (Join-Path $staged $name) -Algorithm SHA256).Hash.ToLowerInvariant()
        "$hash  $name"
    }
    $checksums | Set-Content -LiteralPath (Join-Path $staged 'SHA256SUMS') -Encoding utf8NoBOM
    Publish-BlazeCoreArtifactSlot -ArtifactRoot $artifactRoot -Destination $destination -Staged $staged
    Write-Output "Artifacts and SHA256SUMS: $destination"
} finally {
    try {
        if ($staged -and (Test-Path -LiteralPath $staged)) {
            Assert-BlazeCoreBuildPath -Root $artifactRoot -Path $staged
            Remove-Item -LiteralPath $staged -Recurse -Force
        }
    } finally {
        if ($lease) { $lease.Dispose() }
        Pop-Location
    }
}
