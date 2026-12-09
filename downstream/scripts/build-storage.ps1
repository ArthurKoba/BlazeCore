#requires -Version 7.0

function Get-BlazeCoreCargoTargetRoot {
    $metadata = Invoke-CargoChecked @('metadata', '--format-version', '1', '--no-deps', '--locked') |
        ConvertFrom-Json
    return [IO.Path]::GetFullPath($metadata.target_directory)
}

function Restore-BlazeCoreWintun {
    param(
        [ValidateSet('x86_64-pc-windows-msvc', 'aarch64-pc-windows-msvc')]
        [string]$Target,
        [string]$CargoTargetRoot,
        [ValidateSet('debug', 'release')]
        [string]$Profile = 'debug'
    )

    $directory = Join-Path $CargoTargetRoot "$Target/$Profile"
    $destination = Join-Path $directory 'wintun.dll'
    Assert-BlazeCoreBuildPath -Root $CargoTargetRoot -Path $destination
    if (Test-Path -LiteralPath $destination -PathType Leaf) { return }

    # Cargo can reuse the dependency without repeating its copy into the executable's directory.
    $metadata = Invoke-CargoChecked @('metadata', '--format-version', '1', '--locked', '--filter-platform', $Target) |
        ConvertFrom-Json
    $bindings = @($metadata.packages | Where-Object { $_.name -ceq 'wintun-bindings' })
    if ($bindings.Count -ne 1) { throw 'Expected one locked wintun-bindings package.' }

    $arch = if ($Target -eq 'aarch64-pc-windows-msvc') { 'arm64' } else { 'amd64' }
    $driver = Join-Path (Split-Path -Parent $bindings[0].manifest_path) "wintun/bin/$arch/wintun.dll"
    if (!(Test-Path -LiteralPath $driver -PathType Leaf)) { throw "Locked Wintun driver is missing: $driver" }
    [void](New-Item -ItemType Directory -Path $directory -Force)
    $staged = Join-Path $directory ("wintun.dll." + [guid]::NewGuid().ToString('N') + '.tmp')
    try {
        [IO.File]::Copy($driver, $staged)
        try { [IO.File]::Move($staged, $destination) }
        catch [IO.IOException] {
            if (!(Test-Path -LiteralPath $destination -PathType Leaf)) { throw }
        }
    } finally { [IO.File]::Delete($staged) }
    Write-Output "Restored Wintun for $Target from the locked dependency."
}

function Assert-BlazeCoreBuildPath {
    param([string]$Root, [string]$Path)
    $rootPath = [IO.Path]::GetFullPath($Root)
    $cursor = [IO.Path]::GetFullPath($Path)
    $relative = [IO.Path]::GetRelativePath($rootPath, $cursor)
    if ([IO.Path]::IsPathRooted($relative) -or $relative -eq '..' -or
        $relative.StartsWith('..' + [IO.Path]::DirectorySeparatorChar)) {
        throw "Build path is outside its generated directory: $Path"
    }
    while ($true) {
        if ((Test-Path -LiteralPath $cursor) -and
            ((Get-Item -LiteralPath $cursor -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw "Build storage must not traverse a system link: $cursor"
        }
        if ($cursor -eq $rootPath) { break }
        $cursor = Split-Path -Parent $cursor
    }
}

function Publish-BlazeCoreArtifactSlot {
    param([string]$ArtifactRoot, [string]$Destination, [string]$Staged)
    Assert-BlazeCoreBuildPath -Root $ArtifactRoot -Path $Destination
    Assert-BlazeCoreBuildPath -Root $ArtifactRoot -Path $Staged
    $previous = "$Staged.previous"
    Assert-BlazeCoreBuildPath -Root $ArtifactRoot -Path $previous
    if (Test-Path -LiteralPath $Destination) {
        if (!(Test-Path -LiteralPath (Join-Path $Destination 'SHA256SUMS') -PathType Leaf)) {
            throw "Refusing to replace a directory with no BlazeCore artifact manifest: $Destination"
        }
        [IO.Directory]::Move($Destination, $previous)
    }
    try {
        [IO.Directory]::Move($Staged, $Destination)
    } catch {
        if (Test-Path -LiteralPath $previous) { [IO.Directory]::Move($previous, $Destination) }
        throw
    }
    if (Test-Path -LiteralPath $previous) {
        Assert-BlazeCoreBuildPath -Root $ArtifactRoot -Path $previous
        Remove-Item -LiteralPath $previous -Recurse -Force
    }
}

function Repair-BlazeCoreArtifactSlot {
    param([string]$ArtifactRoot, [string]$Destination, [string]$Staged)
    Assert-BlazeCoreBuildPath -Root $ArtifactRoot -Path $Destination
    Assert-BlazeCoreBuildPath -Root $ArtifactRoot -Path $Staged
    $previous = "$Staged.previous"
    Assert-BlazeCoreBuildPath -Root $ArtifactRoot -Path $previous
    if ((Test-Path -LiteralPath $Destination) -and
        !(Test-Path -LiteralPath (Join-Path $Destination 'SHA256SUMS') -PathType Leaf)) {
        throw "Refusing to replace a directory with no BlazeCore artifact manifest: $Destination"
    }
    if (Test-Path -LiteralPath $previous) {
        if (!(Test-Path -LiteralPath (Join-Path $previous 'SHA256SUMS') -PathType Leaf)) {
            throw "Refusing to clean a previous slot without its BlazeCore artifact manifest: $previous"
        }
        if (Test-Path -LiteralPath $Destination) {
            Remove-Item -LiteralPath $previous -Recurse -Force
        } else {
            [IO.Directory]::Move($previous, $Destination)
        }
    }
    if (Test-Path -LiteralPath $Staged) { Remove-Item -LiteralPath $Staged -Recurse -Force }
}
