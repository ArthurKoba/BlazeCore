#requires -Version 7.0

function Get-BlazeCoreCargoTargetRoot {
    $metadata = Invoke-CargoChecked @('metadata', '--format-version', '1', '--no-deps', '--locked') |
        ConvertFrom-Json
    return [IO.Path]::GetFullPath($metadata.target_directory)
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
