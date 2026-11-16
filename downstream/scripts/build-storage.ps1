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

function Initialize-BlazeCoreBuildCache {
    param([string]$TargetRoot, [string]$Target, [ValidateSet('debug', 'release')][string]$Profile)
    $managed = Join-Path $script:RepositoryRoot 'target'
    $comparison = if ($IsWindows) { [StringComparison]::OrdinalIgnoreCase } else { [StringComparison]::Ordinal }
    if (![string]::Equals($TargetRoot, $managed, $comparison)) { return }

    $platformRoot = Join-Path $TargetRoot $Target
    $profileRoot = Join-Path $platformRoot $Profile
    Assert-BlazeCoreBuildPath -Root $managed -Path $profileRoot
    $stamp = Join-Path $profileRoot '.blazecore-build-recipe'
    Assert-BlazeCoreBuildPath -Root $managed -Path $stamp
    $recipeInputs = @('Cargo.toml', 'Cargo.lock', 'rust-toolchain.toml', '.cargo/config.toml', 'vendor/awgtun/Cargo.toml') |
        ForEach-Object { (Get-FileHash -LiteralPath (Join-Path $script:RepositoryRoot $_) -Algorithm SHA256).Hash }
    $overrides = Get-ChildItem Env: | Where-Object Name -Match '^(CARGO_PROFILE_|CARGO_BUILD_RUST|CARGO_INCREMENTAL$|CARGO_ENCODED_RUSTFLAGS$|CARGO_TARGET_.*_RUSTFLAGS$|RUSTFLAGS$|RUSTC($|_))' |
        Sort-Object Name | ForEach-Object { "$($_.Name)=$($_.Value)" }
    $recipe = [Text.Encoding]::UTF8.GetBytes((@($Target, $Profile) + $recipeInputs + $overrides) -join "`n")
    $fingerprint = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($recipe))
    if ((Test-Path -LiteralPath $stamp -PathType Leaf) -and
        (Get-Content -LiteralPath $stamp -Raw).Trim() -eq $fingerprint) { return }

    if (Test-Path -LiteralPath $profileRoot -PathType Container) {
        $cargoProfile = if ($Profile -eq 'debug') { 'dev' } else { 'release' }
        Write-Output "Reclaiming obsolete Cargo files for $Target/$Profile."
        # With an explicit architecture directory Cargo cleans only its selected
        # profile, leaving the host cache and the other architectures alone.
        Invoke-CargoChecked @('clean', '--locked', '--target-dir', $platformRoot, '--profile', $cargoProfile)
    }
    [void](New-Item -ItemType Directory -Path $profileRoot -Force)
    Set-Content -LiteralPath $stamp -Value $fingerprint -Encoding utf8NoBOM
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
