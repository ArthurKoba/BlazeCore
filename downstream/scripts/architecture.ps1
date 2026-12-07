#requires -Version 7.0
[CmdletBinding()]
param()
. (Join-Path $PSScriptRoot 'common.ps1')
. (Join-Path $PSScriptRoot 'architecture-support.ps1')
. (Join-Path $PSScriptRoot 'resource-ownership.ps1')
Push-Location $script:RepositoryRoot
try {
    $metadataText = & cargo "+$script:Toolchain" metadata --no-deps --locked --format-version 1
    if ($LASTEXITCODE -ne 0) { throw 'Cannot inspect inner-layer dependency boundaries.' }
    $metadata = $metadataText | ConvertFrom-Json
    $domain = @($metadata.packages | Where-Object name -eq 'blazecore-domain')
    if ($domain.Count -ne 1 -or $domain[0].dependencies.Count -ne 0) {
        throw 'blazecore-domain must be dependency-free, including dev/build/target dependencies.'
    }
    $application = @($metadata.packages | Where-Object name -eq 'blazecore-application')
    if ($application.Count -ne 1) { throw 'Exactly one application workspace crate is required.' }
    $matching = @($metadata.packages | Where-Object name -eq 'blazecore-matching')
    if ($matching.Count -ne 1) { throw 'Exactly one matching workspace crate is required.' }
    $domainRoot = Split-Path -Parent $domain[0].manifest_path
    $matchingRoot = Split-Path -Parent $matching[0].manifest_path
    Assert-MatchingDependencies -Dependencies @($matching[0].dependencies) -DomainRoot $domainRoot
    Assert-ApplicationDependencies -Dependencies @($application[0].dependencies) -DomainRoot $domainRoot -MatchingRoot $matchingRoot
    foreach ($package in @($domain[0], $matching[0], $application[0])) {
        if ($metadata.workspace_members -cnotcontains $package.id) { throw 'Inner layer is not a workspace member.' }
        Assert-InnerFeatures -Features $package.features -Layer $package.name
        $root = Split-Path -Parent $package.manifest_path
        Assert-InnerTargets -Targets @($package.targets) -LayerRoot $root
        $sources = @(Get-ChildItem -LiteralPath $root -Recurse -Filter '*.rs' -File)
        $sourcePaths = @(@($sources.FullName) + @($package.targets.src_path)) | Sort-Object -Unique
        if ($sourcePaths.Count -eq 0) { throw "Missing inner sources: $($package.name)" }
        foreach ($sourcePath in $sourcePaths) {
            $text = Get-Content -LiteralPath $sourcePath -Raw
            if ($package.name -eq 'blazecore-domain') {
                Assert-DomainSource -Text $text -Path $sourcePath
            } elseif ($package.name -eq 'blazecore-matching') {
                Assert-MatchingSource -Text $text -Path $sourcePath
            } else {
                Assert-ApplicationSource -Text $text -Path $sourcePath
            }
        }
    }
    $resourcesSource = Get-Content -LiteralPath (Join-Path $script:RepositoryRoot 'src/resources.rs') -Raw
    if ([regex]::Matches($resourcesSource, '#\[cfg\(test\)\]\s*pub\(crate\) mod test_support;').Count -ne 1 -or
        [regex]::Matches($resourcesSource, '\bmod\s+test_support\s*;').Count -ne 1) {
        throw 'Resource fixture allocation must be reachable only through the exact cfg(test) module.'
    }
    $fixtureSource = Get-Content -LiteralPath (Join-Path $script:RepositoryRoot 'src/resources/test_support.rs') -Raw
    if ($fixtureSource -notmatch '\A\s*#!\[cfg\(test\)\]') {
        throw 'Resource fixture source must also enforce its own cfg(test) boundary.'
    }
    foreach ($source in Get-ChildItem -LiteralPath (Join-Path $script:RepositoryRoot 'src') -Recurse -Filter '*.rs' -File) {
        $path = [IO.Path]::GetRelativePath($script:RepositoryRoot, $source.FullName).Replace('\', '/')
        $text = Get-Content -LiteralPath $source.FullName -Raw
        Assert-ResourceOwnershipSource -Text $text -Path $path
    }
    Write-Output 'Domain, matching and application dependencies, explicit-time and resource ownership boundaries passed.'
} finally { Pop-Location }
