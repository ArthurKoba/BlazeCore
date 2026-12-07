#requires -Version 7.0
function Assert-InnerSource {
    param(
        [Parameter(Mandatory)][string]$Text,
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$AllowedStd,
        [Parameter(Mandatory)][string]$Layer
    )
    # Compiler isolation rejects external dependencies. This additional guard
    # prevents accidental driver/clock/source-include erosion inside std.
    $forbidden = @(
        "\bstd\s*::\s*(?!(?:$AllowedStd)\s*::)",
        '\b(?:extern\s+crate|unsafe|include|include_str|include_bytes)\b',
        '#\s*\[\s*path\s*=',
        '\b(?:SystemTime|UNIX_EPOCH)\b',
        '\b(?:print|println|eprint|eprintln|dbg)\s*!'
    )
    foreach ($pattern in $forbidden) {
        if ($Text -match $pattern) { throw "Forbidden $Layer dependency/source escape in ${Path}: $pattern" }
    }
    if ([IO.Path]::GetFileName($Path) -ne 'tests.rs' -and
        $Text -match '(?:::|\.)\s*(?:now|elapsed)\s*\(') {
        throw "Implicit $Layer clock in ${Path}."
    }
}

function Assert-DomainSource {
    param([Parameter(Mandatory)][string]$Text, [Parameter(Mandatory)][string]$Path)
    Assert-InnerSource -Text $Text -Path $Path -AllowedStd 'collections|time|ops|iter' -Layer domain
}

function Assert-ApplicationSource {
    param([Parameter(Mandatory)][string]$Text, [Parameter(Mandatory)][string]$Path)
    $allowed = 'collections|future|time|ops|mem'
    if ([IO.Path]::GetFileName($Path) -eq 'tests.rs') { $allowed += '|pin|sync|task' }
    if ($Path.Replace('\', '/') -cmatch '(?:^|/)src/application/rule_source\.rs$') {
        $Text = $Text -creplace '(?m)^use std::sync::Arc;\r?$', ' '
    }
    Assert-InnerSource -Text $Text -Path $Path -AllowedStd $allowed -Layer application
    if ($Text -match '\b(?:ControlRuntime|ClientChainGroup)\b|\b(?:tokio|quinn|rustls|hyper|serde|serde_json|url)\s*::') {
        throw "Concrete runtime/protocol/configuration adapter in ${Path}."
    }
}

function Assert-MatchingSource {
    param([Parameter(Mandatory)][string]$Text, [Parameter(Mandatory)][string]$Path)
    $Text = $Text -creplace '(?m)^use std::sync::Arc;\r?$', ' '
    Assert-InnerSource -Text $Text -Path $Path -AllowedStd 'borrow|collections' -Layer matching
}

function Assert-InnerTargets {
    param([object[]]$Targets, [Parameter(Mandatory)][string]$LayerRoot)
    if (-not $Targets) { throw 'Inner crate has no source target.' }
    $root = [IO.Path]::GetFullPath($LayerRoot)
    foreach ($target in $Targets) {
        $source = [IO.Path]::GetFullPath($target.src_path)
        $relative = [IO.Path]::GetRelativePath($root, $source)
        if ([IO.Path]::IsPathRooted($relative) -or $relative -eq '..' -or
            $relative.StartsWith('..' + [IO.Path]::DirectorySeparatorChar)) {
            throw "Inner target source is outside its layer root: $source"
        }
    }
}

function Assert-InnerFeatures {
    param([object]$Features, [string]$Layer)
    if (@($Features.PSObject.Properties).Count -ne 0) {
        throw "$Layer must not declare package features."
    }
}

function Assert-DependencyFeatures {
    param([object]$Dependency, [bool]$Defaults, [string[]]$Features)
    $actual = @($Dependency.features | Sort-Object -CaseSensitive) -join ','
    $expected = @($Features | Sort-Object -CaseSensitive) -join ','
    if ($Dependency.uses_default_features -ne $Defaults -or $actual -cne $expected) {
        throw "$($Dependency.name) requires uses_default_features=$Defaults and declared features [$expected]."
    }
}

function Assert-LocalDependency {
    param([object[]]$Dependencies, [string]$Name, [string]$Root)
    $named = @($Dependencies | Where-Object name -ceq $Name)
    if ($named.Count -ne 1) { throw "Exactly one $Name dependency is required." }
    $dependency = $named[0]
    if ($null -ne $dependency.kind -or $null -ne $dependency.target -or $dependency.optional -or
        [string]::IsNullOrEmpty($dependency.path)) {
        throw "$Name must be an unconditional normal local dependency."
    }
    $comparison = if ($IsWindows) { [StringComparison]::OrdinalIgnoreCase } else { [StringComparison]::Ordinal }
    if (![string]::Equals([IO.Path]::GetFullPath($dependency.path), [IO.Path]::GetFullPath($Root), $comparison)) {
        throw "$Name dependency points outside its workspace crate."
    }
    Assert-DependencyFeatures -Dependency $dependency -Defaults $true -Features @()
}

function Assert-ApplicationDependencies {
    param([object[]]$Dependencies, [string]$DomainRoot, [string]$MatchingRoot)
    if ($Dependencies.Count -ne 2) { throw 'Application may depend only on the local domain and matching crates.' }
    Assert-LocalDependency -Dependencies $Dependencies -Name 'blazecore-domain' -Root $DomainRoot
    Assert-LocalDependency -Dependencies $Dependencies -Name 'blazecore-matching' -Root $MatchingRoot
}

function Assert-MatchingDependencies {
    param([object[]]$Dependencies, [string]$DomainRoot)
    $libraries = @{
        'aho-corasick' = @{ Defaults = $true; Features = @() }
        'ipnetwork' = @{ Defaults = $false; Features = @() }
        'regex' = @{ Defaults = $false; Features = @('std', 'perf') }
        'regex-automata' = @{ Defaults = $false; Features = @('std', 'syntax', 'meta', 'perf') }
    }
    if ($Dependencies.Count -ne (1 + $libraries.Count)) { throw 'Matching may depend only on domain and the approved pure matching libraries.' }
    Assert-LocalDependency -Dependencies $Dependencies -Name 'blazecore-domain' -Root $DomainRoot
    foreach ($name in $libraries.Keys) {
        $named = @($Dependencies | Where-Object name -ceq $name)
        if ($named.Count -ne 1) { throw "Exactly one $name dependency is required." }
        $dependency = $named[0]
        if ($null -ne $dependency.kind -or $null -ne $dependency.target -or $dependency.optional -or
            $dependency.source -cne 'registry+https://github.com/rust-lang/crates.io-index') {
            throw "$name must be an unconditional normal crates.io dependency."
        }
        $allowed = $libraries[$name]
        Assert-DependencyFeatures -Dependency $dependency -Defaults $allowed.Defaults -Features $allowed.Features
    }
}
