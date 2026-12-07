#requires -Version 7.0
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'architecture-support.ps1')
. (Join-Path $PSScriptRoot 'resource-ownership.ps1')
function Assert-Rejected {
    param([scriptblock]$Action, [string]$Scenario)
    $rejected = $false
    try { & $Action } catch { $rejected = $true }
    if (-not $rejected) { throw "Architecture guard accepted forbidden fixture: $Scenario" }
}
Assert-DomainSource -Text 'use std::time::{Duration, Instant}; fn age(now: Instant) {}' -Path 'lib.rs'
Assert-DomainSource -Text 'let start = Instant::now();' -Path 'tests.rs'
Assert-DomainSource -Text 'let values = std::iter::empty::<u16>();' -Path 'lib.rs'
Assert-DomainSource -Text 'use core::net::{IpAddr, Ipv4Addr, SocketAddr};' -Path 'endpoint.rs'
foreach ($source in @(
    'use std::net::TcpStream;', 'use std::{net::TcpStream};', 'use std::fs as storage;',
    'use std::net::ToSocketAddrs;', 'use std::net::UdpSocket;',
    'let t = Clock::now();', 'let age = sample.elapsed();', 'include!("../outer.rs");',
    '#[path = "../outer.rs"] mod outer;', 'use std::time::SystemTime;',
    'println!("observation");', 'dbg!(sample);'
)) {
    Assert-Rejected -Action { Assert-DomainSource -Text $source -Path 'lib.rs' } -Scenario $source
}
Assert-ApplicationSource -Text 'use std::future::Future; use blazecore_domain::probe::Observation;' -Path 'probe.rs'
Assert-ApplicationSource -Text 'let owned = std::mem::take(&mut context.owner);' -Path 'routing.rs'
Assert-ApplicationSource -Text 'use std::sync::Mutex; let origin = Instant::now();' -Path 'tests.rs'
Assert-ApplicationSource -Text 'use std::sync::Arc;' -Path 'src/application/rule_source.rs'
Assert-MatchingSource -Text "use std::sync::Arc;`nuse core::net::IpAddr;" -Path 'src/matching/predicate.rs'
Assert-Rejected -Action {
    Assert-ApplicationSource -Text 'use std::sync::Arc;' -Path 'src/application/other.rs'
} -Scenario 'Arc import outside the rule-source port'
foreach ($source in @('use std::sync::{Arc, Mutex};', 'use std::sync::Arc as Shared;', 'let lock = std::sync::Mutex::new(());')) {
    Assert-Rejected -Action {
        Assert-ApplicationSource -Text $source -Path 'src/application/rule_source.rs'
    } -Scenario $source
    Assert-Rejected -Action {
        Assert-MatchingSource -Text $source -Path 'src/matching/predicate.rs'
    } -Scenario $source
}
Assert-Rejected -Action {
    Assert-MatchingSource -Text 'use std::net::TcpStream;' -Path 'src/matching/predicate.rs'
} -Scenario 'network I/O in matching crate'
foreach ($source in @(
    'use tokio::time::Instant;', 'use hyper::Request;', 'use serde_json::Value;',
    'fn run(runtime: &ControlRuntime) {}', 'use std::net::TcpStream;',
    'let deadline = Instant::now();', 'use std::sync::Mutex;'
)) {
    Assert-Rejected -Action { Assert-ApplicationSource -Text $source -Path 'probe.rs' } -Scenario $source
}
$dependency = [pscustomobject]@{
    name = 'blazecore-domain'; kind = $null; target = $null; optional = $false; path = $PSScriptRoot
    uses_default_features = $true; features = @()
}
$matchingRoot = Join-Path $PSScriptRoot 'matching'
$matchingDependency = [pscustomobject]@{
    name = 'blazecore-matching'; kind = $null; target = $null; optional = $false; path = $matchingRoot
    uses_default_features = $true; features = @()
}
Assert-ApplicationDependencies -Dependencies @($dependency, $matchingDependency) -DomainRoot $PSScriptRoot -MatchingRoot $matchingRoot
Assert-Rejected -Action {
    Assert-ApplicationDependencies -Dependencies @($matchingDependency) -DomainRoot $PSScriptRoot -MatchingRoot $matchingRoot
} -Scenario 'missing domain dependency'
foreach ($change in @(
    @{ kind = 'dev' }, @{ kind = 'build' }, @{ target = 'cfg(windows)' },
    @{ optional = $true }, @{ name = 'tokio' }, @{ path = (Split-Path -Parent $PSScriptRoot) },
    @{ features = @('extra') }
)) {
    $bad = $dependency.PSObject.Copy()
    foreach ($key in $change.Keys) { $bad.$key = $change[$key] }
    Assert-Rejected -Action {
        Assert-ApplicationDependencies -Dependencies @($bad, $matchingDependency) -DomainRoot $PSScriptRoot -MatchingRoot $matchingRoot
    } -Scenario ($change | ConvertTo-Json -Compress)
}
Assert-Rejected -Action {
    Assert-ApplicationDependencies -Dependencies @($dependency, $matchingDependency, $dependency) -DomainRoot $PSScriptRoot -MatchingRoot $matchingRoot
} -Scenario 'additional dependency'
$matchingLibraries = @(
    @{ name = 'aho-corasick'; uses_default_features = $true; features = @() },
    @{ name = 'ipnetwork'; uses_default_features = $false; features = @() },
    @{ name = 'regex'; uses_default_features = $false; features = @('perf', 'std') },
    @{ name = 'regex-automata'; uses_default_features = $false; features = @('syntax', 'meta', 'perf', 'std') }
) | ForEach-Object {
    [pscustomobject]($_ + @{
        kind = $null; target = $null; optional = $false; path = $null
        source = 'registry+https://github.com/rust-lang/crates.io-index'
    })
}
Assert-MatchingDependencies -Dependencies (@($dependency) + $matchingLibraries) -DomainRoot $PSScriptRoot
foreach ($change in @(
    @{ source = 'git+https://example.invalid' },
    @{ uses_default_features = $true },
    @{ features = @('serde') }
)) {
    $badLibraries = $matchingLibraries.Clone()
    $badLibraries[1] = $matchingLibraries[1].PSObject.Copy()
    foreach ($key in $change.Keys) { $badLibraries[1].$key = $change[$key] }
    Assert-Rejected -Action {
        Assert-MatchingDependencies -Dependencies (@($dependency) + $badLibraries) -DomainRoot $PSScriptRoot
    } -Scenario ($change | ConvertTo-Json -Compress)
}
Assert-InnerFeatures -Features ('{}' | ConvertFrom-Json) -Layer 'blazecore-matching'
Assert-Rejected -Action {
    Assert-InnerFeatures -Features ('{"serde":["ipnetwork/serde"]}' | ConvertFrom-Json) -Layer 'blazecore-matching'
} -Scenario 'package feature forwarding to a matching dependency'
$layerRoot = Join-Path $PSScriptRoot 'inner-fixture'
Assert-InnerTargets -Targets @(
    [pscustomobject]@{ src_path = (Join-Path $layerRoot 'lib.rs') },
    [pscustomobject]@{ src_path = (Join-Path $layerRoot 'nested/main.rs') }
) -LayerRoot $layerRoot
foreach ($escape in @(
    (Join-Path $layerRoot '../legacy.rs'),
    (Join-Path ($layerRoot + '-sibling') 'lib.rs')
)) {
    Assert-Rejected -Action {
        Assert-InnerTargets -Targets @([pscustomobject]@{ src_path = $escape }) -LayerRoot $layerRoot
    } -Scenario $escape
}
Assert-ResourceOwnershipSource -Path 'src/process/supervisor.rs' -Text 'async fn run() { ResourceScope::new(defaults)?; }'
Assert-ResourceOwnershipSource -Path 'src/factory.rs' -Text 'fn build() { resources.try_stream(); /* ResourceScope::new(defaults) /* nested */ */ let value = r###"ResourceScope::new({})"###; }'
foreach ($source in @(
    'fn build() { ResourceScope::new(defaults); }',
    'fn build() { <ResourceScope>::new(defaults); }',
    'fn build() { let factory = ResourceScope::new; }',
    'use crate::resources::ResourceScope as Owner; fn build() { Owner::new(defaults); }',
    'type Owner = ResourceScope; fn build() { Owner::new(defaults); }',
    '#[cfg(test)] fn fixture() { ResourceScope::new(defaults); }',
    'fn build() { resources::try_connection(peer); }',
    'include!(concat!("resources/", "test_support.rs"));',
    '#[path = "resources/test_support.rs"] mod alias;'
)) {
    Assert-Rejected -Action { Assert-ResourceOwnershipSource -Path 'src/factory.rs' -Text $source } -Scenario $source
}
foreach ($source in @(
    'fn run() { fn nested() { ResourceScope::new(defaults); } }',
    'fn run() { ResourceScope::new(a); ResourceScope::new(b); }',
    'fn run() { let factory = ResourceScope::new; }'
    'impl Other { fn run() { ResourceScope::new(defaults); } }'
)) {
    Assert-Rejected -Action { Assert-ResourceOwnershipSource -Path 'src/process/supervisor.rs' -Text $source } -Scenario $source
}
foreach ($source in @('impl ResourceScope { fn fallback() { Self::new(defaults); } }',
    'impl ResourceScope { fn fallback() { <Self>::new(defaults); } }')) {
    Assert-Rejected -Action { Assert-ResourceOwnershipSource -Path 'src/resources/scope.rs' -Text $source } -Scenario $source
}
Write-Output 'Architecture guard fixtures passed: dependencies, target-root containment and explicit resource owners.'
