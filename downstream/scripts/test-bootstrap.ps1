#requires -Version 7.0
[CmdletBinding()]
param()
. (Join-Path $PSScriptRoot 'common.ps1')
. (Join-Path $PSScriptRoot 'complexity-support.ps1')
. (Join-Path $PSScriptRoot 'git-checks.ps1')

function Assert-Throws {
    param([scriptblock]$Action, [string]$Case)
    $failed = $false
    try { & $Action } catch { $failed = $true }
    if (-not $failed) { throw "Expected rejection: $Case" }
    Write-Output "PASS: $Case rejected."
}

function Write-FixtureLog {
    param([string]$Path, [object[]]$Entries)
    $Entries | ForEach-Object { $_ | ConvertTo-Json -Depth 20 -Compress } | Set-Content -LiteralPath $Path -Encoding utf8NoBOM
}

function Invoke-FixtureClippy {
    param([string]$FixtureRoot, [string]$LogPath)
    Push-Location $FixtureRoot
    try {
        & cargo "+$script:Toolchain" clippy --offline --message-format=json -- -A warnings --force-warn=clippy::cognitive_complexity 2>&1 |
            ForEach-Object { $_.ToString() } | Set-Content -LiteralPath $LogPath -Encoding utf8NoBOM
        if ($LASTEXITCODE -ne 0) { throw 'The isolated Clippy fixture did not compile.' }
    } finally { Pop-Location }
}

$consoleInput = [Console]::In
Push-Location $script:RepositoryRoot
try {
    $tip, $base = & git rev-list --first-parent --max-count=2 HEAD
    if ($LASTEXITCODE -ne 0 -or !$base) { throw 'The pre-push fixture requires an existing Git commit range.' }
    $expected = @(& git rev-list "$base..$tip" | Sort-Object -Unique)
    if ($LASTEXITCODE -ne 0) { throw 'Cannot enumerate the expected pre-push commit range.' }
    [Console]::SetIn([IO.StringReader]::new("refs/heads/fixture $tip refs/heads/fixture $base"))
    $pending = @(Get-PendingCommits -RemoteName origin)
    if (($pending -join ' ') -cne ($expected -join ' ')) { throw 'The existing-ref push must enumerate the complete commit range.' }
    Write-Output 'PASS: existing-ref pre-push input preserved the full revision argument.'
} finally {
    [Console]::SetIn($consoleInput)
    Pop-Location
}

$fixture = Join-Path (Get-ArtifactDirectory) ('bootstrap-fixture-' + [guid]::NewGuid().ToString('N'))
[void](New-Item -ItemType Directory -Path (Join-Path $fixture 'src') -Force)
$oldConfig = $env:CLIPPY_CONF_DIR
$oldTarget = $env:CARGO_TARGET_DIR
try {
    $env:CLIPPY_CONF_DIR = Join-Path $script:RepositoryRoot 'downstream/quality'
    $env:CARGO_TARGET_DIR = Join-Path $fixture 'target'
    $manifest = "[package]`nname = 'complexity-fixture'`nversion = '0.0.0'`nedition = '2024'`n[workspace]`n"
    Set-Content -LiteralPath (Join-Path $fixture 'Cargo.toml') -Value $manifest -Encoding utf8NoBOM
    $sourcePath = Join-Path $fixture 'src/lib.rs'
    $branches = (0..13 | ForEach-Object { "if n > $_ { v += 1; }" }) -join ' '
    $source = '#![allow(dead_code)]' + "`n" + '#[allow(clippy::cognitive_complexity)]' + "`n" + "fn measured(n: i32) -> i32 { let mut v=0; $branches EXTRA v }"
    Set-Content -LiteralPath $sourcePath -Value $source.Replace('EXTRA', '') -Encoding utf8NoBOM
    $log = Join-Path $fixture 'clippy.jsonl'
    Invoke-FixtureClippy -FixtureRoot $fixture -LogPath $log
    $diagnostics = @(Read-ComplexityDiagnostics -LogPath $log -Root $fixture)
    if ($diagnostics.Count -ne 0) { throw 'Cognitive complexity 15 must pass.' }
    Write-Output 'PASS: actual Rust cognitive complexity 15 accepted.'
    Set-Content -LiteralPath $sourcePath -Value $source.Replace('EXTRA', 'if n>99 { v+=1; }') -Encoding utf8NoBOM
    Invoke-FixtureClippy -FixtureRoot $fixture -LogPath $log
    $diagnostics = @(Read-ComplexityDiagnostics -LogPath $log -Root $fixture)
    if ($diagnostics.Count -ne 1 -or $diagnostics[0].message -notmatch '\(16/15\)') { throw 'The fixture must emit exactly cognitive complexity 16/15.' }
    $emptyBaseline = [pscustomobject]@{ schemaVersion = 2; threshold = 15; toolchain = '1.99.1'; fingerprint = 'sha256-utf8-lf'; files = @() }
    Assert-Throws { Assert-ComplexityBaseline -Diagnostics $diagnostics -Baseline $emptyBaseline -Root $fixture } 'new complexity-16 source despite allow attribute'
    $entry = [pscustomobject]@{ path = 'src/lib.rs'; sha256 = (Get-SourceFingerprint -Root $fixture -RelativePath 'src/lib.rs') }
    $knownBaseline = [pscustomobject]@{ schemaVersion = 2; threshold = 15; toolchain = '1.99.1'; fingerprint = 'sha256-utf8-lf'; files = @($entry) }
    Assert-ComplexityBaseline -Diagnostics $diagnostics -Baseline $knownBaseline -Root $fixture
    Write-Output 'PASS: an unchanged accepted source fingerprint matched.'
    Add-Content -LiteralPath $sourcePath -Value '// source changed'
    Assert-Throws { Assert-ComplexityBaseline -Diagnostics $diagnostics -Baseline $knownBaseline -Root $fixture } 'edited source reusing complexity exemption'
    Set-Content -LiteralPath $log -Value '{broken' -Encoding utf8NoBOM
    Assert-Throws { Read-ComplexityDiagnostics -LogPath $log } 'malformed diagnostic JSON'
    Set-Content -LiteralPath $log -Value '{"reason":"compiler-artifact"}' -Encoding utf8NoBOM
    Assert-Throws { Read-ComplexityDiagnostics -LogPath $log } 'missing build-finished'
    Write-FixtureLog -Path $log -Entries @(@{reason='build-finished';success=$false})
    Assert-Throws { Read-ComplexityDiagnostics -LogPath $log } 'failed Clippy compilation'
    $warning = [pscustomobject]@{code='dead_code';path='src/lib.rs';line=1;message='known upstream warning'}
    $warningEntry = [pscustomobject]@{code=$warning.code;path=$warning.path;line=$warning.line;message=$warning.message;sha256=(Get-SourceFingerprint -Root $fixture -RelativePath $warning.path)}
    $warningBaseline = [pscustomobject]@{schemaVersion=1;toolchain='1.99.1';exceptions=@($warningEntry)}
    Assert-UpstreamWarnings -Diagnostics @($warning) -Baseline $warningBaseline -Root $fixture
    Write-Output 'PASS: an exact unchanged upstream warning matched.'
    $newWarning = [pscustomobject]@{code='dead_code';path='src/lib.rs';line=1;message='new warning'}
    Assert-Throws { Assert-UpstreamWarnings -Diagnostics @($newWarning) -Baseline $warningBaseline -Root $fixture } 'new warning in a force-warn category'
    Add-Content -LiteralPath $sourcePath -Value '// changed again'
    Assert-Throws { Assert-UpstreamWarnings -Diagnostics @($warning) -Baseline $warningBaseline -Root $fixture } 'edited source reusing ordinary-warning exemption'
    $spans = @(@{is_primary=$true;file_name='src\lib.rs';line_start=1}, @{is_primary=$true;file_name='src\lib.rs';line_start=2})
    Write-FixtureLog -Path $log -Entries @(@{reason='compiler-message';message=@{level='warning';code=@{code='dead_code'};spans=$spans;message='multi-location'}}, @{reason='build-finished';success=$true})
    $expanded = @(Read-ComplexityDiagnostics -LogPath $log -Root $fixture)
    if ($expanded.Count -ne 2 -or $expanded[0].path -ne 'src/lib.rs') { throw 'Windows paths/multiple primary spans must be preserved.' }
    Write-Output 'PASS: Windows paths and multiple primary spans normalized.'
    Write-Output "Bootstrap fixtures passed. Evidence directory: $fixture"
} finally {
    $env:CLIPPY_CONF_DIR = $oldConfig
    $env:CARGO_TARGET_DIR = $oldTarget
}
