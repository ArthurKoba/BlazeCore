#requires -Version 7.0
[CmdletBinding()]
param([Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{40}$')][string]$AcceptedUpstream)
. (Join-Path $PSScriptRoot 'common.ps1')
. (Join-Path $PSScriptRoot 'complexity-support.ps1')
Push-Location $script:RepositoryRoot
try {
    $headRevision = & git rev-parse HEAD
    if ($LASTEXITCODE -ne 0 -or $headRevision -ne $AcceptedUpstream) { throw 'Capture requires the exact independently accepted upstream HEAD.' }
    & git diff --quiet $AcceptedUpstream -- '*.rs' Cargo.toml Cargo.lock
    if ($LASTEXITCODE -ne 0) { throw 'Capture requires unchanged upstream Rust source and dependencies.' }
    $newRustFiles = & git ls-files --others --exclude-standard -- '*.rs'
    if ($LASTEXITCODE -ne 0 -or $newRustFiles) { throw 'Capture refuses untracked Rust source.' }
    $paths = & git ls-tree -r --name-only $AcceptedUpstream
    if ($LASTEXITCODE -ne 0) { throw 'Could not read the upstream source tree.' }
    $files = foreach ($path in ($paths | Where-Object { $_.EndsWith('.rs') } | Sort-Object)) {
        [pscustomobject]@{ path = $path; sha256 = (Get-SourceFingerprint -Root $script:RepositoryRoot -RelativePath $path) }
    }
    [ordered]@{ schemaVersion = 2; upstreamCommit = $AcceptedUpstream; toolchain = $script:RustVersion; threshold = 15; fingerprint = 'sha256-utf8-lf'; files = @($files) } |
        ConvertTo-Json -Depth 10 | Set-Content -LiteralPath (Join-Path $script:RepositoryRoot 'downstream/quality/complexity-baseline.json') -Encoding utf8NoBOM
    Write-Output "Captured $(@($files).Count) unchanged upstream Rust source fingerprints. Review the baseline before use."
} finally { Pop-Location }
