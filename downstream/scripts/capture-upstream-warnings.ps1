#requires -Version 7.0
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{40}$')][string]$AcceptedUpstream,
    [Parameter(Mandatory)][string]$LogPath
)
. (Join-Path $PSScriptRoot 'common.ps1')
. (Join-Path $PSScriptRoot 'complexity-support.ps1')
Push-Location $script:RepositoryRoot
try {
    $revision = & git rev-parse HEAD
    if ($LASTEXITCODE -ne 0 -or $revision -ne $AcceptedUpstream) { throw 'Warning capture requires the accepted upstream HEAD.' }
    & git diff --quiet $AcceptedUpstream -- '*.rs' Cargo.toml Cargo.lock
    if ($LASTEXITCODE -ne 0) { throw 'Warning capture requires unchanged upstream source and dependencies.' }
    $allowedCodes = @('dead_code', 'unused_variables', 'unused_imports', 'unused_mut', 'clippy::io_other_error', 'clippy::needless_update')
    $diagnostics = @(Read-ComplexityDiagnostics -LogPath $LogPath -AllowFailedObservation | Where-Object code -ne 'clippy::cognitive_complexity')
    $exceptions = foreach ($diagnostic in $diagnostics) {
        if ($diagnostic.code -notin $allowedCodes) { throw "An unapproved diagnostic cannot enter the baseline: $($diagnostic.code)" }
        [pscustomobject]@{ code = $diagnostic.code; path = $diagnostic.path; line = $diagnostic.line; message = $diagnostic.message; sha256 = (Get-SourceFingerprint -Root $script:RepositoryRoot -RelativePath $diagnostic.path) }
    }
    [ordered]@{ schemaVersion = 1; upstreamCommit = $AcceptedUpstream; toolchain = $script:RustVersion; observedTarget = 'x86_64-pc-windows-msvc'; exceptions = @($exceptions) } |
        ConvertTo-Json -Depth 10 | Set-Content -LiteralPath (Join-Path $script:RepositoryRoot 'downstream/quality/upstream-warnings.json') -Encoding utf8NoBOM
    Write-Output "Captured $(@($exceptions).Count) exact upstream warning source locations for independent review."
} finally { Pop-Location }
