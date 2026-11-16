#requires -Version 7.0
[CmdletBinding()]
param()
. (Join-Path $PSScriptRoot 'common.ps1')
. (Join-Path $PSScriptRoot 'complexity-support.ps1')
Push-Location $script:RepositoryRoot
$oldConfig = $env:CLIPPY_CONF_DIR
try {
    $env:CLIPPY_CONF_DIR = Join-Path $script:RepositoryRoot 'downstream/quality'
    $target = Get-HostTarget
    $logPath = Join-Path (Get-ArtifactDirectory) "clippy-$target.jsonl"
    $baselinePath = Join-Path $script:RepositoryRoot 'downstream/quality/complexity-baseline.json'
    & cargo "+$script:Toolchain" clippy --workspace --all-targets --all-features --locked --target $target --message-format=json -- -D warnings --force-warn=clippy::cognitive_complexity --force-warn=dead_code --force-warn=unused_variables --force-warn=unused_imports --force-warn=unused_mut --force-warn=clippy::io_other_error --force-warn=clippy::needless_update 2>&1 |
        ForEach-Object { $_.ToString() } | Set-Content -LiteralPath $logPath -Encoding utf8NoBOM
    if ($LASTEXITCODE -ne 0) { throw "Clippy failed. See $logPath" }
    $diagnostics = @(Read-ComplexityDiagnostics -LogPath $logPath)
    if (-not (Test-Path -LiteralPath $baselinePath)) { throw 'An independently reviewed upstream complexity baseline is required.' }
    $baseline = Get-Content -LiteralPath $baselinePath -Raw | ConvertFrom-Json
    $complexity = @($diagnostics | Where-Object code -eq 'clippy::cognitive_complexity')
    $warnings = @($diagnostics | Where-Object code -ne 'clippy::cognitive_complexity')
    Assert-ComplexityBaseline -Diagnostics $complexity -Baseline $baseline -Root $script:RepositoryRoot
    $warningBaseline = Get-Content -LiteralPath (Join-Path $script:RepositoryRoot 'downstream/quality/upstream-warnings.json') -Raw | ConvertFrom-Json
    Assert-UpstreamWarnings -Diagnostics $warnings -Baseline $warningBaseline -Root $script:RepositoryRoot
    $diagnostics | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath (Join-Path (Get-ArtifactDirectory) "complexity-$target.json") -Encoding utf8NoBOM
    Write-Output "Clippy passed; $($complexity.Count) unchanged upstream complexity locations and $($warnings.Count) exact upstream warning locations matched."
} finally {
    $env:CLIPPY_CONF_DIR = $oldConfig
    Pop-Location
}
