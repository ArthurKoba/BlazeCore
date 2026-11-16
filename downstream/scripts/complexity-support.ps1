#requires -Version 7.0
Set-StrictMode -Version Latest

function Read-ComplexityDiagnostics {
    param([string]$LogPath, [switch]$AllowFailedObservation, [string]$Root = $script:RepositoryRoot)
    $finished = $false
    $buildRecordSeen = $false
    $diagnostics = [Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
    foreach ($line in Get-Content -LiteralPath $LogPath) {
        if (-not $line.StartsWith('{')) { continue }
        $entry = $line | ConvertFrom-Json -Depth 100
        if ($entry.reason -eq 'build-finished') { $finished = $entry.success; $buildRecordSeen = $true; continue }
        if ($entry.reason -ne 'compiler-message') { continue }
        $message = $entry.message
        if ($message.level -notin @('warning', 'error')) { continue }
        if ($null -eq $message.code) { throw 'An unclassified compiler warning/error cannot be accepted.' }
        $span = @($message.spans | Where-Object is_primary)
        if ($span.Count -eq 0) { throw 'A lint diagnostic has no source location.' }
        foreach ($location in $span) {
            $path = Get-CanonicalSourcePath -Root $Root -Path $location.file_name
            $diagnostic = [pscustomobject]@{ code = $message.code.code; path = $path; line = $location.line_start; message = $message.message }
            $diagnostics["$($diagnostic.code):$($diagnostic.path):$($diagnostic.line):$($diagnostic.message)"] = $diagnostic
        }
    }
    if (-not $buildRecordSeen -or (-not $finished -and -not $AllowFailedObservation)) { throw 'Clippy did not emit the required successful build-finished record.' }
    return @($diagnostics.Values | Sort-Object path, line, message)
}

function Get-CanonicalSourcePath {
    param([string]$Root, [string]$Path)
    $absolute = [IO.Path]::GetFullPath($Path.Replace('\', '/'), $Root)
    $relative = [IO.Path]::GetRelativePath($Root, $absolute).Replace('\', '/')
    if ($relative -eq '..' -or $relative.StartsWith('../') -or [IO.Path]::IsPathRooted($relative)) { throw 'A diagnostic points outside the repository.' }
    return $relative
}

function Assert-UpstreamWarnings {
    param([object[]]$Diagnostics, [object]$Baseline, [string]$Root)
    if ($Baseline.schemaVersion -ne 1 -or $Baseline.toolchain -ne '1.99.1') { throw 'The upstream warning baseline is incompatible.' }
    foreach ($diagnostic in $Diagnostics) {
        $matching = @($Baseline.exceptions | Where-Object {
            $_.code -ceq $diagnostic.code -and $_.path -ceq $diagnostic.path -and $_.line -eq $diagnostic.line -and $_.message -ceq $diagnostic.message
        })
        if ($matching.Count -ne 1) { throw "Unaccepted upstream warning: $($diagnostic.code) $($diagnostic.path):$($diagnostic.line) $($diagnostic.message)" }
        $hash = Get-SourceFingerprint -Root $Root -RelativePath $diagnostic.path
        if ($hash -ne $matching[0].sha256) { throw "An edited source file cannot reuse its lint warning exception: $($diagnostic.path)" }
    }
}

function Get-SourceFingerprint {
    param([string]$Root, [string]$RelativePath)
    $rootPath = [IO.Path]::GetFullPath($Root) + [IO.Path]::DirectorySeparatorChar
    $path = [IO.Path]::GetFullPath((Join-Path $Root $RelativePath))
    $comparison = if ($IsWindows) { [StringComparison]::OrdinalIgnoreCase } else { [StringComparison]::Ordinal }
    if (-not $path.StartsWith($rootPath, $comparison)) { throw 'A diagnostic points outside the repository.' }
    $text = [Text.Encoding]::UTF8.GetString([IO.File]::ReadAllBytes($path)).Replace("`r`n", "`n")
    $hash = [Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($text))
    return [Convert]::ToHexString($hash).ToLowerInvariant()
}

function Assert-ComplexityBaseline {
    param([object[]]$Diagnostics, [object]$Baseline, [string]$Root)
    if ($Baseline.schemaVersion -ne 2 -or $Baseline.threshold -ne 15 -or $Baseline.toolchain -ne '1.99.1' -or $Baseline.fingerprint -ne 'sha256-utf8-lf') {
        throw 'The complexity baseline metadata is incompatible.'
    }
    foreach ($diagnostic in $Diagnostics) {
        $matching = @($Baseline.files | Where-Object {
            $_.path -ceq $diagnostic.path
        })
        if ($matching.Count -ne 1) { throw "Cognitive complexity exceeds 15: $($diagnostic.path):$($diagnostic.line) $($diagnostic.message)" }
        $hash = Get-SourceFingerprint -Root $Root -RelativePath $diagnostic.path
        if ($hash -ne $matching[0].sha256) { throw "An edited upstream file cannot reuse its complexity exception: $($diagnostic.path)" }
    }
}
