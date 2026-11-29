#requires -Version 7.0
Set-StrictMode -Version Latest

function Assert-GitWhitespace {
    param([string]$BaseRevision, [string]$RemoteName)
    & git diff --check
    if ($LASTEXITCODE -ne 0) { throw 'Unstaged whitespace validation failed.' }
    & git diff --cached --check
    if ($LASTEXITCODE -ne 0) { throw 'Staged whitespace validation failed.' }
    $untracked = & git ls-files --others --exclude-standard
    if ($LASTEXITCODE -ne 0) { throw 'Could not enumerate new files.' }
    foreach ($path in $untracked) {
        $whitespaceErrors = & git diff --no-index --check -- /dev/null $path 2>$null
        if ($LASTEXITCODE -gt 1 -or $whitespaceErrors) { throw "New-file whitespace validation failed: $path $whitespaceErrors" }
    }
    $revisions = Get-PendingCommits -BaseRevision $BaseRevision -RemoteName $RemoteName
    foreach ($revision in $revisions) {
        & git show --check --format=oneline $revision
        if ($LASTEXITCODE -ne 0) { throw "Committed whitespace validation failed: $revision" }
    }
}

function Get-PendingCommits {
    param([string]$BaseRevision, [string]$RemoteName)
    $commits = @()
    if ($RemoteName) {
        foreach ($line in ([Console]::In.ReadToEnd() -split '\r?\n')) {
            if (-not $line.Trim()) { continue }
            $fields = $line -split ' ', 4
            if ($fields.Count -ne 4) { throw 'Invalid pre-push ref input.' }
            if ($fields[1] -match '^0+$') { continue }
            [string[]]$revisionArguments = if ($fields[3] -match '^0+$') { @($fields[1], '--not', "--remotes=$RemoteName") } else { @("$($fields[3])..$($fields[1])") }
            $commits += & git rev-list @revisionArguments
            if ($LASTEXITCODE -ne 0) { throw 'Could not enumerate pushed commits.' }
        }
    }
    if ($BaseRevision) {
        $commits += & git rev-list "$BaseRevision..HEAD"
        if ($LASTEXITCODE -ne 0) { throw 'Could not enumerate the verification commit range.' }
    }
    return @($commits | Sort-Object -Unique)
}
