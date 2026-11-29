#requires -Version 7.0
function Get-RustOwnershipMask {
    param([string]$Text)
    # Keep offsets and delimiters, masking only comments and Rust literals.
    $tokens = [regex]'(?s)//[^\r\n]*|/\*|(?:br|r)(?<hash>\#*)".*?"\k<hash>|b?"(?:\\.|[^"\\])*"|b?''(?:\\(?:u\{[^}]+\}|x[0-9A-Fa-f]{2}|.)|[^''\\\r\n])'''
    $masked = $Text.ToCharArray()
    $position = 0
    while ($position -lt $Text.Length) {
        $token = $tokens.Match($Text, $position)
        if (-not $token.Success) { break }
        $end = $token.Index + $token.Length
        if ($token.Value -eq '/*') {
            $depth = 1
            while ($depth -gt 0) {
                $open = $Text.IndexOf('/*', $end, [StringComparison]::Ordinal)
                $close = $Text.IndexOf('*/', $end, [StringComparison]::Ordinal)
                if ($close -lt 0) { throw 'Unterminated Rust comment in ownership guard.' }
                if ($open -ge 0 -and $open -lt $close) { $depth++; $end = $open + 2 }
                else { $depth--; $end = $close + 2 }
            }
        }
        for ($index = $token.Index; $index -lt $end; $index++) {
            if ($masked[$index] -notin @("`r", "`n")) { $masked[$index] = ' ' }
        }
        $position = $end
    }
    return -join $masked
}

function Get-RustFunctionSpans {
    param([string]$Mask)
    $scan = 0
    $braceDepth = 0
    foreach ($function in [regex]::Matches($Mask, '\bfn\s+(?<name>\w+)[^{;]*\{')) {
        while ($scan -lt $function.Index) {
            if ($Mask[$scan] -eq '{') { $braceDepth++ }
            elseif ($Mask[$scan] -eq '}') { $braceDepth-- }
            $scan++
        }
        $start = $function.Index + $function.Length - 1
        $depth = 1
        $end = $start + 1
        while ($end -lt $Mask.Length -and $depth -gt 0) {
            if ($Mask[$end] -eq '{') { $depth++ }
            elseif ($Mask[$end] -eq '}') { $depth-- }
            $end++
        }
        if ($depth -ne 0) { throw 'Unbalanced Rust function in ownership guard.' }
        [pscustomobject]@{ Name = $function.Groups['name'].Value; Start = $start; End = $end; Depth = $braceDepth }
    }
}

function Assert-ResourceOwnershipSource {
    param([string]$Text, [string]$Path)
    $mask = Get-RustOwnershipMask $Text
    if ($mask -match '\binclude\s*!') { throw "Included Rust source bypasses resource ownership in $Path." }
    foreach ($attribute in [regex]::Matches($mask, '#\s*\[\s*path\b[^\]]*\]')) {
        if ($Text.Substring($attribute.Index, $attribute.Length) -match '\btest_support\.rs\b') {
            throw "Resource fixture module has an alternate source path in $Path."
        }
    }
    if ($mask -match '\bresources\s*::\s*(?:limits|configure|try_connection|try_stream|try_quic_memory|quic_memory_exhausted|configure_quic|configure_quic_transport)\b') {
        throw "Ambient resource API in $Path."
    }
    if ($mask -match '\bResourceScope\s+as\b|\btype\s+\w+[^;=]*=[^;]*\bResourceScope\b') {
        throw "Aliased resource owner in $Path."
    }
    if ($Path -eq 'src/resources/scope.rs' -and $mask -match '(?:<\s*)?\bSelf\s*(?:>\s*)?::\s*new\b') {
        throw 'ResourceScope must not contain a fallback Self::new factory.'
    }
    $entries = @{
        'src/process/supervisor.rs' = 'run'
        'src/ffi/common.rs' = 'run_with_selection'
        'src/process.rs' = 'validate_configs'
        'src/config/mod.rs' = 'compile_configs'
        'src/config/validate.rs' = 'create_server_configs'
        'src/resources/test_support.rs' = 'new_scope'
    }
    $constructors = [regex]::Matches($mask, '(?:<\s*)?\bResourceScope\s*(?:>\s*)?::\s*new\b')
    $functions = @(Get-RustFunctionSpans $mask)
    foreach ($constructor in $constructors) {
        $owners = @($functions | Where-Object { $_.Start -lt $constructor.Index -and $_.End -gt $constructor.Index })
        if (-not $entries.ContainsKey($Path) -or $owners.Count -ne 1 -or $owners[0].Depth -ne 0 -or $owners[0].Name -cne $entries[$Path]) {
            throw "ResourceScope allocation outside its explicit entry in $Path."
        }
        $tail = $mask.Substring($constructor.Index + $constructor.Length)
        if ($tail -notmatch '^\s*\(' -or $constructors.Count -ne 1) {
            throw "Indirect or repeated ResourceScope constructor in $Path."
        }
    }
}
