#requires -Version 7.0
[CmdletBinding()]
param()
. (Join-Path $PSScriptRoot 'common.ps1')

Push-Location $script:RepositoryRoot
try {
    $tool = Get-Command cbindgen -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if (!$tool) { throw 'Install cbindgen 0.29.4 and make it available on PATH.' }
    $version = & $tool.Source --version
    if ($LASTEXITCODE -ne 0 -or $version -cne 'cbindgen 0.29.4') { throw 'C header verification requires cbindgen 0.29.4.' }
    & $tool.Source --quiet --verify --config cbindgen.toml --output include/blazecore.h src/ffi/mod.rs
    if ($LASTEXITCODE -ne 0) { throw 'The C header does not match the Rust FFI declarations.' }
    Write-Output 'C header matches the Rust FFI declarations.'
} finally { Pop-Location }
