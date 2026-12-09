#requires -Version 7.0
[CmdletBinding()]
param([switch]$UseInstalledService)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '../../downstream/scripts/common.ps1')
. (Join-Path $PSScriptRoot '../../downstream/scripts/build-storage.ps1')

function Get-TestArtifact($Artifacts, [scriptblock]$Filter) {
    $matches = @($Artifacts | Where-Object $Filter)
    if ($matches.Count -ne 1) { throw "Expected exactly one Cargo executable for $Filter." }
    return $matches[0].executable
}

function Invoke-OperatorTest {
    param(
        [string]$Executable,
        [string]$TestName,
        [System.Management.Automation.PSCredential]$Credential,
        [string]$CoreExecutable,
        [string]$Scratch
    )
    $start = [Diagnostics.ProcessStartInfo]::new($Executable)
    $start.UseShellExecute = $false
    $start.WindowStyle = [Diagnostics.ProcessWindowStyle]::Hidden
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $start.StandardOutputEncoding = [Text.Encoding]::UTF8
    $start.StandardErrorEncoding = [Text.Encoding]::UTF8
    $start.WorkingDirectory = Split-Path -Parent $Executable
    if ($Credential) {
        $start.UserName = $Credential.UserName
        $start.Domain = $env:COMPUTERNAME
        $start.Password = $Credential.Password
        $start.Environment.Clear()
        $start.Environment['SystemRoot'] = $env:SystemRoot
        $start.Environment['PATH'] = Join-Path $env:SystemRoot 'System32'
        $start.Environment['TEMP'] = $Scratch
        $start.Environment['TMP'] = $Scratch
    }
    $start.Environment['BLAZECORE_WINDOWS_TUN_TEST_BIN'] = $CoreExecutable
    foreach ($argument in @('--ignored', '--exact', '--nocapture', $TestName)) {
        $start.ArgumentList.Add($argument)
    }
    $process = [Diagnostics.Process]::Start($start)
    try {
        $stdout = $process.StandardOutput.ReadToEndAsync()
        $stderr = $process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit(120000)) {
            $process.Kill($true)
            $process.WaitForExit()
            throw "Windows TUN test timed out: $TestName"
        }
        $output = $stdout.GetAwaiter().GetResult()
        Write-Output $output
        Write-Output $stderr.GetAwaiter().GetResult()
        if ($process.ExitCode -ne 0 -or $output -notmatch '(?m)^test result: ok\. 1 passed; 0 failed;') {
            throw "Windows TUN test did not pass exactly one case: $TestName"
        }
    } finally { $process.Dispose() }
}

function Invoke-AcceptanceTests {
    param(
        [string]$LibraryTest,
        [string]$ProcessTest,
        [string]$CoreExecutable,
        [System.Management.Automation.PSCredential]$Credential,
        [string]$Scratch
    )
    $tests = @(
        @{ Executable = $LibraryTest; TestName = 'desktop::windows::tests::service_capture_relays_tcp_udp_and_cleans_up_for_an_ordinary_user' }
        @{ Executable = $ProcessTest; TestName = 'windows_tun::service_owns_capture_at_cli_readiness_and_after_restart' }
    )
    $failures = [Collections.Generic.List[string]]::new()
    foreach ($test in $tests) {
        try {
            Invoke-OperatorTest @test -CoreExecutable $CoreExecutable -Credential $Credential -Scratch $Scratch
        } catch {
            $failures.Add($_.Exception.Message)
        }
    }
    if ($failures.Count) { throw ($failures -join "`n") }
}

if (-not $IsWindows) { throw 'This acceptance requires Windows.' }
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
$isAdministrator = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$serviceName = 'BlazeCoreTun'
$registered = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
if ($UseInstalledService) {
    if ($isAdministrator) { throw 'Run -UseInstalledService from an ordinary Windows terminal as the configured user.' }
    if (-not $registered -or $registered.Status -ne 'Running') {
        throw "Install and start $serviceName for this user once before using -UseInstalledService."
    }
} else {
    if (-not $isAdministrator) {
        throw 'Temporary stand setup requires an elevated Windows terminal. Use -UseInstalledService for regular runs.'
    }
    if ($registered) { throw "$serviceName is already registered. Use a fresh Windows test runner." }
}

$target = 'x86_64-pc-windows-msvc'
if ((Get-HostTarget) -ne $target) { throw "This acceptance requires the native $target toolchain." }
$stage = $null
$operator = $null
$service = $null
$startedLogon = $false
Push-Location $script:RepositoryRoot
try {
    $lines = & cargo "+$script:Toolchain" test --locked --features ffi --target $target --lib --test process_contract --no-run --message-format=json-render-diagnostics
    if ($LASTEXITCODE -ne 0) { throw "Windows TUN test build failed (exit $LASTEXITCODE)." }
    Restore-BlazeCoreWintun -Target $target -CargoTargetRoot (Get-BlazeCoreCargoTargetRoot)
    $artifacts = $lines | ForEach-Object { if ($_.StartsWith('{')) { $_ | ConvertFrom-Json } } |
        Where-Object { $_.reason -eq 'compiler-artifact' -and $_.executable }
    $core = Get-TestArtifact $artifacts { $_.target.name -eq 'blazecore' -and $_.target.kind -contains 'bin' -and -not $_.profile.test }
    $library = Get-TestArtifact $artifacts { $_.target.name -eq 'blazecore' -and $_.target.kind -notcontains 'bin' -and $_.profile.test }
    $contract = Get-TestArtifact $artifacts { $_.target.name -eq 'process_contract' -and $_.target.kind -contains 'test' }

    if ($UseInstalledService) {
        Invoke-AcceptanceTests -LibraryTest $library -ProcessTest $contract -CoreExecutable $core
        return
    }

    $suffix = [guid]::NewGuid().ToString('N').Substring(0, 12)
    $programFiles = [Environment]::GetFolderPath('ProgramFiles')
    $stage = Join-Path $programFiles "BlazeCore-Acceptance-$suffix"
    Assert-BlazeCoreBuildPath -Root $programFiles -Path $stage
    $savedCore = Join-Path $stage 'blazecore.exe'
    $libraryTest = Join-Path $stage 'blazecore-tests.exe'
    $processTest = Join-Path $stage 'process-contract.exe'
    $scratch = Join-Path $stage 'scratch'
    [void](New-Item -ItemType Directory -Path $stage)
    [void](New-Item -ItemType Directory -Path $scratch)
    Copy-Item -LiteralPath $core -Destination $savedCore
    Copy-Item -LiteralPath $library -Destination $libraryTest
    Copy-Item -LiteralPath $contract -Destination $processTest

    # The locked dependency supplies the driver staged beside the executable.
    $driver = Join-Path (Split-Path -Parent $core) 'wintun.dll'
    $hash = 'e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce'
    if ((Get-FileHash -LiteralPath $driver -Algorithm SHA256).Hash -ne $hash) { throw 'Packaged Wintun SHA-256 mismatch.' }
    Copy-Item -LiteralPath $driver -Destination $stage

    $password = ConvertTo-SecureString ([guid]::NewGuid().ToString('N') + 'aA1!') -AsPlainText -Force
    $operator = New-LocalUser -Name "BlazeT-$suffix" -Password $password
    $usersGroup = Get-LocalGroup -SID ([Security.Principal.SecurityIdentifier]::new('S-1-5-32-545'))
    if (-not (Get-LocalGroupMember -Group $usersGroup | Where-Object SID -EQ $operator.SID)) {
        Add-LocalGroupMember -Group $usersGroup -Member $operator
    }
    $scratchAcl = Get-Acl -LiteralPath $scratch
    $rule = [Security.AccessControl.FileSystemAccessRule]::new(
        $operator.SID, 'Modify', 'ContainerInherit,ObjectInherit', 'None', 'Allow'
    )
    $scratchAcl.AddAccessRule($rule)
    Set-Acl -LiteralPath $scratch -AclObject $scratchAcl

    $installer = Join-Path $script:RepositoryRoot 'downstream/scripts/install-windows-tun.ps1'
    $service = & $installer -InstallDirectory $stage -OperatorSid $operator.SID.Value
    if ((Get-Service -Name seclogon).Status -ne 'Running') {
        Start-Service -Name seclogon
        $startedLogon = $true
    }
    $credential = [System.Management.Automation.PSCredential]::new($operator.Name, $password)
    Invoke-AcceptanceTests -LibraryTest $libraryTest -ProcessTest $processTest -CoreExecutable $savedCore -Credential $credential -Scratch $scratch
} finally {
    try {
        if ($service) {
            try { Stop-Service -Name $serviceName }
            finally { Remove-Service -Name $serviceName }
        }
    } finally {
        try {
            try {
                if ($startedLogon) { Stop-Service -Name seclogon }
            } finally {
                if ($operator) { Remove-LocalUser -SID $operator.SID }
            }
        } finally {
            Pop-Location
            if ($stage -and (Test-Path -LiteralPath $stage)) {
                Assert-BlazeCoreBuildPath -Root $programFiles -Path $stage
                Remove-Item -LiteralPath $stage -Recurse -Force
            }
        }
    }
}
