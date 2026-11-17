#requires -Version 7.0
#requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$OperatorSid,
    [string]$InstallDirectory = (Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'BlazeCore')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Assert-ProtectedServicePath([string]$Path) {
    $trusted = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
    $identityType = [Security.Principal.SecurityIdentifier]
    if ((Get-Item -Force -LiteralPath $Path).Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw "Windows TUN service paths cannot contain reparse points: $Path"
    }
    $acl = Get-Acl -LiteralPath $Path
    if ($acl.GetOwner($identityType).Value -notin $trusted) {
        throw "Windows TUN service paths must have a privileged owner: $Path"
    }
    $writeRights = [Security.AccessControl.FileSystemRights]'Write, Delete, DeleteSubdirectoriesAndFiles, ChangePermissions, TakeOwnership'
    $writeMask = [int]$writeRights -bor 0x50000000 # GENERIC_WRITE and GENERIC_ALL
    $unsafeRule = $acl.GetAccessRules($true, $true, $identityType) | Where-Object {
        $_.AccessControlType -eq 'Allow' -and ($_.FileSystemRights -band $writeMask) -and
            -not ($_.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -and
            $_.IdentityReference.Value -notin $trusted
    } | Select-Object -First 1
    if ($unsafeRule) { throw "Windows TUN service paths must be writable only by privileged accounts: $Path" }
}

function Resolve-ServiceExecutable([string]$Directory) {
    if (-not [IO.Path]::IsPathFullyQualified($Directory)) { throw 'The install directory must be absolute.' }
    $root = [Environment]::GetFolderPath('ProgramFiles')
    $directoryPath = [IO.Path]::TrimEndingDirectorySeparator([IO.Path]::GetFullPath($Directory))
    $rootPrefix = $root + [IO.Path]::DirectorySeparatorChar
    if (-not $directoryPath.StartsWith($rootPrefix, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'The Windows TUN service must be installed in a protected directory under Program Files.'
    }
    for ($cursor = $directoryPath; $cursor -ne $root; $cursor = Split-Path -Parent $cursor) {
        Assert-ProtectedServicePath $cursor
    }
    Assert-ProtectedServicePath $root
    foreach ($name in 'blazecore.exe', 'wintun.dll') {
        $file = Join-Path $directoryPath $name
        if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { throw "Missing service artifact: $file" }
        Assert-ProtectedServicePath $file
    }
    Join-Path $directoryPath 'blazecore.exe'
}

$sid = [Security.Principal.SecurityIdentifier]::new($OperatorSid).Value
if ($sid -notmatch '^S-1-5-21-(?:[0-9]+-){3}[0-9]+$') {
    throw 'The operator must be a local or domain user SID.'
}
$executable = Resolve-ServiceExecutable $InstallDirectory
$command = '"{0}" windows-tun-service {1}' -f $executable, $sid
$serviceName = 'BlazeCoreTun'
$registered = Get-CimInstance -ClassName Win32_Service -Filter "Name = '$serviceName'"
if ($registered) {
    if ($registered.PathName -ne $command -or $registered.StartName -ne 'LocalSystem' -or $registered.StartMode -ne 'Auto') {
        throw "The registered $serviceName has different settings. Stop and remove it before changing its installation."
    }
    if ($registered.State -ne 'Running') { Start-Service -Name $serviceName }
} else {
    $null = New-Service -Name $serviceName -BinaryPathName $command -StartupType Automatic
    try { Start-Service -Name $serviceName }
    catch {
        Remove-Service -Name $serviceName -ErrorAction Continue
        throw
    }
}
Get-Service -Name $serviceName
