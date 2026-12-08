#requires -Version 7.0
#requires -RunAsAdministrator
[CmdletBinding()]
param([Parameter(Mandatory)][string]$OperatorSid)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$sid = [Security.Principal.SecurityIdentifier]::new($OperatorSid).Value
if ($sid -notmatch '^S-1-5-21-(?:[0-9]+-){3}[0-9]+$') { throw 'Expected a local or domain operator SID.' }
# The service and pinned WireGuardNT SDK are provisioned by the administrator before installation.
$directory = [Environment]::GetFolderPath('System')
$executable = Join-Path $directory 'blazecore.exe'
foreach ($path in @($directory, $executable, (Join-Path $directory 'wireguard.dll'))) {
    $item = Get-Item -Force -LiteralPath $path
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Native guard path cannot be a reparse point: $path" }
    $acl = Get-Acl -LiteralPath $path
    $trusted = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
    $idType = [Security.Principal.SecurityIdentifier]
    if ($acl.GetOwner($idType).Value -notin $trusted) { throw "Untrusted native guard owner: $path" }
    $unsafe = $acl.GetAccessRules($true, $true, $idType) | Where-Object {
        $_.AccessControlType -eq 'Allow' -and ([int]$_.FileSystemRights -band 0x500D0156) -and
        -not ($_.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -and
        $_.IdentityReference.Value -notin $trusted
    } | Select-Object -First 1
    if ($unsafe) { throw "Unprivileged write access to native guard artifact: $path" }
}
$name = 'BlazeCoreNativeGuard'
$command = '"{0}" windows-native-guard-service {1}' -f $executable, $sid
$existing = Get-CimInstance Win32_Service -Filter "Name = '$name'"
if ($existing) {
    if ($existing.PathName -ne $command -or $existing.StartName -ne 'LocalSystem' -or $existing.StartMode -ne 'Auto') {
        throw 'A service with different identity already exists. It will not be modified.'
    }
    if ($existing.State -ne 'Stopped') { throw 'Stop the existing guard through its verified lease lifecycle before reinstalling.' }
} else {
    $null = New-Service -Name $name -BinaryPathName $command -StartupType Automatic -DependsOn BFE
}
& sc.exe sidtype $name unrestricted
if ($LASTEXITCODE -ne 0) { throw 'Failed to enable the dedicated service SID.' }
& sc.exe config $name depend= BFE
if ($LASTEXITCODE -ne 0) { throw 'Failed to require BFE before native guard startup.' }
Start-Service -Name $name
Get-Service -Name $name
