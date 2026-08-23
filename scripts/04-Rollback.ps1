<#
.SYNOPSIS
Removes the dedicated audit GPO and restores captured local audit/SACL state.

.DESCRIPTION
Backs up and removes the package-managed GPO, refreshes computer policy, restores
the newest captured auditpol backup, and restores the newest captured registry
security descriptors. It does not modify the pre-existing extension or Default
Domain Policy GPOs.

.PARAMETER ConfirmRollback
Required safety switch acknowledging GPO removal and local state restoration.

.EXAMPLE
.\scripts\04-Rollback.ps1 -ConfirmRollback

.NOTES
Run elevated as a principal authorized to remove the package-managed GPO.

.LINK
https://learn.microsoft.com/powershell/module/grouppolicy/remove-gpo
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param([switch] $ConfirmRollback)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$packageRoot = Split-Path -Parent $PSScriptRoot
Import-Module (Join-Path $packageRoot 'AuditPolicy.Common.psm1') -Force
$config = Get-AuditPackageConfiguration

Assert-ElevatedSession
Assert-RequiredModules
if (-not $ConfirmRollback) {
    throw 'Specify -ConfirmRollback to authorize rollback.'
}

$evidence = Join-Path $packageRoot 'evidence'
$auditBackup = Get-ChildItem -Path $evidence -Filter 'audit-policy-before-*.csv' | Sort-Object LastWriteTime | Select-Object -First 1
$aclBackup = Get-ChildItem -Path $evidence -Filter 'registry-acl-before-*.json' | Sort-Object LastWriteTime | Select-Object -First 1
if (-not $auditBackup -or -not $aclBackup) {
    throw 'Required pre-change audit/ACL evidence was not found.'
}

$gpo = Get-GPO -Name $config.GpoName -Domain $config.DomainName -ErrorAction SilentlyContinue
if ($gpo -and $PSCmdlet.ShouldProcess($config.GpoName, 'Backup and remove GPO')) {
    $rollbackBackup = Join-Path $packageRoot 'backups\rollback'
    New-Item -ItemType Directory -Path $rollbackBackup -Force | Out-Null
    Backup-GPO -Guid $gpo.Id -Path $rollbackBackup -Domain $config.DomainName -Server $config.DomainController | Out-Null
    Remove-GPO -Guid $gpo.Id -Domain $config.DomainName -Server $config.DomainController
}

& gpupdate.exe /target:computer /force
if ($LASTEXITCODE -ne 0) {
    throw "gpupdate failed with exit code $LASTEXITCODE."
}

& auditpol.exe /restore "/file:$($auditBackup.FullName)"
if ($LASTEXITCODE -ne 0) {
    throw "auditpol restore failed with exit code $LASTEXITCODE."
}

foreach ($saved in (Get-Content -Raw -Path $aclBackup.FullName | ConvertFrom-Json)) {
    $acl = [Security.AccessControl.RegistrySecurity]::new()
    $acl.SetSecurityDescriptorSddlForm($saved.Sddl)
    Set-Acl -Path $saved.Path -AclObject $acl
}

Write-Host 'Rollback completed. Review gpresult and auditpol output before closing the change.'
