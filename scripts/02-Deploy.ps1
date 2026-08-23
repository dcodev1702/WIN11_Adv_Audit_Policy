<#
.SYNOPSIS
Creates and applies a single-client Advanced Audit Policy domain GPO.

.DESCRIPTION
Creates a dedicated GPO linked to OU=VSCode and security-filters it so only
WIN11-WSL2 can apply it. The GPO contains Microsoft's unconditional Windows
client Stronger audit recommendations, explicit Registry and Detailed File
Share auditing, targeted Edge/Chrome registry SACLs, and the advanced-policy
override setting.

.PARAMETER UpdateExisting
Updates a GPO with the configured name instead of stopping when it exists.

.PARAMETER SkipGpUpdate
Creates the domain policy without immediately refreshing computer policy locally.

.EXAMPLE
.\scripts\02-Deploy.ps1

.NOTES
Run from elevated Windows PowerShell as a principal authorized to create, link,
and secure domain GPOs. Pre-change evidence is saved before deployment.

.LINK
https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-gpac/
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [switch] $UpdateExisting,
    [switch] $SkipGpUpdate
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$packageRoot = Split-Path -Parent $PSScriptRoot
Import-Module (Join-Path $packageRoot 'AuditPolicy.Common.psm1') -Force
$config = Get-AuditPackageConfiguration

Assert-ElevatedSession
Assert-RequiredModules

$computer = Get-ADComputer -Identity $config.TargetComputer -Server $config.DomainController -Properties DistinguishedName
if ($computer.DistinguishedName -notlike "*,$($config.TargetOu)") {
    throw "Target computer is not in $($config.TargetOu): $($computer.DistinguishedName)"
}

$existing = Get-GPO -Name $config.GpoName -Domain $config.DomainName -ErrorAction SilentlyContinue
if ($existing -and -not $UpdateExisting) {
    throw "GPO '$($config.GpoName)' already exists. Use -UpdateExisting only after reviewing the existing policy."
}

$evidenceDirectory = Join-Path $packageRoot 'evidence'
$originalBaseline = Get-ChildItem -Path $evidenceDirectory -Filter 'audit-policy-before-*.csv' -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $originalBaseline) {
    Save-PreChangeEvidence -Configuration $config -EvidenceDirectory $evidenceDirectory
}

if (-not $PSCmdlet.ShouldProcess($config.GpoName, 'Create or update and link Advanced Audit Policy GPO')) {
    return
}

$gpo = if ($existing) {
    $existing
}
else {
    New-GPO -Name $config.GpoName -Comment 'Single-client Microsoft Stronger audit policy plus targeted browser registry auditing.' -Domain $config.DomainName -Server $config.DomainController
}
$gpo.GpoStatus = [Microsoft.GroupPolicy.GpoStatus]::UserSettingsDisabled

$gpoObject = Get-GpoAdObject -GpoId $gpo.Id -DomainName $config.DomainName -Server $config.DomainController
$auditDirectory = Join-Path $gpoObject.gPCFileSysPath 'Machine\Microsoft\Windows NT\Audit'
$securityDirectory = Join-Path $gpoObject.gPCFileSysPath 'Machine\Microsoft\Windows NT\SecEdit'
New-Item -ItemType Directory -Path $auditDirectory -Force | Out-Null
New-Item -ItemType Directory -Path $securityDirectory -Force | Out-Null

$auditContent = New-AdvancedAuditCsvContent -ComputerName $config.TargetComputer -Entries $config.AuditEntries
$auditPath = Join-Path $auditDirectory 'audit.csv'
Write-Utf8Bom -Path $auditPath -Content $auditContent

# Assert the exact Registry row before the GPO is made applicable.
$expectedRegistryRow = "$($config.TargetComputer),System,Registry,{0CCE921E-69AE-11D9-BED3-505054503030},Success and Failure,,3"
if ($auditContent -notmatch [regex]::Escape($expectedRegistryRow)) {
    throw "Generated audit.csv does not contain the required Registry row: $expectedRegistryRow"
}

$registrySddlByPath = @{}
foreach ($path in $config.RegistryAuditTargets) {
    $registrySddlByPath[$path] = Get-RegistryAuditSddl -Path $path
}
$securityTemplate = New-SecurityTemplateContent -RegistrySddlByPath $registrySddlByPath
Write-Utf16LeBom -Path (Join-Path $securityDirectory 'GptTmpl.inf') -Content $securityTemplate

Add-GpoMachineExtensionPair -GpoId $gpo.Id -ExtensionPair $config.SecurityExtensionPair -DomainName $config.DomainName -Server $config.DomainController
Add-GpoMachineExtensionPair -GpoId $gpo.Id -ExtensionPair $config.AuditExtensionPair -DomainName $config.DomainName -Server $config.DomainController

# Force advanced subcategories to override legacy category-level audit settings.
Set-GPRegistryValue -Guid $gpo.Id -Key 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa' -ValueName 'SCENoApplyLegacyAuditPolicy' -Type DWord -Value 1 -Domain $config.DomainName -Server $config.DomainController

# Preserve GPO readability for all authenticated principals, but grant Apply only
# to the target computer. This remains single-client even if the OU later grows.
Set-GPPermission -Guid $gpo.Id -TargetName 'Authenticated Users' -TargetType Group -PermissionLevel GpoRead -Replace -Domain $config.DomainName
Set-GPPermission -Guid $gpo.Id -TargetName $config.TargetComputer -TargetType Computer -PermissionLevel GpoApply -Domain $config.DomainName

$inheritance = Get-GPInheritance -Target $config.TargetOu -Domain $config.DomainName
if ($inheritance.GpoLinks.DisplayName -notcontains $config.GpoName) {
    New-GPLink -Guid $gpo.Id -Target $config.TargetOu -LinkEnabled Yes -Domain $config.DomainName -Server $config.DomainController | Out-Null
}

$backupDirectory = Join-Path $packageRoot 'backups'
New-Item -ItemType Directory -Path $backupDirectory -Force | Out-Null
Backup-GPO -Guid $gpo.Id -Path $backupDirectory -Domain $config.DomainName -Server $config.DomainController | Out-Null

if (-not $SkipGpUpdate) {
    & gpupdate.exe /target:computer /force
    if ($LASTEXITCODE -ne 0) {
        throw "gpupdate failed with exit code $LASTEXITCODE."
    }
}

& (Join-Path $PSScriptRoot '03-Validate.ps1') -SkipEventTest
