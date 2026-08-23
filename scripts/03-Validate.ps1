<#
.SYNOPSIS
Validates the deployed audit GPO, effective subcategories, and registry SACLs.

.DESCRIPTION
Checks the domain GPO artifacts and security filtering, verifies all expected
audit subcategories, and confirms inherited Success/Failure audit rules on the
Edge and Chrome policy roots. An optional controlled event test creates and
removes a temporary value under each browser policy root and checks event 4657.

.PARAMETER SkipEventTest
Skips the controlled temporary registry-value test.

.EXAMPLE
.\scripts\03-Validate.ps1

.EXAMPLE
.\scripts\03-Validate.ps1 -SkipEventTest

.NOTES
Run elevated. The event test uses a temporary value named
_RCCE_AuditValidation and removes it immediately.

.LINK
https://learn.microsoft.com/windows/security/threat-protection/auditing/event-4657
#>
[CmdletBinding()]
param([switch] $SkipEventTest)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$packageRoot = Split-Path -Parent $PSScriptRoot
Import-Module (Join-Path $packageRoot 'AuditPolicy.Common.psm1') -Force
$config = Get-AuditPackageConfiguration

Assert-ElevatedSession
Assert-RequiredModules

$gpo = Get-GPO -Name $config.GpoName -Domain $config.DomainName -Server $config.DomainController
$gpoObject = Get-GpoAdObject -GpoId $gpo.Id -DomainName $config.DomainName -Server $config.DomainController
$auditPath = Join-Path $gpoObject.gPCFileSysPath 'Machine\Microsoft\Windows NT\Audit\audit.csv'
if (-not (Test-Path $auditPath)) {
    throw "GPO audit.csv is missing: $auditPath"
}

$failures = [Collections.Generic.List[string]]::new()
$auditBytes = [IO.File]::ReadAllBytes($auditPath)
if ($auditBytes.Length -lt 3 -or $auditBytes[0] -ne 0xEF -or $auditBytes[1] -ne 0xBB -or $auditBytes[2] -ne 0xBF) {
    $failures.Add('GPO audit.csv is not UTF-8 with BOM as required by MS-GPAC.')
}
if (-not ([string]$gpoObject.gPCMachineExtensionNames).Contains($config.AuditExtensionPair)) {
    $failures.Add('GPO is missing the MS-GPAC Audit CSE/tool extension pair.')
}

$gpoAudit = Import-Csv -Path $auditPath
foreach ($expected in $config.AuditEntries) {
    $row = $gpoAudit | Where-Object { $_.'Subcategory GUID' -eq $expected.Guid }
    if (-not $row) {
        $failures.Add("GPO audit.csv missing $($expected.Name) $($expected.Guid)")
        continue
    }
    if ([int]$row.'Setting Value' -ne $expected.SettingValue) {
        $failures.Add("GPO audit.csv has wrong setting for $($expected.Name): $($row.'Setting Value')")
    }
}

# Explicitly guard the requirement called out during implementation.
$registryRow = $gpoAudit | Where-Object { $_.'Subcategory GUID' -eq '{0CCE921E-69AE-11D9-BED3-505054503030}' }
if ($registryRow.'Inclusion Setting' -ne 'Success and Failure' -or [int]$registryRow.'Setting Value' -ne 3) {
    $failures.Add('Registry audit row is not Success and Failure / Setting Value 3.')
}

$effective = & auditpol.exe /get /category:* /r | ConvertFrom-Csv
foreach ($expected in $config.AuditEntries) {
    $row = $effective | Where-Object { $_.'Subcategory GUID' -eq $expected.Guid }
    if (-not $row -or $row.'Inclusion Setting' -ne $expected.Inclusion) {
        $actual = if ($row) { $row.'Inclusion Setting' } else { 'Missing' }
        $failures.Add("Effective policy mismatch for $($expected.Name): $actual")
    }
}

$aclResults = foreach ($path in $config.RegistryAuditTargets) {
    $acl = Get-Acl -Path $path -Audit
    $matchingRules = @($acl.Audit | Where-Object {
        $_.IdentityReference -match 'Everyone|S-1-1-0' -and
        ($_.AuditFlags -band [Security.AccessControl.AuditFlags]::Success) -and
        ($_.AuditFlags -band [Security.AccessControl.AuditFlags]::Failure) -and
        ($_.RegistryRights -band [Security.AccessControl.RegistryRights]::SetValue)
    })
    if ($matchingRules.Count -eq 0) {
        $failures.Add("Missing inherited Success/Failure SetValue audit rule on $path")
    }
    [pscustomobject]@{ Path = $path; MatchingAuditRules = $matchingRules }
}

$eventResults = @()
if (-not $SkipEventTest) {
    foreach ($path in $config.RegistryAuditTargets) {
        New-ItemProperty -Path $path -Name '_RCCE_AuditValidation' -PropertyType String -Value ([guid]::NewGuid().Guid) -Force | Out-Null
        Remove-ItemProperty -Path $path -Name '_RCCE_AuditValidation' -Force
    }
    $eventResults = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4657; StartTime = (Get-Date).AddMinutes(-5) } -ErrorAction SilentlyContinue | Where-Object {
        $_.Message -match '_RCCE_AuditValidation'
    })
    if ($eventResults.Count -lt $config.RegistryAuditTargets.Count) {
        $failures.Add("Expected at least $($config.RegistryAuditTargets.Count) event 4657 records; found $($eventResults.Count).")
    }
}

$result = [pscustomobject]@{
    Timestamp          = Get-Date
    GpoName            = $gpo.DisplayName
    GpoId              = $gpo.Id
    AuditCsv            = $auditPath
    RegistryAuditRow   = $registryRow
    EffectiveRegistry  = $effective | Where-Object { $_.'Subcategory GUID' -eq '{0CCE921E-69AE-11D9-BED3-505054503030}' }
    EffectiveDetailedFileShare = $effective | Where-Object { $_.'Subcategory GUID' -eq '{0CCE9244-69AE-11D9-BED3-505054503030}' }
    RegistryAclResults = $aclResults
    Event4657Count     = @($eventResults).Count
    Failures           = $failures
}

$evidence = Join-Path $packageRoot 'evidence'
New-Item -ItemType Directory -Path $evidence -Force | Out-Null
$result | ConvertTo-Json -Depth 10 | Set-Content -Path (Join-Path $evidence ("validation-{0}.json" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))) -Encoding utf8
$result

if ($failures.Count -gt 0) {
    throw "Validation failed:`n - $($failures -join "`n - ")"
}
