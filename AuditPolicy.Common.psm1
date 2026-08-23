Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-AuditPackageConfiguration {
    [CmdletBinding()]
    param()

    Import-PowerShellDataFile -Path (Join-Path $PSScriptRoot 'AuditPolicyConfig.psd1')
}

function Assert-ElevatedSession {
    [CmdletBinding()]
    param()

    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run this script from an elevated Windows PowerShell session.'
    }
}

function Assert-RequiredModules {
    [CmdletBinding()]
    param()

    foreach ($moduleName in 'ActiveDirectory', 'GroupPolicy') {
        if (-not (Get-Module -ListAvailable -Name $moduleName)) {
            throw "Required RSAT module '$moduleName' is not installed."
        }
        Import-Module $moduleName -ErrorAction Stop
    }
}

function Write-Utf8Bom {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $Path,
        [Parameter(Mandatory)] [string] $Content
    )

    [IO.File]::WriteAllText($Path, $Content, [Text.UTF8Encoding]::new($true))
}

function Write-Utf16LeBom {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $Path,
        [Parameter(Mandatory)] [string] $Content
    )

    [IO.File]::WriteAllText($Path, $Content, [Text.UnicodeEncoding]::new($false, $true))
}

function Get-GpoAdObject {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [Guid] $GpoId,
        [Parameter(Mandatory)] [string] $DomainName,
        [Parameter(Mandatory)] [string] $Server
    )

    $domain = Get-ADDomain -Identity $DomainName -Server $Server
    $identity = "CN={$($GpoId.Guid)},CN=Policies,CN=System,$($domain.DistinguishedName)"
    Get-ADObject -Identity $identity -Server $Server -Properties gPCMachineExtensionNames, gPCFileSysPath, versionNumber
}

function Add-GpoMachineExtensionPair {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [Guid] $GpoId,
        [Parameter(Mandatory)] [string] $ExtensionPair,
        [Parameter(Mandatory)] [string] $DomainName,
        [Parameter(Mandatory)] [string] $Server
    )

    $gpoObject = Get-GpoAdObject -GpoId $GpoId -DomainName $DomainName -Server $Server
    $current = [string]$gpoObject.gPCMachineExtensionNames
    if (-not $current.Contains($ExtensionPair)) {
        Set-ADObject -Identity $gpoObject.DistinguishedName -Server $Server -Replace @{
            gPCMachineExtensionNames = "$current$ExtensionPair"
        }
    }
}

function Get-RegistryAuditSddl {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Path)

    if (-not (Test-Path $Path)) {
        throw "Registry audit target does not exist: $Path"
    }

    $currentAcl = Get-Acl -Path $Path -Audit
    $binary = $currentAcl.GetSecurityDescriptorBinaryForm()
    $updatedAcl = [Security.AccessControl.RegistrySecurity]::new()
    $updatedAcl.SetSecurityDescriptorBinaryForm($binary)

    $rights = [Security.AccessControl.RegistryRights]::SetValue -bor
        [Security.AccessControl.RegistryRights]::CreateSubKey -bor
        [Security.AccessControl.RegistryRights]::Delete -bor
        [Security.AccessControl.RegistryRights]::ChangePermissions -bor
        [Security.AccessControl.RegistryRights]::TakeOwnership

    $rule = [Security.AccessControl.RegistryAuditRule]::new(
        [Security.Principal.SecurityIdentifier]::new('S-1-1-0'),
        $rights,
        [Security.AccessControl.InheritanceFlags]::ContainerInherit,
        [Security.AccessControl.PropagationFlags]::None,
        [Security.AccessControl.AuditFlags]::Success -bor [Security.AccessControl.AuditFlags]::Failure
    )
    $updatedAcl.SetAuditRule($rule)
    $updatedAcl.GetSecurityDescriptorSddlForm([Security.AccessControl.AccessControlSections]::All)
}

function Convert-RegistryProviderPathToSecurityTemplatePath {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string] $Path)

    if ($Path -notmatch '^HKLM:\\(.+)$') {
        throw "Only HKLM registry targets are supported: $Path"
    }
    "MACHINE\$($Matches[1])"
}

function New-AdvancedAuditCsvContent {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $ComputerName,
        [Parameter(Mandatory)] [array] $Entries
    )

    $lines = [Collections.Generic.List[string]]::new()
    $lines.Add('Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value')
    foreach ($entry in $Entries) {
        $lines.Add("$ComputerName,System,$($entry.Name),$($entry.Guid),$($entry.Inclusion),,$($entry.SettingValue)")
    }
    ($lines -join "`r`n") + "`r`n"
}

function New-SecurityTemplateContent {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [hashtable] $RegistrySddlByPath)

    $lines = [Collections.Generic.List[string]]::new()
    $lines.Add('[Unicode]')
    $lines.Add('Unicode=yes')
    $lines.Add('[Version]')
    $lines.Add('signature="$CHICAGO$"')
    $lines.Add('Revision=1')
    $lines.Add('[Registry Keys]')
    foreach ($path in ($RegistrySddlByPath.Keys | Sort-Object)) {
        $templatePath = Convert-RegistryProviderPathToSecurityTemplatePath -Path $path
        $lines.Add(('"{0}",0,"{1}"' -f $templatePath, $RegistrySddlByPath[$path]))
    }
    ($lines -join "`r`n") + "`r`n"
}

function Save-PreChangeEvidence {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [hashtable] $Configuration,
        [Parameter(Mandatory)] [string] $EvidenceDirectory
    )

    New-Item -ItemType Directory -Path $EvidenceDirectory -Force | Out-Null
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $auditPath = Join-Path $EvidenceDirectory "audit-policy-before-$stamp.csv"
    & auditpol.exe /backup "/file:$auditPath" | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "auditpol backup failed with exit code $LASTEXITCODE."
    }

    $aclEvidence = foreach ($path in $Configuration.RegistryAuditTargets) {
        $acl = Get-Acl -Path $path -Audit
        [pscustomobject]@{
            Path = $path
            Sddl = $acl.GetSecurityDescriptorSddlForm([Security.AccessControl.AccessControlSections]::All)
        }
    }
    $aclEvidence | ConvertTo-Json -Depth 5 | Set-Content -Path (Join-Path $EvidenceDirectory "registry-acl-before-$stamp.json") -Encoding utf8

    $lsaPath = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
    $lsaValue = Get-ItemProperty -Path $lsaPath -Name SCENoApplyLegacyAuditPolicy -ErrorAction SilentlyContinue
    [pscustomobject]@{
        Present = $null -ne $lsaValue
        Value   = if ($lsaValue) { $lsaValue.SCENoApplyLegacyAuditPolicy } else { $null }
    } | ConvertTo-Json | Set-Content -Path (Join-Path $EvidenceDirectory "legacy-audit-override-before-$stamp.json") -Encoding utf8
}

Export-ModuleMember -Function *