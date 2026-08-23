<#
.SYNOPSIS
Validates domain connectivity, GPO scope, privileges, tooling, and current audit state.

.DESCRIPTION
Performs read-only checks before deploying the single-client Advanced Audit
Policy GPO. The script confirms the target computer and OU, linked GPOs, DC
connectivity, effective audit policy, and browser registry policy targets.

.PARAMETER OutputPath
Optional JSON evidence path. Defaults to the package evidence directory.

.EXAMPLE
.\scripts\01-Preflight.ps1

.NOTES
Run from elevated Windows PowerShell with domain GPO read access.

.LINK
https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/audit-policy-recommendations
#>
[CmdletBinding()]
param([string] $OutputPath)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$packageRoot = Split-Path -Parent $PSScriptRoot
Import-Module (Join-Path $packageRoot 'AuditPolicy.Common.psm1') -Force
$config = Get-AuditPackageConfiguration

Assert-ElevatedSession
Assert-RequiredModules

$computer = Get-ADComputer -Identity $config.TargetComputer -Server $config.DomainController -Properties DistinguishedName, DNSHostName
if ($computer.DistinguishedName -notlike "*,$($config.TargetOu)") {
    throw "Target computer is not in $($config.TargetOu): $($computer.DistinguishedName)"
}

$ouComputers = @(Get-ADComputer -SearchBase $config.TargetOu -SearchScope OneLevel -Filter * -Server $config.DomainController)
$ports = 53, 88, 135, 389, 445, 636, 3268, 3269
$portResults = foreach ($port in $ports) {
    $client = [Net.Sockets.TcpClient]::new()
    try {
        $async = $client.BeginConnect($config.DomainControllerIp, $port, $null, $null)
        $connected = $async.AsyncWaitHandle.WaitOne(1500, $false) -and $client.Connected
        if ($connected) { $client.EndConnect($async) }
        [pscustomobject]@{ Port = $port; Open = $connected }
    }
    finally {
        $client.Dispose()
    }
}

$auditCsv = & auditpol.exe /get /category:* /r
if ($LASTEXITCODE -ne 0) {
    throw "auditpol query failed with exit code $LASTEXITCODE."
}

$result = [pscustomobject]@{
    Timestamp           = Get-Date
    Computer            = $computer.DNSHostName
    DistinguishedName   = $computer.DistinguishedName
    TargetOu            = $config.TargetOu
    ComputersInTargetOu = @($ouComputers.Name)
    DomainController    = $config.DomainController
    DomainControllerIp  = $config.DomainControllerIp
    PortResults         = $portResults
    LinkedGpos          = (Get-GPInheritance -Target $config.TargetOu -Domain $config.DomainName).GpoLinks
    AuditPolicyCsv      = @($auditCsv)
    RegistryTargets     = foreach ($path in $config.RegistryAuditTargets) {
        [pscustomobject]@{ Path = $path; Exists = Test-Path $path }
    }
    ExistingGpo        = [bool](Get-GPO -Name $config.GpoName -Domain $config.DomainName -ErrorAction SilentlyContinue)
}

if (-not $OutputPath) {
    $evidence = Join-Path $packageRoot 'evidence'
    New-Item -ItemType Directory -Path $evidence -Force | Out-Null
    $OutputPath = Join-Path $evidence ("preflight-{0}.json" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
}
$result | ConvertTo-Json -Depth 8 | Set-Content -Path $OutputPath -Encoding utf8
$result
