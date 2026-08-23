# Windows 11 Advanced Audit Policy

[![Windows 11](https://img.shields.io/badge/Windows_11-0078D4?style=for-the-badge&logo=windows11&logoColor=white)](https://www.microsoft.com/windows/windows-11)
[![Group Policy](https://img.shields.io/badge/GROUP_POLICY-7FBA00?style=for-the-badge&logo=microsoft&logoColor=white)](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/group-policy/group-policy-overview)
[![Active Directory](https://img.shields.io/badge/ACTIVE_DIRECTORY-F25022?style=for-the-badge&logo=microsoft&logoColor=white)](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/get-started/virtual-dc/active-directory-domain-services-overview)
[![PowerShell](https://img.shields.io/badge/PowerShell-012456?style=for-the-badge&logo=powershell&logoColor=white)](https://learn.microsoft.com/en-us/powershell/)

> [!IMPORTANT]
> **Purpose:** Give defenders higher-value Windows 11 security telemetry through a narrowly scoped domain Group Policy Object (GPO). The package applies Microsoft's stronger Windows client audit recommendations and adds focused signals for browser extension policy registry changes and detailed file-share access.

## 🛡️ Description

This package deploys a dedicated domain GPO to one workstation:

- Computer: `WIN11-WSL2.skynet-home.local`
- Computer object: `CN=WIN11-WSL2,OU=VSCode,DC=skynet-home,DC=local`
- Domain controller: `DC25-1.skynet-home.local` (`192.168.10.100`)
- GPO: `WIN11 - Endpoint Advanced Audit Policy`
- Deployed GPO ID: `{939D8BF6-801A-434C-BE4B-0619CEECDF09}`

The GPO is linked to `OU=VSCode`, which contained only `WIN11-WSL2` during
preflight. Security filtering adds a second boundary: `Authenticated Users` has
read access, while only the `WIN11-WSL2` computer account has Apply permission.

## Pre-change findings

- Applied GPOs were `VSCode - Allowed Extensions` and `Default Domain Policy`.
- Neither GPO contained Advanced Audit Policy (`audit.csv`) or legacy Event Audit settings.
- Effective `Registry`, `Detailed File Share`, and `Process Creation` settings were `No Auditing`.
- `SCENoApplyLegacyAuditPolicy` was absent.
- Edge and Chrome policy roots had no registry audit SACLs.
- AD DS and Group Policy RSAT were installed for this change.

## ✅ Prerequisites

Before you run the package, confirm that you have:

- An Active Directory domain and a reachable domain controller (DC).
- A domain-joined Windows 11 target endpoint.
- Windows PowerShell 5.1 running as administrator.
- An account with permission to create, edit, link, back up, and remove GPOs in the target domain and organizational unit (OU).
- Permission to manage GPO security filtering for the target computer account.
- Local administrator rights on the endpoint to refresh policy, manage registry auditing, and read the Security event log.
- Remote Server Administration Tools (RSAT), including **Active Directory Users and Computers (ADUC)** and **Group Policy Management**.
- Existing Microsoft Edge and Google Chrome policy registry roots on the target endpoint.

Install the required RSAT capabilities from an elevated PowerShell session if
they are not already available:

```powershell
Add-WindowsCapability -Online -Name Rsat.ActiveDirectory.DS-LDS.Tools~~~~0.0.1.0
Add-WindowsCapability -Online -Name Rsat.GroupPolicy.Management.Tools~~~~0.0.1.0
```

> [!CAUTION]
> Test in a lab or limited OU first. Advanced auditing and SACLs can increase Security log volume. Review retention, forwarding, and SIEM ingestion capacity before broader deployment.

## ⚙️ Policy scope

The package enables all unconditional **Windows Client / Stronger Recommendation**
entries from Microsoft Learn. It does not enable `IPsec Main Mode`, because
Microsoft marks that row `IF | IF` and no IPsec-specific requirement was identified.

Two explicit additions are enabled:

| Subcategory | Success | Failure | Reason |
|---|---:|---:|---|
| Registry | Yes | Yes | Required for native browser-policy registry auditing |
| Detailed File Share | Yes | Yes | Explicit request; event 5145 covers access to workstation shares |

The required Registry row is generated exactly as:

```text
WIN11-WSL2,System,Registry,{0CCE921E-69AE-11D9-BED3-505054503030},Success and Failure,,3
```

`Setting Value 3` means Success and Failure. Validation fails if this row or its
effective endpoint setting differs. The GPO file is encoded as UTF-8 with BOM
and registered with the MS-GPAC Audit CSE/tool pair:

```text
[{F3CCC681-B74C-4060-9F26-CD84525DCA2A}{0F6B957E-509E-11D1-A7CC-0000F87571E3}]
```

## 🔎 Browser extension registry signal

Enabling `Audit Registry` alone does not generate events for every key. Registry
objects also need an audit SACL. This package applies inherited Success/Failure
audit rules only to:

```text
HKLM\SOFTWARE\Policies\Microsoft\Edge
HKLM\SOFTWARE\Policies\Google\Chrome
```

Edge and Chrome store enterprise browser and extension policy below these roots.
Extension allowlists, blocklists, and force-install lists are added as policy
keys and values. This package does not install browser extensions. It audits the
registry operations created when an extension policy is added, changed, or
removed, providing a native Windows signal for those changes.

The SACL audits `SetValue`, `CreateSubKey`, `Delete`, `ChangePermissions`, and
`TakeOwnership` for Everyone. Existing DACLs, owners, and groups are preserved
when the managed descriptors are generated. Expected native events include 4657
for value changes and related Object Access events for matching operations.

Detailed File Share has no per-share SACL requirement and audits all shared-file
access attempts on the workstation. Microsoft characterizes its event volume as
low on typical workstations, but volume increases if the workstation hosts busy shares.

## 📁 Files

- `AuditPolicyConfig.psd1`: audited subcategories, GUIDs, target computer, and GPO configuration.
- `AuditPolicy.Common.psm1`: shared validation and GPO artifact functions.
- `scripts/01-Preflight.ps1`: read-only domain, scope, connectivity, and policy checks.
- `scripts/02-Deploy.ps1`: evidence capture, GPO creation, linking, filtering, backup, refresh, and validation.
- `scripts/03-Validate.ps1`: GPO/effective-policy/SACL validation and optional event 4657 test.
- `scripts/04-Rollback.ps1`: GPO removal and restoration from captured pre-change evidence.
- `evidence/`: generated before/after evidence.
- `backups/`: generated GPO backups.
- `diagnostics/`: point-in-time GPO/RSOP reports and helper scripts produced during implementation and troubleshooting.

## 🚀 Deployment

Run from elevated Windows PowerShell:

```powershell
Set-Location .\WIN11_Adv_Audit_Policy
.\scripts\01-Preflight.ps1
.\scripts\02-Deploy.ps1
```

The initial deployment completed on August 23, 2026. See
`DEPLOYMENT-RESULT.md` and the timestamped JSON/CSV files under `evidence/` for
the applied-state record.

The GPO was subsequently renamed to `WIN11 - Endpoint Advanced Audit Policy`
without changing its GUID or policy payload. Historical backups and timestamped
evidence created before the rename retain the prior display name as an immutable
record of the deployment sequence.

Run the complete validation, including temporary browser-policy registry values
and Security event 4657 checks:

```powershell
.\scripts\03-Validate.ps1
```

The validation values are named `_RCCE_AuditValidation` and are removed immediately.

Generated files under `evidence/` and `backups/` can contain environment-specific
security information. Git excludes both directories by default. Store generated
artifacts in an approved evidence location.

## ↩️ Rollback

```powershell
.\scripts\04-Rollback.ps1 -ConfirmRollback
```

Rollback backs up and removes only this package's GPO, refreshes computer policy,
and restores the captured pre-change audit policy and registry descriptors.

## 🔗 Resources

- [Microsoft System Audit Policy recommendations](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/audit-policy-recommendations?tabs=winclient)
- [Advanced security audit policy settings](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/advanced-security-audit-policy-settings)
- [Audit Registry](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/audit-registry)
- [Audit Detailed File Share](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/audit-detailed-file-share)
- [Event 4657](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4657)
- [[MS-GPAC] Group Policy: Audit Configuration Extension](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-gpac/)

*This project was co-created with GitHub Copilot (ChatGPT 5.6 Sol).*
