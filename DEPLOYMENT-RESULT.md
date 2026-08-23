# Deployment Result

## Outcome

Deployment and validation completed successfully on August 23, 2026.

| Item | Result |
|---|---|
| GPO | `WIN11 - Endpoint Advanced Audit Policy` |
| GPO ID | `{939D8BF6-801A-434C-BE4B-0619CEECDF09}` |
| Link | `OU=VSCode,DC=skynet-home,DC=local` |
| Apply permission | `WIN11-WSL2$` only |
| Read permission | `Authenticated Users` |
| User configuration | Disabled |
| Domain controller | `DC25-1.skynet-home.local` (`192.168.10.100`) |
| Effective audit entries | 23 of 23 matched |
| Native registry event test | Passed for Edge and Chrome; event 4657 generated |

The OU contained only `WIN11-WSL2` at preflight. Security filtering still limits
Apply permission to the computer account if more systems are added later.

The GPO was renamed after initial validation. The GUID, link, security filtering,
versions, and policy payload remained unchanged. Pre-rename backups and evidence
retain the original display name for historical accuracy.

## Existing GPO review

The applied GPOs before this change were:

- `VSCode - Allowed Extensions`
- `Default Domain Policy`

Neither contained an Advanced Audit Policy `audit.csv` or legacy Event Audit
configuration. The new policy was therefore created separately; neither existing
GPO was edited.

## Effective required settings

```text
WIN11-WSL2,System,Registry,{0CCE921E-69AE-11D9-BED3-505054503030},Success and Failure,,3
WIN11-WSL2,System,Detailed File Share,{0CCE9244-69AE-11D9-BED3-505054503030},Success and Failure,,3
```

All 21 unconditional Microsoft Windows-client Stronger entries also matched the
configured effective state. `IPsec Main Mode` remains excluded because Microsoft
marks it conditional (`IF | IF`) and no IPsec-specific requirement was identified.

## GPO processing metadata

The GPO registers all required machine extensions:

```text
Administrative Templates:
[{35378EAC-683F-11D2-A89A-00C04FBBCFA2}{D02B1F72-3407-48AE-BA88-E8213C6761F1}]

Security Settings:
[{827D319E-6EAC-11D2-A4EA-00C04F79F83A}{803E14A0-B4FB-11D0-A0D0-00A0C90F574B}]

Advanced Audit Policy (MS-GPAC):
[{F3CCC681-B74C-4060-9F26-CD84525DCA2A}{0F6B957E-509E-11D1-A7CC-0000F87571E3}]
```

The `audit.csv` file is UTF-8 with BOM and uses the normative seven-column
MS-GPAC format. `SCENoApplyLegacyAuditPolicy=1` makes advanced subcategory
settings override legacy category settings.

## Registry SACL validation

Both policy roots have an explicit audit rule for Everyone, inherited by child
keys:

```text
HKLM\SOFTWARE\Policies\Microsoft\Edge
HKLM\SOFTWARE\Policies\Google\Chrome
```

Audited rights:

- `SetValue`
- `CreateSubKey`
- `Delete`
- `ChangePermissions`
- `TakeOwnership`

Audit flags are Success and Failure. The controlled validation created and
immediately deleted `_RCCE_AuditValidation` values under both roots. Native
Security event 4657 records were observed for creation and deletion, and the
temporary values were confirmed absent afterward.

## Evidence

The latest successful validation record is:

```text
evidence\validation-20260823-154035.json
```

The `evidence/` directory also contains the original effective audit-policy and
registry-security-descriptor baselines used by `scripts/04-Rollback.ps1`.