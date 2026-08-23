# Diagnostics Archive

This directory contains point-in-time diagnostic artifacts created while the
`WIN11 - Endpoint Advanced Audit Policy` GPO was implemented, repaired, renamed,
and verified.

## Reports

- `gpreport.html`: post-rename Resultant Set of Policy/GPO report showing the final GPO name and winning settings.
- `gpresult.html`: pre-rename Resultant Set of Policy snapshot retained as historical evidence.

## Helper scripts

- `get_gpo_details.ps1`: development-time inspection of audit CSV, GPO metadata, SACLs, and effective policy.
- `get_gpo_info.ps1`: development-time GPO identity, link, version, and payload-hash inspection.
- `get_permissions.ps1`: development-time GPO report permission inspection.
- `get_acls.ps1`: incomplete development scratch helper retained only for historical completeness.

The supported operational entry points are in the package `scripts/` directory:

```text
scripts/
|-- 01-Preflight.ps1
|-- 02-Deploy.ps1
|-- 03-Validate.ps1
`-- 04-Rollback.ps1
```

Do not use the diagnostic helpers as deployment automation. Historical reports
and scripts may contain the pre-rename GPO display name by design.