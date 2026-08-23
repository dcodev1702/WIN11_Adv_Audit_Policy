$gpoGuid = "939d8bf6-801a-434c-be4b-0619ceecdf09"
$oldName = "WIN11-WSL2 - Stronger Advanced Audit Policy"
$newName = "WIN11 - Endpoint Advanced Audit Policy"
$domain = "skynet-home.local"
$server = "DC25-1.skynet-home.local"

Import-Module GroupPolicy

Write-Host "=== Check existing GPO with new name ==="
$existingNew = Get-GPO -Name $newName -Domain $domain -Server $server -ErrorAction SilentlyContinue
if ($existingNew) {
    Write-Host "Error: A GPO already has the new name: $($existingNew.DisplayName)" -ForegroundColor Red
} else {
    Write-Host "No GPO currently has the new name." -ForegroundColor Green
}

Write-Host "=== Verify target GPO by GUID ==="
$targetGPO = Get-GPO -Guid $gpoGuid -Domain $domain -Server $server -ErrorAction SilentlyContinue
if ($targetGPO) {
    Write-Host ("Target GPO found: Name={0}, GUID={1}, ComputerVer={2}, UserVer={3}" -f $targetGPO.DisplayName, $targetGPO.Id, $targetGPO.Computer.Version, $targetGPO.User.Version)
} else {
    Write-Host "Error: Target GPO by GUID not found!" -ForegroundColor Red
}

Write-Host "=== Checking OU=VSCode Link ==="
[xml]$gpoReport = Get-GPOReport -Guid $gpoGuid -ReportType Xml -Domain $domain -Server $server
$links = $gpoReport.GPO.LinksTo
if ($links) {
    $links | ForEach-Object { Write-Host "Linked to: $($_.SOMPath)" }
} else {
    Write-Host "No links found in report"
}

Write-Host "=== Check AD/SYSVOL Versions ==="
Write-Host "AD Computer Version: $($targetGPO.Computer.Version)"
Write-Host "AD User Version: $($targetGPO.User.Version)"

$sysvolPath = "\\$server\sysvol\$domain\Policies\`{$gpoGuid`}"
Write-Host "SYSVOL Path: $sysvolPath"
if (Test-Path $sysvolPath) {
    $gptIniPath = Join-Path $sysvolPath "GPT.ini"
    if (Test-Path $gptIniPath) {
        $gptIni = Get-Content $gptIniPath
        Write-Host "GPT.ini content:"
        $gptIni | ForEach-Object { Write-Host "  $_" }
    } else {
        Write-Host "GPT.ini not found"
    }
} else {
    Write-Host "SYSVOL directory not found"
}

Write-Host "=== Check audit.csv and Registry/Detailed File Share settings ==="
$auditCsvPath = Join-Path $sysvolPath "Machine\Microsoft\Windows NT\Audit\audit.csv"
if (Test-Path $auditCsvPath) {
    $auditHash = Get-FileHash $auditCsvPath -Algorithm SHA256
    Write-Host "audit.csv SHA256 Hash: $($auditHash.Hash)"
} else {
    Write-Host "audit.csv not found"
}

$registryPolPath = Join-Path $sysvolPath "Machine\Registry.pol"
if (Test-Path $registryPolPath) {
    $regHash = Get-FileHash $registryPolPath -Algorithm SHA256
    Write-Host "Registry.pol SHA256 Hash: $($regHash.Hash)"
} else {
    Write-Host "Registry.pol not found"
}

Write-Host "=== Security Filtering / ACL check via GPO Report ==="
$gpoReport.GPO.SecurityDescriptor.Permissions.TrusteePermissions | Where-Object { $_.Trustee.Name -match "Authenticated Users" -or $_.Trustee.Name -match "WIN11-WSL2" } | ForEach-Object {
    Write-Host ("Trustee: {0}, Permission: {1}, Active: {2}" -f $_.Trustee.Name, $_.PermissionType, $_.Active)
}
