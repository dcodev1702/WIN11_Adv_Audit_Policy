$gpoId = "{939D8BF6-801A-434C-BE4B-0619CEECDF09}"
$gPath = "\\skynet-home.local\SysVol\skynet-home.local\Policies\$gpoId"

Write-Host "=== HEADER & CSV PROPERTY NAMES ==="
$header = auditpol /get /category:* /r | Select-Object -First 1
Write-Host "Header: $header"
$csv = auditpol /get /category:* /r | ConvertFrom-Csv
Write-Host "CSV Properties: $(($csv[0] | Get-Member -MemberType NoteProperty).Name -join ', ')"

Write-Host "=== SYSVOL AUDIT.CSV ==="
$auditCsvPath = "$gPath\Machine\microsoft\windows nt\Audit\audit.csv"
if (Test-Path $auditCsvPath) {
    Write-Host "Path: $auditCsvPath"
    $bytes = [System.IO.File]::ReadAllBytes($auditCsvPath)
    Write-Host "Bytes: $($bytes[0]) $($bytes[1]) $($bytes[2])"
    $rows = Get-Content $auditCsvPath -Encoding Unicode
    Write-Host "Row count: $($rows.Count)"

    $auditCsvObj = Import-Csv $auditCsvPath
    $regRow = $auditCsvObj | Where-Object { $_.SubcategoryGuid -eq "{0CCE921F-69AE-11D9-BED3-505054503030}" }
    Write-Host "Registry Row: $($regRow.SubcategoryGuid),$($regRow.Subcategory),$($regRow.SettingValue)"
    $dfsRow = $auditCsvObj | Where-Object { $_.SubcategoryGuid -eq "{0CCE9244-69AE-11D9-BED3-505054503030}" }
    Write-Host "Detailed File Share Row: $($dfsRow.SubcategoryGuid),$($dfsRow.Subcategory),$($dfsRow.SettingValue)"
    Write-Host "All Setting Values:"
    $auditCsvObj | ForEach-Object { Write-Host "$($_.Subcategory): $($_.SettingValue)" }
}

Write-Host "=== GPTTMPL.INF ==="
$gptPath = "$gPath\Machine\microsoft\windows nt\SecEdit\GptTmpl.inf"
if (Test-Path $gptPath) {
    Get-Content $gptPath
}

Write-Host "=== AD VERSION & EXTENSIONS ==="
$gpo = [ADSI]"LDAP://CN=$gpoId,CN=Policies,CN=System,DC=skynet-home,DC=local"
Write-Host "gPCMachineExtensionNames: $($gpo.gPCMachineExtensionNames.Value)"
Write-Host "versionNumber AD: $($gpo.versionNumber.Value)"
$gptIniPath = "$gPath\GPT.ini"
if (Test-Path $gptIniPath) {
    Get-Content $gptIniPath
}
Get-GPPermissions -Guid $gpoId -All | ForEach-Object { Write-Host "$($_.Trustee.Name): $($_.Permission)" }

Write-Host "=== SCENO ==="
$scenoLocal = Get-ItemProperty -Path "HKLM:\System\CurrentControlSet\Control\Lsa" -Name "SCENoApplyLegacyAuditPolicy" -ErrorAction SilentlyContinue
Write-Host "Local SCENoApplyLegacyAuditPolicy: $($scenoLocal.SCENoApplyLegacyAuditPolicy)"

Write-Host "=== ACLS ==="
$edgePath = "HKLM:\SOFTWARE\Policies\Microsoft\Edge"
$chromePath = "HKLM:\SOFTWARE\Policies\Google\Chrome"
if (Test-Path $edgePath) {
    (Get-Acl $edgePath -Audit).Audit | Format-List
    $edgeChild = Get-ChildItem $edgePath | Select-Object -First 1
    if ($edgeChild) {
        Write-Host "Edge Child: $($edgeChild.Name)"
        (Get-Acl $edgeChild.PSPath -Audit).Audit | Format-List
    }
}
if (Test-Path $chromePath) {
    (Get-Acl $chromePath -Audit).Audit | Format-List
    $chromeChild = Get-ChildItem $chromePath | Select-Object -First 1
    if ($chromeChild) {
        Write-Host "Chrome Child: $($chromeChild.Name)"
        (Get-Acl $chromeChild.PSPath -Audit).Audit | Format-List
    }
}

Write-Host "=== GPRESULT ==="
gpresult /scope computer /r
