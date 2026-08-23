$gpoGuid = "939d8bf6-801a-434c-be4b-0619ceecdf09"
$domain = "skynet-home.local"
$server = "DC25-1.skynet-home.local"

Import-Module GroupPolicy

[xml]$gpoReport = Get-GPOReport -Guid $gpoGuid -ReportType Xml -Domain $domain -Server $server
$gpoReport.GPO.SecurityDescriptor.Permissions.TrusteePermissions | ForEach-Object {
    $t = $_.Trustee.Name.InnerText
    $p = $_.PermissionType.InnerText
    $a = $_.Active.InnerText
    $i = $_.Inherited.InnerText
    Write-Host "Trustee: $t | Permission: $p | Active: $a | Inherited: $i"
}
