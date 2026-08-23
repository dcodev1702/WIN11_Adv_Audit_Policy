 = @('HKLM:\SOFTWARE\Policies\Microsoft\Edge', 'HKLM:\SOFTWARE\Policies\Google\Chrome')
foreach ( in ) {
    Write-Host \ --- Path: ---\
    System.Security.AccessControl.RegistrySecurity = Get-Acl -Path  -Audit
     = System.Security.AccessControl.RegistrySecurity.GetSecurityDescriptorSddlForm([System.Security.AccessControl.AccessControlSections]::All)
    Write-Host \Before SDDL: \
}
