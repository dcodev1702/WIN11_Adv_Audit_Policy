@{
    DomainName        = 'skynet-home.local'
    DomainController  = 'DC25-1.skynet-home.local'
    DomainControllerIp = '192.168.10.100'
    TargetComputer    = 'WIN11-WSL2'
    TargetOu          = 'OU=VSCode,DC=skynet-home,DC=local'
    GpoName           = 'WIN11 - Endpoint Advanced Audit Policy'

    # Microsoft marks IPsec Main Mode as conditional (IF | IF). It is deliberately
    # excluded until this workstation has an identified IPsec auditing requirement.
    ConditionalNotEnabled = @(
        @{
            Name   = 'IPsec Main Mode'
            Guid   = '{0CCE9218-69AE-11D9-BED3-505054503030}'
            Reason = 'Microsoft Windows-client Stronger recommendation is conditional (IF | IF).'
        }
    )

    # SettingValue: 1 = Success, 2 = Failure, 3 = Success and Failure.
    AuditEntries = @(
        @{ Name = 'Credential Validation';                 Guid = '{0CCE923F-69AE-11D9-BED3-505054503030}'; Inclusion = 'Success and Failure'; SettingValue = 3; Source = 'Microsoft Stronger' }
        @{ Name = 'Kerberos Authentication Service';       Guid = '{0CCE9242-69AE-11D9-BED3-505054503030}'; Inclusion = 'Success and Failure'; SettingValue = 3; Source = 'Microsoft Stronger' }
        @{ Name = 'Kerberos Service Ticket Operations';    Guid = '{0CCE9240-69AE-11D9-BED3-505054503030}'; Inclusion = 'Success and Failure'; SettingValue = 3; Source = 'Microsoft Stronger' }
        @{ Name = 'Other Account Logon Events';            Guid = '{0CCE9241-69AE-11D9-BED3-505054503030}'; Inclusion = 'Success and Failure'; SettingValue = 3; Source = 'Microsoft Stronger' }
        @{ Name = 'Computer Account Management';           Guid = '{0CCE9236-69AE-11D9-BED3-505054503030}'; Inclusion = 'Success and Failure'; SettingValue = 3; Source = 'Microsoft Stronger' }
        @{ Name = 'Other Account Management Events';       Guid = '{0CCE923A-69AE-11D9-BED3-505054503030}'; Inclusion = 'Success and Failure'; SettingValue = 3; Source = 'Microsoft Stronger' }
        @{ Name = 'Security Group Management';             Guid = '{0CCE9237-69AE-11D9-BED3-505054503030}'; Inclusion = 'Success and Failure'; SettingValue = 3; Source = 'Microsoft Stronger' }
        @{ Name = 'User Account Management';               Guid = '{0CCE9235-69AE-11D9-BED3-505054503030}'; Inclusion = 'Success and Failure'; SettingValue = 3; Source = 'Microsoft Stronger' }
        @{ Name = 'DPAPI Activity';                        Guid = '{0CCE922D-69AE-11D9-BED3-505054503030}'; Inclusion = 'Success and Failure'; SettingValue = 3; Source = 'Microsoft Stronger' }
        @{ Name = 'Process Creation';                      Guid = '{0CCE922B-69AE-11D9-BED3-505054503030}'; Inclusion = 'Success and Failure'; SettingValue = 3; Source = 'Microsoft Stronger' }
        @{ Name = 'Account Lockout';                       Guid = '{0CCE9217-69AE-11D9-BED3-505054503030}'; Inclusion = 'Success';             SettingValue = 1; Source = 'Microsoft Stronger' }
        @{ Name = 'Logoff';                                Guid = '{0CCE9216-69AE-11D9-BED3-505054503030}'; Inclusion = 'Success';             SettingValue = 1; Source = 'Microsoft Stronger' }
        @{ Name = 'Logon';                                 Guid = '{0CCE9215-69AE-11D9-BED3-505054503030}'; Inclusion = 'Success and Failure'; SettingValue = 3; Source = 'Microsoft Stronger' }
        @{ Name = 'Special Logon';                         Guid = '{0CCE921B-69AE-11D9-BED3-505054503030}'; Inclusion = 'Success and Failure'; SettingValue = 3; Source = 'Microsoft Stronger' }
        @{ Name = 'Audit Policy Change';                   Guid = '{0CCE922F-69AE-11D9-BED3-505054503030}'; Inclusion = 'Success and Failure'; SettingValue = 3; Source = 'Microsoft Stronger' }
        @{ Name = 'Authentication Policy Change';          Guid = '{0CCE9230-69AE-11D9-BED3-505054503030}'; Inclusion = 'Success and Failure'; SettingValue = 3; Source = 'Microsoft Stronger' }
        @{ Name = 'MPSSVC Rule-Level Policy Change';       Guid = '{0CCE9232-69AE-11D9-BED3-505054503030}'; Inclusion = 'Success';             SettingValue = 1; Source = 'Microsoft Stronger' }
        @{ Name = 'IPsec Driver';                          Guid = '{0CCE9213-69AE-11D9-BED3-505054503030}'; Inclusion = 'Success and Failure'; SettingValue = 3; Source = 'Microsoft Stronger' }
        @{ Name = 'Security State Change';                 Guid = '{0CCE9210-69AE-11D9-BED3-505054503030}'; Inclusion = 'Success and Failure'; SettingValue = 3; Source = 'Microsoft Stronger' }
        @{ Name = 'Security System Extension';             Guid = '{0CCE9211-69AE-11D9-BED3-505054503030}'; Inclusion = 'Success and Failure'; SettingValue = 3; Source = 'Microsoft Stronger' }
        @{ Name = 'System Integrity';                      Guid = '{0CCE9212-69AE-11D9-BED3-505054503030}'; Inclusion = 'Success and Failure'; SettingValue = 3; Source = 'Microsoft Stronger' }
        @{ Name = 'Registry';                              Guid = '{0CCE921E-69AE-11D9-BED3-505054503030}'; Inclusion = 'Success and Failure'; SettingValue = 3; Source = 'Explicit browser-policy addition' }
        @{ Name = 'Detailed File Share';                   Guid = '{0CCE9244-69AE-11D9-BED3-505054503030}'; Inclusion = 'Success and Failure'; SettingValue = 3; Source = 'Explicit workstation addition' }
    )

    RegistryAuditTargets = @(
        'HKLM:\SOFTWARE\Policies\Microsoft\Edge'
        'HKLM:\SOFTWARE\Policies\Google\Chrome'
    )

    SecurityExtensionPair = '[{827D319E-6EAC-11D2-A4EA-00C04F79F83A}{803E14A0-B4FB-11D0-A0D0-00A0C90F574B}]'
    AuditExtensionPair    = '[{F3CCC681-B74C-4060-9F26-CD84525DCA2A}{0F6B957E-509E-11D1-A7CC-0000F87571E3}]'
}