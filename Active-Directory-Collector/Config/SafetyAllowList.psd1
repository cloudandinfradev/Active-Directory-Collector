#
# Safety allow-list for the Active Directory Collector (plan sections 2A, 3 and 39.3).
#
# This file is data only. It is read at run time by Modules\NativeTools.psm1 (native tool
# command lines) and by Tests\Helpers\SafetyLint.psm1 (static safety lint of all code).
#
# Native tool rules:
#   * Every argument token is first compared with the tool's Prohibited list. A token that
#     equals a prohibited token, or starts with it followed by ':', is refused.
#   * The full argument line (tokens joined by a single space) must then match at least
#     one Allowed regular expression (case-insensitive, anchored).
#   * {NAME} in an Allowed pattern is replaced with the host, domain or site name pattern.
#
@{
    SchemaVersion   = 1

    # Pattern substituted for {NAME} in native tool patterns: DNS names, NetBIOS names,
    # site names and GUIDs. No spaces, quotes, slashes or shell metacharacters.
    NamePattern     = '[A-Za-z0-9][A-Za-z0-9._\-]*'

    # Characters that are never accepted in any native tool argument.
    ForbiddenArgumentCharacters = '[\s"''`&|;<>^%$(){}\[\]]'

    NativeTools     = @{
        repadmin = @{
            Executable = 'repadmin.exe'
            Allowed    = @(
                '^/replsummary( /bysrc| /bydest| /errorsonly| /sort:[a-z]+)*$'
                '^/showrepl( (\*|{NAME}))?( /csv)?( /verbose)?$'
                '^/showconn( (\*|{NAME}))?$'
                '^/showbackup( (\*|{NAME}))?$'
                '^/queue( (\*|{NAME}))?$'
                '^/showutdvec (\*|{NAME}) [A-Za-z0-9=,._\-]+$'
                '^/istg( (\*|{NAME}))?( /verbose)?$'
                '^/bridgeheads( (\*|{NAME}))?( /verbose)?$'
            )
            Prohibited = @('/syncall', '/replicate', '/kcc', '/options', '/removelingeringobjects',
                '/add', '/delete', '/mod', '/rehost', '/unhost', '/setattr', '/regkey', '/prp',
                '/replsingleobj', '/rodcpwdrepl', '/siteoptions')
        }
        dcdiag   = @{
            Executable = 'dcdiag.exe'
            Allowed    = @(
                '^/s:{NAME}( /test:(Connectivity|Advertising|Services|NetLogons|Replications|ObjectsReplicated|KnowsOfRoleHolders|FsmoCheck|RidManager|MachineAccount|VerifyReferences|SysVolCheck|DFSREvent|FrsEvent|KccEvent|SystemLog|DNS))+( /DnsBasic)?( /v)?( /c)?( /skip:[A-Za-z]+)*$'
            )
            Prohibited = @('/fix', '/fixmachineaccount', '/recreatemachineaccount', '/f', '/ferr')
        }
        nltest   = @{
            Executable = 'nltest.exe'
            Allowed    = @(
                '^(/server:{NAME} )?/dsgetdc:{NAME}( /pdc| /gc| /ds| /writable| /kdc| /timeserv)*$'
                '^(/server:{NAME} )?/dclist:{NAME}$'
                '^(/server:{NAME} )?/domain_trusts( /all_trusts| /v| /primary| /forest| /direct_out| /direct_in)*$'
                '^(/server:{NAME} )?/dsgetsite$'
                '^/server:{NAME} /sc_query:{NAME}$'
            )
            Prohibited = @('/sc_verify', '/sc_reset', '/sc_change_pwd', '/dsregdns', '/dsderegdns',
                '/shutdown', '/shutdown_abort', '/sc_delete', '/transport_notify', '/dbflag',
                '/lsaqueryfti', '/user', '/logon_query', '/parentdomain', '/sync', '/repl', '/pdc_repl')
        }
        w32tm    = @{
            Executable = 'w32tm.exe'
            Allowed    = @(
                '^/query( /computer:{NAME})? /(source|configuration|status|peers)( /verbose)?$'
                '^/monitor( /domain:{NAME})?( /nowarn)?$'
            )
            Prohibited = @('/resync', '/config', '/register', '/unregister', '/debug', '/ntte', '/ntpte', '/tz', '/stripchart')
        }
        dfsrmig  = @{
            Executable = 'dfsrmig.exe'
            Allowed    = @('^/getglobalstate$', '^/getmigrationstate$')
            Prohibited = @('/setglobalstate', '/createglobalobjects', '/deleterontfrsmember', '/deleterodfsrmember')
        }
        dnscmd   = @{
            Executable = 'dnscmd.exe'
            Allowed    = @(
                '^{NAME} /(info|enumzones|enumdirectorypartitions)$'
                '^{NAME} /zoneinfo {NAME}$'
            )
            Prohibited = @('/config', '/zoneadd', '/zonedelete', '/resetforwarders', '/clearcache',
                '/startscavenging', '/recordadd', '/recorddelete', '/zonereload', '/zonewriteback',
                '/zoneresetmasters', '/zoneresetsecondaries', '/zoneresettype', '/ageallrecords',
                '/restart', '/writebackfiles', '/zonepause', '/zoneresume', '/zonerefresh',
                '/resetlistenaddresses', '/createdirectorypartition', '/deletedirectorypartition')
        }
        wbadmin  = @{
            Executable = 'wbadmin.exe'
            Allowed    = @('^get versions$', '^get status$')
            Prohibited = @('start', 'stop', 'delete', 'enable', 'disable', 'restore', 'recover')
        }
        netdom   = @{
            Executable = 'netdom.exe'
            Allowed    = @('^query (fsmo|dc|trust)( /domain:{NAME})?$')
            Prohibited = @('/verify', '/reset', '/transport', '/add', '/remove', '/realm', '/twoway',
                'resetpwd', 'reset', 'add', 'remove', 'join', 'move', 'renamecomputer', 'computername', 'verify')
        }
        whoami   = @{
            Executable = 'whoami.exe'
            Allowed    = @('^/all$', '^/fqdn$', '^/upn$')
            Prohibited = @()
        }
    }

    # Commands that may appear anywhere in the package code (wildcards allowed).
    # Package-defined functions are allowed automatically by the lint.
    AllowedCommands = @(
        'Get-*'
        'Test-Path', 'Test-NetConnection'
        'Resolve-DnsName'
        'Select-Object', 'Where-Object', 'ForEach-Object', 'Sort-Object', 'Measure-Object', 'Group-Object'
        'ConvertTo-*', 'ConvertFrom-*'
        'Out-Null', 'Out-String'
        'New-CimSession', 'New-CimSessionOption', 'Remove-CimSession', 'Invoke-CimMethod'
        'New-Object', 'New-TimeSpan'
        'Import-Module', 'Import-PowerShellDataFile', 'Export-ModuleMember'
        'Join-Path', 'Split-Path'
        'Write-Verbose', 'Write-Warning', 'Write-Host', 'Write-Output', 'Write-Debug', 'Write-Progress'
        'Add-Member', 'Read-Host'
        # Write commands: allowed only in the files listed in RestrictedWriteCommands.
        'Export-Csv', 'Out-File', 'Set-Content', 'Add-Content', 'New-Item', 'Compress-Archive'
    )

    # Local write commands and the only package files that may use them. Those files must
    # validate every target path against the collection output folder (Assert-OutputPath).
    RestrictedWriteCommands = @{
        'Export-Csv'       = @('Export.psm1')
        'Out-File'         = @('Export.psm1')
        'Set-Content'      = @('Export.psm1', 'Logging.psm1')
        'Add-Content'      = @('Logging.psm1')
        'New-Item'         = @('Export.psm1')
        'Compress-Archive' = @('Export.psm1')
    }

    # Commands that must never appear, even if a pattern above would match.
    ProhibitedCommands = @(
        'Set-*', 'Add-AD*', 'New-AD*', 'Remove-*', 'Rename-*', 'Move-*', 'Restore-*', 'Reset-*',
        'Sync-*', 'Clear-*', 'Enable-*', 'Disable-*', 'Register-*', 'Unregister-*', 'Grant-*', 'Revoke-*',
        'Install-*', 'Uninstall-*', 'Update-*', 'Start-*', 'Stop-*', 'Restart-*', 'Suspend-*', 'Resume-*',
        'Invoke-Expression', 'Invoke-Command', 'Invoke-Item', 'Invoke-WebRequest', 'Invoke-RestMethod',
        'Invoke-WmiMethod', 'Add-Type', 'Add-WindowsCapability', 'Add-WindowsFeature', 'Add-DnsServer*',
        'Add-Computer', 'Write-EventLog', 'New-EventLog', 'New-ItemProperty', 'New-Service', 'New-PSDrive',
        'Test-ComputerSecureChannel', 'Copy-Item', 'Save-Module', 'Find-Module', 'Get-WmiObject'
    )
    # Set-Content is prohibited by 'Set-*' above but explicitly allowed for the log and
    # export files; these exact names override the prohibited wildcards.
    ProhibitedCommandExceptions = @('Set-Content', 'Remove-CimSession')

    # CIM methods that may be invoked (Invoke-CimMethod), by class.
    AllowedCimMethods = @{
        StdRegProv = @('EnumKey', 'EnumValues', 'GetStringValue', 'GetMultiStringValue', 'GetDWORDValue', 'GetQWORDValue')
    }

    # .NET / ADSI methods that write or repair and must never be called.
    ProhibitedMethods = @('CommitChanges', 'Put', 'PutEx', 'Invoke', 'InvokeSet', 'DeleteTree', 'MoveTo',
        'Rename', 'SetInfo', 'SetPassword', 'ChangePassword', 'DeleteObject', 'SendRequest',
        'VerifyTrustRelationship', 'VerifyOutboundTrustRelationship', 'RepairTrustRelationship',
        'UpdateLocalSideOfTrustRelationship', 'TriggerSyncReplicaFromNeighbors', 'SyncReplicaFromServer',
        'SyncReplicaFromAllServers', 'CheckReplicationConsistency', 'SeizeRoleOwnership', 'TransferRoleOwnership',
        'DownloadString', 'DownloadFile', 'DownloadData', 'UploadString', 'UploadFile', 'UploadData')

    # Text that must not appear in any string or type literal in the package code.
    ProhibitedText = @('Win32_Product', 'Net.WebClient', 'System.Net.Http', 'WebRequest', 'BitsTransfer',
        'Install-WindowsFeature', 'Add-WindowsFeature', 'Add-WindowsCapability', 'dism.exe', 'Install-Module',
        'Set-ExecutionPolicy', 'PowerShellGallery', 'http://', 'https://')

    # Static .NET types that can write to disk: only the export and logging modules may use them.
    RestrictedTypes = @{
        'System.IO.File'      = @('Export.psm1')
        'IO.File'             = @('Export.psm1')
        'System.IO.Directory' = @()
        'IO.Directory'        = @()
    }

    # Files allowed to invoke a command dynamically (& $variable).
    DynamicInvocationFiles = @('NativeTools.psm1', 'Core.psm1')
}
