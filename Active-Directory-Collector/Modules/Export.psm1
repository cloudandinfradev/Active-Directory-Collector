#Requires -Version 5.1
<#
    Export.psm1 - the shared export layer (plan sections 27, 28, 29, 30 and 37).

    Collectors return normalised objects; this module alone writes files. Every write is
    checked against the collection output root (Assert-OutputPath): the collector's own
    output folder is the only place it ever writes.

      * CSV: Export-Csv -NoTypeInformation -Encoding UTF8 (UTF-8 with BOM, for Excel).
        Headers are written even when there are no records.
      * JSON: ConvertTo-Json with an explicit -Depth, UTF-8 without BOM.
      * Raw native-tool output: UTF-8 text without BOM, under Raw-Evidence.
      * Collection-Manifest.json lists every expected file, including empty, skipped,
        unavailable and failed ones, with record count, status and SHA-256.
#>

Import-Module (Join-Path -Path $PSScriptRoot -ChildPath 'Core.psm1')

$script:JsonDepth = 10

# Data contracts: file name, section key, module, primary source, fallback sources and the
# area-specific columns (the standard columns are added by Get-ExportColumns).
$script:FileDefinitions = @(
    @{ File = '01-PreFlight-Results.csv'; Key = 'PreFlight'; Type = 'PreFlight'; Module = 'PreFlight'; Primary = 'Environment, RSAT and AD connectivity checks'; Fallback = @(); Columns = @('Order', 'Check', 'Result', 'Impact') }
    @{ File = '02-Forest-Inventory.csv'; Key = 'Forests'; Type = 'Forest'; Module = 'ForestDomain'; Primary = 'Get-ADForest'; Fallback = @(); Columns = @('ForestName', 'RootDomain', 'ForestMode', 'ForestBehaviorVersion', 'ForestFunctionalLevel', 'Domains', 'DomainCount', 'GlobalCatalogs', 'GlobalCatalogCount', 'Sites', 'SiteCount', 'SchemaMaster', 'DomainNamingMaster', 'UPNSuffixes', 'SPNSuffixes', 'ApplicationPartitions', 'CrossForestReferences', 'SchemaObjectVersion', 'SchemaVersion', 'DomainsInScope') }
    @{ File = '03-Domain-Inventory.csv'; Key = 'Domains'; Type = 'Domain'; Module = 'ForestDomain'; Primary = 'Get-ADDomain'; Fallback = @('LDAP*'); Columns = @('DNSRoot', 'NetBIOSName', 'DistinguishedName', 'DomainMode', 'DomainBehaviorVersion', 'DomainFunctionalLevel', 'ParentDomain', 'ChildDomains', 'DomainSID', 'PDCEmulator', 'RIDMaster', 'InfrastructureMaster', 'DomainControllerCount', 'WritableDomainControllers', 'ReadOnlyDomainControllers', 'MinPasswordLength', 'PasswordHistoryCount', 'MaxPasswordAgeDays', 'MinPasswordAgeDays', 'ComplexityEnabled', 'ReversibleEncryptionEnabled', 'LockoutThreshold', 'LockoutDurationMinutes', 'LockoutObservationWindowMinutes', 'FineGrainedPasswordPolicyCount') }
    @{ File = '04-UPN-SPN-Suffixes.csv'; Key = 'Suffixes'; Type = 'Suffixes'; Module = 'ForestDomain'; Primary = 'Get-ADForest'; Fallback = @(); Columns = @('SuffixType', 'Suffix') }
    @{ File = '05-Domain-Controllers.csv'; Key = 'DomainControllers'; Type = 'DomainControllers'; Module = 'DomainControllers'; Primary = 'Get-ADDomainController; CIM Win32_*'; Fallback = @('LDAP*', 'Sites container*'); Columns = @('Name', 'HostName', 'Site', 'IPv4Address', 'IPv6Address', 'AllIPAddresses', 'IsGlobalCatalog', 'IsReadOnly', 'OperationMasterRoles', 'OperatingSystem', 'OperatingSystemVersion', 'OSBuild', 'OSCaptionCim', 'OSVersionCim', 'OSInstallDateUtc', 'PromotionDateUtc', 'LastBootUpTimeUtc', 'UptimeDays', 'DnsServerRole', 'SvcNTDS', 'SvcNetlogon', 'SvcKDC', 'SvcDFSR', 'SvcNtFrs', 'SvcDNS', 'SvcW32Time', 'SvcADWS', 'SvcIsmServ', 'SysvolShare', 'NetlogonShare', 'ComputerLastLogonDateUtc', 'ComputerWhenCreatedUtc', 'NTDSSettingsObjectDN', 'DsaGuid', 'InSitesContainer', 'DiscoverySource', 'AdwsReachable', 'CimProtocol', 'CimStatus', 'OsDetailsStatus', 'HealthStatus') }
    @{ File = '06-FSMO-Role-Holders.csv'; Key = 'FSMORoles'; Type = 'FSMO'; Module = 'FSMO'; Primary = 'Get-ADForest; Get-ADDomain'; Fallback = @(); Columns = @('Role', 'Scope', 'Holder', 'RoleObjectDN', 'FsmoRoleOwnerDN', 'IsOrphaned', 'InDcInventory', 'ResolvesInDns', 'LdapBind', 'LocatorCrossCheck', 'HealthStatus') }
    @{ File = '07-Trusts-Full.csv'; Key = 'Trusts'; Type = 'Trusts'; Module = 'Trusts'; Primary = 'Get-ADTrust; nltest /sc_query'; Fallback = @(); Columns = @('RelationshipKey', 'SourceDomain', 'TargetDomain', 'TargetNetBIOSName', 'TargetSID', 'Direction', 'TrustDirectionRaw', 'TrustType', 'TrustTypeRaw', 'TrustCategory', 'Transitive', 'DisallowTransivity', 'ForestTransitive', 'IntraForest', 'IsTreeParent', 'IsTreeRoot', 'SelectiveAuthentication', 'SIDFilteringQuarantined', 'SIDFilteringForestAware', 'TGTDelegation', 'UplevelOnly', 'UsesAESKeys', 'UsesRC4Encryption', 'SupportedEncryptionTypesRaw', 'SupportedEncryptionTypes', 'RC4OnlyIndicator', 'TrustAttributesRaw', 'TrustAttributesDecoded', 'WhenCreatedUtc', 'WhenChangedUtc', 'TrustObjectDN', 'ValidationMethod', 'ValidationCollectionStatus', 'ValidationResult', 'ValidationDCsQueried', 'ValidationDetail', 'HealthStatus') }
    @{ File = '08-Sites.csv'; Key = 'Sites'; Type = 'Sites'; Module = 'SitesSubnets'; Primary = 'Get-ADReplicationSite'; Fallback = @(); Columns = @('SiteName', 'Description', 'Location', 'DistinguishedName', 'DomainControllers', 'DomainControllerCount', 'Subnets', 'SubnetCount', 'SiteLinks', 'InterSiteTopologyGenerator', 'AutomaticInterSiteTopologyGenerationEnabled', 'AutomaticTopologyGenerationEnabled', 'RedundantServerTopologyEnabled', 'ScheduleHashingEnabled', 'TopologyCleanupEnabled', 'TopologyMinimumHopsEnabled', 'UniversalGroupCachingEnabled', 'WindowsServer2000BridgeheadSelectionMethodEnabled', 'WindowsServer2003KCCBehaviorEnabled', 'WhenCreatedUtc', 'HealthStatus') }
    @{ File = '09-Subnets.csv'; Key = 'Subnets'; Type = 'Subnets'; Module = 'SitesSubnets'; Primary = 'Get-ADReplicationSubnet'; Fallback = @(); Columns = @('RecordType', 'Subnet', 'AddressFamily', 'Site', 'Location', 'Description', 'DomainController', 'DCAddress', 'DCSite', 'SiteMatchesDC', 'HealthStatus') }
    @{ File = '10-Site-Links.csv'; Key = 'SiteLinks'; Type = 'SiteLinks'; Module = 'SitesSubnets'; Primary = 'Get-ADReplicationSiteLink; Get-ADReplicationSiteLinkBridge'; Fallback = @(); Columns = @('RecordType', 'Name', 'SitesIncluded', 'SiteLinksIncluded', 'Cost', 'ReplicationFrequencyInMinutes', 'InterSiteTransportProtocol', 'OptionsRaw', 'OptionsDecoded', 'ChangeNotificationEnabled', 'HasSchedule', 'ScheduleRaw', 'BridgeAllSiteLinks', 'Description', 'HealthStatus') }
    @{ File = '11-Replication-Summary.csv'; Key = 'Replication'; Type = 'Replication'; Module = 'Replication'; Primary = 'repadmin /showrepl * /csv; repadmin /replsummary'; Fallback = @('Get-ADReplicationPartnerMetadata; Get-ADReplicationFailure'); Columns = @('DestinationDC', 'DestinationSite', 'NamingContext', 'SourceDC', 'SourceSite', 'TransportType', 'LastAttemptUtc', 'LastSuccessUtc', 'LastFailureUtc', 'LastResultCode', 'ConsecutiveFailures', 'HoursSinceLastSuccess', 'TombstoneLifetimeDays', 'TombstoneRisk', 'DestinationLargestDelta', 'SourceLargestDelta', 'ReportedFailureCount', 'FirstFailureTimeUtc', 'PrimarySource', 'CrossCheckStatus', 'CrossCheckDetail', 'HealthStatus') }
    @{ File = '12-DCDiag-Summary.csv'; Key = 'DCDiag'; Type = 'DCDiag'; Module = 'Diagnostics'; Primary = 'dcdiag /s:<DC> /test:<name> /v'; Fallback = @(); Columns = @('DomainController', 'Test', 'Entity', 'Result', 'ParseStatus', 'RawFile', 'ExitCode', 'HealthStatus') }
    @{ File = '13-AD-Backup-Metadata.csv'; Key = 'BackupMetadata'; Type = 'Backup'; Module = 'Backup'; Primary = 'repadmin /showbackup *; Get-ADReplicationAttributeMetadata (dSASignature)'; Fallback = @('repadmin /showbackup (fallback)'); Columns = @('RecordType', 'NamingContext', 'QueriedServer', 'LastBackupUtc', 'DaysSinceLastBackup', 'DSASignatureVersion', 'OriginatingDSA', 'RepadminLastBackupUtc', 'CrossCheckStatus', 'TombstoneLifetimeDays', 'HealthStatus') }
    @{ File = '14-Recycle-Bin.csv'; Key = 'RecycleBin'; Type = 'RecycleBin'; Module = 'ForestDomain'; Primary = 'Get-ADOptionalFeature'; Fallback = @(); Columns = @('FeatureName', 'FeatureGUID', 'Enabled', 'EnabledScopes', 'FeatureScope', 'RequiredForestMode', 'IsDisableable') }
    @{ File = '15-Tombstone-Configuration.csv'; Key = 'Tombstone'; Type = 'Tombstone'; Module = 'ForestDomain'; Primary = 'Get-ADObject (CN=Directory Service)'; Fallback = @(); Columns = @('ObjectDN', 'TombstoneLifetimeConfigured', 'TombstoneLifetimeExplicit', 'DeletedObjectLifetimeConfigured', 'DeletedObjectLifetimeExplicit', 'EffectiveTombstoneLifetimeDays', 'EffectiveDeletedObjectLifetimeDays', 'EffectiveValueNote') }
    @{ File = '16-DNS-Servers.csv'; Key = 'DNSServers'; Type = 'DnsServers'; Module = 'DNS'; Primary = 'DnsServer module'; Fallback = @('CIM root\MicrosoftDNS'); Columns = @('DnsServer', 'ServerAddresses', 'Roles', 'IsDomainController', 'Interrogated', 'DnsVersion', 'RecursionEnabled', 'RecursionTimeoutSeconds', 'RecursionAdditionalTimeoutSeconds', 'RecursionRetryIntervalSeconds', 'RecursionSecureResponse', 'ForwarderCount', 'ForwardingTimeoutSeconds', 'UseRootHint', 'IsSlave', 'ScavengingEnabled', 'ScavengingIntervalHours', 'LastScavengeTimeUtc', 'RootHintCount', 'RootHints', 'ZoneCount', 'ConditionalForwarderCount', 'FallbackUsed') }
    @{ File = '17-DNS-Forwarders.csv'; Key = 'DNSForwarders'; Type = 'DnsForwarders'; Module = 'DNS'; Primary = 'DnsServer module'; Fallback = @('CIM root\MicrosoftDNS'); Columns = @('DnsServer', 'Order', 'ForwarderAddress', 'ForwarderIsPrivate', 'ForwardingTimeoutSeconds', 'UseRootHint') }
    @{ File = '18-DNS-Zones.csv'; Key = 'DNSZones'; Type = 'DnsZones'; Module = 'DNS'; Primary = 'Get-DnsServerZone; Get-DnsServerZoneAging; Get-DnsServerDnsSecZoneSetting'; Fallback = @('CIM root\MicrosoftDNS*'); Columns = @('DnsServer', 'ZoneName', 'ZoneType', 'IsReverseLookupZone', 'IsAutoCreated', 'IsDsIntegrated', 'ReplicationScope', 'DirectoryPartitionName', 'DynamicUpdate', 'ZoneFile', 'MasterServers', 'SecureSecondaries', 'SecondaryServers', 'Notify', 'ForwarderTimeout', 'IsPaused', 'IsShutdown', 'AgingEnabled', 'NoRefreshIntervalHours', 'RefreshIntervalHours', 'AvailForScavengeTimeUtc', 'IsSigned', 'DnsSecKeyMasterServer', 'DnsSecDenialOfExistence') }
    @{ File = '19-Conditional-Forwarders.csv'; Key = 'ConditionalFwds'; Type = 'ConditionalForwarders'; Module = 'DNS'; Primary = 'Get-DnsServerZone (Forwarder)'; Fallback = @('CIM root\MicrosoftDNS*'); Columns = @('Namespace', 'MasterServers', 'ForwarderTimeout', 'IsDsIntegrated', 'ReplicationScope', 'DirectoryPartitionName', 'HeldByServers', 'HeldByServerCount', 'ConsistentAcrossServers') }
    @{ File = '20-SYSVOL-Replication.csv'; Key = 'Sysvol'; Type = 'Sysvol'; Module = 'SysvolTime'; Primary = 'dfsrmig /getglobalstate; Get-ADObject (msDFSR-Flags); CIM root\MicrosoftDfs; Get-WinEvent'; Fallback = @(); Columns = @('RecordType', 'DfsrmigGlobalState', 'MsDfsrFlags', 'MsDfsrFlagsState', 'DfsrSysvolGroupPresent', 'FrsSysvolObjectPresent', 'ReplicationMechanism', 'DomainController', 'DfsrService', 'NtFrsService', 'SysvolShare', 'NetlogonShare', 'DfsrReplicatedFolderState', 'DfsrReplicatedFolderStateName', 'DfsrEventCounts30Days', 'LastProblemEvent', 'HealthStatus') }
    @{ File = '21-DC-Time-Configuration.csv'; Key = 'TimeConfig'; Type = 'TimeConfiguration'; Module = 'SysvolTime'; Primary = 'w32tm /query /computer:<DC>'; Fallback = @('*StdRegProv*'); Columns = @('DomainController', 'IsPdcEmulator', 'IsForestRootPdc', 'TimeSource', 'Type', 'NtpServer', 'AnnounceFlags', 'ConfigurationSource', 'HealthStatus') }
    @{ File = '22-DC-DNS-Client-Settings.csv'; Key = 'DCDnsClient'; Type = 'DcDnsClient'; Module = 'DNS'; Primary = 'CIM Win32_NetworkAdapterConfiguration'; Fallback = @(); Columns = @('DomainController', 'Adapter', 'InterfaceIndex', 'IPAddresses', 'DefaultGateway', 'DNSServerSearchOrder', 'DNSDomain', 'DNSDomainSuffixSearchOrder', 'DomainDNSRegistrationEnabled', 'FullDNSRegistrationEnabled', 'Observations', 'HealthStatus') }
    @{ File = '23-DC-Locator-SRV-Checks.csv'; Key = 'DCLocatorChecks'; Type = 'DcLocator'; Module = 'DNS'; Primary = 'Resolve-DnsName'; Fallback = @(); Columns = @('DnsServer', 'QueryName', 'QueryType', 'Site', 'ExpectedTargets', 'ReturnedTargets', 'MissingTargets', 'ExtraTargets', 'Result', 'HealthStatus') }
    @{ File = '24-DC-Port-and-LDAPS-Checks.csv'; Key = 'PortChecks'; Type = 'PortChecks'; Module = 'DomainControllers'; Primary = 'TCP connect (TcpClient); SslStream'; Fallback = @('*Test-NetConnection*'); Columns = @('DomainController', 'CheckType', 'Port', 'Service', 'Reachable', 'CertSubject', 'CertIssuer', 'CertSubjectAltNames', 'CertNotBeforeUtc', 'CertNotAfterUtc', 'CertDaysRemaining', 'CertThumbprint', 'HealthStatus') }
    @{ File = '25-Stale-DC-Metadata.csv'; Key = 'StaleMetadata'; Type = 'StaleMetadata'; Module = 'StaleMetadata'; Primary = 'Get-ADComputer; Get-ADObject (CN=Sites server and nTDSDSA); Get-ADDomainController; Resolve-DnsName; TCP 389/135; Get-DnsServerResourceRecord'; Fallback = @('*Get-ADReplicationPartnerMetadata (direct)*'); Columns = @('CheckType', 'Name', 'HostName', 'Site', 'Finding', 'InDcInventory', 'ComputerAccountPresent', 'ComputerPrimaryGroupId', 'ServerObjectPresent', 'NtdsSettingsPresent', 'ComputerObjectDN', 'ServerObjectDN', 'NtdsSettingsDN', 'ObjectDN', 'DsaGuid', 'InvocationId', 'ResolvesInDns', 'Ldap389Reachable', 'Rpc135Reachable', 'PasswordLastSetUtc', 'LastLogonTimestampUtc', 'DaysSincePasswordSet', 'DaysSinceLastLogon', 'LastReplicationSuccessUtc', 'DaysSinceLastReplication', 'TombstoneLifetimeDays', 'FsmoRoles', 'DnsServer', 'DnsZone', 'DnsRecordName', 'DnsRecordType', 'DnsRecordData', 'SuggestedCleanup', 'HealthStatus') }
)

$script:StandardColumns = @('CollectionId', 'CollectedUtc', 'Forest', 'Domain', 'SourceServer', 'Source', 'CollectionStatus')
$script:IssueColumns = @('CollectionId', 'TimestampUtc', 'Module', 'Target', 'Operation', 'Severity', 'CollectionStatus', 'Message', 'ExceptionType', 'Continued')
$script:SourceColumns = @('CollectionId', 'Section', 'File', 'Module', 'PrimarySource', 'FallbackSources', 'SourcesUsed', 'FallbackUsed', 'Status', 'Records')

# Raw evidence files that are expected whenever the tool is present. When missing they
# are listed in the manifest as NotAvailable so their absence is never ambiguous.
$script:ExpectedRawEvidence = @(
    @{ File = 'whoami-all.txt'; Source = 'whoami /all'; Module = 'PreFlight' }
    @{ File = 'nltest-domain-trusts.txt'; Source = 'nltest /domain_trusts /all_trusts /v'; Module = 'Trusts' }
    @{ File = 'nltest-dsgetsite.txt'; Source = 'nltest /dsgetsite'; Module = 'DNS' }
    @{ File = 'repadmin-replsummary.txt'; Source = 'repadmin /replsummary'; Module = 'Replication' }
    @{ File = 'repadmin-showrepl.csv'; Source = 'repadmin /showrepl * /csv'; Module = 'Replication' }
    @{ File = 'repadmin-showconn.txt'; Source = 'repadmin /showconn *'; Module = 'Replication' }
    @{ File = 'repadmin-queue.txt'; Source = 'repadmin /queue *'; Module = 'Replication' }
    @{ File = 'repadmin-showbackup.txt'; Source = 'repadmin /showbackup *'; Module = 'Backup' }
    @{ File = 'repadmin-bridgeheads.txt'; Source = 'repadmin /bridgeheads * /verbose'; Module = 'SitesSubnets' }
    @{ File = 'repadmin-istg.txt'; Source = 'repadmin /istg *'; Module = 'SitesSubnets' }
    @{ File = 'dfsrmig-getglobalstate.txt'; Source = 'dfsrmig /getglobalstate'; Module = 'SysvolTime' }
    @{ File = 'dfsrmig-getmigrationstate.txt'; Source = 'dfsrmig /getmigrationstate'; Module = 'SysvolTime' }
    @{ File = 'netdom-query-fsmo.txt'; Source = 'netdom query fsmo'; Module = 'FSMO' }
)

function Get-EvidenceFileDefinitions {
    <# .SYNOPSIS Returns the numbered output file definitions (data contracts). #>
    [CmdletBinding()]
    param()
    $script:FileDefinitions
}

function Get-ExportColumns {
    <# .SYNOPSIS Standard columns, then the area columns, then Detail. #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] [hashtable]$Definition)
    @($script:StandardColumns) + @($Definition.Columns) + @('Detail')
}

function Get-FullPathSafe {
    <# .SYNOPSIS Resolves a path to a full path without requiring it to exist. #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] [string]$Path)
    try { return $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path) } catch { }
    try { return [System.IO.Path]::GetFullPath($Path) } catch { }
    $Path
}

function Assert-OutputPath {
    <#
    .SYNOPSIS
        Throws unless a path is inside the collection output root. Every file write in the
        collector goes through this check.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [hashtable]$Context,
        [Parameter(Mandatory = $true)] [string]$Path
    )
    $root = (Get-FullPathSafe -Path ([string]$Context.OutputRoot)).TrimEnd('\', '/')
    $full = Get-FullPathSafe -Path $Path
    if (-not $root) { throw 'Output root is not set' }
    $prefix = $root + [System.IO.Path]::DirectorySeparatorChar
    if (-not ($full.Equals($root, [System.StringComparison]::OrdinalIgnoreCase) -or $full.StartsWith($prefix, [System.StringComparison]::OrdinalIgnoreCase))) {
        throw ('Refusing to write outside the output folder: ' + $full)
    }
    if ($full -match '(^|[\\/])\.\.([\\/]|$)') { throw ('Refusing a path with parent references: ' + $full) }
    $full
}

function New-OutputDirectory {
    <# .SYNOPSIS Creates a directory inside the output root (and its parents). #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [hashtable]$Context,
        [Parameter(Mandatory = $true)] [string]$Path
    )
    $full = Assert-OutputPath -Context $Context -Path $Path
    if (-not (Test-Path -LiteralPath $full -PathType Container)) {
        $null = New-Item -Path $full -ItemType Directory -Force -ErrorAction Stop
    }
    $full
}

function Initialize-CollectionOutputFolder {
    <#
    .SYNOPSIS
        Creates Output\ActiveDirectoryCollector-<forest>-<yyyyMMdd-HHmmss> (UTC start time) and sets the
        output and raw evidence paths on the context.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] [hashtable]$Context)
    if ($Context.OutputFolder) { return $Context.OutputFolder }

    $root = Get-FullPathSafe -Path ([string]$Context.OutputRoot)
    $Context.OutputRoot = $root
    if (-not (Test-Path -LiteralPath $root -PathType Container)) {
        $null = New-Item -Path $root -ItemType Directory -Force -ErrorAction Stop
    }
    $forest = [string]$Context.Environment.Forest
    if (-not $forest) { $forest = 'unknown-forest' }
    $forest = $forest -replace '[^A-Za-z0-9._-]', '_'
    $name = 'ActiveDirectoryCollector-' + $forest + '-' + $Context.StartTimeUtc.ToString('yyyyMMdd-HHmmss')
    $folder = Join-Path -Path $root -ChildPath $name
    $suffix = 1
    while (Test-Path -LiteralPath $folder) {
        $folder = Join-Path -Path $root -ChildPath ($name + '-' + $suffix)
        $suffix++
    }
    $folder = New-OutputDirectory -Context $Context -Path $folder
    $Context.OutputFolder = $folder
    $Context.RawFolder = Join-Path -Path $folder -ChildPath 'Raw-Evidence'
    $folder
}

# Windows PowerShell 5.1 file APIs fail on paths of 260 characters or more (MAX_PATH).
$script:MaxPathLength = 259

# Room kept for the longest relative path the collector writes under the collection folder,
# for example Raw-Evidence\dnscmd\<DC FQDN>-enumzones.txt with a long DC name.
$script:RelativePathAllowance = 100

function Get-OutputPathHeadroom {
    <#
    .SYNOPSIS
        Returns how many characters the collection folder leaves for file names under the
        Windows path limit, and whether that is enough (Headroom >= RelativePathAllowance).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] [string]$Folder)
    $headroom = $script:MaxPathLength - ($Folder.TrimEnd('\').Length + 1)
    [pscustomobject]@{ FolderLength = $Folder.TrimEnd('\').Length; Headroom = $headroom; Required = $script:RelativePathAllowance; Sufficient = ($headroom -ge $script:RelativePathAllowance) }
}

function Write-Utf8TextFile {
    <#
    .SYNOPSIS
        Writes UTF-8 text. Without BOM in FullLanguage ([System.IO.File]::WriteAllText);
        Set-Content -Encoding UTF8 otherwise.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [hashtable]$Context,
        [Parameter(Mandatory = $true)] [string]$Path,
        [AllowEmptyCollection()] [AllowNull()] [string[]]$Lines
    )
    $full = Assert-OutputPath -Context $Context -Path $Path
    if ($full.Length -gt $script:MaxPathLength) {
        throw ('The file path is ' + $full.Length + ' characters, over the Windows limit of ' + $script:MaxPathLength + '. Run the collector again with a shorter -OutputPath, for example -OutputPath C:\ADC-Output. Path: ' + $full)
    }
    $parent = Split-Path -Path $full -Parent
    if ($parent) { $null = New-OutputDirectory -Context $Context -Path $parent }
    $text = ''
    if ($null -ne $Lines -and @($Lines).Count -gt 0) { $text = (@($Lines) -join "`r`n") + "`r`n" }
    if (Test-FullLanguageMode) {
        $encoding = New-Object -TypeName System.Text.UTF8Encoding -ArgumentList $false
        [System.IO.File]::WriteAllText($full, $text, $encoding)
    }
    else {
        Set-Content -LiteralPath $full -Value $text -Encoding UTF8 -NoNewline -ErrorAction Stop
    }
    $full
}

function Export-CollectorCsv {
    <#
    .SYNOPSIS
        Writes records to CSV with a fixed column order. Values are flattened (multi-valued
        attributes joined with '; ', dates in ISO 8601 UTC). A header row is written when
        there are no records. Columns not in the contract are appended, never dropped.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [hashtable]$Context,
        [Parameter(Mandatory = $true)] [string]$Path,
        [Parameter(Mandatory = $true)] [string[]]$Columns,
        [AllowEmptyCollection()] [AllowNull()] [object[]]$Records
    )
    $full = Assert-OutputPath -Context $Context -Path $Path
    $rows = @($Records | Where-Object { $null -ne $_ })
    $extra = @()
    foreach ($row in $rows) {
        foreach ($name in @($row.PSObject.Properties | ForEach-Object { $_.Name })) {
            if ($Columns -notcontains $name -and $extra -notcontains $name) { $extra += $name }
        }
    }
    $all = @($Columns) + $extra

    if ($rows.Count -eq 0) {
        $header = (@($all | ForEach-Object { '"' + ($_ -replace '"', '""') + '"' }) -join ',')
        Set-Content -LiteralPath $full -Value $header -Encoding UTF8 -ErrorAction Stop
    }
    else {
        $flat = foreach ($row in $rows) {
            $item = [ordered]@{}
            foreach ($column in $all) { $item[$column] = ConvertTo-FlatString -Value (Get-PropertyValue -InputObject $row -Name $column) }
            [pscustomobject]$item
        }
        $flat | Export-Csv -LiteralPath $full -NoTypeInformation -Encoding UTF8 -ErrorAction Stop
    }
    [pscustomobject]@{ Path = $full; Records = $rows.Count; ExtraColumns = $extra }
}

function Export-CollectorJson {
    <# .SYNOPSIS Writes an object as JSON with an explicit depth (UTF-8, no BOM). #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [hashtable]$Context,
        [Parameter(Mandatory = $true)] [string]$Path,
        [Parameter(Mandatory = $true)] $InputObject
    )
    $json = ConvertTo-Json -InputObject $InputObject -Depth $script:JsonDepth
    Write-Utf8TextFile -Context $Context -Path $Path -Lines @($json)
}

function Get-FileSha256 {
    <# .SYNOPSIS SHA-256 of a file (Get-FileHash). #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] [string]$Path)
    (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash
}

function Add-ManifestEntry {
    <# .SYNOPSIS Adds one file to the manifest, hashing it when it exists. #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [hashtable]$Context,
        [Parameter(Mandatory = $true)] [string]$RelativePath,
        [Parameter(Mandatory = $true)] [string]$Type,
        [string]$Module = '',
        [string]$Source = '',
        [string]$Status = 'Success',
        $Records = '',
        [string]$Detail = ''
    )
    $full = Join-Path -Path $Context.OutputFolder -ChildPath $RelativePath
    $hash = ''
    $size = ''
    if (Test-Path -LiteralPath $full -PathType Leaf) {
        $hash = Get-FileSha256 -Path $full
        $size = (Get-Item -LiteralPath $full).Length
    }
    [void]$Context.Manifest.Add([pscustomobject][ordered]@{
            File      = ($RelativePath -replace '\\', '/')
            Type      = $Type
            Module    = $Module
            Source    = $Source
            Status    = $Status
            Records   = $Records
            SHA256    = $hash
            SizeBytes = $size
            Detail    = $Detail
        })
}

function Test-SourceMatchesFallback {
    <# .SYNOPSIS True when a record Source matches one of the fallback patterns. #>
    [CmdletBinding()]
    param([string]$Source, [AllowEmptyCollection()] [string[]]$Patterns)
    foreach ($pattern in @($Patterns)) {
        if ($pattern -and $Source -like $pattern) { return $true }
    }
    $false
}

function Get-CollectionSummary {
    <# .SYNOPSIS Counts of warnings and errors for metadata and the exit code. #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] [hashtable]$Context)
    $issues = @($Context.Issues)
    $preflight = @($Context.Data.PreFlight)
    $partialSections = @($Context.SectionInfo.Values | Where-Object { $_.Status -notin @('Success', 'NoData', 'NotApplicable') })
    [pscustomobject]@{
        WarningCount     = @($issues | Where-Object { $_.Severity -eq 'Warning' }).Count + @($preflight | Where-Object { $_.Result -eq 'WARN' }).Count
        ErrorCount       = @($issues | Where-Object { $_.Severity -eq 'Error' }).Count
        PreFlightFail    = @($preflight | Where-Object { $_.Result -eq 'FAIL' }).Count
        PartialSections  = @($partialSections | ForEach-Object { $_.Section })
    }
}

function Export-CollectionEvidence {
    <#
    .SYNOPSIS
        Writes every evidence file, the issues and sources files, the metadata, the log and
        the manifest. Returns the manifest path.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [hashtable]$Context,
        [int]$ExitCode = 0,
        [switch]$PreFlightOnly
    )
    if (-not $Context.OutputFolder) { throw 'No output folder; nothing can be written' }
    $folder = $Context.OutputFolder
    $Context.Manifest.Clear()

    # Raw evidence.
    $written = @{}
    foreach ($item in @($Context.RawEvidence)) {
        $relative = Join-Path -Path 'Raw-Evidence' -ChildPath $item.RelativePath
        try {
            $null = Write-Utf8TextFile -Context $Context -Path (Join-Path -Path $folder -ChildPath $relative) -Lines $item.Lines
            Add-ManifestEntry -Context $Context -RelativePath $relative -Type 'RawEvidence' -Module $item.Module -Source $item.Source -Status $item.Status -Records @($item.Lines).Count
            $written[$item.RelativePath.ToLowerInvariant()] = $true
        }
        catch {
            Add-CollectionIssue -Context $Context -Module 'Export' -Target $relative -Operation 'Write raw evidence' -Severity Error -Message 'Raw evidence file could not be written' -ErrorRecord $_
        }
    }
    if (-not $PreFlightOnly) {
        foreach ($expected in $script:ExpectedRawEvidence) {
            if ($written.ContainsKey($expected.File.ToLowerInvariant())) { continue }
            Add-ManifestEntry -Context $Context -RelativePath (Join-Path -Path 'Raw-Evidence' -ChildPath $expected.File) -Type 'RawEvidence' -Module $expected.Module -Source $expected.Source -Status 'NotAvailable' -Records 0 -Detail 'Not produced: the tool is not present, not applicable on this host, or the command failed (see 99-Collection-Issues.csv and collection.log)'
        }
    }

    # Structured area files.
    $sources = @()
    foreach ($definition in $script:FileDefinitions) {
        $records = @($Context.Data[$definition.Key])
        $status = 'NotTested'
        $detail = ''
        if ($PreFlightOnly -and $definition.Key -ne 'PreFlight') { $detail = 'Not collected: -ValidateOnly or pre-flight FAIL' }
        else { $status = Get-SectionStatusFromRecords -Records $records }
        if ($definition.Key -eq 'PreFlight') { $status = 'Success'; if ($records.Count -eq 0) { $status = 'NoData' } }
        $path = Join-Path -Path $folder -ChildPath $definition.File
        try {
            $result = Export-CollectorCsv -Context $Context -Path $path -Columns (Get-ExportColumns -Definition $definition) -Records $records
            if (@($result.ExtraColumns).Count -gt 0) {
                Write-CollectorLog -Context $Context -Level WARN -Module 'Export' -Message ($definition.File + ': columns outside the data contract were appended: ' + (@($result.ExtraColumns) -join ', '))
            }
        }
        catch {
            $status = 'Failed'
            $detail = Get-ErrorSummary -ErrorRecord $_
            Add-CollectionIssue -Context $Context -Module 'Export' -Target $definition.File -Operation 'Export-Csv' -Severity Error -Message 'Evidence file could not be written' -ErrorRecord $_
        }
        $used = @($records | ForEach-Object { [string](Get-PropertyValue -InputObject $_ -Name 'Source') } | Where-Object { $_ } | Sort-Object -Unique)
        $fallbackUsed = (@($used | Where-Object { Test-SourceMatchesFallback -Source $_ -Patterns $definition.Fallback }).Count -gt 0)
        $sourceText = $definition.Primary
        if ($used.Count -gt 0) { $sourceText = ($used -join ' | ') }
        Add-ManifestEntry -Context $Context -RelativePath $definition.File -Type $definition.Type -Module $definition.Module -Source $sourceText -Status $status -Records $records.Count -Detail $detail
        $sources += [pscustomobject][ordered]@{
            CollectionId    = $Context.CollectionId
            Section         = $definition.Key
            File            = $definition.File
            Module          = $definition.Module
            PrimarySource   = $definition.Primary
            FallbackSources = (@($definition.Fallback) -join '; ')
            SourcesUsed     = ($used -join ' | ')
            FallbackUsed    = $fallbackUsed
            Status          = $status
            Records         = $records.Count
        }
    }

    # 98 sources and 99 issues.
    $null = Export-CollectorCsv -Context $Context -Path (Join-Path -Path $folder -ChildPath '98-Collection-Sources.csv') -Columns $script:SourceColumns -Records $sources
    Add-ManifestEntry -Context $Context -RelativePath '98-Collection-Sources.csv' -Type 'Sources' -Module 'Export' -Source 'Collector' -Status 'Success' -Records $sources.Count
    $null = Export-CollectorCsv -Context $Context -Path (Join-Path -Path $folder -ChildPath '99-Collection-Issues.csv') -Columns $script:IssueColumns -Records @($Context.Issues)
    $issueStatus = 'Success'
    if (@($Context.Issues).Count -eq 0) { $issueStatus = 'NoData' }
    Add-ManifestEntry -Context $Context -RelativePath '99-Collection-Issues.csv' -Type 'Issues' -Module 'Export' -Source 'Collector' -Status $issueStatus -Records @($Context.Issues).Count

    # 00 metadata.
    $Context.EndTimeUtc = (Get-Date).ToUniversalTime()
    $summary = Get-CollectionSummary -Context $Context
    $metadata = [ordered]@{
        CollectionId        = $Context.CollectionId
        CollectorVersion    = $Context.CollectorVersion
        StartTimeUtc        = (ConvertTo-IsoUtcString -Value $Context.StartTimeUtc)
        EndTimeUtc          = (ConvertTo-IsoUtcString -Value $Context.EndTimeUtc)
        HostTimeZone        = [string](Get-TimeZone).Id
        ExecutionComputer   = [string]$Context.Environment.HostName
        ExecutionHostType   = [string]$Context.Environment.HostType
        ExecutionUser       = [string]$Context.Environment.Identity
        Elevated            = [bool]$Context.Capabilities.Elevated
        Forest              = [string]$Context.Environment.Forest
        CurrentDomain       = [string]$Context.Environment.CurrentDomain
        DomainsInScope      = @($Context.Environment.Domains)
        DiscoveryServer     = [string]$Context.Environment.DiscoveryServer
        DomainControllerCount = @($Context.Environment.DomainControllers).Count
        PowerShellVersion   = [string]$Context.Metadata.PowerShellVersion
        PSEdition           = [string]$Context.Metadata.PSEdition
        LanguageMode        = [string]$Context.Metadata.LanguageMode
        ProcessArchitecture = [string]$Context.Metadata.ProcessArchitecture
        OSCaption           = [string]$Context.Metadata.OSCaption
        OSVersion           = [string]$Context.Metadata.OSVersion
        OSBuild             = [string]$Context.Metadata.OSBuild
        HostUICulture       = [string]$Context.Metadata.HostUICulture
        HostCulture         = [string]$Context.Metadata.HostCulture
        Components          = $Context.Metadata.Components
        Parameters          = $Context.Options
        Sections            = @($sources | ForEach-Object {
                $info = $Context.SectionInfo[$_.Section]
                [ordered]@{
                    Section      = $_.Section
                    File         = $_.File
                    Attempted    = ($null -ne $info -or $_.Section -eq 'PreFlight')
                    Status       = $_.Status
                    SourcesUsed  = $_.SourcesUsed
                    FallbackUsed = $_.FallbackUsed
                    StartedUtc   = $(if ($null -ne $info) { $info.StartedUtc } else { '' })
                    FinishedUtc  = $(if ($null -ne $info) { $info.FinishedUtc } else { '' })
                }
            })
        WarningCount        = $summary.WarningCount
        ErrorCount          = $summary.ErrorCount
        ExitCode            = $ExitCode
    }
    $null = Export-CollectorJson -Context $Context -Path (Join-Path -Path $folder -ChildPath '00-Collection-Metadata.json') -InputObject $metadata
    Add-ManifestEntry -Context $Context -RelativePath '00-Collection-Metadata.json' -Type 'Metadata' -Module 'Export' -Source 'Collector' -Status 'Success' -Records 1

    # Log (final line), then the manifest.
    Write-CollectorLog -Context $Context -Level INFO -Module 'Export' -Message ('Collector completed: ' + $summary.WarningCount + ' warning(s), ' + $summary.ErrorCount + ' error(s), exit code ' + $ExitCode)
    Add-ManifestEntry -Context $Context -RelativePath 'collection.log' -Type 'Log' -Module 'Logging' -Source 'Collector' -Status 'Success' -Records @($Context.LogLines).Count

    $ordered = @($Context.Manifest | Sort-Object -Property @{ Expression = { if ($_.File -like 'Raw-Evidence/*') { 1 } else { 0 } } }, File)
    $manifest = [ordered]@{
        CollectionId     = $Context.CollectionId
        CollectorVersion = $Context.CollectorVersion
        Forest           = [string]$Context.Environment.Forest
        ExecutionHost    = [string]$Context.Environment.HostType
        StartTime        = (ConvertTo-IsoUtcString -Value $Context.StartTimeUtc)
        EndTime          = (ConvertTo-IsoUtcString -Value $Context.EndTimeUtc)
        HashAlgorithm    = 'SHA256'
        Files            = $ordered
    }
    $manifestPath = Export-CollectorJson -Context $Context -Path (Join-Path -Path $folder -ChildPath 'Collection-Manifest.json') -InputObject $manifest
    $manifestPath
}

function New-EvidenceArchive {
    <#
    .SYNOPSIS
        Compresses the collection folder to <folder>.zip in the output root with
        Compress-Archive and writes the archive SHA-256 next to it. Returns the zip path and hash.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] [hashtable]$Context)
    $folder = $Context.OutputFolder
    $zip = Assert-OutputPath -Context $Context -Path ($folder + '.zip')
    Compress-Archive -Path $folder -DestinationPath $zip -CompressionLevel Optimal -ErrorAction Stop
    $hash = Get-FileSha256 -Path $zip
    $null = Write-Utf8TextFile -Context $Context -Path ($zip + '.sha256.txt') -Lines @(($hash + '  ' + (Split-Path -Path $zip -Leaf)))
    [pscustomobject]@{ Path = $zip; SHA256 = $hash }
}

Export-ModuleMember -Function Get-EvidenceFileDefinitions, Get-ExportColumns, Get-FullPathSafe, Assert-OutputPath, New-OutputDirectory,
Initialize-CollectionOutputFolder, Get-OutputPathHeadroom, Write-Utf8TextFile, Export-CollectorCsv, Export-CollectorJson, Get-FileSha256, Add-ManifestEntry,
Test-SourceMatchesFallback, Get-CollectionSummary, Export-CollectionEvidence, New-EvidenceArchive
