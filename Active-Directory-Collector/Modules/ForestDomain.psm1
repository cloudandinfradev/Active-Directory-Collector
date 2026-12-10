#Requires -Version 5.1
<#
    ForestDomain.psm1 - forest, domain, UPN/SPN suffix, Recycle Bin and tombstone
    configuration (plan sections 9, 10, 11, 21 and 22; Appendix B).

    Primary sources: Get-ADForest, Get-ADRootDSE, Get-ADDomain, Get-ADObject,
    Get-ADDefaultDomainPasswordPolicy, Get-ADFineGrainedPasswordPolicy and
    Get-ADOptionalFeature. LDAP is the fallback for a domain whose AD Web Services fail.
#>

Import-Module (Join-Path -Path $PSScriptRoot -ChildPath 'Core.psm1')

# Appendix B: msDS-Behavior-Version to functional level. 2019 and 2022 added no new level.
$script:FunctionalLevels = @{
    '0'  = 'Windows 2000'
    '1'  = 'Windows Server 2003 interim'
    '2'  = 'Windows Server 2003'
    '3'  = 'Windows Server 2008'
    '4'  = 'Windows Server 2008 R2'
    '5'  = 'Windows Server 2012'
    '6'  = 'Windows Server 2012 R2'
    '7'  = 'Windows Server 2016'
    '10' = 'Windows Server 2025'
}

# Appendix B: schema objectVersion (Microsoft Learn, "Find the current Active Directory schema").
$script:SchemaVersions = @{
    '13' = 'Windows 2000 Server'
    '30' = 'Windows Server 2003'
    '31' = 'Windows Server 2003 R2'
    '44' = 'Windows Server 2008'
    '47' = 'Windows Server 2008 R2'
    '56' = 'Windows Server 2012'
    '69' = 'Windows Server 2012 R2'
    '87' = 'Windows Server 2016'
    '88' = 'Windows Server 2019 / 2022'
    '91' = 'Windows Server 2025'
}

function ConvertTo-FunctionalLevelName {
    <# .SYNOPSIS Maps msDS-Behavior-Version to a functional level name; unknown values are reported as-is. #>
    [CmdletBinding()]
    param([AllowNull()] $BehaviorVersion)
    if ($null -eq $BehaviorVersion -or [string]$BehaviorVersion -eq '') { return '' }
    $key = [string]$BehaviorVersion
    if ($script:FunctionalLevels.ContainsKey($key)) { return $script:FunctionalLevels[$key] }
    'Unknown (' + $key + ')'
}

function ConvertTo-SchemaVersionName {
    <# .SYNOPSIS Maps schema objectVersion to a Windows Server version; unknown values are reported as-is. #>
    [CmdletBinding()]
    param([AllowNull()] $ObjectVersion)
    if ($null -eq $ObjectVersion -or [string]$ObjectVersion -eq '') { return '' }
    $key = [string]$ObjectVersion
    if ($script:SchemaVersions.ContainsKey($key)) { return $script:SchemaVersions[$key] }
    'Unknown (' + $key + ')'
}

function Get-ForestInventory {
    <# .SYNOPSIS Builds 02-Forest-Inventory.csv (one row). #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] [hashtable]$Context)

    $environment = $Context.Environment
    $server = $environment.DiscoveryServer
    $forest = $environment.ForestObject
    if ($null -eq $forest) { $forest = Get-ADForest -Server $server -ErrorAction Stop }

    $details = @()
    $status = 'Success'
    $forestBehavior = $null
    $partitions = $null
    $schema = $null
    try {
        $partitions = Get-ADObject -Identity ('CN=Partitions,' + $environment.ConfigurationNC) -Properties 'msDS-Behavior-Version' -Server $server -ErrorAction Stop
        $forestBehavior = Get-PropertyValue -InputObject $partitions -Name 'msDS-Behavior-Version'
    }
    catch { $status = 'Partial'; $details += ('msDS-Behavior-Version: ' + (Get-ErrorSummary -ErrorRecord $_)) }

    $schemaVersion = $null
    try {
        $schema = Get-ADObject -Identity $environment.SchemaNC -Properties 'objectVersion' -Server $server -ErrorAction Stop
        $schemaVersion = Get-PropertyValue -InputObject $schema -Name 'objectVersion'
    }
    catch { $status = 'Partial'; $details += ('Schema objectVersion: ' + (Get-ErrorSummary -ErrorRecord $_)) }

    $data = [ordered]@{
        ForestName            = [string]$forest.Name
        RootDomain            = [string]$forest.RootDomain
        ForestMode            = [string]$forest.ForestMode
        ForestBehaviorVersion = $forestBehavior
        ForestFunctionalLevel = (ConvertTo-FunctionalLevelName -BehaviorVersion $forestBehavior)
        Domains               = @($forest.Domains)
        DomainCount           = @($forest.Domains).Count
        GlobalCatalogs        = @($forest.GlobalCatalogs)
        GlobalCatalogCount    = @($forest.GlobalCatalogs).Count
        Sites                 = @($forest.Sites)
        SiteCount             = @($forest.Sites).Count
        SchemaMaster          = [string]$forest.SchemaMaster
        DomainNamingMaster    = [string]$forest.DomainNamingMaster
        UPNSuffixes           = @($forest.UPNSuffixes)
        SPNSuffixes           = @($forest.SPNSuffixes)
        ApplicationPartitions = @($forest.ApplicationPartitions)
        CrossForestReferences = @($forest.CrossForestReferences)
        SchemaObjectVersion   = $schemaVersion
        SchemaVersion         = (ConvertTo-SchemaVersionName -ObjectVersion $schemaVersion)
        DomainsInScope        = @($environment.Domains)
    }
    New-CollectorRecord -Context $Context -Source 'Get-ADForest; Get-ADObject (CN=Partitions, schema objectVersion)' -CollectionStatus $status -Domain $environment.ForestRootDomain -SourceServer $server -Data $data -Detail ($details -join '; ')
    Add-RawJsonEvidence -Context $Context -RelativePath 'Get-ADForest.json' -InputObject ([ordered]@{ Forest = $forest; Partitions = $partitions; Schema = $schema }) -Source ('Get-ADForest; Get-ADObject (CN=Partitions, schema objectVersion) -Server ' + $server) -Module 'ForestDomain'
}

function Get-DomainInventory {
    <# .SYNOPSIS Builds 03-Domain-Inventory.csv: one row per in-scope domain. #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] [hashtable]$Context)

    $environment = $Context.Environment
    foreach ($domainName in @($environment.Domains)) {
        $details = @()
        $status = 'Success'
        $domain = $null
        $query = Invoke-AdQueryWithFailover -Context $Context -Domain $domainName -Operation 'Get-ADDomain' -ScriptBlock { param($queryServer) Get-ADDomain -Identity $domainName -Server $queryServer -ErrorAction Stop }
        $domainServer = $query.Server
        if ($query.Success) {
            $domain = $query.Result
            $environment.DomainObjects[$domainName] = $domain
        }
        else {
            $failure = Get-ErrorCollectionStatus -ErrorRecord $query.Error
            Add-CollectionIssue -Context $Context -Module 'ForestDomain' -Target $domainName -Operation 'Get-ADDomain' -Severity Warning -CollectionStatus $failure -Message ('Get-ADDomain failed; trying LDAP. ' + $query.TriedText) -ErrorRecord $query.Error
            Get-DomainInventoryViaLdap -Context $Context -DomainName $domainName -FailureStatus $failure -FailureDetail (Get-ErrorSummary -ErrorRecord $query.Error)
            continue
        }

        $behavior = $null
        $head = $null
        try {
            $head = Get-ADObject -Identity ([string]$domain.DistinguishedName) -Properties 'msDS-Behavior-Version' -Server $domainServer -ErrorAction Stop
            $behavior = Get-PropertyValue -InputObject $head -Name 'msDS-Behavior-Version'
        }
        catch { $status = 'Partial'; $details += ('msDS-Behavior-Version: ' + (Get-ErrorSummary -ErrorRecord $_)) }

        $policy = $null
        try { $policy = Get-ADDefaultDomainPasswordPolicy -Identity $domainName -Server $domainServer -ErrorAction Stop }
        catch { $status = 'Partial'; $details += ('Default password policy: ' + (Get-ErrorSummary -ErrorRecord $_)) }

        $fgppCount = ''
        $fgpp = @()
        try {
            $fgpp = @(Get-ADFineGrainedPasswordPolicy -Filter '*' -Server $domainServer -ErrorAction Stop)
            $fgppCount = $fgpp.Count
        }
        catch { $status = 'Partial'; $details += ('Fine-grained password policies: ' + (Get-ErrorSummary -ErrorRecord $_)) }

        $dcCount = @(Get-InScopeDomainControllers -Context $Context -Domain $domainName).Count

        $data = [ordered]@{
            DNSRoot                         = [string]$domain.DNSRoot
            NetBIOSName                     = [string]$domain.NetBIOSName
            DistinguishedName               = [string]$domain.DistinguishedName
            DomainMode                      = [string]$domain.DomainMode
            DomainBehaviorVersion           = $behavior
            DomainFunctionalLevel           = (ConvertTo-FunctionalLevelName -BehaviorVersion $behavior)
            ParentDomain                    = [string]$domain.ParentDomain
            ChildDomains                    = @($domain.ChildDomains)
            DomainSID                       = [string]$domain.DomainSID
            PDCEmulator                     = [string]$domain.PDCEmulator
            RIDMaster                       = [string]$domain.RIDMaster
            InfrastructureMaster            = [string]$domain.InfrastructureMaster
            DomainControllerCount           = $dcCount
            WritableDomainControllers       = @($domain.ReplicaDirectoryServers)
            ReadOnlyDomainControllers       = @($domain.ReadOnlyReplicaDirectoryServers)
            MinPasswordLength               = (Get-PropertyValue -InputObject $policy -Name 'MinPasswordLength')
            PasswordHistoryCount            = (Get-PropertyValue -InputObject $policy -Name 'PasswordHistoryCount')
            MaxPasswordAgeDays              = (ConvertTo-TimeSpanValue -Value (Get-PropertyValue -InputObject $policy -Name 'MaxPasswordAge') -Unit Days)
            MinPasswordAgeDays              = (ConvertTo-TimeSpanValue -Value (Get-PropertyValue -InputObject $policy -Name 'MinPasswordAge') -Unit Days)
            ComplexityEnabled               = (Get-PropertyValue -InputObject $policy -Name 'ComplexityEnabled')
            ReversibleEncryptionEnabled     = (Get-PropertyValue -InputObject $policy -Name 'ReversibleEncryptionEnabled')
            LockoutThreshold                = (Get-PropertyValue -InputObject $policy -Name 'LockoutThreshold')
            LockoutDurationMinutes          = (ConvertTo-TimeSpanValue -Value (Get-PropertyValue -InputObject $policy -Name 'LockoutDuration') -Unit Minutes)
            LockoutObservationWindowMinutes = (ConvertTo-TimeSpanValue -Value (Get-PropertyValue -InputObject $policy -Name 'LockoutObservationWindow') -Unit Minutes)
            FineGrainedPasswordPolicyCount  = $fgppCount
        }
        New-CollectorRecord -Context $Context -Source 'Get-ADDomain; Get-ADDefaultDomainPasswordPolicy; Get-ADFineGrainedPasswordPolicy' -CollectionStatus $status -Domain $domainName -SourceServer $domainServer -Data $data -Detail ($details -join '; ')
        Add-RawJsonEvidence -Context $Context -RelativePath ('Get-ADDomain\' + $domainName + '.json') -InputObject ([ordered]@{ Domain = $domain; DomainHead = $head; DefaultPasswordPolicy = $policy; FineGrainedPasswordPolicies = $fgpp }) -Source ('Get-ADDomain; Get-ADObject (msDS-Behavior-Version); Get-ADDefaultDomainPasswordPolicy; Get-ADFineGrainedPasswordPolicy -Server ' + $domainServer) -Module 'ForestDomain'
    }
}

function ConvertTo-TimeSpanValue {
    <# .SYNOPSIS Returns a TimeSpan in days or minutes, rounded, or '' when not a TimeSpan. #>
    [CmdletBinding()]
    param([AllowNull()] $Value, [ValidateSet('Days', 'Minutes')] [string]$Unit = 'Days')
    if ($Value -isnot [timespan]) { return '' }
    if ($Unit -eq 'Days') { return [Math]::Round($Value.TotalDays, 2) }
    [Math]::Round($Value.TotalMinutes, 2)
}

function Get-DomainInventoryViaLdap {
    <# .SYNOPSIS LDAP fallback for one domain row (partial data). #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [hashtable]$Context,
        [Parameter(Mandatory = $true)] [string]$DomainName,
        [string]$FailureStatus = 'Failed',
        [string]$FailureDetail = ''
    )
    $domainDN = ConvertTo-DomainDN -DomainName $DomainName
    $domainServer = Get-DomainQueryServer -Context $Context -Domain $DomainName
    try {
        $head = @(Invoke-LdapSearch -Server $domainServer -SearchBase $domainDN -Scope Base -Properties @('msDS-Behavior-Version', 'objectSid', 'distinguishedName') -TimeoutSeconds ([int](Get-OptionValue -Context $Context -Name 'TimeoutSeconds' -Default 60)))
        $netbios = ''
        $crossRef = @()
        try {
            $crossRef = @(Get-ADObject -SearchBase ('CN=Partitions,' + $Context.Environment.ConfigurationNC) -LDAPFilter ('(&(objectClass=crossRef)(nCName=' + $domainDN + '))') -Properties 'nETBIOSName' -Server $Context.Environment.DiscoveryServer -ErrorAction Stop)
            if ($crossRef.Count -gt 0) { $netbios = [string](Get-PropertyValue -InputObject $crossRef[0] -Name 'nETBIOSName') }
        }
        catch { }
        $behavior = $null
        $sid = ''
        if ($head.Count -gt 0) {
            $behavior = $head[0].'msDS-Behavior-Version'
            $sid = ConvertTo-SidString -Bytes $head[0].objectSid
        }
        New-CollectorRecord -Context $Context -Source 'LDAP (fallback)' -CollectionStatus 'Partial' -Domain $DomainName -SourceServer $domainServer -Data ([ordered]@{
                DNSRoot               = $DomainName
                NetBIOSName           = $netbios
                DistinguishedName     = $domainDN
                DomainBehaviorVersion = $behavior
                DomainFunctionalLevel = (ConvertTo-FunctionalLevelName -BehaviorVersion $behavior)
                DomainSID             = $sid
                DomainControllerCount = @(Get-InScopeDomainControllers -Context $Context -Domain $DomainName).Count
            }) -Detail ('Get-ADDomain failed (' + $FailureDetail + '); partial data read through LDAP')
        Add-RawJsonEvidence -Context $Context -RelativePath ('Get-ADDomain\' + $DomainName + '-ldap.json') -InputObject ([ordered]@{ DomainHead = $head; CrossRef = $crossRef }) -Source ('LDAP (fallback) -Server ' + $domainServer) -Module 'ForestDomain'
    }
    catch {
        New-CollectorRecord -Context $Context -Source 'Get-ADDomain; LDAP (fallback)' -CollectionStatus $FailureStatus -Domain $DomainName -SourceServer $domainServer -Data ([ordered]@{ DNSRoot = $DomainName }) -Detail ($FailureDetail + '; LDAP fallback: ' + (Get-ErrorSummary -ErrorRecord $_))
    }
}

function Get-SuffixInventory {
    <# .SYNOPSIS Builds 04-UPN-SPN-Suffixes.csv: default domain suffixes, alternate UPN suffixes and SPN suffixes. #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] [hashtable]$Context)

    $forest = $Context.Environment.ForestObject
    $server = $Context.Environment.DiscoveryServer
    foreach ($domain in @($forest.Domains)) {
        New-CollectorRecord -Context $Context -Source 'Get-ADForest.Domains' -Domain ([string]$domain).ToLowerInvariant() -SourceServer $server -Data ([ordered]@{ SuffixType = 'DefaultDomainUPN'; Suffix = [string]$domain })
    }
    foreach ($suffix in @($forest.UPNSuffixes)) {
        New-CollectorRecord -Context $Context -Source 'Get-ADForest.UPNSuffixes' -SourceServer $server -Data ([ordered]@{ SuffixType = 'AlternateUPN'; Suffix = [string]$suffix })
    }
    foreach ($suffix in @($forest.SPNSuffixes)) {
        New-CollectorRecord -Context $Context -Source 'Get-ADForest.SPNSuffixes' -SourceServer $server -Data ([ordered]@{ SuffixType = 'SPN'; Suffix = [string]$suffix })
    }
}

function Get-RecycleBinState {
    <#
    .SYNOPSIS
        Builds 14-Recycle-Bin.csv from Get-ADOptionalFeature: one row per optional feature
        (Recycle Bin and, where present, Privileged Access Management). A feature is enabled
        when EnabledScopes is not empty. Nothing is ever enabled.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] [hashtable]$Context)

    $server = $Context.Environment.DiscoveryServer
    $features = @(Get-ADOptionalFeature -Filter '*' -Server $server -ErrorAction Stop)
    Add-RawJsonEvidence -Context $Context -RelativePath 'Get-ADOptionalFeature.json' -InputObject @($features) -Source ('Get-ADOptionalFeature -Filter * -Server ' + $server) -Module 'ForestDomain'
    $recycle = @($features | Where-Object { [string]$_.Name -eq 'Recycle Bin Feature' })
    foreach ($feature in $features) {
        $scopes = @($feature.EnabledScopes)
        New-CollectorRecord -Context $Context -Source 'Get-ADOptionalFeature' -Domain $Context.Environment.ForestRootDomain -SourceServer $server -Data ([ordered]@{
                FeatureName        = [string]$feature.Name
                FeatureGUID        = [string]$feature.FeatureGUID
                Enabled            = ($scopes.Count -gt 0)
                EnabledScopes      = $scopes
                FeatureScope       = @($feature.FeatureScope | ForEach-Object { [string]$_ })
                RequiredForestMode = [string]$feature.RequiredForestMode
                IsDisableable      = $feature.IsDisableable
            })
    }
    if ($recycle.Count -eq 0) {
        New-CollectorRecord -Context $Context -Source 'Get-ADOptionalFeature' -CollectionStatus 'NoData' -Domain $Context.Environment.ForestRootDomain -SourceServer $server -Data ([ordered]@{ FeatureName = 'Recycle Bin Feature'; Enabled = $false }) -Detail 'The Recycle Bin optional feature object was not found'
    }
}

function Get-TombstoneConfiguration {
    <#
    .SYNOPSIS
        Builds 15-Tombstone-Configuration.csv from CN=Directory Service. Configured values
        and calculated effective values are kept in separate columns: when
        tombstoneLifetime is not set the effective value is 60 days; when
        msDS-deletedObjectLifetime is not set it equals the tombstone lifetime.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] [hashtable]$Context)

    $server = $Context.Environment.DiscoveryServer
    $dn = 'CN=Directory Service,CN=Windows NT,CN=Services,' + $Context.Environment.ConfigurationNC
    $object = Get-ADObject -Identity $dn -Properties 'tombstoneLifetime', 'msDS-deletedObjectLifetime' -Server $server -ErrorAction Stop
    Add-RawJsonEvidence -Context $Context -RelativePath 'Get-ADObject-DirectoryService.json' -InputObject $object -Source ('Get-ADObject ' + $dn + ' -Properties tombstoneLifetime, msDS-deletedObjectLifetime -Server ' + $server) -Module 'ForestDomain'
    $tsl = Get-PropertyValue -InputObject $object -Name 'tombstoneLifetime'
    $dol = Get-PropertyValue -InputObject $object -Name 'msDS-deletedObjectLifetime'

    $tslExplicit = ($null -ne $tsl -and [string]$tsl -ne '')
    $dolExplicit = ($null -ne $dol -and [string]$dol -ne '')
    $effectiveTsl = 60
    if ($tslExplicit) { $effectiveTsl = [int]$tsl }
    $effectiveDol = $effectiveTsl
    if ($dolExplicit) { $effectiveDol = [int]$dol }
    $Context.Environment.TombstoneLifetimeDays = $effectiveTsl

    $notes = @()
    if (-not $tslExplicit) { $notes += 'tombstoneLifetime not set: effective value is 60 days (forests created on Windows Server 2003 SP1 or later normally have 180 set explicitly)' }
    if (-not $dolExplicit) { $notes += 'msDS-deletedObjectLifetime not set: effective value equals the tombstone lifetime' }

    New-CollectorRecord -Context $Context -Source 'Get-ADObject (CN=Directory Service)' -Domain $Context.Environment.ForestRootDomain -SourceServer $server -Data ([ordered]@{
            ObjectDN                           = $dn
            TombstoneLifetimeConfigured        = $tsl
            TombstoneLifetimeExplicit          = $tslExplicit
            DeletedObjectLifetimeConfigured    = $dol
            DeletedObjectLifetimeExplicit      = $dolExplicit
            EffectiveTombstoneLifetimeDays     = $effectiveTsl
            EffectiveDeletedObjectLifetimeDays = $effectiveDol
            EffectiveValueNote                 = ($notes -join '; ')
        })
}

Export-ModuleMember -Function ConvertTo-FunctionalLevelName, ConvertTo-SchemaVersionName, Get-ForestInventory, Get-DomainInventory,
ConvertTo-TimeSpanValue, Get-DomainInventoryViaLdap, Get-SuffixInventory, Get-RecycleBinState, Get-TombstoneConfiguration
