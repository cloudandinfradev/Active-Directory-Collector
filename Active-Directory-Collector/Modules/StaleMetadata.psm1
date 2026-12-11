#Requires -Version 5.1
<#
    StaleMetadata.psm1 - stale Domain Controller metadata and orphaned DC detection.

    Compares what Active Directory says exists with what is live:
      * DC computer accounts (Get-ADComputer: primaryGroupID 516/521 or SERVER_TRUST_ACCOUNT,
        plus every computer in OU=Domain Controllers) with PasswordLastSet,
        lastLogonTimestamp and serverReferenceBL;
      * server and NTDS Settings (nTDSDSA) objects under CN=Sites (Get-ADObject);
      * the discovered DC inventory (Get-ADDomainController);
      * DNS resolution (Resolve-DnsName) and TCP 389 / 135 reachability;
      * the last successful replication with each DC (the Replication section's repadmin
        /showrepl * /csv and Get-ADReplicationPartnerMetadata data, or the cmdlet directly
        when that section produced nothing) against the tombstone lifetime;
      * FSMO roles held by DCs that are missing, orphaned or unreachable;
      * DC locator DNS records (_msdcs DSA GUID CNAMEs, SRV, NS and A records) read with
        Get-DnsServerResourceRecord, compared with the live DC names, addresses and DSA GUIDs;
      * DFSR and FRS SYSVOL member objects whose computer reference is not a live DC.

    Report only. Nothing here deletes, seizes, demotes or changes anything. Every finding
    carries a SuggestedCleanup text (metadata cleanup, DNS record deletion, role transfer)
    for an administrator to review and carry out by hand.
#>

Import-Module (Join-Path -Path $PSScriptRoot -ChildPath 'Core.psm1')

# DCs change their machine account password every 30 days by default; lastLogonTimestamp
# is replicated with up to 14 days of delay. 60 days without either is a strong signal.
$script:StaleAccountDays = 60
$script:DcPrimaryGroupIds = @(516, 521)
$script:ReachabilityPorts = @(389, 135)
$script:LocatorSrvPattern = '^_(ldap|kerberos|kpasswd|gc)\._(tcp|udp)(\.|$)'
$script:GuidPattern = '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'
$script:HealthRank = @{ 'NotApplicable' = 0; 'NotAssessed' = 1; 'Healthy' = 2; 'Observation' = 3; 'Warning' = 4; 'Critical' = 5 }

function ConvertTo-StaleUtcDate {
    <#
    .SYNOPSIS
        Converts a DateTime, an AD large-integer time (FILETIME) or an ISO 8601 string to a UTC
        DateTime. Empty, zero and "never" values return $null.
    #>
    [CmdletBinding()]
    param([AllowNull()] $Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [datetime]) {
        $date = [datetime]$Value
        if ($date.Year -le 1601) { return $null }
        if ($date.Kind -ne [System.DateTimeKind]::Utc) { $date = $date.ToUniversalTime() }
        return $date
    }
    if ($Value -is [datetimeoffset]) { return $Value.UtcDateTime }
    $text = ([string]$Value).Trim()
    if (-not $text) { return $null }
    $fileTime = [long]0
    if ([long]::TryParse($text, [ref]$fileTime)) {
        if ($fileTime -le 0 -or $fileTime -eq [long]::MaxValue) { return $null }
        $fromFileTime = [datetime]::FromFileTimeUtc($fileTime)
        if ($fromFileTime.Year -le 1601) { return $null }
        return $fromFileTime
    }
    $parsed = [datetime]::MinValue
    $styles = [System.Globalization.DateTimeStyles]::AdjustToUniversal -bor [System.Globalization.DateTimeStyles]::AssumeUniversal
    if ([datetime]::TryParse($text, [System.Globalization.CultureInfo]::InvariantCulture, $styles, [ref]$parsed)) { return $parsed }
    $null
}

function Get-StaleAgeDays {
    <# .SYNOPSIS Days (one decimal) between a date and now, or $null when there is no date. #>
    [CmdletBinding()]
    param([AllowNull()] $Value, [datetime]$NowUtc = (Get-Date).ToUniversalTime())
    $date = ConvertTo-StaleUtcDate -Value $Value
    if ($null -eq $date) { return $null }
    [Math]::Round(($NowUtc - $date).TotalDays, 1)
}

function Get-WorseHealth {
    <# .SYNOPSIS Returns the more severe of two HealthStatus values. #>
    [CmdletBinding()]
    param([AllowEmptyString()] [string]$Current, [AllowEmptyString()] [string]$Candidate)
    if (-not $script:HealthRank.ContainsKey($Candidate)) { return $Current }
    if (-not $script:HealthRank.ContainsKey($Current)) { return $Candidate }
    if ($script:HealthRank[$Candidate] -gt $script:HealthRank[$Current]) { return $Candidate }
    $Current
}

function Test-DeletedObjectReference {
    <# .SYNOPSIS True when a DN or name refers to a deleted object (\0ADEL: mangled RDN). #>
    [CmdletBinding()]
    param([AllowNull()] [AllowEmptyString()] [string]$Value)
    if (-not $Value) { return $false }
    (Test-FsmoOwnerOrphaned -Value $Value) -or $Value -match 'ADEL:'
}

function ConvertTo-StaleGuidString {
    <#
    .SYNOPSIS
        Lower-case GUID text from a Guid, a 16-byte array (invocationId and objectGUID read
        through Get-ADObject or LDAP) or a string. Anything else returns its text.
    #>
    [CmdletBinding()]
    param([AllowNull()] $Value)
    if ($null -eq $Value) { return '' }
    $bytes = @($Value)
    if ($Value -isnot [string] -and $Value -isnot [guid] -and $bytes.Count -eq 16) {
        try { return (New-Object -TypeName System.Guid -ArgumentList (, [byte[]]$bytes)).ToString().ToLowerInvariant() } catch { }
    }
    ([string]$Value).ToLowerInvariant()
}

function ConvertTo-StaleHostKey {
    <# .SYNOPSIS Lower-case host name without a trailing dot. #>
    [CmdletBinding()]
    param([AllowNull()] [AllowEmptyString()] [string]$Value)
    if (-not $Value) { return '' }
    $Value.Trim().TrimEnd('.').ToLowerInvariant()
}

function New-StaleCandidate {
    <# .SYNOPSIS One DC identity, filled in from every source that mentions it. #>
    [CmdletBinding()]
    param([AllowEmptyString()] [string]$Name = '', [AllowEmptyString()] [string]$HostName = '', [AllowEmptyString()] [string]$Domain = '')
    [pscustomobject]@{
        Name                   = $Name.ToUpperInvariant()
        HostName               = (ConvertTo-StaleHostKey -Value $HostName)
        Domain                 = $Domain.ToLowerInvariant()
        Site                   = ''
        InDcInventory          = $false
        IsReadOnly             = $null
        ComputerAccountPresent = $false
        ComputerObjectDN       = ''
        ComputerPrimaryGroupId = $null
        ComputerEnabled        = $null
        PasswordLastSet        = $null
        LastLogonTimestamp     = $null
        ServerObjectPresent    = $false
        ServerObjectDN         = ''
        NtdsSettingsPresent    = $false
        NtdsSettingsDN         = ''
        DsaGuid                = ''
        InvocationId           = ''
        DeletedReference       = $false
        ResolvesInDns          = $null
        Ldap389Reachable       = $null
        Rpc135Reachable        = $null
        ReachabilityDetail     = ''
        ReplicationSeen        = $false
        LastReplicationSuccess = $null
        FsmoRoles              = @()
        Sources                = @()
    }
}

function Find-StaleCandidate {
    <#
    .SYNOPSIS
        Returns the candidate for a host name or short name, creating it when no source has
        named it yet. Names match when the host names and domains do not contradict.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [System.Collections.ArrayList]$List,
        [AllowEmptyString()] [string]$HostName = '',
        [AllowEmptyString()] [string]$Name = '',
        [AllowEmptyString()] [string]$Domain = ''
    )
    $hostKey = ConvertTo-StaleHostKey -Value $HostName
    $short = $Name.ToUpperInvariant()
    if (-not $short -and $hostKey) { $short = Get-ShortHostName -HostName $hostKey }
    $domainKey = $Domain.ToLowerInvariant()
    if (-not $domainKey -and $hostKey.Contains('.')) { $domainKey = $hostKey.Substring($hostKey.IndexOf('.') + 1) }

    if ($hostKey) {
        foreach ($candidate in $List) { if ($candidate.HostName -eq $hostKey) { return $candidate } }
    }
    foreach ($candidate in $List) {
        if ($candidate.Name -ne $short) { continue }
        if ($hostKey -and $candidate.HostName -and $candidate.HostName -ne $hostKey) { continue }
        if ($domainKey -and $candidate.Domain -and $candidate.Domain -ne $domainKey) { continue }
        if ($hostKey -and -not $candidate.HostName) { $candidate.HostName = $hostKey }
        if ($domainKey -and -not $candidate.Domain) { $candidate.Domain = $domainKey }
        return $candidate
    }
    $new = New-StaleCandidate -Name $short -HostName $hostKey -Domain $domainKey
    [void]$List.Add($new)
    $new
}

function Get-StaleDcAssessment {
    <#
    .SYNOPSIS
        Decides the finding, health and suggested cleanup for one DC identity from the
        evidence gathered about it. Pure function: no directory or network access.
    .PARAMETER SitesKnown
        False when the Sites container could not be read, so NTDS Settings presence is unknown.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] $Candidate,
        [AllowNull()] $TombstoneLifetimeDays,
        [int]$StaleDays = $script:StaleAccountDays,
        [datetime]$NowUtc = (Get-Date).ToUniversalTime(),
        [bool]$SitesKnown = $true
    )
    $c = $Candidate
    $display = $c.HostName
    if (-not $display) { $display = $c.Name }
    $pwdDays = Get-StaleAgeDays -Value $c.PasswordLastSet -NowUtc $NowUtc
    $logonDays = Get-StaleAgeDays -Value $c.LastLogonTimestamp -NowUtc $NowUtc
    $replDays = Get-StaleAgeDays -Value $c.LastReplicationSuccess -NowUtc $NowUtc

    $accountStale = ($null -ne $pwdDays -or $null -ne $logonDays) -and
        ($null -eq $pwdDays -or $pwdDays -ge $StaleDays) -and ($null -eq $logonDays -or $logonDays -ge $StaleDays)
    $unreachable = ($c.ResolvesInDns -eq $false) -or ($c.Ldap389Reachable -eq $false -and $c.Rpc135Reachable -eq $false)
    $answers = ($c.Ldap389Reachable -eq $true -or $c.Rpc135Reachable -eq $true)
    $tslExceeded = ($null -ne $replDays -and $null -ne $TombstoneLifetimeDays -and [string]$TombstoneLifetimeDays -ne '' -and $replDays -ge [double]$TombstoneLifetimeDays)
    $replOld = ($null -ne $replDays -and $replDays -ge $StaleDays)
    $dcAccount = ($null -ne $c.ComputerPrimaryGroupId -and $script:DcPrimaryGroupIds -contains [int]$c.ComputerPrimaryGroupId)

    $metadataCleanup = 'Confirm ' + $display + ' is permanently offline and will not return, then remove its metadata from a healthy DC: delete its computer object in Active Directory Users and Computers or its server object in Active Directory Sites and Services (Windows Server 2008 and later run metadata cleanup for you), or use ntdsutil "metadata cleanup".'
    $dnsCleanup = 'Afterwards delete the DNS records still naming it (rows with CheckType DnsRecord in this file) in DNS Manager.'

    $finding = 'Healthy'
    $health = 'Healthy'
    $details = @()
    $steps = @()

    if (-not $c.InDcInventory) {
        if ($c.NtdsSettingsPresent) {
            $finding = 'OrphanedNtdsSettings'
            $health = 'Warning'
            $details += 'NTDS Settings object exists under CN=Sites, but Get-ADDomainController did not return this DC'
            if ($unreachable) { $details += 'the host does not resolve or does not answer on TCP 389 or 135' }
            elseif ($answers) { $details += 'the host still answers on TCP 389 or 135: confirm what it is before any cleanup' }
            $steps += $metadataCleanup
            $steps += $dnsCleanup
        }
        elseif ($c.ServerObjectPresent) {
            $finding = 'EmptyServerObject'
            $health = 'Observation'
            $details += 'Server object under CN=Sites has no NTDS Settings child (typically left after a demotion or metadata cleanup)'
            if ($c.Ldap389Reachable -eq $false -and $c.Rpc135Reachable -eq $true) { $details += 'the host still runs (answers on TCP 135) but no longer answers LDAP on 389, consistent with a demoted server' }
            $steps += ('Confirm no DC uses the server object of ' + $display + ', then delete it in Active Directory Sites and Services.')
        }
        elseif ($c.ComputerAccountPresent -and $dcAccount) {
            $finding = 'DcAccountWithoutNtdsSettings'
            $health = 'Warning'
            $details += 'Computer account is a DC account (primaryGroupID ' + $c.ComputerPrimaryGroupId + ') but is not a discovered DC and has no NTDS Settings object (failed promotion or forced demotion)'
            if (-not $SitesKnown) { $details += 'the Sites container could not be read, so the NTDS Settings check is incomplete' }
            $steps += ('Confirm ' + $display + ' is no longer a DC. If the server is gone, delete the computer account. If it still runs as a member server, have its account moved out of the Domain Controllers OU with primary group Domain Computers.')
            $steps += $dnsCleanup
        }
        elseif ($c.ComputerAccountPresent) {
            $finding = 'NonDcAccountInDcOu'
            $health = 'Observation'
            $details += 'Computer account in OU=Domain Controllers is not a DC account (primaryGroupID ' + $c.ComputerPrimaryGroupId + ')'
            $steps += ('Move ' + $display + ' to the right OU, or delete the account if the computer no longer exists.')
        }
        elseif ($c.ReplicationSeen) {
            $finding = 'UnknownReplicationPartner'
            $health = 'Warning'
            $details += 'Replication data names this DC as a partner, but it is not a discovered DC and has no computer account or Sites objects'
            $steps += 'Check repadmin /showrepl for this partner. Once the DC is confirmed gone and its metadata cleaned up, the KCC removes the connection objects that point to it.'
        }
        else {
            $finding = 'NotAssessed'
            $health = 'NotAssessed'
            $details += 'Named by one source only; not enough evidence to assess'
        }
        if ($c.DeletedReference) { $details += 'refers to a deleted object (\0ADEL)' }
    }
    else {
        if ($SitesKnown -and -not $c.NtdsSettingsPresent) {
            $finding = 'DcWithoutNtdsSettings'
            $health = 'Warning'
            $details += 'Discovered DC has no NTDS Settings object under CN=Sites as read from the discovery server (replication of the Configuration partition or a demotion in progress)'
            $steps += 'Check Configuration partition replication (repadmin /showrepl) and whether the DC is being demoted or restored before changing anything.'
        }
        if ($tslExceeded) {
            $finding = 'TombstoneLifetimeExceeded'
            $health = 'Critical'
            $details += ('Last successful replication ' + $replDays + ' days ago, at or beyond the tombstone lifetime of ' + $TombstoneLifetimeDays + ' days')
            $steps += ('Do not let ' + $display + ' replicate again: keep it disconnected, remove it with a forced demotion (Uninstall-ADDSDomainController -ForceRemoval) or rebuild it, then run metadata cleanup and check the other DCs for lingering objects with repadmin in advisory mode.')
            $steps += $dnsCleanup
        }
        elseif ($unreachable -and ($accountStale -or $replOld)) {
            $finding = 'LikelyOrphanedDc'
            $health = 'Warning'
            $details += 'DC does not resolve or does not answer on TCP 389 or 135, and has not updated its account or replicated for ' + $StaleDays + ' days or more'
            $steps += $metadataCleanup
            $steps += $dnsCleanup
        }
        elseif ($unreachable) {
            $finding = 'Unreachable'
            $health = 'Warning'
            $details += 'DC does not resolve or does not answer on TCP 389 or 135 from this host'
            $steps += ('Check the host and the network path first. Only if ' + $display + ' is permanently lost, run metadata cleanup.')
        }
        elseif ($accountStale) {
            $finding = 'StaleComputerAccount'
            $health = 'Warning'
            $details += ('Machine account password last set ' + $pwdDays + ' days ago and last logon ' + $logonDays + ' days ago (DCs change their password every 30 days by default)')
            $steps += 'Check the secure channel and replication of this DC (dcdiag, repadmin /showrepl). If it is no longer in service, demote it, or run metadata cleanup if it cannot be demoted.'
        }
        if ($c.DeletedReference) { $details += 'refers to a deleted object (\0ADEL)'; $health = Get-WorseHealth -Current $health -Candidate 'Warning' }
    }

    $roles = @($c.FsmoRoles | Where-Object { $_ })
    if ($roles.Count -gt 0 -and $health -in @('Warning', 'Critical')) {
        $health = 'Critical'
        $details += ('holds FSMO roles: ' + ($roles -join ', '))
        $steps = @('It holds ' + ($roles -join ', ') + ': transfer the roles to a healthy DC while it still answers, or seize them only once it is confirmed permanently offline (Move-ADDirectoryServerOperationMasterRole -Force, or ntdsutil "roles").') + $steps
    }

    [pscustomobject]@{
        Finding                  = $finding
        HealthStatus             = $health
        Detail                   = ($details -join '; ')
        SuggestedCleanup         = ($steps -join ' ')
        DaysSincePasswordSet     = $pwdDays
        DaysSinceLastLogon       = $logonDays
        DaysSinceLastReplication = $replDays
    }
}

function Get-StaleDnsRecordAssessment {
    <#
    .SYNOPSIS
        Decides whether one DC locator DNS record is stale. Returns $null when the record
        matches a live DC (or is not a DC locator record), else Finding, HealthStatus and
        Detail. Pure function.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [string]$RecordType,
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [string]$RecordName,
        [AllowEmptyString()] [string]$RecordFqdn = '',
        [AllowEmptyString()] [string]$Data = '',
        [AllowEmptyCollection()] [string[]]$LiveHosts = @(),
        [AllowEmptyCollection()] [string[]]$LiveAddresses = @(),
        [AllowEmptyCollection()] [string[]]$LiveGuids = @(),
        [AllowEmptyCollection()] [string[]]$SuspectHosts = @(),
        [AllowEmptyCollection()] [string[]]$DeadHosts = @()
    )
    $target = ConvertTo-StaleHostKey -Value $Data
    $name = $RecordName.ToLowerInvariant()
    $fqdn = ConvertTo-StaleHostKey -Value $RecordFqdn
    switch ($RecordType.ToUpperInvariant()) {
        'SRV' {
            if ($name -notmatch $script:LocatorSrvPattern) { return $null }
            if ($SuspectHosts -contains $target) { return [pscustomobject]@{ Finding = 'StaleSrvRecord'; HealthStatus = 'Warning'; Detail = ('DC locator SRV record points to ' + $target + ', flagged as stale or orphaned in this file') } }
            if ($LiveHosts -contains $target) { return $null }
            return [pscustomobject]@{ Finding = 'StaleSrvRecord'; HealthStatus = 'Warning'; Detail = ('DC locator SRV record points to ' + $target + ', which is not a discovered DC') }
        }
        'CNAME' {
            $guid = ($name -split '\.')[0]
            if ($guid -notmatch $script:GuidPattern) { return $null }
            if (@($LiveGuids).Count -eq 0) { return [pscustomobject]@{ Finding = 'DsaCnameNotAssessed'; HealthStatus = 'NotAssessed'; Detail = 'No DSA GUID of a live DC is known, so the CNAME cannot be compared' } }
            if ($LiveGuids -notcontains $guid) {
                return [pscustomobject]@{ Finding = 'StaleDsaCname'; HealthStatus = 'Warning'; Detail = ('DSA GUID ' + $guid + ' does not match the NTDS Settings objectGUID of any discovered DC (alias for ' + $target + ')') }
            }
            if ($SuspectHosts -contains $target) {
                return [pscustomobject]@{ Finding = 'DsaCnameOfStaleDc'; HealthStatus = 'Warning'; Detail = ('DSA CNAME of ' + $target + ', flagged as stale or orphaned in this file') }
            }
            if ($LiveHosts.Count -gt 0 -and $LiveHosts -notcontains $target) {
                return [pscustomobject]@{ Finding = 'DsaCnameTargetMismatch'; HealthStatus = 'Warning'; Detail = ('DSA GUID ' + $guid + ' belongs to a live DC, but the alias points to ' + $target) }
            }
            return $null
        }
        'NS' {
            if ($SuspectHosts -contains $target) { return [pscustomobject]@{ Finding = 'StaleNsRecord'; HealthStatus = 'Warning'; Detail = ('NS record names ' + $target + ', flagged as stale or orphaned in this file') } }
            if ($LiveHosts -contains $target) { return $null }
            return [pscustomobject]@{ Finding = 'NonDcNsRecord'; HealthStatus = 'Observation'; Detail = ('NS record names ' + $target + ', which is not a discovered DC: confirm it is a DNS server still in use') }
        }
        { $_ -eq 'A' -or $_ -eq 'AAAA' } {
            # A flagged DC that still answers (a demoted server that runs on) keeps a valid host record.
            if ($fqdn -and $SuspectHosts -contains $fqdn -and $DeadHosts -contains $fqdn) { return [pscustomobject]@{ Finding = 'StaleHostRecord'; HealthStatus = 'Warning'; Detail = ('Host record for ' + $fqdn + ', flagged as stale or orphaned in this file and not answering') } }
            if ($fqdn -and $SuspectHosts -contains $fqdn) { return $null }
            if ($LiveAddresses -contains $target) { return $null }
            $label = ($name -split '\.')[0]
            if ($name -eq '@') { return [pscustomobject]@{ Finding = 'NonDcAddressAtZoneApex'; HealthStatus = 'Observation'; Detail = ('Same-as-parent address ' + $target + ' is not an address of a discovered DC (stale DC registration, or a deliberate record)') } }
            if (@('gc', 'domaindnszones', 'forestdnszones') -contains $label) { return [pscustomobject]@{ Finding = 'StaleLocatorAddressRecord'; HealthStatus = 'Warning'; Detail = ('Locator address record ' + $RecordName + ' points to ' + $target + ', which is not an address of a discovered DC') } }
            return $null
        }
    }
    $null
}

function ConvertFrom-StaleDnsRecord {
    <# .SYNOPSIS Flattens a Get-DnsServerResourceRecord object to Name, Type, Data, Timestamp, TimeToLive. #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] $Record)
    $type = ([string](Get-PropertyValue -InputObject $Record -Name 'RecordType')).ToUpperInvariant()
    $recordData = Get-PropertyValue -InputObject $Record -Name 'RecordData'
    $value = ''
    switch ($type) {
        'SRV' { $value = [string](Get-PropertyValue -InputObject $recordData -Name 'DomainName') }
        'NS' { $value = [string](Get-PropertyValue -InputObject $recordData -Name 'NameServer') }
        'CNAME' { $value = [string](Get-PropertyValue -InputObject $recordData -Name 'HostNameAlias') }
        'A' { $value = [string](Get-PropertyValue -InputObject $recordData -Name 'IPv4Address') }
        'AAAA' { $value = [string](Get-PropertyValue -InputObject $recordData -Name 'IPv6Address') }
    }
    $timestamp = Get-PropertyValue -InputObject $Record -Name 'Timestamp'
    [pscustomobject]@{
        Name       = [string](Get-PropertyValue -InputObject $Record -Name 'HostName')
        Type       = $type
        Data       = (ConvertTo-StaleHostKey -Value $value)
        Timestamp  = (ConvertTo-IsoUtcString -Value $timestamp)
        IsStatic   = ($null -eq $timestamp -or [string]$timestamp -eq '')
        TimeToLive = [string](Get-PropertyValue -InputObject $Record -Name 'TimeToLive')
    }
}

function Get-StaleDcComputerAccounts {
    <# .SYNOPSIS DC computer accounts of one domain, plus every computer in OU=Domain Controllers. #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [string]$Domain,
        [Parameter(Mandatory = $true)] [string]$Server
    )
    $domainDN = ConvertTo-DomainDN -DomainName $Domain
    $properties = @('dNSHostName', 'PasswordLastSet', 'LastLogonDate', 'lastLogonTimestamp', 'primaryGroupID', 'serverReferenceBL', 'userAccountControl', 'Enabled', 'OperatingSystem', 'whenCreated', 'whenChanged')
    $dcFilter = '(|(primaryGroupID=516)(primaryGroupID=521)(userAccountControl:1.2.840.113556.1.4.803:=8192))'
    $byDn = [ordered]@{}
    foreach ($computer in @(Get-ADComputer -LDAPFilter $dcFilter -SearchBase $domainDN -Server $Server -Properties $properties -ErrorAction Stop)) {
        $byDn[[string]$computer.DistinguishedName] = $computer
    }
    $ouNote = ''
    try {
        foreach ($computer in @(Get-ADComputer -LDAPFilter '(objectClass=computer)' -SearchBase ('OU=Domain Controllers,' + $domainDN) -SearchScope OneLevel -Server $Server -Properties $properties -ErrorAction Stop)) {
            $dn = [string]$computer.DistinguishedName
            if (-not $byDn.Contains($dn)) { $byDn[$dn] = $computer }
        }
    }
    catch {
        if (Test-NotFoundError -ErrorRecord $_) { $ouNote = 'OU=Domain Controllers not found' }
        else { $ouNote = 'OU=Domain Controllers: ' + (Get-ErrorSummary -ErrorRecord $_) }
    }
    [pscustomobject]@{ Computers = @($byDn.Values); Note = $ouNote }
}

function Get-StaleDcComputerAccountsViaLdap {
    <#
    .SYNOPSIS
        LDAP fallback for Get-StaleDcComputerAccounts when AD Web Services cannot be used:
        the same DC computer accounts read with a read-only LDAP search, shaped like the
        Get-ADComputer output the stale DC check uses.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [string]$Domain,
        [Parameter(Mandatory = $true)] [string]$Server,
        [int]$TimeoutSeconds = 60
    )
    $domainDN = ConvertTo-DomainDN -DomainName $Domain
    $properties = @('name', 'distinguishedName', 'dNSHostName', 'pwdLastSet', 'lastLogonTimestamp', 'primaryGroupID', 'serverReferenceBL', 'userAccountControl', 'operatingSystem', 'whenCreated', 'whenChanged')
    $dcFilter = '(&(objectCategory=computer)(|(primaryGroupID=516)(primaryGroupID=521)(userAccountControl:1.2.840.113556.1.4.803:=8192)))'
    $byDn = [ordered]@{}
    $found = @(Invoke-LdapSearch -Server $Server -SearchBase $domainDN -LdapFilter $dcFilter -Properties $properties -TimeoutSeconds $TimeoutSeconds)
    $ouNote = ''
    try { $found += @(Invoke-LdapSearch -Server $Server -SearchBase ('OU=Domain Controllers,' + $domainDN) -LdapFilter '(objectClass=computer)' -Scope OneLevel -Properties $properties -TimeoutSeconds $TimeoutSeconds) }
    catch { $ouNote = 'OU=Domain Controllers: ' + (Get-ErrorSummary -ErrorRecord $_) }
    foreach ($entry in $found) {
        $dn = [string]$entry.distinguishedName
        if (-not $dn -or $byDn.Contains($dn)) { continue }
        $uac = $null
        if ($null -ne $entry.userAccountControl -and [string]$entry.userAccountControl -ne '') { $uac = [long]$entry.userAccountControl }
        $enabled = $null
        if ($null -ne $uac) { $enabled = (($uac -band 2) -eq 0) }
        $byDn[$dn] = [pscustomobject]@{
            Name               = [string]$entry.name
            DistinguishedName  = $dn
            dNSHostName        = [string]$entry.dNSHostName
            Enabled            = $enabled
            PasswordLastSet    = (ConvertTo-StaleUtcDate -Value $entry.pwdLastSet)
            LastLogonDate      = $null
            lastLogonTimestamp = $entry.lastLogonTimestamp
            primaryGroupID     = $entry.primaryGroupID
            serverReferenceBL  = @($entry.serverReferenceBL | Where-Object { $_ })
            userAccountControl = $uac
            OperatingSystem    = [string]$entry.operatingSystem
            whenCreated        = $entry.whenCreated
            whenChanged        = $entry.whenChanged
        }
    }
    [pscustomobject]@{ Computers = @($byDn.Values); Note = $ouNote }
}

function Get-StaleSitesObjects {
    <# .SYNOPSIS Server and NTDS Settings (nTDSDSA) objects under CN=Sites, with their identifiers. #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] [hashtable]$Context)
    $sitesDN = 'CN=Sites,' + $Context.Environment.ConfigurationNC
    $server = $Context.Environment.DiscoveryServer
    $servers = @(Get-ADObject -SearchBase $sitesDN -LDAPFilter '(objectClass=server)' -Properties 'dNSHostName', 'serverReference', 'whenCreated' -Server $server -ErrorAction Stop)
    $ntds = @(Get-ADObject -SearchBase $sitesDN -LDAPFilter '(objectClass=nTDSDSA)' -Properties 'objectGUID', 'invocationId', 'options', 'msDS-HasDomainNCs', 'whenCreated' -Server $server -ErrorAction Stop)
    [pscustomobject]@{ SitesDN = $sitesDN; Server = $server; Servers = $servers; NtdsSettings = $ntds }
}

function Get-StaleReplicationEvidence {
    <#
    .SYNOPSIS
        Latest successful replication per DC short name, as source or destination. Reuses the
        Replication section's rows (repadmin /showrepl * /csv cross-checked with
        Get-ADReplicationPartnerMetadata); when that section produced no usable rows, reads
        Get-ADReplicationPartnerMetadata for each live DC directly.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [hashtable]$Context,
        [AllowEmptyCollection()] [object[]]$LiveDcs = @()
    )
    $entries = @()
    $source = ''
    $rows = @($Context.Data['Replication'] | Where-Object { $null -ne $_ -and [string](Get-PropertyValue -InputObject $_ -Name 'CollectionStatus') -eq 'Success' -and [string](Get-PropertyValue -InputObject $_ -Name 'SourceDC') })
    if ($rows.Count -gt 0) {
        $source = 'Replication section (repadmin /showrepl * /csv; Get-ADReplicationPartnerMetadata)'
        foreach ($row in $rows) {
            $success = ConvertTo-StaleUtcDate -Value (Get-PropertyValue -InputObject $row -Name 'LastSuccessUtc')
            $entries += [pscustomobject]@{ Name = ([string](Get-PropertyValue -InputObject $row -Name 'SourceDC')).ToUpperInvariant(); Role = 'Source'; PartnerDN = ''; NamingContext = [string](Get-PropertyValue -InputObject $row -Name 'NamingContext'); LastSuccess = $success }
            $entries += [pscustomobject]@{ Name = ([string](Get-PropertyValue -InputObject $row -Name 'DestinationDC')).ToUpperInvariant(); Role = 'Destination'; PartnerDN = ''; NamingContext = [string](Get-PropertyValue -InputObject $row -Name 'NamingContext'); LastSuccess = $success }
        }
    }
    else {
        $source = 'Get-ADReplicationPartnerMetadata (direct)'
        $usedRpc = $false
        $partnerCmdletAvailable = Test-CollectorCommand -Context $Context -Name 'Get-ADReplicationPartnerMetadata'
        foreach ($dc in @($LiveDcs)) {
            $metadata = $null
            $adError = $null
            if ($partnerCmdletAvailable -and (Get-PropertyValue -InputObject $dc -Name 'AdwsReachable') -ne $false) {
                try { $metadata = @(Get-ADReplicationPartnerMetadata -Target $dc.HostName -PartnerType Inbound -Partition '*' -ErrorAction Stop) }
                catch { $adError = $_ }
            }
            if ($null -eq $metadata) {
                try {
                    $metadata = @(Get-ReplicationNeighborsViaRpc -HostName $dc.HostName)
                    $usedRpc = $true
                }
                catch {
                    $errorRecord = $_
                    if ($null -ne $adError) { $errorRecord = $adError }
                    $detail = 'RPC: ' + (Get-ErrorSummary -ErrorRecord $_)
                    if ($null -ne $adError) { $detail = 'AD Web Services: ' + (Get-ErrorSummary -ErrorRecord $adError) + '; ' + $detail }
                    else { $detail = 'AD Web Services: TCP 9389 not reachable (pre-flight); ' + $detail }
                    Add-CollectionIssue -Context $Context -Module 'StaleMetadata' -Target $dc.HostName -Operation 'Get-ADReplicationPartnerMetadata; GetAllReplicationNeighbors (RPC)' -Severity Warning -CollectionStatus (Get-ErrorCollectionStatus -ErrorRecord $errorRecord) -Message ('Replication partner metadata could not be read from ' + $dc.HostName + ' for the stale DC check (' + $detail + ')')
                    continue
                }
            }
            foreach ($m in $metadata) {
                $partnerDN = [string](Get-PropertyValue -InputObject $m -Name 'Partner')
                $partnerName = ''
                if ($partnerDN) { $partnerName = (Get-RdnValue -DistinguishedName $partnerDN -Index 1).ToUpperInvariant() }
                else { $partnerName = Get-ShortHostName -HostName ([string](Get-PropertyValue -InputObject $m -Name 'PartnerHostName')) }
                $success = ConvertTo-StaleUtcDate -Value (Get-PropertyValue -InputObject $m -Name 'LastReplicationSuccess')
                $entries += [pscustomobject]@{ Name = $partnerName; Role = 'Source'; PartnerDN = $partnerDN; NamingContext = [string](Get-PropertyValue -InputObject $m -Name 'Partition'); LastSuccess = $success }
                $entries += [pscustomobject]@{ Name = (Get-ShortHostName -HostName $dc.HostName); Role = 'Destination'; PartnerDN = ''; NamingContext = [string](Get-PropertyValue -InputObject $m -Name 'Partition'); LastSuccess = $success }
            }
        }
        if ($usedRpc) { $source = $source + '; DomainController.GetAllReplicationNeighbors (RPC) where AD Web Services was unreachable' }
    }
    [pscustomobject]@{ Source = $source; Entries = $entries }
}

function Get-StaleFsmoHolders {
    <#
    .SYNOPSIS
        FSMO role holders: the FSMO section's rows when it ran (with its orphaned-owner check),
        else Get-ADForest / Get-ADDomain.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] [hashtable]$Context)
    $environment = $Context.Environment
    $rows = @($Context.Data['FSMORoles'] | Where-Object { $null -ne $_ -and [string](Get-PropertyValue -InputObject $_ -Name 'Role') })
    if ($rows.Count -gt 0) {
        foreach ($row in $rows) {
            [pscustomobject]@{
                Role       = [string](Get-PropertyValue -InputObject $row -Name 'Role')
                Domain     = [string](Get-PropertyValue -InputObject $row -Name 'Domain')
                Holder     = (ConvertTo-StaleHostKey -Value ([string](Get-PropertyValue -InputObject $row -Name 'Holder')))
                OwnerDN    = [string](Get-PropertyValue -InputObject $row -Name 'FsmoRoleOwnerDN')
                IsOrphaned = ([string](Get-PropertyValue -InputObject $row -Name 'IsOrphaned') -eq 'True')
                Source     = 'FSMO section (fSMORoleOwner)'
            }
        }
        return
    }
    $forest = $environment.ForestObject
    if ($null -ne $forest) {
        foreach ($role in @('SchemaMaster', 'DomainNamingMaster')) {
            [pscustomobject]@{ Role = $role; Domain = [string]$environment.ForestRootDomain; Holder = (ConvertTo-StaleHostKey -Value ([string](Get-PropertyValue -InputObject $forest -Name $role))); OwnerDN = ''; IsOrphaned = $false; Source = 'Get-ADForest' }
        }
    }
    foreach ($domainName in @($environment.Domains)) {
        $domain = $null
        if ($environment.DomainObjects.ContainsKey($domainName)) { $domain = $environment.DomainObjects[$domainName] }
        if ($null -eq $domain) {
            try { $domain = Get-ADDomain -Identity $domainName -Server (Get-DomainQueryServer -Context $Context -Domain $domainName) -ErrorAction Stop }
            catch { continue }
        }
        foreach ($role in @('PDCEmulator', 'RIDMaster', 'InfrastructureMaster')) {
            $holder = [string](Get-PropertyValue -InputObject $domain -Name $role)
            [pscustomobject]@{ Role = $role; Domain = $domainName; Holder = (ConvertTo-StaleHostKey -Value $holder); OwnerDN = ''; IsOrphaned = (Test-FsmoOwnerOrphaned -Value $holder); Source = 'Get-ADDomain' }
        }
    }
}

function Test-StaleCandidateReachability {
    <#
    .SYNOPSIS
        Resolves each candidate host name in DNS and probes TCP 389 (LDAP) and 135 (RPC
        endpoint mapper) on the names that resolve. Sets the reachability fields and returns
        the raw probe results.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [hashtable]$Context,
        [AllowEmptyCollection()] [object[]]$Candidates = @()
    )
    $raw = @()
    $toProbe = @()
    $index = 0
    $withHost = @($Candidates | Where-Object { $_.HostName })
    $resolveDnsNameAvailable = Test-CollectorCommand -Context $Context -Name 'Resolve-DnsName'
    $fullLanguage = Test-FullLanguageMode
    foreach ($c in $withHost) {
        $index++
        Write-CollectorItemProgress -Context $Context -Activity 'Checking DC names and ports' -Item $c.HostName -Index $index -Total $withHost.Count
        if (-not $resolveDnsNameAvailable) {
            # Windows Server 2008 R2 host: no Resolve-DnsName. Use the system resolver when it
            # can run, else leave ResolvesInDns unknown and probe the ports anyway, so a DC is
            # never called unreachable only because this host lacks the cmdlet.
            if ($fullLanguage) {
                try {
                    $addresses = @(Resolve-HostNameViaSystem -HostName $c.HostName)
                    $c.ResolvesInDns = ($addresses.Count -gt 0)
                    $raw += [ordered]@{ HostName = $c.HostName; Check = 'Resolve-DnsName'; Method = 'System.Net.Dns (Resolve-DnsName not available)'; Result = $c.ResolvesInDns; Addresses = $addresses; Error = '' }
                    if ($c.ResolvesInDns) { $toProbe += $c } else { $c.ReachabilityDetail = 'DNS returned no address' }
                }
                catch {
                    $c.ResolvesInDns = $false
                    $c.ReachabilityDetail = 'DNS (system resolver): ' + (Get-ErrorSummary -ErrorRecord $_)
                    $raw += [ordered]@{ HostName = $c.HostName; Check = 'Resolve-DnsName'; Method = 'System.Net.Dns (Resolve-DnsName not available)'; Result = $false; Addresses = @(); Error = (Get-ErrorSummary -ErrorRecord $_) }
                }
            }
            else {
                $c.ResolvesInDns = $null
                $raw += [ordered]@{ HostName = $c.HostName; Check = 'Resolve-DnsName'; Result = $null; Addresses = @(); Error = 'Resolve-DnsName is not available on this host' }
                $toProbe += $c
            }
            continue
        }
        try {
            $records = @(Resolve-DnsName -Name $c.HostName -Type A_AAAA -DnsOnly -QuickTimeout -ErrorAction Stop)
            $addresses = @($records | ForEach-Object { [string](Get-PropertyValue -InputObject $_ -Name 'IPAddress') } | Where-Object { $_ })
            $c.ResolvesInDns = ($addresses.Count -gt 0)
            $raw += [ordered]@{ HostName = $c.HostName; Check = 'Resolve-DnsName'; Result = $c.ResolvesInDns; Addresses = $addresses; Error = '' }
            if ($c.ResolvesInDns) { $toProbe += $c } else { $c.ReachabilityDetail = 'DNS returned no address' }
        }
        catch {
            $c.ResolvesInDns = $false
            $c.ReachabilityDetail = 'DNS: ' + (Get-ErrorSummary -ErrorRecord $_)
            $raw += [ordered]@{ HostName = $c.HostName; Check = 'Resolve-DnsName'; Result = $false; Addresses = @(); Error = (Get-ErrorSummary -ErrorRecord $_) }
        }
    }
    foreach ($c in @($Candidates | Where-Object { -not $_.HostName })) { $c.ReachabilityDetail = 'No host name known' }

    $targets = @()
    foreach ($c in $toProbe) { foreach ($port in $script:ReachabilityPorts) { $targets += [pscustomobject]@{ ComputerName = $c.HostName; Port = $port } } }
    if ($targets.Count -gt 0) {
        $throttle = [int](Get-OptionValue -Context $Context -Name 'ThrottleLimit' -Default 8)
        $results = @(Test-TcpPortBatch -Targets $targets -TimeoutMilliseconds 2000 -ThrottleLimit ($throttle * 2))
        foreach ($c in $toProbe) {
            foreach ($result in @($results | Where-Object { $_.ComputerName -eq $c.HostName })) {
                if ([int]$result.Port -eq 389) { $c.Ldap389Reachable = [bool]$result.Reachable }
                if ([int]$result.Port -eq 135) { $c.Rpc135Reachable = [bool]$result.Reachable }
                $raw += [ordered]@{ HostName = $c.HostName; Check = ('TCP ' + $result.Port); Result = [bool]$result.Reachable; Method = [string]$result.Method; Error = [string]$result.Detail }
            }
        }
    }
    , $raw
}

function Get-StaleDnsServerForDomain {
    <# .SYNOPSIS A DC of the domain that runs DNS (from the DNS section's targets), else the domain query server. #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] [hashtable]$Context, [Parameter(Mandatory = $true)] [string]$Domain)
    if ($Context.ContainsKey('DnsTargets') -and $null -ne $Context.DnsTargets) {
        # Prefer a DC that runs DNS and is not Windows Server 2008 R2, which the DnsServer
        # module cannot read.
        $candidates = @($Context.DnsTargets | Where-Object { $_.IsDomainController -and $_.Domain -eq $Domain })
        $known = @($candidates | Where-Object { @($_.Roles) -notcontains 'DC (DNS role unknown)' })
        $match = @($known | Where-Object { -not (Test-LegacyDomainController -Context $Context -HostName ([string]$_.Name)) }) | Select-Object -First 1
        if ($null -eq $match) { $match = @($candidates | Where-Object { -not (Test-LegacyDomainController -Context $Context -HostName ([string]$_.Name)) }) | Select-Object -First 1 }
        if ($null -eq $match) { $match = $known | Select-Object -First 1 }
        if ($null -eq $match) { $match = $candidates | Select-Object -First 1 }
        if ($null -ne $match) { return [string]$match.Name }
    }
    Get-DomainQueryServer -Context $Context -Domain $Domain
}

function Get-StaleDnsRecordRows {
    <#
    .SYNOPSIS
        Reads the DC locator records of each in-scope domain zone and of the _msdcs zone with
        Get-DnsServerResourceRecord (SRV, CNAME, NS, and A for the zone apex, gc, the DNS
        application partitions and stale DC host names) and returns a row per stale record
        plus a summary row per zone.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [hashtable]$Context,
        [AllowEmptyCollection()] [string[]]$LiveHosts = @(),
        [AllowEmptyCollection()] [string[]]$LiveAddresses = @(),
        [AllowEmptyCollection()] [string[]]$LiveGuids = @(),
        [AllowEmptyCollection()] [string[]]$SuspectHosts = @(),
        [AllowEmptyCollection()] [string[]]$DeadHosts = @(),
        [hashtable]$NameByHost = @{},
        [hashtable]$HostByAddress = @{}
    )
    $environment = $Context.Environment
    $source = 'Get-DnsServerResourceRecord'
    if (-not $Context.Capabilities.DnsServerModule) {
        New-CollectorRecord -Context $Context -Source $source -CollectionStatus 'NotAvailable' -Data ([ordered]@{ CheckType = 'DnsZone'; Finding = 'NotChecked'; HealthStatus = 'NotAssessed' }) -Detail 'DnsServer module not available on this host: DC locator DNS records were not checked'
        return
    }
    $scopeLimited = (@(Get-OptionValue -Context $Context -Name 'Domain' -Default @()).Count -gt 0)

    $zones = @()
    foreach ($domainName in @($environment.Domains)) {
        $zones += [pscustomobject]@{ Zone = $domainName; Domain = $domainName; Kind = 'Domain'; Server = (Get-StaleDnsServerForDomain -Context $Context -Domain $domainName); Suffix = '' }
    }
    $rootDomain = [string]$environment.ForestRootDomain
    $msdcsDomain = $rootDomain
    if (@($environment.Domains) -notcontains $rootDomain) { $msdcsDomain = @($environment.Domains)[0] }
    if ($environment.Forest) {
        $zones += [pscustomobject]@{ Zone = ('_msdcs.' + $environment.Forest); Domain = $rootDomain; Kind = 'Msdcs'; Server = (Get-StaleDnsServerForDomain -Context $Context -Domain $msdcsDomain); Suffix = '' }
    }

    foreach ($zone in $zones) {
        $zoneName = $zone.Zone
        $server = $zone.Server
        $suffix = ''
        if (Test-LegacyDomainController -Context $Context -HostName $server) {
            New-CollectorRecord -Context $Context -Source $source -CollectionStatus 'NotTested' -Domain $zone.Domain -SourceServer $server -Data ([ordered]@{ CheckType = 'DnsZone'; Finding = 'NotChecked'; DnsServer = $server; DnsZone = $zone.Zone; HealthStatus = 'NotAssessed' }) -Detail ('The only DNS server found for ' + $zone.Zone + ' (' + $server + ') runs Windows Server 2008 R2, which the DnsServer module does not support: DC locator DNS records were not checked. dnscmd output under Raw-Evidence\dnscmd is kept')
            continue
        }
        $zoneFound = $true
        $zoneError = $null
        try { $zoneFound = (@(Get-DnsServerZone -ComputerName $server -Name $zoneName -ErrorAction Stop | Where-Object { [string]$_.ZoneName -eq $zoneName }).Count -gt 0) }
        catch { $zoneFound = $false; if (-not (Test-NotFoundError -ErrorRecord $_)) { $zoneError = $_ } }
        if (-not $zoneFound -and $null -eq $zoneError -and $zone.Kind -eq 'Msdcs') {
            # _msdcs not delegated: its records live in the forest root zone under _msdcs.
            $zoneName = [string]$environment.Forest
            $suffix = '._msdcs'
            try { $zoneFound = (@(Get-DnsServerZone -ComputerName $server -Name $zoneName -ErrorAction Stop | Where-Object { [string]$_.ZoneName -eq $zoneName }).Count -gt 0) }
            catch { $zoneFound = $false; if (-not (Test-NotFoundError -ErrorRecord $_)) { $zoneError = $_ } }
        }
        if ($null -ne $zoneError) {
            # The server could not be read at all: say so, rather than that the zone is missing.
            New-CollectorRecord -Context $Context -Source $source -CollectionStatus (Get-ErrorCollectionStatus -ErrorRecord $zoneError) -Domain $zone.Domain -SourceServer $server -Data ([ordered]@{ CheckType = 'DnsZone'; Finding = 'NotChecked'; DnsServer = $server; DnsZone = $zone.Zone; HealthStatus = 'NotAssessed' }) -Detail ('Get-DnsServerZone failed on ' + $server + ': ' + (Get-ErrorSummary -ErrorRecord $zoneError))
            continue
        }
        if (-not $zoneFound) {
            New-CollectorRecord -Context $Context -Source $source -CollectionStatus 'NoData' -Domain $zone.Domain -SourceServer $server -Data ([ordered]@{ CheckType = 'DnsZone'; Finding = 'ZoneNotFound'; DnsServer = $server; DnsZone = $zone.Zone; HealthStatus = 'NotAssessed' }) -Detail ('Zone ' + $zone.Zone + ' is not hosted on ' + $server)
            continue
        }

        $queries = @()
        if ($zone.Kind -eq 'Msdcs') {
            $queries += [pscustomobject]@{ Type = 'CName'; Name = '' }
            $queries += [pscustomobject]@{ Type = 'SRV'; Name = '' }
            $queries += [pscustomobject]@{ Type = 'A'; Name = ('gc' + $suffix) }
            if (-not $suffix) { $queries += [pscustomobject]@{ Type = 'NS'; Name = '@' } }
        }
        else {
            $queries += [pscustomobject]@{ Type = 'SRV'; Name = '' }
            $queries += [pscustomobject]@{ Type = 'NS'; Name = '@' }
            $queries += [pscustomobject]@{ Type = 'A'; Name = '@' }
            $queries += [pscustomobject]@{ Type = 'A'; Name = 'DomainDnsZones' }
            if ($zone.Domain -eq $rootDomain) { $queries += [pscustomobject]@{ Type = 'A'; Name = 'ForestDnsZones' } }
            foreach ($suspect in @($DeadHosts | Where-Object { $_ -and $_.EndsWith('.' + $zoneName) })) {
                $label = $suspect.Substring(0, $suspect.Length - $zoneName.Length - 1)
                $queries += [pscustomobject]@{ Type = 'A'; Name = $label }
            }
        }

        $records = @()
        $errors = @()
        foreach ($query in $queries) {
            $params = @{ ComputerName = $server; ZoneName = $zoneName; RRType = $query.Type; ErrorAction = 'Stop' }
            if ($query.Name) { $params['Name'] = $query.Name }
            try { $records += @(Get-DnsServerResourceRecord @params) }
            catch {
                $message = Get-ErrorSummary -ErrorRecord $_
                # A name with no record of that type is not an error for this check.
                if (-not $query.Name -or $message -notmatch '9714|does not exist|Failed to get') { $errors += ($query.Type + ' ' + $query.Name + ': ' + $message).Trim() }
            }
        }
        # The same record can come back from more than one query (-Name '@' can return every
        # record of the type), with its name in either case: keep each record once.
        $flat = @()
        $seen = @{}
        foreach ($item in @($records | Where-Object { $null -ne $_ } | ForEach-Object { ConvertFrom-StaleDnsRecord -Record $_ })) {
            $key = ($item.Name + '|' + $item.Type + '|' + $item.Data).ToLowerInvariant()
            if ($seen.ContainsKey($key)) { continue }
            $seen[$key] = $true
            $flat += $item
        }
        # When _msdcs is not delegated, its records sit in the forest root zone: read them in
        # the _msdcs pass only, so each record is assessed once.
        if ($zone.Kind -eq 'Msdcs' -and $suffix) { $flat = @($flat | Where-Object { $_.Name -match '(^|\.)_msdcs$' }) }
        if ($zone.Kind -eq 'Domain') { $flat = @($flat | Where-Object { $_.Name -notmatch '(^|\.)_msdcs$' }) }
        Add-RawJsonEvidence -Context $Context -RelativePath ('StaleMetadata\DNS-' + $zone.Zone + '.json') -InputObject ([ordered]@{ Server = $server; Zone = $zoneName; Records = @($flat); Errors = $errors }) -Source ('Get-DnsServerResourceRecord -ComputerName ' + $server + ' -ZoneName ' + $zoneName + ' (SRV, CNAME, NS, A)') -Module 'StaleMetadata'

        $flagged = 0
        $zoneHealth = 'Healthy'
        foreach ($record in $flat) {
            $fqdn = $zoneName
            if ($record.Name -and $record.Name -ne '@') { $fqdn = $record.Name + '.' + $zoneName }
            $assessment = Get-StaleDnsRecordAssessment -RecordType $record.Type -RecordName $record.Name -RecordFqdn $fqdn -Data $record.Data -LiveHosts $LiveHosts -LiveAddresses $LiveAddresses -LiveGuids $LiveGuids -SuspectHosts $SuspectHosts -DeadHosts $DeadHosts
            if ($null -eq $assessment) { continue }
            $health = $assessment.HealthStatus
            $detail = $assessment.Detail
            if ($scopeLimited -and $health -eq 'Warning' -and $SuspectHosts -notcontains $record.Data -and $SuspectHosts -notcontains $fqdn) {
                $health = 'Observation'
                $detail = $detail + '; collection was limited with -Domain, so the target may be a DC of a domain not collected'
            }
            if ($record.IsStatic) { $detail = $detail + '; static record (scavenging will not remove it)' }
            else { $detail = $detail + '; dynamic record, timestamp ' + $record.Timestamp }
            $flagged++
            $zoneHealth = Get-WorseHealth -Current $zoneHealth -Candidate $health
            $relatedHost = $record.Data
            if ($record.Type -in @('A', 'AAAA')) {
                $relatedHost = (ConvertTo-StaleHostKey -Value $fqdn)
                if ($HostByAddress.ContainsKey($record.Data) -and -not $NameByHost.ContainsKey($relatedHost)) {
                    $relatedHost = $HostByAddress[$record.Data]
                    $detail = $detail + '; the address belongs to ' + $relatedHost
                }
            }
            if ($SuspectHosts -contains $relatedHost -and $DeadHosts -notcontains $relatedHost) {
                $detail = $detail + '; ' + $relatedHost + ' still answers, so it re-registers its dynamic records: stop the registration there (DNS Server role or Netlogon) before deleting them'
            }
            $relatedName = ''
            if ($NameByHost.ContainsKey($relatedHost)) { $relatedName = $NameByHost[$relatedHost] }
            $cleanup = 'Once the DC it names is confirmed gone (after metadata cleanup), delete this ' + $record.Type + ' record in DNS Manager on ' + $server + ', zone ' + $zoneName + '. AD-integrated zones replicate the deletion. A record that a live DC registers again was not stale.'
            if ($health -eq 'Observation') { $cleanup = 'Review: keep the record if it is deliberate, otherwise delete it in DNS Manager on ' + $server + ', zone ' + $zoneName + '.' }
            if ($health -eq 'NotAssessed') { $cleanup = '' }
            New-CollectorRecord -Context $Context -Source $source -CollectionStatus 'Success' -Domain $zone.Domain -SourceServer $server -Data ([ordered]@{
                    CheckType        = 'DnsRecord'
                    Name             = $relatedName
                    HostName         = $relatedHost
                    Finding          = $assessment.Finding
                    DnsServer        = $server
                    DnsZone          = $zoneName
                    DnsRecordName    = $record.Name
                    DnsRecordType    = $record.Type
                    DnsRecordData    = $record.Data
                    SuggestedCleanup = $cleanup
                    HealthStatus     = $health
                }) -Detail $detail
        }
        $status = 'Success'
        if ($errors.Count -gt 0) { $status = 'Partial' }
        if ($errors.Count -gt 0 -and $flat.Count -eq 0) { $status = 'Failed' }
        if ($status -eq 'Failed') { $zoneHealth = 'NotAssessed' }
        New-CollectorRecord -Context $Context -Source $source -CollectionStatus $status -Domain $zone.Domain -SourceServer $server -Data ([ordered]@{
                CheckType     = 'DnsZone'
                Finding       = 'ZoneChecked'
                DnsServer     = $server
                DnsZone       = $zoneName
                DnsRecordData = ([string]$flat.Count + ' record(s) read, ' + $flagged + ' flagged')
                HealthStatus  = $zoneHealth
            }) -Detail ($errors -join '; ')
    }
}

function Get-StaleSysvolMemberRows {
    <#
    .SYNOPSIS
        Reads the DFSR (msDFSR-Member) and FRS (nTFRSMember) SYSVOL member objects of each
        domain and flags members whose computer reference is missing, deleted or not a live DC.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [hashtable]$Context,
        [AllowEmptyCollection()] [string[]]$LiveComputerDNs = @()
    )
    foreach ($domainName in @($Context.Environment.Domains)) {
        $domainDN = ConvertTo-DomainDN -DomainName $domainName
        $server = Get-DomainQueryServer -Context $Context -Domain $domainName
        $containers = @(
            [pscustomobject]@{ Kind = 'DFSR'; Base = ('CN=Topology,CN=Domain System Volume,CN=DFSR-GlobalSettings,CN=System,' + $domainDN); Filter = '(objectClass=msDFSR-Member)'; Reference = 'msDFSR-ComputerReference' }
            [pscustomobject]@{ Kind = 'FRS'; Base = ('CN=Domain System Volume (SYSVOL share),CN=File Replication Service,CN=System,' + $domainDN); Filter = '(objectClass=nTFRSMember)'; Reference = 'frsComputerReference' }
        )
        foreach ($container in $containers) {
            $source = 'Get-ADObject (' + $container.Filter + ')'
            $members = @()
            try { $members = @(Get-ADObject -SearchBase $container.Base -SearchScope OneLevel -LDAPFilter $container.Filter -Properties $container.Reference, 'whenChanged' -Server $server -ErrorAction Stop) }
            catch {
                if (Test-NotFoundError -ErrorRecord $_) { continue }
                $status = Get-ErrorCollectionStatus -ErrorRecord $_
                New-CollectorRecord -Context $Context -Source $source -CollectionStatus $status -Domain $domainName -SourceServer $server -Data ([ordered]@{ CheckType = 'SysvolMember'; Finding = ($container.Kind + 'MembersNotRead'); HealthStatus = 'NotAssessed' }) -Detail (Get-ErrorSummary -ErrorRecord $_)
                continue
            }
            if ($members.Count -eq 0) { continue }
            Add-RawJsonEvidence -Context $Context -RelativePath ('StaleMetadata\SYSVOL-' + $container.Kind + '-Members-' + $domainName + '.json') -InputObject @($members) -Source ('Get-ADObject -SearchBase ' + $container.Base + ' -LDAPFilter ' + $container.Filter + ' -Server ' + $server) -Module 'StaleMetadata'
            $flagged = 0
            foreach ($member in $members) {
                $reference = [string](Get-PropertyValue -InputObject $member -Name $container.Reference)
                $finding = ''
                $detail = ''
                if (-not $reference) { $finding = 'SysvolMemberWithoutComputer'; $detail = $container.Kind + ' SYSVOL member has no computer reference' }
                elseif (Test-DeletedObjectReference -Value $reference) { $finding = 'SysvolMemberOfDeletedComputer'; $detail = $container.Kind + ' SYSVOL member refers to a deleted computer object' }
                elseif ($LiveComputerDNs -notcontains $reference.ToLowerInvariant()) { $finding = 'StaleSysvolMember'; $detail = $container.Kind + ' SYSVOL member refers to ' + $reference + ', which is not a discovered DC' }
                if (-not $finding) { continue }
                $flagged++
                New-CollectorRecord -Context $Context -Source $source -CollectionStatus 'Success' -Domain $domainName -SourceServer $server -Data ([ordered]@{
                        CheckType        = 'SysvolMember'
                        Name             = ([string](Get-PropertyValue -InputObject $member -Name 'Name')).ToUpperInvariant()
                        Finding          = $finding
                        ComputerObjectDN = $reference
                        ObjectDN         = [string](Get-PropertyValue -InputObject $member -Name 'DistinguishedName')
                        SuggestedCleanup = ('Metadata cleanup of the DC normally removes this ' + $container.Kind + ' member. If it remains once the DC is confirmed gone, delete the member object with ADSI Edit (' + $container.Base + ').')
                        HealthStatus     = 'Warning'
                    }) -Detail $detail
            }
            $summaryHealth = 'Healthy'
            if ($flagged -gt 0) { $summaryHealth = 'Warning' }
            New-CollectorRecord -Context $Context -Source $source -CollectionStatus 'Success' -Domain $domainName -SourceServer $server -Data ([ordered]@{
                    CheckType     = 'SysvolMembers'
                    Finding       = ($container.Kind + 'MembersChecked')
                    ObjectDN      = $container.Base
                    DnsRecordData = ([string]$members.Count + ' member(s), ' + $flagged + ' flagged')
                    HealthStatus  = $summaryHealth
                })
        }
    }
}

function Get-StaleDcMetadata {
    <#
    .SYNOPSIS
        Builds 25-Stale-DC-Metadata.csv: one row per DC identity found in any source (DC
        inventory, DC computer accounts, Sites server and NTDS Settings objects, replication
        partners), then rows for FSMO roles held by missing or unhealthy DCs, stale DC locator
        DNS records and stale SYSVOL members. Read-only; cleanup is suggested, never run.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] [hashtable]$Context)

    $environment = $Context.Environment
    $nowUtc = (Get-Date).ToUniversalTime()
    $tsl = $environment.TombstoneLifetimeDays
    $domains = @($environment.Domains | ForEach-Object { ([string]$_).ToLowerInvariant() })
    $list = New-Object -TypeName System.Collections.ArrayList
    $gaps = @()

    # 1. The discovered DC inventory (Get-ADDomainController, or the LDAP fallback).
    $live = @(Get-InScopeDomainControllers -Context $Context)
    foreach ($dc in $live) {
        $c = Find-StaleCandidate -List $list -HostName $dc.HostName -Name $dc.Name -Domain $dc.Domain
        $c.InDcInventory = $true
        $c.Site = [string]$dc.Site
        $c.IsReadOnly = $dc.IsReadOnly
        if (-not $c.ComputerObjectDN) { $c.ComputerObjectDN = [string]$dc.ComputerObjectDN }
        if (-not $c.NtdsSettingsDN) { $c.NtdsSettingsDN = [string]$dc.NTDSSettingsObjectDN }
        $guid = [string](Get-PropertyValue -InputObject $dc -Name 'DsaGuid')
        if ($guid) { $c.DsaGuid = $guid.ToLowerInvariant() }
        $c.Sources += [string]$dc.DiscoverySource
    }

    # 2. DC computer accounts per domain (ActiveDirectory module, failing over to another
    # DC and then to LDAP when AD Web Services cannot be reached).
    $accountsRaw = [ordered]@{}
    $timeout = [int](Get-OptionValue -Context $Context -Name 'TimeoutSeconds' -Default 60)
    foreach ($domainName in $domains) {
        $accounts = $null
        $accountsSource = 'Get-ADComputer'
        $query = Invoke-AdQueryWithFailover -Context $Context -Domain $domainName -Operation 'Get-ADComputer (DC accounts)' -ScriptBlock { param($queryServer) Get-StaleDcComputerAccounts -Domain $domainName -Server $queryServer }
        if ($query.Success) { $accounts = $query.Result }
        else {
            # LDAP fallback: AD Web Services could not be used for this domain.
            $ldapErrors = @()
            foreach ($ldapServer in @(@($query.Server, $domainName) | Where-Object { $_ } | Select-Object -Unique)) {
                try {
                    $accounts = Get-StaleDcComputerAccountsViaLdap -Domain $domainName -Server $ldapServer -TimeoutSeconds $timeout
                    $accountsSource = 'LDAP (fallback)'
                    Add-CollectionIssue -Context $Context -Module 'StaleMetadata' -Target $domainName -Operation 'Get-ADComputer (DC accounts)' -Severity Info -CollectionStatus 'Success' -Message ('Get-ADComputer failed for DC computer accounts; read through LDAP from ' + $ldapServer + ' instead. ' + $query.TriedText) -ErrorRecord $query.Error
                    break
                }
                catch { $ldapErrors += ($ldapServer + ': ' + (Get-ErrorSummary -ErrorRecord $_)) }
            }
            if ($null -eq $accounts) {
                $status = Get-ErrorCollectionStatus -ErrorRecord $query.Error
                $gaps += ($domainName + ': DC computer accounts not read (' + $status + ')')
                Add-CollectionIssue -Context $Context -Module 'StaleMetadata' -Target $domainName -Operation 'Get-ADComputer (DC accounts)' -Severity Warning -CollectionStatus $status -Message ('DC computer accounts could not be read. ' + $query.TriedText + '. LDAP fallback: ' + ($ldapErrors -join '; ')) -ErrorRecord $query.Error
                continue
            }
        }
        $accountsRaw[$domainName] = $accounts.Computers
        if ($accounts.Note) { $gaps += ($domainName + ': ' + $accounts.Note) }
        foreach ($computer in @($accounts.Computers)) {
            $c = Find-StaleCandidate -List $list -HostName ([string](Get-PropertyValue -InputObject $computer -Name 'dNSHostName')) -Name ([string](Get-PropertyValue -InputObject $computer -Name 'Name')) -Domain $domainName
            $c.ComputerAccountPresent = $true
            $c.ComputerObjectDN = [string](Get-PropertyValue -InputObject $computer -Name 'DistinguishedName')
            $pgid = Get-PropertyValue -InputObject $computer -Name 'primaryGroupID'
            if ($null -ne $pgid -and [string]$pgid -ne '') { $c.ComputerPrimaryGroupId = [int]$pgid }
            $c.ComputerEnabled = Get-PropertyValue -InputObject $computer -Name 'Enabled'
            $c.PasswordLastSet = ConvertTo-StaleUtcDate -Value (Get-PropertyValue -InputObject $computer -Name 'PasswordLastSet')
            $logon = ConvertTo-StaleUtcDate -Value (Get-PropertyValue -InputObject $computer -Name 'LastLogonDate')
            if ($null -eq $logon) { $logon = ConvertTo-StaleUtcDate -Value (Get-PropertyValue -InputObject $computer -Name 'lastLogonTimestamp') }
            $c.LastLogonTimestamp = $logon
            $serverRef = [string](@(Get-PropertyValue -InputObject $computer -Name 'serverReferenceBL') | Select-Object -First 1)
            if ($serverRef -and -not $c.ServerObjectDN) { $c.ServerObjectDN = $serverRef }
            $c.Sources += $accountsSource
        }
    }
    Add-RawJsonEvidence -Context $Context -RelativePath 'StaleMetadata\DC-Computer-Accounts.json' -InputObject $accountsRaw -Source 'Get-ADComputer -LDAPFilter (primaryGroupID 516/521 or SERVER_TRUST_ACCOUNT) and OU=Domain Controllers, per domain' -Module 'StaleMetadata'

    # 3. Server and NTDS Settings objects under CN=Sites.
    $sitesKnown = $true
    try {
        $sites = Get-StaleSitesObjects -Context $Context
        Add-RawJsonEvidence -Context $Context -RelativePath 'StaleMetadata\Sites-DSA-Objects.json' -InputObject ([ordered]@{ Servers = @($sites.Servers); NtdsSettings = @($sites.NtdsSettings) }) -Source ('Get-ADObject (server and nTDSDSA objects under ' + $sites.SitesDN + ') -Server ' + $sites.Server) -Module 'StaleMetadata'
        foreach ($s in @($sites.Servers)) {
            $dn = [string]$s.DistinguishedName
            $reference = [string](Get-PropertyValue -InputObject $s -Name 'serverReference')
            $domainName = ConvertTo-DomainNameFromDN -DistinguishedName $reference
            $c = Find-StaleCandidate -List $list -HostName ([string](Get-PropertyValue -InputObject $s -Name 'dNSHostName')) -Name ([string]$s.Name) -Domain $domainName
            $c.ServerObjectPresent = $true
            $c.ServerObjectDN = $dn
            if (-not $c.Site) { $c.Site = Get-RdnValue -DistinguishedName $dn -Index 2 }
            if ($reference -and -not $c.ComputerObjectDN) { $c.ComputerObjectDN = $reference }
            $c.Sources += 'Sites server object'
        }
        foreach ($n in @($sites.NtdsSettings)) {
            $dn = [string]$n.DistinguishedName
            $parent = ''
            $comma = $dn.IndexOf(',CN=')
            if ($comma -gt 0) { $parent = $dn.Substring($comma + 1) }
            $c = $null
            foreach ($existing in $list) { if ($existing.ServerObjectDN -and $existing.ServerObjectDN -eq $parent) { $c = $existing; break } }
            if ($null -eq $c) { $c = Find-StaleCandidate -List $list -Name (Get-RdnValue -DistinguishedName $dn -Index 1) }
            $c.NtdsSettingsPresent = $true
            $c.NtdsSettingsDN = $dn
            $guid = ConvertTo-StaleGuidString -Value (Get-PropertyValue -InputObject $n -Name 'objectGUID')
            if ($guid) { $c.DsaGuid = $guid }
            $c.InvocationId = ConvertTo-StaleGuidString -Value (Get-PropertyValue -InputObject $n -Name 'invocationId')
            if (Test-DeletedObjectReference -Value $dn) { $c.DeletedReference = $true }
            $c.Sources += 'Sites NTDS Settings'
        }
    }
    catch {
        $sitesKnown = $false
        $status = Get-ErrorCollectionStatus -ErrorRecord $_
        $gaps += ('Sites container not read (' + $status + ')')
        Add-CollectionIssue -Context $Context -Module 'StaleMetadata' -Operation 'Get-ADObject (Sites server and nTDSDSA objects)' -Severity Warning -CollectionStatus $status -Message 'Server and NTDS Settings objects under CN=Sites could not be read' -ErrorRecord $_
    }

    # 4. Last successful replication (as source or destination) per DC.
    $replication = Get-StaleReplicationEvidence -Context $Context -LiveDcs $live
    Add-RawJsonEvidence -Context $Context -RelativePath 'StaleMetadata\Replication-Last-Success.json' -InputObject ([ordered]@{ Source = $replication.Source; Entries = @($replication.Entries) }) -Source $replication.Source -Module 'StaleMetadata'
    foreach ($group in @($replication.Entries | Where-Object { $_.Name } | Group-Object -Property Name)) {
        $sameName = @($list | Where-Object { $_.Name -eq $group.Name })
        $c = $null
        if ($sameName.Count -eq 1) { $c = $sameName[0] }
        elseif ($sameName.Count -eq 0) { $c = Find-StaleCandidate -List $list -Name $group.Name }
        if ($null -eq $c) { continue }
        $c.ReplicationSeen = $true
        $latest = @($group.Group | Where-Object { $null -ne $_.LastSuccess } | Sort-Object -Property LastSuccess -Descending) | Select-Object -First 1
        if ($null -ne $latest) { $c.LastReplicationSuccess = $latest.LastSuccess }
        foreach ($entry in $group.Group) { if (Test-DeletedObjectReference -Value ([string]$entry.PartnerDN + ' ' + [string]$entry.Name)) { $c.DeletedReference = $true } }
    }

    # 5. FSMO role holders.
    $holders = @(Get-StaleFsmoHolders -Context $Context)
    Add-RawJsonEvidence -Context $Context -RelativePath 'StaleMetadata\FSMO-Holders.json' -InputObject @($holders) -Source 'FSMO section rows, or Get-ADForest and Get-ADDomain' -Module 'StaleMetadata'
    foreach ($holder in $holders) {
        if (-not $holder.Holder) { continue }
        $c = @($list | Where-Object { $_.HostName -eq $holder.Holder }) | Select-Object -First 1
        if ($null -ne $c) { $c.FsmoRoles = @($c.FsmoRoles) + $holder.Role }
    }

    # Out-of-scope domains (-Domain): the Sites container is forest-wide, so leave them out.
    $candidates = @($list | Where-Object { -not $_.Domain -or $domains -contains $_.Domain })
    $outOfScope = $list.Count - $candidates.Count

    # 6. DNS resolution and TCP 389 / 135.
    $reachability = Test-StaleCandidateReachability -Context $Context -Candidates $candidates
    Add-RawJsonEvidence -Context $Context -RelativePath 'StaleMetadata\Reachability.json' -InputObject @($reachability) -Source 'Resolve-DnsName -Type A_AAAA -DnsOnly; TCP connect 389 and 135' -Module 'StaleMetadata'

    # 7. One row per DC identity.
    $collectionStatus = 'Success'
    if ($gaps.Count -gt 0) { $collectionStatus = 'Partial' }
    $candidateSource = 'Get-ADDomainController; Get-ADComputer; Get-ADObject (CN=Sites); Resolve-DnsName; TCP 389/135; ' + $replication.Source
    $assessed = @()
    foreach ($c in $candidates) {
        $a = Get-StaleDcAssessment -Candidate $c -TombstoneLifetimeDays $tsl -NowUtc $nowUtc -SitesKnown $sitesKnown
        $assessed += [pscustomobject]@{ Candidate = $c; Assessment = $a }
        $detail = $a.Detail
        if ($c.ReachabilityDetail -and $c.ResolvesInDns -ne $true) { $detail = (@($detail, $c.ReachabilityDetail) | Where-Object { $_ }) -join '; ' }
        if ($gaps.Count -gt 0) { $detail = (@($detail, ('Incomplete evidence: ' + ($gaps -join '; '))) | Where-Object { $_ }) -join '; ' }
        $sourceServer = $c.HostName
        if (-not $sourceServer) { $sourceServer = [string]$environment.DiscoveryServer }
        New-CollectorRecord -Context $Context -Source $candidateSource -CollectionStatus $collectionStatus -Domain $c.Domain -SourceServer $sourceServer -Data ([ordered]@{
                CheckType                 = 'DomainController'
                Name                      = $c.Name
                HostName                  = $c.HostName
                Site                      = $c.Site
                Finding                   = $a.Finding
                InDcInventory             = $c.InDcInventory
                ComputerAccountPresent    = $c.ComputerAccountPresent
                ComputerPrimaryGroupId    = $c.ComputerPrimaryGroupId
                ServerObjectPresent       = $c.ServerObjectPresent
                NtdsSettingsPresent       = $(if ($sitesKnown) { $c.NtdsSettingsPresent } else { '' })
                ComputerObjectDN          = $c.ComputerObjectDN
                ServerObjectDN            = $c.ServerObjectDN
                NtdsSettingsDN            = $c.NtdsSettingsDN
                DsaGuid                   = $c.DsaGuid
                InvocationId              = $c.InvocationId
                ResolvesInDns             = $c.ResolvesInDns
                Ldap389Reachable          = $c.Ldap389Reachable
                Rpc135Reachable           = $c.Rpc135Reachable
                PasswordLastSetUtc        = (ConvertTo-IsoUtcString -Value $c.PasswordLastSet)
                LastLogonTimestampUtc     = (ConvertTo-IsoUtcString -Value $c.LastLogonTimestamp)
                DaysSincePasswordSet      = $a.DaysSincePasswordSet
                DaysSinceLastLogon        = $a.DaysSinceLastLogon
                LastReplicationSuccessUtc = (ConvertTo-IsoUtcString -Value $c.LastReplicationSuccess)
                DaysSinceLastReplication  = $a.DaysSinceLastReplication
                TombstoneLifetimeDays     = $tsl
                FsmoRoles                 = @($c.FsmoRoles)
                SuggestedCleanup          = $a.SuggestedCleanup
                HealthStatus              = $a.HealthStatus
            }) -Detail $detail
    }
    Add-RawJsonEvidence -Context $Context -RelativePath 'StaleMetadata\Candidates.json' -InputObject @($assessed) -Source 'Merged evidence per DC identity and its assessment' -Module 'StaleMetadata'
    if ($outOfScope -gt 0) {
        Write-CollectorLog -Context $Context -Level INFO -Module 'StaleMetadata' -Message ([string]$outOfScope + ' DC identit(ies) of domains outside -Domain were not assessed')
    }

    # 8. FSMO roles held by a DC that is missing, orphaned or unhealthy.
    foreach ($holder in $holders) {
        $entry = @($assessed | Where-Object { $holder.Holder -and $_.Candidate.HostName -eq $holder.Holder }) | Select-Object -First 1
        $reason = ''
        $health = 'Critical'
        if ($holder.IsOrphaned) { $reason = 'The role owner (fSMORoleOwner) is a deleted NTDS Settings object' }
        elseif ($null -eq $entry) {
            if (-not $holder.Holder) { continue }
            $reason = 'Holder ' + $holder.Holder + ' was not found in any source (DC inventory, computer accounts, Sites)'
            if ($domains -notcontains $holder.Domain) { continue }
        }
        elseif ($entry.Assessment.HealthStatus -in @('Warning', 'Critical')) { $reason = 'Holder ' + $holder.Holder + ' is flagged ' + $entry.Assessment.Finding }
        else { continue }
        New-CollectorRecord -Context $Context -Source $holder.Source -CollectionStatus 'Success' -Domain $holder.Domain -SourceServer ([string]$environment.DiscoveryServer) -Data ([ordered]@{
                CheckType        = 'FsmoRole'
                Name             = (Get-ShortHostName -HostName $holder.Holder)
                HostName         = $holder.Holder
                Finding          = $(if ($holder.IsOrphaned) { 'OrphanedFsmoRole' } else { 'FsmoRoleOnStaleDc' })
                NtdsSettingsDN   = $holder.OwnerDN
                FsmoRoles        = @($holder.Role)
                SuggestedCleanup = ('Transfer ' + $holder.Role + ' to a healthy DC if the holder still answers; seize it (Move-ADDirectoryServerOperationMasterRole -Force, or ntdsutil "roles") only once the holder is confirmed permanently offline, and never bring that DC back afterwards.')
                HealthStatus     = $health
            }) -Detail $reason
    }

    # 9. DC locator DNS records.
    $liveHosts = @($live | ForEach-Object { ConvertTo-StaleHostKey -Value $_.HostName } | Where-Object { $_ } | Sort-Object -Unique)
    $liveAddresses = @()
    foreach ($dc in $live) {
        $liveAddresses += @([string]$dc.IPv4Address, [string]$dc.IPv6Address)
        if ($Context.DcHostData.ContainsKey($dc.HostName)) { foreach ($nic in @($Context.DcHostData[$dc.HostName].Nics)) { $liveAddresses += @($nic.IPAddress | ForEach-Object { [string]$_ }) } }
    }
    $liveAddresses = @($liveAddresses | Where-Object { $_ } | ForEach-Object { $_.ToLowerInvariant() } | Sort-Object -Unique)
    $liveGuids = @($assessed | Where-Object { $_.Candidate.InDcInventory -and $_.Candidate.DsaGuid } | ForEach-Object { $_.Candidate.DsaGuid } | Sort-Object -Unique)
    $suspectFindings = @('OrphanedNtdsSettings', 'EmptyServerObject', 'DcAccountWithoutNtdsSettings', 'UnknownReplicationPartner', 'TombstoneLifetimeExceeded', 'LikelyOrphanedDc')
    $suspectHosts = @($assessed | Where-Object { $_.Candidate.HostName -and $suspectFindings -contains $_.Assessment.Finding } | ForEach-Object { $_.Candidate.HostName } | Sort-Object -Unique)
    $deadHosts = @($assessed | Where-Object { $_.Candidate.HostName -and $suspectFindings -contains $_.Assessment.Finding -and $_.Candidate.Ldap389Reachable -ne $true -and $_.Candidate.Rpc135Reachable -ne $true } | ForEach-Object { $_.Candidate.HostName } | Sort-Object -Unique)
    $nameByHost = @{}
    foreach ($c in $candidates) { if ($c.HostName) { $nameByHost[$c.HostName] = $c.Name } }
    $hostByAddress = @{}
    foreach ($probe in @($reachability | Where-Object { $_.Check -eq 'Resolve-DnsName' -and $suspectHosts -contains $_.HostName })) {
        foreach ($address in @($probe.Addresses)) { if ($address -and $liveAddresses -notcontains $address.ToLowerInvariant()) { $hostByAddress[$address.ToLowerInvariant()] = $probe.HostName } }
    }
    try {
        Get-StaleDnsRecordRows -Context $Context -LiveHosts $liveHosts -LiveAddresses $liveAddresses -LiveGuids $liveGuids -SuspectHosts $suspectHosts -DeadHosts $deadHosts -NameByHost $nameByHost -HostByAddress $hostByAddress
    }
    catch {
        $status = Get-ErrorCollectionStatus -ErrorRecord $_
        Add-CollectionIssue -Context $Context -Module 'StaleMetadata' -Operation 'DC locator DNS records' -Severity Warning -CollectionStatus $status -Message 'DC locator DNS records could not be checked' -ErrorRecord $_
        New-CollectorRecord -Context $Context -Source 'Get-DnsServerResourceRecord' -CollectionStatus $status -Data ([ordered]@{ CheckType = 'DnsZone'; Finding = 'NotChecked'; HealthStatus = 'NotAssessed' }) -Detail (Get-ErrorSummary -ErrorRecord $_)
    }

    # 10. SYSVOL replication members.
    $liveComputerDNs = @($assessed | Where-Object { $_.Candidate.InDcInventory -and $_.Candidate.ComputerObjectDN } | ForEach-Object { $_.Candidate.ComputerObjectDN.ToLowerInvariant() } | Sort-Object -Unique)
    try {
        Get-StaleSysvolMemberRows -Context $Context -LiveComputerDNs $liveComputerDNs
    }
    catch {
        $status = Get-ErrorCollectionStatus -ErrorRecord $_
        Add-CollectionIssue -Context $Context -Module 'StaleMetadata' -Operation 'SYSVOL members' -Severity Warning -CollectionStatus $status -Message 'SYSVOL replication members could not be checked' -ErrorRecord $_
        New-CollectorRecord -Context $Context -Source 'Get-ADObject (SYSVOL members)' -CollectionStatus $status -Data ([ordered]@{ CheckType = 'SysvolMembers'; Finding = 'NotChecked'; HealthStatus = 'NotAssessed' }) -Detail (Get-ErrorSummary -ErrorRecord $_)
    }
}

Export-ModuleMember -Function ConvertTo-StaleUtcDate, ConvertTo-StaleGuidString, Get-StaleAgeDays, Get-WorseHealth, Test-DeletedObjectReference, ConvertTo-StaleHostKey,
New-StaleCandidate, Find-StaleCandidate, Get-StaleDcAssessment, Get-StaleDnsRecordAssessment, ConvertFrom-StaleDnsRecord, Get-StaleDcComputerAccounts, Get-StaleDcComputerAccountsViaLdap,
Get-StaleSitesObjects, Get-StaleReplicationEvidence, Get-StaleFsmoHolders, Test-StaleCandidateReachability, Get-StaleDnsServerForDomain,
Get-StaleDnsRecordRows, Get-StaleSysvolMemberRows, Get-StaleDcMetadata
