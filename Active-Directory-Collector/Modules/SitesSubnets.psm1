#Requires -Version 5.1
<#
    SitesSubnets.psm1 - sites, subnets, site links and bridges (plan sections 15, 16, 17).

    Primary sources: Get-ADReplicationSite, Get-ADReplicationSubnet,
    Get-ADReplicationSiteLink, Get-ADReplicationSiteLinkBridge and Get-ADObject for the IP
    inter-site transport options. Raw evidence: repadmin /bridgeheads * /verbose and
    repadmin /istg *.
    Sites without DCs or subnets, and DC/subnet/site mismatches, are observations for
    assessment, not faults.
#>

Import-Module (Join-Path -Path $PSScriptRoot -ChildPath 'Core.psm1')
Import-Module (Join-Path -Path $PSScriptRoot -ChildPath 'NativeTools.psm1')

function Get-SiteLinkOptionNames {
    <#
    .SYNOPSIS
        Decodes site link options: 0x1 USE_NOTIFY (change notification), 0x2 TWOWAY_SYNC,
        0x4 DISABLE_COMPRESSION.
    #>
    [CmdletBinding()]
    param([AllowNull()] $Options)
    $names = @()
    if ($null -eq $Options -or [string]$Options -eq '') { return , $names }
    $value = [long]$Options
    if (($value -band 1) -ne 0) { $names += 'USE_NOTIFY' }
    if (($value -band 2) -ne 0) { $names += 'TWOWAY_SYNC' }
    if (($value -band 4) -ne 0) { $names += 'DISABLE_COMPRESSION' }
    $rest = $value -band (-bnot [long]7)
    if ($rest -ne 0) { $names += ('UNKNOWN_0x{0:X}' -f $rest) }
    , $names
}

function New-CmdletNotAvailableRecord {
    <#
    .SYNOPSIS
        A NotTested record for a check whose cmdlet does not exist on this host (the
        Get-ADReplication* topology cmdlets ship with Windows Server 2012 and later).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [hashtable]$Context,
        [Parameter(Mandatory = $true)] [string]$Cmdlet,
        [System.Collections.IDictionary]$Data = ([ordered]@{})
    )
    $Data['HealthStatus'] = 'NotAssessed'
    New-CollectorRecord -Context $Context -Source $Cmdlet -CollectionStatus 'NotTested' -Domain $Context.Environment.ForestRootDomain -SourceServer $Context.Environment.DiscoveryServer -Data $Data -Detail ($Cmdlet + ' is not available on this host (it ships with Windows Server 2012 and later); not collected')
}

function Get-SiteInventory {
    <# .SYNOPSIS Builds 08-Sites.csv. #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] [hashtable]$Context)

    $server = $Context.Environment.DiscoveryServer
    $cmdletAvailable = Test-CollectorCommand -Context $Context -Name 'Get-ADReplicationSite'
    $sites = @()
    if ($cmdletAvailable) {
        $sites = @(Get-ADReplicationSite -Filter '*' -Properties '*' -Server $server -ErrorAction Stop)
        Add-RawJsonEvidence -Context $Context -RelativePath 'Get-ADReplicationSite.json' -InputObject @($sites) -Source ('Get-ADReplicationSite -Filter * -Properties * -Server ' + $server) -Module 'SitesSubnets'
    }
    $links = @()
    if ($cmdletAvailable) {
        try { $links = @(Get-ADReplicationSiteLink -Filter '*' -Properties 'SitesIncluded' -Server $server -ErrorAction Stop) }
        catch { Write-CollectorLog -Context $Context -Level WARN -Module 'SitesSubnets' -Message ('Site links for the site cross-reference: ' + (Get-ErrorSummary -ErrorRecord $_)) }
    }

    try {
        $istg = Invoke-ReadOnlyNativeTool -Tool 'repadmin' -Arguments @('/istg', '*') -TimeoutSeconds 300 -Context $Context
        if ($istg.Available) { Add-RawEvidence -Context $Context -RelativePath 'repadmin-istg.txt' -Lines (Get-NativeEvidenceLines -Result $istg) -Source 'repadmin /istg *' -Module 'SitesSubnets' }
    }
    catch { }

    if (-not $cmdletAvailable) {
        New-CmdletNotAvailableRecord -Context $Context -Cmdlet 'Get-ADReplicationSite'
        return
    }

    foreach ($site in $sites) {
        $siteName = [string]$site.Name
        $siteDN = [string]$site.DistinguishedName
        $dcs = @($Context.Environment.DomainControllers | Where-Object { $_.Site -eq $siteName } | ForEach-Object { $_.HostName })
        $subnets = @($site.Subnets | ForEach-Object { Get-RdnValue -DistinguishedName ([string]$_) -Index 0 })
        $siteLinks = @($links | Where-Object { @($_.SitesIncluded | ForEach-Object { [string]$_ }) -contains $siteDN } | ForEach-Object { [string]$_.Name })
        $observations = @()
        if ($dcs.Count -eq 0) { $observations += 'No Domain Controllers in this site (in-scope domains)' }
        if ($subnets.Count -eq 0) { $observations += 'No subnets associated with this site' }
        if ($siteLinks.Count -eq 0) { $observations += 'Site is not in any site link' }
        $health = 'Healthy'
        if ($observations.Count -gt 0) { $health = 'Observation' }

        New-CollectorRecord -Context $Context -Source 'Get-ADReplicationSite' -Domain $Context.Environment.ForestRootDomain -SourceServer $server -Data ([ordered]@{
                SiteName                                  = $siteName
                Description                               = [string](Get-PropertyValue -InputObject $site -Name 'Description')
                Location                                  = [string](Get-PropertyValue -InputObject $site -Name 'Location')
                DistinguishedName                         = $siteDN
                DomainControllers                         = $dcs
                DomainControllerCount                     = $dcs.Count
                Subnets                                   = $subnets
                SubnetCount                               = $subnets.Count
                SiteLinks                                 = $siteLinks
                InterSiteTopologyGenerator                = [string](Get-PropertyValue -InputObject $site -Name 'InterSiteTopologyGenerator')
                AutomaticInterSiteTopologyGenerationEnabled = (Get-PropertyValue -InputObject $site -Name 'AutomaticInterSiteTopologyGenerationEnabled')
                AutomaticTopologyGenerationEnabled        = (Get-PropertyValue -InputObject $site -Name 'AutomaticTopologyGenerationEnabled')
                RedundantServerTopologyEnabled            = (Get-PropertyValue -InputObject $site -Name 'RedundantServerTopologyEnabled')
                ScheduleHashingEnabled                    = (Get-PropertyValue -InputObject $site -Name 'ScheduleHashingEnabled')
                TopologyCleanupEnabled                    = (Get-PropertyValue -InputObject $site -Name 'TopologyCleanupEnabled')
                TopologyMinimumHopsEnabled                = (Get-PropertyValue -InputObject $site -Name 'TopologyMinimumHopsEnabled')
                UniversalGroupCachingEnabled              = (Get-PropertyValue -InputObject $site -Name 'UniversalGroupCachingEnabled')
                WindowsServer2000BridgeheadSelectionMethodEnabled = (Get-PropertyValue -InputObject $site -Name 'WindowsServer2000BridgeheadSelectionMethodEnabled')
                WindowsServer2003KCCBehaviorEnabled       = (Get-PropertyValue -InputObject $site -Name 'WindowsServer2003KCCBehaviorEnabled')
                WhenCreatedUtc                            = (ConvertTo-IsoUtcString -Value (Get-PropertyValue -InputObject $site -Name 'whenCreated'))
                HealthStatus                              = $health
            }) -Detail ($observations -join '; ')
    }
}

function Find-BestSubnetMatch {
    <# .SYNOPSIS Returns the most specific (longest prefix) subnet that contains an address, or $null. #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [string]$IPAddress,
        [AllowEmptyCollection()] [object[]]$Subnets
    )
    $best = $null
    $bestLength = -1
    foreach ($subnet in @($Subnets)) {
        $name = [string]$subnet.Name
        if ($name -notmatch '/(\d+)$') { continue }
        $length = [int]$Matches[1]
        $inside = Test-IPAddressInSubnet -IPAddress $IPAddress -Subnet $name
        if ($inside -eq $true -and $length -gt $bestLength) { $best = $subnet; $bestLength = $length }
    }
    $best
}

function Get-SubnetInventory {
    <#
    .SYNOPSIS
        Builds 09-Subnets.csv: one Subnet row per AD subnet, plus one DCAddressMapping row
        per DC address showing the matching subnet and whether its site matches the DC site.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] [hashtable]$Context)

    $server = $Context.Environment.DiscoveryServer
    if (-not (Test-CollectorCommand -Context $Context -Name 'Get-ADReplicationSubnet')) {
        New-CmdletNotAvailableRecord -Context $Context -Cmdlet 'Get-ADReplicationSubnet' -Data ([ordered]@{ RecordType = 'Subnet' })
        return
    }
    $subnets = @(Get-ADReplicationSubnet -Filter '*' -Properties '*' -Server $server -ErrorAction Stop)
    Add-RawJsonEvidence -Context $Context -RelativePath 'Get-ADReplicationSubnet.json' -InputObject @($subnets) -Source ('Get-ADReplicationSubnet -Filter * -Properties * -Server ' + $server) -Module 'SitesSubnets'
    $normalised = @()
    foreach ($subnet in $subnets) {
        $siteName = Get-RdnValue -DistinguishedName ([string](Get-PropertyValue -InputObject $subnet -Name 'Site')) -Index 0
        $name = [string]$subnet.Name
        $family = 'IPv4'
        if ($name.Contains(':')) { $family = 'IPv6' }
        $observation = ''
        $health = 'Healthy'
        if (-not $siteName) { $observation = 'Subnet is not associated with a site'; $health = 'Observation' }
        $normalised += [pscustomobject]@{ Name = $name; Site = $siteName }
        New-CollectorRecord -Context $Context -Source 'Get-ADReplicationSubnet' -Domain $Context.Environment.ForestRootDomain -SourceServer $server -Data ([ordered]@{
                RecordType    = 'Subnet'
                Subnet        = $name
                AddressFamily = $family
                Site          = $siteName
                Location      = [string](Get-PropertyValue -InputObject $subnet -Name 'Location')
                Description   = [string](Get-PropertyValue -InputObject $subnet -Name 'Description')
                HealthStatus  = $health
            }) -Detail $observation
    }

    foreach ($dc in @(Get-InScopeDomainControllers -Context $Context)) {
        $addresses = @()
        if ($dc.IPv4Address) { $addresses += $dc.IPv4Address }
        if ($dc.IPv6Address) { $addresses += $dc.IPv6Address }
        foreach ($address in $addresses) {
            $match = Find-BestSubnetMatch -IPAddress $address -Subnets $normalised
            $health = 'Healthy'
            $detail = ''
            $matchedSubnet = ''
            $matchedSite = ''
            $siteMatches = ''
            if ($null -eq $match) {
                $health = 'Observation'
                $detail = 'DC address is not inside any AD subnet'
            }
            else {
                $matchedSubnet = $match.Name
                $matchedSite = $match.Site
                $siteMatches = ($match.Site -eq $dc.Site)
                if (-not $siteMatches) { $health = 'Observation'; $detail = 'Subnet site differs from the DC site' }
            }
            New-CollectorRecord -Context $Context -Source 'Get-ADDomainController; Get-ADReplicationSubnet' -Domain $dc.Domain -SourceServer $dc.HostName -Data ([ordered]@{
                    RecordType       = 'DCAddressMapping'
                    Subnet           = $matchedSubnet
                    Site             = $matchedSite
                    DomainController = $dc.HostName
                    DCAddress        = $address
                    DCSite           = $dc.Site
                    SiteMatchesDC    = $siteMatches
                    HealthStatus     = $health
                }) -Detail $detail
        }
    }
}

function Get-SiteLinkInventory {
    <#
    .SYNOPSIS
        Builds 10-Site-Links.csv: site links, site link bridges and the IP transport
        setting "bridge all site links" (options bit 0x2 NTDSTRANSPORT_OPT_BRIDGES_REQUIRED
        set means bridging all site links is disabled).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] [hashtable]$Context)

    $server = $Context.Environment.DiscoveryServer
    $root = $Context.Environment.ForestRootDomain
    if (Test-CollectorCommand -Context $Context -Name 'Get-ADReplicationSiteLink') {
        $links = @(Get-ADReplicationSiteLink -Filter '*' -Properties '*' -Server $server -ErrorAction Stop)
        Add-RawJsonEvidence -Context $Context -RelativePath 'Get-ADReplicationSiteLink.json' -InputObject @($links) -Source ('Get-ADReplicationSiteLink -Filter * -Properties * -Server ' + $server) -Module 'SitesSubnets'
        foreach ($link in $links) {
            $options = Get-PropertyValue -InputObject $link -Name 'Options'
            if ($null -eq $options) { $options = Get-PropertyValue -InputObject $link -Name 'options' }
            $optionNames = Get-SiteLinkOptionNames -Options $options
            $schedule = Get-PropertyValue -InputObject $link -Name 'ReplicationSchedule'
            $rawSchedule = Get-PropertyValue -InputObject $link -Name 'schedule'
            $sites = @($link.SitesIncluded | ForEach-Object { Get-RdnValue -DistinguishedName ([string]$_) -Index 0 })
            $health = 'Healthy'
            $detail = ''
            if ($sites.Count -lt 2) { $health = 'Observation'; $detail = 'Site link includes fewer than two sites' }
            New-CollectorRecord -Context $Context -Source 'Get-ADReplicationSiteLink' -Domain $root -SourceServer $server -Data ([ordered]@{
                    RecordType                    = 'SiteLink'
                    Name                          = [string]$link.Name
                    SitesIncluded                 = $sites
                    Cost                          = (Get-PropertyValue -InputObject $link -Name 'Cost')
                    ReplicationFrequencyInMinutes = (Get-PropertyValue -InputObject $link -Name 'ReplicationFrequencyInMinutes')
                    InterSiteTransportProtocol    = [string](Get-PropertyValue -InputObject $link -Name 'InterSiteTransportProtocol')
                    OptionsRaw                    = $options
                    OptionsDecoded                = $optionNames
                    ChangeNotificationEnabled     = ($optionNames -contains 'USE_NOTIFY')
                    HasSchedule                   = ($null -ne $schedule -or $null -ne $rawSchedule)
                    ScheduleRaw                   = $rawSchedule
                    Description                   = [string](Get-PropertyValue -InputObject $link -Name 'Description')
                    HealthStatus                  = $health
                }) -Detail $detail
        }

        try {
            $bridges = @(Get-ADReplicationSiteLinkBridge -Filter '*' -Properties '*' -Server $server -ErrorAction Stop)
            Add-RawJsonEvidence -Context $Context -RelativePath 'Get-ADReplicationSiteLinkBridge.json' -InputObject @($bridges) -Source ('Get-ADReplicationSiteLinkBridge -Filter * -Properties * -Server ' + $server) -Module 'SitesSubnets'
            foreach ($bridge in $bridges) {
                New-CollectorRecord -Context $Context -Source 'Get-ADReplicationSiteLinkBridge' -Domain $root -SourceServer $server -Data ([ordered]@{
                        RecordType                 = 'SiteLinkBridge'
                        Name                       = [string]$bridge.Name
                        SiteLinksIncluded          = @($bridge.SiteLinksIncluded | ForEach-Object { Get-RdnValue -DistinguishedName ([string]$_) -Index 0 })
                        InterSiteTransportProtocol = [string](Get-PropertyValue -InputObject $bridge -Name 'InterSiteTransportProtocol')
                        HealthStatus               = 'Healthy'
                    })
            }
        }
        catch {
            $status = Get-ErrorCollectionStatus -ErrorRecord $_
            New-CollectorRecord -Context $Context -Source 'Get-ADReplicationSiteLinkBridge' -CollectionStatus $status -Domain $root -SourceServer $server -Data ([ordered]@{ RecordType = 'SiteLinkBridge'; HealthStatus = 'NotAssessed' }) -Detail (Get-ErrorSummary -ErrorRecord $_)
        }
    }
    else {
        New-CmdletNotAvailableRecord -Context $Context -Cmdlet 'Get-ADReplicationSiteLink' -Data ([ordered]@{ RecordType = 'SiteLink' })
        New-CmdletNotAvailableRecord -Context $Context -Cmdlet 'Get-ADReplicationSiteLinkBridge' -Data ([ordered]@{ RecordType = 'SiteLinkBridge' })
    }

    $transportDN = 'CN=IP,CN=Inter-Site Transports,CN=Sites,' + $Context.Environment.ConfigurationNC
    try {
        $transport = Get-ADObject -Identity $transportDN -Properties 'options' -Server $server -ErrorAction Stop
        Add-RawJsonEvidence -Context $Context -RelativePath 'Get-ADObject-IPTransport.json' -InputObject $transport -Source ('Get-ADObject ' + $transportDN + ' -Properties options -Server ' + $server) -Module 'SitesSubnets'
        $transportOptions = Get-PropertyValue -InputObject $transport -Name 'options'
        $bridgesRequired = ($null -ne $transportOptions -and ([long]$transportOptions -band 2) -ne 0)
        New-CollectorRecord -Context $Context -Source 'Get-ADObject (CN=IP,CN=Inter-Site Transports)' -Domain $root -SourceServer $server -Data ([ordered]@{
                RecordType          = 'TransportSettings'
                Name                = 'IP'
                OptionsRaw          = $transportOptions
                BridgeAllSiteLinks  = (-not $bridgesRequired)
                HealthStatus        = 'Healthy'
            })
    }
    catch {
        New-CollectorRecord -Context $Context -Source 'Get-ADObject (CN=IP,CN=Inter-Site Transports)' -CollectionStatus (Get-ErrorCollectionStatus -ErrorRecord $_) -Domain $root -SourceServer $server -Data ([ordered]@{ RecordType = 'TransportSettings'; Name = 'IP'; HealthStatus = 'NotAssessed' }) -Detail (Get-ErrorSummary -ErrorRecord $_)
    }

    try {
        $bridgeheads = Invoke-ReadOnlyNativeTool -Tool 'repadmin' -Arguments @('/bridgeheads', '*', '/verbose') -TimeoutSeconds 300 -Context $Context
        if ($bridgeheads.Available) { Add-RawEvidence -Context $Context -RelativePath 'repadmin-bridgeheads.txt' -Lines (Get-NativeEvidenceLines -Result $bridgeheads) -Source 'repadmin /bridgeheads * /verbose' -Module 'SitesSubnets' }
    }
    catch { }
}

Export-ModuleMember -Function Get-SiteLinkOptionNames, Get-SiteInventory, Find-BestSubnetMatch, Get-SubnetInventory, Get-SiteLinkInventory
