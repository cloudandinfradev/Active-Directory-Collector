#Requires -Version 5.1
<#
    DomainControllers.psm1 - Domain Controller discovery, inventory, remote CIM data,
    port reachability and LDAPS certificate checks (plan sections 12 and 6.3).

    Primary source: Get-ADDomainController (OS data comes from AD, so it survives CIM
    failures). Fallback when AD Web Services is unavailable: LDAP through
    System.DirectoryServices. Remote CIM: WSMan first, then DCOM.
#>

Import-Module (Join-Path -Path $PSScriptRoot -ChildPath 'Core.psm1')

$script:DcServiceNames = @('NTDS', 'Netlogon', 'KDC', 'DFSR', 'NtFrs', 'DNS', 'W32Time', 'ADWS', 'IsmServ')

# Ports checked on every DC (plan section 12). Keys are strings to avoid positional
# indexing on ordered dictionaries.
$script:DcPortList = @(53, 88, 135, 389, 445, 464, 636, 3268, 3269, 5985, 9389)
$script:DcPortNames = @{
    '53'   = 'DNS'
    '88'   = 'Kerberos'
    '135'  = 'RPC Endpoint Mapper'
    '389'  = 'LDAP'
    '445'  = 'SMB'
    '464'  = 'Kerberos password change'
    '636'  = 'LDAPS'
    '3268' = 'Global Catalog'
    '3269' = 'Global Catalog over SSL'
    '5985' = 'WinRM (HTTP)'
    '9389' = 'AD Web Services'
}

function ConvertTo-DcDescriptor {
    <# .SYNOPSIS Builds the internal DC descriptor from a Get-ADDomainController object. #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] $DomainController,
        [string]$Source = 'Get-ADDomainController'
    )
    $dc = $DomainController
    [pscustomobject]@{
        Name                   = ([string]$dc.Name).ToUpperInvariant()
        HostName               = ([string]$dc.HostName).ToLowerInvariant()
        Domain                 = ([string]$dc.Domain).ToLowerInvariant()
        Forest                 = ([string]$dc.Forest).ToLowerInvariant()
        Site                   = [string]$dc.Site
        IPv4Address            = [string]$dc.IPv4Address
        IPv6Address            = [string]$dc.IPv6Address
        IsGlobalCatalog        = [bool]$dc.IsGlobalCatalog
        IsReadOnly             = [bool]$dc.IsReadOnly
        OperationMasterRoles   = @($dc.OperationMasterRoles | ForEach-Object { [string]$_ })
        OperatingSystem        = [string]$dc.OperatingSystem
        OperatingSystemVersion = [string]$dc.OperatingSystemVersion
        ComputerObjectDN       = [string]$dc.ComputerObjectDN
        NTDSSettingsObjectDN   = [string]$dc.NTDSSettingsObjectDN
        ServerObjectDN         = [string]$dc.ServerObjectDN
        DiscoverySource        = $Source
        AdwsReachable          = $null
        CimStatus              = 'NotTested'
        CimProtocol            = ''
        CimDetail              = ''
    }
}

function Find-DomainControllersViaLdap {
    <#
    .SYNOPSIS
        LDAP fallback for DC discovery when AD Web Services cannot be used for a domain.
        Finds computer objects with primaryGroupID 516 (writable DC) or 521 (RODC).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [hashtable]$Context,
        [Parameter(Mandatory = $true)] [string]$Domain
    )

    $domainDN = ConvertTo-DomainDN -DomainName $Domain
    $timeout = [int](Get-OptionValue -Context $Context -Name 'TimeoutSeconds' -Default 60)
    $computers = @(Invoke-LdapSearch -Server $Domain -SearchBase $domainDN -LdapFilter '(&(objectCategory=computer)(|(primaryGroupID=516)(primaryGroupID=521)))' -Properties @('name', 'dNSHostName', 'operatingSystem', 'operatingSystemVersion', 'primaryGroupID', 'serverReferenceBL', 'distinguishedName') -TimeoutSeconds $timeout)
    Add-RawJsonEvidence -Context $Context -RelativePath ('Get-ADDomainController\' + $Domain + '-ldap.json') -InputObject @($computers) -Source ('LDAP (fallback) DC computer objects -Server ' + $Domain) -Module 'DomainControllers'

    foreach ($computer in $computers) {
        $hostName = ([string]$computer.dNSHostName).ToLowerInvariant()
        $serverDN = [string](@($computer.serverReferenceBL)[0])
        $ntdsDN = ''
        $isGc = $false
        if ($serverDN) {
            $ntdsDN = 'CN=NTDS Settings,' + $serverDN
            try {
                $ntds = @(Invoke-LdapSearch -Server $Domain -SearchBase $ntdsDN -Scope Base -Properties @('options') -TimeoutSeconds $timeout)
                if ($ntds.Count -gt 0 -and $null -ne $ntds[0].options) { $isGc = (([int]$ntds[0].options) -band 1) -eq 1 }
            }
            catch { }
        }
        $ipv4 = ''
        try {
            if (Test-CollectorCommand -Context $Context -Name 'Resolve-DnsName') {
                $a = @(Resolve-DnsName -Name $hostName -Type A -DnsOnly -ErrorAction Stop | Where-Object { [string]$_.Type -eq 'A' })
                if ($a.Count -gt 0) { $ipv4 = [string]$a[0].IPAddress }
            }
            elseif (Test-FullLanguageMode) {
                # Windows Server 2008 R2 host: the system resolver instead of Resolve-DnsName.
                $ipv4 = [string](@(Resolve-HostNameViaSystem -HostName $hostName | Where-Object { $_ -match '^\d+\.\d+\.\d+\.\d+$' }) | Select-Object -First 1)
            }
        }
        catch { }

        [pscustomobject]@{
            Name                   = ([string]$computer.name).ToUpperInvariant()
            HostName               = $hostName
            Domain                 = $Domain.ToLowerInvariant()
            Forest                 = ([string]$Context.Environment.Forest).ToLowerInvariant()
            Site                   = (Get-RdnValue -DistinguishedName $serverDN -Index 2)
            IPv4Address            = $ipv4
            IPv6Address            = ''
            IsGlobalCatalog        = $isGc
            IsReadOnly             = ([int]$computer.primaryGroupID -eq 521)
            OperationMasterRoles   = @()
            OperatingSystem        = [string]$computer.operatingSystem
            OperatingSystemVersion = [string]$computer.operatingSystemVersion
            ComputerObjectDN       = [string]$computer.distinguishedName
            NTDSSettingsObjectDN   = $ntdsDN
            ServerObjectDN         = $serverDN
            DiscoverySource        = 'LDAP'
            AdwsReachable          = $null
            CimStatus              = 'NotTested'
            CimProtocol            = ''
            CimDetail              = ''
        }
    }
}

function Find-ForestDomainControllers {
    <#
    .SYNOPSIS
        Discovers every DC in each in-scope domain with Get-ADDomainController -Filter *,
        falling back to LDAP for a domain where the AD module fails.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] [hashtable]$Context)

    foreach ($domain in @($Context.Environment.Domains)) {
        try {
            $dcs = @(Get-ADDomainController -Filter '*' -Server $domain -ErrorAction Stop)
            Add-RawJsonEvidence -Context $Context -RelativePath ('Get-ADDomainController\' + $domain + '.json') -InputObject @($dcs) -Source ('Get-ADDomainController -Filter * -Server ' + $domain) -Module 'DomainControllers'
            foreach ($dc in $dcs) { ConvertTo-DcDescriptor -DomainController $dc -Source 'Get-ADDomainController' }
        }
        catch {
            $status = Get-ErrorCollectionStatus -ErrorRecord $_
            Add-CollectionIssue -Context $Context -Module 'DomainControllers' -Target $domain -Operation 'Get-ADDomainController -Filter *' -Severity Warning -CollectionStatus $status -Message 'DC discovery through the ActiveDirectory module failed; trying LDAP' -ErrorRecord $_
            try {
                Find-DomainControllersViaLdap -Context $Context -Domain $domain
            }
            catch {
                Add-CollectionIssue -Context $Context -Module 'DomainControllers' -Target $domain -Operation 'LDAP DC discovery' -Severity Error -CollectionStatus (Get-ErrorCollectionStatus -ErrorRecord $_) -Message 'DC discovery through LDAP also failed' -ErrorRecord $_
            }
        }
    }
}

function New-DcCimSession {
    <#
    .SYNOPSIS
        Opens a CIM session to a DC over WSMan, falling back to DCOM, and confirms it with a
        Win32_OperatingSystem read. Returns an object with Session, Protocol, Status and
        Detail. Never throws.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [string]$ComputerName,
        [int]$TimeoutSeconds = 60
    )

    $details = @()
    $lastStatus = 'Failed'
    foreach ($protocol in @('Wsman', 'Dcom')) {
        $session = $null
        try {
            $option = New-CimSessionOption -Protocol $protocol
            $session = New-CimSession -ComputerName $ComputerName -SessionOption $option -OperationTimeoutSec $TimeoutSeconds -ErrorAction Stop
            $null = Get-CimInstance -CimSession $session -ClassName Win32_OperatingSystem -OperationTimeoutSec $TimeoutSeconds -ErrorAction Stop
            return [pscustomobject]@{ Session = $session; Protocol = $protocol; Status = 'Success'; Detail = (($details + ('Connected over ' + $protocol)) -join '; ') }
        }
        catch {
            $lastStatus = Get-ErrorCollectionStatus -ErrorRecord $_
            $details += ($protocol + ': ' + (Get-ErrorSummary -ErrorRecord $_))
            if ($null -ne $session) { try { Remove-CimSession -CimSession $session -ErrorAction SilentlyContinue } catch { } }
        }
    }
    [pscustomobject]@{ Session = $null; Protocol = ''; Status = $lastStatus; Detail = ($details -join '; ') }
}

function Get-DcCimSession {
    <# .SYNOPSIS Returns the open CIM session for a DC host name, or $null. #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [hashtable]$Context,
        [Parameter(Mandatory = $true)] [string]$HostName
    )
    $key = $HostName.ToLowerInvariant()
    if ($Context.CimSessions.ContainsKey($key)) {
        $entry = $Context.CimSessions[$key]
        if ($null -ne $entry -and $entry.Status -eq 'Success') { return $entry.Session }
    }
    $null
}

function Get-DcHostData {
    <#
    .SYNOPSIS
        Reads OS, service, share and network adapter data from a DC over its CIM session.
        Each class is read separately so one failure does not lose the others. The result
        is stored in $Context.DcHostData for the SYSVOL and DNS client modules.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [hashtable]$Context,
        [Parameter(Mandatory = $true)] $DomainController
    )

    $hostKey = $DomainController.HostName.ToLowerInvariant()
    $data = @{ Status = 'NotTested'; Detail = ''; OS = $null; Services = @{}; RawServices = @(); Shares = @(); Nics = @(); Errors = @() }
    $session = Get-DcCimSession -Context $Context -HostName $hostKey
    if ($null -eq $session) {
        $data.Status = 'NotAvailable'
        if ($Context.CimSessions.ContainsKey($hostKey)) {
            $data.Status = $Context.CimSessions[$hostKey].Status
            $data.Detail = $Context.CimSessions[$hostKey].Detail
        }
        elseif (Get-OptionValue -Context $Context -Name 'SkipRemoteCim' -Default $false) {
            $data.Status = 'NotTested'
            $data.Detail = 'Remote CIM skipped (-SkipRemoteCim)'
        }
        $Context.DcHostData[$hostKey] = $data
        return $data
    }

    $timeout = [int](Get-OptionValue -Context $Context -Name 'TimeoutSeconds' -Default 60)
    $okCount = 0
    try {
        $data.OS = Get-CimInstance -CimSession $session -ClassName Win32_OperatingSystem -OperationTimeoutSec $timeout -ErrorAction Stop | Select-Object -First 1
        $okCount++
    }
    catch { $data.Errors += ('Win32_OperatingSystem: ' + (Get-ErrorSummary -ErrorRecord $_)) }

    try {
        $filter = (($script:DcServiceNames | ForEach-Object { "Name='" + $_ + "'" }) -join ' OR ')
        $data.RawServices = @(Get-CimInstance -CimSession $session -ClassName Win32_Service -Filter $filter -OperationTimeoutSec $timeout -ErrorAction Stop)
        foreach ($service in $data.RawServices) {
            $data.Services[[string]$service.Name] = [pscustomobject]@{ State = [string]$service.State; StartMode = [string]$service.StartMode }
        }
        $okCount++
    }
    catch { $data.Errors += ('Win32_Service: ' + (Get-ErrorSummary -ErrorRecord $_)) }

    try {
        $data.Shares = @(Get-CimInstance -CimSession $session -ClassName Win32_Share -Filter "Name='SYSVOL' OR Name='NETLOGON'" -OperationTimeoutSec $timeout -ErrorAction Stop)
        $okCount++
    }
    catch { $data.Errors += ('Win32_Share: ' + (Get-ErrorSummary -ErrorRecord $_)) }

    try {
        $data.Nics = @(Get-CimInstance -CimSession $session -ClassName Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True' -OperationTimeoutSec $timeout -ErrorAction Stop)
        $okCount++
    }
    catch { $data.Errors += ('Win32_NetworkAdapterConfiguration: ' + (Get-ErrorSummary -ErrorRecord $_)) }

    if ($okCount -eq 4) { $data.Status = 'Success' }
    elseif ($okCount -gt 0) { $data.Status = 'Partial' }
    else { $data.Status = 'Failed' }
    $data.Detail = ($data.Errors -join '; ')
    $Context.DcHostData[$hostKey] = $data
    $data
}

function Get-ServiceStateText {
    <# .SYNOPSIS Formats a service as State/StartMode or NotInstalled. #>
    [CmdletBinding()]
    param($HostData, [string]$Name)
    if ($null -eq $HostData -or $HostData.Status -eq 'NotAvailable' -or $HostData.Status -eq 'NotTested' -or $HostData.Status -eq 'AccessDenied' -or ($HostData.Status -eq 'Failed' -and $HostData.Services.Count -eq 0)) { return '' }
    if ($HostData.Services.ContainsKey($Name)) {
        $service = $HostData.Services[$Name]
        return ($service.State + '/' + $service.StartMode)
    }
    'NotInstalled'
}

function Get-DcServiceHealth {
    <#
    .SYNOPSIS
        Health from service states: Warning when a core DC service that is installed is not
        running; NotAssessed when service data was not collected.
    #>
    [CmdletBinding()]
    param($HostData)
    if ($null -eq $HostData -or $HostData.Services.Count -eq 0) { return [pscustomobject]@{ Health = 'NotAssessed'; Detail = '' } }
    $notRunning = @()
    foreach ($name in @('NTDS', 'Netlogon', 'KDC', 'W32Time', 'ADWS', 'DNS', 'DFSR', 'IsmServ')) {
        if ($HostData.Services.ContainsKey($name)) {
            $service = $HostData.Services[$name]
            if ($service.State -ne 'Running' -and $service.StartMode -ne 'Disabled') { $notRunning += $name }
            elseif ($service.State -ne 'Running' -and $name -in @('NTDS', 'Netlogon', 'KDC')) { $notRunning += $name }
        }
    }
    if ($notRunning.Count -gt 0) { return [pscustomobject]@{ Health = 'Warning'; Detail = ('Service not running: ' + ($notRunning -join ', ')) } }
    [pscustomobject]@{ Health = 'Healthy'; Detail = '' }
}

function Get-SitesServerObjects {
    <#
    .SYNOPSIS
        Returns server objects under CN=Sites that have an NTDS Settings child, i.e. the DCs
        known to the Sites configuration.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] [hashtable]$Context)
    $configNC = $Context.Environment.ConfigurationNC
    $server = $Context.Environment.DiscoveryServer
    $sitesDN = 'CN=Sites,' + $configNC
    $servers = @(Get-ADObject -SearchBase $sitesDN -LDAPFilter '(objectClass=server)' -Properties 'dNSHostName', 'serverReference' -Server $server -ErrorAction Stop)
    $ntds = @(Get-ADObject -SearchBase $sitesDN -LDAPFilter '(objectClass=nTDSDSA)' -Server $server -ErrorAction Stop)
    Add-RawJsonEvidence -Context $Context -RelativePath 'Sites-Server-Objects.json' -InputObject ([ordered]@{ Servers = $servers; NtdsSettings = $ntds }) -Source ('Get-ADObject (server and nTDSDSA objects under ' + $sitesDN + ') -Server ' + $server) -Module 'DomainControllers'
    $parents = @{}
    foreach ($n in $ntds) {
        $dn = [string]$n.DistinguishedName
        $comma = $dn.IndexOf(',CN=')
        if ($comma -gt 0) { $parents[$dn.Substring($comma + 1).ToLowerInvariant()] = $dn }
    }
    foreach ($s in $servers) {
        $dn = [string]$s.DistinguishedName
        $hasNtds = $parents.ContainsKey($dn.ToLowerInvariant())
        [pscustomobject]@{
            Name            = ([string]$s.Name).ToUpperInvariant()
            DNSHostName     = ([string](Get-PropertyValue -InputObject $s -Name 'dNSHostName')).ToLowerInvariant()
            ServerReference = [string](Get-PropertyValue -InputObject $s -Name 'serverReference')
            Site            = (Get-RdnValue -DistinguishedName $dn -Index 2)
            HasNtdsSettings = $hasNtds
            DistinguishedName = $dn
        }
    }
}

function Get-OsBuildFromVersion {
    <# .SYNOPSIS Extracts the build from an AD operatingSystemVersion such as "10.0 (20348)". #>
    [CmdletBinding()]
    param([AllowEmptyString()] [string]$Version)
    if ($Version -match '\((\d+)\)') { return $Matches[1] }
    if ($Version -match '^\d+\.\d+\.(\d+)') { return $Matches[1] }
    ''
}

function Get-DomainControllerInventory {
    <#
    .SYNOPSIS
        Builds 05-Domain-Controllers.csv: one row per discovered DC, enriched with remote
        CIM data where available, plus observation rows for DCs found only in the Sites
        container.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] [hashtable]$Context)

    $sitesServers = @()
    $sitesStatus = 'Success'
    try { $sitesServers = @(Get-SitesServerObjects -Context $Context) }
    catch {
        $sitesStatus = Get-ErrorCollectionStatus -ErrorRecord $_
        Add-CollectionIssue -Context $Context -Module 'DomainControllers' -Operation 'Sites server objects' -Severity Warning -CollectionStatus $sitesStatus -Message 'Could not read server objects under CN=Sites for the cross-check' -ErrorRecord $_
    }
    $sitesByHost = @{}
    foreach ($s in $sitesServers) { if ($s.DNSHostName) { $sitesByHost[$s.DNSHostName] = $s } }

    $configServer = $Context.Environment.DiscoveryServer
    $inventoryHosts = @{}

    $progressItems = @(@(Get-InScopeDomainControllers -Context $Context))
    $progressIndex = 0
    foreach ($dc in $progressItems) {
        $progressIndex++
        Write-CollectorItemProgress -Context $Context -Activity 'Reading DC details' -Item $dc.HostName -Index $progressIndex -Total $progressItems.Count
        $inventoryHosts[$dc.HostName] = $true
        $details = @()
        $collectionStatus = 'Success'

        $computer = $null
        if ($dc.ComputerObjectDN) {
            try { $computer = Get-ADComputer -Identity $dc.ComputerObjectDN -Server $dc.Domain -Properties 'LastLogonDate', 'whenCreated' -ErrorAction Stop }
            catch { $details += ('Get-ADComputer: ' + (Get-ErrorSummary -ErrorRecord $_)); $collectionStatus = 'Partial' }
        }
        $ntds = $null
        if ($dc.NTDSSettingsObjectDN) {
            try { $ntds = Get-ADObject -Identity $dc.NTDSSettingsObjectDN -Server $configServer -Properties 'whenCreated', 'objectGUID', 'options' -ErrorAction Stop }
            catch { $details += ('NTDS Settings: ' + (Get-ErrorSummary -ErrorRecord $_)); $collectionStatus = 'Partial' }
        }

        $hostData = Get-DcHostData -Context $Context -DomainController $dc
        Add-RawJsonEvidence -Context $Context -RelativePath ('DC-Details\' + $dc.HostName + '.json') -InputObject ([ordered]@{
                ComputerObject = $computer
                NtdsSettings   = $ntds
                CimStatus      = $hostData.Status
                CimErrors      = @($hostData.Errors)
                OperatingSystem = $hostData.OS
                Services       = @($hostData.RawServices)
                Shares         = @($hostData.Shares)
                NetworkAdapters = @($hostData.Nics)
            }) -Source 'Get-ADComputer; Get-ADObject (NTDS Settings); CIM Win32_OperatingSystem, Win32_Service, Win32_Share, Win32_NetworkAdapterConfiguration' -Module 'DomainControllers'
        $os = $hostData.OS
        $osStatus = 'PartialFromADOnly'
        if ($null -ne $os) { $osStatus = 'Full' }
        if ($hostData.Status -ne 'Success') {
            $collectionStatus = 'Partial'
            $cimText = 'Remote CIM ' + $hostData.Status
            if ($hostData.Detail) { $cimText = $cimText + ': ' + $hostData.Detail }
            $details += $cimText
        }
        if ($dc.DiscoverySource -eq 'LDAP') {
            $collectionStatus = 'Partial'
            $details += 'Discovered through LDAP fallback (AD Web Services unavailable for this domain)'
        }

        $allIps = @()
        foreach ($nic in @($hostData.Nics)) { $allIps += @($nic.IPAddress) }
        $allIps = @($allIps | Where-Object { $_ } | Sort-Object -Unique)

        $shareNames = @($hostData.Shares | ForEach-Object { [string]$_.Name })
        $shareKnown = ($hostData.Status -eq 'Success' -or ($hostData.Status -eq 'Partial' -and $hostData.Detail -notmatch 'Win32_Share'))

        $sitesEntry = $null
        if ($sitesByHost.ContainsKey($dc.HostName)) { $sitesEntry = $sitesByHost[$dc.HostName] }
        $inSites = ''
        if ($sitesStatus -eq 'Success') {
            $inSites = [bool]($null -ne $sitesEntry -and $sitesEntry.HasNtdsSettings)
            if (-not $inSites) { $details += 'No server object with NTDS Settings under CN=Sites for this DC (possible metadata left behind)' }
        }

        $health = Get-DcServiceHealth -HostData $hostData
        $healthStatus = $health.Health
        if ($health.Detail) { $details += $health.Detail }
        if ($inSites -eq $false -and $healthStatus -eq 'Healthy') { $healthStatus = 'Observation' }

        $lastBoot = Get-PropertyValue -InputObject $os -Name 'LastBootUpTime'
        $uptime = ''
        if ($lastBoot -is [datetime]) { $uptime = [Math]::Round(((Get-Date) - $lastBoot).TotalDays, 1) }

        $dnsRole = ''
        if ($hostData.Services.Count -gt 0) { $dnsRole = $hostData.Services.ContainsKey('DNS') }

        $sysvolShare = ''
        $netlogonShare = ''
        if ($shareKnown) {
            $sysvolShare = ($shareNames -contains 'SYSVOL')
            $netlogonShare = ($shareNames -contains 'NETLOGON')
        }

        $data = [ordered]@{
            Name                     = $dc.Name
            HostName                 = $dc.HostName
            Site                     = $dc.Site
            IPv4Address              = $dc.IPv4Address
            IPv6Address              = $dc.IPv6Address
            AllIPAddresses           = $allIps
            IsGlobalCatalog          = $dc.IsGlobalCatalog
            IsReadOnly               = $dc.IsReadOnly
            OperationMasterRoles     = $dc.OperationMasterRoles
            OperatingSystem          = $dc.OperatingSystem
            OperatingSystemVersion   = $dc.OperatingSystemVersion
            OSBuild                  = (Get-OsBuildFromVersion -Version $dc.OperatingSystemVersion)
            OSCaptionCim             = [string](Get-PropertyValue -InputObject $os -Name 'Caption')
            OSVersionCim             = [string](Get-PropertyValue -InputObject $os -Name 'Version')
            OSInstallDateUtc         = (ConvertTo-IsoUtcString -Value (Get-PropertyValue -InputObject $os -Name 'InstallDate'))
            PromotionDateUtc         = (ConvertTo-IsoUtcString -Value (Get-PropertyValue -InputObject $ntds -Name 'whenCreated'))
            LastBootUpTimeUtc        = (ConvertTo-IsoUtcString -Value $lastBoot)
            UptimeDays               = $uptime
            DnsServerRole            = $dnsRole
            SvcNTDS                  = (Get-ServiceStateText -HostData $hostData -Name 'NTDS')
            SvcNetlogon              = (Get-ServiceStateText -HostData $hostData -Name 'Netlogon')
            SvcKDC                   = (Get-ServiceStateText -HostData $hostData -Name 'KDC')
            SvcDFSR                  = (Get-ServiceStateText -HostData $hostData -Name 'DFSR')
            SvcNtFrs                 = (Get-ServiceStateText -HostData $hostData -Name 'NtFrs')
            SvcDNS                   = (Get-ServiceStateText -HostData $hostData -Name 'DNS')
            SvcW32Time               = (Get-ServiceStateText -HostData $hostData -Name 'W32Time')
            SvcADWS                  = (Get-ServiceStateText -HostData $hostData -Name 'ADWS')
            SvcIsmServ               = (Get-ServiceStateText -HostData $hostData -Name 'IsmServ')
            SysvolShare              = $sysvolShare
            NetlogonShare            = $netlogonShare
            ComputerLastLogonDateUtc = (ConvertTo-IsoUtcString -Value (Get-PropertyValue -InputObject $computer -Name 'LastLogonDate'))
            ComputerWhenCreatedUtc   = (ConvertTo-IsoUtcString -Value (Get-PropertyValue -InputObject $computer -Name 'whenCreated'))
            NTDSSettingsObjectDN     = $dc.NTDSSettingsObjectDN
            DsaGuid                  = [string](Get-PropertyValue -InputObject $ntds -Name 'objectGUID')
            InSitesContainer         = $inSites
            DiscoverySource          = $dc.DiscoverySource
            AdwsReachable            = $dc.AdwsReachable
            CimProtocol              = $dc.CimProtocol
            CimStatus                = $hostData.Status
            OsDetailsStatus          = $osStatus
            HealthStatus             = $healthStatus
        }
        # Keep the DSA GUID on the descriptor for the DC locator checks (section 23B).
        $dc | Add-Member -NotePropertyName DsaGuid -NotePropertyValue $data.DsaGuid -Force
        $dc | Add-Member -NotePropertyName DnsServerRole -NotePropertyValue $dnsRole -Force

        $source = $dc.DiscoverySource
        if ($null -ne $os) { $source = $source + '; CIM Win32_OperatingSystem, Win32_Service, Win32_Share, Win32_NetworkAdapterConfiguration' }
        New-CollectorRecord -Context $Context -Source $source -CollectionStatus $collectionStatus -Domain $dc.Domain -SourceServer $dc.HostName -Data $data -Detail ($details -join '; ')
    }

    # Server objects with NTDS Settings for in-scope domains but no matching DC account.
    $domains = @($Context.Environment.Domains)
    foreach ($s in $sitesServers) {
        if (-not $s.HasNtdsSettings) { continue }
        if ($s.DNSHostName -and $inventoryHosts.ContainsKey($s.DNSHostName)) { continue }
        $serverDomain = ConvertTo-DomainNameFromDN -DistinguishedName $s.ServerReference
        if (-not $serverDomain -and $s.DNSHostName -and $s.DNSHostName.Contains('.')) { $serverDomain = $s.DNSHostName.Substring($s.DNSHostName.IndexOf('.') + 1) }
        if ($serverDomain -and $domains -notcontains $serverDomain) { continue }
        New-CollectorRecord -Context $Context -Source 'Get-ADObject (CN=Sites server objects)' -CollectionStatus 'Success' -Domain $serverDomain -SourceServer $configServer -Data ([ordered]@{
                Name             = $s.Name
                HostName         = $s.DNSHostName
                Site             = $s.Site
                InSitesContainer = $true
                DiscoverySource  = 'Sites container only'
                CimStatus        = 'NotTested'
                OsDetailsStatus  = 'NotAvailable'
                HealthStatus     = 'Observation'
            }) -Detail 'Server object with NTDS Settings in Sites but no matching DC computer account was discovered (possible metadata left behind)'
    }
}

function Get-LdapsCertificate {
    <#
    .SYNOPSIS
        Reads the certificate presented on TCP 636 using SslStream. The certificate is only
        inspected: validation is accepted unconditionally so expired or untrusted
        certificates can still be reported. FullLanguage only.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [string]$ComputerName,
        [int]$Port = 636,
        [int]$TimeoutMilliseconds = 5000
    )
    $client = New-Object -TypeName System.Net.Sockets.TcpClient
    try {
        $task = $client.ConnectAsync($ComputerName, $Port)
        if (-not $task.Wait($TimeoutMilliseconds)) { throw ('Connection to port ' + $Port + ' timed out') }
        $stream = $client.GetStream()
        $stream.ReadTimeout = $TimeoutMilliseconds
        $stream.WriteTimeout = $TimeoutMilliseconds
        $callback = [System.Net.Security.RemoteCertificateValidationCallback] { param($callbackSender, $callbackCertificate, $callbackChain, $callbackErrors) $true }
        $ssl = New-Object -TypeName System.Net.Security.SslStream -ArgumentList $stream, $false, $callback
        try {
            $ssl.AuthenticateAsClient($ComputerName)
            $certificate = New-Object -TypeName System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList $ssl.RemoteCertificate
            $san = ''
            foreach ($extension in $certificate.Extensions) {
                if ($extension.Oid.Value -eq '2.5.29.17') { $san = $extension.Format($false) }
            }
            [pscustomobject]@{
                Subject       = $certificate.Subject
                Issuer        = $certificate.Issuer
                NotBefore     = $certificate.NotBefore
                NotAfter      = $certificate.NotAfter
                Thumbprint    = $certificate.Thumbprint
                SubjectAltNames = $san
                SerialNumber  = $certificate.SerialNumber
                SignatureAlgorithm = [string]$certificate.SignatureAlgorithm.FriendlyName
                TlsProtocol   = [string]$ssl.SslProtocol
                CipherAlgorithm = [string]$ssl.CipherAlgorithm
                HashAlgorithm = [string]$ssl.HashAlgorithm
                KeyExchangeAlgorithm = [string]$ssl.KeyExchangeAlgorithm
                CertificateBase64 = [Convert]::ToBase64String($certificate.RawData)
            }
        }
        finally { $ssl.Dispose() }
    }
    finally { $client.Close() }
}

function Test-TlsHandshakeRefused {
    <# .SYNOPSIS True when an SslStream error means the server closed or rejected the TLS handshake. #>
    [CmdletBinding()]
    param([AllowNull()] [AllowEmptyString()] [string]$Message)
    if (-not $Message) { return $false }
    $Message -match 'forcibly closed|connection was closed|handshake failed|unexpected packet format|Authentication failed because the remote party|0 bytes from the transport stream'
}

function Test-DomainControllerPorts {
    <#
    .SYNOPSIS
        Builds 24-DC-Port-and-LDAPS-Checks.csv: TCP reachability of the AD ports on each DC
        and the LDAPS certificate expiry.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] [hashtable]$Context)

    $dcs = @(Get-InScopeDomainControllers -Context $Context)
    $targets = @()
    foreach ($dc in $dcs) {
        foreach ($port in $script:DcPortList) { $targets += [pscustomobject]@{ ComputerName = $dc.HostName; Port = [int]$port } }
    }
    $throttle = [int](Get-OptionValue -Context $Context -Name 'ThrottleLimit' -Default 8)
    $results = @(Test-TcpPortBatch -Targets $targets -TimeoutMilliseconds 3000 -ThrottleLimit ([Math]::Max(1, $throttle * 8)))
    Add-RawJsonEvidence -Context $Context -RelativePath 'DC-Port-Checks.json' -InputObject @($results) -Source 'TCP connect (Test-TcpPortBatch), 3000 ms timeout' -Module 'DomainControllers'
    $byKey = @{}
    foreach ($r in $results) { $byKey[([string]$r.ComputerName).ToLowerInvariant() + ':' + $r.Port] = $r }

    $fullLanguage = Test-FullLanguageMode
    $progressItems = @($dcs)
    $progressIndex = 0
    foreach ($dc in $progressItems) {
        $progressIndex++
        Write-CollectorItemProgress -Context $Context -Activity 'Checking LDAPS certificate' -Item $dc.HostName -Index $progressIndex -Total $progressItems.Count
        $hostData = $null
        if ($Context.DcHostData.ContainsKey($dc.HostName)) { $hostData = $Context.DcHostData[$dc.HostName] }
        $dnsRoleKnown = ($null -ne $hostData -and $hostData.Services.Count -gt 0)
        $dnsRole = ($dnsRoleKnown -and $hostData.Services.ContainsKey('DNS'))

        foreach ($port in $script:DcPortList) {
            $key = $dc.HostName + ':' + $port
            $r = $byKey[$key]
            $reachable = $false
            $method = ''
            $detail = ''
            if ($null -ne $r) { $reachable = [bool]$r.Reachable; $method = $r.Method; $detail = $r.Detail }
            $health = 'Healthy'
            if (-not $reachable) {
                $health = 'Warning'
                if (($port -eq 3268 -or $port -eq 3269) -and -not $dc.IsGlobalCatalog) { $health = 'NotApplicable'; $detail = 'Not a Global Catalog' }
                elseif ($port -eq 53 -and $dnsRoleKnown -and -not $dnsRole) { $health = 'NotApplicable'; $detail = 'DNS Server service not installed' }
                elseif ($port -eq 53 -and -not $dnsRoleKnown) { $health = 'NotAssessed'; $detail = 'DNS role unknown (no CIM data); ' + $detail }
                elseif ($port -eq 5985 -or $port -eq 636 -or $port -eq 3269) { $health = 'Observation' }
            }
            New-CollectorRecord -Context $Context -Source ('TCP connect (' + $method + ')') -CollectionStatus 'Success' -Domain $dc.Domain -SourceServer $dc.HostName -Data ([ordered]@{
                    DomainController = $dc.HostName
                    CheckType        = 'Port'
                    Port             = [int]$port
                    Service          = $script:DcPortNames[[string]$port]
                    Reachable        = $reachable
                    HealthStatus     = $health
                }) -Detail $detail
        }

        # LDAPS certificate (FullLanguage only).
        $ldapsReachable = $false
        $r636 = $byKey[$dc.HostName + ':636']
        if ($null -ne $r636) { $ldapsReachable = [bool]$r636.Reachable }
        $certData = [ordered]@{ DomainController = $dc.HostName; CheckType = 'LDAPSCertificate'; Port = 636; Service = 'LDAPS' }
        if (-not $fullLanguage) {
            $certData['HealthStatus'] = 'NotAssessed'
            New-CollectorRecord -Context $Context -Source 'SslStream' -CollectionStatus 'NotAvailable' -Domain $dc.Domain -SourceServer $dc.HostName -Data $certData -Detail 'LDAPS certificate inspection needs FullLanguage mode'
            continue
        }
        if (-not $ldapsReachable) {
            $certData['HealthStatus'] = 'NotAssessed'
            New-CollectorRecord -Context $Context -Source 'SslStream' -CollectionStatus 'NotApplicable' -Domain $dc.Domain -SourceServer $dc.HostName -Data $certData -Detail 'TCP 636 not reachable; no certificate to inspect'
            continue
        }
        try {
            $cert = Get-LdapsCertificate -ComputerName $dc.HostName -TimeoutMilliseconds 5000
            Add-RawJsonEvidence -Context $Context -RelativePath ('LDAPS\' + $dc.HostName + '.json') -InputObject $cert -Source ('SslStream TLS handshake to ' + $dc.HostName + ':636') -Module 'DomainControllers'
            $days = [Math]::Floor(($cert.NotAfter.ToUniversalTime() - (Get-Date).ToUniversalTime()).TotalDays)
            $health = 'Healthy'
            if ($days -lt 0) { $health = 'Critical' } elseif ($days -lt 30) { $health = 'Warning' }
            $certData['Reachable'] = $true
            $certData['CertSubject'] = $cert.Subject
            $certData['CertIssuer'] = $cert.Issuer
            $certData['CertSubjectAltNames'] = $cert.SubjectAltNames
            $certData['CertNotBeforeUtc'] = (ConvertTo-IsoUtcString -Value $cert.NotBefore)
            $certData['CertNotAfterUtc'] = (ConvertTo-IsoUtcString -Value $cert.NotAfter)
            $certData['CertDaysRemaining'] = $days
            $certData['CertThumbprint'] = $cert.Thumbprint
            $certData['HealthStatus'] = $health
            New-CollectorRecord -Context $Context -Source 'SslStream' -CollectionStatus 'Success' -Domain $dc.Domain -SourceServer $dc.HostName -Data $certData
        }
        catch {
            $errorSummary = Get-ErrorSummary -ErrorRecord $_
            Add-RawJsonEvidence -Context $Context -RelativePath ('LDAPS\' + $dc.HostName + '.json') -InputObject ([ordered]@{ ComputerName = $dc.HostName; Port = 636; Error = $errorSummary }) -Source ('SslStream TLS handshake to ' + $dc.HostName + ':636') -Module 'DomainControllers'
            if ((Test-TlsHandshakeRefused -Message $errorSummary) -and (Test-LegacyWindowsVersion -Version ([string]$dc.OperatingSystemVersion))) {
                # Windows Server 2008 R2 offers only TLS 1.0 by default; a refused handshake
                # is as likely a protocol mismatch with this host as a missing certificate.
                $certData['Reachable'] = $true
                $certData['HealthStatus'] = 'NotAssessed'
                New-CollectorRecord -Context $Context -Source 'SslStream' -CollectionStatus 'Partial' -Domain $dc.Domain -SourceServer $dc.HostName -Data $certData -Detail ('TCP 636 is open but the TLS handshake failed. The DC runs Windows Server 2008 R2, which offers only TLS 1.0 by default, so this can be a TLS version mismatch with this host rather than a missing LDAPS certificate; the certificate was not assessed. ' + $errorSummary)
                continue
            }
            if (Test-TlsHandshakeRefused -Message $errorSummary) {
                # Port 636 accepts TCP but the DC drops the TLS handshake: the usual cause is
                # no Server Authentication certificate in the DC's store, so LDAPS is not usable.
                $certData['Reachable'] = $true
                $certData['HealthStatus'] = 'Warning'
                New-CollectorRecord -Context $Context -Source 'SslStream' -CollectionStatus 'Success' -Domain $dc.Domain -SourceServer $dc.HostName -Data $certData -Detail ('TCP 636 is open but the TLS handshake was refused; the DC most likely has no LDAPS (Server Authentication) certificate. ' + $errorSummary)
                continue
            }
            $certData['HealthStatus'] = 'NotAssessed'
            New-CollectorRecord -Context $Context -Source 'SslStream' -CollectionStatus (Get-ErrorCollectionStatus -ErrorRecord $_) -Domain $dc.Domain -SourceServer $dc.HostName -Data $certData -Detail $errorSummary
        }
    }
}

function Close-DcCimSessions {
    <# .SYNOPSIS Removes the CIM sessions this collector opened (its own sessions only). #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] [hashtable]$Context)
    foreach ($key in @($Context.CimSessions.Keys)) {
        $entry = $Context.CimSessions[$key]
        if ($null -ne $entry -and $null -ne $entry.Session) {
            try { Remove-CimSession -CimSession $entry.Session -ErrorAction SilentlyContinue } catch { }
        }
    }
}

Export-ModuleMember -Function ConvertTo-DcDescriptor, Find-DomainControllersViaLdap, Find-ForestDomainControllers, New-DcCimSession,
Get-DcCimSession, Get-DcHostData, Get-DcServiceHealth, Get-SitesServerObjects, Get-OsBuildFromVersion, Get-DomainControllerInventory,
Get-LdapsCertificate, Test-TlsHandshakeRefused, Test-DomainControllerPorts, Close-DcCimSessions
