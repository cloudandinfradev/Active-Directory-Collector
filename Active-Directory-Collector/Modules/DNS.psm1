#Requires -Version 5.1
<#
    DNS.psm1 - DNS servers, forwarders, zones, conditional forwarders (plan sections 23,
    24, 25), DC DNS client settings (23A) and DC locator SRV checks (23B).

    DNS servers assessed: DCs running the DNS Server service, servers in the NS records of
    AD-integrated zones, and private-address servers that DCs use as resolvers. Public
    resolvers are listed but never interrogated.

    Primary: DnsServer module cmdlets with -ComputerName. Fallback when the module is
    missing or fails against a server: CIM root\MicrosoftDNS (MicrosoftDNS_Server,
    MicrosoftDNS_Zone). dnscmd /info and /enumzones are saved as raw evidence when present.
    Only targeted record lookups are made: no full DNS record inventory.
#>

Import-Module (Join-Path -Path $PSScriptRoot -ChildPath 'Core.psm1')
Import-Module (Join-Path -Path $PSScriptRoot -ChildPath 'NativeTools.psm1')
Import-Module (Join-Path -Path $PSScriptRoot -ChildPath 'DomainControllers.psm1')

$script:CimZoneTypes = @{ '0' = 'Cache'; '1' = 'Primary'; '2' = 'Secondary'; '3' = 'Stub'; '4' = 'Forwarder' }
$script:CimAllowUpdate = @{ '0' = 'None'; '1' = 'NonsecureAndSecure'; '2' = 'Secure' }
$script:CimSecureSecondaries = @{ '0' = 'TransferAnyServer'; '1' = 'TransferToZoneNameServer'; '2' = 'TransferToSecureServers'; '3' = 'NoTransfer' }

function ConvertTo-AddressStrings {
    <# .SYNOPSIS Converts IPAddress objects or strings to strings. #>
    [CmdletBinding()]
    param([AllowNull()] $Values)
    $out = @()
    foreach ($value in @($Values)) {
        if ($null -eq $value) { continue }
        $text = ''
        try { $text = [string]$value.IPAddressToString } catch { }
        if (-not $text) { $text = [string]$value }
        if ($text) { $out += $text }
    }
    , $out
}

function ConvertTo-Hours {
    <# .SYNOPSIS TimeSpan to hours; numbers are returned unchanged (CIM values are already hours). #>
    [CmdletBinding()]
    param([AllowNull()] $Value)
    if ($null -eq $Value) { return '' }
    if ($Value -is [timespan]) { return [Math]::Round($Value.TotalHours, 2) }
    $Value
}

function Get-DnsServerTargetList {
    <#
    .SYNOPSIS
        Builds the DNS server list from DCs (DNS role) and DC resolver addresses. NS servers
        of AD-integrated zones are added later by Add-NsServerTargets.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] [hashtable]$Context)

    $targets = New-Object -TypeName System.Collections.ArrayList
    $dcs = @(Get-InScopeDomainControllers -Context $Context)
    foreach ($dc in $dcs) {
        $hostData = $null
        if ($Context.DcHostData.ContainsKey($dc.HostName)) { $hostData = $Context.DcHostData[$dc.HostName] }
        $roleKnown = ($null -ne $hostData -and $hostData.Services.Count -gt 0)
        $hasDns = ($roleKnown -and $hostData.Services.ContainsKey('DNS'))
        if ($roleKnown -and -not $hasDns) { continue }
        $addresses = @()
        if ($dc.IPv4Address) { $addresses += $dc.IPv4Address }
        if ($dc.IPv6Address) { $addresses += $dc.IPv6Address }
        if ($null -ne $hostData) { foreach ($nic in @($hostData.Nics)) { $addresses += @($nic.IPAddress) } }
        $role = 'DC'
        if (-not $roleKnown) { $role = 'DC (DNS role unknown)' }
        [void]$targets.Add([pscustomobject]@{
                Name               = $dc.HostName
                Addresses          = @($addresses | Where-Object { $_ } | Sort-Object -Unique)
                Roles              = @($role)
                IsDomainController = $true
                Domain             = $dc.Domain
                Interrogate        = $true
                Reason             = ''
            })
    }

    foreach ($dc in $dcs) {
        if (-not $Context.DcHostData.ContainsKey($dc.HostName)) { continue }
        foreach ($nic in @($Context.DcHostData[$dc.HostName].Nics)) {
            foreach ($resolver in @($nic.DNSServerSearchOrder)) {
                if (-not $resolver -or (Test-LoopbackAddress -IPAddress $resolver)) { continue }
                $existing = @($targets | Where-Object { @($_.Addresses) -contains $resolver }) | Select-Object -First 1
                if ($null -ne $existing) {
                    if (@($existing.Roles) -notcontains 'Resolver') { $existing.Roles = @($existing.Roles) + 'Resolver' }
                    continue
                }
                $dcMatch = @($dcs | Where-Object { $_.IPv4Address -eq $resolver -or $_.IPv6Address -eq $resolver }) | Select-Object -First 1
                if ($null -ne $dcMatch) { continue }
                $private = Test-PrivateIPAddress -IPAddress $resolver
                $reason = ''
                if (-not $private) { $reason = 'Public resolver configured on a DC; not interrogated (no connections outside the AD and DNS infrastructure)' }
                [void]$targets.Add([pscustomobject]@{
                        Name               = $resolver
                        Addresses          = @($resolver)
                        Roles              = @('Resolver')
                        IsDomainController = $false
                        Domain             = ''
                        Interrogate        = $private
                        Reason             = $reason
                    })
            }
        }
    }
    , $targets
}

function Invoke-DnsQuery {
    <#
    .SYNOPSIS
        One targeted, read-only DNS lookup with Resolve-DnsName. Status is Success,
        NoRecords (name or record does not exist) or Failed.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [string]$Name,
        [Parameter(Mandatory = $true)] [string]$Type,
        [Parameter(Mandatory = $true)] [string]$Server
    )
    try {
        $records = @(Resolve-DnsName -Name $Name -Type $Type -Server $Server -DnsOnly -NoHostsFile -QuickTimeout -ErrorAction Stop)
        $answers = @($records | Where-Object { [string]$_.Type -eq $Type -and ([string]$_.Section -eq 'Answer' -or -not $_.Section) })
        [pscustomobject]@{ Status = 'Success'; Records = $answers; AllRecords = $records; Error = '' }
    }
    catch {
        $code = $null
        try { $code = $_.Exception.NativeErrorCode } catch { }
        $message = Get-ErrorSummary -ErrorRecord $_
        if ($code -eq 9003 -or $code -eq 9501 -or $message -match 'DNS name does not exist|No records') {
            return [pscustomobject]@{ Status = 'NoRecords'; Records = @(); AllRecords = @(); Error = $message }
        }
        [pscustomobject]@{ Status = 'Failed'; Records = @(); AllRecords = @(); Error = $message }
    }
}

function Get-DnsZonesViaModule {
    <# .SYNOPSIS Zones from Get-DnsServerZone, with aging and DNSSEC settings. #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] [string]$Server)
    foreach ($zone in @(Get-DnsServerZone -ComputerName $Server -ErrorAction Stop)) {
        $details = @()
        $aging = $null
        $dnssec = $null
        $zoneType = [string]$zone.ZoneType
        if ($zoneType -eq 'Primary' -and -not [bool]$zone.IsAutoCreated) {
            try { $aging = Get-DnsServerZoneAging -Name ([string]$zone.ZoneName) -ComputerName $Server -ErrorAction Stop }
            catch { $details += ('Aging: ' + (Get-ErrorSummary -ErrorRecord $_)) }
        }
        if ([bool](Get-PropertyValue -InputObject $zone -Name 'IsSigned')) {
            try { $dnssec = Get-DnsServerDnsSecZoneSetting -ZoneName ([string]$zone.ZoneName) -ComputerName $Server -ErrorAction Stop }
            catch { $details += ('DNSSEC: ' + (Get-ErrorSummary -ErrorRecord $_)) }
        }
        [pscustomobject]@{
            ZoneName                = [string]$zone.ZoneName
            ZoneType                = $zoneType
            IsReverseLookupZone     = Get-PropertyValue -InputObject $zone -Name 'IsReverseLookupZone'
            IsAutoCreated           = Get-PropertyValue -InputObject $zone -Name 'IsAutoCreated'
            IsDsIntegrated          = Get-PropertyValue -InputObject $zone -Name 'IsDsIntegrated'
            ReplicationScope        = [string](Get-PropertyValue -InputObject $zone -Name 'ReplicationScope')
            DirectoryPartitionName  = [string](Get-PropertyValue -InputObject $zone -Name 'DirectoryPartitionName')
            DynamicUpdate           = [string](Get-PropertyValue -InputObject $zone -Name 'DynamicUpdate')
            ZoneFile                = [string](Get-PropertyValue -InputObject $zone -Name 'ZoneFile')
            MasterServers           = (ConvertTo-AddressStrings -Values (Get-PropertyValue -InputObject $zone -Name 'MasterServers'))
            SecureSecondaries       = [string](Get-PropertyValue -InputObject $zone -Name 'SecureSecondaries')
            SecondaryServers        = (ConvertTo-AddressStrings -Values (Get-PropertyValue -InputObject $zone -Name 'SecondaryServers'))
            Notify                  = [string](Get-PropertyValue -InputObject $zone -Name 'Notify')
            ForwarderTimeout        = Get-PropertyValue -InputObject $zone -Name 'ForwarderTimeout'
            IsPaused                = Get-PropertyValue -InputObject $zone -Name 'IsPaused'
            IsShutdown              = Get-PropertyValue -InputObject $zone -Name 'IsShutdown'
            AgingEnabled            = Get-PropertyValue -InputObject $aging -Name 'AgingEnabled'
            NoRefreshIntervalHours  = (ConvertTo-Hours -Value (Get-PropertyValue -InputObject $aging -Name 'NoRefreshInterval'))
            RefreshIntervalHours    = (ConvertTo-Hours -Value (Get-PropertyValue -InputObject $aging -Name 'RefreshInterval'))
            AvailForScavengeTimeUtc = (ConvertTo-IsoUtcString -Value (Get-PropertyValue -InputObject $aging -Name 'AvailForScavengeTime'))
            IsSigned                = Get-PropertyValue -InputObject $zone -Name 'IsSigned'
            DnsSecKeyMasterServer   = [string](Get-PropertyValue -InputObject $dnssec -Name 'KeyMasterServer')
            DnsSecDenialOfExistence = [string](Get-PropertyValue -InputObject $dnssec -Name 'DenialOfExistence')
            Source                  = 'Get-DnsServerZone; Get-DnsServerZoneAging; Get-DnsServerDnsSecZoneSetting'
            Detail                  = ($details -join '; ')
            Raw                     = [ordered]@{ Zone = $zone; Aging = $aging; DnsSec = $dnssec }
        }
    }
}

function Get-DnsZonesViaCim {
    <# .SYNOPSIS Zones from root\MicrosoftDNS MicrosoftDNS_Zone. DNSSEC is NotAvailable through this fallback. #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] $CimSession)
    foreach ($zone in @(Get-CimInstance -CimSession $CimSession -Namespace 'root/MicrosoftDNS' -ClassName 'MicrosoftDNS_Zone' -ErrorAction Stop)) {
        $zoneType = $script:CimZoneTypes[[string]$zone.ZoneType]
        if (-not $zoneType) { $zoneType = [string]$zone.ZoneType }
        [pscustomobject]@{
            ZoneName                = [string]$zone.Name
            ZoneType                = $zoneType
            IsReverseLookupZone     = Get-PropertyValue -InputObject $zone -Name 'Reverse'
            IsAutoCreated           = Get-PropertyValue -InputObject $zone -Name 'AutoCreated'
            IsDsIntegrated          = Get-PropertyValue -InputObject $zone -Name 'DsIntegrated'
            ReplicationScope        = ''
            DirectoryPartitionName  = [string](Get-PropertyValue -InputObject $zone -Name 'DirectoryPartitionName')
            DynamicUpdate           = $script:CimAllowUpdate[[string](Get-PropertyValue -InputObject $zone -Name 'AllowUpdate')]
            ZoneFile                = [string](Get-PropertyValue -InputObject $zone -Name 'DataFile')
            MasterServers           = @(Get-PropertyValue -InputObject $zone -Name 'MasterServers')
            SecureSecondaries       = $script:CimSecureSecondaries[[string](Get-PropertyValue -InputObject $zone -Name 'SecureSecondaries')]
            SecondaryServers        = @(Get-PropertyValue -InputObject $zone -Name 'SecondaryServers')
            Notify                  = [string](Get-PropertyValue -InputObject $zone -Name 'Notify')
            ForwarderTimeout        = Get-PropertyValue -InputObject $zone -Name 'ForwarderTimeout'
            IsPaused                = Get-PropertyValue -InputObject $zone -Name 'Paused'
            IsShutdown              = Get-PropertyValue -InputObject $zone -Name 'Shutdown'
            AgingEnabled            = Get-PropertyValue -InputObject $zone -Name 'Aging'
            NoRefreshIntervalHours  = Get-PropertyValue -InputObject $zone -Name 'NoRefreshInterval'
            RefreshIntervalHours    = Get-PropertyValue -InputObject $zone -Name 'RefreshInterval'
            AvailForScavengeTimeUtc = ''
            IsSigned                = ''
            DnsSecKeyMasterServer   = ''
            DnsSecDenialOfExistence = ''
            Source                  = 'CIM root\MicrosoftDNS MicrosoftDNS_Zone'
            Detail                  = 'DNSSEC settings NotAvailable through the CIM fallback'
            Raw                     = [ordered]@{ Zone = $zone }
        }
    }
}

function Get-DnsServerSnapshotViaModule {
    <# .SYNOPSIS Server settings and zones through the DnsServer module. Throws when the server cannot be read. #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] [string]$Server)
    $details = @()
    $forwarder = Get-DnsServerForwarder -ComputerName $Server -ErrorAction Stop
    $recursion = $null
    try { $recursion = Get-DnsServerRecursion -ComputerName $Server -ErrorAction Stop } catch { $details += ('Recursion: ' + (Get-ErrorSummary -ErrorRecord $_)) }
    $scavenging = $null
    try { $scavenging = Get-DnsServerScavenging -ComputerName $Server -ErrorAction Stop } catch { $details += ('Scavenging: ' + (Get-ErrorSummary -ErrorRecord $_)) }
    $rootHints = @()
    $rawRootHints = @()
    try {
        $rawRootHints = @(Get-DnsServerRootHint -ComputerName $Server -ErrorAction Stop)
        $rootHints = @($rawRootHints | ForEach-Object {
                $ns = Get-PropertyValue -InputObject $_ -Name 'NameServer'
                [string](Get-PropertyValue -InputObject (Get-PropertyValue -InputObject $ns -Name 'RecordData') -Name 'NameServer')
            } | Where-Object { $_ })
    }
    catch { $details += ('Root hints: ' + (Get-ErrorSummary -ErrorRecord $_)) }
    $version = ''
    $setting = $null
    try {
        $setting = Get-DnsServerSetting -ComputerName $Server -ErrorAction Stop
        $version = ([string]$setting.MajorVersion + '.' + [string]$setting.MinorVersion + '.' + [string]$setting.BuildNumber)
    }
    catch { }
    $zones = @()
    try { $zones = @(Get-DnsZonesViaModule -Server $Server) } catch { $details += ('Zones: ' + (Get-ErrorSummary -ErrorRecord $_)) }

    [pscustomobject]@{
        Source             = 'DnsServer module'
        Version            = $version
        Forwarders         = (ConvertTo-AddressStrings -Values $forwarder.IPAddress)
        ForwardingTimeout  = Get-PropertyValue -InputObject $forwarder -Name 'Timeout'
        UseRootHint        = Get-PropertyValue -InputObject $forwarder -Name 'UseRootHint'
        IsSlave            = ''
        RecursionEnabled   = Get-PropertyValue -InputObject $recursion -Name 'Enable'
        RecursionTimeout   = Get-PropertyValue -InputObject $recursion -Name 'Timeout'
        RecursionAdditionalTimeout = Get-PropertyValue -InputObject $recursion -Name 'AdditionalTimeout'
        RecursionRetryInterval = Get-PropertyValue -InputObject $recursion -Name 'RetryInterval'
        RecursionSecureResponse = Get-PropertyValue -InputObject $recursion -Name 'SecureResponse'
        ScavengingEnabled  = Get-PropertyValue -InputObject $scavenging -Name 'ScavengingState'
        ScavengingIntervalHours = (ConvertTo-Hours -Value (Get-PropertyValue -InputObject $scavenging -Name 'ScavengingInterval'))
        LastScavengeTimeUtc = (ConvertTo-IsoUtcString -Value (Get-PropertyValue -InputObject $scavenging -Name 'LastScavengeTime'))
        RootHints          = $rootHints
        Zones              = $zones
        Partial            = ($details.Count -gt 0)
        Detail             = ($details -join '; ')
        Raw                = [ordered]@{ Forwarder = $forwarder; Recursion = $recursion; Scavenging = $scavenging; RootHints = $rawRootHints; ServerSetting = $setting }
    }
}

function Get-DnsServerSnapshotViaCim {
    <# .SYNOPSIS Server settings and zones through root\MicrosoftDNS. Throws when the server cannot be read. #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] $CimSession)
    $server = Get-CimInstance -CimSession $CimSession -Namespace 'root/MicrosoftDNS' -ClassName 'MicrosoftDNS_Server' -ErrorAction Stop | Select-Object -First 1
    $details = @('Source is the CIM fallback: root hints and DNSSEC NotAvailable')
    $zones = @()
    try { $zones = @(Get-DnsZonesViaCim -CimSession $CimSession) } catch { $details += ('Zones: ' + (Get-ErrorSummary -ErrorRecord $_)) }
    $noRecursion = Get-PropertyValue -InputObject $server -Name 'NoRecursion'
    $recursionEnabled = ''
    if ($null -ne $noRecursion) { $recursionEnabled = (-not [bool]$noRecursion) }
    $scavengingInterval = Get-PropertyValue -InputObject $server -Name 'ScavengingInterval'
    $scavengingEnabled = ''
    if ($null -ne $scavengingInterval) { $scavengingEnabled = ([int]$scavengingInterval -gt 0) }
    [pscustomobject]@{
        Source             = 'CIM root\MicrosoftDNS'
        Version            = [string](Get-PropertyValue -InputObject $server -Name 'Version')
        Forwarders         = @(Get-PropertyValue -InputObject $server -Name 'Forwarders' | Where-Object { $_ })
        ForwardingTimeout  = Get-PropertyValue -InputObject $server -Name 'ForwardingTimeout'
        UseRootHint        = ''
        IsSlave            = Get-PropertyValue -InputObject $server -Name 'IsSlave'
        RecursionEnabled   = $recursionEnabled
        RecursionTimeout   = Get-PropertyValue -InputObject $server -Name 'RecursionTimeout'
        RecursionAdditionalTimeout = ''
        RecursionRetryInterval = Get-PropertyValue -InputObject $server -Name 'RecursionRetry'
        RecursionSecureResponse = Get-PropertyValue -InputObject $server -Name 'SecureResponses'
        ScavengingEnabled  = $scavengingEnabled
        ScavengingIntervalHours = $scavengingInterval
        LastScavengeTimeUtc = ''
        RootHints          = @()
        Zones              = $zones
        Partial            = $true
        Detail             = ($details -join '; ')
        Raw                = [ordered]@{ MicrosoftDNS_Server = $server }
    }
}

function Get-DnsServerSnapshot {
    <#
    .SYNOPSIS
        Reads one DNS server: DnsServer module first, then the CIM fallback. Never throws;
        returns an object with Status, Source and the data.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [hashtable]$Context,
        [Parameter(Mandatory = $true)] $Target
    )
    $server = [string]$Target.Name
    Write-CollectorItemProgress -Context $Context -Activity 'Reading DNS server' -Item $server
    $errors = @()
    $status = 'Failed'

    $legacyServer = [bool]$Target.IsDomainController -and (Test-LegacyDomainController -Context $Context -HostName $server)
    if ($legacyServer) {
        # The DnsServer module only manages Windows Server 2012 and later DNS servers: go
        # straight to the root\MicrosoftDNS provider that 2008 R2 has natively.
        $errors += 'DnsServer module not used: the DNS server runs Windows Server 2008 R2, which the module does not support'
    }
    elseif ($Context.Capabilities.DnsServerModule) {
        try {
            $snapshot = Get-DnsServerSnapshotViaModule -Server $server
            $snapshot | Add-Member -NotePropertyName Status -NotePropertyValue $(if ($snapshot.Partial) { 'Partial' } else { 'Success' }) -Force
            $snapshot | Add-Member -NotePropertyName FallbackUsed -NotePropertyValue $false -Force
            return $snapshot
        }
        catch {
            $status = Get-ErrorCollectionStatus -ErrorRecord $_
            $errors += ('DnsServer module: ' + (Get-ErrorSummary -ErrorRecord $_))
        }
    }
    else { $errors += 'DnsServer module not available' }

    $session = $null
    if ($Target.IsDomainController) { $session = Get-DcCimSession -Context $Context -HostName $server }
    if ($null -eq $session -and -not (Get-OptionValue -Context $Context -Name 'SkipRemoteCim' -Default $false)) {
        $key = $server.ToLowerInvariant()
        if (-not $Context.CimSessions.ContainsKey($key)) {
            $Context.CimSessions[$key] = New-DcCimSession -ComputerName $server -TimeoutSeconds ([int](Get-OptionValue -Context $Context -Name 'TimeoutSeconds' -Default 60))
        }
        $session = Get-DcCimSession -Context $Context -HostName $server
        if ($null -eq $session) { $errors += ('CIM session: ' + $Context.CimSessions[$key].Detail); $status = $Context.CimSessions[$key].Status }
    }
    if ($null -ne $session) {
        try {
            $snapshot = Get-DnsServerSnapshotViaCim -CimSession $session
            $snapshot.Detail = (($errors + $snapshot.Detail) -join '; ')
            $snapshot | Add-Member -NotePropertyName Status -NotePropertyValue 'Partial' -Force
            $snapshot | Add-Member -NotePropertyName FallbackUsed -NotePropertyValue $true -Force
            return $snapshot
        }
        catch {
            $status = Get-ErrorCollectionStatus -ErrorRecord $_
            $errors += ('CIM root\MicrosoftDNS: ' + (Get-ErrorSummary -ErrorRecord $_))
        }
    }
    [pscustomobject]@{ Source = 'DnsServer module; CIM root\MicrosoftDNS'; Status = $status; FallbackUsed = $true; Zones = @(); Forwarders = @(); RootHints = @(); Detail = ($errors -join '; ') }
}

function Add-NsServerTargets {
    <# .SYNOPSIS Adds the name servers of AD-integrated forward zones that are not DCs. #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [hashtable]$Context,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [System.Collections.ArrayList]$Targets,
        [Parameter(Mandatory = $true)] [hashtable]$Snapshots
    )
    $queryServer = @($Targets | Where-Object { $_.IsDomainController -and $Snapshots.ContainsKey($_.Name) -and $Snapshots[$_.Name].Status -ne 'Failed' -and $Snapshots[$_.Name].Status -ne 'AccessDenied' }) | Select-Object -First 1
    if ($null -eq $queryServer) { return }
    $zoneNames = @()
    foreach ($snapshot in $Snapshots.Values) {
        foreach ($zone in @($snapshot.Zones)) {
            if ($zone.IsDsIntegrated -eq $true -and $zone.IsReverseLookupZone -ne $true -and $zone.IsAutoCreated -ne $true -and $zone.ZoneType -eq 'Primary' -and $zone.ZoneName -ne 'TrustAnchors') { $zoneNames += $zone.ZoneName }
        }
    }
    $dcHosts = @($Context.Environment.DomainControllers | ForEach-Object { $_.HostName })
    foreach ($zoneName in @($zoneNames | Sort-Object -Unique)) {
        $result = Invoke-DnsQuery -Name $zoneName -Type 'NS' -Server $queryServer.Name
        foreach ($record in @($result.Records)) {
            $ns = ([string]$record.NameHost).TrimEnd('.').ToLowerInvariant()
            if (-not $ns -or $dcHosts -contains $ns) { continue }
            $existing = @($Targets | Where-Object { $_.Name -eq $ns }) | Select-Object -First 1
            if ($null -ne $existing) { if (@($existing.Roles) -notcontains 'NS') { $existing.Roles = @($existing.Roles) + 'NS' }; continue }
            $addresses = @()
            $a = Invoke-DnsQuery -Name $ns -Type 'A' -Server $queryServer.Name
            foreach ($r in @($a.Records)) { $addresses += [string]$r.IPAddress }
            $resolverTarget = @($Targets | Where-Object { -not $_.IsDomainController -and @(@($_.Addresses) | Where-Object { $addresses -contains $_ }).Count -gt 0 }) | Select-Object -First 1
            if ($null -ne $resolverTarget) {
                $resolverTarget.Name = $ns
                $resolverTarget.Roles = @($resolverTarget.Roles) + 'NS'
                $resolverTarget.Interrogate = $true
                $resolverTarget.Reason = ''
                continue
            }
            [void]$Targets.Add([pscustomobject]@{ Name = $ns; Addresses = $addresses; Roles = @('NS'); IsDomainController = $false; Domain = ''; Interrogate = $true; Reason = '' })
        }
    }
}

function Get-DnsServerInventory {
    <#
    .SYNOPSIS
        Builds 16-DNS-Servers.csv and keeps the per-server snapshots in
        $Context.DnsSnapshots for the forwarder, zone and conditional forwarder files.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] [hashtable]$Context)

    $targets = Get-DnsServerTargetList -Context $Context
    $snapshots = @{}
    $Context['DnsSnapshots'] = $snapshots
    $Context['DnsTargets'] = $targets

    foreach ($target in @($targets | Where-Object { $_.IsDomainController })) { $snapshots[$target.Name] = Get-DnsServerSnapshot -Context $Context -Target $target }
    Add-NsServerTargets -Context $Context -Targets $targets -Snapshots $snapshots
    foreach ($target in @($targets | Where-Object { -not $_.IsDomainController -and $_.Interrogate })) { $snapshots[$target.Name] = Get-DnsServerSnapshot -Context $Context -Target $target }

    $dnscmd = $Context.Capabilities.Tools['dnscmd']
    foreach ($target in @($targets)) {
        if ($target.Interrogate -and $null -ne $dnscmd -and $dnscmd.Present) {
            foreach ($command in @('/info', '/enumzones')) {
                try {
                    $r = Invoke-ReadOnlyNativeTool -Tool 'dnscmd' -Arguments @($target.Name, $command) -TimeoutSeconds 120 -Context $Context
                    if ($r.Available) { Add-RawEvidence -Context $Context -RelativePath ('dnscmd\' + $target.Name + '-' + $command.TrimStart('/') + '.txt') -Lines (Get-NativeEvidenceLines -Result $r) -Source ('dnscmd ' + $target.Name + ' ' + $command) -Module 'DNS' }
                }
                catch { Write-CollectorLog -Context $Context -Level DEBUG -Module 'DNS' -Target $target.Name -Message ('dnscmd: ' + (Get-ErrorSummary -ErrorRecord $_)) }
            }
        }

        $data = [ordered]@{
            DnsServer          = $target.Name
            ServerAddresses    = $target.Addresses
            Roles              = $target.Roles
            IsDomainController = $target.IsDomainController
            Interrogated       = $target.Interrogate
        }
        if (-not $target.Interrogate) {
            New-CollectorRecord -Context $Context -Source 'DC DNS client settings' -CollectionStatus 'NotTested' -Domain $target.Domain -SourceServer $target.Name -Data $data -Detail $target.Reason
            continue
        }
        $s = $snapshots[$target.Name]
        $zones = @($s.Zones)
        $data['DnsVersion'] = Get-PropertyValue -InputObject $s -Name 'Version'
        $data['RecursionEnabled'] = Get-PropertyValue -InputObject $s -Name 'RecursionEnabled'
        $data['RecursionTimeoutSeconds'] = Get-PropertyValue -InputObject $s -Name 'RecursionTimeout'
        $data['RecursionAdditionalTimeoutSeconds'] = Get-PropertyValue -InputObject $s -Name 'RecursionAdditionalTimeout'
        $data['RecursionRetryIntervalSeconds'] = Get-PropertyValue -InputObject $s -Name 'RecursionRetryInterval'
        $data['RecursionSecureResponse'] = Get-PropertyValue -InputObject $s -Name 'RecursionSecureResponse'
        $data['ForwarderCount'] = @($s.Forwarders).Count
        $data['ForwardingTimeoutSeconds'] = Get-PropertyValue -InputObject $s -Name 'ForwardingTimeout'
        $data['UseRootHint'] = Get-PropertyValue -InputObject $s -Name 'UseRootHint'
        $data['IsSlave'] = Get-PropertyValue -InputObject $s -Name 'IsSlave'
        $data['ScavengingEnabled'] = Get-PropertyValue -InputObject $s -Name 'ScavengingEnabled'
        $data['ScavengingIntervalHours'] = Get-PropertyValue -InputObject $s -Name 'ScavengingIntervalHours'
        $data['LastScavengeTimeUtc'] = Get-PropertyValue -InputObject $s -Name 'LastScavengeTimeUtc'
        $data['RootHintCount'] = @($s.RootHints).Count
        $data['RootHints'] = @($s.RootHints)
        $data['ZoneCount'] = $zones.Count
        $data['ConditionalForwarderCount'] = @($zones | Where-Object { $_.ZoneType -eq 'Forwarder' }).Count
        $data['FallbackUsed'] = Get-PropertyValue -InputObject $s -Name 'FallbackUsed'
        Add-RawJsonEvidence -Context $Context -RelativePath ('DNS\' + $target.Name + '.json') -InputObject ([ordered]@{
                Source = $s.Source
                Status = $s.Status
                Detail = $s.Detail
                Server = (Get-PropertyValue -InputObject $s -Name 'Raw')
                Zones  = @($zones | ForEach-Object { Get-PropertyValue -InputObject $_ -Name 'Raw' })
            }) -Source ($s.Source + ' -ComputerName ' + $target.Name) -Module 'DNS' -Depth 6
        New-CollectorRecord -Context $Context -Source $s.Source -CollectionStatus $s.Status -Domain $target.Domain -SourceServer $target.Name -Data $data -Detail $s.Detail
    }
}

function Get-DnsForwarderInventory {
    <# .SYNOPSIS Builds 17-DNS-Forwarders.csv (one row per server forwarder). #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] [hashtable]$Context)
    if (-not $Context.ContainsKey('DnsSnapshots')) { throw 'DNS server data was not collected' }
    foreach ($name in @($Context.DnsSnapshots.Keys | Sort-Object)) {
        $s = $Context.DnsSnapshots[$name]
        if ($s.Status -eq 'Failed' -or $s.Status -eq 'AccessDenied') {
            New-CollectorRecord -Context $Context -Source $s.Source -CollectionStatus $s.Status -SourceServer $name -Data ([ordered]@{ DnsServer = $name }) -Detail $s.Detail
            continue
        }
        $forwarders = @($s.Forwarders)
        if ($forwarders.Count -eq 0) {
            New-CollectorRecord -Context $Context -Source $s.Source -CollectionStatus 'NoData' -SourceServer $name -Data ([ordered]@{ DnsServer = $name; UseRootHint = (Get-PropertyValue -InputObject $s -Name 'UseRootHint') }) -Detail 'No server-level forwarders configured'
            continue
        }
        $order = 0
        foreach ($forwarder in $forwarders) {
            $order++
            New-CollectorRecord -Context $Context -Source $s.Source -CollectionStatus 'Success' -SourceServer $name -Data ([ordered]@{
                    DnsServer                = $name
                    Order                    = $order
                    ForwarderAddress         = [string]$forwarder
                    ForwarderIsPrivate       = (Test-PrivateIPAddress -IPAddress ([string]$forwarder))
                    ForwardingTimeoutSeconds = (Get-PropertyValue -InputObject $s -Name 'ForwardingTimeout')
                    UseRootHint              = (Get-PropertyValue -InputObject $s -Name 'UseRootHint')
                })
        }
    }
}

function Get-DnsZoneInventory {
    <# .SYNOPSIS Builds 18-DNS-Zones.csv (each zone on each DNS server). #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] [hashtable]$Context)
    if (-not $Context.ContainsKey('DnsSnapshots')) { throw 'DNS server data was not collected' }
    foreach ($name in @($Context.DnsSnapshots.Keys | Sort-Object)) {
        $s = $Context.DnsSnapshots[$name]
        if ($s.Status -eq 'Failed' -or $s.Status -eq 'AccessDenied') {
            New-CollectorRecord -Context $Context -Source $s.Source -CollectionStatus $s.Status -SourceServer $name -Data ([ordered]@{ DnsServer = $name }) -Detail $s.Detail
            continue
        }
        foreach ($zone in @($s.Zones)) {
            $data = [ordered]@{ DnsServer = $name }
            foreach ($property in $zone.PSObject.Properties) {
                if ($property.Name -eq 'Source' -or $property.Name -eq 'Detail' -or $property.Name -eq 'Raw') { continue }
                $data[$property.Name] = $property.Value
            }
            $status = 'Success'
            if ($zone.Detail) { $status = 'Partial' }
            if ($zone.Source -like 'CIM*') { $status = 'Partial' }
            New-CollectorRecord -Context $Context -Source $zone.Source -CollectionStatus $status -SourceServer $name -Data $data -Detail $zone.Detail
        }
    }
}

function Get-ConditionalForwarderInventory {
    <#
    .SYNOPSIS
        Builds 19-Conditional-Forwarders.csv: forwarder zones collected per server and
        de-duplicated by name, masters and AD integration, listing the servers holding each.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] [hashtable]$Context)
    if (-not $Context.ContainsKey('DnsSnapshots')) { throw 'DNS server data was not collected' }
    $groups = [ordered]@{}
    $sources = @{}
    foreach ($name in @($Context.DnsSnapshots.Keys | Sort-Object)) {
        $s = $Context.DnsSnapshots[$name]
        foreach ($zone in @($s.Zones | Where-Object { $_.ZoneType -eq 'Forwarder' })) {
            $masters = @($zone.MasterServers | ForEach-Object { [string]$_ } | Sort-Object)
            $key = ([string]$zone.ZoneName).ToLowerInvariant() + '|' + ($masters -join ',') + '|' + [string]$zone.IsDsIntegrated + '|' + [string]$zone.ReplicationScope
            if (-not $groups.Contains($key)) {
                $groups[$key] = [pscustomobject]@{ Zone = $zone; Masters = $masters; Servers = @() }
                $sources[$key] = $zone.Source
            }
            $groups[$key].Servers += $name
        }
    }
    $names = @{}
    foreach ($key in @($groups.Keys)) {
        $zoneName = ([string]$groups[$key].Zone.ZoneName).ToLowerInvariant()
        if ($names.ContainsKey($zoneName)) { $names[$zoneName]++ } else { $names[$zoneName] = 1 }
    }
    foreach ($key in @($groups.Keys)) {
        $g = $groups[$key]
        $zoneName = ([string]$g.Zone.ZoneName)
        $consistent = ($names[$zoneName.ToLowerInvariant()] -eq 1)
        $detail = ''
        if (-not $consistent) { $detail = 'The same namespace has different settings on different DNS servers' }
        New-CollectorRecord -Context $Context -Source $sources[$key] -CollectionStatus 'Success' -Data ([ordered]@{
                Namespace              = $zoneName
                MasterServers          = $g.Masters
                ForwarderTimeout       = $g.Zone.ForwarderTimeout
                IsDsIntegrated         = $g.Zone.IsDsIntegrated
                ReplicationScope       = $g.Zone.ReplicationScope
                DirectoryPartitionName = $g.Zone.DirectoryPartitionName
                HeldByServers          = @($g.Servers | Sort-Object -Unique)
                HeldByServerCount      = @($g.Servers | Sort-Object -Unique).Count
                ConsistentAcrossServers = $consistent
            }) -Detail $detail
    }
}

function Get-DnsClientObservations {
    <#
    .SYNOPSIS
        Section 23A observation rules (not faults): DC points only to itself or loopback;
        loopback listed first; a public or non-AD resolver configured; only one DNS server.
    #>
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()] [string[]]$DnsServers,
        [AllowEmptyCollection()] [string[]]$OwnAddresses,
        [AllowEmptyCollection()] [string[]]$AdDnsAddresses
    )
    $servers = @($DnsServers | Where-Object { $_ })
    $notes = @()
    if ($servers.Count -eq 0) { return , @('No DNS servers configured') }
    if ($servers.Count -eq 1) { $notes += 'Only one DNS server configured' }
    $selfOrLoopback = @($servers | Where-Object { (Test-LoopbackAddress -IPAddress $_) -or (@($OwnAddresses) -contains $_) })
    if ($selfOrLoopback.Count -eq $servers.Count) { $notes += 'Points only to itself or loopback' }
    if (Test-LoopbackAddress -IPAddress $servers[0]) { $notes += 'Loopback address listed first' }
    foreach ($server in $servers) {
        if ((Test-LoopbackAddress -IPAddress $server) -or (@($OwnAddresses) -contains $server) -or (@($AdDnsAddresses) -contains $server)) { continue }
        if (Test-PrivateIPAddress -IPAddress $server) { $notes += ('Non-AD resolver configured: ' + $server) }
        else { $notes += ('Public resolver configured: ' + $server) }
    }
    , $notes
}

function Get-DcDnsClientSettings {
    <# .SYNOPSIS Builds 22-DC-DNS-Client-Settings.csv from Win32_NetworkAdapterConfiguration. #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] [hashtable]$Context)

    $dcs = @(Get-InScopeDomainControllers -Context $Context)
    $adAddresses = @()
    foreach ($dc in $dcs) {
        if ($dc.IPv4Address) { $adAddresses += $dc.IPv4Address }
        if ($dc.IPv6Address) { $adAddresses += $dc.IPv6Address }
        if ($Context.DcHostData.ContainsKey($dc.HostName)) { foreach ($nic in @($Context.DcHostData[$dc.HostName].Nics)) { $adAddresses += @($nic.IPAddress) } }
    }
    $adAddresses = @($adAddresses | Where-Object { $_ } | Sort-Object -Unique)

    foreach ($dc in $dcs) {
        $hostData = $null
        if ($Context.DcHostData.ContainsKey($dc.HostName)) { $hostData = $Context.DcHostData[$dc.HostName] }
        $nics = @()
        if ($null -ne $hostData) { $nics = @($hostData.Nics) }
        if ($nics.Count -eq 0) {
            $status = 'NotAvailable'
            $detail = 'Network adapter data NotAvailable (no remote CIM)'
            if ($null -ne $hostData -and $hostData.Status -in @('AccessDenied', 'Failed', 'NotTested')) { $status = $hostData.Status; $detail = $detail + ': ' + $hostData.Detail }
            if ($null -ne $hostData -and $hostData.Status -eq 'Success') { $status = 'NoData'; $detail = 'No IP-enabled adapters returned' }
            New-CollectorRecord -Context $Context -Source 'CIM Win32_NetworkAdapterConfiguration' -CollectionStatus $status -Domain $dc.Domain -SourceServer $dc.HostName -Data ([ordered]@{ DomainController = $dc.HostName; HealthStatus = 'NotAssessed' }) -Detail $detail
            continue
        }
        $own = @()
        foreach ($nic in $nics) { $own += @($nic.IPAddress) }
        foreach ($nic in $nics) {
            $dnsServers = @($nic.DNSServerSearchOrder | Where-Object { $_ })
            $notes = Get-DnsClientObservations -DnsServers $dnsServers -OwnAddresses $own -AdDnsAddresses $adAddresses
            $health = 'Healthy'
            if ($notes.Count -gt 0) { $health = 'Observation' }
            New-CollectorRecord -Context $Context -Source 'CIM Win32_NetworkAdapterConfiguration' -CollectionStatus 'Success' -Domain $dc.Domain -SourceServer $dc.HostName -Data ([ordered]@{
                    DomainController             = $dc.HostName
                    Adapter                      = [string]$nic.Description
                    InterfaceIndex               = Get-PropertyValue -InputObject $nic -Name 'InterfaceIndex'
                    IPAddresses                  = @($nic.IPAddress)
                    DefaultGateway               = @(Get-PropertyValue -InputObject $nic -Name 'DefaultIPGateway')
                    DNSServerSearchOrder         = $dnsServers
                    DNSDomain                    = [string](Get-PropertyValue -InputObject $nic -Name 'DNSDomain')
                    DNSDomainSuffixSearchOrder   = @(Get-PropertyValue -InputObject $nic -Name 'DNSDomainSuffixSearchOrder')
                    DomainDNSRegistrationEnabled = Get-PropertyValue -InputObject $nic -Name 'DomainDNSRegistrationEnabled'
                    FullDNSRegistrationEnabled   = Get-PropertyValue -InputObject $nic -Name 'FullDNSRegistrationEnabled'
                    Observations                 = $notes
                    HealthStatus                 = $health
                })
        }
    }
}

function Compare-LocatorTargets {
    <# .SYNOPSIS Compares expected and returned record targets (case-insensitive, trailing dots ignored). #>
    [CmdletBinding()]
    param([AllowEmptyCollection()] [string[]]$Expected, [AllowEmptyCollection()] [string[]]$Returned)
    $e = @($Expected | Where-Object { $_ } | ForEach-Object { $_.TrimEnd('.').ToLowerInvariant() } | Sort-Object -Unique)
    $r = @($Returned | Where-Object { $_ } | ForEach-Object { $_.TrimEnd('.').ToLowerInvariant() } | Sort-Object -Unique)
    $missing = @($e | Where-Object { $r -notcontains $_ })
    $extra = @($r | Where-Object { $e -notcontains $_ })
    $result = 'Match'
    if ($missing.Count -gt 0 -and $extra.Count -gt 0) { $result = 'MissingAndExtra' }
    elseif ($missing.Count -gt 0) { $result = 'Missing' }
    elseif ($extra.Count -gt 0) { $result = 'Extra' }
    [pscustomobject]@{ Expected = $e; Returned = $r; Missing = $missing; Extra = $extra; Result = $result }
}

function Get-DcLocatorQueries {
    <# .SYNOPSIS Builds the list of targeted locator queries and their expected targets. #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] [hashtable]$Context)
    $environment = $Context.Environment
    $forest = $environment.Forest
    $dcs = @(Get-InScopeDomainControllers -Context $Context)
    $queries = @()
    foreach ($domainName in @($environment.Domains)) {
        $domainDcs = @($dcs | Where-Object { $_.Domain -eq $domainName })
        $writable = @($domainDcs | Where-Object { -not $_.IsReadOnly } | ForEach-Object { $_.HostName })
        $queries += [pscustomobject]@{ Name = ('_ldap._tcp.dc._msdcs.' + $domainName); Type = 'SRV'; Domain = $domainName; Site = ''; Expected = $writable }
        $queries += [pscustomobject]@{ Name = ('_kerberos._tcp.dc._msdcs.' + $domainName); Type = 'SRV'; Domain = $domainName; Site = ''; Expected = $writable }
        $pdc = ''
        if ($environment.DomainObjects.ContainsKey($domainName)) { $pdc = ([string]$environment.DomainObjects[$domainName].PDCEmulator).ToLowerInvariant() }
        if (-not $pdc) { $pdc = @($domainDcs | Where-Object { $_.OperationMasterRoles -contains 'PDCEmulator' } | ForEach-Object { $_.HostName }) | Select-Object -First 1 }
        $queries += [pscustomobject]@{ Name = ('_ldap._tcp.pdc._msdcs.' + $domainName); Type = 'SRV'; Domain = $domainName; Site = ''; Expected = @($pdc | Where-Object { $_ }) }
        foreach ($site in @($domainDcs | ForEach-Object { $_.Site } | Where-Object { $_ } | Sort-Object -Unique)) {
            $queries += [pscustomobject]@{ Name = ('_ldap._tcp.' + $site + '._sites.dc._msdcs.' + $domainName); Type = 'SRV'; Domain = $domainName; Site = $site; Expected = @($domainDcs | Where-Object { $_.Site -eq $site } | ForEach-Object { $_.HostName }) }
        }
    }
    $rodcs = @($dcs | Where-Object { $_.IsReadOnly } | ForEach-Object { $_.HostName })
    $gcs = @($environment.ForestObject.GlobalCatalogs | ForEach-Object { ([string]$_).ToLowerInvariant() } | Where-Object { $rodcs -notcontains $_ })
    $queries += [pscustomobject]@{ Name = ('_gc._tcp.' + $forest); Type = 'SRV'; Domain = $environment.ForestRootDomain; Site = ''; Expected = $gcs }
    $queries += [pscustomobject]@{ Name = ('_ldap._tcp.gc._msdcs.' + $forest); Type = 'SRV'; Domain = $environment.ForestRootDomain; Site = ''; Expected = $gcs }
    foreach ($dc in $dcs) {
        $guid = [string](Get-PropertyValue -InputObject $dc -Name 'DsaGuid')
        if ($guid) { $queries += [pscustomobject]@{ Name = ($guid + '._msdcs.' + $forest); Type = 'CNAME'; Domain = $dc.Domain; Site = $dc.Site; Expected = @($dc.HostName) } }
        if ($dc.IPv4Address) { $queries += [pscustomobject]@{ Name = $dc.HostName; Type = 'A'; Domain = $dc.Domain; Site = $dc.Site; Expected = @($dc.IPv4Address) } }
        if ($dc.IPv6Address) { $queries += [pscustomobject]@{ Name = $dc.HostName; Type = 'AAAA'; Domain = $dc.Domain; Site = $dc.Site; Expected = @($dc.IPv6Address) } }
    }
    $queries
}

function Get-DcLocatorChecks {
    <# .SYNOPSIS Builds 23-DC-Locator-SRV-Checks.csv by querying each AD DNS server. #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] [hashtable]$Context)

    $environment = $Context.Environment
    foreach ($domainName in @($environment.Domains)) {
        try {
            $r = Invoke-ReadOnlyNativeTool -Tool 'nltest' -Arguments @('/dsgetdc:' + $domainName) -TimeoutSeconds 60 -Context $Context
            if ($r.Available) { Add-RawEvidence -Context $Context -RelativePath ('nltest-dsgetdc-' + $domainName + '.txt') -Lines (Get-NativeEvidenceLines -Result $r) -Source ('nltest /dsgetdc:' + $domainName) -Module 'DNS' }
        }
        catch { }
    }
    try {
        $site = Invoke-ReadOnlyNativeTool -Tool 'nltest' -Arguments @('/dsgetsite') -TimeoutSeconds 60 -Context $Context
        if ($site.Available) { Add-RawEvidence -Context $Context -RelativePath 'nltest-dsgetsite.txt' -Lines (Get-NativeEvidenceLines -Result $site) -Source 'nltest /dsgetsite' -Module 'DNS' }
    }
    catch { }

    $servers = @()
    if ($Context.ContainsKey('DnsTargets')) { $servers = @($Context.DnsTargets | Where-Object { $_.IsDomainController } | ForEach-Object { $_.Name }) }
    else {
        foreach ($dc in @(Get-InScopeDomainControllers -Context $Context)) {
            $role = Get-PropertyValue -InputObject $dc -Name 'DnsServerRole'
            if ($role -ne $false) { $servers += $dc.HostName }
        }
    }
    $queries = @(Get-DcLocatorQueries -Context $Context)

    if (-not (Test-CollectorCommand -Context $Context -Name 'Resolve-DnsName')) {
        # Windows Server 2008 R2 host: no Resolve-DnsName to query a named DNS server. The
        # nltest raw output above is kept.
        New-CollectorRecord -Context $Context -Source 'Resolve-DnsName' -CollectionStatus 'NotTested' -Domain $environment.ForestRootDomain -Data ([ordered]@{ Result = 'NotTested'; HealthStatus = 'NotAssessed' }) -Detail 'Resolve-DnsName is not available on this host (it ships with Windows Server 2012 and later); DC locator records were not queried. nltest /dsgetdc and /dsgetsite output is kept as raw evidence'
        return
    }

    foreach ($server in $servers) {
        $consecutiveFailures = 0
        $rawQueries = @()
        foreach ($query in $queries) {
            if ($consecutiveFailures -ge 3) {
                New-CollectorRecord -Context $Context -Source 'Resolve-DnsName' -CollectionStatus 'NotTested' -Domain $query.Domain -SourceServer $server -Data ([ordered]@{ DnsServer = $server; QueryName = $query.Name; QueryType = $query.Type; Site = $query.Site; Result = 'NotTested'; HealthStatus = 'NotAssessed' }) -Detail 'Skipped after three consecutive query failures against this DNS server'
                continue
            }
            $answer = Invoke-DnsQuery -Name $query.Name -Type $query.Type -Server $server
            $rawQueries += [ordered]@{ QueryName = $query.Name; QueryType = $query.Type; Status = $answer.Status; Error = $answer.Error; Records = @($answer.AllRecords) }
            if ($answer.Status -eq 'Failed') {
                $consecutiveFailures++
                New-CollectorRecord -Context $Context -Source 'Resolve-DnsName' -CollectionStatus 'Failed' -Domain $query.Domain -SourceServer $server -Data ([ordered]@{ DnsServer = $server; QueryName = $query.Name; QueryType = $query.Type; Site = $query.Site; ExpectedTargets = $query.Expected; Result = 'QueryFailed'; HealthStatus = 'NotAssessed' }) -Detail $answer.Error
                continue
            }
            $consecutiveFailures = 0
            $returned = @()
            foreach ($record in @($answer.Records)) {
                switch ($query.Type) {
                    'SRV' { $returned += [string]$record.NameTarget }
                    'CNAME' { $returned += [string]$record.NameHost }
                    default { $returned += [string]$record.IPAddress }
                }
            }
            $comparison = Compare-LocatorTargets -Expected $query.Expected -Returned $returned
            $health = 'Healthy'
            $detail = ''
            switch ($comparison.Result) {
                'Missing' { $health = 'Warning'; $detail = 'Expected records are missing' }
                'MissingAndExtra' { $health = 'Warning'; $detail = 'Expected records are missing and unexpected records exist' }
                'Extra' { $health = 'Observation'; $detail = 'Records exist for targets not in the expected set (stale records, site coverage or out-of-scope DCs)' }
            }
            if ($answer.Status -eq 'NoRecords' -and $comparison.Expected.Count -eq 0) { $detail = 'No records and none expected' }
            New-CollectorRecord -Context $Context -Source 'Resolve-DnsName' -CollectionStatus 'Success' -Domain $query.Domain -SourceServer $server -Data ([ordered]@{
                    DnsServer       = $server
                    QueryName       = $query.Name
                    QueryType       = $query.Type
                    Site            = $query.Site
                    ExpectedTargets = $comparison.Expected
                    ReturnedTargets = $comparison.Returned
                    MissingTargets  = $comparison.Missing
                    ExtraTargets    = $comparison.Extra
                    Result          = $comparison.Result
                    HealthStatus    = $health
                }) -Detail $detail
        }
        Add-RawJsonEvidence -Context $Context -RelativePath ('DnsLocator\' + $server + '.json') -InputObject @($rawQueries) -Source ('Resolve-DnsName -Server ' + $server + ' -DnsOnly -NoHostsFile -QuickTimeout') -Module 'DNS'
    }
}

Export-ModuleMember -Function ConvertTo-AddressStrings, ConvertTo-Hours, Get-DnsServerTargetList, Invoke-DnsQuery, Get-DnsZonesViaModule,
Get-DnsZonesViaCim, Get-DnsServerSnapshotViaModule, Get-DnsServerSnapshotViaCim, Get-DnsServerSnapshot, Add-NsServerTargets,
Get-DnsServerInventory, Get-DnsForwarderInventory, Get-DnsZoneInventory, Get-ConditionalForwarderInventory, Get-DnsClientObservations,
Get-DcDnsClientSettings, Compare-LocatorTargets, Get-DcLocatorQueries, Get-DcLocatorChecks
