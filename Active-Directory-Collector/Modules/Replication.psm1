#Requires -Version 5.1
<#
    Replication.psm1 - replication status (plan section 18).

    Primary: repadmin /showrepl * /csv (structured CSV) and repadmin /replsummary.
    Structured cross-check: Get-ADReplicationPartnerMetadata and Get-ADReplicationFailure
    per DC; when AD Web Services cannot be reached on a DC, its inbound neighbors are read
    over RPC (DomainController.GetAllReplicationNeighbors) instead. If repadmin.exe is missing, the AD module cmdlets alone produce the file.
    Raw evidence: replsummary, showrepl CSV, showconn and queue.
    Nothing here starts replication or a KCC run.
#>

Import-Module (Join-Path -Path $PSScriptRoot -ChildPath 'Core.psm1')
Import-Module (Join-Path -Path $PSScriptRoot -ChildPath 'NativeTools.psm1')

$script:ShowreplColumns = @('RecordType', 'DestinationSite', 'DestinationDC', 'NamingContext', 'SourceSite', 'SourceDC', 'TransportType', 'NumberOfFailures', 'LastFailureTime', 'LastSuccessTime', 'LastFailureStatus')

function ConvertFrom-RepadminTime {
    <#
    .SYNOPSIS
        Converts a repadmin time (yyyy-MM-dd HH:mm:ss, local time of the host) to a UTC
        DateTime. "0" and empty values return $null.
    #>
    [CmdletBinding()]
    param([AllowNull()] [AllowEmptyString()] [string]$Value)
    if (-not $Value -or $Value.Trim() -eq '0' -or $Value.Trim() -eq '') { return $null }
    $parsed = [datetime]::MinValue
    if ([datetime]::TryParseExact($Value.Trim(), 'yyyy-MM-dd HH:mm:ss', [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AssumeLocal, [ref]$parsed)) {
        return $parsed.ToUniversalTime()
    }
    if ([datetime]::TryParse($Value.Trim(), [ref]$parsed)) { return $parsed.ToUniversalTime() }
    $null
}

function ConvertFrom-RepadminShowreplCsv {
    <#
    .SYNOPSIS
        Parses repadmin /showrepl * /csv. Columns are mapped by position, so localised
        headers do not matter. Rows whose first field is not showrepl_INFO are returned with
        RecordType set to that field (for example an error row for an unreachable DC).
    #>
    [CmdletBinding()]
    param([AllowEmptyCollection()] [string[]]$Lines)
    $dataLines = @($Lines | Where-Object { $_ -and $_.Trim() -ne '' -and $_ -notmatch '^\s*showrepl_COLUMNS' -and $_ -match ',' })
    if ($dataLines.Count -eq 0) { return }
    foreach ($row in @($dataLines | ConvertFrom-Csv -Header $script:ShowreplColumns)) {
        $failures = 0
        [void][int]::TryParse([string]$row.NumberOfFailures, [ref]$failures)
        $status = 0
        [void][long]::TryParse([string]$row.LastFailureStatus, [ref]$status)
        [pscustomobject]@{
            RecordType        = [string]$row.RecordType
            DestinationSite   = [string]$row.DestinationSite
            DestinationDC     = ([string]$row.DestinationDC).ToUpperInvariant()
            NamingContext     = [string]$row.NamingContext
            SourceSite        = [string]$row.SourceSite
            SourceDC          = ([string]$row.SourceDC).ToUpperInvariant()
            TransportType     = [string]$row.TransportType
            NumberOfFailures  = $failures
            LastFailureTime   = (ConvertFrom-RepadminTime -Value ([string]$row.LastFailureTime))
            LastSuccessTime   = (ConvertFrom-RepadminTime -Value ([string]$row.LastSuccessTime))
            LastFailureStatus = $status
        }
    }
}

function ConvertFrom-RepadminReplSummary {
    <#
    .SYNOPSIS
        Parses the Source DSA and Destination DSA tables of repadmin /replsummary (English
        output only). Returns Role, DC, LargestDelta, Fails, Total and ErrorText.
    #>
    [CmdletBinding()]
    param([AllowEmptyCollection()] [string[]]$Lines)
    $role = ''
    foreach ($line in @($Lines)) {
        if ($line -match '^\s*Source DSA\s+largest delta') { $role = 'Source'; continue }
        if ($line -match '^\s*Destination DSA\s+largest delta') { $role = 'Destination'; continue }
        if (-not $role) { continue }
        if ($line -match '^\s+(\S+)\s+(>60 days|[0-9dhms:.]+)\s+(\d+)\s*/\s*(\d+)\s+(\d+)\s*(.*)$') {
            [pscustomobject]@{
                Role         = $role
                DC           = $Matches[1].ToUpperInvariant()
                LargestDelta = $Matches[2]
                Fails        = [int]$Matches[3]
                Total        = [int]$Matches[4]
                ErrorText    = $Matches[6].Trim()
            }
        }
        elseif ($line -match '^\s*Experienced the following operational errors') { $role = '' }
    }
}

function Get-TombstoneRisk {
    <#
    .SYNOPSIS
        Flags time since last successful replication against the tombstone lifetime:
        Exceeds (>= lifetime), Approaching (>= half the lifetime), None, or NotAssessed.
    #>
    [CmdletBinding()]
    param([AllowNull()] $HoursSinceLastSuccess, [AllowNull()] $TombstoneLifetimeDays)
    if ($null -eq $HoursSinceLastSuccess -or [string]$HoursSinceLastSuccess -eq '' -or $null -eq $TombstoneLifetimeDays) { return 'NotAssessed' }
    $days = [double]$HoursSinceLastSuccess / 24
    if ($days -ge [double]$TombstoneLifetimeDays) { return 'Exceeds' }
    if ($days -ge ([double]$TombstoneLifetimeDays / 2)) { return 'Approaching' }
    'None'
}

function Get-ReplicationHealth {
    <# .SYNOPSIS Health for one replication link. #>
    [CmdletBinding()]
    param([int]$ConsecutiveFailures, [AllowNull()] $LastResult, [string]$TombstoneRisk)
    if ($TombstoneRisk -eq 'Exceeds') { return 'Critical' }
    if ($ConsecutiveFailures -gt 0) { return 'Warning' }
    if ($null -ne $LastResult -and [string]$LastResult -ne '' -and [long]$LastResult -ne 0) { return 'Warning' }
    if ($TombstoneRisk -eq 'Approaching') { return 'Warning' }
    'Healthy'
}

function Get-ReplicationInventory {
    <# .SYNOPSIS Builds 11-Replication-Summary.csv: one row per destination DC, naming context and source DC. #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] [hashtable]$Context)

    $tsl = $Context.Environment.TombstoneLifetimeDays
    $nowUtc = (Get-Date).ToUniversalTime()
    $dcs = @(Get-InScopeDomainControllers -Context $Context)
    $dcByShort = @{}
    foreach ($dc in $dcs) { $dcByShort[(Get-ShortHostName -HostName $dc.HostName)] = $dc }

    # repadmin (primary).
    $repadminRows = @()
    $repadminAvailable = $false
    $summary = @()
    try {
        $replsummary = Invoke-ReadOnlyNativeTool -Tool 'repadmin' -Arguments @('/replsummary') -TimeoutSeconds 900 -Context $Context
        if ($replsummary.Available) {
            $repadminAvailable = $true
            Add-RawEvidence -Context $Context -RelativePath 'repadmin-replsummary.txt' -Lines (Get-NativeEvidenceLines -Result $replsummary) -Source 'repadmin /replsummary' -Module 'Replication'
            if ($Context.Capabilities.EnglishUI) { $summary = @(ConvertFrom-RepadminReplSummary -Lines $replsummary.StdOut) }
        }
        $showrepl = Invoke-ReadOnlyNativeTool -Tool 'repadmin' -Arguments @('/showrepl', '*', '/csv') -TimeoutSeconds 900 -Context $Context
        if ($showrepl.Available) {
            Add-RawEvidence -Context $Context -RelativePath 'repadmin-showrepl.csv' -Lines $showrepl.StdOut -Source 'repadmin /showrepl * /csv' -Module 'Replication'
            if (@($showrepl.StdErr).Count -gt 0) { Add-RawEvidence -Context $Context -RelativePath 'repadmin-showrepl.stderr.txt' -Lines $showrepl.StdErr -Source 'repadmin /showrepl * /csv (stderr)' -Module 'Replication' }
            $repadminRows = @(ConvertFrom-RepadminShowreplCsv -Lines $showrepl.StdOut)
        }
        foreach ($extra in @(@{ Args = @('/showconn', '*'); File = 'repadmin-showconn.txt' }, @{ Args = @('/queue', '*'); File = 'repadmin-queue.txt' })) {
            $r = Invoke-ReadOnlyNativeTool -Tool 'repadmin' -Arguments $extra.Args -TimeoutSeconds 600 -Context $Context
            if ($r.Available) { Add-RawEvidence -Context $Context -RelativePath $extra.File -Lines (Get-NativeEvidenceLines -Result $r) -Source ('repadmin ' + ($extra.Args -join ' ')) -Module 'Replication' }
        }
    }
    catch {
        Add-CollectionIssue -Context $Context -Module 'Replication' -Operation 'repadmin' -Severity Warning -CollectionStatus 'Failed' -Message 'repadmin collection failed' -ErrorRecord $_
    }
    if (-not $repadminAvailable) {
        Add-CollectionIssue -Context $Context -Module 'Replication' -Operation 'repadmin' -Severity Info -CollectionStatus 'NotAvailable' -Message 'repadmin.exe not present: the ActiveDirectory module cmdlets alone produce the replication file'
    }

    $deltaByDest = @{}
    $deltaBySource = @{}
    foreach ($s in $summary) {
        if ($s.Role -eq 'Destination') { $deltaByDest[$s.DC] = $s.LargestDelta } else { $deltaBySource[$s.DC] = $s.LargestDelta }
    }

    # AD module per DC (structured cross-check).
    $adRows = @{}
    $adStatusByDc = @{}
    $partnerCmdletAvailable = Test-CollectorCommand -Context $Context -Name 'Get-ADReplicationPartnerMetadata'
    if (-not $partnerCmdletAvailable) {
        Write-CollectorLog -Context $Context -Level INFO -Module 'Replication' -Message 'Get-ADReplicationPartnerMetadata is not available on this host (Windows Server 2012 and later); reading replication neighbors over RPC instead'
    }
    $progressItems = @($dcs)
    $progressIndex = 0
    foreach ($dc in $progressItems) {
        $progressIndex++
        Write-CollectorItemProgress -Context $Context -Activity 'Reading replication partners' -Item $dc.HostName -Index $progressIndex -Total $progressItems.Count
        $short = Get-ShortHostName -HostName $dc.HostName
        $metadata = $null
        $failures = @()
        $via = ''
        $adError = $null
        $rpcError = $null
        if (-not $partnerCmdletAvailable) {
            # The cmdlet is not on this host: the RPC read below is used.
        }
        elseif ($dc.AdwsReachable -eq $false) {
            Write-CollectorLog -Context $Context -Level INFO -Module 'Replication' -Target $dc.HostName -Message 'TCP 9389 (AD Web Services) was not reachable in the pre-flight check; reading replication neighbors over RPC instead of Get-ADReplicationPartnerMetadata'
        }
        else {
            try {
                $metadata = @(Get-ADReplicationPartnerMetadata -Target $dc.HostName -PartnerType Inbound -Partition '*' -ErrorAction Stop)
                try { $failures = @(Get-ADReplicationFailure -Target $dc.HostName -ErrorAction Stop) } catch { }
                $via = 'Get-ADReplicationPartnerMetadata'
                Add-RawJsonEvidence -Context $Context -RelativePath ('ReplPartners\' + $dc.HostName + '.json') -InputObject ([ordered]@{ PartnerMetadata = $metadata; Failures = $failures }) -Source ('Get-ADReplicationPartnerMetadata -Target ' + $dc.HostName + ' -PartnerType Inbound -Partition *; Get-ADReplicationFailure') -Module 'Replication'
            }
            catch { $adError = $_ }
        }
        if ($null -eq $metadata) {
            try {
                $metadata = @(Get-ReplicationNeighborsViaRpc -HostName $dc.HostName)
                $via = 'DomainController.GetAllReplicationNeighbors (RPC)'
                Add-RawJsonEvidence -Context $Context -RelativePath ('ReplPartners\' + $dc.HostName + '-rpc.json') -InputObject ([ordered]@{ ReplicationNeighbors = $metadata }) -Source ('System.DirectoryServices.ActiveDirectory DomainController.GetAllReplicationNeighbors() on ' + $dc.HostName) -Module 'Replication'
                if ($null -ne $adError) {
                    Add-CollectionIssue -Context $Context -Module 'Replication' -Target $dc.HostName -Operation 'Get-ADReplicationPartnerMetadata' -Severity Info -CollectionStatus 'Success' -Message ('Get-ADReplicationPartnerMetadata failed on ' + $dc.HostName + '; replication neighbors were read over RPC instead') -ErrorRecord $adError
                }
            }
            catch { $rpcError = $_ }
        }
        if ($null -eq $metadata) {
            $errorRecord = $rpcError
            if ($null -ne $adError) { $errorRecord = $adError }
            $status = Get-ErrorCollectionStatus -ErrorRecord $errorRecord
            $adStatusByDc[$short] = $status
            $parts = @()
            if ($null -ne $adError) { $parts += ('AD Web Services: ' + (Get-ErrorSummary -ErrorRecord $adError)) }
            elseif (-not $partnerCmdletAvailable) { $parts += 'Get-ADReplicationPartnerMetadata: not available on this host' }
            elseif ($dc.AdwsReachable -eq $false) { $parts += 'AD Web Services: TCP 9389 not reachable (pre-flight)' }
            if ($null -ne $rpcError) { $parts += ('RPC: ' + (Get-ErrorSummary -ErrorRecord $rpcError)) }
            Add-CollectionIssue -Context $Context -Module 'Replication' -Target $dc.HostName -Operation 'Get-ADReplicationPartnerMetadata; GetAllReplicationNeighbors (RPC)' -Severity Warning -CollectionStatus $status -Message ('Replication partner metadata could not be read from ' + $dc.HostName + ' (' + ($parts -join '; ') + ')')
            continue
        }

        foreach ($m in $metadata) {
            $partnerDN = [string](Get-PropertyValue -InputObject $m -Name 'Partner')
            $sourceSite = ''
            if ($partnerDN) {
                $sourceShort = (Get-RdnValue -DistinguishedName $partnerDN -Index 1).ToUpperInvariant()
                $sourceSite = Get-RdnValue -DistinguishedName $partnerDN -Index 3
            }
            else {
                $sourceShort = Get-ShortHostName -HostName ([string](Get-PropertyValue -InputObject $m -Name 'PartnerHostName'))
                if ($dcByShort.ContainsKey($sourceShort)) { $sourceSite = [string]$dcByShort[$sourceShort].Site }
            }
            $partition = [string](Get-PropertyValue -InputObject $m -Name 'Partition')
            $failure = $null
            if ($partnerDN) { $failure = @($failures | Where-Object { [string](Get-PropertyValue -InputObject $_ -Name 'Partner') -eq $partnerDN }) | Select-Object -First 1 }
            $key = ($short + '|' + $partition + '|' + $sourceShort).ToLowerInvariant()
            $adRows[$key] = [pscustomobject]@{
                DestinationDC       = $short
                NamingContext       = $partition
                SourceDC            = $sourceShort
                SourceSite          = $sourceSite
                LastAttempt         = Get-PropertyValue -InputObject $m -Name 'LastReplicationAttempt'
                LastSuccess         = Get-PropertyValue -InputObject $m -Name 'LastReplicationSuccess'
                LastResult          = Get-PropertyValue -InputObject $m -Name 'LastReplicationResult'
                ConsecutiveFailures = [int](Get-PropertyValue -InputObject $m -Name 'ConsecutiveReplicationFailures')
                Transport           = [string](Get-PropertyValue -InputObject $m -Name 'IntersiteTransportType')
                FailureCount        = Get-PropertyValue -InputObject $failure -Name 'FailureCount'
                FirstFailureTime    = Get-PropertyValue -InputObject $failure -Name 'FirstFailureTime'
                Via                 = $via
            }
        }
        $adStatusByDc[$short] = 'Success'
    }

    $emitted = @{}
    $dcsWithRows = @{}

    foreach ($row in $repadminRows) {
        if ($row.RecordType -notmatch 'showrepl_INFO') {
            New-CollectorRecord -Context $Context -Source 'repadmin /showrepl * /csv' -CollectionStatus 'Failed' -SourceServer $row.DestinationSite -Data ([ordered]@{ HealthStatus = 'NotAssessed' }) -Detail ('repadmin reported: ' + (@($row.RecordType, $row.DestinationSite, $row.DestinationDC, $row.NamingContext) -join ' ').Trim())
            continue
        }
        if ($dcs.Count -gt 0 -and -not $dcByShort.ContainsKey($row.DestinationDC)) { continue }
        $dc = $dcByShort[$row.DestinationDC]
        $key = ($row.DestinationDC + '|' + $row.NamingContext + '|' + $row.SourceDC).ToLowerInvariant()
        $ad = $adRows[$key]
        $emitted[$key] = $true
        $dcsWithRows[$row.DestinationDC] = $true

        $hours = ''
        if ($row.LastSuccessTime -is [datetime]) { $hours = [Math]::Round(($nowUtc - $row.LastSuccessTime).TotalHours, 1) }
        $risk = Get-TombstoneRisk -HoursSinceLastSuccess $hours -TombstoneLifetimeDays $tsl

        $crossCheck = 'NotAvailable'
        $crossDetail = ''
        if ($null -ne $ad) {
            $crossCheck = 'Match'
            if ($ad.ConsecutiveFailures -ne $row.NumberOfFailures) { $crossCheck = 'Mismatch'; $crossDetail = 'Consecutive failures: repadmin ' + $row.NumberOfFailures + ', AD module ' + $ad.ConsecutiveFailures }
            if ($ad.LastSuccess -is [datetime] -and $row.LastSuccessTime -is [datetime]) {
                $diff = [Math]::Abs(($ad.LastSuccess.ToUniversalTime() - $row.LastSuccessTime).TotalMinutes)
                if ($diff -gt 60) { $crossCheck = 'Mismatch'; $crossDetail = ($crossDetail + ' Last success differs by ' + [Math]::Round($diff) + ' minutes').Trim() }
            }
        }
        elseif ($adStatusByDc.ContainsKey($row.DestinationDC) -and $adStatusByDc[$row.DestinationDC] -ne 'Success') {
            $crossDetail = 'AD module ' + $adStatusByDc[$row.DestinationDC]
        }

        $domainName = ''
        if ($null -ne $dc) { $domainName = $dc.Domain }
        $data = [ordered]@{
            DestinationDC          = $row.DestinationDC
            DestinationSite        = $row.DestinationSite
            NamingContext          = $row.NamingContext
            SourceDC               = $row.SourceDC
            SourceSite             = $row.SourceSite
            TransportType          = $row.TransportType
            LastAttemptUtc         = (ConvertTo-IsoUtcString -Value (Get-PropertyValue -InputObject $ad -Name 'LastAttempt'))
            LastSuccessUtc         = (ConvertTo-IsoUtcString -Value $row.LastSuccessTime)
            LastFailureUtc         = (ConvertTo-IsoUtcString -Value $row.LastFailureTime)
            LastResultCode         = $row.LastFailureStatus
            ConsecutiveFailures    = $row.NumberOfFailures
            HoursSinceLastSuccess  = $hours
            TombstoneLifetimeDays  = $tsl
            TombstoneRisk          = $risk
            DestinationLargestDelta = $deltaByDest[$row.DestinationDC]
            SourceLargestDelta     = $deltaBySource[$row.SourceDC]
            ReportedFailureCount   = (Get-PropertyValue -InputObject $ad -Name 'FailureCount')
            FirstFailureTimeUtc    = (ConvertTo-IsoUtcString -Value (Get-PropertyValue -InputObject $ad -Name 'FirstFailureTime'))
            PrimarySource          = 'repadmin /showrepl * /csv'
            CrossCheckStatus       = $crossCheck
            CrossCheckDetail       = $crossDetail
            HealthStatus           = (Get-ReplicationHealth -ConsecutiveFailures $row.NumberOfFailures -LastResult $row.LastFailureStatus -TombstoneRisk $risk)
        }
        $sourceText = 'repadmin /showrepl * /csv'
        if ($null -ne $ad) { $sourceText = $sourceText + '; ' + $ad.Via }
        New-CollectorRecord -Context $Context -Source $sourceText -CollectionStatus 'Success' -Domain $domainName -SourceServer $(if ($null -ne $dc) { $dc.HostName } else { $row.DestinationDC }) -Data $data
    }

    # AD module rows that repadmin did not produce (repadmin missing or DC not answered).
    foreach ($key in @($adRows.Keys)) {
        if ($emitted.ContainsKey($key)) { continue }
        $ad = $adRows[$key]
        $dc = $dcByShort[$ad.DestinationDC]
        $dcsWithRows[$ad.DestinationDC] = $true
        $hours = ''
        if ($ad.LastSuccess -is [datetime]) { $hours = [Math]::Round(($nowUtc - $ad.LastSuccess.ToUniversalTime()).TotalHours, 1) }
        $risk = Get-TombstoneRisk -HoursSinceLastSuccess $hours -TombstoneLifetimeDays $tsl
        $domainName = ''
        $siteName = ''
        if ($null -ne $dc) { $domainName = $dc.Domain; $siteName = $dc.Site }
        $crossCheck = 'NotAvailable'
        if ($repadminRows.Count -gt 0) { $crossCheck = 'Mismatch' }
        $adSource = 'Get-ADReplicationPartnerMetadata; Get-ADReplicationFailure'
        if ($ad.Via -ne 'Get-ADReplicationPartnerMetadata') { $adSource = $ad.Via }
        New-CollectorRecord -Context $Context -Source $adSource -CollectionStatus 'Success' -Domain $domainName -SourceServer $(if ($null -ne $dc) { $dc.HostName } else { $ad.DestinationDC }) -Data ([ordered]@{
                DestinationDC         = $ad.DestinationDC
                DestinationSite       = $siteName
                NamingContext         = $ad.NamingContext
                SourceDC              = $ad.SourceDC
                SourceSite            = $ad.SourceSite
                TransportType         = $ad.Transport
                LastAttemptUtc        = (ConvertTo-IsoUtcString -Value $ad.LastAttempt)
                LastSuccessUtc        = (ConvertTo-IsoUtcString -Value $ad.LastSuccess)
                LastResultCode        = $ad.LastResult
                ConsecutiveFailures   = $ad.ConsecutiveFailures
                HoursSinceLastSuccess = $hours
                TombstoneLifetimeDays = $tsl
                TombstoneRisk         = $risk
                DestinationLargestDelta = $deltaByDest[$ad.DestinationDC]
                SourceLargestDelta    = $deltaBySource[$ad.SourceDC]
                ReportedFailureCount  = $ad.FailureCount
                FirstFailureTimeUtc   = (ConvertTo-IsoUtcString -Value $ad.FirstFailureTime)
                PrimarySource         = $ad.Via
                CrossCheckStatus      = $crossCheck
                CrossCheckDetail      = $(if ($repadminRows.Count -gt 0) { 'Link not present in repadmin /showrepl output' } else { 'repadmin not available' })
                HealthStatus          = (Get-ReplicationHealth -ConsecutiveFailures $ad.ConsecutiveFailures -LastResult $ad.LastResult -TombstoneRisk $risk)
            })
    }

    # DCs with no replication data from either source. A forest with a single DC has no
    # replication partners, so that is reported as NotApplicable rather than NoData.
    $forestDcCount = @($Context.Environment.DomainControllers | Where-Object { $null -ne $_ -and $_.HostName }).Count
    foreach ($dc in $dcs) {
        $short = Get-ShortHostName -HostName $dc.HostName
        if ($dcsWithRows.ContainsKey($short)) { continue }
        $status = 'Failed'
        if ($adStatusByDc.ContainsKey($short)) { $status = $adStatusByDc[$short] }
        if ($status -eq 'Success') { $status = 'NoData' }
        if ($forestDcCount -le 1 -and ($status -eq 'NoData' -or $status -eq 'Success')) {
            New-CollectorRecord -Context $Context -Source 'repadmin /showrepl; Get-ADReplicationPartnerMetadata' -CollectionStatus 'NotApplicable' -Domain $dc.Domain -SourceServer $dc.HostName -Data ([ordered]@{ DestinationDC = $short; DestinationSite = $dc.Site; HealthStatus = 'NotApplicable' }) -Detail 'Single Domain Controller in the forest: there are no replication partners'
            continue
        }
        New-CollectorRecord -Context $Context -Source 'repadmin /showrepl; Get-ADReplicationPartnerMetadata' -CollectionStatus $status -Domain $dc.Domain -SourceServer $dc.HostName -Data ([ordered]@{ DestinationDC = $short; DestinationSite = $dc.Site; HealthStatus = 'NotAssessed' }) -Detail 'No inbound replication data could be collected for this DC'
    }
}

Export-ModuleMember -Function ConvertFrom-RepadminTime, ConvertFrom-RepadminShowreplCsv, ConvertFrom-RepadminReplSummary, Get-TombstoneRisk,
Get-ReplicationHealth, Get-ReplicationInventory
