#Requires -Version 5.1
<#
    Backup.psm1 - AD backup metadata (plan section 20).

    AD naming-context backup metadata: repadmin /showbackup * (raw and parsed) and, as the
    structured cross-check, Get-ADReplicationAttributeMetadata -Properties dSASignature,
    whose LastOriginatingChangeTime is the last AD-aware (VSS NTDS writer) backup.

    Windows Server Backup: wbadmin get versions on the execution host only (wbadmin is
    local-only and is present only with the Windows Server Backup feature), and the
    Microsoft-Windows-Backup event log read remotely with Get-WinEvent for other DCs.

    AD naming-context backup metadata and Windows Server Backup information are reported
    as distinct record types. Third-party backup products are NotAssessed.
#>

Import-Module (Join-Path -Path $PSScriptRoot -ChildPath 'Core.psm1')
Import-Module (Join-Path -Path $PSScriptRoot -ChildPath 'NativeTools.psm1')

# Microsoft-Windows-Backup/Operational event IDs. To be confirmed in testing (plan 20).
$script:BackupSuccessEventIds = @(4, 14)
$script:BackupFailureEventIds = @(5, 8, 9, 17, 22, 49, 50, 52, 517, 518, 521, 527, 528, 544, 545, 546, 561, 564, 612)

function ConvertFrom-RepadminShowBackup {
    <#
    .SYNOPSIS
        Parses repadmin /showbackup output: for each DC and naming context, the
        dSASignature originating time (local time of the host) and version.
    #>
    [CmdletBinding()]
    param([AllowEmptyCollection()] [string[]]$Lines)
    $dc = ''
    $nc = ''
    foreach ($line in @($Lines)) {
        if ($line -match 'against (?:full|read-only|partial) DC (\S+)') { $dc = $Matches[1].ToLowerInvariant(); continue }
        if ($line -match '^(DC|CN|OU)=\S') { $nc = $line.Trim(); continue }
        if ($nc -and $line -match '(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\s+(\d+)\s+dSASignature') {
            $time = [datetime]::MinValue
            $utc = $null
            if ([datetime]::TryParseExact($Matches[1], 'yyyy-MM-dd HH:mm:ss', [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AssumeLocal, [ref]$time)) { $utc = $time.ToUniversalTime() }
            [pscustomobject]@{ DomainController = $dc; NamingContext = $nc; LastBackupUtc = $utc; Version = [int]$Matches[2] }
        }
    }
}

function Get-BackupHealth {
    <#
    .SYNOPSIS
        Health from days since the last AD-aware backup: Critical at or beyond the
        tombstone lifetime, Warning when older than 7 days or when no backup is recorded
        (dSASignature version 1), otherwise Healthy.
    #>
    [CmdletBinding()]
    param([AllowNull()] $DaysSinceBackup, [AllowNull()] $Version, [AllowNull()] $TombstoneLifetimeDays)
    if ($null -ne $Version -and [string]$Version -ne '' -and [int]$Version -le 1) { return 'Warning' }
    if ($null -eq $DaysSinceBackup -or [string]$DaysSinceBackup -eq '') { return 'NotAssessed' }
    if ($null -ne $TombstoneLifetimeDays -and [double]$DaysSinceBackup -ge [double]$TombstoneLifetimeDays) { return 'Critical' }
    if ([double]$DaysSinceBackup -gt 7) { return 'Warning' }
    'Healthy'
}

function Get-NamingContextTargets {
    <# .SYNOPSIS Lists naming contexts with a server to query each one. #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] [hashtable]$Context)
    $environment = $Context.Environment
    $targets = @()
    foreach ($domainName in @($environment.Domains)) {
        $targets += [pscustomobject]@{ NamingContext = (ConvertTo-DomainDN -DomainName $domainName); Server = (Get-DomainQueryServer -Context $Context -Domain $domainName); Domain = $domainName }
    }
    $targets += [pscustomobject]@{ NamingContext = $environment.ConfigurationNC; Server = $environment.DiscoveryServer; Domain = $environment.ForestRootDomain }
    $targets += [pscustomobject]@{ NamingContext = $environment.SchemaNC; Server = $environment.DiscoveryServer; Domain = $environment.ForestRootDomain }
    foreach ($partition in @($environment.ForestObject.ApplicationPartitions)) {
        $dn = [string]$partition
        if (-not $dn) { continue }
        $server = $environment.DiscoveryServer
        $domain = $environment.ForestRootDomain
        if ($dn -match '^DC=DomainDnsZones,(.+)$') {
            $domain = ConvertTo-DomainNameFromDN -DistinguishedName $Matches[1]
            if (@($environment.Domains) -notcontains $domain) { continue }
            $server = Get-DomainQueryServer -Context $Context -Domain $domain
        }
        $targets += [pscustomobject]@{ NamingContext = $dn; Server = $server; Domain = $domain }
    }
    # Any other naming context the discovery DC lists in its RootDSE (namingContexts), so
    # every partition it holds gets a dSASignature row even if the forest object missed it.
    $known = @{}
    foreach ($t in $targets) { if ($t.NamingContext) { $known[([string]$t.NamingContext).ToLowerInvariant()] = $true } }
    foreach ($nc in @(Get-PropertyValue -InputObject $environment.RootDse -Name 'namingContexts')) {
        $dn = [string]$nc
        if (-not $dn -or $known.ContainsKey($dn.ToLowerInvariant())) { continue }
        $domain = $environment.ForestRootDomain
        $candidate = ConvertTo-DomainNameFromDN -DistinguishedName $dn
        if (@($environment.Domains) -contains $candidate) { $domain = $candidate }
        $targets += [pscustomobject]@{ NamingContext = $dn; Server = $environment.DiscoveryServer; Domain = $domain }
        $known[$dn.ToLowerInvariant()] = $true
    }
    $targets
}

function Get-BackupMetadata {
    <# .SYNOPSIS Builds 13-AD-Backup-Metadata.csv. #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] [hashtable]$Context)

    $tsl = $Context.Environment.TombstoneLifetimeDays
    $nowUtc = (Get-Date).ToUniversalTime()

    $repadminByNc = @{}
    try {
        $showbackup = Invoke-ReadOnlyNativeTool -Tool 'repadmin' -Arguments @('/showbackup', '*') -TimeoutSeconds 600 -Context $Context
        if ($showbackup.Available) {
            Add-RawEvidence -Context $Context -RelativePath 'repadmin-showbackup.txt' -Lines (Get-NativeEvidenceLines -Result $showbackup) -Source 'repadmin /showbackup *' -Module 'Backup'
            foreach ($entry in @(ConvertFrom-RepadminShowBackup -Lines $showbackup.StdOut)) {
                $key = $entry.NamingContext.ToLowerInvariant()
                if (-not $repadminByNc.ContainsKey($key) -or ($entry.LastBackupUtc -is [datetime] -and ($null -eq $repadminByNc[$key].LastBackupUtc -or $entry.LastBackupUtc -gt $repadminByNc[$key].LastBackupUtc))) {
                    $repadminByNc[$key] = $entry
                }
            }
        }
    }
    catch { Add-CollectionIssue -Context $Context -Module 'Backup' -Operation 'repadmin /showbackup' -Severity Warning -Message 'repadmin /showbackup failed' -ErrorRecord $_ }

    foreach ($target in @(Get-NamingContextTargets -Context $Context)) {
        $repadmin = $repadminByNc[$target.NamingContext.ToLowerInvariant()]
        $repadminUtc = $null
        if ($null -ne $repadmin) { $repadminUtc = $repadmin.LastBackupUtc }
        try {
            $metadata = Get-ADReplicationAttributeMetadata -Object $target.NamingContext -Server $target.Server -Properties 'dSASignature' -ErrorAction Stop |
                Where-Object { [string]$_.AttributeName -eq 'dSASignature' } | Select-Object -First 1
            $last = Get-PropertyValue -InputObject $metadata -Name 'LastOriginatingChangeTime'
            $version = Get-PropertyValue -InputObject $metadata -Name 'Version'
            $days = ''
            if ($last -is [datetime]) { $days = [Math]::Round(($nowUtc - $last.ToUniversalTime()).TotalDays, 1) }
            $cross = 'NotAvailable'
            if ($null -ne $repadminUtc -and $last -is [datetime]) {
                $cross = 'Match'
                if ([Math]::Abs(($repadminUtc - $last.ToUniversalTime()).TotalMinutes) -gt 5) { $cross = 'Mismatch' }
            }
            $detail = ''
            if ($null -ne $version -and [int]$version -le 1) { $detail = 'dSASignature version 1: no AD-aware backup recorded since the naming context was created' }
            New-CollectorRecord -Context $Context -Source 'Get-ADReplicationAttributeMetadata (dSASignature); repadmin /showbackup' -Domain $target.Domain -SourceServer $(([string](Get-PropertyValue -InputObject $metadata -Name 'Server')).ToLowerInvariant()) -Data ([ordered]@{
                    RecordType            = 'ADNamingContextBackup'
                    NamingContext         = $target.NamingContext
                    QueriedServer         = $target.Server
                    LastBackupUtc         = (ConvertTo-IsoUtcString -Value $last)
                    DaysSinceLastBackup   = $days
                    DSASignatureVersion   = $version
                    OriginatingDSA        = [string](Get-PropertyValue -InputObject $metadata -Name 'LastOriginatingChangeDirectoryServerIdentity')
                    RepadminLastBackupUtc = (ConvertTo-IsoUtcString -Value $repadminUtc)
                    CrossCheckStatus      = $cross
                    TombstoneLifetimeDays = $tsl
                    HealthStatus          = (Get-BackupHealth -DaysSinceBackup $days -Version $version -TombstoneLifetimeDays $tsl)
                }) -Detail $detail
        }
        catch {
            $status = Get-ErrorCollectionStatus -ErrorRecord $_
            $days = ''
            $source = 'Get-ADReplicationAttributeMetadata (dSASignature)'
            if ($repadminUtc -is [datetime]) {
                $days = [Math]::Round(($nowUtc - $repadminUtc).TotalDays, 1)
                $status = 'Partial'
                $source = 'repadmin /showbackup (fallback)'
            }
            New-CollectorRecord -Context $Context -Source $source -CollectionStatus $status -Domain $target.Domain -SourceServer $target.Server -Data ([ordered]@{
                    RecordType            = 'ADNamingContextBackup'
                    NamingContext         = $target.NamingContext
                    QueriedServer         = $target.Server
                    DaysSinceLastBackup   = $days
                    RepadminLastBackupUtc = (ConvertTo-IsoUtcString -Value $repadminUtc)
                    CrossCheckStatus      = 'NotAvailable'
                    TombstoneLifetimeDays = $tsl
                    HealthStatus          = $(if ($days -ne '') { Get-BackupHealth -DaysSinceBackup $days -Version $null -TombstoneLifetimeDays $tsl } else { 'NotAssessed' })
                }) -Detail (Get-ErrorSummary -ErrorRecord $_)
        }
    }

    Get-WindowsServerBackupLocal -Context $Context
    Get-WindowsServerBackupEvents -Context $Context

    New-CollectorRecord -Context $Context -Source 'Not assessed' -CollectionStatus 'NotApplicable' -Data ([ordered]@{
            RecordType   = 'ThirdPartyBackup'
            HealthStatus = 'NotAssessed'
        }) -Detail 'Third-party backup products cannot be assessed with Microsoft-native tooling. repadmin /showbackup does not prove that a usable server or system-state backup exists.'
}

function Get-WindowsServerBackupLocal {
    <# .SYNOPSIS wbadmin get versions on the execution host (local-only, elevated, feature must be installed). #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] [hashtable]$Context)
    $computer = [string]$Context.Environment.HostName
    $data = [ordered]@{ RecordType = 'WindowsServerBackupLocal'; ComputerName = $computer; HealthStatus = 'NotAssessed' }

    if ($Context.Environment.HostType -ne 'DomainController') {
        New-CollectorRecord -Context $Context -Source 'wbadmin get versions' -CollectionStatus 'NotApplicable' -SourceServer $computer -Data $data -Detail 'The execution host is not a Domain Controller; wbadmin only reports local backups'
        return
    }
    try { $r = Invoke-ReadOnlyNativeTool -Tool 'wbadmin' -Arguments @('get', 'versions') -TimeoutSeconds 300 -Context $Context }
    catch {
        New-CollectorRecord -Context $Context -Source 'wbadmin get versions' -CollectionStatus 'Failed' -SourceServer $computer -Data $data -Detail (Get-ErrorSummary -ErrorRecord $_)
        return
    }
    if (-not $r.Available) {
        New-CollectorRecord -Context $Context -Source 'wbadmin get versions' -CollectionStatus 'NotAvailable' -SourceServer $computer -Data $data -Detail 'wbadmin.exe not present (Windows Server Backup feature not installed)'
        return
    }
    Add-RawEvidence -Context $Context -RelativePath 'wbadmin-get-versions.txt' -Lines (Get-NativeEvidenceLines -Result $r) -Source 'wbadmin get versions' -Module 'Backup'
    $versions = @($r.StdOut | Where-Object { $_ -match '^\s*Version identifier:\s*(.+)$' } | ForEach-Object { ($_ -replace '^\s*Version identifier:\s*', '').Trim() })
    $status = 'Success'
    $detail = ''
    if (-not $r.Succeeded) {
        $status = 'Failed'
        $detail = $r.Error
        if ((@($r.StdOut) -join ' ') -match 'no backup|There are no') { $status = 'NoData'; $detail = 'No Windows Server Backup versions found' }
        elseif ((@($r.StdOut) -join ' ') -match 'Access is denied|elevat') { $status = 'AccessDenied' }
    }
    if (-not $Context.Capabilities.EnglishUI) { $detail = ($detail + ' Output not parsed (non-English host); see raw file').Trim() }
    $data['BackupVersionCount'] = $versions.Count
    $data['LatestVersionIdentifier'] = $(if ($versions.Count -gt 0) { $versions[-1] } else { '' })
    $data['RawFile'] = 'wbadmin-get-versions.txt'
    New-CollectorRecord -Context $Context -Source 'wbadmin get versions' -CollectionStatus $status -SourceServer $computer -Data $data -Detail $detail
}

function Get-WindowsServerBackupEvents {
    <# .SYNOPSIS Reads the Microsoft-Windows-Backup event log on each DC (last 30 days). #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] [hashtable]$Context)

    $since = (Get-Date).AddDays(-30)
    $progressItems = @(@(Get-InScopeDomainControllers -Context $Context))
    $progressIndex = 0
    foreach ($dc in $progressItems) {
        $progressIndex++
        Write-CollectorItemProgress -Context $Context -Activity 'Reading backup event log' -Item $dc.HostName -Index $progressIndex -Total $progressItems.Count
        $data = [ordered]@{ RecordType = 'WindowsServerBackupEvents'; ComputerName = $dc.HostName; HealthStatus = 'NotAssessed' }
        try {
            $events = @(Get-WinEvent -ComputerName $dc.HostName -FilterHashtable @{ LogName = 'Microsoft-Windows-Backup'; StartTime = $since } -MaxEvents 500 -ErrorAction Stop)
            $success = @($events | Where-Object { $script:BackupSuccessEventIds -contains [int]$_.Id } | Sort-Object -Property TimeCreated -Descending | Select-Object -First 1)
            $failure = @($events | Where-Object { $script:BackupFailureEventIds -contains [int]$_.Id } | Sort-Object -Property TimeCreated -Descending | Select-Object -First 1)
            $data['EventsLast30Days'] = $events.Count
            $data['LastSuccessUtc'] = $(if ($success.Count -gt 0) { ConvertTo-IsoUtcString -Value $success[0].TimeCreated } else { '' })
            $data['LastFailureUtc'] = $(if ($failure.Count -gt 0) { ConvertTo-IsoUtcString -Value $failure[0].TimeCreated } else { '' })
            $data['LastFailureEventId'] = $(if ($failure.Count -gt 0) { $failure[0].Id } else { '' })
            $health = 'Healthy'
            if ($success.Count -eq 0) { $health = 'Observation' }
            if ($failure.Count -gt 0 -and ($success.Count -eq 0 -or $failure[0].TimeCreated -gt $success[0].TimeCreated)) { $health = 'Warning' }
            $data['HealthStatus'] = $health
            New-CollectorRecord -Context $Context -Source 'Get-WinEvent (Microsoft-Windows-Backup)' -Domain $dc.Domain -SourceServer $dc.HostName -Data $data
        }
        catch {
            $message = Get-ErrorSummary -ErrorRecord $_
            $id = [string]$_.FullyQualifiedErrorId
            $status = Get-ErrorCollectionStatus -ErrorRecord $_
            if ($id -like 'NoMatchingEventsFound*' -or $message -match 'No events were found') {
                $status = 'NoData'
                $data['EventsLast30Days'] = 0
                $data['HealthStatus'] = 'Observation'
                $message = 'Windows Server Backup log present but no events in the last 30 days'
            }
            elseif ($message -match 'There is not an event log|could not be found|channel') {
                $status = 'NotAvailable'
                $message = 'Microsoft-Windows-Backup log not present (Windows Server Backup not installed): ' + $message
            }
            New-CollectorRecord -Context $Context -Source 'Get-WinEvent (Microsoft-Windows-Backup)' -CollectionStatus $status -Domain $dc.Domain -SourceServer $dc.HostName -Data $data -Detail $message
        }
    }
}

Export-ModuleMember -Function ConvertFrom-RepadminShowBackup, Get-BackupHealth, Get-NamingContextTargets, Get-BackupMetadata,
Get-WindowsServerBackupLocal, Get-WindowsServerBackupEvents
