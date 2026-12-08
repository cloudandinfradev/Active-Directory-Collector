#Requires -Version 5.1
<#
    SysvolTime.psm1 - SYSVOL replication state (plan section 22A) and DC time
    configuration (plan section 22B).

    SYSVOL: dfsrmig /getglobalstate and /getmigrationstate (local domain, DCs only);
    msDFSR-Flags on CN=DFSR-GlobalSettings,CN=System via Get-ADObject (absent or 0 = FRS,
    48 = DFSR migration Eliminated); the DFSR and FRS SYSVOL objects; per DC the DFSR and
    NtFrs services, the SYSVOL/NETLOGON shares, root\MicrosoftDfs DfsrReplicatedFolderInfo
    and recent DFS Replication events.

    Time: w32tm /query /computer:<DC> /source and /configuration, with a StdRegProv
    registry read (read methods only) as the fallback.
#>

Import-Module (Join-Path -Path $PSScriptRoot -ChildPath 'Core.psm1')
Import-Module (Join-Path -Path $PSScriptRoot -ChildPath 'NativeTools.psm1')
Import-Module (Join-Path -Path $PSScriptRoot -ChildPath 'DomainControllers.psm1')

$script:DfsrFolderStates = @{
    '0' = 'Uninitialized'
    '1' = 'Initialized'
    '2' = 'Initial Sync'
    '3' = 'Auto Recovery'
    '4' = 'Normal'
    '5' = 'In Error'
}

# DFS Replication events that indicate paused, stopped or failing SYSVOL replication.
$script:DfsrProblemEventIds = @(2213, 2104, 2004, 4012, 5002, 5008, 5014)
$script:DfsrInfoEventIds = @(2212, 4614, 4602)

function ConvertFrom-DfsrmigOutput {
    <# .SYNOPSIS Returns the global state name (Start, Prepared, Redirected, Eliminated) from dfsrmig output, or ''. #>
    [CmdletBinding()]
    param([AllowEmptyCollection()] [string[]]$Lines)
    $text = (@($Lines) -join "`n")
    if ($text -match "'(Start|Prepared|Redirected|Eliminated)'") { return $Matches[1] }
    if ($text -match '\b(Start|Prepared|Redirected|Eliminated)\b') { return $Matches[1] }
    ''
}

function ConvertFrom-MsDfsrFlags {
    <# .SYNOPSIS Maps msDFSR-Flags to a migration state: absent/0 Start, 16 Prepared, 32 Redirected, 48 Eliminated. #>
    [CmdletBinding()]
    param([AllowNull()] $Flags)
    if ($null -eq $Flags -or [string]$Flags -eq '') { return 'NotSet' }
    switch ([int]$Flags) {
        0 { 'Start' }
        16 { 'Prepared' }
        32 { 'Redirected' }
        48 { 'Eliminated' }
        default { 'Unknown (' + $Flags + ')' }
    }
}

function Get-SysvolMechanismDecision {
    <#
    .SYNOPSIS
        Decides the SYSVOL replication mechanism: DFSR, FRS, Migrating or Unknown.
        dfsrmig wins when available; then msDFSR-Flags; when the flags are not set the
        presence of the DFSR and FRS SYSVOL objects decides.
    #>
    [CmdletBinding()]
    param(
        [AllowEmptyString()] [string]$DfsrmigState = '',
        [AllowEmptyString()] [string]$FlagsState = 'NotSet',
        $DfsrGroupPresent = $null,
        $FrsObjectPresent = $null
    )
    $state = $DfsrmigState
    if (-not $state -and $FlagsState -and $FlagsState -ne 'NotSet' -and $FlagsState -notlike 'Unknown*') { $state = $FlagsState }
    switch ($state) {
        'Eliminated' { return 'DFSR' }
        'Prepared' { return 'Migrating' }
        'Redirected' { return 'Migrating' }
        'Start' {
            if ($DfsrGroupPresent -eq $true -and $FrsObjectPresent -eq $false) { return 'DFSR' }
            return 'FRS'
        }
    }
    if ($FlagsState -eq 'NotSet') {
        if ($DfsrGroupPresent -eq $true -and $FrsObjectPresent -ne $true) { return 'DFSR' }
        if ($FrsObjectPresent -eq $true) { return 'FRS' }
        if ($DfsrGroupPresent -eq $false -and $FrsObjectPresent -eq $false) { return 'Unknown' }
        return 'FRS'
    }
    'Unknown'
}

function Test-AdObjectExists {
    <# .SYNOPSIS True/False when the object exists, $null when it could not be checked. #>
    [CmdletBinding()]
    param([string]$Identity, [string]$Server)
    try {
        $null = Get-ADObject -Identity $Identity -Server $Server -ErrorAction Stop
        return $true
    }
    catch {
        if (Test-NotFoundError -ErrorRecord $_) { return $false }
        return $null
    }
}

function Get-SysvolReplicationState {
    <# .SYNOPSIS Builds 20-SYSVOL-Replication.csv. #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] [hashtable]$Context)

    $environment = $Context.Environment
    foreach ($domainName in @($environment.Domains)) {
        $domainDN = ConvertTo-DomainDN -DomainName $domainName
        $domainServer = Get-DomainQueryServer -Context $Context -Domain $domainName
        $details = @()
        $status = 'Success'
        $sources = @()

        $dfsrmigState = ''
        if ($domainName -eq $environment.CurrentDomain) {
            try {
                $global = Invoke-ReadOnlyNativeTool -Tool 'dfsrmig' -Arguments @('/getglobalstate') -TimeoutSeconds 120 -Context $Context
                if ($global.Available) {
                    Add-RawEvidence -Context $Context -RelativePath 'dfsrmig-getglobalstate.txt' -Lines (Get-NativeEvidenceLines -Result $global) -Source 'dfsrmig /getglobalstate' -Module 'SysvolTime'
                    $dfsrmigState = ConvertFrom-DfsrmigOutput -Lines $global.StdOut
                    $sources += 'dfsrmig /getglobalstate'
                    $migration = Invoke-ReadOnlyNativeTool -Tool 'dfsrmig' -Arguments @('/getmigrationstate') -TimeoutSeconds 300 -Context $Context
                    Add-RawEvidence -Context $Context -RelativePath 'dfsrmig-getmigrationstate.txt' -Lines (Get-NativeEvidenceLines -Result $migration) -Source 'dfsrmig /getmigrationstate' -Module 'SysvolTime'
                }
                else { $details += 'dfsrmig.exe not present; msDFSR-Flags used' }
            }
            catch { $details += ('dfsrmig: ' + (Get-ErrorSummary -ErrorRecord $_)) }
        }

        $flags = $null
        $flagsState = 'NotSet'
        $settings = $null
        $settingsDN = 'CN=DFSR-GlobalSettings,CN=System,' + $domainDN
        try {
            $settings = Get-ADObject -Identity $settingsDN -Properties 'msDFSR-Flags' -Server $domainServer -ErrorAction Stop
            $flags = Get-PropertyValue -InputObject $settings -Name 'msDFSR-Flags'
            $flagsState = ConvertFrom-MsDfsrFlags -Flags $flags
            $sources += 'Get-ADObject (msDFSR-Flags)'
        }
        catch {
            if (-not (Test-NotFoundError -ErrorRecord $_)) {
                $status = 'Partial'
                $details += ('msDFSR-Flags: ' + (Get-ErrorSummary -ErrorRecord $_))
            }
        }
        $dfsrGroup = Test-AdObjectExists -Identity ('CN=Domain System Volume,' + $settingsDN) -Server $domainServer
        $frsObject = Test-AdObjectExists -Identity ('CN=Domain System Volume (SYSVOL share),CN=File Replication Service,CN=System,' + $domainDN) -Server $domainServer

        $mechanism = Get-SysvolMechanismDecision -DfsrmigState $dfsrmigState -FlagsState $flagsState -DfsrGroupPresent $dfsrGroup -FrsObjectPresent $frsObject
        Add-RawJsonEvidence -Context $Context -RelativePath ('SYSVOL\' + $domainName + '.json') -InputObject ([ordered]@{
                DfsrGlobalSettings     = $settings
                DfsrSysvolGroupPresent = $dfsrGroup
                FrsSysvolObjectPresent = $frsObject
                DfsrmigGlobalState     = $dfsrmigState
            }) -Source ('Get-ADObject ' + $settingsDN + ' -Properties msDFSR-Flags; Get-ADObject (DFSR/FRS SYSVOL objects) -Server ' + $domainServer) -Module 'SysvolTime'
        $environment.SysvolMechanism[$domainName] = $mechanism

        $health = 'Healthy'
        if ($mechanism -eq 'FRS') { $health = 'Observation'; $details += 'SYSVOL is replicated by FRS: Windows Server 2019 and later DCs cannot be added to this domain until it is migrated to DFSR' }
        elseif ($mechanism -eq 'Migrating') { $health = 'Observation'; $details += 'SYSVOL FRS-to-DFSR migration is in progress (not Eliminated)' }
        elseif ($mechanism -eq 'Unknown') { $health = 'NotAssessed' }

        New-CollectorRecord -Context $Context -Source (($sources + 'Get-ADObject (DFSR/FRS SYSVOL objects)') -join '; ') -CollectionStatus $status -Domain $domainName -SourceServer $domainServer -Data ([ordered]@{
                RecordType              = 'DomainMigrationState'
                DfsrmigGlobalState      = $dfsrmigState
                MsDfsrFlags             = $flags
                MsDfsrFlagsState        = $flagsState
                DfsrSysvolGroupPresent  = $dfsrGroup
                FrsSysvolObjectPresent  = $frsObject
                ReplicationMechanism    = $mechanism
                HealthStatus            = $health
            }) -Detail ($details -join '; ')

        $progressItems = @(@(Get-InScopeDomainControllers -Context $Context -Domain $domainName))
        $progressIndex = 0
        foreach ($dc in $progressItems) {
            $progressIndex++
            Write-CollectorItemProgress -Context $Context -Activity 'Checking SYSVOL' -Item $dc.HostName -Index $progressIndex -Total $progressItems.Count
            Get-DcSysvolState -Context $Context -DomainController $dc -Mechanism $mechanism
        }
    }
}

function Get-DcSysvolState {
    <# .SYNOPSIS One per-DC SYSVOL row: services, shares, DFSR replicated folder state and recent DFSR events. #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [hashtable]$Context,
        [Parameter(Mandatory = $true)] $DomainController,
        [string]$Mechanism = 'Unknown'
    )
    $dc = $DomainController
    $hostData = $null
    if ($Context.DcHostData.ContainsKey($dc.HostName)) { $hostData = $Context.DcHostData[$dc.HostName] }
    $haveServices = ($null -ne $hostData -and $hostData.Services.Count -gt 0)
    $details = @()
    $problems = @()
    $status = 'Success'
    $sources = @()

    $dfsrService = ''
    $frsService = ''
    $sysvolShare = ''
    $netlogonShare = ''
    if ($haveServices) {
        $sources += 'CIM Win32_Service, Win32_Share'
        $dfsrService = 'NotInstalled'
        if ($hostData.Services.ContainsKey('DFSR')) { $dfsrService = $hostData.Services['DFSR'].State }
        $frsService = 'NotInstalled'
        if ($hostData.Services.ContainsKey('NtFrs')) { $frsService = $hostData.Services['NtFrs'].State }
        $shareNames = @($hostData.Shares | ForEach-Object { [string]$_.Name })
        $sysvolShare = ($shareNames -contains 'SYSVOL')
        $netlogonShare = ($shareNames -contains 'NETLOGON')
        if ($Mechanism -eq 'DFSR' -and $dfsrService -ne 'Running') { $problems += 'DFSR service not running' }
        if ($Mechanism -eq 'FRS' -and $frsService -ne 'Running') { $problems += 'NtFrs service not running' }
        if ($sysvolShare -eq $false) { $problems += 'SYSVOL share missing' }
        if ($netlogonShare -eq $false) { $problems += 'NETLOGON share missing' }
    }
    else {
        $status = 'Partial'
        $text = 'Service and share data NotAvailable (no remote CIM)'
        if ($null -ne $hostData -and $hostData.Detail) { $text = $text + ': ' + $hostData.Detail }
        $details += $text
    }

    $folderState = ''
    $folderStateName = ''
    $folder = $null
    $events = @()
    $eventError = ''
    if ($Mechanism -eq 'DFSR' -or $Mechanism -eq 'Migrating') {
        $session = Get-DcCimSession -Context $Context -HostName $dc.HostName
        if ($null -ne $session) {
            try {
                $folder = @(Get-CimInstance -CimSession $session -Namespace 'root/MicrosoftDfs' -ClassName 'DfsrReplicatedFolderInfo' -Filter "ReplicatedFolderName='SYSVOL Share'" -ErrorAction Stop) | Select-Object -First 1
                if ($null -ne $folder) {
                    $folderState = [int]$folder.State
                    $folderStateName = $script:DfsrFolderStates[[string]$folderState]
                    $sources += 'CIM root\MicrosoftDfs DfsrReplicatedFolderInfo'
                    if ($folderState -eq 5) { $problems += 'SYSVOL replicated folder is In Error' }
                    elseif ($folderState -ne 4) { $problems += ('SYSVOL replicated folder state ' + $folderStateName) }
                }
                else { $details += 'No DfsrReplicatedFolderInfo instance for SYSVOL Share' }
            }
            catch { $status = 'Partial'; $details += ('DfsrReplicatedFolderInfo: ' + (Get-ErrorSummary -ErrorRecord $_)) }
        }
    }
    else { $folderStateName = 'NotApplicable' }

    $eventSummary = ''
    $lastProblem = ''
    if ($Mechanism -eq 'DFSR' -or $Mechanism -eq 'Migrating') {
        try {
            $ids = @($script:DfsrProblemEventIds + $script:DfsrInfoEventIds)
            $events = @(Get-WinEvent -ComputerName $dc.HostName -FilterHashtable @{ LogName = 'DFS Replication'; Id = $ids; StartTime = (Get-Date).AddDays(-30) } -MaxEvents 200 -ErrorAction Stop)
            $sources += 'Get-WinEvent (DFS Replication)'
            $groups = @($events | Group-Object -Property Id | Sort-Object -Property Name)
            $eventSummary = (@($groups | ForEach-Object { [string]$_.Name + '=' + $_.Count }) -join '; ')
            $problemEvents = @($events | Where-Object { $script:DfsrProblemEventIds -contains [int]$_.Id } | Sort-Object -Property TimeCreated -Descending)
            if ($problemEvents.Count -gt 0) {
                $lastProblem = 'Event ' + $problemEvents[0].Id + ' at ' + (ConvertTo-IsoUtcString -Value $problemEvents[0].TimeCreated)
                $problems += ('DFS Replication problem events in the last 30 days (' + $lastProblem + ')')
            }
        }
        catch {
            $eventError = Get-ErrorSummary -ErrorRecord $_
            if ([string]$_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*' -or (Get-ErrorSummary -ErrorRecord $_) -match 'No events were found') { $eventSummary = 'None in the last 30 days' }
            else { $status = 'Partial'; $details += ('DFS Replication events: ' + (Get-ErrorSummary -ErrorRecord $_)) }
        }
    }

    $health = 'Healthy'
    if ($problems.Count -gt 0) {
        $health = 'Warning'
        if ($folderState -eq 5 -or $sysvolShare -eq $false) { $health = 'Critical' }
    }
    elseif (-not $haveServices -and $folderState -eq '' -and $eventSummary -eq '') { $health = 'NotAssessed' }

    if ($Mechanism -eq 'DFSR' -or $Mechanism -eq 'Migrating') {
        Add-RawJsonEvidence -Context $Context -RelativePath ('SYSVOL\' + $dc.HostName + '.json') -InputObject ([ordered]@{
                DfsrReplicatedFolderInfo = $folder
                DfsrEvents               = @($events)
                DfsrEventsError          = $eventError
            }) -Source ('CIM root\MicrosoftDfs DfsrReplicatedFolderInfo; Get-WinEvent (DFS Replication, last 30 days) -ComputerName ' + $dc.HostName) -Module 'SysvolTime'
    }
    New-CollectorRecord -Context $Context -Source ($sources -join '; ') -CollectionStatus $status -Domain $dc.Domain -SourceServer $dc.HostName -Data ([ordered]@{
            RecordType              = 'DomainController'
            DomainController        = $dc.HostName
            ReplicationMechanism    = $Mechanism
            DfsrService             = $dfsrService
            NtFrsService            = $frsService
            SysvolShare             = $sysvolShare
            NetlogonShare           = $netlogonShare
            DfsrReplicatedFolderState = $folderState
            DfsrReplicatedFolderStateName = $folderStateName
            DfsrEventCounts30Days   = $eventSummary
            LastProblemEvent        = $lastProblem
            HealthStatus            = $health
        }) -Detail ((@($problems) + @($details)) -join '; ')
}

function ConvertFrom-W32tmConfiguration {
    <# .SYNOPSIS Parses Type and NtpServer from w32tm /query /configuration output (value names are not localised). #>
    [CmdletBinding()]
    param([AllowEmptyCollection()] [string[]]$Lines)
    $result = [ordered]@{ Type = ''; NtpServer = ''; AnnounceFlags = '' }
    foreach ($line in @($Lines)) {
        if ($line -match '^\s*Type:\s*(\S+)') { if (-not $result.Type) { $result.Type = $Matches[1] } }
        elseif ($line -match '^\s*NtpServer:\s*(.+?)\s*(\([^)]*\))?\s*$') { if (-not $result.NtpServer) { $result.NtpServer = $Matches[1].Trim() } }
        elseif ($line -match '^\s*AnnounceFlags:\s*(\d+)') { if (-not $result.AnnounceFlags) { $result.AnnounceFlags = $Matches[1] } }
    }
    [pscustomobject]$result
}

function ConvertFrom-W32tmSource {
    <# .SYNOPSIS Returns the first non-empty line of w32tm /query /source output. #>
    [CmdletBinding()]
    param([AllowEmptyCollection()] [string[]]$Lines)
    foreach ($line in @($Lines)) { if ($line -and $line.Trim()) { return $line.Trim() } }
    ''
}

function Get-TimeObservation {
    <#
    .SYNOPSIS
        Applies the section 22B observation rules. The forest-root PDC Emulator should use
        a reliable external or hardware source (NTP); all other DCs should use the domain
        hierarchy (NT5DS). Local CMOS clock or a hypervisor provider is an observation.
    #>
    [CmdletBinding()]
    param(
        [bool]$IsForestRootPdc,
        [AllowEmptyString()] [string]$Type,
        [AllowEmptyString()] [string]$Source
    )
    $notes = @()
    if ($Source -match 'Local CMOS Clock|Free-running System Clock') { $notes += 'Time source is the local clock' }
    if ($Source -match 'VM IC Time Synchronization Provider|Hyper-V|VMware') { $notes += 'Time source is a hypervisor time provider' }
    if ($IsForestRootPdc) {
        if ($Type -eq 'NT5DS') { $notes += 'Forest-root PDC Emulator uses the domain hierarchy (NT5DS); it should use a reliable external or hardware source (NTP)' }
    }
    elseif ($Type -and $Type -ne 'NT5DS' -and $Type -ne 'AllSync') {
        $notes += ('DC uses ' + $Type + ' instead of the domain hierarchy (NT5DS)')
    }
    $health = 'Healthy'
    if ($notes.Count -gt 0) { $health = 'Observation' }
    if (-not $Type -and -not $Source) { $health = 'NotAssessed' }
    [pscustomobject]@{ Health = $health; Notes = ($notes -join '; ') }
}

function Get-W32TimeRegistryValues {
    <#
    .SYNOPSIS
        Fallback: reads Type and NtpServer from
        HKLM\SYSTEM\CurrentControlSet\Services\W32Time\Parameters with StdRegProv
        GetStringValue (a read method).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] $CimSession)
    $hklm = [uint32]2147483650
    $key = 'SYSTEM\CurrentControlSet\Services\W32Time\Parameters'
    $type = Invoke-CimMethod -CimSession $CimSession -Namespace 'root/default' -ClassName 'StdRegProv' -MethodName 'GetStringValue' -Arguments @{ hDefKey = $hklm; sSubKeyName = $key; sValueName = 'Type' } -ErrorAction Stop
    $ntp = Invoke-CimMethod -CimSession $CimSession -Namespace 'root/default' -ClassName 'StdRegProv' -MethodName 'GetStringValue' -Arguments @{ hDefKey = $hklm; sSubKeyName = $key; sValueName = 'NtpServer' } -ErrorAction Stop
    if ([int]$type.ReturnValue -ne 0) { throw ('StdRegProv GetStringValue returned ' + $type.ReturnValue) }
    [pscustomobject]@{ Type = [string]$type.sValue; NtpServer = [string]$ntp.sValue }
}

function Get-TimeConfiguration {
    <# .SYNOPSIS Builds 21-DC-Time-Configuration.csv. #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] [hashtable]$Context)

    $environment = $Context.Environment
    $rootPdc = ''
    if ($environment.DomainObjects.ContainsKey($environment.ForestRootDomain)) { $rootPdc = ([string]$environment.DomainObjects[$environment.ForestRootDomain].PDCEmulator).ToLowerInvariant() }
    if (-not $rootPdc) {
        $candidate = @(Get-InScopeDomainControllers -Context $Context -Domain $environment.ForestRootDomain | Where-Object { $_.OperationMasterRoles -contains 'PDCEmulator' }) | Select-Object -First 1
        if ($null -ne $candidate) { $rootPdc = $candidate.HostName }
    }

    $progressItems = @(@(Get-InScopeDomainControllers -Context $Context))
    $progressIndex = 0
    foreach ($dc in $progressItems) {
        $progressIndex++
        Write-CollectorItemProgress -Context $Context -Activity 'Reading time configuration' -Item $dc.HostName -Index $progressIndex -Total $progressItems.Count
        $details = @()
        $status = 'Success'
        $source = ''
        $config = $null
        $configSource = ''
        $toolAvailable = $true
        try {
            $sourceResult = Invoke-ReadOnlyNativeTool -Tool 'w32tm' -Arguments @('/query', ('/computer:' + $dc.HostName), '/source') -TimeoutSeconds 60 -Context $Context
            $toolAvailable = $sourceResult.Available
            if ($sourceResult.Available) {
                Add-RawEvidence -Context $Context -RelativePath ('w32tm\' + $dc.Name + '-source.txt') -Lines (Get-NativeEvidenceLines -Result $sourceResult) -Source ('w32tm /query /computer:' + $dc.HostName + ' /source') -Module 'SysvolTime'
                if ($sourceResult.Succeeded) { $source = ConvertFrom-W32tmSource -Lines $sourceResult.StdOut }
                else { $details += ('w32tm /source: ' + $sourceResult.Error) }
                $configResult = Invoke-ReadOnlyNativeTool -Tool 'w32tm' -Arguments @('/query', ('/computer:' + $dc.HostName), '/configuration') -TimeoutSeconds 60 -Context $Context
                Add-RawEvidence -Context $Context -RelativePath ('w32tm\' + $dc.Name + '-configuration.txt') -Lines (Get-NativeEvidenceLines -Result $configResult) -Source ('w32tm /query /computer:' + $dc.HostName + ' /configuration') -Module 'SysvolTime'
                if ($configResult.Succeeded) {
                    $config = ConvertFrom-W32tmConfiguration -Lines $configResult.StdOut
                    $configSource = 'w32tm /query /configuration'
                }
                else { $details += ('w32tm /configuration: ' + $configResult.Error) }
            }
        }
        catch { $details += ('w32tm: ' + (Get-ErrorSummary -ErrorRecord $_)) }

        if ($null -eq $config -or -not $config.Type) {
            $session = Get-DcCimSession -Context $Context -HostName $dc.HostName
            if ($null -ne $session) {
                try {
                    $reg = Get-W32TimeRegistryValues -CimSession $session
                    Add-RawJsonEvidence -Context $Context -RelativePath ('w32tm\' + $dc.Name + '-registry.json') -InputObject $reg -Source ('StdRegProv GetStringValue HKLM\SYSTEM\CurrentControlSet\Services\W32Time\Parameters (Type, NtpServer) on ' + $dc.HostName) -Module 'SysvolTime'
                    $config = [pscustomobject]@{ Type = $reg.Type; NtpServer = $reg.NtpServer; AnnounceFlags = '' }
                    $configSource = 'StdRegProv (registry fallback)'
                }
                catch { $details += ('StdRegProv: ' + (Get-ErrorSummary -ErrorRecord $_)) }
            }
            elseif (-not $toolAvailable) { $details += 'w32tm.exe not present and no CIM session for the registry fallback' }
        }

        $type = ''
        $ntpServer = ''
        $announce = ''
        if ($null -ne $config) { $type = $config.Type; $ntpServer = $config.NtpServer; $announce = $config.AnnounceFlags }
        if (-not $type -and -not $source) { $status = Get-TimeCollectionStatus -Details $details }
        elseif (-not $type -or -not $source) { $status = 'Partial' }

        $isPdc = (@($dc.OperationMasterRoles) -contains 'PDCEmulator')
        $isRootPdc = ($dc.HostName -eq $rootPdc)
        $observation = Get-TimeObservation -IsForestRootPdc $isRootPdc -Type $type -Source $source
        $allDetails = @()
        if ($observation.Notes) { $allDetails += $observation.Notes }
        $allDetails += $details

        $sourceText = 'w32tm /query /source; ' + $configSource
        New-CollectorRecord -Context $Context -Source $sourceText.Trim('; ') -CollectionStatus $status -Domain $dc.Domain -SourceServer $dc.HostName -Data ([ordered]@{
                DomainController   = $dc.HostName
                IsPdcEmulator      = $isPdc
                IsForestRootPdc    = $isRootPdc
                TimeSource         = $source
                Type               = $type
                NtpServer          = $ntpServer
                AnnounceFlags      = $announce
                ConfigurationSource = $configSource
                HealthStatus       = $observation.Health
            }) -Detail ($allDetails -join '; ')
    }

    foreach ($domainName in @($environment.Domains)) {
        try {
            $monitor = Invoke-ReadOnlyNativeTool -Tool 'w32tm' -Arguments @('/monitor', ('/domain:' + $domainName), '/nowarn') -TimeoutSeconds 300 -Context $Context
            if ($monitor.Available) { Add-RawEvidence -Context $Context -RelativePath ('w32tm\monitor-' + $domainName + '.txt') -Lines (Get-NativeEvidenceLines -Result $monitor) -Source ('w32tm /monitor /domain:' + $domainName + ' /nowarn') -Module 'SysvolTime' }
        }
        catch { }
    }
}

function Get-TimeCollectionStatus {
    <# .SYNOPSIS AccessDenied when any detail reports access denial, otherwise Failed. #>
    [CmdletBinding()]
    param([AllowEmptyCollection()] [string[]]$Details)
    if ((@($Details) -join ' ') -match 'Access is denied|Access denied|0x80070005') { return 'AccessDenied' }
    if (@($Details).Count -eq 0) { return 'NoData' }
    'Failed'
}

Export-ModuleMember -Function ConvertFrom-DfsrmigOutput, ConvertFrom-MsDfsrFlags, Get-SysvolMechanismDecision, Test-AdObjectExists,
Get-SysvolReplicationState, Get-DcSysvolState, ConvertFrom-W32tmConfiguration, ConvertFrom-W32tmSource, Get-TimeObservation,
Get-W32TimeRegistryValues, Get-TimeConfiguration, Get-TimeCollectionStatus
