#Requires -Version 5.1
<#
    Core.psm1 - collection context, status model, record factory and shared helpers
    (plan sections 8, 26, 30, 31 and 32).

    All state is held in the context hashtable created by New-CollectorContext and passed
    between functions. No global variables are used.
#>

Import-Module (Join-Path -Path $PSScriptRoot -ChildPath 'Logging.psm1')

$script:CollectorVersion = '1.2.0'

# Collection status values (plan section 30, plus NotTested for areas skipped by parameter).
$script:CollectionStatusValues = @('Success', 'NoData', 'Partial', 'AccessDenied', 'NotAvailable', 'Failed', 'NotApplicable', 'NotTested')

# Health status values (plan section 31). Health is only ever assessed from data that was
# actually collected; anything else is NotAssessed.
$script:HealthStatusValues = @('Healthy', 'Observation', 'Warning', 'Critical', 'NotAssessed', 'NotApplicable')

# Keys of the collection hashtable (plan section 26). Each key maps to one output file.
$script:SectionKeys = @('PreFlight', 'Forests', 'Domains', 'Suffixes', 'DomainControllers', 'FSMORoles', 'Trusts',
    'Sites', 'Subnets', 'SiteLinks', 'Replication', 'DCDiag', 'BackupMetadata', 'RecycleBin', 'Tombstone',
    'DNSServers', 'DNSForwarders', 'DNSZones', 'ConditionalFwds', 'Sysvol', 'TimeConfig', 'DCDnsClient',
    'DCLocatorChecks', 'PortChecks', 'StaleMetadata')

function Get-CollectorVersion {
    <# .SYNOPSIS Returns the collector version string. #>
    [CmdletBinding()]
    param()
    $script:CollectorVersion
}

function Get-CollectionSectionKeys {
    <# .SYNOPSIS Returns the collection section keys in output order. #>
    [CmdletBinding()]
    param()
    $script:SectionKeys
}

function New-CollectorContext {
    <#
    .SYNOPSIS
        Creates the collection context hashtable that is passed to every function.
    .PARAMETER OutputRoot
        The root output folder. The collection folder is created beneath it.
    .PARAMETER Options
        Run options (parameters of Start-ActiveDirectoryCollector.ps1).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [string]$OutputRoot,
        [hashtable]$Options = @{}
    )

    $data = @{}
    foreach ($key in $script:SectionKeys) { $data[$key] = @() }

    $defaults = @{
        Domain           = @()
        SkipDcdiag       = $false
        SkipRemoteCim    = $false
        IncludeDcdiagDns = $false
        ThrottleLimit    = 8
        TimeoutSeconds   = 60
        ValidateOnly     = $false
        NonInteractive   = $false
        Quiet            = $false
    }
    foreach ($key in @($Options.Keys)) { $defaults[$key] = $Options[$key] }

    @{
        CollectionId     = [guid]::NewGuid().ToString()
        CollectorVersion = $script:CollectorVersion
        StartTimeUtc     = (Get-Date).ToUniversalTime()
        EndTimeUtc       = $null
        OutputRoot       = $OutputRoot
        OutputFolder     = $null
        RawFolder        = $null
        LogPath          = $null
        LogLines         = New-Object -TypeName System.Collections.ArrayList
        Options          = $defaults
        Metadata         = [ordered]@{}
        Data             = $data
        Issues           = New-Object -TypeName System.Collections.ArrayList
        RawEvidence      = New-Object -TypeName System.Collections.ArrayList
        SectionInfo      = @{}
        Manifest         = New-Object -TypeName System.Collections.ArrayList
        Environment      = @{
            Forest              = $null
            ForestRootDomain    = $null
            ForestObject        = $null
            RootDse             = $null
            CurrentDomain       = $null
            Domains             = @()
            DomainObjects       = @{}
            DiscoveryServer     = $null
            ConfigurationNC     = $null
            SchemaNC            = $null
            DomainControllers   = @()
            TombstoneLifetimeDays = $null
            SysvolMechanism     = @{}
            HostType            = $null
            HostName            = $env:COMPUTERNAME
            Identity            = $null
        }
        Capabilities     = @{
            ActiveDirectoryModule = $false
            DnsServerModule       = $false
            FullLanguage          = (Test-FullLanguageMode)
            EnglishUI             = (Test-EnglishCulture)
            Elevated              = $false
            Tools                 = @{}
            LegacyHost            = $false
            Commands              = @{}
        }
        CimSessions      = @{}
        DcHostData       = @{}
    }
}

function Test-FullLanguageMode {
    <#
    .SYNOPSIS
        True when the session runs in FullLanguage mode. .NET-only checks (LDAPS
        certificates, TCP port probes, process timeouts, LDAP fallback) need it.
    #>
    [CmdletBinding()]
    param()
    [string]$ExecutionContext.SessionState.LanguageMode -eq 'FullLanguage'
}

function Test-EnglishCulture {
    <#
    .SYNOPSIS
        True when the host UI culture is English. Native tool text (dcdiag, replsummary,
        dfsrmig) is only parsed on English hosts; elsewhere the raw text is kept and the
        parse status is NotParsed.
    #>
    [CmdletBinding()]
    param([string]$CultureName)
    if (-not $CultureName) { $CultureName = [string](Get-UICulture).Name }
    $CultureName -like 'en*'
}

function New-CollectorRecord {
    <#
    .SYNOPSIS
        Creates one normalised output record with the standard columns required by plan
        section 28: CollectionId, collection timestamp, forest, domain, source server,
        source and collection status.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [hashtable]$Context,
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [string]$Source,
        [ValidateSet('Success', 'NoData', 'Partial', 'AccessDenied', 'NotAvailable', 'Failed', 'NotApplicable', 'NotTested')]
        [string]$CollectionStatus = 'Success',
        [string]$Domain = '',
        [string]$SourceServer = '',
        [System.Collections.IDictionary]$Data,
        [string]$Detail = ''
    )

    $record = [ordered]@{
        CollectionId     = $Context.CollectionId
        CollectedUtc     = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        Forest           = [string]$Context.Environment.Forest
        Domain           = $Domain
        SourceServer     = $SourceServer
        Source           = $Source
        CollectionStatus = $CollectionStatus
    }
    if ($null -ne $Data) {
        foreach ($key in @($Data.Keys)) { $record[[string]$key] = $Data[$key] }
    }
    $record['Detail'] = $Detail
    [pscustomobject]$record
}

function Add-CollectionIssue {
    <#
    .SYNOPSIS
        Records a collection gap or error for 99-Collection-Issues.csv and the log.
        Issues describe the collection, never the health of the infrastructure.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [hashtable]$Context,
        [Parameter(Mandatory = $true)] [string]$Module,
        [string]$Target = '',
        [string]$Operation = '',
        [ValidateSet('Info', 'Warning', 'Error')] [string]$Severity = 'Warning',
        [ValidateSet('Success', 'NoData', 'Partial', 'AccessDenied', 'NotAvailable', 'Failed', 'NotApplicable', 'NotTested')]
        [string]$CollectionStatus = 'Failed',
        [Parameter(Mandatory = $true)] [string]$Message,
        [System.Management.Automation.ErrorRecord]$ErrorRecord,
        [bool]$Continued = $true
    )

    $exceptionType = ''
    $fullMessage = $Message
    if ($null -ne $ErrorRecord) {
        if ($null -ne $ErrorRecord.Exception) { $exceptionType = $ErrorRecord.Exception.GetType().FullName }
        $summary = Get-ErrorSummary -ErrorRecord $ErrorRecord
        if ($summary -and $fullMessage -notlike ('*' + $summary + '*')) { $fullMessage = $fullMessage + ': ' + $summary }
    }

    $issue = [pscustomobject][ordered]@{
        CollectionId     = $Context.CollectionId
        TimestampUtc     = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        Module           = $Module
        Target           = $Target
        Operation        = $Operation
        Severity         = $Severity
        CollectionStatus = $CollectionStatus
        Message          = $fullMessage
        ExceptionType    = $exceptionType
        Continued        = $Continued
    }
    [void]$Context.Issues.Add($issue)

    $level = 'INFO'
    if ($Severity -eq 'Warning') { $level = 'WARN' }
    if ($Severity -eq 'Error') { $level = 'ERROR' }
    Write-CollectorLog -Context $Context -Level $level -Module $Module -Target $Target -Message $fullMessage -ErrorRecord $ErrorRecord
}

function Add-RawEvidence {
    <#
    .SYNOPSIS
        Queues raw native-tool or cmdlet output for Raw-Evidence. Files are written by the
        export layer (Export-CollectionEvidence). The same relative path replaces the
        earlier entry.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [hashtable]$Context,
        [Parameter(Mandatory = $true)] [string]$RelativePath,
        [AllowNull()] [AllowEmptyCollection()] [object[]]$Lines,
        [Parameter(Mandatory = $true)] [string]$Source,
        [Parameter(Mandatory = $true)] [string]$Module,
        [string]$Status = 'Success'
    )

    $safePath = ($RelativePath -replace '[:*?"<>|]', '_')
    $existing = @($Context.RawEvidence | Where-Object { $_.RelativePath -eq $safePath })
    foreach ($item in $existing) { [void]$Context.RawEvidence.Remove($item) }

    $text = @()
    if ($null -ne $Lines) { $text = @($Lines | ForEach-Object { [string]$_ }) }
    [void]$Context.RawEvidence.Add([pscustomobject]@{
            RelativePath = $safePath
            Lines        = $text
            Source       = $Source
            Module       = $Module
            Status       = $Status
        })
}

# Bookkeeping properties of AD (ADEntity) and CIM objects left out of raw JSON evidence.
$script:RawJsonSkipProperties = @('PropertyNames', 'AddedProperties', 'RemovedProperties', 'ModifiedProperties', 'PropertyCount',
    'CimClass', 'CimInstanceProperties', 'CimSystemProperties')

function ConvertTo-RawJsonValue {
    <#
    .SYNOPSIS
        Converts a cmdlet, CIM or .NET value to plain data for raw JSON evidence: dates to
        ISO 8601 UTC, enums to names, SIDs to S-1-5-... strings, other byte arrays to Base64,
        security descriptors to SDDL, collections to arrays and objects to their properties
        (sorted by name) down to -Depth levels, below which values are flattened to text.
        A property whose getter fails is written as the error text instead of stopping.
    #>
    [CmdletBinding()]
    param([AllowNull()] $Value, [string]$Name = '', [int]$Depth = 4)

    if ($null -eq $Value) { return $null }
    if ($Value -is [string] -or $Value -is [bool] -or $Value -is [char]) { return $Value }
    if ($Value -is [int] -or $Value -is [long] -or $Value -is [double] -or $Value -is [single] -or $Value -is [decimal] -or
        $Value -is [byte] -or $Value -is [sbyte] -or $Value -is [int16] -or $Value -is [uint16] -or $Value -is [uint32] -or $Value -is [uint64]) { return $Value }
    if ($Value -is [System.Enum]) { return [string]$Value }
    if ($Value -is [datetime] -or $Value -is [datetimeoffset]) { return (ConvertTo-IsoUtcString -Value $Value) }
    if ($Value -is [byte[]]) {
        if ($Name -eq 'securityIdentifier' -or $Name -eq 'objectSid' -or $Name -eq 'SID') {
            $sid = ConvertTo-SidString -Bytes $Value
            if ($sid) { return $sid }
        }
        return [Convert]::ToBase64String($Value)
    }
    if ($Value -is [System.Security.AccessControl.ObjectSecurity]) {
        try { return $Value.GetSecurityDescriptorSddlForm('All') } catch { return (ConvertTo-FlatString -Value $Value) }
    }
    if ($Value -is [System.ValueType] -or $Value -is [guid] -or $Value -is [timespan] -or $Value -is [System.Security.Principal.IdentityReference] -or
        $Value -is [System.Net.IPAddress] -or $Value -is [type] -or $Value -is [scriptblock]) {
        return (ConvertTo-FlatString -Value $Value)
    }
    if ($Value -is [System.Collections.IDictionary]) {
        $entry = [ordered]@{}
        foreach ($key in @($Value.Keys)) {
            if ($Depth -le 0) { $entry[[string]$key] = (ConvertTo-FlatString -Value $Value[$key]) }
            else { $entry[[string]$key] = (ConvertTo-RawJsonValue -Value $Value[$key] -Name ([string]$key) -Depth ($Depth - 1)) }
        }
        return $entry
    }
    if ($Value -is [System.Collections.IEnumerable]) {
        # A collection does not use up a level: its items keep the depth of the collection,
        # so objects inside arrays (event properties, DNS records) are not flattened early.
        $items = @()
        foreach ($item in $Value) { $items += , (ConvertTo-RawJsonValue -Value $item -Name $Name -Depth $Depth) }
        return , $items
    }
    if ($Depth -le 0) { return (ConvertTo-FlatString -Value $Value) }

    $names = @($Value.PSObject.Properties | ForEach-Object { $_.Name } | Where-Object { $_ -notin $script:RawJsonSkipProperties } | Sort-Object -Unique)
    if ($names.Count -eq 0) { return (ConvertTo-FlatString -Value $Value) }
    $object = [ordered]@{}
    foreach ($propertyName in $names) {
        # Read each property directly: a function return would unroll byte arrays.
        try { $propertyValue = $Value.PSObject.Properties[$propertyName].Value }
        catch { $object[$propertyName] = ('(could not read: ' + (Get-ErrorSummary -ErrorRecord $_) + ')'); continue }
        $object[$propertyName] = (ConvertTo-RawJsonValue -Value $propertyValue -Name $propertyName -Depth ($Depth - 1))
    }
    $object
}

function ConvertTo-RawEvidenceJson {
    <# .SYNOPSIS Returns the JSON text for raw evidence (see ConvertTo-RawJsonValue). #>
    [CmdletBinding()]
    param([AllowNull()] $InputObject, [int]$Depth = 4)
    $value = ConvertTo-RawJsonValue -Value $InputObject -Depth $Depth
    ConvertTo-Json -InputObject $value -Depth ($Depth + 4)
}

function Add-RawJsonEvidence {
    <#
    .SYNOPSIS
        Queues cmdlet, CIM or probe results as a raw JSON evidence file. A conversion failure
        is logged as a warning and never stops the collection.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [hashtable]$Context,
        [Parameter(Mandatory = $true)] [string]$RelativePath,
        [AllowNull()] $InputObject,
        [Parameter(Mandatory = $true)] [string]$Source,
        [Parameter(Mandatory = $true)] [string]$Module,
        [int]$Depth = 4
    )
    try {
        $json = ConvertTo-RawEvidenceJson -InputObject $InputObject -Depth $Depth
        Add-RawEvidence -Context $Context -RelativePath $RelativePath -Lines @($json) -Source $Source -Module $Module
    }
    catch {
        Write-CollectorLog -Context $Context -Level WARN -Module $Module -Target $RelativePath -Message ('Raw JSON evidence not written: ' + (Get-ErrorSummary -ErrorRecord $_))
    }
}

function Get-ErrorSummary {
    <# .SYNOPSIS Returns a one-line error message without a stack trace. #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] [AllowNull()] $ErrorRecord)
    if ($null -eq $ErrorRecord) { return '' }
    $message = ''
    if ($ErrorRecord -is [System.Management.Automation.ErrorRecord]) {
        if ($null -ne $ErrorRecord.Exception) { $message = [string]$ErrorRecord.Exception.Message }
        if (-not $message) { $message = [string]$ErrorRecord }
    }
    elseif ($ErrorRecord -is [System.Exception]) { $message = [string]$ErrorRecord.Message }
    else { $message = [string]$ErrorRecord }
    ($message -replace '\s+', ' ').Trim()
}

function Get-ErrorCollectionStatus {
    <#
    .SYNOPSIS
        Maps an error to a collection status: AccessDenied for permission errors, else
        Failed. Access denial is never reported as an infrastructure failure.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] [AllowNull()] $ErrorRecord)

    if ($null -eq $ErrorRecord) { return 'Failed' }
    $exception = $ErrorRecord
    if ($ErrorRecord -is [System.Management.Automation.ErrorRecord]) {
        if ([string]$ErrorRecord.CategoryInfo.Category -eq 'PermissionDenied') { return 'AccessDenied' }
        $exception = $ErrorRecord.Exception
    }
    $depth = 0
    while ($null -ne $exception -and $depth -lt 10) {
        if ($exception -is [System.UnauthorizedAccessException]) { return 'AccessDenied' }
        try { if ($exception.HResult -eq -2147024891) { return 'AccessDenied' } } catch { }
        try { if ([string]$exception.NativeErrorCode -eq 'AccessDenied') { return 'AccessDenied' } } catch { }
        if ([string]$exception.Message -match 'Access is denied|Access denied|0x80070005|E_ACCESSDENIED|Insufficient access rights|ERROR_ACCESS_DENIED') {
            return 'AccessDenied'
        }
        $exception = $exception.InnerException
        $depth++
    }
    'Failed'
}

function Test-NotFoundError {
    <#
    .SYNOPSIS
        True when an error means "the object does not exist" (ActiveDirectory module
        ADIdentityNotFoundException), as opposed to an access or connectivity failure.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] [AllowNull()] $ErrorRecord)
    if ($null -eq $ErrorRecord) { return $false }
    if ([string]$ErrorRecord.FullyQualifiedErrorId -like '*ADIdentityNotFoundException*') { return $true }
    $exception = $ErrorRecord.Exception
    if ($null -ne $exception -and $exception.GetType().Name -eq 'ADIdentityNotFoundException') { return $true }
    if ([string]$ErrorRecord.CategoryInfo.Category -eq 'ObjectNotFound') { return $true }
    $false
}

function Get-PropertyValue {
    <#
    .SYNOPSIS
        Returns a property value, or $null when the object or property does not exist.
        Works for PSObjects, AD objects, CIM instances and dictionaries.
    #>
    [CmdletBinding()]
    param(
        [AllowNull()] $InputObject,
        [Parameter(Mandatory = $true)] [string]$Name
    )
    if ($null -eq $InputObject) { return $null }
    if ($InputObject -is [System.Collections.IDictionary]) {
        if ($InputObject.Contains($Name)) { return $InputObject[$Name] }
        return $null
    }
    $property = $InputObject.PSObject.Properties[$Name]
    if ($null -eq $property) { return $null }
    $property.Value
}

function ConvertTo-IsoUtcString {
    <#
    .SYNOPSIS
        Converts a date to ISO 8601 UTC (yyyy-MM-ddTHH:mm:ssZ). Returns '' for null and
        returns strings that are not dates unchanged.
    #>
    [CmdletBinding()]
    param([AllowNull()] $Value)
    if ($null -eq $Value) { return '' }
    if ($Value -is [datetime]) {
        $date = [datetime]$Value
        if ($date -eq [datetime]::MinValue) { return '' }
        if ($date.Kind -ne [System.DateTimeKind]::Utc) { $date = $date.ToUniversalTime() }
        return $date.ToString('yyyy-MM-ddTHH:mm:ssZ')
    }
    if ($Value -is [datetimeoffset]) { return $Value.UtcDateTime.ToString('yyyy-MM-ddTHH:mm:ssZ') }
    [string]$Value
}

function ConvertFrom-FileTimeToIsoUtc {
    <#
    .SYNOPSIS
        Converts an AD large-integer time (FILETIME) with [datetime]::FromFileTimeUtc().
        0 and 0x7FFFFFFFFFFFFFFF (never) return ''.
    #>
    [CmdletBinding()]
    param([AllowNull()] $Value)
    if ($null -eq $Value) { return '' }
    $fileTime = [long]0
    if (-not [long]::TryParse([string]$Value, [ref]$fileTime)) { return '' }
    if ($fileTime -le 0 -or $fileTime -eq [long]::MaxValue) { return '' }
    [datetime]::FromFileTimeUtc($fileTime).ToString('yyyy-MM-ddTHH:mm:ssZ')
}

function ConvertTo-FlatString {
    <#
    .SYNOPSIS
        Flattens a value for CSV: dates to ISO UTC, collections joined with '; ', byte
        arrays to Base64, booleans to True/False and null to ''.
    #>
    [CmdletBinding()]
    param([AllowNull()] $Value)

    if ($null -eq $Value) { return '' }
    if ($Value -is [string]) { return $Value }
    if ($Value -is [datetime] -or $Value -is [datetimeoffset]) { return (ConvertTo-IsoUtcString -Value $Value) }
    if ($Value -is [bool]) { if ($Value) { return 'True' } else { return 'False' } }
    if ($Value -is [byte[]]) { return [Convert]::ToBase64String($Value) }
    if ($Value -is [timespan]) { return $Value.ToString() }
    if ($Value -is [System.Collections.IDictionary]) {
        $pairs = @()
        foreach ($key in $Value.Keys) { $pairs += ([string]$key + '=' + (ConvertTo-FlatString -Value $Value[$key])) }
        return ($pairs -join '; ')
    }
    if ($Value -is [System.Collections.IEnumerable]) {
        $items = @()
        foreach ($item in $Value) { $items += (ConvertTo-FlatString -Value $item) }
        return ($items -join '; ')
    }
    [string]$Value
}

function ConvertTo-DomainNameFromDN {
    <# .SYNOPSIS Converts DC=example,DC=local (or any DN ending in DC= parts) to example.local. #>
    [CmdletBinding()]
    param([AllowNull()] [AllowEmptyString()] [string]$DistinguishedName)
    if (-not $DistinguishedName) { return '' }
    $parts = @()
    foreach ($rdn in ($DistinguishedName -split '(?<!\\),')) {
        if ($rdn -match '^\s*DC=(.+)$') { $parts += $Matches[1] }
    }
    ($parts -join '.').ToLowerInvariant()
}

function ConvertTo-DomainDN {
    <# .SYNOPSIS Converts example.local to DC=example,DC=local. #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] [string]$DomainName)
    (($DomainName.TrimEnd('.') -split '\.') | ForEach-Object { 'DC=' + $_ }) -join ','
}

function Get-RdnValue {
    <#
    .SYNOPSIS
        Returns the value of the RDN at a given index of a DN (0 = first). For
        CN=NTDS Settings,CN=DC01,CN=Servers,CN=Site1,... index 1 is DC01 and index 3 is Site1.
    #>
    [CmdletBinding()]
    param(
        [AllowNull()] [AllowEmptyString()] [string]$DistinguishedName,
        [int]$Index = 0
    )
    if (-not $DistinguishedName) { return '' }
    $rdns = @($DistinguishedName -split '(?<!\\),')
    if ($Index -ge $rdns.Count) { return '' }
    $value = $rdns[$Index]
    $equals = $value.IndexOf('=')
    if ($equals -lt 0) { return $value }
    $value.Substring($equals + 1)
}

function Get-ShortHostName {
    <# .SYNOPSIS Returns the first label of a host name in upper case (dc01.example.local -> DC01). #>
    [CmdletBinding()]
    param([AllowNull()] [AllowEmptyString()] [string]$HostName)
    if (-not $HostName) { return '' }
    (($HostName.Trim().TrimStart('\') -split '\.')[0]).ToUpperInvariant()
}

function Test-FsmoOwnerOrphaned {
    <#
    .SYNOPSIS
        True when an fSMORoleOwner value refers to a deleted NTDS Settings object. Deleted
        objects carry "\0ADEL:" (a mangled RDN) in their DN.
    #>
    [CmdletBinding()]
    param([AllowNull()] [AllowEmptyString()] [string]$Value)
    if (-not $Value) { return $false }
    $Value -match '\\0ADEL:' -or $Value -match "`nDEL:"
}

function ConvertTo-SidString {
    <#
    .SYNOPSIS
        Converts a binary SID (byte array) to S-1-5-... form without .NET types, so it also
        works in ConstrainedLanguage mode.
    #>
    [CmdletBinding()]
    param([AllowNull()] $Bytes)
    if ($null -eq $Bytes) { return '' }
    if ($Bytes -is [string]) { return $Bytes }
    # Get-ADTrust returns securityIdentifier as a SecurityIdentifier object, not bytes.
    if ($Bytes -isnot [array] -and ([string]$Bytes) -match '^S-\d+-\d+') { return [string]$Bytes }
    $b = @($Bytes)
    if ($b.Count -lt 8) { return '' }
    $revision = [long]$b[0]
    $count = [int]$b[1]
    if ($b.Count -lt (8 + (4 * $count))) { return '' }
    $authority = [long]0
    for ($i = 2; $i -le 7; $i++) { $authority = ($authority * 256) + [long]$b[$i] }
    $parts = @('S', $revision, $authority)
    for ($i = 0; $i -lt $count; $i++) {
        $offset = 8 + (4 * $i)
        $value = [long]$b[$offset] + ([long]$b[$offset + 1] * 256) + ([long]$b[$offset + 2] * 65536) + ([long]$b[$offset + 3] * 16777216)
        $parts += $value
    }
    $parts -join '-'
}

function ConvertTo-IPAddressBytes {
    <# .SYNOPSIS Returns the bytes of an IPv4 or IPv6 address, or $null when it is not valid. #>
    [CmdletBinding()]
    param([AllowNull()] [AllowEmptyString()] [string]$IPAddress)
    if (-not $IPAddress) { return $null }
    $text = $IPAddress.Trim()
    if ($text -match '^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$') {
        $octets = @([int]$Matches[1], [int]$Matches[2], [int]$Matches[3], [int]$Matches[4])
        foreach ($octet in $octets) { if ($octet -gt 255) { return $null } }
        return , [byte[]]$octets
    }
    $percent = $text.IndexOf('%')
    if ($percent -gt 0) { $text = $text.Substring(0, $percent) }
    try {
        $parsed = $null
        if ([System.Net.IPAddress]::TryParse($text, [ref]$parsed)) { return , [byte[]]$parsed.GetAddressBytes() }
    }
    catch { }
    $null
}

function Test-IPAddressInSubnet {
    <#
    .SYNOPSIS
        True when an address falls inside a subnet in CIDR form (10.0.0.0/8, fd00::/8).
        Returns $null when either value cannot be parsed or the families differ.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [string]$IPAddress,
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [string]$Subnet
    )
    if ($Subnet -notmatch '^(.+)/(\d{1,3})$') { return $null }
    $prefixLength = [int]$Matches[2]
    $networkBytes = ConvertTo-IPAddressBytes -IPAddress $Matches[1]
    $addressBytes = ConvertTo-IPAddressBytes -IPAddress $IPAddress
    if ($null -eq $networkBytes -or $null -eq $addressBytes) { return $null }
    if ($networkBytes.Length -ne $addressBytes.Length) { return $null }
    if ($prefixLength -gt ($networkBytes.Length * 8)) { return $null }

    $fullBytes = [Math]::Floor($prefixLength / 8)
    for ($i = 0; $i -lt $fullBytes; $i++) {
        if ($networkBytes[$i] -ne $addressBytes[$i]) { return $false }
    }
    $remainingBits = $prefixLength % 8
    if ($remainingBits -gt 0) {
        $mask = (255 -shl (8 - $remainingBits)) -band 255
        if (($networkBytes[$fullBytes] -band $mask) -ne ($addressBytes[$fullBytes] -band $mask)) { return $false }
    }
    $true
}

function Test-LoopbackAddress {
    <# .SYNOPSIS True for 127.0.0.0/8 and ::1. #>
    [CmdletBinding()]
    param([AllowNull()] [AllowEmptyString()] [string]$IPAddress)
    if (-not $IPAddress) { return $false }
    if ($IPAddress.Trim() -eq '::1') { return $true }
    [bool](Test-IPAddressInSubnet -IPAddress $IPAddress -Subnet '127.0.0.0/8')
}

function Test-PrivateIPAddress {
    <#
    .SYNOPSIS
        True for private, link-local, shared (CGNAT), loopback and IPv6 unique-local
        addresses. Public resolvers are never interrogated by the DNS module.
    #>
    [CmdletBinding()]
    param([AllowNull()] [AllowEmptyString()] [string]$IPAddress)
    if (-not $IPAddress) { return $false }
    foreach ($range in @('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '169.254.0.0/16', '100.64.0.0/10', '127.0.0.0/8', 'fc00::/7', 'fe80::/10')) {
        if (Test-IPAddressInSubnet -IPAddress $IPAddress -Subnet $range) { return $true }
    }
    if ($IPAddress.Trim() -eq '::1') { return $true }
    $false
}

function Test-IPAddressString {
    <# .SYNOPSIS True when a string is an IPv4 or IPv6 address. #>
    [CmdletBinding()]
    param([AllowNull()] [AllowEmptyString()] [string]$Value)
    $null -ne (ConvertTo-IPAddressBytes -IPAddress $Value)
}

function Test-TcpPortBatch {
    <#
    .SYNOPSIS
        Tests TCP reachability for many host/port pairs in parallel, using TcpClient with
        a timeout (FullLanguage) or Test-NetConnection (ConstrainedLanguage, sequential).
    .PARAMETER Targets
        Objects with ComputerName and Port properties.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [object[]]$Targets,
        [int]$TimeoutMilliseconds = 2000,
        [int]$ThrottleLimit = 64
    )

    if (-not (Test-FullLanguageMode)) {
        foreach ($target in $Targets) {
            $reachable = $false
            $detail = 'Test-NetConnection'
            try {
                $reachable = [bool](Test-NetConnection -ComputerName $target.ComputerName -Port ([int]$target.Port) -InformationLevel Quiet -WarningAction SilentlyContinue -ErrorAction Stop)
            }
            catch { $detail = Get-ErrorSummary -ErrorRecord $_ }
            [pscustomobject]@{ ComputerName = $target.ComputerName; Port = [int]$target.Port; Reachable = $reachable; Method = 'Test-NetConnection'; Detail = $detail }
        }
        return
    }

    if ($ThrottleLimit -lt 1) { $ThrottleLimit = 1 }
    $all = @($Targets)
    for ($start = 0; $start -lt $all.Count; $start += $ThrottleLimit) {
        $end = [Math]::Min($start + $ThrottleLimit, $all.Count) - 1
        $pending = @()
        foreach ($target in $all[$start..$end]) {
            $client = New-Object -TypeName System.Net.Sockets.TcpClient
            $task = $null
            $errorText = ''
            try { $task = $client.ConnectAsync([string]$target.ComputerName, [int]$target.Port) }
            catch { $errorText = Get-ErrorSummary -ErrorRecord $_ }
            $pending += [pscustomobject]@{ Target = $target; Client = $client; Task = $task; Error = $errorText }
        }
        $deadline = (Get-Date).AddMilliseconds($TimeoutMilliseconds)
        foreach ($item in $pending) {
            $reachable = $false
            $detail = $item.Error
            if ($null -ne $item.Task) {
                $remaining = [int][Math]::Max(0, ($deadline - (Get-Date)).TotalMilliseconds)
                try {
                    if ($item.Task.Wait($remaining)) { $reachable = [bool]$item.Client.Connected }
                    else { $detail = 'Timed out after ' + $TimeoutMilliseconds + ' ms' }
                }
                catch { $detail = Get-ErrorSummary -ErrorRecord $_ }
            }
            try { $item.Client.Close() } catch { }
            [pscustomobject]@{ ComputerName = $item.Target.ComputerName; Port = [int]$item.Target.Port; Reachable = $reachable; Method = 'TcpClient'; Detail = $detail }
        }
    }
}

function Test-TcpPort {
    <# .SYNOPSIS Tests one TCP port. Returns $true or $false. #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [string]$ComputerName,
        [Parameter(Mandatory = $true)] [int]$Port,
        [int]$TimeoutMilliseconds = 2000
    )
    $result = @(Test-TcpPortBatch -Targets @([pscustomobject]@{ ComputerName = $ComputerName; Port = $Port }) -TimeoutMilliseconds $TimeoutMilliseconds)
    if ($result.Count -eq 0) { return $false }
    [bool]$result[0].Reachable
}

function Invoke-LdapSearch {
    <#
    .SYNOPSIS
        Read-only LDAP search through System.DirectoryServices (the [adsisearcher] type).
        Used as the fallback when AD Web Services is unavailable, and for the few items
        the ActiveDirectory module does not expose. Search only: no write method is ever
        called on the directory entry.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [string]$Server,
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [string]$SearchBase,
        [string]$LdapFilter = '(objectClass=*)',
        [string[]]$Properties = @('distinguishedName'),
        [ValidateSet('Base', 'OneLevel', 'Subtree')] [string]$Scope = 'Subtree',
        [int]$TimeoutSeconds = 60,
        [int]$SizeLimit = 0
    )

    $path = 'LDAP://' + $Server
    if ($SearchBase) { $path = $path + '/' + $SearchBase }
    $root = New-Object -TypeName System.DirectoryServices.DirectoryEntry -ArgumentList $path
    $searcher = New-Object -TypeName System.DirectoryServices.DirectorySearcher -ArgumentList $root
    $searcher.Filter = $LdapFilter
    $searcher.SearchScope = $Scope
    $searcher.PageSize = 500
    if ($SizeLimit -gt 0) { $searcher.SizeLimit = $SizeLimit }
    $searcher.ClientTimeout = New-TimeSpan -Seconds $TimeoutSeconds
    $searcher.ServerTimeLimit = New-TimeSpan -Seconds $TimeoutSeconds
    foreach ($property in $Properties) { [void]$searcher.PropertiesToLoad.Add($property) }

    $results = $searcher.FindAll()
    try {
        foreach ($result in $results) {
            $item = [ordered]@{ Path = [string]$result.Path }
            foreach ($property in $Properties) {
                $values = $result.Properties[$property.ToLowerInvariant()]
                if ($null -eq $values -or $values.Count -eq 0) { $item[$property] = $null }
                elseif ($values.Count -eq 1) { $item[$property] = $values[0] }
                else { $item[$property] = @($values) }
            }
            [pscustomobject]$item
        }
    }
    finally {
        $results.Dispose()
        $searcher.Dispose()
        $root.Dispose()
    }
}

function Test-LdapBind {
    <#
    .SYNOPSIS
        True when the server answers an LDAP bind and RootDSE read on TCP 389.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] [string]$Server)
    try {
        $entry = New-Object -TypeName System.DirectoryServices.DirectoryEntry -ArgumentList ('LDAP://' + $Server + '/RootDSE')
        try {
            $entry.RefreshCache()
            return ($null -ne $entry.Properties['defaultNamingContext'].Value -or $null -ne $entry.Properties['configurationNamingContext'].Value)
        }
        finally { $entry.Dispose() }
    }
    catch { return $false }
}

function Get-SectionStatusFromRecords {
    <#
    .SYNOPSIS
        Derives a file-level status from the CollectionStatus values of its records.
        No records gives NoData.
    #>
    [CmdletBinding()]
    param([AllowNull()] [AllowEmptyCollection()] [object[]]$Records)

    $all = @($Records | Where-Object { $null -ne $_ })
    if ($all.Count -eq 0) { return 'NoData' }
    $statuses = @($all | ForEach-Object { [string](Get-PropertyValue -InputObject $_ -Name 'CollectionStatus') } | Where-Object { $_ } | Sort-Object -Unique)
    if ($statuses.Count -eq 0) { return 'Success' }
    $goodStates = @('Success', 'NoData', 'NotApplicable')
    $bad = @($statuses | Where-Object { $goodStates -notcontains $_ })
    if ($bad.Count -eq 0) {
        if ($statuses -contains 'Success') { return 'Success' }
        return $statuses[0]
    }
    $good = @($statuses | Where-Object { $goodStates -contains $_ })
    if ($good.Count -gt 0 -or $statuses -contains 'Partial') { return 'Partial' }
    if ($bad.Count -eq 1) { return $bad[0] }
    if ($bad -contains 'Failed') { return 'Failed' }
    'Partial'
}

function Invoke-CollectorSection {
    <#
    .SYNOPSIS
        Runs one collection area inside its own error boundary (plan section 32). A failure
        is recorded as a Failed or AccessDenied status record and an issue, and never
        stops unrelated areas.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [hashtable]$Context,
        [Parameter(Mandatory = $true)] [string]$Section,
        [Parameter(Mandatory = $true)] [string]$Module,
        [Parameter(Mandatory = $true)] [scriptblock]$ScriptBlock,
        [string]$DisplayName = '',
        [int]$Index = 0,
        [int]$Total = 0
    )

    $started = (Get-Date).ToUniversalTime()
    $label = $DisplayName
    if (-not $label) { $label = $Section }
    if ($Total -gt 0) {
        Write-CollectorSectionProgress -Context $Context -Name $label -Index $Index -Total $Total
        Write-CollectorStatus -Context $Context -Message ('[' + $Index + '/' + $Total + '] ' + $label + '...')
    }
    Write-CollectorLog -Context $Context -Level INFO -Module $Module -Message ('Starting ' + $Section)
    $status = 'Success'
    try {
        $records = @(& $ScriptBlock)
        $Context.Data[$Section] = $records
        $status = Get-SectionStatusFromRecords -Records $records
        Write-CollectorLog -Context $Context -Level INFO -Module $Module -Message ('Completed {0}: {1} record(s), status {2}' -f $Section, $records.Count, $status)
    }
    catch {
        $status = Get-ErrorCollectionStatus -ErrorRecord $_
        Add-CollectionIssue -Context $Context -Module $Module -Operation $Section -Severity Error -CollectionStatus $status -Message ('Collection of ' + $Section + ' did not complete') -ErrorRecord $_
        $Context.Data[$Section] = @(New-CollectorRecord -Context $Context -Source $Module -CollectionStatus $status -Detail (Get-ErrorSummary -ErrorRecord $_))
    }
    Complete-CollectorProgress
    if ($Total -gt 0) {
        $seconds = [Math]::Round(((Get-Date).ToUniversalTime() - $started).TotalSeconds)
        $count = @($Context.Data[$Section]).Count
        $kind = 'Done'
        if ($status -ne 'Success' -and $status -ne 'NoData' -and $status -ne 'NotApplicable') { $kind = 'Warn' }
        Write-CollectorStatus -Context $Context -Kind $kind -Message ('done: ' + $count + ' row(s), ' + $status + ', ' + $seconds + 's')
    }
    $Context.SectionInfo[$Section] = [ordered]@{
        Section     = $Section
        Module      = $Module
        Attempted   = $true
        Status      = $status
        StartedUtc  = (ConvertTo-IsoUtcString -Value $started)
        FinishedUtc = (ConvertTo-IsoUtcString -Value (Get-Date).ToUniversalTime())
    }
}

function Get-InScopeDomainControllers {
    <#
    .SYNOPSIS
        Returns the discovered Domain Controller descriptors, optionally for one domain.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [hashtable]$Context,
        [string]$Domain
    )
    $all = @($Context.Environment.DomainControllers | Where-Object { $null -ne $_ -and $_.HostName })
    if ($Domain) { $all = @($all | Where-Object { $_.Domain -eq $Domain }) }
    $all
}

function Test-AdServerDownError {
    <#
    .SYNOPSIS
        True when an error means the ActiveDirectory module could not reach AD Web Services
        on the server (ADServerDownException, "Unable to contact the server", no default
        server with ADWS), as opposed to a query, permission or not-found error.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] [AllowNull()] $ErrorRecord)
    if ($null -eq $ErrorRecord) { return $false }
    $exception = $ErrorRecord
    if ($ErrorRecord -is [System.Management.Automation.ErrorRecord]) {
        if ([string]$ErrorRecord.FullyQualifiedErrorId -match 'ADServerDownException') { return $true }
        $exception = $ErrorRecord.Exception
    }
    $depth = 0
    while ($null -ne $exception -and $depth -lt 10) {
        if ($exception -is [System.Exception]) {
            if ($exception.GetType().FullName -match 'ADServerDownException') { return $true }
            $message = [string]$exception.Message
        }
        else { $message = [string]$exception }
        if ($message -match 'Unable to contact the server|Active Directory Web Services running|server is not operational|default server with Active Directory Web Services') { return $true }
        if ($exception -is [System.Exception]) { $exception = $exception.InnerException } else { $exception = $null }
        $depth++
    }
    $false
}

function Test-AdwsServer {
    <#
    .SYNOPSIS
        Checks that a server answers the ActiveDirectory module: TCP 9389 (skipped when the
        pre-flight probe already found it open) and then a Get-ADRootDSE -Server read.
        Returns Server, Usable and Detail. Never throws.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [string]$Server,
        [AllowNull()] $PortKnownOpen = $null,
        [int]$TimeoutMilliseconds = 3000
    )
    if ($PortKnownOpen -eq $false) {
        return [pscustomobject]@{ Server = $Server; Usable = $false; Detail = 'TCP 9389 (AD Web Services) not reachable in the pre-flight check' }
    }
    if ($null -eq $PortKnownOpen) {
        if (-not (Test-TcpPort -ComputerName $Server -Port 9389 -TimeoutMilliseconds $TimeoutMilliseconds)) {
            return [pscustomobject]@{ Server = $Server; Usable = $false; Detail = 'TCP 9389 (AD Web Services) not reachable' }
        }
    }
    try {
        $null = Get-ADRootDSE -Server $Server -ErrorAction Stop
        [pscustomobject]@{ Server = $Server; Usable = $true; Detail = 'AD Web Services answered' }
    }
    catch {
        [pscustomobject]@{ Server = $Server; Usable = $false; Detail = ('Get-ADRootDSE failed: ' + (Get-ErrorSummary -ErrorRecord $_)) }
    }
}

function Get-DomainQueryServerCandidates {
    <#
    .SYNOPSIS
        Ordered, de-duplicated list of Domain Controllers to try for AD Web Services queries
        in one domain: the DC locator asked for a DC running ADWS, the domain's discovered
        DCs that passed the pre-flight TCP 9389 probe (writable first), the discovery server
        when it belongs to the domain, then the remaining DCs. Each entry carries the
        pre-flight AdwsReachable value ($true, $false or $null when unknown).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [hashtable]$Context,
        [Parameter(Mandatory = $true)] [string]$Domain
    )
    $key = $Domain.ToLowerInvariant()
    $dcs = @(Get-InScopeDomainControllers -Context $Context -Domain $key)
    $known = @{}
    foreach ($dc in $dcs) { $known[([string]$dc.HostName).ToLowerInvariant()] = $dc }
    $ordered = New-Object -TypeName System.Collections.ArrayList
    $seen = @{}
    $add = {
        param([string]$Name, [string]$Reason)
        if (-not $Name) { return }
        $n = $Name.ToLowerInvariant().TrimEnd('.')
        if ($seen.ContainsKey($n)) { return }
        $seen[$n] = $true
        $reachable = $null
        if ($known.ContainsKey($n)) { $reachable = $known[$n].AdwsReachable }
        [void]$ordered.Add([pscustomobject]@{ Server = $n; Reason = $Reason; AdwsReachable = $reachable })
    }

    try {
        $located = Get-ADDomainController -Discover -DomainName $Domain -Service 'ADWS' -ErrorAction Stop
        $name = [string](@(Get-PropertyValue -InputObject $located -Name 'HostName') | Select-Object -First 1)
        & $add $name 'DC locator (ADWS)'
    }
    catch {
        Write-CollectorLog -Context $Context -Level INFO -Module 'Core' -Target $key -Message ('DC locator found no DC running AD Web Services: ' + (Get-ErrorSummary -ErrorRecord $_))
    }
    $writable = @($dcs | Where-Object { -not $_.IsReadOnly })
    $readOnly = @($dcs | Where-Object { $_.IsReadOnly })
    foreach ($dc in @($writable + $readOnly)) { if ($dc.AdwsReachable -eq $true) { & $add ([string]$dc.HostName) 'Discovered DC (TCP 9389 open)' } }
    $discovery = [string]$Context.Environment.DiscoveryServer
    if ($discovery -and $discovery.ToLowerInvariant().EndsWith('.' + $key)) { & $add $discovery 'Discovery server' }
    foreach ($dc in @($writable + $readOnly)) { & $add ([string]$dc.HostName) 'Discovered DC' }
    @($ordered)
}

function Get-DomainQueryServer {
    <#
    .SYNOPSIS
        Returns the Domain Controller host name used for domain-level ActiveDirectory module
        queries, so that -Server and the SourceServer column name a real DC rather than the
        domain name (some cmdlets, such as Get-ADReplicationAttributeMetadata, refuse a
        domain name).
    .DESCRIPTION
        Candidates come from Get-DomainQueryServerCandidates. Each one is checked with
        Test-AdwsServer and the first that answers AD Web Services is used. Servers that
        failed earlier in the run (Add-FailedAdwsServer) are skipped. When none answers,
        the first candidate is returned (or the domain name when there is none) and the
        domain is flagged in $Context.AdwsUnavailable so callers can go straight to LDAP.
        Every server tried, and why it was rejected, is logged. The answer is cached per
        domain for the run.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [hashtable]$Context,
        [Parameter(Mandatory = $true)] [string]$Domain
    )
    if (-not $Context.ContainsKey('DomainQueryServers') -or $null -eq $Context.DomainQueryServers) { $Context.DomainQueryServers = @{} }
    if (-not $Context.ContainsKey('FailedAdwsServers') -or $null -eq $Context.FailedAdwsServers) { $Context.FailedAdwsServers = @{} }
    if (-not $Context.ContainsKey('AdwsUnavailable') -or $null -eq $Context.AdwsUnavailable) { $Context.AdwsUnavailable = @{} }
    if (-not $Context.ContainsKey('DomainQueryServerAttempts') -or $null -eq $Context.DomainQueryServerAttempts) { $Context.DomainQueryServerAttempts = @{} }
    $key = $Domain.ToLowerInvariant()
    if ($Context.DomainQueryServers.ContainsKey($key)) { return $Context.DomainQueryServers[$key] }

    $candidates = @(Get-DomainQueryServerCandidates -Context $Context -Domain $key)
    $attempts = @()
    $server = ''
    foreach ($candidate in $candidates) {
        if ($Context.FailedAdwsServers.ContainsKey($candidate.Server)) {
            $attempts += ($candidate.Server + ' (' + $candidate.Reason + '): skipped, failed earlier in this run - ' + $Context.FailedAdwsServers[$candidate.Server])
            continue
        }
        $check = Test-AdwsServer -Server $candidate.Server -PortKnownOpen $candidate.AdwsReachable
        if ($check.Usable) {
            $server = $candidate.Server
            $attempts += ($candidate.Server + ' (' + $candidate.Reason + '): OK')
            break
        }
        $attempts += ($candidate.Server + ' (' + $candidate.Reason + '): ' + $check.Detail)
        $Context.FailedAdwsServers[$candidate.Server] = $check.Detail
    }

    if ($server) {
        $Context.AdwsUnavailable.Remove($key)
        Write-CollectorLog -Context $Context -Level INFO -Module 'Core' -Target $key -Message ('AD Web Services queries for ' + $key + ' use ' + $server + '. Tried: ' + ($attempts -join '; '))
    }
    else {
        $Context.AdwsUnavailable[$key] = $true
        $first = @($candidates | Where-Object { $_.AdwsReachable -ne $false }) | Select-Object -First 1
        if ($null -eq $first) { $first = $candidates | Select-Object -First 1 }
        if ($null -ne $first) { $server = $first.Server } else { $server = $key }
        $tried = 'no candidate DC was found'
        if ($attempts.Count -gt 0) { $tried = $attempts -join '; ' }
        Write-CollectorLog -Context $Context -Level WARN -Module 'Core' -Target $key -Message ('No DC in ' + $key + ' answered AD Web Services (TCP 9389); ActiveDirectory module queries will use ' + $server + ' and LDAP fallbacks are used where available. Tried: ' + $tried)
    }
    $server = $server.ToLowerInvariant()
    $Context.DomainQueryServerAttempts[$key] = @($attempts)
    $Context.DomainQueryServers[$key] = $server
    $server
}

function Get-DomainQueryServerAttemptText {
    <# .SYNOPSIS One line naming the DCs tried for a domain and why each was rejected, for issue messages. #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [hashtable]$Context,
        [Parameter(Mandatory = $true)] [string]$Domain
    )
    $key = $Domain.ToLowerInvariant()
    if (-not $Context.ContainsKey('DomainQueryServerAttempts') -or $null -eq $Context.DomainQueryServerAttempts -or -not $Context.DomainQueryServerAttempts.ContainsKey($key)) { return '' }
    $attempts = @($Context.DomainQueryServerAttempts[$key])
    if ($attempts.Count -eq 0) { return '' }
    'DCs tried: ' + ($attempts -join '; ')
}

function Add-FailedAdwsServer {
    <#
    .SYNOPSIS
        Records that a server failed an AD Web Services call and drops the cached query
        server of the domain, so the next Get-DomainQueryServer call picks another DC.
        Changes only the in-memory run context.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [hashtable]$Context,
        [Parameter(Mandatory = $true)] [string]$Domain,
        [Parameter(Mandatory = $true)] [string]$Server,
        [string]$Detail = ''
    )
    if (-not $Context.ContainsKey('FailedAdwsServers') -or $null -eq $Context.FailedAdwsServers) { $Context.FailedAdwsServers = @{} }
    $Context.FailedAdwsServers[$Server.ToLowerInvariant()] = $Detail
    if ($Context.ContainsKey('DomainQueryServers') -and $null -ne $Context.DomainQueryServers) { $Context.DomainQueryServers.Remove($Domain.ToLowerInvariant()) }
}

function Invoke-AdQueryWithFailover {
    <#
    .SYNOPSIS
        Runs an ActiveDirectory module query against the domain's query server and, when
        the server cannot be contacted (AD Web Services down or blocked), retries on the
        next DC that answers ADWS, up to MaxAttempts servers. Other errors (access denied,
        not found, bad filter) are not retried. Never throws: returns Success, Result,
        Server (the DC that answered, or the last one tried), ServersTried, Error (the last
        ErrorRecord) and TriedText (the DCs tried and why, for issue messages).
    .PARAMETER ScriptBlock
        Receives the server name as its only argument, for example
        { param($Server) Get-ADTrust -Filter * -Server $Server -ErrorAction Stop }.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [hashtable]$Context,
        [Parameter(Mandatory = $true)] [string]$Domain,
        [Parameter(Mandatory = $true)] [scriptblock]$ScriptBlock,
        [string]$Operation = 'ActiveDirectory query',
        [ValidateRange(1, 10)] [int]$MaxAttempts = 3
    )
    $tried = @()
    $lastError = $null
    $server = ''
    for ($attempt = 1; $attempt -le $MaxAttempts; $attempt++) {
        $server = Get-DomainQueryServer -Context $Context -Domain $Domain
        if ($tried -contains $server) { break }
        $tried += $server
        try {
            $result = & $ScriptBlock $server
            return [pscustomobject]@{ Success = $true; Result = $result; Server = $server; ServersTried = @($tried); Error = $null; TriedText = '' }
        }
        catch {
            $lastError = $_
            if (-not (Test-AdServerDownError -ErrorRecord $_)) { break }
            $summary = Get-ErrorSummary -ErrorRecord $_
            Write-CollectorLog -Context $Context -Level WARN -Module 'Core' -Target $server -Message ($Operation + ' could not contact AD Web Services on ' + $server + ' (domain ' + $Domain + '); trying another DC: ' + $summary)
            Add-FailedAdwsServer -Context $Context -Domain $Domain -Server $server -Detail ($Operation + ': ' + $summary)
        }
    }
    $text = 'Server(s) used: ' + ($tried -join ', ')
    $attemptText = Get-DomainQueryServerAttemptText -Context $Context -Domain $Domain
    if ($attemptText) { $text = $text + '. ' + $attemptText }
    [pscustomobject]@{ Success = $false; Result = $null; Server = $server; ServersTried = @($tried); Error = $lastError; TriedText = $text }
}

function Get-ReplicationNeighborsViaRpc {
    <#
    .SYNOPSIS
        Inbound replication neighbors of one DC read over RPC with
        System.DirectoryServices.ActiveDirectory (DomainController.GetAllReplicationNeighbors),
        the same data repadmin /showrepl reads. Used when AD Web Services cannot be reached
        on the DC. Read-only: no sync, consistency check or other method that changes state
        is called. Returns objects shaped like Get-ADReplicationPartnerMetadata output, with
        PartnerHostName in place of the Partner distinguished name.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] [string]$HostName)
    $directoryContext = New-Object -TypeName System.DirectoryServices.ActiveDirectory.DirectoryContext -ArgumentList ([System.DirectoryServices.ActiveDirectory.DirectoryContextType]::DirectoryServer), $HostName
    $dc = [System.DirectoryServices.ActiveDirectory.DomainController]::GetDomainController($directoryContext)
    try {
        foreach ($neighbor in @($dc.GetAllReplicationNeighbors())) {
            [pscustomobject]@{
                Server                         = $HostName
                Partner                        = ''
                PartnerHostName                = [string]$neighbor.SourceServer
                Partition                      = [string]$neighbor.PartitionName
                LastReplicationAttempt         = $neighbor.LastAttemptedSync
                LastReplicationSuccess         = $neighbor.LastSuccessfulSync
                LastReplicationResult          = [int]$neighbor.LastSyncResult
                ConsecutiveReplicationFailures = [int]$neighbor.ConsecutiveFailureCount
                IntersiteTransportType         = [string]$neighbor.TransportType
                PartnerType                    = 'Inbound'
            }
        }
    }
    finally { $dc.Dispose() }
}

function Test-LegacyWindowsVersion {
    <#
    .SYNOPSIS
        True for Windows Server 2008 R2 or earlier (NT 6.1 or below). Accepts an AD
        operatingSystemVersion such as "6.1 (7601)" or a CIM Version such as "6.1.7601".
        An empty or unrecognised value is not legacy.
    #>
    [CmdletBinding()]
    param([AllowNull()] [AllowEmptyString()] [string]$Version)
    if (-not $Version) { return $false }
    if ($Version -match '^\s*(\d+)\.(\d+)') {
        $major = [int]$Matches[1]
        $minor = [int]$Matches[2]
        return ($major -lt 6 -or ($major -eq 6 -and $minor -le 1))
    }
    $false
}

function Test-LegacyDomainController {
    <#
    .SYNOPSIS
        True when the named host is a discovered DC running Windows Server 2008 R2 or
        earlier (from the operatingSystemVersion in the DC inventory).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [hashtable]$Context,
        [AllowNull()] [AllowEmptyString()] [string]$HostName
    )
    if (-not $HostName) { return $false }
    $key = $HostName.ToLowerInvariant()
    foreach ($dc in @($Context.Environment.DomainControllers | Where-Object { $null -ne $_ })) {
        $names = @([string]$dc.HostName, [string]$dc.Name) | Where-Object { $_ } | ForEach-Object { $_.ToLowerInvariant() }
        if ($names -contains $key) { return (Test-LegacyWindowsVersion -Version ([string]$dc.OperatingSystemVersion)) }
    }
    $false
}

function Test-CollectorCommand {
    <#
    .SYNOPSIS
        True when a command (for example a cmdlet that only ships with Windows Server 2012
        or later) exists on this host. The answer is cached in the context.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [hashtable]$Context,
        [Parameter(Mandatory = $true)] [string]$Name
    )
    $cache = $null
    if ($Context.ContainsKey('Capabilities') -and $null -ne $Context.Capabilities -and $Context.Capabilities.ContainsKey('Commands')) { $cache = $Context.Capabilities.Commands }
    if ($null -ne $cache -and $cache.ContainsKey($Name)) { return [bool]$cache[$Name] }
    $found = ($null -ne (Get-Command -Name $Name -ErrorAction SilentlyContinue | Select-Object -First 1))
    if ($null -ne $cache) { $cache[$Name] = $found }
    $found
}

function Resolve-HostNameViaSystem {
    <#
    .SYNOPSIS
        Resolves a host name with the system resolver (System.Net.Dns), for hosts without
        Resolve-DnsName (Windows Server 2008 R2). Unlike Resolve-DnsName -DnsOnly this also
        reads the hosts file and NetBIOS. Returns the address strings; throws on failure.
        FullLanguage only.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] [string]$HostName)
    @([System.Net.Dns]::GetHostAddresses($HostName) | ForEach-Object { $_.IPAddressToString })
}

function Get-OptionValue {
    <# .SYNOPSIS Returns a run option with a default. #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [hashtable]$Context,
        [Parameter(Mandatory = $true)] [string]$Name,
        $Default = $null
    )
    if ($Context.Options.ContainsKey($Name) -and $null -ne $Context.Options[$Name]) { return $Context.Options[$Name] }
    $Default
}

Export-ModuleMember -Function Get-CollectorVersion, Get-DomainQueryServer, Get-DomainQueryServerCandidates, Get-DomainQueryServerAttemptText,
Test-AdServerDownError, Test-AdwsServer, Add-FailedAdwsServer, Invoke-AdQueryWithFailover, Get-ReplicationNeighborsViaRpc, Get-CollectionSectionKeys, New-CollectorContext, Test-FullLanguageMode,
Test-EnglishCulture, New-CollectorRecord, Add-CollectionIssue, Add-RawEvidence, ConvertTo-RawJsonValue, ConvertTo-RawEvidenceJson, Add-RawJsonEvidence, Get-ErrorSummary, Get-ErrorCollectionStatus,
Test-NotFoundError, Get-PropertyValue, ConvertTo-IsoUtcString, ConvertFrom-FileTimeToIsoUtc, ConvertTo-FlatString, ConvertTo-DomainNameFromDN,
ConvertTo-DomainDN, Get-RdnValue, Get-ShortHostName, Test-FsmoOwnerOrphaned, ConvertTo-SidString, ConvertTo-IPAddressBytes,
Test-IPAddressInSubnet, Test-LoopbackAddress, Test-PrivateIPAddress, Test-IPAddressString, Test-TcpPortBatch, Test-TcpPort,
Invoke-LdapSearch, Test-LdapBind, Get-SectionStatusFromRecords, Invoke-CollectorSection, Get-InScopeDomainControllers,
Get-OptionValue, Write-CollectorLog, Test-LegacyWindowsVersion, Test-LegacyDomainController, Test-CollectorCommand,
Resolve-HostNameViaSystem
