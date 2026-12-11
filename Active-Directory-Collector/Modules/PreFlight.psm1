#Requires -Version 5.1
<#
    PreFlight.psm1 - pre-flight validation (plan sections 5A, 6 and 7).

    Runs before any discovery and produces PASS / WARN / FAIL results for
    01-PreFlight-Results.csv. FAIL conditions (section 7): PowerShell below 5.1, host not
    domain-joined, ActiveDirectory module missing, forest or Configuration partition
    unreadable, no DC discoverable, output not writable.

    Nothing is ever installed, enabled or changed. Missing RSAT components produce a
    message that points to the README.
#>

Import-Module (Join-Path -Path $PSScriptRoot -ChildPath 'Core.psm1')
Import-Module (Join-Path -Path $PSScriptRoot -ChildPath 'NativeTools.psm1')
Import-Module (Join-Path -Path $PSScriptRoot -ChildPath 'DomainControllers.psm1')
Import-Module (Join-Path -Path $PSScriptRoot -ChildPath 'Export.psm1')

function Add-PreFlightResult {
    <# .SYNOPSIS Records one pre-flight result and logs it. #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [hashtable]$Context,
        [Parameter(Mandatory = $true)] [string]$Check,
        [Parameter(Mandatory = $true)] [ValidateSet('PASS', 'WARN', 'FAIL', 'INFO')] [string]$Result,
        [string]$Detail = '',
        [string]$Impact = '',
        [string]$Target = '',
        [string]$Source = ''
    )
    $order = @($Context.Data.PreFlight).Count + 1
    $record = New-CollectorRecord -Context $Context -Source $Source -CollectionStatus 'Success' -SourceServer $Target -Data ([ordered]@{
            Order  = $order
            Check  = $Check
            Result = $Result
            Impact = $Impact
        }) -Detail $Detail
    $Context.Data.PreFlight = @($Context.Data.PreFlight) + $record

    $level = $Result
    if ($Result -eq 'WARN') { $level = 'WARN' }
    if ($Result -eq 'INFO') { $level = 'INFO' }
    $message = $Check
    if ($Detail) { $message = $message + ' - ' + $Detail }
    Write-CollectorLog -Context $Context -Level $level -Module 'PreFlight' -Target $Target -Message $message
}

function Get-HostTypeName {
    <#
    .SYNOPSIS
        Maps Win32_ComputerSystem.DomainRole to a host type: 4 and 5 are Domain Controllers,
        3 a member server, 1 a member workstation, 0 and 2 standalone.
    #>
    [CmdletBinding()]
    param([int]$DomainRole)
    switch ($DomainRole) {
        0 { 'StandaloneWorkstation' }
        1 { 'MemberWorkstation' }
        2 { 'StandaloneServer' }
        3 { 'MemberServer' }
        4 { 'DomainController' }
        5 { 'DomainController' }
        default { 'Unknown' }
    }
}

function Test-ElevatedFromWhoami {
    <#
    .SYNOPSIS
        True when whoami /all output shows the High (S-1-16-12288) or System
        (S-1-16-16384) mandatory integrity level, i.e. an elevated token.
    #>
    [CmdletBinding()]
    param([AllowEmptyCollection()] [string[]]$Lines)
    $text = (@($Lines) -join "`n")
    ($text -match 'S-1-16-12288') -or ($text -match 'S-1-16-16384')
}

function Test-ExecutionEnvironment {
    <# .SYNOPSIS Section 6.1: Windows, PowerShell, architecture, language mode, identity, host type. #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] [hashtable]$Context)

    $ok = $true
    $os = $null
    $cs = $null
    try {
        $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop | Select-Object -First 1
        $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop | Select-Object -First 1
    }
    catch {
        Add-PreFlightResult -Context $Context -Check 'Windows version' -Result 'WARN' -Detail ('Could not read Win32_OperatingSystem: ' + (Get-ErrorSummary -ErrorRecord $_)) -Source 'CIM Win32_OperatingSystem'
    }
    Add-RawJsonEvidence -Context $Context -RelativePath 'PreFlight-Host.json' -InputObject ([ordered]@{ OperatingSystem = $os; ComputerSystem = $cs }) -Source 'CIM Win32_OperatingSystem, Win32_ComputerSystem (execution host)' -Module 'PreFlight'

    if ($null -ne $os) {
        $build = 0
        [void][int]::TryParse([string]$os.BuildNumber, [ref]$build)
        $Context.Metadata.OSCaption = [string]$os.Caption
        $Context.Metadata.OSVersion = [string]$os.Version
        $Context.Metadata.OSBuild = [string]$os.BuildNumber
        $Context.Capabilities.LegacyHost = (Test-LegacyWindowsVersion -Version ([string]$os.Version))
        if ([int]$os.ProductType -eq 1) {
            Add-PreFlightResult -Context $Context -Check 'Supported Windows version' -Result 'WARN' -Detail ([string]$os.Caption + ' is a client OS; supported hosts are a Domain Controller or a member server running Windows Server 2016 or later') -Source 'CIM Win32_OperatingSystem'
        }
        elseif ($build -lt 14393) {
            Add-PreFlightResult -Context $Context -Check 'Supported Windows version' -Result 'WARN' -Detail ([string]$os.Caption + ' (build ' + $build + '); Windows Server 2016 or later is the supported execution host') -Source 'CIM Win32_OperatingSystem'
        }
        else {
            Add-PreFlightResult -Context $Context -Check 'Supported Windows version' -Result 'PASS' -Detail ([string]$os.Caption + ' (build ' + $build + ')') -Source 'CIM Win32_OperatingSystem'
        }
    }

    $psVersion = $PSVersionTable.PSVersion
    $edition = [string]$PSVersionTable.PSEdition
    $Context.Metadata.PowerShellVersion = $psVersion.ToString()
    $Context.Metadata.PSEdition = $edition
    if ($psVersion.Major -lt 5 -or ($psVersion.Major -eq 5 -and $psVersion.Minor -lt 1)) {
        Add-PreFlightResult -Context $Context -Check 'PowerShell version' -Result 'FAIL' -Detail ('PowerShell ' + $psVersion + ' found; Windows PowerShell 5.1 is required. A WMF upgrade is out of scope for the collector.') -Source '$PSVersionTable'
        $ok = $false
    }
    elseif ($edition -eq 'Core') {
        Add-PreFlightResult -Context $Context -Check 'PowerShell version' -Result 'WARN' -Detail ('PowerShell ' + $psVersion + ' (Core) found; run in Windows PowerShell 5.1 (powershell.exe), which is the supported runtime') -Source '$PSVersionTable'
    }
    else {
        Add-PreFlightResult -Context $Context -Check 'PowerShell version' -Result 'PASS' -Detail ('Windows PowerShell ' + $psVersion) -Source '$PSVersionTable'
    }

    $is64Process = $true
    $is64Os = $true
    try { $is64Process = [Environment]::Is64BitProcess; $is64Os = [Environment]::Is64BitOperatingSystem } catch { }
    $architecture = '32-bit'
    if ($is64Process) { $architecture = '64-bit' }
    $Context.Metadata.ProcessArchitecture = $architecture
    if ($is64Os -and -not $is64Process) {
        Add-PreFlightResult -Context $Context -Check 'Process architecture' -Result 'WARN' -Detail '32-bit PowerShell on 64-bit Windows: native tools are resolved through Sysnative and the 64-bit RSAT modules may not load. Relaunch in 64-bit PowerShell.' -Source '[Environment]::Is64BitProcess'
    }
    else {
        Add-PreFlightResult -Context $Context -Check 'Process architecture' -Result 'PASS' -Detail $architecture -Source '[Environment]::Is64BitProcess'
    }

    $languageMode = [string]$ExecutionContext.SessionState.LanguageMode
    $Context.Metadata.LanguageMode = $languageMode
    if ($languageMode -eq 'FullLanguage') {
        Add-PreFlightResult -Context $Context -Check 'Language mode' -Result 'PASS' -Detail $languageMode -Source '$ExecutionContext.SessionState.LanguageMode'
    }
    else {
        Add-PreFlightResult -Context $Context -Check 'Language mode' -Result 'WARN' -Detail ($languageMode + ': LDAPS certificate inspection, TCP timeouts, the LDAP fallback and native tool timeouts are NotAvailable') -Source '$ExecutionContext.SessionState.LanguageMode'
    }

    $Context.Metadata.HostUICulture = [string](Get-UICulture).Name
    $Context.Metadata.HostCulture = [string](Get-Culture).Name

    # Identity and elevation (whoami /all saved as raw evidence).
    $identity = ''
    if ($env:USERDOMAIN -and $env:USERNAME) { $identity = $env:USERDOMAIN + '\' + $env:USERNAME }
    $elevated = $false
    $whoami = $null
    try { $whoami = Invoke-ReadOnlyNativeTool -Tool 'whoami' -Arguments @('/all') -TimeoutSeconds 60 -Context $Context } catch { }
    if ($null -ne $whoami -and $whoami.Available) {
        Add-RawEvidence -Context $Context -RelativePath 'whoami-all.txt' -Lines (Get-NativeEvidenceLines -Result $whoami) -Source 'whoami /all' -Module 'PreFlight'
        $elevated = Test-ElevatedFromWhoami -Lines $whoami.StdOut
    }
    else {
        try {
            $principal = New-Object -TypeName System.Security.Principal.WindowsPrincipal -ArgumentList ([System.Security.Principal.WindowsIdentity]::GetCurrent())
            $elevated = $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
        }
        catch { }
    }
    $Context.Environment.Identity = $identity
    $Context.Capabilities.Elevated = $elevated
    $Context.Metadata.ExecutionUser = $identity
    $Context.Metadata.Elevated = $elevated
    if ($identity) { Add-PreFlightResult -Context $Context -Check 'Current identity determined' -Result 'PASS' -Detail $identity -Source 'whoami /all' }
    else { Add-PreFlightResult -Context $Context -Check 'Current identity determined' -Result 'WARN' -Detail 'Could not determine the current identity' -Source 'whoami /all' }
    if ($elevated) { Add-PreFlightResult -Context $Context -Check 'Running elevated' -Result 'PASS' -Detail 'Elevated token' -Source 'whoami /all' }
    else { Add-PreFlightResult -Context $Context -Check 'Running elevated' -Result 'WARN' -Detail 'Not elevated: dcdiag, event log and some CIM data will be partial. Run from an elevated prompt for full coverage.' -Source 'whoami /all' }

    # Host type and domain membership.
    if ($null -ne $cs) {
        $hostType = Get-HostTypeName -DomainRole ([int]$cs.DomainRole)
        $Context.Environment.HostType = $hostType
        $Context.Metadata.ExecutionHostType = $hostType
        if (-not [bool]$cs.PartOfDomain) {
            Add-PreFlightResult -Context $Context -Check 'Domain membership detected' -Result 'FAIL' -Detail 'This host is not domain-joined. Run the collector on a Domain Controller or a domain-joined member server.' -Source 'CIM Win32_ComputerSystem'
            $ok = $false
        }
        else {
            Add-PreFlightResult -Context $Context -Check 'Domain membership detected' -Result 'PASS' -Detail ([string]$cs.Domain) -Source 'CIM Win32_ComputerSystem'
        }
        if ($hostType -eq 'DomainController') {
            Add-PreFlightResult -Context $Context -Check 'Execution host' -Result 'PASS' -Detail 'Domain Controller' -Source 'CIM Win32_ComputerSystem.DomainRole'
        }
        elseif ($hostType -eq 'MemberServer') {
            Add-PreFlightResult -Context $Context -Check 'Execution host' -Result 'PASS' -Detail 'Member server (dfsrmig is not available)' -Source 'CIM Win32_ComputerSystem.DomainRole'
        }
        else {
            Add-PreFlightResult -Context $Context -Check 'Execution host' -Result 'WARN' -Detail ($hostType + ' is not a supported execution host; use a Domain Controller or member server') -Source 'CIM Win32_ComputerSystem.DomainRole'
        }
    }
    else {
        Add-PreFlightResult -Context $Context -Check 'Domain membership detected' -Result 'FAIL' -Detail 'Could not read Win32_ComputerSystem to confirm domain membership' -Source 'CIM Win32_ComputerSystem'
        $ok = $false
    }
    $ok
}

function Test-RequiredComponents {
    <# .SYNOPSIS Section 6.2: RSAT modules and native tools. Never installs anything. #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] [hashtable]$Context)

    $ok = $true
    $components = [ordered]@{}

    # Do not create the AD: PSDrive on import; it is not needed and slows the import.
    $env:ADPS_LoadDefaultDrive = '0'

    $adModule = Get-Module -ListAvailable -Name 'ActiveDirectory' | Sort-Object -Property Version -Descending | Select-Object -First 1
    if ($null -eq $adModule) {
        Add-PreFlightResult -Context $Context -Check 'ActiveDirectory module available' -Result 'FAIL' -Detail 'The ActiveDirectory module (RSAT-AD-PowerShell) is not installed. On a member server an administrator must add the RSAT-AD-PowerShell, RSAT-ADDS-Tools and RSAT-DNS-Server Windows features first (see README, Prerequisites). The collector never installs anything.' -Source 'Get-Module -ListAvailable'
        $ok = $false
    }
    else {
        try {
            Import-Module -Name 'ActiveDirectory' -Global -ErrorAction Stop -Verbose:$false
            $Context.Capabilities.ActiveDirectoryModule = $true
            $components['ActiveDirectory'] = [string]$adModule.Version
            Add-PreFlightResult -Context $Context -Check 'ActiveDirectory module available' -Result 'PASS' -Detail ('Version ' + $adModule.Version) -Source 'Get-Module -ListAvailable; Import-Module'
        }
        catch {
            Add-PreFlightResult -Context $Context -Check 'ActiveDirectory module available' -Result 'FAIL' -Detail ('The ActiveDirectory module could not be loaded: ' + (Get-ErrorSummary -ErrorRecord $_)) -Source 'Import-Module'
            $ok = $false
        }
    }

    $dnsModule = Get-Module -ListAvailable -Name 'DnsServer' | Sort-Object -Property Version -Descending | Select-Object -First 1
    if ($null -eq $dnsModule) {
        Add-PreFlightResult -Context $Context -Check 'DnsServer module available' -Result 'WARN' -Detail 'DnsServer module (RSAT-DNS-Server) not installed: DNS data falls back to the root\MicrosoftDNS CIM provider' -Source 'Get-Module -ListAvailable'
    }
    else {
        try {
            Import-Module -Name 'DnsServer' -Global -ErrorAction Stop -Verbose:$false
            $Context.Capabilities.DnsServerModule = $true
            $components['DnsServer'] = [string]$dnsModule.Version
            Add-PreFlightResult -Context $Context -Check 'DnsServer module available' -Result 'PASS' -Detail ('Version ' + $dnsModule.Version) -Source 'Get-Module -ListAvailable; Import-Module'
        }
        catch {
            Add-PreFlightResult -Context $Context -Check 'DnsServer module available' -Result 'WARN' -Detail ('DnsServer module could not be loaded; the CIM fallback is used: ' + (Get-ErrorSummary -ErrorRecord $_)) -Source 'Import-Module'
        }
    }

    $toolImpact = @{
        repadmin = 'Replication falls back to the ActiveDirectory module; repadmin raw evidence NotAvailable'
        dcdiag   = 'DCDiag is NotAvailable'
        nltest   = 'Trust secure channel queries and DC locator raw evidence are NotAvailable'
        w32tm    = 'Time configuration falls back to the registry (StdRegProv)'
        dfsrmig  = 'SYSVOL migration state falls back to msDFSR-Flags in AD (expected on a member server)'
        netdom   = 'netdom query fsmo raw evidence NotAvailable'
        dnscmd   = 'dnscmd raw evidence NotAvailable'
        whoami   = 'Elevation is detected through .NET instead'
    }
    foreach ($tool in @('repadmin', 'dcdiag', 'nltest', 'w32tm', 'dfsrmig', 'netdom', 'dnscmd', 'whoami')) {
        $info = Get-NativeToolInfo -Tool $tool
        $Context.Capabilities.Tools[$tool] = $info
        if ($info.Present) {
            $components[$tool] = $info.Version
            Add-PreFlightResult -Context $Context -Check ($tool + '.exe available') -Result 'PASS' -Detail $info.Version -Source 'Resolve-NativeToolPath'
        }
        else {
            Add-PreFlightResult -Context $Context -Check ($tool + '.exe available') -Result 'WARN' -Detail ($tool + '.exe not present') -Impact $toolImpact[$tool] -Source 'Resolve-NativeToolPath'
        }
    }
    $Context.Metadata.Components = $components
    $ok
}

function Test-AdConnectivity {
    <# .SYNOPSIS Section 6.3: RootDSE, forest, Configuration partition and DC discovery. #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] [hashtable]$Context)

    try {
        $rootDse = Get-ADRootDSE -ErrorAction Stop
        $forest = Get-ADForest -ErrorAction Stop
        $currentDomain = Get-ADDomain -ErrorAction Stop
    }
    catch {
        Add-PreFlightResult -Context $Context -Check 'Forest discovered' -Result 'FAIL' -Detail ('Get-ADRootDSE / Get-ADForest failed: ' + (Get-ErrorSummary -ErrorRecord $_)) -Source 'Get-ADRootDSE; Get-ADForest'
        return $false
    }

    $environment = $Context.Environment
    $environment.RootDse = $rootDse
    $environment.ForestObject = $forest
    $environment.Forest = ([string]$forest.Name).ToLowerInvariant()
    $environment.ForestRootDomain = ([string]$forest.RootDomain).ToLowerInvariant()
    $environment.CurrentDomain = ([string]$currentDomain.DNSRoot).ToLowerInvariant()
    $environment.DomainObjects[$environment.CurrentDomain] = $currentDomain
    $environment.ConfigurationNC = [string]$rootDse.configurationNamingContext
    $environment.SchemaNC = [string]$rootDse.schemaNamingContext
    $environment.DiscoveryServer = ([string]$rootDse.dnsHostName).ToLowerInvariant()
    $Context.Metadata.Forest = $environment.Forest
    $Context.Metadata.CurrentDomain = $environment.CurrentDomain
    Add-PreFlightResult -Context $Context -Check 'Forest discovered' -Result 'PASS' -Detail ($environment.Forest + ' (' + @($forest.Domains).Count + ' domain(s))') -Source 'Get-ADForest'
    Add-PreFlightResult -Context $Context -Check 'LDAP connectivity' -Result 'PASS' -Detail ('RootDSE read from ' + $environment.DiscoveryServer) -Source 'Get-ADRootDSE'

    # Domains in scope (-Domain limits collection to named domains in the forest).
    $forestDomains = @($forest.Domains | ForEach-Object { ([string]$_).ToLowerInvariant() })
    $requested = @(Get-OptionValue -Context $Context -Name 'Domain' -Default @() | Where-Object { $_ } | ForEach-Object { ([string]$_).ToLowerInvariant() })
    if ($requested.Count -gt 0) {
        $unknown = @($requested | Where-Object { $forestDomains -notcontains $_ })
        if ($unknown.Count -gt 0) {
            Add-PreFlightResult -Context $Context -Check 'Domains in scope' -Result 'WARN' -Detail ('Not in this forest and ignored: ' + ($unknown -join ', ')) -Source 'Get-ADForest'
        }
        $environment.Domains = @($requested | Where-Object { $forestDomains -contains $_ })
    }
    else { $environment.Domains = $forestDomains }
    if (@($environment.Domains).Count -eq 0) {
        Add-PreFlightResult -Context $Context -Check 'Domains in scope' -Result 'FAIL' -Detail 'No in-scope domain remains after applying -Domain' -Source 'Get-ADForest'
        return $false
    }
    Add-PreFlightResult -Context $Context -Check 'Domains in scope' -Result 'PASS' -Detail (@($environment.Domains) -join ', ') -Source 'Get-ADForest'
    $Context.Metadata.DomainsInScope = @($environment.Domains)

    try {
        $null = Get-ADObject -Identity $environment.ConfigurationNC -Server $environment.DiscoveryServer -ErrorAction Stop
        Add-PreFlightResult -Context $Context -Check 'Configuration partition accessible' -Result 'PASS' -Detail $environment.ConfigurationNC -Source 'Get-ADObject'
    }
    catch {
        Add-PreFlightResult -Context $Context -Check 'Configuration partition accessible' -Result 'FAIL' -Detail (Get-ErrorSummary -ErrorRecord $_) -Source 'Get-ADObject'
        return $false
    }

    try {
        $discovered = Get-ADDomainController -Discover -ErrorAction Stop
        Add-PreFlightResult -Context $Context -Check 'Domain Controller discovered' -Result 'PASS' -Detail ([string]$discovered.HostName) -Source 'Get-ADDomainController -Discover'
        Add-RawJsonEvidence -Context $Context -RelativePath 'PreFlight-AD.json' -InputObject ([ordered]@{ RootDSE = $rootDse; Forest = $forest; CurrentDomain = $currentDomain; DiscoveredDomainController = $discovered }) -Source 'Get-ADRootDSE; Get-ADForest; Get-ADDomain; Get-ADDomainController -Discover' -Module 'PreFlight'
    }
    catch {
        Add-PreFlightResult -Context $Context -Check 'Domain Controller discovered' -Result 'FAIL' -Detail (Get-ErrorSummary -ErrorRecord $_) -Source 'Get-ADDomainController -Discover'
        return $false
    }
    try {
        $nltest = Invoke-ReadOnlyNativeTool -Tool 'nltest' -Arguments @('/dsgetdc:' + $environment.CurrentDomain) -TimeoutSeconds 60 -Context $Context
        if ($nltest.Available) {
            Add-RawEvidence -Context $Context -RelativePath ('nltest-dsgetdc-' + $environment.CurrentDomain + '.txt') -Lines (Get-NativeEvidenceLines -Result $nltest) -Source ('nltest /dsgetdc:' + $environment.CurrentDomain) -Module 'PreFlight'
        }
    }
    catch { }

    $dcs = @(Find-ForestDomainControllers -Context $Context)
    $environment.DomainControllers = $dcs
    if ($dcs.Count -eq 0) {
        Add-PreFlightResult -Context $Context -Check 'Domain Controllers enumerated' -Result 'FAIL' -Detail 'No Domain Controllers could be enumerated in the in-scope domains' -Source 'Get-ADDomainController -Filter *'
        return $false
    }
    $ldapCount = @($dcs | Where-Object { $_.DiscoverySource -eq 'LDAP' }).Count
    $detail = [string]$dcs.Count + ' DC(s) in ' + @($environment.Domains).Count + ' domain(s)'
    if ($ldapCount -gt 0) {
        Add-PreFlightResult -Context $Context -Check 'Domain Controllers enumerated' -Result 'WARN' -Detail ($detail + '; ' + $ldapCount + ' found through the LDAP fallback') -Source 'Get-ADDomainController -Filter *; LDAP'
    }
    else {
        Add-PreFlightResult -Context $Context -Check 'Domain Controllers enumerated' -Result 'PASS' -Detail $detail -Source 'Get-ADDomainController -Filter *'
    }
    Write-CollectorLog -Context $Context -Level INFO -Module 'PreFlight' -Message ([string]$dcs.Count + ' Domain Controllers discovered')
    $true
}

function Test-DcReachability {
    <# .SYNOPSIS Section 6.3: AD Web Services (TCP 9389) and a remote CIM session per DC. #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] [hashtable]$Context)

    $dcs = @(Get-InScopeDomainControllers -Context $Context)
    $throttle = [int](Get-OptionValue -Context $Context -Name 'ThrottleLimit' -Default 8)
    $targets = @($dcs | ForEach-Object { [pscustomobject]@{ ComputerName = $_.HostName; Port = 9389 } })
    $results = @(Test-TcpPortBatch -Targets $targets -TimeoutMilliseconds 3000 -ThrottleLimit ([Math]::Max(1, $throttle * 4)))
    $unreachable = @()
    foreach ($dc in $dcs) {
        $r = @($results | Where-Object { ([string]$_.ComputerName).ToLowerInvariant() -eq $dc.HostName }) | Select-Object -First 1
        $reachable = ($null -ne $r -and [bool]$r.Reachable)
        $dc.AdwsReachable = $reachable
        if (-not $reachable) { $unreachable += $dc.HostName }
    }
    $reachableCount = $dcs.Count - $unreachable.Count
    if ($unreachable.Count -eq 0) {
        Add-PreFlightResult -Context $Context -Check 'AD Web Services reachable' -Result 'PASS' -Detail ('Reachable on ' + $reachableCount + ' of ' + $dcs.Count + ' DCs') -Source 'TCP 9389'
    }
    else {
        foreach ($name in $unreachable) {
            Add-PreFlightResult -Context $Context -Check 'AD Web Services reachable' -Result 'WARN' -Target $name -Detail ('TCP 9389 not reachable on ' + $name) -Impact 'ActiveDirectory module queries cannot target this DC; LDAP and native tools are used where possible' -Source 'TCP 9389'
        }
        Add-PreFlightResult -Context $Context -Check 'AD Web Services reachable' -Result 'WARN' -Detail ('Reachable on ' + $reachableCount + ' of ' + $dcs.Count + ' DCs') -Source 'TCP 9389'
    }

    # Pick, per domain, the DC that the ActiveDirectory module cmdlets will use, and show
    # it, so a DC without reachable AD Web Services is never used silently.
    foreach ($domainName in @($Context.Environment.Domains)) {
        $server = Get-DomainQueryServer -Context $Context -Domain $domainName
        $attempts = Get-DomainQueryServerAttemptText -Context $Context -Domain $domainName
        if ($Context.ContainsKey('AdwsUnavailable') -and $null -ne $Context.AdwsUnavailable -and $Context.AdwsUnavailable.ContainsKey($domainName)) {
            Add-PreFlightResult -Context $Context -Check 'AD Web Services query server' -Result 'WARN' -Target $server -Detail ($domainName + ': no DC answered AD Web Services. ' + $attempts) -Impact 'ActiveDirectory module queries for this domain are expected to fail; LDAP and RPC fallbacks are used where available' -Source 'Get-ADDomainController -Discover -Service ADWS; TCP 9389; Get-ADRootDSE'
        }
        else {
            Add-PreFlightResult -Context $Context -Check 'AD Web Services query server' -Result 'PASS' -Target $server -Detail ($domainName + ': ' + $server) -Source 'Get-ADDomainController -Discover -Service ADWS; TCP 9389; Get-ADRootDSE'
        }
    }

    if (Get-OptionValue -Context $Context -Name 'SkipRemoteCim' -Default $false) {
        foreach ($dc in $dcs) { $dc.CimStatus = 'NotTested' }
        Add-PreFlightResult -Context $Context -Check 'Remote CIM to Domain Controllers' -Result 'WARN' -Detail 'Skipped (-SkipRemoteCim): OS, service, share, NIC, SYSVOL and time data come from AD and native tools only' -Source 'New-CimSession'
        return
    }

    $timeout = [int](Get-OptionValue -Context $Context -Name 'TimeoutSeconds' -Default 60)
    $okCount = 0
    $progressItems = @($dcs)
    $progressIndex = 0
    foreach ($dc in $progressItems) {
        $progressIndex++
        Write-CollectorItemProgress -Context $Context -Activity 'Checking DC reachability (CIM)' -Item $dc.HostName -Index $progressIndex -Total $progressItems.Count
        $session = New-DcCimSession -ComputerName $dc.HostName -TimeoutSeconds $timeout
        $Context.CimSessions[$dc.HostName] = $session
        $dc.CimStatus = $session.Status
        $dc.CimProtocol = $session.Protocol
        $dc.CimDetail = $session.Detail
        if ($session.Status -eq 'Success') {
            $okCount++
            if ($session.Protocol -eq 'Dcom') {
                Add-PreFlightResult -Context $Context -Check 'Remote CIM' -Result 'INFO' -Target $dc.HostName -Detail ('WSMan failed; connected over DCOM. ' + $session.Detail) -Source 'New-CimSession'
            }
        }
        else {
            Add-PreFlightResult -Context $Context -Check 'Remote CIM' -Result 'WARN' -Target $dc.HostName -Detail ('Remote CIM failed over WSMan and DCOM (' + $session.Status + '): ' + $session.Detail) -Impact 'OS details from AD only; services, shares, NICs, SYSVOL state and registry time fallback NotAvailable for this DC' -Source 'New-CimSession'
        }
    }
    $result = 'PASS'
    if ($okCount -lt $dcs.Count) { $result = 'WARN' }
    Add-PreFlightResult -Context $Context -Check 'Remote CIM to Domain Controllers' -Result $result -Detail ('Connected to ' + $okCount + ' of ' + $dcs.Count + ' DCs') -Source 'New-CimSession (WSMan, then DCOM)'
}

function Test-OutputLocation {
    <# .SYNOPSIS Creates the collection folder, starts the log and checks free disk space. #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] [hashtable]$Context)

    try {
        $folder = Initialize-CollectionOutputFolder -Context $Context
        Initialize-CollectorLog -Context $Context -Path (Join-Path -Path $folder -ChildPath 'collection.log')
        Add-PreFlightResult -Context $Context -Check 'Output directory writable' -Result 'PASS' -Detail $folder -Source 'New-Item'
    }
    catch {
        Add-PreFlightResult -Context $Context -Check 'Output directory writable' -Result 'FAIL' -Detail ('Cannot create or write ' + $Context.OutputRoot + ': ' + (Get-ErrorSummary -ErrorRecord $_)) -Source 'New-Item'
        return $false
    }

    $room = Get-OutputPathHeadroom -Folder $Context.OutputFolder
    if ($room.Sufficient) {
        Add-PreFlightResult -Context $Context -Check 'Output path length' -Result 'PASS' -Detail ('Collection folder path is ' + $room.FolderLength + ' characters') -Source 'Path length'
    }
    else {
        Add-PreFlightResult -Context $Context -Check 'Output path length' -Result 'WARN' -Detail ('Collection folder path is ' + $room.FolderLength + ' characters, so some raw evidence files would pass the Windows 260-character path limit and be skipped. Cancel and run again with a shorter -OutputPath, for example -OutputPath C:\ADC-Output') -Source 'Path length'
    }

    try {
        $qualifier = Split-Path -Path $Context.OutputFolder -Qualifier -ErrorAction Stop
        $disk = Get-CimInstance -ClassName Win32_LogicalDisk -Filter ("DeviceID='" + $qualifier + "'") -ErrorAction Stop | Select-Object -First 1
        Add-RawJsonEvidence -Context $Context -RelativePath 'PreFlight-Disk.json' -InputObject $disk -Source ('CIM Win32_LogicalDisk ' + $qualifier) -Module 'PreFlight'
        $freeMb = [Math]::Round(([double]$disk.FreeSpace) / 1MB)
        if ($freeMb -lt 500) {
            Add-PreFlightResult -Context $Context -Check 'Sufficient free disk space' -Result 'WARN' -Detail ([string]$freeMb + ' MB free on ' + $qualifier + '; at least 500 MB is recommended') -Source 'CIM Win32_LogicalDisk'
        }
        else {
            Add-PreFlightResult -Context $Context -Check 'Sufficient free disk space' -Result 'PASS' -Detail ([string]$freeMb + ' MB free on ' + $qualifier) -Source 'CIM Win32_LogicalDisk'
        }
    }
    catch {
        Add-PreFlightResult -Context $Context -Check 'Sufficient free disk space' -Result 'WARN' -Detail ('Could not read free space: ' + (Get-ErrorSummary -ErrorRecord $_)) -Source 'CIM Win32_LogicalDisk'
    }
    $true
}

# Cmdlets that ship only with Windows Server 2012 or later (and so are missing on a 2008 R2
# host), with what the collector does without them.
$script:Post2012Commands = @(
    @{ Name = 'Get-ADReplicationSite'; Impact = '08-Sites, 09-Subnets and 10-Site-Links are recorded as NotTested (no Get-ADReplicationSite / Subnet / SiteLink cmdlets); repadmin /istg and /bridgeheads raw output is still kept' }
    @{ Name = 'Get-ADReplicationPartnerMetadata'; Impact = '11-Replication uses repadmin, with replication neighbors read over RPC for the cross-check' }
    @{ Name = 'Get-ADReplicationAttributeMetadata'; Impact = '13-AD-Backup-Metadata uses repadmin /showbackup only' }
    @{ Name = 'Resolve-DnsName'; Impact = '23-DC-Locator-SRV-Checks is recorded as NotTested; host name lookups (DC addresses, FSMO holders, stale DC reachability) use the system resolver instead' }
)

function Test-LegacyCompatibility {
    <#
    .SYNOPSIS
        Windows Server 2008 R2 compatibility: reports a 2008 R2 (or earlier) collector host
        and the cmdlets it lacks, and each in-scope 2008 R2 (or earlier) Domain Controller
        with the checks that change for it. Never fails pre-flight.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] [hashtable]$Context)

    $missing = @()
    foreach ($command in $script:Post2012Commands) {
        if (-not (Test-CollectorCommand -Context $Context -Name $command.Name)) {
            $missing += $command.Name
            Add-PreFlightResult -Context $Context -Check 'Windows Server 2012 cmdlets available' -Result 'WARN' -Detail ($command.Name + ' is not available on this host') -Impact $command.Impact -Source 'Get-Command'
        }
    }
    if ($Context.Capabilities.LegacyHost) {
        $detail = [string]$Context.Metadata.OSCaption + ' (' + [string]$Context.Metadata.OSVersion + '): checks that need Windows Server 2012 cmdlets are skipped and recorded as NotTested; native tool output (repadmin, dcdiag, nltest, w32tm, dnscmd) is collected as usual'
        if ($missing.Count -gt 0) { $detail = $detail + '. Missing: ' + ($missing -join ', ') }
        Add-PreFlightResult -Context $Context -Check 'Windows Server 2008 R2 collector host' -Result 'WARN' -Detail $detail -Impact 'Run from a Windows Server 2012 R2 or later member server for full coverage' -Source 'CIM Win32_OperatingSystem; Get-Command'
    }

    $legacyDcs = @(Get-InScopeDomainControllers -Context $Context | Where-Object { Test-LegacyWindowsVersion -Version ([string]$_.OperatingSystemVersion) })
    foreach ($dc in $legacyDcs) {
        Add-PreFlightResult -Context $Context -Check 'Windows Server 2008 R2 Domain Controller' -Result 'WARN' -Target $dc.HostName -Detail ([string]$dc.OperatingSystem + ' (' + [string]$dc.OperatingSystemVersion + ')') -Impact 'DNS is read through root\MicrosoftDNS and dnscmd (the DnsServer module does not support 2008 R2), so root hints, DNSSEC and zone replication scope are NotAvailable; stale DNS records are read from a newer DNS server, or NotTested; an LDAPS handshake failure is NotAssessed (2008 R2 offers only TLS 1.0 by default) instead of a missing-certificate warning' -Source 'Get-ADDomainController (operatingSystemVersion)'
    }
    if ($legacyDcs.Count -eq 0 -and -not $Context.Capabilities.LegacyHost -and $missing.Count -eq 0) {
        Add-PreFlightResult -Context $Context -Check 'Windows Server 2008 R2 compatibility' -Result 'PASS' -Detail 'No Windows Server 2008 R2 host or Domain Controller in scope' -Source 'CIM Win32_OperatingSystem; Get-ADDomainController; Get-Command'
    }
}

function Invoke-PreFlight {
    <#
    .SYNOPSIS
        Runs all pre-flight checks. Returns an object with Passed (no FAIL), FailCount and
        WarnCount. The output folder is always created so pre-flight results are kept,
        unless the output location itself fails.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] [hashtable]$Context)

    Write-CollectorStatus -Context $Context -Kind Detail -Message 'Checking the execution environment (PowerShell, elevation, language mode)...'
    $ok = Test-ExecutionEnvironment -Context $Context
    if ($ok) {
        Write-CollectorStatus -Context $Context -Kind Detail -Message 'Loading the ActiveDirectory and DnsServer modules and checking native tools...'
        $ok = (Test-RequiredComponents -Context $Context) -and $ok
    }
    if ($ok) {
        Write-CollectorStatus -Context $Context -Kind Detail -Message 'Connecting to Active Directory and discovering domains and DCs...'
        $ok = (Test-AdConnectivity -Context $Context) -and $ok
    }
    if ($ok) {
        Write-CollectorStatus -Context $Context -Kind Detail -Message 'Checking for Windows Server 2008 R2 hosts and Domain Controllers...'
        Test-LegacyCompatibility -Context $Context
    }
    if ($ok) {
        Write-CollectorStatus -Context $Context -Kind Detail -Message 'Checking that each DC can be reached...'
        Test-DcReachability -Context $Context
    }
    Write-CollectorStatus -Context $Context -Kind Detail -Message 'Checking the output folder...'
    $outputOk = Test-OutputLocation -Context $Context
    $ok = $ok -and $outputOk

    $results = @($Context.Data.PreFlight)
    [pscustomobject]@{
        Passed    = $ok -and (@($results | Where-Object { $_.Result -eq 'FAIL' }).Count -eq 0)
        FailCount = @($results | Where-Object { $_.Result -eq 'FAIL' }).Count
        WarnCount = @($results | Where-Object { $_.Result -eq 'WARN' }).Count
        Results   = $results
    }
}

Export-ModuleMember -Function Add-PreFlightResult, Get-HostTypeName, Test-ElevatedFromWhoami, Test-ExecutionEnvironment,
Test-RequiredComponents, Test-AdConnectivity, Test-LegacyCompatibility, Test-DcReachability, Test-OutputLocation, Invoke-PreFlight
