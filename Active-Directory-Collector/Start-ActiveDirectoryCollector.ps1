#Requires -Version 5.1
<#
.SYNOPSIS
    Active Directory Collector: read-only AD and DNS evidence collection.

.DESCRIPTION
    Runs pre-flight validation, shows a PASS / WARN / FAIL summary, asks for confirmation
    and then collects forest, domain, Domain Controller, FSMO, trust, site, replication,
    DCDiag, backup, SYSVOL, time and DNS evidence, and reports stale DC metadata and
    orphaned DCs (report only: cleanup steps are suggested, never run). Each area is exported to its own
    numbered CSV file; raw native-tool output is kept under Raw-Evidence; a manifest with
    SHA-256 hashes and a collection log are written; the folder is then compressed.

    The collector is read-only. It makes no change to Active Directory, DNS or any
    server, never installs, enables or downloads anything, and writes only to its own
    output folder. Every native tool command line passes through an allow-list.

    Run it elevated, as a Domain Admin (or equivalent delegated read-only account), on a
    writable Domain Controller for full coverage. A member server with the RSAT features
    already installed is also supported.

.PARAMETER OutputPath
    Output root. Default: the Output folder next to this script.

.PARAMETER Domain
    Limit collection to the named domains of the forest.

.PARAMETER ValidateOnly
    Run pre-flight checks only.

.PARAMETER NonInteractive
    Do not prompt. All pre-flight and safety checks still run. A pre-flight FAIL returns
    exit code 2.

.PARAMETER SkipDcdiag
    Do not run dcdiag (recorded as NotTested).

.PARAMETER SkipRemoteCim
    Do not open remote CIM sessions to DCs (recorded as NotTested; OS details come from AD).

.PARAMETER IncludeDcdiagDns
    Add the slow dcdiag DNS test (/test:DNS /DnsBasic).

.PARAMETER ThrottleLimit
    Parallelism for TCP port probes.

.PARAMETER TimeoutSeconds
    Timeout for remote CIM operations, LDAP searches and most native tools.

.PARAMETER Quiet
    Hides the console progress lines and progress bars. The log and evidence files are unchanged.

.EXAMPLE
    .\Start-ActiveDirectoryCollector.ps1

.EXAMPLE
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Start-ActiveDirectoryCollector.ps1 -NonInteractive

.EXAMPLE
    .\Start-ActiveDirectoryCollector.ps1 -ValidateOnly

.NOTES
    Exit codes: 0 completed with no warnings; 1 completed with warnings or partial data;
    2 pre-flight FAIL; 3 cancelled by operator; 4 unexpected error.
#>
[CmdletBinding()]
param(
    [ValidateNotNullOrEmpty()] [string]$OutputPath = (Join-Path -Path $PSScriptRoot -ChildPath 'Output'),
    [string[]]$Domain = @(),
    [switch]$ValidateOnly,
    [switch]$NonInteractive,
    [switch]$SkipDcdiag,
    [switch]$SkipRemoteCim,
    [switch]$IncludeDcdiagDns,
    [ValidateRange(1, 64)] [int]$ThrottleLimit = 8,
    [ValidateRange(5, 3600)] [int]$TimeoutSeconds = 60,
    [switch]$Quiet
)

# Show something straight away: loading the modules and the pre-flight checks can take a
# little while before the first result appears.
if (-not $Quiet) {
    Write-Host ''
    Write-Host 'Active Directory Collector (read-only)' -ForegroundColor Cyan
    Write-Host ('[' + (Get-Date).ToString('HH:mm:ss') + '] Starting: loading collector modules...') -ForegroundColor Cyan
}

# region ModuleImport (Build\Build-SingleScript.ps1 replaces this region with the bundled modules)
$modulePath = Join-Path -Path $PSScriptRoot -ChildPath 'Modules'
foreach ($moduleName in @('Logging', 'Core', 'NativeTools', 'Export', 'DomainControllers', 'PreFlight', 'ForestDomain', 'FSMO', 'Trusts',
        'SitesSubnets', 'Replication', 'Diagnostics', 'Backup', 'SysvolTime', 'DNS', 'StaleMetadata')) {
    Import-Module -Name (Join-Path -Path $modulePath -ChildPath ($moduleName + '.psm1')) -DisableNameChecking -ErrorAction Stop -Verbose:$false
}
# endregion ModuleImport

function Write-PreFlightSummary {
    <# .SYNOPSIS Shows the concise PASS / WARN / FAIL summary (plan section 6). #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] [hashtable]$Context)
    Write-Host ''
    Write-Host 'Active Directory Collector'
    Write-Host '====================================='
    Write-Host ('Version: ' + $Context.CollectorVersion)
    Write-Host ''
    foreach ($result in @($Context.Data.PreFlight)) {
        $color = 'Green'
        if ($result.Result -eq 'WARN') { $color = 'Yellow' }
        if ($result.Result -eq 'FAIL') { $color = 'Red' }
        if ($result.Result -eq 'INFO') { $color = 'Gray' }
        $label = $result.Result
        if ($label -eq 'WARN') { $label = 'WARN' }
        $text = '[' + $label + '] ' + $result.Check
        if ($result.Detail) { $text = $text + ' (' + $result.Detail + ')' }
        if ($result.SourceServer) { $text = $text + ' [' + $result.SourceServer + ']' }
        Write-Host $text -ForegroundColor $color
    }
    Write-Host ''
    Write-Host ('Current user:   ' + $Context.Environment.Identity)
    Write-Host ('Current domain: ' + $Context.Environment.CurrentDomain)
    Write-Host ('Current forest: ' + $Context.Environment.Forest)
    if ($Context.OutputFolder) { Write-Host ('Output folder:  ' + $Context.OutputFolder) }
    Write-Host ''
    Write-Host 'This utility performs read-only information gathering.'
    Write-Host 'No changes will be made to Active Directory, DNS or any server.'
    Write-Host 'Nothing will be downloaded or installed.'
    Write-Host ''
}

function Invoke-CollectionSections {
    <# .SYNOPSIS Runs every collection area in order, each inside its own error boundary, showing progress. #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] [hashtable]$Context)
    $sections = @(
        @{ Section = 'Forests'; Module = 'ForestDomain'; Name = 'Forest'; Script = { Get-ForestInventory -Context $Context } }
        @{ Section = 'Domains'; Module = 'ForestDomain'; Name = 'Domains and password policy'; Script = { Get-DomainInventory -Context $Context } }
        @{ Section = 'Suffixes'; Module = 'ForestDomain'; Name = 'UPN and SPN suffixes'; Script = { Get-SuffixInventory -Context $Context } }
        @{ Section = 'RecycleBin'; Module = 'ForestDomain'; Name = 'Recycle Bin and optional features'; Script = { Get-RecycleBinState -Context $Context } }
        @{ Section = 'Tombstone'; Module = 'ForestDomain'; Name = 'Tombstone lifetime'; Script = { Get-TombstoneConfiguration -Context $Context } }
        @{ Section = 'DomainControllers'; Module = 'DomainControllers'; Name = 'Domain Controllers (OS, services, shares)'; Script = { Get-DomainControllerInventory -Context $Context } }
        @{ Section = 'FSMORoles'; Module = 'FSMO'; Name = 'FSMO role holders'; Script = { Get-FsmoRoleHolders -Context $Context } }
        @{ Section = 'Trusts'; Module = 'Trusts'; Name = 'Trusts and secure channels'; Script = { Get-TrustInventory -Context $Context } }
        @{ Section = 'Sites'; Module = 'SitesSubnets'; Name = 'Sites'; Script = { Get-SiteInventory -Context $Context } }
        @{ Section = 'Subnets'; Module = 'SitesSubnets'; Name = 'Subnets'; Script = { Get-SubnetInventory -Context $Context } }
        @{ Section = 'SiteLinks'; Module = 'SitesSubnets'; Name = 'Site links'; Script = { Get-SiteLinkInventory -Context $Context } }
        @{ Section = 'Sysvol'; Module = 'SysvolTime'; Name = 'SYSVOL replication (FRS or DFSR)'; Script = { Get-SysvolReplicationState -Context $Context } }
        @{ Section = 'Replication'; Module = 'Replication'; Name = 'AD replication (repadmin)'; Script = { Get-ReplicationInventory -Context $Context } }
        @{ Section = 'DCDiag'; Module = 'Diagnostics'; Name = 'dcdiag (the longest step: a few minutes per DC)'; Script = { Get-DcdiagSummary -Context $Context } }
        @{ Section = 'BackupMetadata'; Module = 'Backup'; Name = 'Backup metadata'; Script = { Get-BackupMetadata -Context $Context } }
        @{ Section = 'TimeConfig'; Module = 'SysvolTime'; Name = 'Time configuration'; Script = { Get-TimeConfiguration -Context $Context } }
        @{ Section = 'DCDnsClient'; Module = 'DNS'; Name = 'DC DNS client settings'; Script = { Get-DcDnsClientSettings -Context $Context } }
        @{ Section = 'DNSServers'; Module = 'DNS'; Name = 'DNS servers'; Script = { Get-DnsServerInventory -Context $Context } }
        @{ Section = 'DNSForwarders'; Module = 'DNS'; Name = 'DNS forwarders'; Script = { Get-DnsForwarderInventory -Context $Context } }
        @{ Section = 'DNSZones'; Module = 'DNS'; Name = 'DNS zones'; Script = { Get-DnsZoneInventory -Context $Context } }
        @{ Section = 'ConditionalFwds'; Module = 'DNS'; Name = 'Conditional forwarders'; Script = { Get-ConditionalForwarderInventory -Context $Context } }
        @{ Section = 'DCLocatorChecks'; Module = 'DNS'; Name = 'DC locator SRV records'; Script = { Get-DcLocatorChecks -Context $Context } }
        @{ Section = 'PortChecks'; Module = 'DomainControllers'; Name = 'DC ports and LDAPS certificates'; Script = { Test-DomainControllerPorts -Context $Context } }
        @{ Section = 'StaleMetadata'; Module = 'StaleMetadata'; Name = 'Stale DC metadata and orphaned DCs (report only)'; Script = { Get-StaleDcMetadata -Context $Context } }
    )
    $index = 0
    foreach ($s in $sections) {
        $index++
        Invoke-CollectorSection -Context $Context -Section $s.Section -Module $s.Module -ScriptBlock $s.Script -DisplayName $s.Name -Index $index -Total $sections.Count
    }
    Complete-CollectorProgress -All
}

function Get-CompletionExitCode {
    <# .SYNOPSIS 0 when there were no warnings, issues or partial areas; otherwise 1. #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] [hashtable]$Context)
    $summary = Get-CollectionSummary -Context $Context
    if ($summary.WarningCount -gt 0 -or $summary.ErrorCount -gt 0 -or @($summary.PartialSections).Count -gt 0) { return 1 }
    0
}

$exitCode = 4
$context = $null
try {
    $resolvedOutput = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)
    $options = @{
        Domain           = @($Domain)
        ValidateOnly     = [bool]$ValidateOnly
        NonInteractive   = [bool]$NonInteractive
        SkipDcdiag       = [bool]$SkipDcdiag
        SkipRemoteCim    = [bool]$SkipRemoteCim
        IncludeDcdiagDns = [bool]$IncludeDcdiagDns
        ThrottleLimit    = $ThrottleLimit
        TimeoutSeconds   = $TimeoutSeconds
        Quiet            = [bool]$Quiet
    }
    $context = New-CollectorContext -OutputRoot $resolvedOutput -Options $options
    Write-CollectorLog -Context $context -Level INFO -Module 'Collector' -Message ('Collector version ' + $context.CollectorVersion + ' started (collection ' + $context.CollectionId + ')')

    Write-CollectorStatus -Context $context -Message 'Running pre-flight checks (modules, AD connectivity, DC reachability). This can take a minute...'
    $preflight = Invoke-PreFlight -Context $context
    Complete-CollectorProgress -All
    Write-PreFlightSummary -Context $context

    if (-not $preflight.Passed) {
        Write-Host ('Pre-flight validation failed (' + $preflight.FailCount + ' FAIL). No discovery was performed. See the FAIL lines above.') -ForegroundColor Red
        $exitCode = 2
        if ($context.OutputFolder) { $null = Export-CollectionEvidence -Context $context -ExitCode $exitCode -PreFlightOnly }
        Close-DcCimSessions -Context $context
        exit $exitCode
    }

    if ($ValidateOnly) {
        $exitCode = 0
        if ($preflight.WarnCount -gt 0) { $exitCode = 1 }
        $null = Export-CollectionEvidence -Context $context -ExitCode $exitCode -PreFlightOnly
        Write-Host ('Validation only: pre-flight results written to ' + $context.OutputFolder)
        Close-DcCimSessions -Context $context
        exit $exitCode
    }

    if (-not $NonInteractive) {
        $answer = Read-Host -Prompt 'Begin collection? [Y/N]'
        if ($answer -notmatch '^(y|yes)$') {
            Write-CollectorLog -Context $context -Level INFO -Module 'Collector' -Message 'Collection cancelled by the operator'
            $exitCode = 3
            $null = Export-CollectionEvidence -Context $context -ExitCode $exitCode -PreFlightOnly
            Close-DcCimSessions -Context $context
            Write-Host 'Collection cancelled. Pre-flight results were kept.'
            exit $exitCode
        }
    }

    Write-CollectorLog -Context $context -Level INFO -Module 'Collector' -Message 'Collection confirmed; starting discovery'
    $collectionStarted = Get-Date
    Write-CollectorStatus -Context $context -Message ('Collecting ' + @($context.Environment.DomainControllers).Count + ' DC(s). Progress is shown below; the dcdiag step is the slowest.')
    Invoke-CollectionSections -Context $context
    Write-CollectorStatus -Context $context -Message ('Collection finished in ' + [Math]::Round(((Get-Date) - $collectionStarted).TotalMinutes, 1) + ' minute(s). Writing evidence files...')
    Close-DcCimSessions -Context $context

    $exitCode = Get-CompletionExitCode -Context $context
    $manifest = Export-CollectionEvidence -Context $context -ExitCode $exitCode
    Write-Host ''
    Write-Host ('Evidence written to: ' + $context.OutputFolder)
    Write-Host ('Manifest:            ' + $manifest)
    try {
        Write-CollectorStatus -Context $context -Message 'Compressing the evidence folder...'
        $archive = New-EvidenceArchive -Context $context
        Write-Host ('Archive:             ' + $archive.Path)
        Write-Host ('Archive SHA-256:     ' + $archive.SHA256)
    }
    catch {
        Write-Warning ('The evidence folder could not be compressed: ' + (Get-ErrorSummary -ErrorRecord $_))
        if ($exitCode -eq 0) { $exitCode = 1 }
    }
    Write-Host 'Handle the output as confidential: it describes AD topology, IP addressing and trusts.'
    if ($exitCode -eq 1) { Write-Host 'Completed with warnings or partial data. See 99-Collection-Issues.csv and collection.log.' -ForegroundColor Yellow }
    else { Write-Host 'Completed.' -ForegroundColor Green }
}
catch {
    $exitCode = 4
    Write-Host ('Unexpected error: ' + $_.Exception.Message) -ForegroundColor Red
    if ($null -ne $context) {
        try {
            Write-CollectorLog -Context $context -Level ERROR -Module 'Collector' -Message 'Unexpected error' -ErrorRecord $_
            if ($context.OutputFolder) {
                $null = Export-CollectionEvidence -Context $context -ExitCode $exitCode
                Write-Host ('Partial evidence and the log were written to ' + $context.OutputFolder)
            }
            Close-DcCimSessions -Context $context
        }
        catch { Write-Host ('The log could not be written: ' + $_.Exception.Message) -ForegroundColor Red }
    }
}
exit $exitCode
