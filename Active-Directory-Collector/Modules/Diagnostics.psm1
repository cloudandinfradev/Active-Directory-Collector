#Requires -Version 5.1
<#
    Diagnostics.psm1 - DCDiag (plan section 19).

    dcdiag /s:<DC> /test:<name> ... /v per DC, one raw file per DC. /fix,
    /FixMachineAccount and /RecreateMachineAccount are never used (they are refused by the
    allow-list). DCDiag text is localised: "passed test" / "failed test" lines are parsed
    only when the host UI culture is English; otherwise ParseStatus = NotParsed and the raw
    file is kept.
#>

Import-Module (Join-Path -Path $PSScriptRoot -ChildPath 'Core.psm1')
Import-Module (Join-Path -Path $PSScriptRoot -ChildPath 'NativeTools.psm1')

$script:BaseTests = @('Connectivity', 'Advertising', 'Services', 'NetLogons', 'Replications', 'ObjectsReplicated',
    'KnowsOfRoleHolders', 'RidManager', 'MachineAccount', 'VerifyReferences', 'SysVolCheck', 'KccEvent', 'SystemLog')

# Failed core tests are Critical; failed event-log and reference tests are Warnings.
$script:CriticalTests = @('Connectivity', 'Advertising', 'Services', 'NetLogons', 'Replications', 'KnowsOfRoleHolders',
    'FsmoCheck', 'RidManager', 'MachineAccount', 'SysVolCheck')

function Get-DcdiagTestList {
    <#
    .SYNOPSIS
        Returns the tests for one DC. DFSREvent or FrsEvent is chosen from the SYSVOL
        replication mechanism (both when it is unknown or migrating). FsmoCheck is
        enterprise-wide and runs once, on the first DC.
    #>
    [CmdletBinding()]
    param(
        [string]$SysvolMechanism = 'Unknown',
        [switch]$IncludeFsmoCheck,
        [switch]$IncludeDns
    )
    $tests = @($script:BaseTests)
    switch ($SysvolMechanism) {
        'DFSR' { $tests += 'DFSREvent' }
        'FRS' { $tests += 'FrsEvent' }
        default { $tests += 'DFSREvent'; $tests += 'FrsEvent' }
    }
    if ($IncludeFsmoCheck) { $tests += 'FsmoCheck' }
    if ($IncludeDns) { $tests += 'DNS' }
    $tests
}

function ConvertFrom-DcdiagOutput {
    <#
    .SYNOPSIS
        Parses English dcdiag output lines such as
        "......................... DC01 passed test Connectivity". Returns Entity, Result
        (Passed, Failed or CouldNotQuery), Test and Reason. CouldNotQuery is a failed test
        whose own output says dcdiag could not read the data (for example an event log
        test that got "The RPC server is unavailable"), so the DC was not actually assessed.
    #>
    [CmdletBinding()]
    param([AllowEmptyCollection()] [string[]]$Lines)
    $block = @()
    foreach ($line in @($Lines)) {
        if ($line -match '^\s*Starting test:') { $block = @(); continue }
        if ($line -match '\.{3,}\s*(\S+)\s+(passed|failed)\s+test\s+(\S+)') {
            $entity = $Matches[1]
            $verb = $Matches[2]
            $testName = $Matches[3]
            $result = 'Passed'
            $reason = ''
            if ($verb -eq 'failed') {
                $result = 'Failed'
                $text = (@($block | ForEach-Object { ([string]$_).Trim() }) -join ' ')
                if ($text -match 'could\s+not\s+be\s+queried') {
                    $result = 'CouldNotQuery'
                    $reason = $text
                }
            }
            [pscustomobject]@{ Entity = $entity; Result = $result; Test = $testName; Reason = $reason }
            $block = @()
            continue
        }
        $block += $line
    }
}

function Get-DcdiagSummary {
    <# .SYNOPSIS Builds 12-DCDiag-Summary.csv and one raw dcdiag file per DC. #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] [hashtable]$Context)

    $dcs = @(Get-InScopeDomainControllers -Context $Context)
    if (Get-OptionValue -Context $Context -Name 'SkipDcdiag' -Default $false) {
        foreach ($dc in $dcs) {
            New-CollectorRecord -Context $Context -Source 'dcdiag' -CollectionStatus 'NotTested' -Domain $dc.Domain -SourceServer $dc.HostName -Data ([ordered]@{ DomainController = $dc.HostName; Test = '(all)'; Result = 'NotRun'; ParseStatus = 'NotParsed'; HealthStatus = 'NotAssessed' }) -Detail 'Skipped (-SkipDcdiag)'
        }
        return
    }

    $includeDns = [bool](Get-OptionValue -Context $Context -Name 'IncludeDcdiagDns' -Default $false)
    $timeout = [Math]::Max(600, 10 * [int](Get-OptionValue -Context $Context -Name 'TimeoutSeconds' -Default 60))
    $english = [bool]$Context.Capabilities.EnglishUI
    $first = $true

    $progressItems = @($dcs)
    $progressIndex = 0
    foreach ($dc in $progressItems) {
        $progressIndex++
        Write-CollectorItemProgress -Context $Context -Activity 'Running dcdiag' -Item $dc.HostName -Index $progressIndex -Total $progressItems.Count
        $mechanism = 'Unknown'
        if ($Context.Environment.SysvolMechanism.ContainsKey($dc.Domain)) { $mechanism = [string]$Context.Environment.SysvolMechanism[$dc.Domain] }
        $tests = Get-DcdiagTestList -SysvolMechanism $mechanism -IncludeFsmoCheck:$first -IncludeDns:$includeDns
        $first = $false

        $arguments = @('/s:' + $dc.HostName)
        foreach ($test in $tests) { $arguments += ('/test:' + $test) }
        if ($includeDns) { $arguments += '/DnsBasic' }
        $arguments += '/v'

        $rawFile = 'dcdiag\' + $dc.Name + '-dcdiag.txt'
        try { $r = Invoke-ReadOnlyNativeTool -Tool 'dcdiag' -Arguments $arguments -TimeoutSeconds $timeout -Context $Context }
        catch {
            New-CollectorRecord -Context $Context -Source 'dcdiag' -CollectionStatus 'Failed' -Domain $dc.Domain -SourceServer $dc.HostName -Data ([ordered]@{ DomainController = $dc.HostName; Test = '(all)'; Result = 'NotRun'; ParseStatus = 'NotParsed'; HealthStatus = 'NotAssessed' }) -Detail (Get-ErrorSummary -ErrorRecord $_)
            continue
        }
        if (-not $r.Available) {
            foreach ($d in $dcs) {
                New-CollectorRecord -Context $Context -Source 'dcdiag' -CollectionStatus 'NotAvailable' -Domain $d.Domain -SourceServer $d.HostName -Data ([ordered]@{ DomainController = $d.HostName; Test = '(all)'; Result = 'NotRun'; ParseStatus = 'NotParsed'; HealthStatus = 'NotAssessed' }) -Detail 'dcdiag.exe is not present on the execution host'
            }
            return
        }
        Add-RawEvidence -Context $Context -RelativePath $rawFile -Lines (Get-NativeEvidenceLines -Result $r) -Source ('dcdiag ' + ($arguments -join ' ')) -Module 'Diagnostics'

        if ($r.TimedOut) {
            New-CollectorRecord -Context $Context -Source 'dcdiag' -CollectionStatus 'Failed' -Domain $dc.Domain -SourceServer $dc.HostName -Data ([ordered]@{ DomainController = $dc.HostName; Test = '(all)'; Result = 'TimedOut'; ParseStatus = 'NotParsed'; RawFile = $rawFile; ExitCode = $r.ExitCode; HealthStatus = 'NotAssessed' }) -Detail $r.Error
            continue
        }
        if (-not $english) {
            New-CollectorRecord -Context $Context -Source 'dcdiag' -CollectionStatus 'Success' -Domain $dc.Domain -SourceServer $dc.HostName -Data ([ordered]@{ DomainController = $dc.HostName; Test = '(all)'; Result = 'SeeRawFile'; ParseStatus = 'NotParsed'; RawFile = $rawFile; ExitCode = $r.ExitCode; HealthStatus = 'NotAssessed' }) -Detail ('Host UI culture ' + $Context.Metadata.HostUICulture + ' is not English; dcdiag output kept as raw evidence only')
            continue
        }

        $parsed = @(ConvertFrom-DcdiagOutput -Lines $r.StdOut)
        foreach ($test in $tests) {
            $testLines = @($parsed | Where-Object { $_.Test -eq $test })
            if ($testLines.Count -eq 0) {
                New-CollectorRecord -Context $Context -Source 'dcdiag' -CollectionStatus 'Partial' -Domain $dc.Domain -SourceServer $dc.HostName -Data ([ordered]@{ DomainController = $dc.HostName; Test = $test; Result = 'NotReported'; ParseStatus = 'Parsed'; RawFile = $rawFile; ExitCode = $r.ExitCode; HealthStatus = 'NotAssessed' }) -Detail 'No passed/failed line for this test (it may not have run, for example when Connectivity failed or access was denied)'
                continue
            }
            foreach ($m in $testLines) {
                if ($m.Result -eq 'CouldNotQuery') {
                    $queryStatus = 'Failed'
                    if ($m.Reason -match 'Access is denied|error 0x5\b') { $queryStatus = 'AccessDenied' }
                    New-CollectorRecord -Context $Context -Source 'dcdiag' -CollectionStatus $queryStatus -Domain $dc.Domain -SourceServer $dc.HostName -Data ([ordered]@{ DomainController = $dc.HostName; Test = $test; Entity = $m.Entity; Result = 'CouldNotQuery'; ParseStatus = 'Parsed'; RawFile = $rawFile; ExitCode = $r.ExitCode; HealthStatus = 'NotAssessed' }) -Detail ('dcdiag could not read the data for this test (not a DC health failure): ' + $m.Reason)
                    continue
                }
                $health = 'Healthy'
                if ($m.Result -eq 'Failed') {
                    if ($script:CriticalTests -contains $test) { $health = 'Critical' } else { $health = 'Warning' }
                }
                New-CollectorRecord -Context $Context -Source 'dcdiag' -CollectionStatus 'Success' -Domain $dc.Domain -SourceServer $dc.HostName -Data ([ordered]@{ DomainController = $dc.HostName; Test = $test; Entity = $m.Entity; Result = $m.Result; ParseStatus = 'Parsed'; RawFile = $rawFile; ExitCode = $r.ExitCode; HealthStatus = $health })
            }
        }
    }
}

Export-ModuleMember -Function Get-DcdiagTestList, ConvertFrom-DcdiagOutput, Get-DcdiagSummary
