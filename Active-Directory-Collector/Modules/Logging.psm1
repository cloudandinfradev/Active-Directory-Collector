#Requires -Version 5.1
<#
    Logging.psm1 - collection log (plan section 36).

    The log is written only to the collection output folder (collection.log). Nothing is
    written to Windows event logs, because that would need an event source registration,
    which changes the host. Until the output folder exists, lines are buffered in memory
    and flushed by Initialize-CollectorLog.
#>

function Write-CollectorLog {
    <#
    .SYNOPSIS
        Writes one line to the collection log and to the verbose stream.
    .PARAMETER Context
        The collection context hashtable (New-CollectorContext).
    .PARAMETER Level
        INFO, PASS, WARN, FAIL, ERROR or DEBUG.
    .PARAMETER Message
        The message. Never pass credentials or secrets.
    .PARAMETER Module
        The collector module or area writing the line.
    .PARAMETER Target
        The DC, DNS server, domain or other target the line is about.
    .PARAMETER ErrorRecord
        Optional error. Its type, message and script stack trace go to the log only.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [hashtable]$Context,
        [Parameter(Mandatory = $true)] [ValidateSet('INFO', 'PASS', 'WARN', 'FAIL', 'ERROR', 'DEBUG')] [string]$Level,
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [string]$Message,
        [string]$Module = '',
        [string]$Target = '',
        [System.Management.Automation.ErrorRecord]$ErrorRecord
    )

    $timestamp = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    $prefix = ''
    if ($Module) { $prefix += '[' + $Module + '] ' }
    if ($Target) { $prefix += '[' + $Target + '] ' }
    $lines = @(('{0} {1,-5} {2}{3}' -f $timestamp, $Level, $prefix, $Message))

    if ($null -ne $ErrorRecord) {
        $exception = $ErrorRecord.Exception
        if ($null -ne $exception) {
            $lines += ('{0} {1,-5}     Exception: {2}: {3}' -f $timestamp, $Level, $exception.GetType().FullName, ($exception.Message -replace '\s+', ' '))
        }
        if ($ErrorRecord.ScriptStackTrace) {
            foreach ($stackLine in ($ErrorRecord.ScriptStackTrace -split "`r?`n")) {
                $lines += ('{0} {1,-5}     at {2}' -f $timestamp, $Level, $stackLine)
            }
        }
    }

    foreach ($line in $lines) {
        [void]$Context.LogLines.Add($line)
        if ($Context.LogPath) {
            Add-Content -LiteralPath $Context.LogPath -Value $line -Encoding UTF8
        }
        Write-Verbose -Message $line
    }
}

function Initialize-CollectorLog {
    <#
    .SYNOPSIS
        Starts writing the log file inside the collection output folder and flushes the
        lines buffered before the folder existed.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [hashtable]$Context,
        [Parameter(Mandatory = $true)] [string]$Path
    )

    $folder = [string]$Context.OutputFolder
    if (-not $folder) { throw 'The output folder has not been created.' }
    if (-not $Path.StartsWith($folder.TrimEnd('\', '/'), [System.StringComparison]::OrdinalIgnoreCase)) {
        throw ('Refusing to write the log outside the output folder: ' + $Path)
    }

    $initialLines = @($Context.LogLines)
    if ($initialLines.Count -eq 0) { $initialLines = @('') }
    Set-Content -LiteralPath $Path -Value $initialLines -Encoding UTF8 -ErrorAction Stop
    $Context.LogPath = $Path
}

# Progress ids: 1 = collection areas, 2 = items (DCs, DNS servers) inside an area,
# 3 = a running native tool (dcdiag, repadmin and so on).
$script:SectionProgressId = 1
$script:ItemProgressId = 2
$script:ToolProgressId = 3

function Test-CollectorConsoleQuiet {
    <# .SYNOPSIS True when console progress is switched off (Options.Quiet). #>
    [CmdletBinding()]
    param([hashtable]$Context)
    if ($null -eq $Context -or $null -eq $Context.Options) { return $false }
    [bool]$Context.Options['Quiet']
}

function Write-CollectorStatus {
    <#
    .SYNOPSIS
        Writes a timestamped progress line to the console so the operator can see the
        collector is working. Console only: the log has its own lines.
    #>
    [CmdletBinding()]
    param(
        [hashtable]$Context,
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [string]$Message,
        [ValidateSet('Step', 'Detail', 'Done', 'Warn')] [string]$Kind = 'Step'
    )
    if (Test-CollectorConsoleQuiet -Context $Context) { return }
    $stamp = (Get-Date).ToString('HH:mm:ss')
    switch ($Kind) {
        'Step' { Write-Host ('[' + $stamp + '] ' + $Message) -ForegroundColor Cyan }
        'Detail' { Write-Host ('[' + $stamp + ']     ' + $Message) -ForegroundColor Gray }
        'Done' { Write-Host ('[' + $stamp + ']     ' + $Message) -ForegroundColor DarkGray }
        'Warn' { Write-Host ('[' + $stamp + ']     ' + $Message) -ForegroundColor Yellow }
    }
}

function Write-CollectorSectionProgress {
    <# .SYNOPSIS Updates the overall progress bar for collection area Index of Total. #>
    [CmdletBinding()]
    param(
        [hashtable]$Context,
        [Parameter(Mandatory = $true)] [string]$Name,
        [Parameter(Mandatory = $true)] [int]$Index,
        [Parameter(Mandatory = $true)] [int]$Total
    )
    if (Test-CollectorConsoleQuiet -Context $Context) { return }
    $percent = [int][Math]::Min(100, [Math]::Max(0, (($Index - 1) * 100) / [Math]::Max(1, $Total)))
    Write-Progress -Id $script:SectionProgressId -Activity 'Active Directory Collector' -Status ('Area ' + $Index + ' of ' + $Total + ': ' + $Name) -PercentComplete $percent
}

function Write-CollectorItemProgress {
    <#
    .SYNOPSIS
        Shows which DC or server an area is working on (item Index of Total), as a
        progress bar and a console line.
    #>
    [CmdletBinding()]
    param(
        [hashtable]$Context,
        [Parameter(Mandatory = $true)] [string]$Activity,
        [AllowEmptyString()] [string]$Item = '',
        [int]$Index = 0,
        [int]$Total = 0
    )
    if (Test-CollectorConsoleQuiet -Context $Context) { return }
    $status = $Item
    if ($Total -gt 0) { $status = $Item + ' (' + $Index + ' of ' + $Total + ')' }
    $percent = 0
    if ($Total -gt 0) { $percent = [int][Math]::Min(100, [Math]::Max(0, (($Index - 1) * 100) / $Total)) }
    Write-Progress -Id $script:ItemProgressId -ParentId $script:SectionProgressId -Activity $Activity -Status $status -PercentComplete $percent
    Write-CollectorStatus -Context $Context -Kind Detail -Message ($Activity + ': ' + $status)
}

function Write-CollectorToolProgress {
    <# .SYNOPSIS Heartbeat while a native tool runs: the tool, its target and the elapsed time. #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [string]$Tool,
        [AllowEmptyString()] [string]$Target = '',
        [int]$ElapsedSeconds = 0,
        [int]$TimeoutSeconds = 0,
        [switch]$Completed
    )
    if ($Completed) { Write-Progress -Id $script:ToolProgressId -Activity ('Running ' + $Tool) -Completed; return }
    $status = ([string]$ElapsedSeconds + 's elapsed')
    if ($TimeoutSeconds -gt 0) { $status = $status + ' (time limit ' + $TimeoutSeconds + 's)' }
    if ($Target) { $status = $Target + ': ' + $status }
    Write-Progress -Id $script:ToolProgressId -ParentId $script:ItemProgressId -Activity ('Running ' + $Tool) -Status $status
}

function Complete-CollectorProgress {
    <# .SYNOPSIS Clears the item and tool bars, and the area bar with -All. #>
    [CmdletBinding()]
    param([switch]$All)
    Write-Progress -Id $script:ToolProgressId -Activity 'Running' -Completed
    Write-Progress -Id $script:ItemProgressId -Activity 'Working' -Completed
    if ($All) { Write-Progress -Id $script:SectionProgressId -Activity 'Active Directory Collector' -Completed }
}

Export-ModuleMember -Function Write-CollectorLog, Initialize-CollectorLog, Test-CollectorConsoleQuiet, Write-CollectorStatus,
Write-CollectorSectionProgress, Write-CollectorItemProgress, Write-CollectorToolProgress, Complete-CollectorProgress
