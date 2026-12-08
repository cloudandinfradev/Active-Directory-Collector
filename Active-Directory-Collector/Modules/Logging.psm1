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

Export-ModuleMember -Function Write-CollectorLog, Initialize-CollectorLog
