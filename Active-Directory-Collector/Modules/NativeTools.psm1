#Requires -Version 5.1
<#
    NativeTools.psm1 - the single, allow-listed wrapper for native executables
    (plan section 3).

    Every native command line is checked against Config\SafetyAllowList.psd1 before it runs:
      1. The tool must be listed.
      2. No argument may contain whitespace, quotes or shell metacharacters.
      3. No argument may equal (or start with, followed by ':') a prohibited switch.
      4. The joined argument line must match one of the tool's Allowed patterns.
    Anything else is refused with an exception and is never started.
#>

Import-Module (Join-Path -Path $PSScriptRoot -ChildPath 'Core.psm1')

$script:AllowListPath = Join-Path -Path (Split-Path -Path $PSScriptRoot -Parent) -ChildPath 'Config\SafetyAllowList.psd1'
$script:AllowListCache = $null

function Get-SafetyAllowList {
    <#
    .SYNOPSIS
        Loads Config\SafetyAllowList.psd1 (data only, no code).
    #>
    [CmdletBinding()]
    param([string]$Path = $script:AllowListPath)
    if ($null -ne $script:AllowListCache -and $Path -eq $script:AllowListPath) { return $script:AllowListCache }
    $data = Import-PowerShellDataFile -Path $Path
    if ($Path -eq $script:AllowListPath) { $script:AllowListCache = $data }
    $data
}

function Test-NativeCommandAllowed {
    <#
    .SYNOPSIS
        Checks a native tool command line against the allow-list. Returns an object with
        Allowed (bool), Reason and CommandLine. Never runs anything.
    .EXAMPLE
        Test-NativeCommandAllowed -Tool repadmin -Arguments '/showrepl', '*', '/csv'
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [string]$Tool,
        [AllowEmptyCollection()] [string[]]$Arguments = @(),
        [hashtable]$AllowList
    )

    if ($null -eq $AllowList) { $AllowList = Get-SafetyAllowList }
    $toolKey = $Tool.ToLowerInvariant() -replace '\.exe$', ''
    $argumentLine = (@($Arguments) -join ' ')
    $commandLine = ($toolKey + ' ' + $argumentLine).Trim()

    $result = [pscustomobject]@{ Tool = $toolKey; CommandLine = $commandLine; Allowed = $false; Reason = '' }

    if (-not $AllowList.NativeTools.ContainsKey($toolKey)) {
        $result.Reason = 'Tool is not in the allow-list: ' + $toolKey
        return $result
    }
    $rules = $AllowList.NativeTools[$toolKey]

    foreach ($argument in @($Arguments)) {
        if ($null -eq $argument -or $argument -eq '') {
            $result.Reason = 'Empty arguments are not allowed'
            return $result
        }
        if ($argument -match $AllowList.ForbiddenArgumentCharacters) {
            $result.Reason = 'Argument contains a forbidden character: ' + $argument
            return $result
        }
        $lower = $argument.ToLowerInvariant()
        foreach ($prohibited in @($rules.Prohibited)) {
            $p = ([string]$prohibited).ToLowerInvariant()
            if ($lower -eq $p -or $lower.StartsWith($p + ':')) {
                $result.Reason = 'Prohibited switch for ' + $toolKey + ': ' + $argument
                return $result
            }
        }
    }

    foreach ($pattern in @($rules.Allowed)) {
        $regex = ([string]$pattern).Replace('{NAME}', $AllowList.NamePattern)
        if ($argumentLine -match ('(?i)' + $regex)) {
            $result.Allowed = $true
            $result.Reason = 'Matched allow-list pattern'
            return $result
        }
    }
    $result.Reason = 'Command line does not match any allow-list pattern for ' + $toolKey
    $result
}

function Resolve-NativeToolPath {
    <#
    .SYNOPSIS
        Finds a native tool. In 32-bit PowerShell on 64-bit Windows, File System
        Redirection hides System32 tools, so %SystemRoot%\Sysnative is checked first.
        Returns $null when the tool is not present.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] [string]$Executable)

    $candidates = @()
    $systemRoot = $env:SystemRoot
    if ($systemRoot) {
        $is64BitOs = $false
        $is64BitProcess = $true
        try {
            $is64BitOs = [Environment]::Is64BitOperatingSystem
            $is64BitProcess = [Environment]::Is64BitProcess
        }
        catch { }
        if ($is64BitOs -and -not $is64BitProcess) { $candidates += (Join-Path -Path $systemRoot -ChildPath ('Sysnative\' + $Executable)) }
        $candidates += (Join-Path -Path $systemRoot -ChildPath ('System32\' + $Executable))
    }
    foreach ($candidate in $candidates) {
        if (Test-Path -LiteralPath $candidate -PathType Leaf) { return $candidate }
    }
    $command = Get-Command -Name $Executable -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -ne $command) { return $command.Source }
    $null
}

function Get-NativeToolInfo {
    <#
    .SYNOPSIS
        Returns presence, path and file version of an allow-listed native tool.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] [string]$Tool)
    $allowList = Get-SafetyAllowList
    $toolKey = $Tool.ToLowerInvariant()
    if (-not $allowList.NativeTools.ContainsKey($toolKey)) { throw ('Tool is not in the allow-list: ' + $Tool) }
    $path = Resolve-NativeToolPath -Executable $allowList.NativeTools[$toolKey].Executable
    $version = ''
    if ($path) {
        try { $version = [string](Get-Item -LiteralPath $path -ErrorAction Stop).VersionInfo.FileVersion } catch { $version = '' }
    }
    [pscustomobject]@{ Tool = $toolKey; Present = [bool]$path; Path = $path; Version = $version }
}

function Invoke-NativeProcess {
    <#
    .SYNOPSIS
        Starts an already-validated native process and captures stdout and stderr
        separately. Internal: only Invoke-ReadOnlyNativeTool calls this.
        In FullLanguage a timeout is enforced; in ConstrainedLanguage the call operator
        is used without a timeout.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [string]$FilePath,
        [AllowEmptyCollection()] [string[]]$Arguments = @(),
        [int]$TimeoutSeconds = 300
    )

    if (Test-FullLanguageMode) {
        $startInfo = New-Object -TypeName System.Diagnostics.ProcessStartInfo
        $startInfo.FileName = $FilePath
        $startInfo.Arguments = (@($Arguments) -join ' ')
        $startInfo.UseShellExecute = $false
        $startInfo.RedirectStandardOutput = $true
        $startInfo.RedirectStandardError = $true
        $startInfo.CreateNoWindow = $true
        try {
            $oem = [System.Text.Encoding]::GetEncoding([System.Globalization.CultureInfo]::CurrentCulture.TextInfo.OEMCodePage)
            $startInfo.StandardOutputEncoding = $oem
            $startInfo.StandardErrorEncoding = $oem
        }
        catch { }

        $process = New-Object -TypeName System.Diagnostics.Process
        $process.StartInfo = $startInfo
        [void]$process.Start()
        $stdoutTask = $process.StandardOutput.ReadToEndAsync()
        $stderrTask = $process.StandardError.ReadToEndAsync()
        $timedOut = $false
        # Wait in one-second steps so a heartbeat (tool, arguments, elapsed time) shows
        # while long tools such as dcdiag or repadmin run.
        $toolName = Split-Path -Path $FilePath -Leaf
        $argumentText = (@($Arguments) -join ' ')
        if ($argumentText.Length -gt 80) { $argumentText = $argumentText.Substring(0, 77) + '...' }
        $waitStarted = Get-Date
        while (-not $process.WaitForExit(1000)) {
            $elapsed = [int]((Get-Date) - $waitStarted).TotalSeconds
            if ($elapsed -ge $TimeoutSeconds) {
                $timedOut = $true
                # Only the collector's own child process is ever ended here.
                try { $process.Kill() } catch { }
                break
            }
            Write-CollectorToolProgress -Tool $toolName -Target $argumentText -ElapsedSeconds $elapsed -TimeoutSeconds $TimeoutSeconds
        }
        Write-CollectorToolProgress -Tool $toolName -Completed
        $process.WaitForExit()
        $stdout = [string]$stdoutTask.Result
        $stderr = [string]$stderrTask.Result
        $exitCode = $process.ExitCode
        $process.Dispose()
        return [pscustomobject]@{
            ExitCode = $exitCode
            StdOut   = @($stdout -split "`r?`n")
            StdErr   = @($stderr -split "`r?`n" | Where-Object { $_ -ne '' })
            TimedOut = $timedOut
        }
    }

    $previousPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = @(& $FilePath @Arguments 2>&1)
        $code = $LASTEXITCODE
    }
    finally { $ErrorActionPreference = $previousPreference }
    $out = @($output | Where-Object { $_ -isnot [System.Management.Automation.ErrorRecord] } | ForEach-Object { [string]$_ })
    $err = @($output | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] } | ForEach-Object { [string]$_ })
    [pscustomobject]@{ ExitCode = $code; StdOut = $out; StdErr = $err; TimedOut = $false }
}

function Invoke-ReadOnlyNativeTool {
    <#
    .SYNOPSIS
        Runs an allow-listed, read-only native tool command line (plan section 3).
    .DESCRIPTION
        The command line is validated with Test-NativeCommandAllowed. A refused command
        throws and is never started. A tool that is not present returns Available = $false
        so the caller can record NotAvailable. Native tools do not throw, so the exit code
        and stderr are returned for the caller to check.
    .EXAMPLE
        Invoke-ReadOnlyNativeTool -Tool repadmin -Arguments '/replsummary'
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [string]$Tool,
        [AllowEmptyCollection()] [string[]]$Arguments = @(),
        [int]$TimeoutSeconds = 300,
        [hashtable]$Context
    )

    $allowList = Get-SafetyAllowList
    $check = Test-NativeCommandAllowed -Tool $Tool -Arguments $Arguments -AllowList $allowList
    if (-not $check.Allowed) {
        if ($null -ne $Context) {
            Write-CollectorLog -Context $Context -Level ERROR -Module 'NativeTools' -Message ('Refused native command "' + $check.CommandLine + '": ' + $check.Reason)
        }
        throw ('Native command refused by the safety allow-list: "' + $check.CommandLine + '". ' + $check.Reason)
    }

    $result = [pscustomobject]@{
        Tool            = $check.Tool
        Arguments       = @($Arguments)
        CommandLine     = $check.CommandLine
        Available       = $false
        Path            = $null
        ExitCode        = $null
        StdOut          = @()
        StdErr          = @()
        TimedOut        = $false
        Succeeded       = $false
        DurationSeconds = 0
        Error           = ''
    }

    $path = Resolve-NativeToolPath -Executable $allowList.NativeTools[$check.Tool].Executable
    if (-not $path) {
        $result.Error = $allowList.NativeTools[$check.Tool].Executable + ' is not present on this host'
        return $result
    }
    $result.Available = $true
    $result.Path = $path

    if ($null -ne $Context) { Write-CollectorLog -Context $Context -Level DEBUG -Module 'NativeTools' -Message ('Running: ' + $check.CommandLine) }
    $started = Get-Date
    try {
        $process = Invoke-NativeProcess -FilePath $path -Arguments $Arguments -TimeoutSeconds $TimeoutSeconds
        $result.ExitCode = $process.ExitCode
        $result.StdOut = @($process.StdOut)
        $result.StdErr = @($process.StdErr)
        $result.TimedOut = [bool]$process.TimedOut
        $result.Succeeded = ((-not $result.TimedOut) -and $result.ExitCode -eq 0)
        if ($result.TimedOut) { $result.Error = 'Timed out after ' + $TimeoutSeconds + ' seconds' }
        elseif ($result.ExitCode -ne 0) { $result.Error = 'Exit code ' + $result.ExitCode + '. ' + ((@($result.StdErr) -join ' ').Trim()) }
    }
    catch {
        $result.Error = Get-ErrorSummary -ErrorRecord $_
    }
    $result.DurationSeconds = [Math]::Round(((Get-Date) - $started).TotalSeconds, 1)
    $result
}

function Get-NativeEvidenceLines {
    <#
    .SYNOPSIS
        Returns stdout lines of a native result followed by stderr lines (marked), for raw
        evidence files.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] $Result)
    $lines = @($Result.StdOut)
    if (@($Result.StdErr).Count -gt 0) {
        $lines += ''
        $lines += '----- stderr -----'
        $lines += @($Result.StdErr)
    }
    if (-not $Result.Available) { $lines = @('NotAvailable: ' + $Result.Error) }
    elseif ($Result.TimedOut) { $lines += ('----- ' + $Result.Error + ' -----') }
    $lines
}

Export-ModuleMember -Function Get-SafetyAllowList, Test-NativeCommandAllowed, Resolve-NativeToolPath, Get-NativeToolInfo,
Invoke-NativeProcess, Invoke-ReadOnlyNativeTool, Get-NativeEvidenceLines
