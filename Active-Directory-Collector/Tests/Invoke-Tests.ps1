#Requires -Version 5.1
<#
.SYNOPSIS
    Runs the Pester 5 test suite and writes NUnit XML results.
.DESCRIPTION
    Needs Pester 5 (Windows PowerShell 5.1 ships Pester 3.4, which cannot run these tests).
    This runner does not install anything. On a test machine, install Pester 5 first, for
    example in CI. The tests never contact a directory: every AD, DNS, CIM, event log, DNS
    lookup, TCP and native-tool call is a stub or a mock.
.PARAMETER ResultPath
    NUnit XML output path. Default: Tests\TestResults.xml.
.PARAMETER SampleOutputPath
    When set, the end-to-end test keeps its synthetic evidence package in this folder.
#>
[CmdletBinding()]
param(
    [string]$ResultPath = (Join-Path -Path $PSScriptRoot -ChildPath 'TestResults.xml'),
    [string]$SampleOutputPath
)

$pester = Get-Module -ListAvailable -Name Pester | Where-Object { $_.Version.Major -eq 5 } | Sort-Object -Property Version -Descending | Select-Object -First 1
if ($null -eq $pester) {
    Write-Error 'Pester 5 is required to run the tests.'
    exit 2
}
Import-Module -Name $pester.Path -Force

if ($SampleOutputPath) { $env:ADVC_SAMPLE_OUTPUT = $SampleOutputPath }

$configuration = New-PesterConfiguration
$configuration.Run.Path = $PSScriptRoot
$configuration.Run.Exit = $false
$configuration.Run.PassThru = $true
$configuration.Output.Verbosity = 'Detailed'
$configuration.TestResult.Enabled = $true
$configuration.TestResult.OutputFormat = 'NUnitXml'
$configuration.TestResult.OutputPath = $ResultPath

$result = Invoke-Pester -Configuration $configuration
Write-Host ('Passed: {0}  Failed: {1}  Skipped: {2}' -f $result.PassedCount, $result.FailedCount, $result.SkippedCount)
if ($result.FailedCount -gt 0 -or $result.Result -ne 'Passed') { exit 1 }
exit 0
