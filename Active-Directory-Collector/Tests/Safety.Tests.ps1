#Requires -Version 5.1
<#
    Safety tests (plan section 39.3): the static lint passes, the lint catches unsafe code,
    the native-tool wrapper refuses every prohibited command line without starting a
    process, and file writes outside the output folder are refused.
#>

BeforeAll {
    . (Join-Path -Path $PSScriptRoot -ChildPath 'Helpers\TestHelpers.ps1')
    Install-CommandStubs
    Import-CollectorModules
    Import-Module -Name (Join-Path -Path $PSScriptRoot -ChildPath 'Helpers\SafetyLint.psm1') -Force
    $allowList = Get-SafetyAllowList
}

AfterAll {
    Remove-CommandStubs
}

Describe 'Static safety lint' {
    It 'finds no unsafe command, method, text or type in the package' {
        $files = Get-PackageScriptFiles -PackageRoot (Get-TestPackageRoot)
        $files.Count | Should -BeGreaterThan 10
        $findings = Invoke-SafetyLint -Path $files -AllowList $allowList
        $report = (@($findings) | ForEach-Object { $_.File + ':' + $_.Line + ' ' + $_.Rule + ' ' + $_.Text }) -join [Environment]::NewLine
        $report | Should -BeNullOrEmpty
        @($findings).Count | Should -Be 0
    }

    It 'flags unsafe constructs in a synthetic script' {
        $bad = Join-Path -Path $TestDrive -ChildPath 'Bad.ps1'
        $lines = @(
            'Set-ADUser -Identity x -Description y'
            'Remove-Item -Path C:\temp\x'
            '$tool = "repadmin.exe"; & $tool /showrepl'
            '$entry.CommitChanges()'
            'Invoke-CimMethod -ClassName Win32_Process -MethodName Create'
            '$x = "/syncall"'
            '$y = "Win32_Product"'
            'Install-Module -Name Something'
        )
        Set-Content -LiteralPath $bad -Value $lines
        $result = Invoke-SafetyLint -Path @($bad) -AllowList $allowList
        $findings = @($result)
        $rules = @($findings | ForEach-Object { $_.Rule } | Sort-Object -Unique)
        $findings.Count | Should -BeGreaterOrEqual 7
        $rules | Should -Contain 'ProhibitedNativeSwitch'
        $rules | Should -Contain 'ProhibitedText'
        @($findings | Where-Object { $_.Text -match 'Set-ADUser' }).Count | Should -BeGreaterThan 0
        @($findings | Where-Object { $_.Text -match 'Remove-Item' }).Count | Should -BeGreaterThan 0
        @($findings | Where-Object { $_.Text -match 'CommitChanges' }).Count | Should -BeGreaterThan 0
        @($findings | Where-Object { $_.Text -match 'Invoke-CimMethod|Win32_Process|Create' }).Count | Should -BeGreaterThan 0
        @($findings | Where-Object { $_.Text -match 'Install-Module' }).Count | Should -BeGreaterThan 0
    }
}

Describe 'Native tool allow-list' {
    BeforeAll {
        Mock -ModuleName NativeTools -CommandName Resolve-NativeToolPath -MockWith { 'C:\Windows\System32\' + $Executable }
        Mock -ModuleName NativeTools -CommandName Invoke-NativeProcess -MockWith { [pscustomobject]@{ ExitCode = 0; StdOut = @('ok'); StdErr = @(); TimedOut = $false } }
    }

    It 'refuses <Tool> <Line> and never starts a process' -TestCases @(
        @{ Tool = 'repadmin'; Line = '/syncall /AdeP' }
        @{ Tool = 'repadmin'; Line = '/replicate dc01 dc02 DC=example,DC=local' }
        @{ Tool = 'repadmin'; Line = '/kcc' }
        @{ Tool = 'repadmin'; Line = '/options dc01 +DISABLE_OUTBOUND_REPL' }
        @{ Tool = 'repadmin'; Line = '/removelingeringobjects dc01 11111111-1111-4111-8111-111111111111 DC=example,DC=local' }
        @{ Tool = 'dcdiag'; Line = '/s:dc01 /fix' }
        @{ Tool = 'dcdiag'; Line = '/s:dc01 /test:MachineAccount /fixmachineaccount' }
        @{ Tool = 'nltest'; Line = '/sc_verify:example.local' }
        @{ Tool = 'nltest'; Line = '/server:dc01 /sc_verify:partner.example' }
        @{ Tool = 'nltest'; Line = '/sc_reset:example.local' }
        @{ Tool = 'nltest'; Line = '/sc_change_pwd:example.local' }
        @{ Tool = 'w32tm'; Line = '/resync' }
        @{ Tool = 'w32tm'; Line = '/config /update' }
        @{ Tool = 'dfsrmig'; Line = '/setglobalstate 3' }
        @{ Tool = 'dnscmd'; Line = 'dc01 /clearcache' }
        @{ Tool = 'dnscmd'; Line = 'dc01 /zonedelete example.local' }
        @{ Tool = 'dnscmd'; Line = 'dc01 /config /norecursion 1' }
        @{ Tool = 'wbadmin'; Line = 'start backup' }
        @{ Tool = 'wbadmin'; Line = 'delete systemstatebackup' }
        @{ Tool = 'netdom'; Line = 'trust example.local /d:partner.example /verify' }
        @{ Tool = 'netdom'; Line = 'resetpwd /s:dc01' }
        @{ Tool = 'ntdsutil'; Line = 'snapshot' }
        @{ Tool = 'ntdsutil'; Line = 'metadata cleanup' }
        @{ Tool = 'ntdsutil'; Line = 'roles' }
        @{ Tool = 'dnscmd'; Line = 'dc01 /recorddelete example.local olddc A' }
        @{ Tool = 'cmd'; Line = '/c whoami' }
        @{ Tool = 'repadmin'; Line = '/showrepl dc01&calc' }
        @{ Tool = 'repadmin'; Line = '/showrepl dc01|more' }
        @{ Tool = 'repadmin'; Line = '/showrepl $(x)' }
        @{ Tool = 'repadmin'; Line = '/showrepl * /csv /extra' }
    ) {
        param($Tool, $Line)
        $arguments = @($Line -split ' ')
        $check = Test-NativeCommandAllowed -Tool $Tool -Arguments $arguments
        $check.Allowed | Should -BeFalse
        { Invoke-ReadOnlyNativeTool -Tool $Tool -Arguments $arguments } | Should -Throw '*refused*'
        Should -Invoke -ModuleName NativeTools -CommandName Invoke-NativeProcess -Times 0 -Exactly -Scope It
    }

    It 'refuses an argument that hides a separator inside one token' {
        $check = Test-NativeCommandAllowed -Tool 'repadmin' -Arguments @('/showrepl dc01 /csv')
        $check.Allowed | Should -BeFalse
    }

    It 'allows the read-only line <Tool> <Line>' -TestCases @(
        @{ Tool = 'repadmin'; Line = '/replsummary' }
        @{ Tool = 'repadmin'; Line = '/showrepl * /csv' }
        @{ Tool = 'repadmin'; Line = '/showbackup *' }
        @{ Tool = 'repadmin'; Line = '/showconn *' }
        @{ Tool = 'repadmin'; Line = '/queue *' }
        @{ Tool = 'repadmin'; Line = '/istg *' }
        @{ Tool = 'repadmin'; Line = '/bridgeheads * /verbose' }
        @{ Tool = 'dcdiag'; Line = '/s:dc01.example.local /test:Connectivity /test:Replications /test:DFSREvent /v' }
        @{ Tool = 'nltest'; Line = '/server:dc01.example.local /sc_query:partner.example' }
        @{ Tool = 'nltest'; Line = '/dsgetdc:example.local /pdc' }
        @{ Tool = 'nltest'; Line = '/domain_trusts /all_trusts /v' }
        @{ Tool = 'nltest'; Line = '/dsgetsite' }
        @{ Tool = 'w32tm'; Line = '/query /computer:dc01.example.local /source' }
        @{ Tool = 'w32tm'; Line = '/query /computer:dc01.example.local /configuration' }
        @{ Tool = 'dfsrmig'; Line = '/getglobalstate' }
        @{ Tool = 'dfsrmig'; Line = '/getmigrationstate' }
        @{ Tool = 'dnscmd'; Line = 'dc01.example.local /enumzones' }
        @{ Tool = 'dnscmd'; Line = 'dc01.example.local /info' }
        @{ Tool = 'netdom'; Line = 'query fsmo' }
        @{ Tool = 'netdom'; Line = 'query trust /domain:example.local' }
        @{ Tool = 'whoami'; Line = '/all' }
    ) {
        param($Tool, $Line)
        $arguments = @($Line -split ' ')
        (Test-NativeCommandAllowed -Tool $Tool -Arguments $arguments).Allowed | Should -BeTrue
        $result = Invoke-ReadOnlyNativeTool -Tool $Tool -Arguments $arguments
        $result.Available | Should -BeTrue
        $result.Succeeded | Should -BeTrue
        Should -Invoke -ModuleName NativeTools -CommandName Invoke-NativeProcess -Times 1 -Exactly -Scope It
    }

    It 'returns Available = false when the tool is not present' {
        Mock -ModuleName NativeTools -CommandName Resolve-NativeToolPath -MockWith { $null }
        $result = Invoke-ReadOnlyNativeTool -Tool 'dfsrmig' -Arguments @('/getglobalstate')
        $result.Available | Should -BeFalse
        $result.Error | Should -Match 'not present'
        Should -Invoke -ModuleName NativeTools -CommandName Invoke-NativeProcess -Times 0 -Exactly -Scope It
    }

    It 'keeps every allow-list pattern anchored' {
        foreach ($tool in $allowList.NativeTools.Keys) {
            foreach ($pattern in @($allowList.NativeTools[$tool].Allowed)) {
                $pattern | Should -Match '^\^.*\$$'
            }
        }
    }

    It 'lists /sc_verify, /syncall, /fix and /resync as prohibited' {
        $allowList.NativeTools.nltest.Prohibited | Should -Contain '/sc_verify'
        $allowList.NativeTools.repadmin.Prohibited | Should -Contain '/syncall'
        $allowList.NativeTools.dcdiag.Prohibited | Should -Contain '/fix'
        $allowList.NativeTools.w32tm.Prohibited | Should -Contain '/resync'
    }
}

Describe 'Output path guard' {
    BeforeAll {
        $root = Join-Path -Path $TestDrive -ChildPath 'guard'
        $null = New-Item -Path $root -ItemType Directory -Force
        $context = New-CollectorContext -OutputRoot $root
    }

    It 'accepts a path inside the output root' {
        Assert-OutputPath -Context $context -Path (Join-Path -Path $root -ChildPath 'a\b.csv') | Should -BeLike ($root + '*')
    }

    It 'refuses <Name>' -TestCases @(
        @{ Name = 'a sibling folder'; Relative = '..\elsewhere\x.csv' }
        @{ Name = 'a folder that shares the prefix'; Relative = '..\guard-other\x.csv' }
        @{ Name = 'the parent folder'; Relative = '..\x.csv' }
    ) {
        param($Name, $Relative)
        { Assert-OutputPath -Context $context -Path (Join-Path -Path $root -ChildPath $Relative) } | Should -Throw
    }

    It 'refuses an absolute path elsewhere' {
        { Assert-OutputPath -Context $context -Path (Join-Path -Path $env:TEMP -ChildPath 'adv-test.txt') } | Should -Throw
        { Write-Utf8TextFile -Context $context -Path (Join-Path -Path $env:TEMP -ChildPath 'adv-test.txt') -Lines @('x') } | Should -Throw
        Test-Path -LiteralPath (Join-Path -Path $env:TEMP -ChildPath 'adv-test.txt') | Should -BeFalse
    }
}
