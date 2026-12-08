#Requires -Version 5.1
<#
    Parser and rule tests: native-tool output parsers, flag decoding, functional levels,
    observation rules and the SYSVOL mechanism decision. No directory is contacted.
#>

BeforeAll {
    . (Join-Path -Path $PSScriptRoot -ChildPath 'Helpers\TestHelpers.ps1')
    Install-CommandStubs
    Import-CollectorModules
    $global:ADVCFakeData = New-FakeData
}

AfterAll {
    Remove-CommandStubs
    $global:ADVCFakeData = $null
}

Describe 'dcdiag' {
    It 'parses passed and failed test lines' {
        $lines = @(
            'Directory Server Diagnosis'
            '   Testing server: HQ\DC01'
            '      Starting test: Connectivity'
            '         ......................... DC01 passed test Connectivity'
            '      Starting test: SystemLog'
            '         ......................... DC01 failed test SystemLog'
            '   Running enterprise tests on : example.local'
            '         ......................... example.local passed test FsmoCheck'
        )
        $parsed = @(ConvertFrom-DcdiagOutput -Lines $lines)
        $parsed.Count | Should -Be 3
        $parsed[0].Entity | Should -Be 'DC01'
        $parsed[0].Result | Should -Be 'Passed'
        $parsed[1].Result | Should -Be 'Failed'
        $parsed[1].Test | Should -Be 'SystemLog'
        $parsed[2].Entity | Should -Be 'example.local'
    }

    It 'marks a test that could not read its event log as CouldNotQuery, not Failed' {
        $lines = @(
            '      Starting test: SystemLog'
            '         * The System Event log test'
            '         The event log System on server DC1-2.contoso1.local could not be'
            '         queried, error 0x6ba "The RPC server is unavailable."'
            '         ......................... DC1-2 failed test SystemLog'
            '      Starting test: DFSREvent'
            '         The DFS Replication Event Log.'
            '         There are warning or error events within the last 24 hours after the'
            '         SYSVOL has been shared.  Failing SYSVOL replication problems may cause'
            '         ......................... DC1 failed test DFSREvent'
        )
        $parsed = @(ConvertFrom-DcdiagOutput -Lines $lines)
        $parsed.Count | Should -Be 2
        $parsed[0].Result | Should -Be 'CouldNotQuery'
        $parsed[0].Reason | Should -Match 'RPC server is unavailable'
        $parsed[1].Result | Should -Be 'Failed'
        $parsed[1].Reason | Should -BeNullOrEmpty
    }

    It 'returns nothing for non-English output' {
        @(ConvertFrom-DcdiagOutput -Lines @('         ......................... DC01 a réussi le test Connectivity')).Count | Should -Be 0
    }

    It 'chooses the SYSVOL event test from the mechanism' {
        $dfsr = @(Get-DcdiagTestList -SysvolMechanism 'DFSR')
        $dfsr | Should -Contain 'DFSREvent'
        $dfsr | Should -Not -Contain 'FrsEvent'
        $frs = @(Get-DcdiagTestList -SysvolMechanism 'FRS')
        $frs | Should -Contain 'FrsEvent'
        $frs | Should -Not -Contain 'DFSREvent'
        $unknown = @(Get-DcdiagTestList -SysvolMechanism 'Unknown')
        $unknown | Should -Contain 'FrsEvent'
        $unknown | Should -Contain 'DFSREvent'
        @(Get-DcdiagTestList) | Should -Not -Contain 'FsmoCheck'
        @(Get-DcdiagTestList -IncludeFsmoCheck) | Should -Contain 'FsmoCheck'
        @(Get-DcdiagTestList -IncludeDns) | Should -Contain 'DNS'
    }

    It 'only builds dcdiag command lines that the allow-list accepts' {
        $arguments = @('/s:dc01.example.local')
        foreach ($test in @(Get-DcdiagTestList -IncludeFsmoCheck -IncludeDns)) { $arguments += ('/test:' + $test) }
        $arguments += '/DnsBasic'
        $arguments += '/v'
        (Test-NativeCommandAllowed -Tool 'dcdiag' -Arguments $arguments).Allowed | Should -BeTrue
    }
}

Describe 'repadmin' {
    It 'parses /showrepl /csv by position' {
        $lines = (Get-FakeNativeOutput -FilePath 'C:\Windows\System32\repadmin.exe' -Arguments @('/showrepl', '*', '/csv')).StdOut
        $rows = @(ConvertFrom-RepadminShowreplCsv -Lines $lines)
        $rows.Count | Should -Be 11
        $failing = @($rows | Where-Object { $_.NumberOfFailures -gt 0 })
        $failing.Count | Should -Be 1
        $failing[0].DestinationDC | Should -Be 'DC02'
        $failing[0].SourceDC | Should -Be 'DC01'
        $failing[0].LastFailureStatus | Should -Be 1722
        $failing[0].LastSuccessTime | Should -BeOfType [datetime]
        $failing[0].LastSuccessTime.Kind | Should -Be 'Utc'
        ($rows | Where-Object { $_.NumberOfFailures -eq 0 } | Select-Object -First 1).LastFailureTime | Should -BeNullOrEmpty
    }

    It 'parses an error row for an unreachable DC without failing' {
        $rows = @(ConvertFrom-RepadminShowreplCsv -Lines @('showrepl_ERROR,"","DC09","","","","","","","","1722"'))
        $rows.Count | Should -Be 1
        $rows[0].RecordType | Should -Be 'showrepl_ERROR'
    }

    It 'parses /replsummary tables' {
        $lines = (Get-FakeNativeOutput -FilePath 'repadmin.exe' -Arguments @('/replsummary')).StdOut
        $rows = @(ConvertFrom-RepadminReplSummary -Lines $lines)
        @($rows | Where-Object { $_.Role -eq 'Source' }).Count | Should -Be 2
        @($rows | Where-Object { $_.Role -eq 'Destination' }).Count | Should -Be 4
        $dc02 = $rows | Where-Object { $_.Role -eq 'Destination' -and $_.DC -eq 'DC02' }
        $dc02.Fails | Should -Be 3
        $dc02.Total | Should -Be 3
        $dc02.LargestDelta | Should -Be '05h:00m:00s'
        $dc02.ErrorText | Should -Match '1722'
    }

    It 'converts repadmin times and treats 0 as empty' {
        ConvertFrom-RepadminTime -Value '0' | Should -BeNullOrEmpty
        ConvertFrom-RepadminTime -Value '' | Should -BeNullOrEmpty
        (ConvertFrom-RepadminTime -Value '2026-12-07 10:00:00').Kind | Should -Be 'Utc'
    }

    It 'rates tombstone risk' {
        Get-TombstoneRisk -HoursSinceLastSuccess 1 -TombstoneLifetimeDays 180 | Should -Be 'None'
        Get-TombstoneRisk -HoursSinceLastSuccess (24 * 90) -TombstoneLifetimeDays 180 | Should -Be 'Approaching'
        Get-TombstoneRisk -HoursSinceLastSuccess (24 * 180) -TombstoneLifetimeDays 180 | Should -Be 'Exceeds'
        Get-TombstoneRisk -HoursSinceLastSuccess $null -TombstoneLifetimeDays 180 | Should -Be 'NotAssessed'
    }

    It 'parses /showbackup' {
        $lines = (Get-FakeNativeOutput -FilePath 'repadmin.exe' -Arguments @('/showbackup', '*')).StdOut
        $rows = @(ConvertFrom-RepadminShowBackup -Lines $lines)
        $rows.Count | Should -Be 2
        $rows[0].DomainController | Should -Be 'dc01.example.local'
        $rows[0].NamingContext | Should -Be 'DC=example,DC=local'
        $rows[0].Version | Should -Be 12
        $rows[0].LastBackupUtc.Kind | Should -Be 'Utc'
    }

    It 'rates backup age' {
        Get-BackupHealth -DaysSinceBackup 1 -Version 5 -TombstoneLifetimeDays 180 | Should -Be 'Healthy'
        Get-BackupHealth -DaysSinceBackup 8 -Version 5 -TombstoneLifetimeDays 180 | Should -Be 'Warning'
        Get-BackupHealth -DaysSinceBackup 200 -Version 5 -TombstoneLifetimeDays 180 | Should -Be 'Critical'
        Get-BackupHealth -DaysSinceBackup 1000 -Version 1 -TombstoneLifetimeDays 180 | Should -Be 'Warning'
        Get-BackupHealth -DaysSinceBackup $null -Version $null -TombstoneLifetimeDays 180 | Should -Be 'NotAssessed'
    }
}

Describe 'nltest and trusts' {
    It 'parses a healthy /sc_query' {
        $r = ConvertFrom-NltestScQuery -Lines @('Flags: 30 HAS_IP  HAS_TIMESERV', 'Trusted DC Name \\dc01.partner.example', 'Trusted DC Connection Status Status = 0 0x0 NERR_Success', 'The command completed successfully')
        $r.Parsed | Should -BeTrue
        $r.CommandFailed | Should -BeFalse
        $r.ConnectionStatusCode | Should -Be 0
        $r.StatusName | Should -Be 'NERR_Success'
        $r.TrustedDC | Should -Be 'dc01.partner.example'
    }

    It 'parses a broken channel' {
        $r = ConvertFrom-NltestScQuery -Lines @('Flags: 0', 'Trusted DC Name', 'Trusted DC Connection Status Status = 1311 0x51f ERROR_NO_LOGON_SERVERS', 'The command completed successfully')
        $r.ConnectionStatusCode | Should -Be 1311
        $r.StatusName | Should -Be 'ERROR_NO_LOGON_SERVERS'
    }

    It 'parses a query that could not run (access denied)' {
        $r = ConvertFrom-NltestScQuery -Lines @('I_NetLogonControl failed: Status = 5 0x5 ERROR_ACCESS_DENIED')
        $r.CommandFailed | Should -BeTrue
        $r.FailureCode | Should -Be 5
        $r.FailureName | Should -Be 'ERROR_ACCESS_DENIED'
        $r.ConnectionStatusCode | Should -BeNullOrEmpty
    }

    It 'parses nltest /dsgetdc' {
        ConvertFrom-NltestDsGetDc -Lines @('           DC: \\DC01.example.local', '      Address: \\10.0.0.10') | Should -Be 'dc01.example.local'
        ConvertFrom-NltestDsGetDc -Lines @('Getting DC name failed: Status = 1355') | Should -Be ''
    }

    It 'decodes trust attributes' {
        $names = ConvertFrom-TrustAttributes -Value 0x24
        $names | Should -Contain 'QUARANTINED_DOMAIN'
        $names | Should -Contain 'WITHIN_FOREST'
        $names.Count | Should -Be 2
        $names = ConvertFrom-TrustAttributes -Value 0x8
        $names | Should -Be @('FOREST_TRANSITIVE')
        $names = ConvertFrom-TrustAttributes -Value 0x100000
        $names | Should -Be @('UNKNOWN_0x100000')
        $names = ConvertFrom-TrustAttributes -Value $null
        $names.Count | Should -Be 0
    }

    It 'decodes encryption types' {
        $names = ConvertFrom-SupportedEncryptionTypes -Value 0x1C
        $names | Should -Be @('RC4-HMAC', 'AES128-CTS-HMAC-SHA1-96', 'AES256-CTS-HMAC-SHA1-96')
    }

    It 'derives the RC4 indicator' {
        Get-TrustRc4Indicator -SupportedEncryptionTypes 4 -TrustAttributes 0 -UsesAesKeys $false | Should -Be 'True'
        Get-TrustRc4Indicator -SupportedEncryptionTypes 0x18 -TrustAttributes 0 -UsesAesKeys $true | Should -Be 'False'
        Get-TrustRc4Indicator -SupportedEncryptionTypes 0x1C -TrustAttributes 0 -UsesAesKeys $true | Should -Be 'False'
        Get-TrustRc4Indicator -SupportedEncryptionTypes $null -TrustAttributes 0x80 -UsesAesKeys $false | Should -Be 'True'
        Get-TrustRc4Indicator -SupportedEncryptionTypes $null -TrustAttributes 0 -UsesAesKeys $null | Should -Be 'Likely'
        Get-TrustRc4Indicator -SupportedEncryptionTypes $null -TrustAttributes 0 -UsesAesKeys $true | Should -Be 'False'
    }

    It 'names the trust category from the trust type and attributes' {
        # Lab values: a forest trust (0x8), an external trust (0 on the trusted end, 0x4 on the trusting end).
        Get-TrustCategory -TrustType 'Uplevel' -TrustAttributes 8 -IntraForest $false -ForestTransitive $true -IsTreeRoot $false -SourceDomain 'contoso1.local' -TargetDomain 'contoso2.local' | Should -Be 'Forest'
        Get-TrustCategory -TrustType 'Uplevel' -TrustAttributes 0 -IntraForest $false -ForestTransitive $false -IsTreeRoot $false -SourceDomain 'contoso2.local' -TargetDomain 'contoso3.local' | Should -Be 'External'
        Get-TrustCategory -TrustType 2 -TrustAttributes 4 -IntraForest $false -ForestTransitive $false -IsTreeRoot $false -SourceDomain 'contoso3.local' -TargetDomain 'contoso2.local' | Should -Be 'External'
        Get-TrustCategory -TrustType 'Downlevel' -TrustAttributes 0 -SourceDomain 'example.local' -TargetDomain 'NT4DOM' | Should -Be 'External'
        Get-TrustCategory -TrustType 'Uplevel' -TrustAttributes 0x20 -IntraForest $true -SourceDomain 'example.local' -TargetDomain 'child.example.local' | Should -Be 'ParentChild'
        Get-TrustCategory -TrustType 'Uplevel' -TrustAttributes 0x20 -IntraForest $true -SourceDomain 'child.example.local' -TargetDomain 'example.local.' | Should -Be 'ParentChild'
        Get-TrustCategory -TrustType 'Uplevel' -TrustAttributes 0x20 -IntraForest $true -IsTreeRoot $true -SourceDomain 'example.local' -TargetDomain 'other.example' | Should -Be 'TreeRoot'
        Get-TrustCategory -TrustType 'Uplevel' -TrustAttributes 0x20 -IntraForest $true -SourceDomain 'a.example.local' -TargetDomain 'b.example.local' | Should -Be 'Shortcut'
        Get-TrustCategory -TrustType 'MIT' -TrustAttributes 0 -SourceDomain 'example.local' -TargetDomain 'REALM.EXAMPLE' | Should -Be 'Realm'
        Get-TrustCategory -TrustType 4 -TrustAttributes 0 -SourceDomain 'example.local' -TargetDomain 'dce.example' | Should -Be 'Unknown'
    }

    It 'never reports an external trust as transitive' {
        Get-TrustTransitivity -TrustCategory 'External' -DisallowTransivity $false -TrustAttributes 0 | Should -BeFalse
        Get-TrustTransitivity -TrustCategory 'Forest' -DisallowTransivity $false -TrustAttributes 8 | Should -BeTrue
        Get-TrustTransitivity -TrustCategory 'ParentChild' -DisallowTransivity $false -TrustAttributes 0x20 | Should -BeTrue
        Get-TrustTransitivity -TrustCategory 'Shortcut' -DisallowTransivity $false -TrustAttributes 0x20 | Should -BeTrue
        Get-TrustTransitivity -TrustCategory 'Realm' -DisallowTransivity $false -TrustAttributes 0 | Should -BeTrue
        Get-TrustTransitivity -TrustCategory 'Realm' -DisallowTransivity $true -TrustAttributes 1 | Should -BeFalse
        Get-TrustTransitivity -TrustCategory 'Unknown' -DisallowTransivity $null -TrustAttributes 1 | Should -BeFalse
    }

    It 'writes Get-ADTrust objects as raw JSON with every property kept' {
        $sid = [byte[]](1, 4, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0)
        $trust = [pscustomobject]@{ Target = 'contoso3.local'; Direction = [System.DayOfWeek]::Monday; TrustAttributes = 4; DisallowTransivity = $false; securityIdentifier = $sid; whenCreated = [datetime]::new(2026, 12, 8, 10, 50, 40, [System.DateTimeKind]::Utc); 'msDS-SupportedEncryptionTypes' = $null; PropertyNames = @('Target'); ServicePrincipalNames = @('a', 'b') }
        $json = ConvertTo-RawEvidenceJson -InputObject @($trust)
        $json | Should -Match '"whenCreated":\s*"2026-12-08T10:50:40Z"'
        # Windows PowerShell 5.1 returns a JSON array as one object: unroll it.
        $parsed = @($json | ConvertFrom-Json | ForEach-Object { $_ })
        $parsed.Count | Should -Be 1
        $parsed[0].Target | Should -Be 'contoso3.local'
        $parsed[0].Direction | Should -Be 'Monday'
        $parsed[0].TrustAttributes | Should -Be 4
        $parsed[0].DisallowTransivity | Should -BeFalse
        $parsed[0].securityIdentifier | Should -Be 'S-1-5-21-1-2-3'
        $parsed[0].PSObject.Properties.Name | Should -Contain 'msDS-SupportedEncryptionTypes'
        $parsed[0].PSObject.Properties.Name | Should -Not -Contain 'PropertyNames'
        @($parsed[0].ServicePrincipalNames) | Should -Be @('a', 'b')
        # Windows PowerShell 5.1 writes an empty array as "[" and "]" on separate lines.
        ((ConvertTo-RawEvidenceJson -InputObject @()) -replace '\s', '') | Should -Be '[]'
        $nested = (ConvertTo-RawEvidenceJson -InputObject ([ordered]@{ Outer = [pscustomobject]@{ Id = [guid]'11111111-2222-3333-4444-555555555555'; When = $null } }) | ConvertFrom-Json)
        $nested.Outer.Id | Should -Be '11111111-2222-3333-4444-555555555555'
        # Objects inside arrays keep their properties (DFSR event properties were flattened to type names).
        $events = (ConvertTo-RawEvidenceJson -InputObject ([ordered]@{ Events = @([pscustomobject]@{ Id = 4602; Properties = @([pscustomobject]@{ Value = 'SYSVOL Share' }) }) }) | ConvertFrom-Json)
        @($events.Events)[0].Properties[0].Value | Should -Be 'SYSVOL Share'
    }

    It 'gives both ends of a trust the same relationship key' {
        Get-TrustRelationshipKey -Source 'Example.local' -Target 'partner.example.' | Should -Be (Get-TrustRelationshipKey -Source 'partner.example' -Target 'example.local')
    }
}

Describe 'Functional levels and schema' {
    It 'maps <Value> to <Expected>' -TestCases @(
        @{ Value = 0; Expected = 'Windows 2000' }
        @{ Value = 2; Expected = 'Windows Server 2003' }
        @{ Value = 4; Expected = 'Windows Server 2008 R2' }
        @{ Value = 7; Expected = 'Windows Server 2016' }
        @{ Value = 10; Expected = 'Windows Server 2025' }
        @{ Value = 99; Expected = 'Unknown (99)' }
    ) {
        param($Value, $Expected)
        ConvertTo-FunctionalLevelName -BehaviorVersion $Value | Should -Be $Expected
    }

    It 'maps schema versions' {
        ConvertTo-SchemaVersionName -ObjectVersion 88 | Should -Be 'Windows Server 2019 / 2022'
        ConvertTo-SchemaVersionName -ObjectVersion 91 | Should -Be 'Windows Server 2025'
        ConvertTo-SchemaVersionName -ObjectVersion 12345 | Should -Be 'Unknown (12345)'
    }

    It 'extracts the OS build from an AD version string' {
        Get-OsBuildFromVersion -Version '10.0 (20348)' | Should -Be '20348'
        Get-OsBuildFromVersion -Version '10.0.17763' | Should -Be '17763'
        Get-OsBuildFromVersion -Version '' | Should -Be ''
    }

    It 'maps DomainRole to a host type' {
        Get-HostTypeName -DomainRole 5 | Should -Be 'DomainController'
        Get-HostTypeName -DomainRole 4 | Should -Be 'DomainController'
        Get-HostTypeName -DomainRole 3 | Should -Be 'MemberServer'
        Get-HostTypeName -DomainRole 1 | Should -Be 'MemberWorkstation'
    }

    It 'detects elevation from whoami /all' {
        Test-ElevatedFromWhoami -Lines @('Mandatory Label\High Mandatory Level Label S-1-16-12288') | Should -BeTrue
        Test-ElevatedFromWhoami -Lines @('Mandatory Label\Medium Mandatory Level Label S-1-16-8192') | Should -BeFalse
    }
}

Describe 'Sites and subnets' {
    It 'decodes site link options' {
        # These functions return the whole array as one object (comma operator), so the
        # result is assigned rather than wrapped in @().
        $names = Get-SiteLinkOptionNames -Options 1
        $names | Should -Be @('USE_NOTIFY')
        $names = Get-SiteLinkOptionNames -Options 5
        $names | Should -Be @('USE_NOTIFY', 'DISABLE_COMPRESSION')
        $names = Get-SiteLinkOptionNames -Options $null
        $names.Count | Should -Be 0
    }

    It 'chooses the most specific subnet' {
        $subnets = @([pscustomobject]@{ Name = '10.0.0.0/8'; Site = 'Wide' }, [pscustomobject]@{ Name = '10.1.0.0/16'; Site = 'Narrow' }, [pscustomobject]@{ Name = '192.168.0.0/16'; Site = 'Other' })
        (Find-BestSubnetMatch -IPAddress '10.1.2.3' -Subnets $subnets).Site | Should -Be 'Narrow'
        (Find-BestSubnetMatch -IPAddress '10.2.2.3' -Subnets $subnets).Site | Should -Be 'Wide'
        Find-BestSubnetMatch -IPAddress '172.16.0.1' -Subnets $subnets | Should -BeNullOrEmpty
    }
}

Describe 'SYSVOL' {
    It 'parses dfsrmig output' {
        ConvertFrom-DfsrmigOutput -Lines @("Current DFSR global state: 'Eliminated'", 'Succeeded.') | Should -Be 'Eliminated'
        ConvertFrom-DfsrmigOutput -Lines @("Current DFSR global state: 'Prepared'") | Should -Be 'Prepared'
        ConvertFrom-DfsrmigOutput -Lines @('DFSR migration has not yet initialized.') | Should -Be ''
    }

    It 'maps msDFSR-Flags' {
        ConvertFrom-MsDfsrFlags -Flags $null | Should -Be 'NotSet'
        ConvertFrom-MsDfsrFlags -Flags 0 | Should -Be 'Start'
        ConvertFrom-MsDfsrFlags -Flags 16 | Should -Be 'Prepared'
        ConvertFrom-MsDfsrFlags -Flags 32 | Should -Be 'Redirected'
        ConvertFrom-MsDfsrFlags -Flags 48 | Should -Be 'Eliminated'
        ConvertFrom-MsDfsrFlags -Flags 7 | Should -Be 'Unknown (7)'
    }

    It 'decides <Expected> from dfsrmig <Dfsrmig>, flags <Flags>, DFSR <Dfsr>, FRS <Frs>' -TestCases @(
        @{ Dfsrmig = 'Eliminated'; Flags = 'NotSet'; Dfsr = $null; Frs = $null; Expected = 'DFSR' }
        @{ Dfsrmig = ''; Flags = 'Eliminated'; Dfsr = $true; Frs = $false; Expected = 'DFSR' }
        @{ Dfsrmig = ''; Flags = 'Prepared'; Dfsr = $true; Frs = $true; Expected = 'Migrating' }
        @{ Dfsrmig = ''; Flags = 'Redirected'; Dfsr = $true; Frs = $true; Expected = 'Migrating' }
        @{ Dfsrmig = 'Start'; Flags = 'NotSet'; Dfsr = $false; Frs = $true; Expected = 'FRS' }
        @{ Dfsrmig = ''; Flags = 'NotSet'; Dfsr = $false; Frs = $true; Expected = 'FRS' }
        @{ Dfsrmig = ''; Flags = 'NotSet'; Dfsr = $true; Frs = $false; Expected = 'DFSR' }
        @{ Dfsrmig = ''; Flags = 'NotSet'; Dfsr = $false; Frs = $false; Expected = 'Unknown' }
        @{ Dfsrmig = ''; Flags = 'Unknown (7)'; Dfsr = $null; Frs = $null; Expected = 'Unknown' }
    ) {
        param($Dfsrmig, $Flags, $Dfsr, $Frs, $Expected)
        Get-SysvolMechanismDecision -DfsrmigState $Dfsrmig -FlagsState $Flags -DfsrGroupPresent $Dfsr -FrsObjectPresent $Frs | Should -Be $Expected
    }
}

Describe 'Time' {
    It 'parses w32tm /query /configuration' {
        $lines = (Get-FakeNativeOutput -FilePath 'w32tm.exe' -Arguments @('/query', '/computer:dc01.example.local', '/configuration')).StdOut
        $config = ConvertFrom-W32tmConfiguration -Lines $lines
        $config.Type | Should -Be 'NTP'
        $config.NtpServer | Should -Be 'time.example.org,0x8'
        $config.AnnounceFlags | Should -Be '10'
    }

    It 'parses w32tm /query /source' {
        ConvertFrom-W32tmSource -Lines @('', 'dc01.example.local ', '') | Should -Be 'dc01.example.local'
    }

    It 'applies the time observation rules' {
        (Get-TimeObservation -IsForestRootPdc $true -Type 'NTP' -Source 'time.example.org,0x8').Health | Should -Be 'Healthy'
        (Get-TimeObservation -IsForestRootPdc $true -Type 'NT5DS' -Source 'dc02.example.local').Health | Should -Be 'Observation'
        (Get-TimeObservation -IsForestRootPdc $false -Type 'NT5DS' -Source 'dc01.example.local').Health | Should -Be 'Healthy'
        (Get-TimeObservation -IsForestRootPdc $false -Type 'NTP' -Source 'time.example.org').Notes | Should -Match 'instead of the domain hierarchy'
        (Get-TimeObservation -IsForestRootPdc $false -Type 'NT5DS' -Source 'Local CMOS Clock').Notes | Should -Match 'local clock'
        (Get-TimeObservation -IsForestRootPdc $false -Type 'NT5DS' -Source 'VM IC Time Synchronization Provider').Notes | Should -Match 'hypervisor'
        (Get-TimeObservation -IsForestRootPdc $false -Type '' -Source '').Health | Should -Be 'NotAssessed'
    }
}

Describe 'DNS rules' {
    It 'observes <Name>' -TestCases @(
        @{ Name = 'a healthy configuration'; Servers = @('10.0.0.10', '10.1.0.10'); Own = @('10.0.0.30'); Expected = @() }
        @{ Name = 'loopback first'; Servers = @('127.0.0.1', '10.1.0.10'); Own = @('10.0.0.10'); Expected = @('Loopback address listed first') }
        @{ Name = 'self only'; Servers = @('10.0.0.10', '127.0.0.1'); Own = @('10.0.0.10'); Expected = @('Points only to itself or loopback') }
        @{ Name = 'a single server'; Servers = @('10.1.0.10'); Own = @('10.0.0.10'); Expected = @('Only one DNS server configured') }
        @{ Name = 'a public resolver'; Servers = @('10.1.0.10', '8.8.8.8'); Own = @('10.1.0.20'); Expected = @('Public resolver configured: 8.8.8.8') }
        @{ Name = 'a non-AD resolver'; Servers = @('10.1.0.10', '192.168.1.53'); Own = @('10.1.0.20'); Expected = @('Non-AD resolver configured: 192.168.1.53') }
    ) {
        param($Name, $Servers, $Own, $Expected)
        $notes = Get-DnsClientObservations -DnsServers $Servers -OwnAddresses $Own -AdDnsAddresses @('10.0.0.10', '10.1.0.10', '10.1.0.20', '10.0.0.30')
        foreach ($e in $Expected) { $notes | Should -Contain $e }
        if ($Expected.Count -eq 0) { $notes.Count | Should -Be 0 }
    }

    It 'compares locator targets' {
        $r = Compare-LocatorTargets -Expected @('dc01.example.local', 'DC02.example.local.') -Returned @('dc01.example.local.', 'dc02.example.local')
        $r.Result | Should -Be 'Match'
        $r = Compare-LocatorTargets -Expected @('dc01.example.local', 'dc02.example.local') -Returned @('dc01.example.local')
        $r.Result | Should -Be 'Missing'
        $r.Missing | Should -Be @('dc02.example.local')
        $r = Compare-LocatorTargets -Expected @('dc01.example.local') -Returned @('dc01.example.local', 'olddc.example.local')
        $r.Result | Should -Be 'Extra'
        $r.Extra | Should -Be @('olddc.example.local')
        (Compare-LocatorTargets -Expected @('a') -Returned @('b')).Result | Should -Be 'MissingAndExtra'
    }

    It 'converts address lists and hours' {
        $addresses = ConvertTo-AddressStrings -Values @('10.0.0.1', '10.0.0.2')
        $addresses | Should -Be @('10.0.0.1', '10.0.0.2')
        ConvertTo-Hours -Value (New-TimeSpan -Days 7) | Should -Be 168
    }
}
