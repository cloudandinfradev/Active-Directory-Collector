#Requires -Version 5.1
<#
    Stale DC metadata and orphaned DC detection: the assessment rules, the DNS record rules,
    and runs of Get-StaleDcMetadata against the synthetic forest. The check is report only:
    it suggests cleanup steps and never runs a native tool or a write command.
#>

BeforeAll {
    . (Join-Path -Path $PSScriptRoot -ChildPath 'Helpers\TestHelpers.ps1')
    Install-FakeEnvironment
    Import-CollectorModules

    # A candidate DC identity with the given evidence.
    function New-TestCandidate {
        param([hashtable]$Values = @{})
        $candidate = New-StaleCandidate -Name 'DC09' -HostName 'dc09.example.local' -Domain 'example.local'
        foreach ($key in $Values.Keys) { $candidate.$key = $Values[$key] }
        $candidate
    }

    # A context with the four synthetic DCs discovered.
    function New-StaleTestContext {
        $context = New-TestContext
        $context.Environment.Domains = @('example.local', 'child.example.local')
        $context.Environment.ForestObject = Get-ADForest
        $context.Capabilities.DnsServerModule = $true
        $context.Environment.DomainControllers = @(
            (New-TestDcDescriptor -Name 'DC01' -Roles @('SchemaMaster', 'DomainNamingMaster', 'PDCEmulator', 'RIDMaster', 'InfrastructureMaster'))
            (New-TestDcDescriptor -Name 'DC02' -Site 'Branch1' -IPv4 '10.1.0.10')
            (New-TestDcDescriptor -Name 'RODC01' -Site 'Branch1' -IPv4 '10.1.0.20' -ReadOnly $true)
            (New-TestDcDescriptor -Name 'CDC01' -Domain 'child.example.local' -IPv4 '10.0.0.30' -Roles @('PDCEmulator', 'RIDMaster'))
        )
        $context
    }
}

AfterAll {
    Remove-FakeEnvironment
}

Describe 'Date handling' {
    It 'converts <Name>' -TestCases @(
        @{ Name = 'an ISO 8601 UTC string'; Value = '2026-12-01T10:00:00Z'; Expected = '2026-12-01T10:00:00Z' }
        @{ Name = 'an AD FILETIME'; Value = [long]133000000000000000; Expected = '2022-06-18T04:26:40Z' }
        @{ Name = 'zero as no date'; Value = '0'; Expected = '' }
        @{ Name = 'never as no date'; Value = [long]::MaxValue; Expected = '' }
        @{ Name = 'null as no date'; Value = $null; Expected = '' }
    ) {
        param($Name, $Value, $Expected)
        ConvertTo-IsoUtcString -Value (ConvertTo-StaleUtcDate -Value $Value) | Should -Be $Expected
    }

    It 'turns a 16-byte invocationId into GUID text' {
        $guid = [guid]'1e8c9fce-b0e2-314e-88c7-4e46a1b0f458'
        ConvertTo-StaleGuidString -Value $guid.ToByteArray() | Should -Be '1e8c9fce-b0e2-314e-88c7-4e46a1b0f458'
        ConvertTo-StaleGuidString -Value $guid | Should -Be '1e8c9fce-b0e2-314e-88c7-4e46a1b0f458'
        ConvertTo-StaleGuidString -Value $null | Should -Be ''
    }

    It 'counts the days since a date' {
        $now = (Get-Date).ToUniversalTime()
        Get-StaleAgeDays -Value $now.AddDays(-90) -NowUtc $now | Should -Be 90
        Get-StaleAgeDays -Value $null -NowUtc $now | Should -BeNullOrEmpty
    }
}

Describe 'DC assessment rules' {
    BeforeAll {
        $now = (Get-Date).ToUniversalTime()
    }

    It 'reports a live, reachable, replicating DC as Healthy' {
        $c = New-TestCandidate @{ InDcInventory = $true; NtdsSettingsPresent = $true; ComputerAccountPresent = $true; ComputerPrimaryGroupId = 516; PasswordLastSet = $now.AddDays(-10); LastLogonTimestamp = $now.AddDays(-3); ResolvesInDns = $true; Ldap389Reachable = $true; Rpc135Reachable = $true; LastReplicationSuccess = $now.AddMinutes(-30) }
        $a = Get-StaleDcAssessment -Candidate $c -TombstoneLifetimeDays 180 -NowUtc $now
        $a.Finding | Should -Be 'Healthy'
        $a.HealthStatus | Should -Be 'Healthy'
        $a.SuggestedCleanup | Should -BeNullOrEmpty
    }

    It 'flags NTDS Settings of a DC that is not discovered as orphaned and suggests metadata cleanup' {
        $c = New-TestCandidate @{ NtdsSettingsPresent = $true; ServerObjectPresent = $true; ResolvesInDns = $false }
        $a = Get-StaleDcAssessment -Candidate $c -TombstoneLifetimeDays 180 -NowUtc $now
        $a.Finding | Should -Be 'OrphanedNtdsSettings'
        $a.HealthStatus | Should -Be 'Warning'
        $a.SuggestedCleanup | Should -Match 'metadata cleanup'
        $a.SuggestedCleanup | Should -Match 'Confirm dc09.example.local is permanently offline'
    }

    It 'raises an orphaned DC that still holds FSMO roles to Critical and puts the role step first' {
        $c = New-TestCandidate @{ NtdsSettingsPresent = $true; ResolvesInDns = $false; FsmoRoles = @('PDCEmulator', 'RIDMaster') }
        $a = Get-StaleDcAssessment -Candidate $c -TombstoneLifetimeDays 180 -NowUtc $now
        $a.HealthStatus | Should -Be 'Critical'
        $a.Detail | Should -Match 'PDCEmulator, RIDMaster'
        $a.SuggestedCleanup | Should -Match '^It holds PDCEmulator, RIDMaster: transfer'
    }

    It 'notes that a server left with an empty server object still runs' {
        $c = New-TestCandidate @{ ServerObjectPresent = $true; ResolvesInDns = $true; Ldap389Reachable = $false; Rpc135Reachable = $true }
        $a = Get-StaleDcAssessment -Candidate $c -TombstoneLifetimeDays 180 -NowUtc $now
        $a.Finding | Should -Be 'EmptyServerObject'
        $a.Detail | Should -Match 'consistent with a demoted server'
    }

    It 'reports <Finding> as <Health>' -TestCases @(
        @{ Finding = 'EmptyServerObject'; Health = 'Observation'; Values = @{ ServerObjectPresent = $true } }
        @{ Finding = 'DcAccountWithoutNtdsSettings'; Health = 'Warning'; Values = @{ ComputerAccountPresent = $true; ComputerPrimaryGroupId = 516 } }
        @{ Finding = 'NonDcAccountInDcOu'; Health = 'Observation'; Values = @{ ComputerAccountPresent = $true; ComputerPrimaryGroupId = 515 } }
        @{ Finding = 'UnknownReplicationPartner'; Health = 'Warning'; Values = @{ ReplicationSeen = $true } }
        @{ Finding = 'NotAssessed'; Health = 'NotAssessed'; Values = @{} }
    ) {
        param($Finding, $Health, $Values)
        $a = Get-StaleDcAssessment -Candidate (New-TestCandidate $Values) -TombstoneLifetimeDays 180 -NowUtc $now
        $a.Finding | Should -Be $Finding
        $a.HealthStatus | Should -Be $Health
    }

    It 'flags a DC whose last replication is beyond the tombstone lifetime as Critical' {
        $c = New-TestCandidate @{ InDcInventory = $true; NtdsSettingsPresent = $true; ResolvesInDns = $true; Ldap389Reachable = $true; LastReplicationSuccess = $now.AddDays(-200) }
        $a = Get-StaleDcAssessment -Candidate $c -TombstoneLifetimeDays 180 -NowUtc $now
        $a.Finding | Should -Be 'TombstoneLifetimeExceeded'
        $a.HealthStatus | Should -Be 'Critical'
        $a.DaysSinceLastReplication | Should -Be 200
        $a.SuggestedCleanup | Should -Match 'Do not let dc09.example.local replicate again'
    }

    It 'calls an unreachable DC with a stale account a likely orphan' {
        $c = New-TestCandidate @{ InDcInventory = $true; NtdsSettingsPresent = $true; PasswordLastSet = $now.AddDays(-120); LastLogonTimestamp = $now.AddDays(-115); ResolvesInDns = $true; Ldap389Reachable = $false; Rpc135Reachable = $false }
        (Get-StaleDcAssessment -Candidate $c -TombstoneLifetimeDays 180 -NowUtc $now).Finding | Should -Be 'LikelyOrphanedDc'
    }

    It 'only reports an unreachable DC with a fresh account as Unreachable, without suggesting cleanup first' {
        $c = New-TestCandidate @{ InDcInventory = $true; NtdsSettingsPresent = $true; PasswordLastSet = $now.AddDays(-5); LastLogonTimestamp = $now.AddDays(-2); ResolvesInDns = $false }
        $a = Get-StaleDcAssessment -Candidate $c -TombstoneLifetimeDays 180 -NowUtc $now
        $a.Finding | Should -Be 'Unreachable'
        $a.SuggestedCleanup | Should -Match '^Check the host and the network path first'
    }

    It 'flags a reachable DC that has not changed its machine password for 90 days' {
        $c = New-TestCandidate @{ InDcInventory = $true; NtdsSettingsPresent = $true; PasswordLastSet = $now.AddDays(-90); LastLogonTimestamp = $now.AddDays(-80); ResolvesInDns = $true; Ldap389Reachable = $true; Rpc135Reachable = $true }
        (Get-StaleDcAssessment -Candidate $c -TombstoneLifetimeDays 180 -NowUtc $now).Finding | Should -Be 'StaleComputerAccount'
    }

    It 'flags a discovered DC without NTDS Settings only when the Sites container was read' {
        $c = New-TestCandidate @{ InDcInventory = $true; ResolvesInDns = $true; Ldap389Reachable = $true }
        (Get-StaleDcAssessment -Candidate $c -TombstoneLifetimeDays 180 -NowUtc $now).Finding | Should -Be 'DcWithoutNtdsSettings'
        (Get-StaleDcAssessment -Candidate $c -TombstoneLifetimeDays 180 -NowUtc $now -SitesKnown $false).Finding | Should -Be 'Healthy'
    }
}

Describe 'DNS record rules' {
    BeforeAll {
        $live = @('dc01.example.local', 'dc02.example.local')
        $addresses = @('10.0.0.10', '10.1.0.10')
        $guids = @('11111111-1111-4111-8111-111111111111')
        $suspects = @('olddc.example.local', 'demoted.example.local')
        $dead = @('olddc.example.local')
    }

    It '<Case>' -TestCases @(
        @{ Case = 'keeps an SRV record of a live DC'; Type = 'SRV'; Name = '_ldap._tcp.dc'; Fqdn = ''; Data = 'dc01.example.local.'; Expected = $null }
        @{ Case = 'flags an SRV record of a stale DC'; Type = 'SRV'; Name = '_ldap._tcp.dc'; Fqdn = ''; Data = 'olddc.example.local.'; Expected = 'StaleSrvRecord' }
        @{ Case = 'flags an SRV record of an unknown host'; Type = 'SRV'; Name = '_kerberos._tcp'; Fqdn = ''; Data = 'gone.example.local'; Expected = 'StaleSrvRecord' }
        @{ Case = 'ignores SRV records that are not DC locator records'; Type = 'SRV'; Name = '_sip._tls'; Fqdn = ''; Data = 'voice.example.local'; Expected = $null }
        @{ Case = 'keeps the DSA CNAME of a live DC'; Type = 'CNAME'; Name = '11111111-1111-4111-8111-111111111111'; Fqdn = ''; Data = 'dc01.example.local.'; Expected = $null }
        @{ Case = 'flags a DSA CNAME whose GUID is not a live DC'; Type = 'CNAME'; Name = '55555555-5555-4555-8555-555555555555'; Fqdn = ''; Data = 'olddc.example.local.'; Expected = 'StaleDsaCname' }
        @{ Case = 'flags a DSA CNAME of a live GUID that points elsewhere'; Type = 'CNAME'; Name = '11111111-1111-4111-8111-111111111111._msdcs'; Fqdn = ''; Data = 'dc99.example.local.'; Expected = 'DsaCnameTargetMismatch' }
        @{ Case = 'flags the DSA CNAME of a live GUID whose DC is flagged as stale'; Type = 'CNAME'; Name = '11111111-1111-4111-8111-111111111111'; Fqdn = ''; Data = 'olddc.example.local.'; Expected = 'DsaCnameOfStaleDc' }
        @{ Case = 'keeps an NS record of a live DC'; Type = 'NS'; Name = '@'; Fqdn = ''; Data = 'dc02.example.local.'; Expected = $null }
        @{ Case = 'flags an NS record of a stale DC'; Type = 'NS'; Name = '@'; Fqdn = ''; Data = 'olddc.example.local.'; Expected = 'StaleNsRecord' }
        @{ Case = 'notes an NS record of a server that is not a DC'; Type = 'NS'; Name = '@'; Fqdn = ''; Data = 'ns1.example.local.'; Expected = 'NonDcNsRecord' }
        @{ Case = 'keeps a zone apex address of a live DC'; Type = 'A'; Name = '@'; Fqdn = 'example.local'; Data = '10.0.0.10'; Expected = $null }
        @{ Case = 'notes a zone apex address that is not a DC'; Type = 'A'; Name = '@'; Fqdn = 'example.local'; Data = '10.0.0.99'; Expected = 'NonDcAddressAtZoneApex' }
        @{ Case = 'flags a gc address that is not a DC'; Type = 'A'; Name = 'gc'; Fqdn = 'gc._msdcs.example.local'; Data = '10.0.0.99'; Expected = 'StaleLocatorAddressRecord' }
        @{ Case = 'flags the host record of a stale DC'; Type = 'A'; Name = 'olddc'; Fqdn = 'olddc.example.local'; Data = '10.0.0.99'; Expected = 'StaleHostRecord' }
        @{ Case = 'keeps the host record of a flagged server that still answers (demoted, still running)'; Type = 'A'; Name = 'demoted'; Fqdn = 'demoted.example.local'; Data = '10.0.3.4'; Expected = $null }
        @{ Case = 'ignores other host records'; Type = 'A'; Name = 'www'; Fqdn = 'www.example.local'; Data = '10.0.0.80'; Expected = $null }
    ) {
        param($Case, $Type, $Name, $Fqdn, $Data, $Expected)
        $result = Get-StaleDnsRecordAssessment -RecordType $Type -RecordName $Name -RecordFqdn $Fqdn -Data $Data -LiveHosts $live -LiveAddresses $addresses -LiveGuids $guids -SuspectHosts $suspects -DeadHosts $dead
        if ($null -eq $Expected) { $result | Should -BeNullOrEmpty }
        else { $result.Finding | Should -Be $Expected }
    }
}

Describe 'Get-StaleDcMetadata against the synthetic forest' {
    BeforeAll {
        Register-FakeMocks
        $context = New-StaleTestContext
        $rows = @(Get-StaleDcMetadata -Context $context)
        $dcRows = @($rows | Where-Object { $_.CheckType -eq 'DomainController' })
    }

    It 'reports the four discovered DCs as healthy' {
        foreach ($name in @('DC01', 'DC02', 'RODC01', 'CDC01')) {
            $row = @($dcRows | Where-Object { $_.Name -eq $name })
            $row.Count | Should -Be 1 -Because $name
            $row[0].HealthStatus | Should -Be 'Healthy' -Because ($name + ': ' + $row[0].Detail)
            $row[0].InDcInventory | Should -BeTrue
            $row[0].NtdsSettingsPresent | Should -BeTrue
        }
    }

    It 'flags OLDDC: NTDS Settings, server object and DC account left behind, name does not resolve' {
        $old = @($dcRows | Where-Object { $_.Name -eq 'OLDDC' })
        $old.Count | Should -Be 1
        $old[0].Finding | Should -Be 'OrphanedNtdsSettings'
        $old[0].HealthStatus | Should -Be 'Warning'
        $old[0].ComputerAccountPresent | Should -BeTrue
        $old[0].ServerObjectPresent | Should -BeTrue
        $old[0].ResolvesInDns | Should -BeFalse
        $old[0].DsaGuid | Should -Be '55555555-5555-4555-8555-555555555555'
        $old[0].DaysSincePasswordSet | Should -BeGreaterThan 390
        $old[0].SuggestedCleanup | Should -Match 'metadata cleanup'
    }

    It 'notes the member server parked in the Domain Controllers OU' {
        $app = @($dcRows | Where-Object { $_.Name -eq 'APPSRV01' })
        $app[0].Finding | Should -Be 'NonDcAccountInDcOu'
        $app[0].HealthStatus | Should -Be 'Observation'
    }

    It 'flags the child Infrastructure Master held by a DC found in no source' {
        $fsmo = @($rows | Where-Object { $_.CheckType -eq 'FsmoRole' })
        $fsmo.Count | Should -Be 1
        $fsmo[0].HostName | Should -Be 'oldchild.child.example.local'
        $fsmo[0].HealthStatus | Should -Be 'Critical'
        $fsmo[0].SuggestedCleanup | Should -Match 'seize it'
    }

    It 'flags the stale DC locator DNS records and nothing for the live DCs' {
        $dns = @($rows | Where-Object { $_.CheckType -eq 'DnsRecord' })
        @($dns | Where-Object { $_.Finding -eq 'StaleDsaCname' -and $_.DnsRecordName -eq '55555555-5555-4555-8555-555555555555' -and $_.Name -eq 'OLDDC' }).Count | Should -Be 1
        @($dns | Where-Object { $_.Finding -eq 'StaleSrvRecord' -and $_.DnsRecordData -eq 'olddc.example.local' }).Count | Should -Be 2
        @($dns | Where-Object { $_.Finding -eq 'StaleHostRecord' -and $_.DnsRecordName -eq 'olddc' }).Count | Should -Be 1
        ($dns | Where-Object { $_.Finding -eq 'StaleHostRecord' }).Detail | Should -Match 'static record'
        @($dns | Where-Object { $_.Finding -eq 'NonDcNsRecord' -and $_.HealthStatus -eq 'Observation' }).Count | Should -Be 1
        @($dns | Where-Object { $_.Finding -eq 'NonDcAddressAtZoneApex' -and $_.DnsRecordData -eq '10.0.0.99' }).Count | Should -Be 1
        @($dns | Where-Object { $_.DnsRecordData -match '^dc0[12]\.' -or $_.DnsRecordData -eq 'voice.example.local' }).Count | Should -Be 0
        $zones = @($rows | Where-Object { $_.CheckType -eq 'DnsZone' })
        $zones.Count | Should -Be 3
        foreach ($zone in @('_msdcs.example.local', 'child.example.local', 'example.local')) { @($zones | ForEach-Object { $_.DnsZone }) | Should -Contain $zone }
        @($zones | Where-Object { $_.CollectionStatus -ne 'Success' }).Count | Should -Be 0
    }

    It 'flags the stale DFSR and FRS SYSVOL members' {
        $sysvol = @($rows | Where-Object { $_.CheckType -eq 'SysvolMember' })
        @($sysvol | Where-Object { $_.Name -eq 'OLDDC' -and $_.Finding -eq 'StaleSysvolMember' -and $_.Domain -eq 'example.local' }).Count | Should -Be 1
        @($sysvol | Where-Object { $_.Name -eq 'OLDCHILD' -and $_.Finding -eq 'SysvolMemberWithoutComputer' }).Count | Should -Be 1
        @($sysvol | Where-Object { $_.Name -in @('DC01', 'DC02', 'RODC01', 'CDC01') }).Count | Should -Be 0
        @($rows | Where-Object { $_.CheckType -eq 'SysvolMembers' }).Count | Should -Be 2
    }

    It 'keeps raw JSON evidence for every check' {
        foreach ($name in @('DC-Computer-Accounts.json', 'Sites-DSA-Objects.json', 'Replication-Last-Success.json', 'FSMO-Holders.json', 'Reachability.json', 'Candidates.json',
                'DNS-example.local.json', 'DNS-_msdcs.example.local.json', 'DNS-child.example.local.json', 'SYSVOL-DFSR-Members-example.local.json', 'SYSVOL-FRS-Members-child.example.local.json')) {
            @($context.RawEvidence | Where-Object { $_.RelativePath -eq ('StaleMetadata\' + $name) }).Count | Should -Be 1 -Because $name
        }
    }

    It 'reads replication partner metadata directly when the Replication section has no rows' {
        ($dcRows | Where-Object { $_.Name -eq 'DC01' }).Source | Should -Match 'Get-ADReplicationPartnerMetadata \(direct\)'
        ($dcRows | Where-Object { $_.Name -eq 'DC01' }).LastReplicationSuccessUtc | Should -Not -BeNullOrEmpty
    }

    It 'runs no native tool and records no collection issue' {
        Should -Invoke -ModuleName NativeTools -CommandName Invoke-NativeProcess -Times 0 -Exactly -Scope Describe
        @($context.Issues).Count | Should -Be 0
        @($rows | Where-Object { $_.CollectionStatus -ne 'Success' }).Count | Should -Be 0
    }
}

Describe 'Get-StaleDcMetadata with missing sources' {
    BeforeAll {
        Register-FakeMocks
    }

    It 'uses the Replication section rows and flags a DC past the tombstone lifetime' {
        $context = New-StaleTestContext
        $old = (Get-Date).ToUniversalTime().AddDays(-200).ToString('yyyy-MM-ddTHH:mm:ssZ')
        $context.Data.Replication = @(New-CollectorRecord -Context $context -Source 'repadmin /showrepl * /csv' -Data ([ordered]@{ DestinationDC = 'DC01'; SourceDC = 'DC02'; NamingContext = 'DC=example,DC=local'; LastSuccessUtc = $old }))
        $rows = @(Get-StaleDcMetadata -Context $context)
        $dc02 = $rows | Where-Object { $_.CheckType -eq 'DomainController' -and $_.Name -eq 'DC02' }
        $dc02.Finding | Should -Be 'TombstoneLifetimeExceeded'
        $dc02.HealthStatus | Should -Be 'Critical'
        $dc02.Source | Should -Match 'Replication section'
        @($rows | Where-Object { $_.CheckType -eq 'DnsRecord' -and $_.DnsRecordData -eq 'dc02.example.local' }).Count | Should -BeGreaterThan 0
    }

    It 'does not flag the host record of a demoted server that still runs, and names it on its other records' {
        Mock -ModuleName StaleMetadata -CommandName Resolve-DnsName -ParameterFilter { $Name -eq 'olddc.example.local' } -MockWith { [pscustomobject]@{ Name = $Name; Type = 'A'; IPAddress = '10.0.0.99' } }
        Mock -ModuleName StaleMetadata -CommandName Test-TcpPortBatch -MockWith {
            foreach ($t in $Targets) { [pscustomobject]@{ ComputerName = $t.ComputerName; Port = [int]$t.Port; Reachable = -not ($t.ComputerName -eq 'olddc.example.local' -and [int]$t.Port -eq 389); Method = 'TcpClient'; Detail = '' } }
        }
        $context = New-StaleTestContext
        $rows = @(Get-StaleDcMetadata -Context $context)
        $old = $rows | Where-Object { $_.CheckType -eq 'DomainController' -and $_.Name -eq 'OLDDC' }
        $old.Rpc135Reachable | Should -BeTrue
        $old.Ldap389Reachable | Should -BeFalse
        $old.Detail | Should -Match 'still answers'
        @($rows | Where-Object { $_.Finding -eq 'StaleHostRecord' }).Count | Should -Be 0
        $apex = $rows | Where-Object { $_.Finding -eq 'NonDcAddressAtZoneApex' }
        $apex.HostName | Should -Be 'olddc.example.local'
        $apex.Name | Should -Be 'OLDDC'
        ($rows | Where-Object { $_.Finding -eq 'StaleSrvRecord' } | Select-Object -First 1).Detail | Should -Match 're-registers'
    }

    It 'records NotAvailable for the DNS checks without the DnsServer module' {
        $context = New-StaleTestContext
        $context.Capabilities.DnsServerModule = $false
        $rows = @(Get-StaleDcMetadata -Context $context)
        $dns = @($rows | Where-Object { $_.CheckType -eq 'DnsZone' })
        $dns.Count | Should -Be 1
        $dns[0].CollectionStatus | Should -Be 'NotAvailable'
        @($rows | Where-Object { $_.CheckType -eq 'DnsRecord' }).Count | Should -Be 0
    }

    It 'marks the DC rows Partial and does not guess NTDS Settings when the Sites container cannot be read' {
        Mock -ModuleName StaleMetadata -CommandName Get-StaleSitesObjects -MockWith { throw (New-Object -TypeName System.UnauthorizedAccessException -ArgumentList 'Access is denied.') }
        $context = New-StaleTestContext
        $rows = @(Get-StaleDcMetadata -Context $context)
        $dc01 = $rows | Where-Object { $_.CheckType -eq 'DomainController' -and $_.Name -eq 'DC01' }
        $dc01.CollectionStatus | Should -Be 'Partial'
        $dc01.NtdsSettingsPresent | Should -Be ''
        $dc01.HealthStatus | Should -Be 'Healthy'
        $dc01.Detail | Should -Match 'Sites container not read \(AccessDenied\)'
        @($context.Issues | Where-Object { $_.Module -eq 'StaleMetadata' -and $_.CollectionStatus -eq 'AccessDenied' }).Count | Should -Be 1
        ($rows | Where-Object { $_.CheckType -eq 'DomainController' -and $_.Name -eq 'OLDDC' }).Finding | Should -Be 'DcAccountWithoutNtdsSettings'
    }

    It 'leaves out DCs of domains outside -Domain' {
        $context = New-StaleTestContext
        $context.Options.Domain = @('example.local')
        $context.Environment.Domains = @('example.local')
        $context.Environment.DomainControllers = @($context.Environment.DomainControllers | Where-Object { $_.Domain -eq 'example.local' })
        $rows = @(Get-StaleDcMetadata -Context $context)
        @($rows | Where-Object { $_.Name -eq 'CDC01' -and $_.CheckType -eq 'DomainController' }).Count | Should -Be 0
        @($rows | Where-Object { $_.Domain -eq 'child.example.local' }).Count | Should -Be 0
    }
}
