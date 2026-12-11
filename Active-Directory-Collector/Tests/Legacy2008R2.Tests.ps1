#Requires -Version 5.1
<#
    Windows Server 2008 R2 compatibility: the pre-flight report of 2008 R2 hosts and DCs,
    checks skipped as NotTested when a Windows Server 2012 cmdlet is missing on the host,
    and the 2008 R2 DC handling of DNS, LDAPS and the stale DNS record check.
#>

BeforeAll {
    . (Join-Path -Path $PSScriptRoot -ChildPath 'Helpers\TestHelpers.ps1')
    Install-FakeEnvironment
    Import-CollectorModules

    function New-LegacyDc {
        param([string]$Name = 'OLD01', [string]$Domain = 'example.local', [string]$IPv4 = '10.0.0.50')
        $dc = New-TestDcDescriptor -Name $Name -Domain $Domain -IPv4 $IPv4
        $dc.OperatingSystem = 'Windows Server 2008 R2 Enterprise'
        $dc.OperatingSystemVersion = '6.1 (7601)'
        $dc
    }
}

AfterAll {
    Remove-FakeEnvironment
}

Describe 'Windows version classification' {
    It 'treats <Version> as legacy: <Expected>' -TestCases @(
        @{ Version = '6.1 (7601)'; Expected = $true }
        @{ Version = '6.1.7601'; Expected = $true }
        @{ Version = '6.0 (6002)'; Expected = $true }
        @{ Version = '5.2 (3790)'; Expected = $true }
        @{ Version = '6.2 (9200)'; Expected = $false }
        @{ Version = '6.3 (9600)'; Expected = $false }
        @{ Version = '10.0 (20348)'; Expected = $false }
        @{ Version = ''; Expected = $false }
    ) {
        Test-LegacyWindowsVersion -Version $Version | Should -Be $Expected
    }

    It 'finds a 2008 R2 DC by host name or short name' {
        $context = New-TestContext
        $context.Environment.DomainControllers = @((New-TestDcDescriptor -Name 'DC01'), (New-LegacyDc -Name 'OLD01'))
        Test-LegacyDomainController -Context $context -HostName 'OLD01.example.local' | Should -BeTrue
        Test-LegacyDomainController -Context $context -HostName 'old01' | Should -BeTrue
        Test-LegacyDomainController -Context $context -HostName 'dc01.example.local' | Should -BeFalse
        Test-LegacyDomainController -Context $context -HostName 'ns1.example.local' | Should -BeFalse
    }
}

Describe 'Pre-flight 2008 R2 compatibility' {
    It 'passes when there is no 2008 R2 host or DC' {
        $context = New-TestContext
        $context.Environment.DomainControllers = @(New-TestDcDescriptor -Name 'DC01')
        Test-LegacyCompatibility -Context $context
        $rows = @($context.Data.PreFlight)
        $rows.Count | Should -Be 1
        $rows[0].Result | Should -Be 'PASS'
    }

    It 'warns for each 2008 R2 DC with the checks that change' {
        $context = New-TestContext
        $context.Environment.DomainControllers = @((New-TestDcDescriptor -Name 'DC01'), (New-LegacyDc -Name 'OLD01'))
        Test-LegacyCompatibility -Context $context
        $rows = @($context.Data.PreFlight | Where-Object { $_.Check -eq 'Windows Server 2008 R2 Domain Controller' })
        $rows.Count | Should -Be 1
        $rows[0].Result | Should -Be 'WARN'
        $rows[0].SourceServer | Should -Be 'old01.example.local'
        $rows[0].Impact | Should -Match 'MicrosoftDNS'
        $rows[0].Impact | Should -Match 'TLS 1.0'
    }

    It 'warns on a 2008 R2 host and lists the missing Windows Server 2012 cmdlets' {
        Mock -ModuleName PreFlight -CommandName Test-CollectorCommand -MockWith { $false }
        $context = New-TestContext
        $context.Environment.DomainControllers = @(New-TestDcDescriptor -Name 'DC01')
        $context.Capabilities.LegacyHost = $true
        $context.Metadata.OSCaption = 'Microsoft Windows Server 2008 R2 Enterprise'
        $context.Metadata.OSVersion = '6.1.7601'
        Test-LegacyCompatibility -Context $context
        $missing = @($context.Data.PreFlight | Where-Object { $_.Check -eq 'Windows Server 2012 cmdlets available' })
        $missing.Count | Should -Be 4
        @($missing | Where-Object { $_.Detail -match 'Resolve-DnsName' }).Count | Should -Be 1
        $hostRow = @($context.Data.PreFlight | Where-Object { $_.Check -eq 'Windows Server 2008 R2 collector host' })
        $hostRow.Count | Should -Be 1
        $hostRow[0].Result | Should -Be 'WARN'
        $hostRow[0].Detail | Should -Match 'Get-ADReplicationSite'
        @($context.Data.PreFlight | Where-Object { $_.Result -eq 'FAIL' }).Count | Should -Be 0
    }
}

Describe 'Collection on a 2008 R2 host (Windows Server 2012 cmdlets missing)' {
    BeforeAll {
        Register-FakeMocks
        foreach ($m in @('SitesSubnets', 'Replication', 'Backup', 'StaleMetadata', 'DNS', 'FSMO', 'DomainControllers')) {
            Mock -ModuleName $m -CommandName Test-CollectorCommand -MockWith { $false }
        }
    }

    It 'records sites, subnets and site links as NotTested and keeps the transport row' {
        Mock -ModuleName SitesSubnets -CommandName Get-ADReplicationSite -MockWith { throw 'should not be called' }
        $context = New-TestContext
        $context.Environment.DomainControllers = @(New-TestDcDescriptor -Name 'DC01')
        $sites = @(Get-SiteInventory -Context $context)
        $sites.Count | Should -Be 1
        $sites[0].CollectionStatus | Should -Be 'NotTested'
        $sites[0].Detail | Should -Match 'Windows Server 2012'
        $subnets = @(Get-SubnetInventory -Context $context)
        $subnets.Count | Should -Be 1
        $subnets[0].CollectionStatus | Should -Be 'NotTested'
        $links = @(Get-SiteLinkInventory -Context $context)
        @($links | Where-Object { $_.CollectionStatus -eq 'NotTested' }).Count | Should -Be 2
        @($links | Where-Object { $_.RecordType -eq 'TransportSettings' -and $_.CollectionStatus -eq 'Success' }).Count | Should -Be 1
        Should -Invoke -ModuleName SitesSubnets -CommandName Get-ADReplicationSite -Times 0 -Exactly
    }

    It 'reads replication neighbors over RPC without calling Get-ADReplicationPartnerMetadata' {
        Mock -ModuleName Replication -CommandName Invoke-ReadOnlyNativeTool -MockWith { [pscustomobject]@{ Available = $false; StdOut = @(); StdErr = @() } }
        Mock -ModuleName Replication -CommandName Get-ADReplicationPartnerMetadata -MockWith { throw 'should not be called' }
        Mock -ModuleName Replication -CommandName Get-ReplicationNeighborsViaRpc -MockWith { }
        $context = New-TestContext
        $context.Environment.DomainControllers = @(New-TestDcDescriptor -Name 'DC01')
        $null = @(Get-ReplicationInventory -Context $context)
        Should -Invoke -ModuleName Replication -CommandName Get-ADReplicationPartnerMetadata -Times 0 -Exactly
        Should -Invoke -ModuleName Replication -CommandName Get-ReplicationNeighborsViaRpc -Times 1 -Exactly
    }

    It 'uses repadmin /showbackup for backup metadata without calling Get-ADReplicationAttributeMetadata' {
        Mock -ModuleName Backup -CommandName Get-ADReplicationAttributeMetadata -MockWith { throw 'should not be called' }
        $context = New-TestContext
        $context.Environment.DomainControllers = @(New-TestDcDescriptor -Name 'DC01')
        $context.Environment.ForestObject = [pscustomobject]@{ ApplicationPartitions = @() }
        $rows = @(Get-BackupMetadata -Context $context | Where-Object { $_.RecordType -eq 'ADNamingContextBackup' })
        $rows.Count | Should -BeGreaterThan 0
        @($rows | Where-Object { $_.Detail -notmatch 'not available on this host' }).Count | Should -Be 0
        Should -Invoke -ModuleName Backup -CommandName Get-ADReplicationAttributeMetadata -Times 0 -Exactly
    }

    It 'records the DC locator checks as NotTested' {
        $context = New-TestContext
        $context.Environment.DomainControllers = @(New-TestDcDescriptor -Name 'DC01')
        $context.Environment.ForestObject = [pscustomobject]@{ GlobalCatalogs = @('dc01.example.local') }
        $rows = @(Get-DcLocatorChecks -Context $context)
        $rows.Count | Should -Be 1
        $rows[0].CollectionStatus | Should -Be 'NotTested'
        $rows[0].Detail | Should -Match 'Resolve-DnsName is not available'
    }

    It 'resolves stale DC candidates with the system resolver instead of calling them unreachable' {
        Mock -ModuleName StaleMetadata -CommandName Resolve-HostNameViaSystem -MockWith { @('10.0.0.10') }
        $context = New-TestContext
        $candidate = [pscustomobject]@{ HostName = 'dc01.example.local'; ResolvesInDns = $null; Ldap389Reachable = $null; Rpc135Reachable = $null; ReachabilityDetail = '' }
        $raw = @(Test-StaleCandidateReachability -Context $context -Candidates @($candidate))
        $candidate.ResolvesInDns | Should -BeTrue
        $candidate.Ldap389Reachable | Should -BeTrue
        @($raw | Where-Object { $_.Method -match 'System.Net.Dns' }).Count | Should -Be 1
        Should -Invoke -ModuleName StaleMetadata -CommandName Resolve-DnsName -Times 0 -Exactly
    }
}

Describe '2008 R2 Domain Controllers' {
    BeforeAll {
        Register-FakeMocks
    }

    It 'reads a 2008 R2 DNS server through root\MicrosoftDNS without trying the DnsServer module' {
        Mock -ModuleName DNS -CommandName Get-DnsServerSnapshotViaModule -MockWith { throw 'should not be called' }
        Mock -ModuleName DNS -CommandName Get-DnsServerSnapshotViaCim -RemoveParameterType 'CimSession' -MockWith { [pscustomobject]@{ Source = 'CIM root\MicrosoftDNS'; Zones = @(); Forwarders = @(); RootHints = @(); Detail = '' } }
        $context = New-TestContext
        $context.Capabilities.DnsServerModule = $true
        $context.Environment.DomainControllers = @(New-LegacyDc -Name 'OLD01')
        $context.CimSessions['old01.example.local'] = [pscustomobject]@{ Session = [pscustomobject]@{ ComputerName = 'old01.example.local' }; Protocol = 'Dcom'; Status = 'Success'; Detail = '' }
        $snapshot = Get-DnsServerSnapshot -Context $context -Target ([pscustomobject]@{ Name = 'old01.example.local'; IsDomainController = $true })
        $snapshot.Source | Should -Be 'CIM root\MicrosoftDNS'
        $snapshot.FallbackUsed | Should -BeTrue
        $snapshot.Detail | Should -Match '2008 R2'
        Should -Invoke -ModuleName DNS -CommandName Get-DnsServerSnapshotViaModule -Times 0 -Exactly
    }

    It 'reports a refused LDAPS handshake on a 2008 R2 DC as not assessed, not as a missing certificate' {
        Mock -ModuleName DomainControllers -CommandName Get-LdapsCertificate -MockWith { throw 'Exception calling "AuthenticateAsClient" with "1" argument(s): "Authentication failed because the remote party has closed the transport stream."' }
        $context = New-TestContext
        $context.Environment.DomainControllers = @(New-LegacyDc -Name 'OLD01')
        $cert = @(Test-DomainControllerPorts -Context $context | Where-Object { $_.CheckType -eq 'LDAPSCertificate' })
        $cert.Count | Should -Be 1
        $cert[0].HealthStatus | Should -Be 'NotAssessed'
        $cert[0].Detail | Should -Match 'TLS 1.0'
        $cert[0].Detail | Should -Not -Match 'most likely has no LDAPS'
    }

    It 'reads stale DNS records from a newer DNS server when one exists' {
        $context = New-TestContext
        $context.Environment.DomainControllers = @((New-LegacyDc -Name 'OLD01'), (New-TestDcDescriptor -Name 'DC01'))
        $context.DnsTargets = @(
            [pscustomobject]@{ Name = 'old01.example.local'; IsDomainController = $true; Domain = 'example.local'; Roles = @('DC') }
            [pscustomobject]@{ Name = 'dc01.example.local'; IsDomainController = $true; Domain = 'example.local'; Roles = @('DC') }
        )
        Get-StaleDnsServerForDomain -Context $context -Domain 'example.local' | Should -Be 'dc01.example.local'
    }

    It 'records stale DNS records as NotTested when the only DNS server is 2008 R2' {
        Mock -ModuleName StaleMetadata -CommandName Get-DnsServerZone -MockWith { throw 'should not be called' }
        $context = New-TestContext
        $context.Capabilities.DnsServerModule = $true
        $context.Environment.DomainControllers = @(New-LegacyDc -Name 'OLD01')
        $context.DnsTargets = @([pscustomobject]@{ Name = 'old01.example.local'; IsDomainController = $true; Domain = 'example.local'; Roles = @('DC') })
        $rows = @(Get-StaleDnsRecordRows -Context $context)
        $rows.Count | Should -BeGreaterThan 0
        @($rows | Where-Object { $_.CollectionStatus -ne 'NotTested' }).Count | Should -Be 0
        @($rows | Where-Object { $_.Finding -eq 'ZoneNotFound' }).Count | Should -Be 0
        Should -Invoke -ModuleName StaleMetadata -CommandName Get-DnsServerZone -Times 0 -Exactly
    }

    It 'says the DNS server could not be read, not that the zone is missing, when Get-DnsServerZone fails' {
        Mock -ModuleName StaleMetadata -CommandName Get-DnsServerZone -MockWith { throw 'Failed to enumerate zones. The RPC server is unavailable.' }
        $context = New-TestContext
        $context.Capabilities.DnsServerModule = $true
        $context.Environment.DomainControllers = @(New-TestDcDescriptor -Name 'DC01')
        $context.DnsTargets = @([pscustomobject]@{ Name = 'dc01.example.local'; IsDomainController = $true; Domain = 'example.local'; Roles = @('DC') })
        $rows = @(Get-StaleDnsRecordRows -Context $context)
        @($rows | Where-Object { $_.Finding -eq 'ZoneNotFound' }).Count | Should -Be 0
        @($rows | Where-Object { $_.Finding -eq 'NotChecked' -and $_.Detail -match 'RPC server is unavailable' }).Count | Should -BeGreaterThan 0
    }
}
