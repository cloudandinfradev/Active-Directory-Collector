#Requires -Version 5.1
<#
    Collector behaviour with mocks: fallbacks (LDAP when AD Web Services fail, CIM when the
    DnsServer module is missing), NotAvailable and NotParsed handling for dcdiag, the
    SYSVOL FRS / DFSR decision, and a pre-flight FAIL (exit code 2).
#>

BeforeAll {
    . (Join-Path -Path $PSScriptRoot -ChildPath 'Helpers\TestHelpers.ps1')
    Install-FakeEnvironment
    Import-CollectorModules
}

AfterAll {
    Remove-FakeEnvironment
}

Describe 'LDAP fallback when AD Web Services are not available' {
    BeforeAll {
        Mock -ModuleName DomainControllers -CommandName Get-ADDomainController -MockWith { throw 'Unable to find a default server with Active Directory Web Services running.' }
        Mock -ModuleName DomainControllers -CommandName Invoke-LdapSearch -ParameterFilter { $Scope -eq 'Base' } -MockWith { [pscustomobject]@{ options = 1 } }
        Mock -ModuleName DomainControllers -CommandName Invoke-LdapSearch -ParameterFilter { $Scope -ne 'Base' } -MockWith {
            [pscustomobject]@{ name = 'DC01'; dNSHostName = 'DC01.example.local'; operatingSystem = 'Windows Server 2022 Datacenter'; operatingSystemVersion = '10.0 (20348)'; primaryGroupID = 516; serverReferenceBL = @('CN=DC01,CN=Servers,CN=HQ,CN=Sites,CN=Configuration,DC=example,DC=local'); distinguishedName = 'CN=DC01,OU=Domain Controllers,DC=example,DC=local' }
            [pscustomobject]@{ name = 'RODC01'; dNSHostName = 'rodc01.example.local'; operatingSystem = 'Windows Server 2022 Standard'; operatingSystemVersion = '10.0 (20348)'; primaryGroupID = 521; serverReferenceBL = @('CN=RODC01,CN=Servers,CN=Branch1,CN=Sites,CN=Configuration,DC=example,DC=local'); distinguishedName = 'CN=RODC01,OU=Domain Controllers,DC=example,DC=local' }
        }
        Mock -ModuleName DomainControllers -CommandName Resolve-DnsName -MockWith { [pscustomobject]@{ Name = $Name; Type = 'A'; IPAddress = '10.0.0.10' } }
    }

    It 'discovers DCs through LDAP and records an issue' {
        $context = New-TestContext
        $dcs = @(Find-ForestDomainControllers -Context $context)
        $dcs.Count | Should -Be 2
        $dcs[0].DiscoverySource | Should -Be 'LDAP'
        $dcs[0].HostName | Should -Be 'dc01.example.local'
        $dcs[0].Site | Should -Be 'HQ'
        $dcs[0].IsGlobalCatalog | Should -BeTrue
        $dcs[1].IsReadOnly | Should -BeTrue
        @($context.Issues | Where-Object { $_.Operation -like 'Get-ADDomainController*' }).Count | Should -Be 1
    }

    It 'reads a partial domain row through LDAP when Get-ADDomain fails' {
        Mock -ModuleName ForestDomain -CommandName Get-ADDomain -MockWith { throw 'Unable to contact the server. This may be because this server does not exist, it is currently down, or it does not have the Active Directory Web Services running.' }
        Mock -ModuleName ForestDomain -CommandName Invoke-LdapSearch -MockWith { [pscustomobject]@{ 'msDS-Behavior-Version' = 7; objectSid = [byte[]](1, 4, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0); distinguishedName = 'DC=example,DC=local' } }
        Mock -ModuleName ForestDomain -CommandName Get-ADObject -MockWith { [pscustomobject]@{ nETBIOSName = 'EXAMPLE' } }
        $context = New-TestContext
        $rows = @(Get-DomainInventory -Context $context)
        $rows.Count | Should -Be 1
        $rows[0].Source | Should -Be 'LDAP (fallback)'
        $rows[0].CollectionStatus | Should -Be 'Partial'
        $rows[0].DomainFunctionalLevel | Should -Be 'Windows Server 2016'
        $rows[0].DomainSID | Should -Be 'S-1-5-21-1-2-3'
        $rows[0].NetBIOSName | Should -Be 'EXAMPLE'
    }
}

Describe 'DNS CIM fallback when the DnsServer module is not available' {
    BeforeAll {
        Mock -ModuleName DNS -CommandName Get-CimInstance -RemoveParameterType 'CimSession' -ParameterFilter { $ClassName -eq 'MicrosoftDNS_Server' } -MockWith {
            [pscustomobject]@{ Version = 1; Forwarders = @('192.168.1.1'); ForwardingTimeout = 3; IsSlave = $false; NoRecursion = $false; RecursionTimeout = 8; RecursionRetry = 3; SecureResponses = $true; ScavengingInterval = 168 }
        }
        Mock -ModuleName DNS -CommandName Get-CimInstance -RemoveParameterType 'CimSession' -ParameterFilter { $ClassName -eq 'MicrosoftDNS_Zone' } -MockWith {
            [pscustomobject]@{ Name = 'example.local'; ZoneType = 1; Reverse = $false; AutoCreated = $false; DsIntegrated = $true; AllowUpdate = 2; Aging = $true; NoRefreshInterval = 168; RefreshInterval = 168 }
        }
    }

    It 'reads the server through root\MicrosoftDNS and marks the fallback' {
        $context = New-TestContext
        $context.Capabilities.DnsServerModule = $false
        $context.CimSessions['dc01.example.local'] = [pscustomobject]@{ Session = [pscustomobject]@{ ComputerName = 'dc01.example.local' }; Protocol = 'Wsman'; Status = 'Success'; Detail = '' }
        $snapshot = Get-DnsServerSnapshot -Context $context -Target ([pscustomobject]@{ Name = 'dc01.example.local'; IsDomainController = $true })
        $snapshot.Source | Should -Be 'CIM root\MicrosoftDNS'
        $snapshot.FallbackUsed | Should -BeTrue
        $snapshot.Status | Should -Be 'Partial'
        @($snapshot.Forwarders) | Should -Be @('192.168.1.1')
        $snapshot.RecursionEnabled | Should -BeTrue
        @($snapshot.Zones).Count | Should -Be 1
        $snapshot.Zones[0].ZoneName | Should -Be 'example.local'
        $snapshot.Detail | Should -Match 'DnsServer module not available'
    }

    It 'falls back to CIM when a DnsServer module call fails' {
        Mock -ModuleName DNS -CommandName Get-DnsServerSnapshotViaModule -MockWith { throw 'The RPC server is unavailable.' }
        $context = New-TestContext
        $context.Capabilities.DnsServerModule = $true
        $context.CimSessions['dc01.example.local'] = [pscustomobject]@{ Session = [pscustomobject]@{ ComputerName = 'dc01.example.local' }; Protocol = 'Wsman'; Status = 'Success'; Detail = '' }
        $snapshot = Get-DnsServerSnapshot -Context $context -Target ([pscustomobject]@{ Name = 'dc01.example.local'; IsDomainController = $true })
        $snapshot.FallbackUsed | Should -BeTrue
        $snapshot.Detail | Should -Match 'RPC server is unavailable'
    }

    It 'returns a failure without throwing when neither source works' {
        $context = New-TestContext -Options @{ SkipRemoteCim = $true }
        $context.Capabilities.DnsServerModule = $false
        $snapshot = Get-DnsServerSnapshot -Context $context -Target ([pscustomobject]@{ Name = 'ns1.example.local'; IsDomainController = $false })
        $snapshot.Status | Should -Not -Be 'Success'
        @($snapshot.Zones).Count | Should -Be 0
    }
}

Describe 'dcdiag handling' {
    BeforeAll {
        Mock -ModuleName NativeTools -CommandName Invoke-NativeProcess -MockWith { Get-FakeNativeOutput -FilePath $FilePath -Arguments $Arguments }
    }

    It 'records NotAvailable for every DC when dcdiag.exe is missing' {
        Mock -ModuleName NativeTools -CommandName Resolve-NativeToolPath -MockWith { $null }
        $context = New-TestContext
        $context.Environment.DomainControllers = @((New-TestDcDescriptor -Name 'DC01'), (New-TestDcDescriptor -Name 'DC02' -Site 'Branch1' -IPv4 '10.1.0.10'))
        $rows = @(Get-DcdiagSummary -Context $context)
        $rows.Count | Should -Be 2
        @($rows | Where-Object { $_.CollectionStatus -eq 'NotAvailable' }).Count | Should -Be 2
        Should -Invoke -ModuleName NativeTools -CommandName Invoke-NativeProcess -Times 0 -Exactly -Scope It
    }

    It 'keeps raw output and marks NotParsed on a non-English host' {
        Mock -ModuleName NativeTools -CommandName Resolve-NativeToolPath -MockWith { 'C:\Windows\System32\' + $Executable }
        $context = New-TestContext
        $context.Capabilities.EnglishUI = $false
        $context.Metadata.HostUICulture = 'fr-FR'
        $context.Environment.DomainControllers = @(New-TestDcDescriptor -Name 'DC01')
        $rows = @(Get-DcdiagSummary -Context $context)
        $rows.Count | Should -Be 1
        $rows[0].ParseStatus | Should -Be 'NotParsed'
        $rows[0].Result | Should -Be 'SeeRawFile'
        $rows[0].HealthStatus | Should -Be 'NotAssessed'
        @($context.RawEvidence | Where-Object { $_.RelativePath -like 'dcdiag*DC01-dcdiag.txt' }).Count | Should -Be 1
    }

    It 'parses results on an English host and flags a failed test' {
        Mock -ModuleName NativeTools -CommandName Resolve-NativeToolPath -MockWith { 'C:\Windows\System32\' + $Executable }
        $context = New-TestContext
        $context.Environment.DomainControllers = @(New-TestDcDescriptor -Name 'DC02' -Site 'Branch1' -IPv4 '10.1.0.10')
        $rows = @(Get-DcdiagSummary -Context $context)
        $failed = @($rows | Where-Object { $_.Result -eq 'Failed' })
        $failed.Count | Should -Be 1
        $failed[0].Test | Should -Be 'SystemLog'
        $failed[0].HealthStatus | Should -Not -Be 'Healthy'
        @($rows | Where-Object { $_.Result -eq 'Passed' }).Count | Should -BeGreaterThan 5
    }

    It 'records NotTested with -SkipDcdiag' {
        $context = New-TestContext -Options @{ SkipDcdiag = $true }
        $context.Environment.DomainControllers = @(New-TestDcDescriptor -Name 'DC01')
        $rows = @(Get-DcdiagSummary -Context $context)
        $rows[0].CollectionStatus | Should -Be 'NotTested'
        Should -Invoke -ModuleName NativeTools -CommandName Invoke-NativeProcess -Times 0 -Exactly -Scope It
    }
}

Describe 'SYSVOL replication mechanism (FRS versus DFSR)' {
    BeforeAll {
        Register-FakeMocks
    }

    It 'detects DFSR in the root domain and FRS in the child domain' {
        $context = New-TestContext
        $context.Environment.Domains = @('example.local', 'child.example.local')
        $rows = @(Get-SysvolReplicationState -Context $context)
        $root = $rows | Where-Object { $_.RecordType -eq 'DomainMigrationState' -and $_.Domain -eq 'example.local' }
        $child = $rows | Where-Object { $_.RecordType -eq 'DomainMigrationState' -and $_.Domain -eq 'child.example.local' }
        $root.ReplicationMechanism | Should -Be 'DFSR'
        $root.DfsrmigGlobalState | Should -Be 'Eliminated'
        $root.MsDfsrFlagsState | Should -Be 'Eliminated'
        $child.ReplicationMechanism | Should -Be 'FRS'
        $child.MsDfsrFlagsState | Should -Be 'NotSet'
        $child.FrsSysvolObjectPresent | Should -BeTrue
        $child.DfsrSysvolGroupPresent | Should -BeFalse
        $child.HealthStatus | Should -Be 'Observation'
        $context.Environment.SysvolMechanism['child.example.local'] | Should -Be 'FRS'
    }

    It 'runs FrsEvent on a DC of an FRS domain and DFSREvent on a DFSR domain' {
        $context = New-TestContext
        $context.Environment.SysvolMechanism['example.local'] = 'DFSR'
        $context.Environment.SysvolMechanism['child.example.local'] = 'FRS'
        $context.Environment.DomainControllers = @((New-TestDcDescriptor -Name 'DC01'), (New-TestDcDescriptor -Name 'CDC01' -Domain 'child.example.local' -IPv4 '10.0.0.30'))
        $null = @(Get-DcdiagSummary -Context $context)
        Should -Invoke -ModuleName NativeTools -CommandName Invoke-NativeProcess -Times 1 -Exactly -Scope It -ParameterFilter { $Arguments -contains '/s:dc01.example.local' -and $Arguments -contains '/test:DFSREvent' -and $Arguments -notcontains '/test:FrsEvent' }
        Should -Invoke -ModuleName NativeTools -CommandName Invoke-NativeProcess -Times 1 -Exactly -Scope It -ParameterFilter { $Arguments -contains '/s:cdc01.child.example.local' -and $Arguments -contains '/test:FrsEvent' -and $Arguments -notcontains '/test:DFSREvent' }
    }
}

Describe 'Findings from the first lab run' {
    BeforeAll {
        Register-FakeMocks
    }

    It 'queries domain naming contexts through a DC of that domain' {
        $context = New-TestContext
        $context.Environment.Domains = @('example.local', 'child.example.local')
        $context.Environment.DomainControllers = @((New-TestDcDescriptor -Name 'DC01'), (New-TestDcDescriptor -Name 'CDC01' -Domain 'child.example.local' -IPv4 '10.0.0.30'))
        $context.Environment.ForestObject = [pscustomobject]@{ ApplicationPartitions = @('DC=DomainDnsZones,DC=example,DC=local', 'DC=ForestDnsZones,DC=example,DC=local') }
        $targets = @(Get-NamingContextTargets -Context $context)
        ($targets | Where-Object { $_.NamingContext -eq 'DC=example,DC=local' }).Server | Should -Be 'dc01.example.local'
        ($targets | Where-Object { $_.NamingContext -eq 'DC=child,DC=example,DC=local' }).Server | Should -Be 'cdc01.child.example.local'
        ($targets | Where-Object { $_.NamingContext -eq 'DC=DomainDnsZones,DC=example,DC=local' }).Server | Should -Be 'dc01.example.local'
    }

    It 'adds every naming context the RootDSE lists, once' {
        $context = New-TestContext
        $context.Environment.DomainControllers = @(New-TestDcDescriptor -Name 'DC01')
        $context.Environment.ForestObject = [pscustomobject]@{ ApplicationPartitions = @('DC=DomainDnsZones,DC=example,DC=local', 'DC=ForestDnsZones,DC=example,DC=local') }
        $context.Environment.RootDse = [pscustomobject]@{ namingContexts = @('DC=example,DC=local', 'CN=Configuration,DC=example,DC=local', 'CN=Schema,CN=Configuration,DC=example,DC=local', 'DC=domaindnszones,DC=example,DC=local', 'DC=ForestDnsZones,DC=example,DC=local', 'DC=CustomApp,DC=example,DC=local') }
        $targets = @(Get-NamingContextTargets -Context $context)
        $targets.Count | Should -Be 6
        $custom = $targets | Where-Object { $_.NamingContext -eq 'DC=CustomApp,DC=example,DC=local' }
        $custom.Server | Should -Be 'dc01.example.local'
        $custom.Domain | Should -Be 'example.local'
    }

    It 'uses the DC locator first and caches the answer per domain' {
        Mock -ModuleName Core -CommandName Test-TcpPortBatch -MockWith { foreach ($t in $Targets) { [pscustomobject]@{ ComputerName = $t.ComputerName; Port = [int]$t.Port; Reachable = $true; Method = 'TcpClient'; Detail = '' } } }
        $context = New-TestContext
        Get-DomainQueryServer -Context $context -Domain 'child.example.local' | Should -Be 'cdc01.child.example.local'
        $context.DomainQueryServers['child.example.local'] | Should -Be 'cdc01.child.example.local'
    }

    It 'falls back to a discovered DC, then the discovery server, when the locator fails' {
        Mock -ModuleName Core -CommandName Get-ADDomainController -MockWith { throw 'The server is not operational' }
        Mock -ModuleName Core -CommandName Test-TcpPortBatch -MockWith { foreach ($t in $Targets) { [pscustomobject]@{ ComputerName = $t.ComputerName; Port = [int]$t.Port; Reachable = $true; Method = 'TcpClient'; Detail = '' } } }
        $context = New-TestContext
        $context.Environment.DomainControllers = @(New-TestDcDescriptor -Name 'DC02' -IPv4 '10.0.0.11')
        Get-DomainQueryServer -Context $context -Domain 'example.local' | Should -Be 'dc02.example.local'
        $context = New-TestContext
        $context.Environment.DomainControllers = @()
        Get-DomainQueryServer -Context $context -Domain 'example.local' | Should -Be 'dc01.example.local'
        Get-DomainQueryServer -Context $context -Domain 'other.example' | Should -Be 'other.example'
    }

    It 'reports a single-DC forest as NotApplicable for replication rather than NoData' {
        Mock -ModuleName Replication -CommandName Invoke-ReadOnlyNativeTool -MockWith { [pscustomobject]@{ Available = $false; StdOut = @(); StdErr = @() } }
        Mock -ModuleName Replication -CommandName Get-ADReplicationPartnerMetadata -MockWith { }
        Mock -ModuleName Replication -CommandName Get-ADReplicationFailure -MockWith { }
        $context = New-TestContext
        $context.Environment.DomainControllers = @(New-TestDcDescriptor -Name 'DC01')
        $rows = @(Get-ReplicationInventory -Context $context)
        $rows.Count | Should -Be 1
        $rows[0].CollectionStatus | Should -Be 'NotApplicable'
        $rows[0].HealthStatus | Should -Be 'NotApplicable'
    }

    It 'still reports NoData for a DC without partners in a multi-DC forest' {
        Mock -ModuleName Replication -CommandName Invoke-ReadOnlyNativeTool -MockWith { [pscustomobject]@{ Available = $false; StdOut = @(); StdErr = @() } }
        Mock -ModuleName Replication -CommandName Get-ADReplicationPartnerMetadata -MockWith { }
        Mock -ModuleName Replication -CommandName Get-ADReplicationFailure -MockWith { }
        $context = New-TestContext
        $context.Environment.DomainControllers = @((New-TestDcDescriptor -Name 'DC01'), (New-TestDcDescriptor -Name 'DC02' -IPv4 '10.0.0.11'))
        $rows = @(Get-ReplicationInventory -Context $context)
        $rows.Count | Should -Be 2
        @($rows | Where-Object { $_.CollectionStatus -ne 'NoData' }).Count | Should -Be 0
    }

    It 'reports an LDAPS handshake refused by the DC as a Warning, not a collection failure' {
        Mock -ModuleName DomainControllers -CommandName Get-LdapsCertificate -MockWith { throw 'Exception calling "AuthenticateAsClient" with "1" argument(s): "Unable to write data to the transport connection: An existing connection was forcibly closed by the remote host."' }
        $context = New-TestContext
        $context.Environment.DomainControllers = @(New-TestDcDescriptor -Name 'DC01')
        $cert = @(Test-DomainControllerPorts -Context $context | Where-Object { $_.CheckType -eq 'LDAPSCertificate' })
        $cert.Count | Should -Be 1
        $cert[0].CollectionStatus | Should -Be 'Success'
        $cert[0].HealthStatus | Should -Be 'Warning'
        $cert[0].Detail | Should -Match 'no LDAPS'
    }

    It 'still reports other LDAPS errors as not assessed' {
        Mock -ModuleName DomainControllers -CommandName Get-LdapsCertificate -MockWith { throw 'Connection to port 636 timed out' }
        $context = New-TestContext
        $context.Environment.DomainControllers = @(New-TestDcDescriptor -Name 'DC01')
        $cert = @(Test-DomainControllerPorts -Context $context | Where-Object { $_.CheckType -eq 'LDAPSCertificate' })
        $cert[0].CollectionStatus | Should -Not -Be 'Success'
        $cert[0].HealthStatus | Should -Be 'NotAssessed'
    }
}

Describe 'AD Web Services server selection and fallbacks (first customer run)' {
    BeforeAll {
        $script:ServerDown = 'Unable to contact the server. This may be because this server does not exist, it is currently down, or it does not have the Active Directory Web Services running.'
        Mock -ModuleName Core -CommandName Test-TcpPortBatch -MockWith { foreach ($t in $Targets) { [pscustomobject]@{ ComputerName = $t.ComputerName; Port = [int]$t.Port; Reachable = $false; Method = 'TcpClient'; Detail = 'synthetic' } } }
    }

    It 'skips a DC whose TCP 9389 was closed in pre-flight and logs the DCs tried' {
        $context = New-TestContext
        $context.Environment.DomainControllers = @((New-TestDcDescriptor -Name 'DC01'), (New-TestDcDescriptor -Name 'DC02' -IPv4 '10.0.0.11'))
        $context.Environment.DomainControllers[0].AdwsReachable = $false
        Get-DomainQueryServer -Context $context -Domain 'example.local' | Should -Be 'dc02.example.local'
        Get-DomainQueryServerAttemptText -Context $context -Domain 'example.local' | Should -Match 'dc01\.example\.local .*9389'
        $context.AdwsUnavailable.ContainsKey('example.local') | Should -BeFalse
    }

    It 'skips a DC whose AD Web Services does not answer' {
        Mock -ModuleName Core -CommandName Get-ADRootDSE -ParameterFilter { $Server -eq 'dc01.example.local' } -MockWith { throw $script:ServerDown }
        $context = New-TestContext
        $context.Environment.DomainControllers = @((New-TestDcDescriptor -Name 'DC01'), (New-TestDcDescriptor -Name 'DC02' -IPv4 '10.0.0.11'))
        Get-DomainQueryServer -Context $context -Domain 'example.local' | Should -Be 'dc02.example.local'
        $context.FailedAdwsServers.ContainsKey('dc01.example.local') | Should -BeTrue
    }

    It 'flags the domain when no DC answers AD Web Services' {
        Mock -ModuleName Core -CommandName Get-ADRootDSE -MockWith { throw $script:ServerDown }
        $context = New-TestContext
        $context.Environment.DomainControllers = @((New-TestDcDescriptor -Name 'DC01'), (New-TestDcDescriptor -Name 'DC02' -IPv4 '10.0.0.11'))
        Get-DomainQueryServer -Context $context -Domain 'example.local' | Should -Be 'dc01.example.local'
        $context.AdwsUnavailable.ContainsKey('example.local') | Should -BeTrue
    }

    It 'retries a query on another DC when the first cannot be contacted, but not on other errors' {
        $context = New-TestContext
        $context.Environment.DomainControllers = @((New-TestDcDescriptor -Name 'DC01'), (New-TestDcDescriptor -Name 'DC02' -IPv4 '10.0.0.11'))
        $result = Invoke-AdQueryWithFailover -Context $context -Domain 'example.local' -Operation 'Test' -ScriptBlock { param($s) if ($s -eq 'dc01.example.local') { throw $script:ServerDown }; 'answered by ' + $s }
        $result.Success | Should -BeTrue
        $result.Result | Should -Be 'answered by dc02.example.local'
        @($result.ServersTried) | Should -Be @('dc01.example.local', 'dc02.example.local')

        $context = New-TestContext
        $context.Environment.DomainControllers = @((New-TestDcDescriptor -Name 'DC01'), (New-TestDcDescriptor -Name 'DC02' -IPv4 '10.0.0.11'))
        $denied = Invoke-AdQueryWithFailover -Context $context -Domain 'example.local' -ScriptBlock { param($s) throw 'Access is denied' }
        $denied.Success | Should -BeFalse
        @($denied.ServersTried).Count | Should -Be 1
        Get-ErrorCollectionStatus -ErrorRecord $denied.Error | Should -Be 'AccessDenied'
    }

    It 'reads trusts through LDAP when Get-ADTrust cannot reach AD Web Services' {
        Mock -ModuleName Trusts -CommandName Get-ADTrust -MockWith { throw $script:ServerDown }
        Mock -ModuleName Trusts -CommandName Invoke-ReadOnlyNativeTool -MockWith { [pscustomobject]@{ Available = $false; StdOut = @(); StdErr = @() } }
        Mock -ModuleName Trusts -CommandName Invoke-LdapSearch -MockWith {
            [pscustomobject]@{ name = 'partner.example'; trustPartner = 'partner.example'; flatName = 'PARTNER'; trustDirection = 3; trustType = 2; trustAttributes = 8; securityIdentifier = $null; 'msDS-SupportedEncryptionTypes' = 24; whenCreated = (Get-Date); whenChanged = (Get-Date); distinguishedName = 'CN=partner.example,CN=System,DC=example,DC=local' }
        }
        $context = New-TestContext
        $context.Environment.DomainControllers = @((New-TestDcDescriptor -Name 'DC01'), (New-TestDcDescriptor -Name 'DC02' -IPv4 '10.0.0.11'))
        $rows = @(Get-TrustInventory -Context $context)
        $rows.Count | Should -Be 1
        $rows[0].Source | Should -Match '^LDAP \(fallback\)'
        $rows[0].CollectionStatus | Should -Be 'Success'
        $rows[0].TrustCategory | Should -Be 'Forest'
        $rows[0].Direction | Should -Be 'BiDirectional'
        $issue = @($context.Issues | Where-Object { $_.Module -eq 'Trusts' })
        $issue.Count | Should -Be 1
        $issue[0].Severity | Should -Be 'Info'
        $issue[0].Message | Should -Match 'dc01\.example\.local'
        $issue[0].Message | Should -Match 'dc02\.example\.local'
    }

    It 'reads DC computer accounts through LDAP when Get-ADComputer cannot reach AD Web Services' {
        Mock -ModuleName StaleMetadata -CommandName Get-ADComputer -MockWith { throw $script:ServerDown }
        Mock -ModuleName StaleMetadata -CommandName Invoke-LdapSearch -MockWith {
            if ($SearchBase -like 'OU=Domain Controllers,*') { return }
            [pscustomobject]@{ name = 'DC01'; distinguishedName = 'CN=DC01,OU=Domain Controllers,DC=example,DC=local'; dNSHostName = 'dc01.example.local'; pwdLastSet = (Get-Date).AddDays(-3).ToFileTimeUtc(); lastLogonTimestamp = (Get-Date).AddDays(-1).ToFileTimeUtc(); primaryGroupID = 516; serverReferenceBL = 'CN=DC01,CN=Servers,CN=HQ,CN=Sites,CN=Configuration,DC=example,DC=local'; userAccountControl = 532480; operatingSystem = 'Windows Server 2022 Datacenter'; whenCreated = (Get-Date).AddYears(-1); whenChanged = (Get-Date) }
        }
        $accounts = Get-StaleDcComputerAccountsViaLdap -Domain 'example.local' -Server 'dc01.example.local'
        @($accounts.Computers).Count | Should -Be 1
        $accounts.Computers[0].Enabled | Should -BeTrue
        $accounts.Computers[0].PasswordLastSet | Should -BeOfType [datetime]
        [int]$accounts.Computers[0].primaryGroupID | Should -Be 516
    }

    It 'reads replication neighbors over RPC when Get-ADReplicationPartnerMetadata cannot reach the DC' {
        Mock -ModuleName Replication -CommandName Invoke-ReadOnlyNativeTool -MockWith { [pscustomobject]@{ Available = $false; StdOut = @(); StdErr = @() } }
        Mock -ModuleName Replication -CommandName Get-ADReplicationPartnerMetadata -MockWith { throw $script:ServerDown }
        Mock -ModuleName Replication -CommandName Get-ReplicationNeighborsViaRpc -MockWith {
            $partner = 'dc02.example.local'
            if ($HostName -eq 'dc02.example.local') { $partner = 'dc01.example.local' }
            [pscustomobject]@{ Server = $HostName; Partner = ''; PartnerHostName = $partner; Partition = 'DC=example,DC=local'; LastReplicationAttempt = (Get-Date).AddMinutes(-5); LastReplicationSuccess = (Get-Date).AddMinutes(-5); LastReplicationResult = 0; ConsecutiveReplicationFailures = 0; IntersiteTransportType = 'Rpc'; PartnerType = 'Inbound' }
        }
        $context = New-TestContext
        $context.Environment.DomainControllers = @((New-TestDcDescriptor -Name 'DC01'), (New-TestDcDescriptor -Name 'DC02' -IPv4 '10.0.0.11' -Site 'Branch1'))
        $context.Environment.DomainControllers[1].AdwsReachable = $false
        $rows = @(Get-ReplicationInventory -Context $context)
        $rows.Count | Should -Be 2
        @($rows | Where-Object { $_.CollectionStatus -ne 'Success' }).Count | Should -Be 0
        ($rows | Where-Object { $_.DestinationDC -eq 'DC01' }).SourceSite | Should -Be 'Branch1'
        ($rows | Where-Object { $_.DestinationDC -eq 'DC01' }).PrimarySource | Should -Match 'RPC'
        Should -Invoke -ModuleName Replication -CommandName Get-ADReplicationPartnerMetadata -Times 1 -Exactly
        @($context.Issues | Where-Object { $_.Severity -eq 'Warning' }).Count | Should -Be 0
    }
}

Describe 'Pre-flight FAIL' {
    BeforeAll {
        Register-FakeMocks
        $startScript = Join-Path -Path (Get-TestPackageRoot) -ChildPath 'Start-ActiveDirectoryCollector.ps1'
    }

    It 'stops before discovery and returns exit code 2 when the ActiveDirectory module is missing' {
        Mock -ModuleName PreFlight -CommandName Get-Module -ParameterFilter { $ListAvailable -and @($Name) -contains 'ActiveDirectory' } -MockWith { }
        Mock -ModuleName PreFlight -CommandName Get-ADForest -MockWith { throw 'Get-ADForest must not be called after a pre-flight FAIL' }
        $out = Join-Path -Path $TestDrive -ChildPath 'preflight-fail'
        & $startScript -OutputPath $out -NonInteractive *> $null
        $LASTEXITCODE | Should -Be 2
        Should -Invoke -ModuleName PreFlight -CommandName Get-ADForest -Times 0 -Exactly -Scope It
        $folder = @(Get-ChildItem -LiteralPath $out -Directory)[0].FullName
        $preflight = @(Import-Csv -LiteralPath (Join-Path -Path $folder -ChildPath '01-PreFlight-Results.csv'))
        @($preflight | Where-Object { $_.Result -eq 'FAIL' -and $_.Check -eq 'ActiveDirectory module available' }).Count | Should -Be 1
        $manifest = Get-Content -LiteralPath (Join-Path -Path $folder -ChildPath 'Collection-Manifest.json') -Raw | ConvertFrom-Json
        ($manifest.Files | Where-Object { $_.File -eq '05-Domain-Controllers.csv' }).Status | Should -Be 'NotTested'
        Test-Path -LiteralPath ($folder + '.zip') | Should -BeFalse
    }
}
