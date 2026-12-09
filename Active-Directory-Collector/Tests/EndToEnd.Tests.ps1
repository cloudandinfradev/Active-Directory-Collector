#Requires -Version 5.1
<#
    End-to-end run of Start-ActiveDirectoryCollector.ps1 against the synthetic forest
    example.local (all AD, DNS, CIM, event log, DNS lookup, TCP and native-tool calls are
    fakes). Checks the exit code, every evidence file, the manifest hashes, the archive
    and the expected findings in the synthetic data.

    Set ADVC_SAMPLE_OUTPUT to a folder to keep the synthetic output (CI uploads it as the
    sample evidence package).
#>

BeforeAll {
    . (Join-Path -Path $PSScriptRoot -ChildPath 'Helpers\TestHelpers.ps1')
    Install-FakeEnvironment
    Import-CollectorModules
    $startScript = Join-Path -Path (Get-TestPackageRoot) -ChildPath 'Start-ActiveDirectoryCollector.ps1'

    # Reads one evidence CSV from $folder (set in the Describe block).
    function Import-EvidenceCsv {
        param([string]$Name)
        @(Import-Csv -LiteralPath (Join-Path -Path $folder -ChildPath $Name))
    }
}

AfterAll {
    Remove-FakeEnvironment
}

Describe 'Full collection against the synthetic forest' {
    BeforeAll {
        Register-FakeMocks
        $outRoot = Join-Path -Path $TestDrive -ChildPath 'full'
        if ($env:ADVC_SAMPLE_OUTPUT) { $outRoot = $env:ADVC_SAMPLE_OUTPUT }
        & $startScript -OutputPath $outRoot -NonInteractive *> $null
        $exitCode = $LASTEXITCODE
        $folder = @(Get-ChildItem -LiteralPath $outRoot -Directory | Where-Object { $_.Name -like 'ActiveDirectoryCollector-example.local-*' } | Sort-Object -Property LastWriteTime -Descending)[0].FullName
        $manifest = Get-Content -LiteralPath (Join-Path -Path $folder -ChildPath 'Collection-Manifest.json') -Raw | ConvertFrom-Json
    }

    It 'completes with warnings (exit code 1)' {
        $exitCode | Should -Be 1
    }

    It 'writes every numbered evidence file, the metadata, sources, issues and log' {
        foreach ($definition in @(Get-EvidenceFileDefinitions)) {
            Test-Path -LiteralPath (Join-Path -Path $folder -ChildPath $definition.File) | Should -BeTrue -Because $definition.File
        }
        foreach ($name in @('00-Collection-Metadata.json', '98-Collection-Sources.csv', '99-Collection-Issues.csv', 'collection.log', 'Collection-Manifest.json')) {
            Test-Path -LiteralPath (Join-Path -Path $folder -ChildPath $name) | Should -BeTrue -Because $name
        }
    }

    It 'records a SHA-256 hash that matches every file except the live log' {
        foreach ($entry in @($manifest.Files | Where-Object { $_.SHA256 -and $_.File -ne 'collection.log' })) {
            $full = Join-Path -Path $folder -ChildPath ($entry.File -replace '/', '\')
            (Get-FileHash -LiteralPath $full -Algorithm SHA256).Hash | Should -Be $entry.SHA256 -Because $entry.File
        }
    }

    It 'records raw evidence in the manifest and no longer runs Windows Server Backup checks' {
        @($manifest.Files | Where-Object { $_.File -like '*wbadmin*' }).Count | Should -Be 0
        @(Import-EvidenceCsv '13-AD-Backup-Metadata.csv' | Where-Object { $_.RecordType -like 'WindowsServerBackup*' }).Count | Should -Be 0
        Should -Invoke -ModuleName NativeTools -CommandName Invoke-NativeProcess -Times 0 -Exactly -ParameterFilter { $FilePath -like '*wbadmin*' } -Scope Describe
        ($manifest.Files | Where-Object { $_.File -eq 'Raw-Evidence/repadmin-showrepl.csv' }).Status | Should -Be 'Success'
    }

    It 'compresses the folder and writes the archive hash' {
        $zip = $folder + '.zip'
        Test-Path -LiteralPath $zip | Should -BeTrue
        $line = Get-Content -LiteralPath ($zip + '.sha256.txt') -TotalCount 1
        $line | Should -Match ('^' + (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash)
    }

    It 'writes the metadata' {
        $metadata = Get-Content -LiteralPath (Join-Path -Path $folder -ChildPath '00-Collection-Metadata.json') -Raw | ConvertFrom-Json
        $metadata.Forest | Should -Be 'example.local'
        $metadata.ExitCode | Should -Be 1
        $metadata.DomainControllerCount | Should -Be 4
        @($metadata.Sections).Count | Should -Be 25
    }

    It 'inventories the forest and both domains' {
        (Import-EvidenceCsv '02-Forest-Inventory.csv')[0].ForestFunctionalLevel | Should -Be 'Windows Server 2016'
        $domains = Import-EvidenceCsv '03-Domain-Inventory.csv'
        @($domains | ForEach-Object { $_.DNSRoot } | Sort-Object) | Should -Be @('child.example.local', 'example.local')
    }

    It 'lists the four DCs and the stale server object in the Sites container' {
        $dcs = Import-EvidenceCsv '05-Domain-Controllers.csv'
        @($dcs | Where-Object { $_.DiscoverySource -eq 'Get-ADDomainController' }).Count | Should -Be 4
        @($dcs | Where-Object { $_.DiscoverySource -eq 'Sites container only' -and $_.Name -eq 'OLDDC' }).Count | Should -Be 1
        ($dcs | Where-Object { $_.Name -eq 'CDC01' }).CimStatus | Should -Be 'AccessDenied'
    }

    It 'reports the stale DC metadata left by OLDDC and suggests the cleanup without running it' {
        $stale = Import-EvidenceCsv '25-Stale-DC-Metadata.csv'
        $old = $stale | Where-Object { $_.CheckType -eq 'DomainController' -and $_.Name -eq 'OLDDC' }
        $old.Finding | Should -Be 'OrphanedNtdsSettings'
        $old.HealthStatus | Should -Be 'Warning'
        $old.SuggestedCleanup | Should -Match 'metadata cleanup'
        @($stale | Where-Object { $_.CheckType -eq 'DomainController' -and $_.Name -in @('DC01', 'DC02', 'RODC01', 'CDC01') -and $_.HealthStatus -ne 'Healthy' }).Count | Should -Be 0
        $old.Source | Should -Match 'Replication section'
        @($stale | Where-Object { $_.CheckType -eq 'DnsRecord' -and $_.Finding -eq 'StaleDsaCname' }).Count | Should -Be 1
        @($stale | Where-Object { $_.CheckType -eq 'SysvolMember' -and $_.Name -eq 'OLDDC' }).Count | Should -Be 1
        ($stale | Where-Object { $_.CheckType -eq 'FsmoRole' }).Finding | Should -Be 'OrphanedFsmoRole'
        Should -Invoke -ModuleName NativeTools -CommandName Invoke-NativeProcess -Times 0 -Exactly -ParameterFilter { $FilePath -like '*ntdsutil*' -or (@($Arguments) -join ' ') -match '/recorddelete|/zonedelete' } -Scope Describe
    }

    It 'flags the orphaned Infrastructure Master in the child domain' {
        $fsmo = Import-EvidenceCsv '06-FSMO-Role-Holders.csv'
        $infra = $fsmo | Where-Object { $_.Domain -eq 'child.example.local' -and $_.Role -like 'Infrastructure*' }
        $infra.IsOrphaned | Should -Be 'True'
        $infra.HealthStatus | Should -Be 'Critical'
    }

    It 'reports the RC4-only partner trust and queries secure channels with sc_query only' {
        $trusts = Import-EvidenceCsv '07-Trusts-Full.csv'
        ($trusts | Where-Object { $_.TargetDomain -eq 'partner.example' }).RC4OnlyIndicator | Should -Be 'True'
        @($trusts | ForEach-Object { $_.ValidationMethod } | Sort-Object -Unique) | Should -Be @('nltest /server:<DC> /sc_query:<TrustedDomain>')
        Should -Invoke -ModuleName NativeTools -CommandName Invoke-NativeProcess -Times 0 -Exactly -ParameterFilter { (@($Arguments) -join ' ') -match '/sc_verify|/sc_reset|/verify' } -Scope Describe
    }

    It 'names the trust category and reports external trusts as non-transitive' {
        $trusts = Import-EvidenceCsv '07-Trusts-Full.csv'
        $partner = $trusts | Where-Object { $_.TargetDomain -eq 'partner.example' }
        $partner.TrustCategory | Should -Be 'External'
        $partner.Transitive | Should -Be 'False'
        $child = $trusts | Where-Object { $_.TargetDomain -eq 'child.example.local' }
        $child.TrustCategory | Should -Be 'ParentChild'
        $child.Transitive | Should -Be 'True'
        ($trusts | Where-Object { $_.SourceDomain -eq 'child.example.local' }).TrustCategory | Should -Be 'ParentChild'
    }

    It 'keeps the raw Get-ADTrust output as JSON for each domain' {
        foreach ($domain in @('example.local', 'child.example.local')) {
            $entry = $manifest.Files | Where-Object { $_.File -eq ('Raw-Evidence/Get-ADTrust/' + $domain + '.json') }
            $entry.Status | Should -Be 'Success'
            $raw = @(Get-Content -LiteralPath (Join-Path -Path $folder -ChildPath ('Raw-Evidence\Get-ADTrust\' + $domain + '.json')) -Raw | ConvertFrom-Json | ForEach-Object { $_ })
            $raw.Count | Should -BeGreaterThan 0
        }
        $root = @(Get-Content -LiteralPath (Join-Path -Path $folder -ChildPath 'Raw-Evidence\Get-ADTrust\example.local.json') -Raw | ConvertFrom-Json | ForEach-Object { $_ })
        ($root | Where-Object { $_.Target -eq 'partner.example' }).TrustAttributes | Should -Be 4
    }

    It 'keeps raw JSON evidence for every cmdlet, CIM and probe source' {
        $expected = @('PreFlight-Host.json', 'PreFlight-AD.json', 'Get-ADForest.json', 'Get-ADDomain/*.json', 'Get-ADDomainController/*.json', 'DC-Details/*.json',
            'Sites-Server-Objects.json', 'FSMO-Role-Objects.json', 'Get-ADReplicationSite.json', 'Get-ADReplicationSubnet.json', 'Get-ADReplicationSiteLink.json',
            'ReplPartners/*.json', 'Get-ADReplicationAttributeMetadata-dSASignature.json', 'Get-ADOptionalFeature.json', 'Get-ADObject-DirectoryService.json',
            'DNS/*.json', 'DnsLocator/*.json', 'SYSVOL/*.json', 'DC-Port-Checks.json', 'StaleMetadata/*.json')
        foreach ($pattern in $expected) {
            @($manifest.Files | Where-Object { $_.File -like ('Raw-Evidence/' + $pattern) -and $_.Status -eq 'Success' }).Count | Should -BeGreaterThan 0 -Because $pattern
        }
        foreach ($entry in @($manifest.Files | Where-Object { $_.File -like 'Raw-Evidence/*.json' })) {
            $text = Get-Content -LiteralPath (Join-Path -Path $folder -ChildPath ($entry.File -replace '/', '\')) -Raw
            { $null = $text | ConvertFrom-Json } | Should -Not -Throw -Because $entry.File
        }
    }

    It 'reports trust source domains as DNS names even though Get-ADTrust returns a DN' {
        $trusts = Import-EvidenceCsv '07-Trusts-Full.csv'
        @($trusts | Where-Object { $_.SourceDomain -match '^DC=' -or $_.RelationshipKey -match 'dc=' }).Count | Should -Be 0
        ($trusts | Where-Object { $_.TargetDomain -eq 'partner.example' }).SourceDomain | Should -Be 'example.local'
    }

    It 'names a Domain Controller, never a bare domain name, in SourceServer' {
        $domainNames = @('example.local', 'child.example.local')
        $offenders = @()
        foreach ($csv in @(Get-ChildItem -LiteralPath $folder -Filter '*.csv' -File)) {
            foreach ($row in @(Import-Csv -LiteralPath $csv.FullName)) {
                $value = [string]$row.SourceServer
                if ($value -and $domainNames -contains $value.ToLowerInvariant()) { $offenders += ($csv.Name + ': ' + $value + ' (' + [string]$row.Source + ')') }
            }
        }
        ($offenders | Sort-Object -Unique) -join [Environment]::NewLine | Should -BeNullOrEmpty
    }

    It 'reports the domain FSMO roles with the DC that answered as SourceServer' {
        $fsmo = Import-EvidenceCsv '06-FSMO-Role-Holders.csv'
        ($fsmo | Where-Object { $_.Domain -eq 'example.local' -and $_.Role -eq 'PDCEmulator' }).SourceServer | Should -Be 'dc01.example.local'
        ($fsmo | Where-Object { $_.Domain -eq 'child.example.local' -and $_.Role -eq 'RIDMaster' }).SourceServer | Should -Be 'cdc01.child.example.local'
    }

    It 'queries the domain naming contexts for backup metadata through a DC, not the domain name' {
        $backup = Import-EvidenceCsv '13-AD-Backup-Metadata.csv'
        $domainRows = @($backup | Where-Object { $_.NamingContext -eq 'DC=example,DC=local' -or $_.NamingContext -eq 'DC=child,DC=example,DC=local' })
        $domainRows.Count | Should -Be 2
        $ncRows = @($backup | Where-Object { $_.RecordType -eq 'ADNamingContextBackup' })
        $ncRows.Count | Should -Be 7
        @($ncRows | ForEach-Object { $_.NamingContext.ToLowerInvariant() } | Sort-Object -Unique).Count | Should -Be 7
        @($domainRows | Where-Object { $_.CollectionStatus -ne 'Success' -or $_.QueriedServer -notmatch '^[^.]+\.' -or $_.QueriedServer -in @('example.local', 'child.example.local') }).Count | Should -Be 0 -Because ($domainRows | Format-List | Out-String)
    }

    It 'builds only allow-listed native command lines (none refused)' {
        $refused = @(Get-Content -LiteralPath (Join-Path -Path $folder -ChildPath 'collection.log') | Where-Object { $_ -match 'Refused native command' })
        ($refused -join [Environment]::NewLine) | Should -BeNullOrEmpty
        ($manifest.Files | Where-Object { $_.File -eq 'Raw-Evidence/nltest-dsgetdc-example.local-pdc.txt' }).Status | Should -Be 'Success'
        @($manifest.Files | Where-Object { $_.File -like 'Raw-Evidence/nltest-sc_query/*' }).Count | Should -BeGreaterThan 0
        @($manifest.Files | Where-Object { $_.File -like 'Raw-Evidence/w32tm/*' }).Count | Should -BeGreaterThan 7
    }

    It 'never runs a prohibited native command line' {
        Should -Invoke -ModuleName NativeTools -CommandName Invoke-NativeProcess -Times 0 -Exactly -ParameterFilter { (@($Arguments) -join ' ') -match '/syncall|/replicate|/kcc|/fix|/resync|/setglobalstate|/clearcache|/config ' } -Scope Describe
    }

    It 'detects DFSR in the root domain and FRS in the child domain' {
        $sysvol = Import-EvidenceCsv '20-SYSVOL-Replication.csv'
        ($sysvol | Where-Object { $_.RecordType -eq 'DomainMigrationState' -and $_.Domain -eq 'example.local' }).ReplicationMechanism | Should -Be 'DFSR'
        ($sysvol | Where-Object { $_.RecordType -eq 'DomainMigrationState' -and $_.Domain -eq 'child.example.local' }).ReplicationMechanism | Should -Be 'FRS'
    }

    It 'reports the failing replication link and the failed dcdiag test' {
        $replication = Import-EvidenceCsv '11-Replication-Summary.csv'
        @($replication | Where-Object { $_.CollectionStatus -eq 'Success' -and $_.SourceServer -notmatch '\.' }).Count | Should -Be 0 -Because 'SourceServer should be the DC host name, not its short name'
        @($replication | Where-Object { $_.DestinationDC -like 'DC02*' -and [int]$_.ConsecutiveFailures -gt 0 }).Count | Should -BeGreaterThan 0
        $dcdiag = Import-EvidenceCsv '12-DCDiag-Summary.csv'
        @($dcdiag | Where-Object { $_.DomainController -eq 'dc02.example.local' -and $_.Test -eq 'SystemLog' -and $_.Result -eq 'Failed' }).Count | Should -Be 1
        $kcc = @($dcdiag | Where-Object { $_.DomainController -eq 'rodc01.example.local' -and $_.Test -eq 'KccEvent' })
        $kcc.Count | Should -Be 1
        $kcc[0].Result | Should -Be 'CouldNotQuery'
        $kcc[0].HealthStatus | Should -Be 'NotAssessed'
        $kcc[0].CollectionStatus | Should -Be 'Failed'
    }

    It 'reports the time and DNS client observations' {
        $time = Import-EvidenceCsv '21-DC-Time-Configuration.csv'
        $rodc = $time | Where-Object { $_.DomainController -eq 'rodc01.example.local' }
        $rodc.TimeSource | Should -Be 'Local CMOS Clock' -Because ($time | Format-List | Out-String)
        $rodc.HealthStatus | Should -Be 'Observation'
        $client = Import-EvidenceCsv '22-DC-DNS-Client-Settings.csv'
        ($client | Where-Object { $_.DomainController -eq 'dc01.example.local' }).Observations | Should -Match 'Loopback address listed first'
        ($client | Where-Object { $_.DomainController -eq 'rodc01.example.local' }).Observations | Should -Match 'Public resolver configured: 8\.8\.8\.8'
    }

    It 'finds the stale locator record' {
        $locator = Import-EvidenceCsv '23-DC-Locator-SRV-Checks.csv'
        @($locator | Where-Object { $_.ExtraTargets -match 'olddc\.example\.local' }).Count | Should -BeGreaterThan 0
    }

    It 'records the expired LDAPS certificate as Critical' {
        $ports = Import-EvidenceCsv '24-DC-Port-and-LDAPS-Checks.csv'
        @($ports | Where-Object { $_.DomainController -eq 'cdc01.child.example.local' -and $_.CertDaysRemaining -ne '' -and $_.HealthStatus -eq 'Critical' }).Count | Should -BeGreaterThan 0
    }

    It 'writes the issues file with its header even when the problems were recorded as row statuses' {
        (Get-Content -LiteralPath (Join-Path -Path $folder -ChildPath '99-Collection-Issues.csv') -TotalCount 1) | Should -Match '^"CollectionId","TimestampUtc","Module"'
    }
}

Describe 'Validate only' {
    BeforeAll {
        Register-FakeMocks
        Mock -ModuleName ForestDomain -CommandName Get-ADForest -MockWith { throw 'Get-ADForest must not be called by -ValidateOnly collection' }
    }

    It 'writes only the pre-flight results and returns 1 when there are warnings' {
        $out = Join-Path -Path $TestDrive -ChildPath 'validate'
        & $startScript -OutputPath $out -ValidateOnly *> $null
        $LASTEXITCODE | Should -Be 1
        $folder = @(Get-ChildItem -LiteralPath $out -Directory)[0].FullName
        @(Import-Csv -LiteralPath (Join-Path -Path $folder -ChildPath '01-PreFlight-Results.csv')).Count | Should -BeGreaterThan 5
        @(Import-Csv -LiteralPath (Join-Path -Path $folder -ChildPath '02-Forest-Inventory.csv')).Count | Should -Be 0
        (Get-Content -LiteralPath (Join-Path -Path $folder -ChildPath '02-Forest-Inventory.csv') -TotalCount 1) | Should -Match '^"CollectionId"'
        Test-Path -LiteralPath ($folder + '.zip') | Should -BeFalse
        Should -Invoke -ModuleName ForestDomain -CommandName Get-ADForest -Times 0 -Exactly -Scope It
    }
}
