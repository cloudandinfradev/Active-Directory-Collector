#Requires -Version 5.1
<#
    Core and export tests: helper functions, status derivation, CSV/JSON encoding, column
    contracts and manifest hashes.
#>

BeforeAll {
    . (Join-Path -Path $PSScriptRoot -ChildPath 'Helpers\TestHelpers.ps1')
    Install-CommandStubs
    Import-CollectorModules
}

AfterAll {
    Remove-CommandStubs
}

Describe 'Name and address helpers' {
    It 'converts DNs and domain names' {
        ConvertTo-DomainNameFromDN -DistinguishedName 'CN=DC01,OU=Domain Controllers,DC=child,DC=example,DC=local' | Should -Be 'child.example.local'
        ConvertTo-DomainDN -DomainName 'example.local' | Should -Be 'DC=example,DC=local'
        Get-RdnValue -DistinguishedName 'CN=NTDS Settings,CN=DC01,CN=Servers,CN=HQ,CN=Sites,CN=Configuration,DC=example,DC=local' -Index 1 | Should -Be 'DC01'
        Get-RdnValue -DistinguishedName 'CN=NTDS Settings,CN=DC01,CN=Servers,CN=HQ,CN=Sites,CN=Configuration,DC=example,DC=local' -Index 3 | Should -Be 'HQ'
        Get-ShortHostName -HostName 'dc01.example.local' | Should -Be 'DC01'
        Get-ShortHostName -HostName '\\dc02.example.local' | Should -Be 'DC02'
    }

    It 'detects an orphaned FSMO owner' {
        Test-FsmoOwnerOrphaned -Value "CN=NTDS Settings\0ADEL:9f1a6c2e-0000-4000-8000-000000000001,CN=OLD,CN=Servers,CN=HQ,CN=Sites,CN=Configuration,DC=example,DC=local" | Should -BeTrue
        Test-FsmoOwnerOrphaned -Value 'CN=NTDS Settings,CN=DC01,CN=Servers,CN=HQ,CN=Sites,CN=Configuration,DC=example,DC=local' | Should -BeFalse
        Test-FsmoOwnerOrphaned -Value '' | Should -BeFalse
    }

    It 'converts a binary SID' {
        $bytes = [byte[]](1, 4, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0)
        ConvertTo-SidString -Bytes $bytes | Should -Be 'S-1-5-21-1-2-3'
        ConvertTo-SidString -Bytes 'S-1-5-32-544' | Should -Be 'S-1-5-32-544'
        # Get-ADTrust returns securityIdentifier as a SecurityIdentifier object.
        ConvertTo-SidString -Bytes ([pscustomobject]@{ Value = 'S-1-5-21-4015187352-3074399515-2717849508' } | Add-Member -MemberType ScriptMethod -Name ToString -Value { $this.Value } -Force -PassThru) | Should -Be 'S-1-5-21-4015187352-3074399515-2717849508'
    }

    It 'tests <Address> in <Subnet> as <Expected>' -TestCases @(
        @{ Address = '10.0.0.10'; Subnet = '10.0.0.0/24'; Expected = $true }
        @{ Address = '10.0.1.10'; Subnet = '10.0.0.0/24'; Expected = $false }
        @{ Address = '10.1.2.3'; Subnet = '10.0.0.0/8'; Expected = $true }
        @{ Address = '192.168.50.7'; Subnet = '192.168.50.0/23'; Expected = $true }
        @{ Address = '192.168.52.7'; Subnet = '192.168.50.0/23'; Expected = $false }
        @{ Address = '172.16.0.1'; Subnet = '0.0.0.0/0'; Expected = $true }
        @{ Address = '2001:db8::10'; Subnet = '2001:db8::/64'; Expected = $true }
        @{ Address = '2001:db8:0:1::10'; Subnet = '2001:db8::/64'; Expected = $false }
    ) {
        param($Address, $Subnet, $Expected)
        Test-IPAddressInSubnet -IPAddress $Address -Subnet $Subnet | Should -Be $Expected
    }

    It 'classifies loopback, private and public addresses' {
        Test-LoopbackAddress -IPAddress '127.0.0.1' | Should -BeTrue
        Test-LoopbackAddress -IPAddress '::1' | Should -BeTrue
        Test-LoopbackAddress -IPAddress '10.0.0.1' | Should -BeFalse
        Test-PrivateIPAddress -IPAddress '10.0.0.1' | Should -BeTrue
        Test-PrivateIPAddress -IPAddress '172.20.1.1' | Should -BeTrue
        Test-PrivateIPAddress -IPAddress '192.168.1.1' | Should -BeTrue
        Test-PrivateIPAddress -IPAddress '8.8.8.8' | Should -BeFalse
        Test-IPAddressString -Value '10.0.0.1' | Should -BeTrue
        Test-IPAddressString -Value 'dc01.example.local' | Should -BeFalse
    }

    It 'flattens values for CSV' {
        ConvertTo-FlatString -Value @('a', 'b') | Should -Be 'a; b'
        ConvertTo-FlatString -Value $true | Should -Be 'True'
        ConvertTo-FlatString -Value $null | Should -Be ''
        ConvertTo-FlatString -Value (New-Object -TypeName DateTime -ArgumentList 2026, 1, 2, 3, 4, 5, ([DateTimeKind]::Utc)) | Should -Be '2026-01-02T03:04:05Z'
    }

    It 'converts FILETIME and dates to ISO 8601 UTC' {
        ConvertFrom-FileTimeToIsoUtc -Value 0 | Should -Be ''
        ConvertFrom-FileTimeToIsoUtc -Value 9223372036854775807 | Should -Be ''
        ConvertFrom-FileTimeToIsoUtc -Value 133000000000000000 | Should -Match '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$'
        ConvertTo-IsoUtcString -Value $null | Should -Be ''
    }

    It 'reads properties from objects and dictionaries' {
        Get-PropertyValue -InputObject ([pscustomobject]@{ A = 1 }) -Name 'A' | Should -Be 1
        Get-PropertyValue -InputObject @{ A = 2 } -Name 'A' | Should -Be 2
        Get-PropertyValue -InputObject ([pscustomobject]@{ A = 1 }) -Name 'Missing' | Should -BeNullOrEmpty
    }
}

Describe 'Errors and status derivation' {
    It 'maps access denied errors to AccessDenied' {
        $exception = New-Object -TypeName System.UnauthorizedAccessException -ArgumentList 'Access is denied.'
        $record = New-Object -TypeName System.Management.Automation.ErrorRecord -ArgumentList $exception, 'Test', ([System.Management.Automation.ErrorCategory]::PermissionDenied), $null
        Get-ErrorCollectionStatus -ErrorRecord $record | Should -Be 'AccessDenied'
    }

    It 'maps other errors to Failed' {
        $exception = New-Object -TypeName System.Exception -ArgumentList 'The server is not operational.'
        $record = New-Object -TypeName System.Management.Automation.ErrorRecord -ArgumentList $exception, 'Test', ([System.Management.Automation.ErrorCategory]::NotSpecified), $null
        Get-ErrorCollectionStatus -ErrorRecord $record | Should -Be 'Failed'
    }

    It 'recognises not-found errors' {
        Test-NotFoundError -ErrorRecord (New-NotFoundError -Identity 'CN=x') | Should -BeTrue
        $exception = New-Object -TypeName System.Exception -ArgumentList 'boom'
        $record = New-Object -TypeName System.Management.Automation.ErrorRecord -ArgumentList $exception, 'Test', ([System.Management.Automation.ErrorCategory]::NotSpecified), $null
        Test-NotFoundError -ErrorRecord $record | Should -BeFalse
    }

    It 'derives <Expected> from <Statuses>' -TestCases @(
        @{ Statuses = @(); Expected = 'NoData' }
        @{ Statuses = @('Success', 'Success'); Expected = 'Success' }
        @{ Statuses = @('Success', 'NotApplicable'); Expected = 'Success' }
        @{ Statuses = @('Success', 'AccessDenied'); Expected = 'Partial' }
        @{ Statuses = @('AccessDenied'); Expected = 'AccessDenied' }
        @{ Statuses = @('NotAvailable', 'NotAvailable'); Expected = 'NotAvailable' }
        @{ Statuses = @('Failed', 'AccessDenied'); Expected = 'Failed' }
        @{ Statuses = @('Partial'); Expected = 'Partial' }
    ) {
        param($Statuses, $Expected)
        $records = @($Statuses | ForEach-Object { [pscustomobject]@{ CollectionStatus = $_ } })
        Get-SectionStatusFromRecords -Records $records | Should -Be $Expected
    }

    It 'contains a failing section and records an issue' {
        $context = New-TestContext
        Invoke-CollectorSection -Context $context -Section 'Sites' -Module 'SitesSubnets' -ScriptBlock { throw 'synthetic failure' }
        $context.SectionInfo.Sites.Status | Should -Be 'Failed'
        @($context.Data.Sites).Count | Should -Be 1
        $context.Data.Sites[0].CollectionStatus | Should -Be 'Failed'
        @($context.Issues).Count | Should -Be 1
        $context.Issues[0].Severity | Should -Be 'Error'
    }

    It 'creates records with the standard columns first and Detail last' {
        $context = New-TestContext
        $record = New-CollectorRecord -Context $context -Source 'Test' -Domain 'example.local' -SourceServer 'dc01.example.local' -Data ([ordered]@{ A = 1; B = 2 }) -Detail 'x'
        $names = @($record.PSObject.Properties | ForEach-Object { $_.Name })
        $names | Should -Be @('CollectionId', 'CollectedUtc', 'Forest', 'Domain', 'SourceServer', 'Source', 'CollectionStatus', 'A', 'B', 'Detail')
        $record.Forest | Should -Be 'example.local'
    }
}

Describe 'Export' {
    BeforeEach {
        $root = Join-Path -Path $TestDrive -ChildPath ('export-' + [guid]::NewGuid().ToString('N'))
        $context = New-TestContext -OutputRoot $root
        $folder = Initialize-CollectionOutputFolder -Context $context
    }

    It 'creates the collection folder under the output root' {
        $folder | Should -BeLike ($root + '*')
        Split-Path -Path $folder -Leaf | Should -Match '^ActiveDirectoryCollector-example\.local-\d{8}-\d{6}$'
        Test-Path -LiteralPath $folder -PathType Container | Should -BeTrue
    }

    It 'refuses a file path over the Windows path limit with a clear message' {
        $long = Join-Path -Path $folder -ChildPath (('a' * 40) + '\' + ('b' * 40) + '\' + ('c' * 40) + '\' + ('d' * 40) + '\' + ('e' * 40) + '\' + ('f' * 40) + '.txt')
        { Write-Utf8TextFile -Context $context -Path $long -Lines @('x') } | Should -Throw -ExpectedMessage '*over the Windows limit of 259*shorter -OutputPath*'
    }

    It 'reports whether the collection folder leaves enough room for file names' {
        (Get-OutputPathHeadroom -Folder 'C:\ADC-Output\ActiveDirectoryCollector-contoso1.local-20261208-125210').Sufficient | Should -BeTrue
        $deep = 'C:\ADCollector\Active-Directory-Collector-claude-project-thread-cyancq\Active-Directory-Collector-claude-project-thread-cyancq\Active-Directory-Collector\Output\ActiveDirectoryCollector-contoso1.local-20261208-125210'
        $room = Get-OutputPathHeadroom -Folder $deep
        $room.Sufficient | Should -BeFalse
        $room.FolderLength | Should -Be $deep.Length
    }

    It 'writes CSV headers when there are no records, with a UTF-8 BOM' {
        $path = Join-Path -Path $folder -ChildPath 'empty.csv'
        $null = Export-CollectorCsv -Context $context -Path $path -Columns @('A', 'B') -Records @()
        $bytes = [System.IO.File]::ReadAllBytes($path)
        $bytes[0] | Should -Be 0xEF
        $bytes[1] | Should -Be 0xBB
        $bytes[2] | Should -Be 0xBF
        (Get-Content -LiteralPath $path -TotalCount 1) | Should -Be '"A","B"'
    }

    It 'keeps the column order, flattens values and appends extra columns' {
        $path = Join-Path -Path $folder -ChildPath 'rows.csv'
        $rows = @([pscustomobject]@{ B = @('x', 'y'); A = 1; Extra = 'e' })
        $result = Export-CollectorCsv -Context $context -Path $path -Columns @('A', 'B') -Records $rows
        $result.ExtraColumns | Should -Be @('Extra')
        $csv = @(Import-Csv -LiteralPath $path)
        @($csv[0].PSObject.Properties | ForEach-Object { $_.Name }) | Should -Be @('A', 'B', 'Extra')
        $csv[0].B | Should -Be 'x; y'
    }

    It 'writes JSON and text without a BOM' {
        $path = Join-Path -Path $folder -ChildPath 'x.json'
        $null = Export-CollectorJson -Context $context -Path $path -InputObject ([ordered]@{ A = 1; Nested = @{ B = @(1, 2) } })
        $bytes = [System.IO.File]::ReadAllBytes($path)
        $bytes[0] | Should -Be ([byte][char]'{')
        (Get-Content -LiteralPath $path -Raw | ConvertFrom-Json).A | Should -Be 1
    }

    It 'every contract has unique numbered files and keys' {
        $definitions = @(Get-EvidenceFileDefinitions)
        $definitions.Count | Should -Be 24
        @($definitions | ForEach-Object { $_.File } | Sort-Object -Unique).Count | Should -Be 24
        @($definitions | ForEach-Object { $_.Key } | Sort-Object -Unique).Count | Should -Be 24
        foreach ($d in $definitions) { $d.File | Should -Match '^\d{2}-.+\.csv$' }
        $keys = @(Get-CollectionSectionKeys)
        foreach ($d in $definitions) { $keys | Should -Contain $d.Key }
    }

    It 'writes every evidence file and a manifest whose hashes match' {
        $context.Data.Sites = @(New-CollectorRecord -Context $context -Source 'Get-ADReplicationSite' -Data ([ordered]@{ SiteName = 'HQ' }))
        Add-RawEvidence -Context $context -RelativePath 'repadmin-replsummary.txt' -Lines @('line 1', 'line 2') -Source 'repadmin /replsummary' -Module 'Replication'
        $manifestPath = Export-CollectionEvidence -Context $context -ExitCode 0
        $manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
        $manifest.HashAlgorithm | Should -Be 'SHA256'
        foreach ($d in @(Get-EvidenceFileDefinitions)) {
            Test-Path -LiteralPath (Join-Path -Path $folder -ChildPath $d.File) | Should -BeTrue
        }
        foreach ($name in @('00-Collection-Metadata.json', '98-Collection-Sources.csv', '99-Collection-Issues.csv')) {
            Test-Path -LiteralPath (Join-Path -Path $folder -ChildPath $name) | Should -BeTrue
        }
        $present = @($manifest.Files | Where-Object { $_.SHA256 })
        $present.Count | Should -BeGreaterThan 25
        foreach ($entry in $present) {
            if ($entry.File -eq 'collection.log') { continue }
            $full = Join-Path -Path $folder -ChildPath ($entry.File -replace '/', '\')
            (Get-FileHash -LiteralPath $full -Algorithm SHA256).Hash | Should -Be $entry.SHA256
        }
        ($manifest.Files | Where-Object { $_.File -eq '08-Sites.csv' }).Records | Should -Be 1
        ($manifest.Files | Where-Object { $_.File -eq '09-Subnets.csv' }).Status | Should -Be 'NoData'
        ($manifest.Files | Where-Object { $_.File -eq 'Raw-Evidence/repadmin-showbackup.txt' }).Status | Should -Be 'NotAvailable'
        ($manifest.Files | Where-Object { $_.File -eq 'Raw-Evidence/repadmin-replsummary.txt' }).Status | Should -Be 'Success'
    }

    It 'marks unattempted areas NotTested for a pre-flight-only export' {
        $context.Data.PreFlight = @(New-CollectorRecord -Context $context -Source 'PreFlight' -Data ([ordered]@{ Order = 1; Check = 'x'; Result = 'PASS'; Impact = '' }))
        $manifestPath = Export-CollectionEvidence -Context $context -ExitCode 0 -PreFlightOnly
        $manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
        ($manifest.Files | Where-Object { $_.File -eq '01-PreFlight-Results.csv' }).Status | Should -Be 'Success'
        ($manifest.Files | Where-Object { $_.File -eq '05-Domain-Controllers.csv' }).Status | Should -Be 'NotTested'
    }

    It 'compresses the folder and writes the archive hash' {
        $null = Export-CollectionEvidence -Context $context -ExitCode 0
        $archive = New-EvidenceArchive -Context $context
        Test-Path -LiteralPath $archive.Path | Should -BeTrue
        (Get-FileHash -LiteralPath $archive.Path -Algorithm SHA256).Hash | Should -Be $archive.SHA256
        (Get-Content -LiteralPath ($archive.Path + '.sha256.txt')) | Should -Match ('^' + $archive.SHA256)
    }
}

Describe 'Console progress' {
    BeforeEach {
        Mock -ModuleName Logging -CommandName Write-Host -MockWith { }
        Mock -ModuleName Logging -CommandName Write-Progress -MockWith { }
    }

    It 'shows the area number, a progress bar and a done line for each area' {
        $context = New-TestContext
        Invoke-CollectorSection -Context $context -Section 'Forests' -Module 'Test' -ScriptBlock { New-CollectorRecord -Context $context -Source 'Test' } -DisplayName 'Forest' -Index 2 -Total 5
        Should -Invoke -ModuleName Logging -CommandName Write-Progress -Times 1 -Exactly -Scope It -ParameterFilter { $Id -eq 1 -and -not $Completed -and $Status -eq 'Area 2 of 5: Forest' }
        Should -Invoke -ModuleName Logging -CommandName Write-Host -Times 1 -Exactly -Scope It -ParameterFilter { [string]$Object -like '*`[2/5`] Forest...' }
        Should -Invoke -ModuleName Logging -CommandName Write-Host -Times 1 -Exactly -Scope It -ParameterFilter { [string]$Object -like '*done: 1 row(s), Success,*' }
    }

    It 'shows which DC an area is working on' {
        $context = New-TestContext
        Write-CollectorItemProgress -Context $context -Activity 'Running dcdiag' -Item 'dc01.example.local' -Index 1 -Total 2
        Should -Invoke -ModuleName Logging -CommandName Write-Progress -Times 1 -Exactly -Scope It -ParameterFilter { $Id -eq 2 -and $Activity -eq 'Running dcdiag' -and $Status -eq 'dc01.example.local (1 of 2)' }
        Should -Invoke -ModuleName Logging -CommandName Write-Host -Times 1 -Exactly -Scope It -ParameterFilter { [string]$Object -like '*Running dcdiag: dc01.example.local (1 of 2)' }
    }

    It 'stays silent with -Quiet' {
        $context = New-TestContext -Options @{ Quiet = $true }
        Invoke-CollectorSection -Context $context -Section 'Forests' -Module 'Test' -ScriptBlock { New-CollectorRecord -Context $context -Source 'Test' } -DisplayName 'Forest' -Index 1 -Total 5
        Write-CollectorItemProgress -Context $context -Activity 'Running dcdiag' -Item 'dc01.example.local' -Index 1 -Total 2
        Write-CollectorStatus -Context $context -Message 'hello'
        Should -Invoke -ModuleName Logging -CommandName Write-Host -Times 0 -Exactly -Scope It
        Should -Invoke -ModuleName Logging -CommandName Write-Progress -Times 0 -Exactly -Scope It -ParameterFilter { -not $Completed }
    }

    It 'shows a heartbeat while a native tool runs and clears it afterwards' {
        $ping = Join-Path -Path $env:SystemRoot -ChildPath 'System32\PING.EXE'
        $result = Invoke-NativeProcess -FilePath $ping -Arguments @('-n', '4', '127.0.0.1') -TimeoutSeconds 60
        $result.ExitCode | Should -Be 0
        $result.TimedOut | Should -BeFalse
        Should -Invoke -ModuleName Logging -CommandName Write-Progress -Scope It -ParameterFilter { $Id -eq 3 -and -not $Completed -and $Activity -eq 'Running PING.EXE' -and $Status -like '*s elapsed*' }
        Should -Invoke -ModuleName Logging -CommandName Write-Progress -Times 1 -Exactly -Scope It -ParameterFilter { $Id -eq 3 -and $Completed }
    }
}
