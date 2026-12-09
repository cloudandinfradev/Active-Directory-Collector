#Requires -Version 5.1
<#
    Single-script build tests: Build\Build-SingleScript.ps1 produces one self-contained,
    parseable script with the same help and parameters, and running it against the
    synthetic forest gives the same exit code, files, statuses and record counts as the
    modular script.
#>

BeforeAll {
    . (Join-Path -Path $PSScriptRoot -ChildPath 'Helpers\TestHelpers.ps1')
    Install-FakeEnvironment
    Import-CollectorModules

    $packageRoot = Get-TestPackageRoot
    $modularScript = Join-Path -Path $packageRoot -ChildPath 'Start-ActiveDirectoryCollector.ps1'
    $moduleNames = @('Logging', 'Core', 'NativeTools', 'Export', 'DomainControllers', 'PreFlight', 'ForestDomain', 'FSMO', 'Trusts',
        'SitesSubnets', 'Replication', 'Diagnostics', 'Backup', 'SysvolTime', 'DNS', 'StaleMetadata')

    $buildFolder = Join-Path -Path ([System.IO.Path]::GetTempPath()) -ChildPath ('advc-bundle-' + [guid]::NewGuid().ToString('N'))
    $bundlePath = Join-Path -Path $buildFolder -ChildPath 'Start-ActiveDirectoryCollector.ps1'
    $buildResult = & (Join-Path -Path $packageRoot -ChildPath 'Build\Build-SingleScript.ps1') -OutputPath $bundlePath 6> $null
    $bundleText = [System.IO.File]::ReadAllText($bundlePath)

    # Summarises one run: exit code, manifest entries and per-row statuses of every CSV.
    function Get-RunSummary {
        param([string]$OutputRoot, [int]$ExitCode, [string]$Console)
        if (-not (Test-Path -LiteralPath $OutputRoot)) {
            Write-Host $Console
            return [pscustomobject]@{ ExitCode = $ExitCode; Files = @(); Rows = @{}; Zip = $false; Console = $Console }
        }
        $folder = @(Get-ChildItem -LiteralPath $OutputRoot -Directory | Where-Object { $_.Name -like 'ActiveDirectoryCollector-*' })[0].FullName
        $manifest = Get-Content -LiteralPath (Join-Path -Path $folder -ChildPath 'Collection-Manifest.json') -Raw | ConvertFrom-Json
        $files = @($manifest.Files | Where-Object { $_.File -ne 'collection.log' } | ForEach-Object { $_.File + ' | ' + $_.Status + ' | ' + $_.Records })
        $rows = @{}
        foreach ($csv in @(Get-ChildItem -LiteralPath $folder -Filter '*.csv' -File)) {
            $rows[$csv.Name] = @(Import-Csv -LiteralPath $csv.FullName | ForEach-Object {
                    $health = ''
                    if ($_.PSObject.Properties['HealthStatus']) { $health = $_.HealthStatus }
                    $status = ''
                    if ($_.PSObject.Properties['CollectionStatus']) { $status = $_.CollectionStatus }
                    $status + ' | ' + $health
                })
        }
        [pscustomobject]@{ ExitCode = $ExitCode; Files = $files; Rows = $rows; Zip = (Test-Path -LiteralPath ($folder + '.zip')); Console = $Console }
    }
}

AfterAll {
    foreach ($name in $moduleNames) { Remove-Module -Name ('ADVC.' + $name) -Force -ErrorAction SilentlyContinue }
    Remove-FakeEnvironment
    $global:ADVCModularSummary = $null
    if ($buildFolder -and (Test-Path -LiteralPath $buildFolder)) { Remove-Item -LiteralPath $buildFolder -Recurse -Force }
}

Describe 'Single-script build' {
    It 'writes the bundle and its SHA-256' {
        Test-Path -LiteralPath $bundlePath | Should -BeTrue
        $buildResult.SHA256 | Should -Be (Get-FileHash -LiteralPath $bundlePath -Algorithm SHA256).Hash
        (Get-Content -LiteralPath ($bundlePath + '.sha256.txt')) | Should -Match ('^' + $buildResult.SHA256)
    }

    It 'is UTF-8 with BOM, ready for Authenticode signing' {
        $bytes = [System.IO.File]::ReadAllBytes($bundlePath)
        @($bytes[0], $bytes[1], $bytes[2]) | Should -Be @(0xEF, 0xBB, 0xBF)
    }

    It 'parses without errors' {
        $tokens = $null
        $errors = $null
        $null = [System.Management.Automation.Language.Parser]::ParseFile($bundlePath, [ref]$tokens, [ref]$errors)
        @($errors).Count | Should -Be 0
    }

    It 'needs no Modules or Config folder' {
        $bundleText | Should -Not -Match 'Join-Path -Path \$PSScriptRoot -ChildPath ''[A-Za-z]+\.psm1'''
        $bundleText | Should -Not -Match 'Join-Path -Path \$PSScriptRoot -ChildPath ''Modules'''
        $bundleText | Should -Not -Match 'Config\\SafetyAllowList\.psd1'''
        foreach ($name in $moduleNames) { $bundleText | Should -Match ("New-Module -Name 'ADVC\." + $name + "'") }
    }

    It 'contains every function of the modular sources' {
        $tokens = $null
        $errors = $null
        $bundleAst = [System.Management.Automation.Language.Parser]::ParseFile($bundlePath, [ref]$tokens, [ref]$errors)
        $bundled = @($bundleAst.FindAll({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true) | ForEach-Object { $_.Name })
        foreach ($name in $moduleNames) {
            $moduleAst = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path -Path $packageRoot -ChildPath ('Modules\' + $name + '.psm1')), [ref]$tokens, [ref]$errors)
            foreach ($fn in $moduleAst.FindAll({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)) {
                $bundled | Should -Contain $fn.Name
            }
        }
    }

    It 'embeds the same allow-list as Config\SafetyAllowList.psd1' {
        $source = Import-PowerShellDataFile -Path (Join-Path -Path $packageRoot -ChildPath 'Config\SafetyAllowList.psd1')
        $bundleText.IndexOf('$script:AllowListCache = $(') | Should -BeGreaterThan 0
        $bundleText.Contains('$script:AllowListCache = $null') | Should -BeFalse
        $bundleText.Contains('Import-PowerShellDataFile -Path $Path') | Should -BeTrue
        $source.NativeTools.Keys.Count | Should -BeGreaterThan 5
        foreach ($tool in $source.NativeTools.Keys) {
            foreach ($pattern in @($source.NativeTools[$tool].Allowed)) { $bundleText.Contains($pattern) | Should -BeTrue -Because $pattern }
        }
    }

    It 'keeps the help and parameters of the modular script' {
        (Get-Help -Name $bundlePath).Synopsis | Should -Be (Get-Help -Name $modularScript).Synopsis
        $common = @([System.Management.Automation.PSCmdlet]::CommonParameters) + @([System.Management.Automation.PSCmdlet]::OptionalCommonParameters)
        $bundleParameters = @((Get-Command -Name $bundlePath).Parameters.Keys | Where-Object { $common -notcontains $_ } | Sort-Object)
        $modularParameters = @((Get-Command -Name $modularScript).Parameters.Keys | Where-Object { $common -notcontains $_ } | Sort-Object)
        $bundleParameters | Should -Be $modularParameters
    }
}

Describe 'Modular script run (reference)' {
    BeforeAll {
        Register-FakeMocks
        $out = Join-Path -Path $TestDrive -ChildPath 'modular'
        $console = & $modularScript -OutputPath $out -NonInteractive *>&1 | Out-String
        $global:ADVCModularSummary = Get-RunSummary -OutputRoot $out -ExitCode $LASTEXITCODE -Console $console
    }

    It 'completes' {
        $global:ADVCModularSummary.ExitCode | Should -Be 1
    }
}

Describe 'Bundled script run' {
    BeforeAll {
        # Unload the modular modules and load the bundled ones from the bundle's own module
        # region, so the mocks can be registered on them before the bundled script runs.
        foreach ($name in $moduleNames) { Remove-Module -Name $name -Force -ErrorAction SilentlyContinue }
        $regionStart = $bundleText.IndexOf('# region BundledModules')
        $regionEnd = $bundleText.IndexOf('# endregion BundledModules')
        . ([scriptblock]::Create($bundleText.Substring($regionStart, $regionEnd - $regionStart)))
        Register-FakeMocks -ModulePrefix 'ADVC.'

        $out = Join-Path -Path $TestDrive -ChildPath 'bundled'
        $console = & $bundlePath -OutputPath $out -NonInteractive *>&1 | Out-String
        $bundledSummary = Get-RunSummary -OutputRoot $out -ExitCode $LASTEXITCODE -Console $console
        $modularSummary = $global:ADVCModularSummary
    }

    It 'loaded the bundled modules, not the modular ones' {
        foreach ($name in $moduleNames) {
            Get-Module -Name ('ADVC.' + $name) | Should -Not -BeNullOrEmpty
            Get-Module -Name $name | Should -BeNullOrEmpty
        }
    }

    It 'returns the same exit code' {
        $bundledSummary.ExitCode | Should -Be $modularSummary.ExitCode -Because $bundledSummary.Console
    }

    It 'writes the same files with the same status and record count' {
        ($bundledSummary.Files -join [Environment]::NewLine) | Should -Be ($modularSummary.Files -join [Environment]::NewLine)
        $bundledSummary.Zip | Should -Be $modularSummary.Zip
    }

    It 'gives every row the same collection and health status' {
        @($bundledSummary.Rows.Keys | Sort-Object) | Should -Be @($modularSummary.Rows.Keys | Sort-Object)
        foreach ($file in $modularSummary.Rows.Keys) {
            ($bundledSummary.Rows[$file] -join [Environment]::NewLine) | Should -Be ($modularSummary.Rows[$file] -join [Environment]::NewLine) -Because $file
        }
    }
}
