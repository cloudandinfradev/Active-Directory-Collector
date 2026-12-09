<#
    TestHelpers.ps1 - shared test helpers. Dot-source from a Pester BeforeAll block.

    * Install-CommandStubs: defines global stub functions for the ActiveDirectory and
      DnsServer cmdlets so Pester can mock them on hosts without RSAT. Functions take
      precedence over cmdlets, so the stubs also shadow real RSAT cmdlets: a test can never
      reach a real directory.
    * Install-FakeEnvironment: replaces the stubs with a clearly synthetic environment
      (forest example.local) used by the end-to-end test and the sample output.
    * Register-FakeMocks: Pester mocks for CIM, DNS lookups, event logs, TCP probes and the
      native-tool process layer. Call it from BeforeAll.

    All data here is synthetic test data. No real organisation, host or address is used.
#>

$script:PackageRoot = Split-Path -Path (Split-Path -Path $PSScriptRoot -Parent) -Parent
$script:ModuleNames = @('Logging', 'Core', 'NativeTools', 'Export', 'DomainControllers', 'PreFlight', 'ForestDomain', 'FSMO', 'Trusts',
    'SitesSubnets', 'Replication', 'Diagnostics', 'Backup', 'SysvolTime', 'DNS', 'StaleMetadata')

$script:StubCommandNames = @('Get-ADRootDSE', 'Get-ADForest', 'Get-ADDomain', 'Get-ADObject', 'Get-ADDomainController', 'Get-ADComputer',
    'Get-ADTrust', 'Get-ADReplicationSite', 'Get-ADReplicationSubnet', 'Get-ADReplicationSiteLink', 'Get-ADReplicationSiteLinkBridge',
    'Get-ADReplicationPartnerMetadata', 'Get-ADReplicationFailure', 'Get-ADReplicationAttributeMetadata', 'Get-ADOptionalFeature',
    'Get-ADDefaultDomainPasswordPolicy', 'Get-ADFineGrainedPasswordPolicy', 'Get-DnsServerForwarder', 'Get-DnsServerRecursion',
    'Get-DnsServerScavenging', 'Get-DnsServerRootHint', 'Get-DnsServerSetting', 'Get-DnsServerZone', 'Get-DnsServerZoneAging',
    'Get-DnsServerDnsSecZoneSetting', 'Get-DnsServerResourceRecord')

$script:StubParameters = '[CmdletBinding()] param($Identity, $Filter, $LDAPFilter, $Server, $Properties, $SearchBase, $SearchScope, $Target, $Scope, $PartnerType, $Partition, $ComputerName, $Name, $ZoneName, $Object, [switch]$Discover, $DomainName, $Service, $RRType)'

function Get-TestPackageRoot { $script:PackageRoot }

function Import-CollectorModules {
    foreach ($name in $script:ModuleNames) {
        Import-Module -Name (Join-Path -Path $script:PackageRoot -ChildPath ('Modules\' + $name + '.psm1')) -DisableNameChecking -Force:$false
    }
}

function Install-CommandStubs {
    foreach ($name in $script:StubCommandNames) {
        $body = $script:StubParameters + ' throw ("Stub ' + $name + ' was called without a mock or fake") '
        Set-Item -Path ('function:global:' + $name) -Value ([scriptblock]::Create($body))
    }
}

function Remove-CommandStubs {
    foreach ($name in $script:StubCommandNames) {
        if (Test-Path -Path ('function:global:' + $name)) { Remove-Item -Path ('function:global:' + $name) }
    }
}

function New-TestContext {
    param([string]$OutputRoot = (Join-Path -Path $TestDrive -ChildPath 'out'), [hashtable]$Options = @{})
    $context = New-CollectorContext -OutputRoot $OutputRoot -Options $Options
    $context.Environment.Forest = 'example.local'
    $context.Environment.ForestRootDomain = 'example.local'
    $context.Environment.CurrentDomain = 'example.local'
    $context.Environment.Domains = @('example.local')
    $context.Environment.DiscoveryServer = 'dc01.example.local'
    $context.Environment.ConfigurationNC = 'CN=Configuration,DC=example,DC=local'
    $context.Environment.SchemaNC = 'CN=Schema,CN=Configuration,DC=example,DC=local'
    $context.Environment.HostType = 'DomainController'
    $context.Environment.TombstoneLifetimeDays = 180
    $context.Capabilities.EnglishUI = $true
    $context
}

function New-TestDcDescriptor {
    param(
        [string]$Name = 'DC01', [string]$Domain = 'example.local', [string]$Site = 'HQ', [string]$IPv4 = '10.0.0.10',
        [bool]$ReadOnly = $false, [bool]$GlobalCatalog = $true, [string[]]$Roles = @()
    )
    $config = 'CN=Configuration,DC=example,DC=local'
    $serverDN = 'CN=' + $Name + ',CN=Servers,CN=' + $Site + ',CN=Sites,' + $config
    [pscustomobject]@{
        Name                   = $Name.ToUpperInvariant()
        HostName               = ($Name + '.' + $Domain).ToLowerInvariant()
        Domain                 = $Domain
        Forest                 = 'example.local'
        Site                   = $Site
        IPv4Address            = $IPv4
        IPv6Address            = ''
        IsGlobalCatalog        = $GlobalCatalog
        IsReadOnly             = $ReadOnly
        OperationMasterRoles   = $Roles
        OperatingSystem        = 'Windows Server 2022 Datacenter'
        OperatingSystemVersion = '10.0 (20348)'
        ComputerObjectDN       = 'CN=' + $Name + ',OU=Domain Controllers,' + (ConvertTo-DomainDN -DomainName $Domain)
        NTDSSettingsObjectDN   = 'CN=NTDS Settings,' + $serverDN
        ServerObjectDN         = $serverDN
        DiscoverySource        = 'Get-ADDomainController'
        AdwsReachable          = $true
        CimStatus              = 'Success'
        CimProtocol            = 'Wsman'
        CimDetail              = ''
    }
}

function global:New-NotFoundError {
    param([string]$Identity)
    $exception = New-Object -TypeName System.Exception -ArgumentList ('Cannot find an object with identity: ''' + $Identity + '''')
    New-Object -TypeName System.Management.Automation.ErrorRecord -ArgumentList $exception, 'ActiveDirectoryCmdlet:Microsoft.ActiveDirectory.Management.ADIdentityNotFoundException,Microsoft.ActiveDirectory.Management.Commands.GetADObject', ([System.Management.Automation.ErrorCategory]::ObjectNotFound), $Identity
}

# ---------------------------------------------------------------------------------------
# Synthetic environment: forest example.local with a child domain child.example.local.
# ---------------------------------------------------------------------------------------

function global:New-FakeData {
    $now = Get-Date
    $root = 'DC=example,DC=local'
    $child = 'DC=child,DC=example,DC=local'
    $config = 'CN=Configuration,' + $root
    $schema = 'CN=Schema,' + $config
    $ntds = @{
        dc01   = 'CN=NTDS Settings,CN=DC01,CN=Servers,CN=HQ,CN=Sites,' + $config
        dc02   = 'CN=NTDS Settings,CN=DC02,CN=Servers,CN=Branch1,CN=Sites,' + $config
        rodc01 = 'CN=NTDS Settings,CN=RODC01,CN=Servers,CN=Branch1,CN=Sites,' + $config
        cdc01  = 'CN=NTDS Settings,CN=CDC01,CN=Servers,CN=HQ,CN=Sites,' + $config
        olddc  = 'CN=NTDS Settings,CN=OLDDC,CN=Servers,CN=HQ,CN=Sites,' + $config
    }
    $guids = @{
        dc01   = '11111111-1111-4111-8111-111111111111'
        dc02   = '22222222-2222-4222-8222-222222222222'
        rodc01 = '33333333-3333-4333-8333-333333333333'
        cdc01  = '44444444-4444-4444-8444-444444444444'
    }
    $dcs = @(
        [pscustomobject]@{ Key = 'dc01'; Name = 'DC01'; HostName = 'dc01.example.local'; Domain = 'example.local'; Forest = 'example.local'; Site = 'HQ'; IPv4Address = '10.0.0.10'; IPv6Address = $null; IsGlobalCatalog = $true; IsReadOnly = $false; OperationMasterRoles = @('SchemaMaster', 'DomainNamingMaster', 'PDCEmulator', 'RIDMaster', 'InfrastructureMaster'); OperatingSystem = 'Windows Server 2022 Datacenter'; OperatingSystemVersion = '10.0 (20348)'; ComputerObjectDN = 'CN=DC01,OU=Domain Controllers,' + $root; NTDSSettingsObjectDN = $ntds.dc01; ServerObjectDN = 'CN=DC01,CN=Servers,CN=HQ,CN=Sites,' + $config }
        [pscustomobject]@{ Key = 'dc02'; Name = 'DC02'; HostName = 'dc02.example.local'; Domain = 'example.local'; Forest = 'example.local'; Site = 'Branch1'; IPv4Address = '10.1.0.10'; IPv6Address = $null; IsGlobalCatalog = $true; IsReadOnly = $false; OperationMasterRoles = @(); OperatingSystem = 'Windows Server 2019 Standard'; OperatingSystemVersion = '10.0 (17763)'; ComputerObjectDN = 'CN=DC02,OU=Domain Controllers,' + $root; NTDSSettingsObjectDN = $ntds.dc02; ServerObjectDN = 'CN=DC02,CN=Servers,CN=Branch1,CN=Sites,' + $config }
        [pscustomobject]@{ Key = 'rodc01'; Name = 'RODC01'; HostName = 'rodc01.example.local'; Domain = 'example.local'; Forest = 'example.local'; Site = 'Branch1'; IPv4Address = '10.1.0.20'; IPv6Address = $null; IsGlobalCatalog = $true; IsReadOnly = $true; OperationMasterRoles = @(); OperatingSystem = 'Windows Server 2022 Standard'; OperatingSystemVersion = '10.0 (20348)'; ComputerObjectDN = 'CN=RODC01,OU=Domain Controllers,' + $root; NTDSSettingsObjectDN = $ntds.rodc01; ServerObjectDN = 'CN=RODC01,CN=Servers,CN=Branch1,CN=Sites,' + $config }
        [pscustomobject]@{ Key = 'cdc01'; Name = 'CDC01'; HostName = 'cdc01.child.example.local'; Domain = 'child.example.local'; Forest = 'example.local'; Site = 'HQ'; IPv4Address = '10.0.0.30'; IPv6Address = $null; IsGlobalCatalog = $true; IsReadOnly = $false; OperationMasterRoles = @('PDCEmulator', 'RIDMaster'); OperatingSystem = 'Windows Server 2016 Standard'; OperatingSystemVersion = '10.0 (14393)'; ComputerObjectDN = 'CN=CDC01,OU=Domain Controllers,' + $child; NTDSSettingsObjectDN = $ntds.cdc01; ServerObjectDN = 'CN=CDC01,CN=Servers,CN=HQ,CN=Sites,' + $config }
    )
    @{
        Now = $now; Root = $root; Child = $child; Config = $config; Schema = $schema; Ntds = $ntds; Guids = $guids; DCs = $dcs
        OldDcGuid = '55555555-5555-4555-8555-555555555555'
        OrphanedInfrastructureOwner = "CN=NTDS Settings\0ADEL:9f1a6c2e-0000-4000-8000-000000000001,CN=OLDCHILD,CN=Servers,CN=HQ,CN=Sites," + $config
    }
}

function global:Get-FakeData {
    if ($null -eq $global:ADVCFakeData) { $global:ADVCFakeData = New-FakeData }
    $global:ADVCFakeData
}

function Install-FakeEnvironment {
    $global:ADVCFakeData = New-FakeData

    function global:Get-ADRootDSE {
        [CmdletBinding()] param($Server)
        $d = Get-FakeData
        [pscustomobject]@{ configurationNamingContext = $d.Config; schemaNamingContext = $d.Schema; defaultNamingContext = $d.Root; dnsHostName = 'dc01.example.local'; namingContexts = @($d.Root, $d.Config, $d.Schema, 'DC=DomainDnsZones,DC=example,DC=local', 'DC=ForestDnsZones,DC=example,DC=local') }
    }

    function global:Get-ADForest {
        [CmdletBinding()] param($Identity, $Server)
        [pscustomobject]@{
            Name = 'example.local'; RootDomain = 'example.local'; ForestMode = 'Windows2016Forest'
            Domains = @('example.local', 'child.example.local')
            GlobalCatalogs = @('dc01.example.local', 'dc02.example.local', 'rodc01.example.local', 'cdc01.child.example.local')
            Sites = @('HQ', 'Branch1', 'EmptySite'); SchemaMaster = 'dc01.example.local'; DomainNamingMaster = 'dc01.example.local'
            UPNSuffixes = @('corp.example.com'); SPNSuffixes = @(); CrossForestReferences = @()
            ApplicationPartitions = @('DC=DomainDnsZones,DC=example,DC=local', 'DC=DomainDnsZones,DC=child,DC=example,DC=local', 'DC=ForestDnsZones,DC=example,DC=local')
        }
    }

    function global:Get-ADDomain {
        [CmdletBinding()] param($Identity, $Server)
        $d = Get-FakeData
        $key = [string]$Identity + ' ' + [string]$Server
        if ($key -match 'child') {
            return [pscustomobject]@{ DNSRoot = 'child.example.local'; NetBIOSName = 'CHILD'; DistinguishedName = $d.Child; DomainMode = 'Windows2016Domain'; ParentDomain = 'example.local'; ChildDomains = @(); DomainSID = 'S-1-5-21-1000000001-1000000002-1000000004'; PDCEmulator = 'cdc01.child.example.local'; RIDMaster = 'cdc01.child.example.local'; InfrastructureMaster = 'oldchild.child.example.local'; ReplicaDirectoryServers = @('cdc01.child.example.local'); ReadOnlyReplicaDirectoryServers = @() }
        }
        [pscustomobject]@{ DNSRoot = 'example.local'; NetBIOSName = 'EXAMPLE'; DistinguishedName = $d.Root; DomainMode = 'Windows2016Domain'; ParentDomain = $null; ChildDomains = @('child.example.local'); DomainSID = 'S-1-5-21-1000000001-1000000002-1000000003'; PDCEmulator = 'dc01.example.local'; RIDMaster = 'dc01.example.local'; InfrastructureMaster = 'dc01.example.local'; ReplicaDirectoryServers = @('dc01.example.local', 'dc02.example.local'); ReadOnlyReplicaDirectoryServers = @('rodc01.example.local') }
    }

    function global:Get-ADDomainController {
        [CmdletBinding()] param($Identity, $Filter, $Server, [switch]$Discover, $DomainName, $Service)
        $d = Get-FakeData
        if ($Discover) {
            $wanted = 'example.local'
            if ($DomainName) { $wanted = ([string]$DomainName).ToLowerInvariant() }
            $located = @($d.DCs | Where-Object { $_.Domain -eq $wanted -and -not $_.IsReadOnly }) | Select-Object -First 1
            if ($null -eq $located) { throw ('No domain controller found for ' + $wanted) }
            # The real cmdlet returns HostName as a collection.
            return [pscustomobject]@{ HostName = @($located.HostName.ToUpperInvariant()); Name = $located.Name; Domain = $located.Domain }
        }
        @($d.DCs | Where-Object { $_.Domain -eq ([string]$Server).ToLowerInvariant() })
    }

    function global:Get-ADComputer {
        [CmdletBinding()] param($Identity, $Filter, $LDAPFilter, $Server, $Properties, $SearchBase, $SearchScope)
        $d = Get-FakeData
        if ($LDAPFilter) {
            # DC computer accounts (stale metadata check). OLDDC is a DC account left behind
            # by a DC that is gone; APPSRV01 is a member server parked in the DC OU.
            $accounts = @()
            $domainName = 'example.local'
            if ([string]$SearchBase -match 'DC=child') { $domainName = 'child.example.local' }
            foreach ($dc in @($d.DCs | Where-Object { $_.Domain -eq $domainName })) {
                $pgid = 516
                if ($dc.IsReadOnly) { $pgid = 521 }
                $accounts += [pscustomobject]@{ Name = $dc.Name; DistinguishedName = $dc.ComputerObjectDN; dNSHostName = $dc.HostName; primaryGroupID = $pgid; PasswordLastSet = $d.Now.AddDays(-12); LastLogonDate = $d.Now.AddDays(-2); Enabled = $true; serverReferenceBL = @($dc.ServerObjectDN) }
            }
            if ($domainName -eq 'example.local') {
                $accounts += [pscustomobject]@{ Name = 'OLDDC'; DistinguishedName = ('CN=OLDDC,OU=Domain Controllers,' + $d.Root); dNSHostName = 'olddc.example.local'; primaryGroupID = 516; PasswordLastSet = $d.Now.AddDays(-400); LastLogonDate = $d.Now.AddDays(-398); Enabled = $true; serverReferenceBL = @('CN=OLDDC,CN=Servers,CN=HQ,CN=Sites,' + $d.Config) }
                if ($SearchScope) { $accounts += [pscustomobject]@{ Name = 'APPSRV01'; DistinguishedName = ('CN=APPSRV01,OU=Domain Controllers,' + $d.Root); dNSHostName = 'appsrv01.example.local'; primaryGroupID = 515; PasswordLastSet = $d.Now.AddDays(-5); LastLogonDate = $d.Now.AddDays(-1); Enabled = $true; serverReferenceBL = @() } }
            }
            return $accounts
        }
        [pscustomobject]@{ DistinguishedName = $Identity; LastLogonDate = $d.Now.AddDays(-1); whenCreated = $d.Now.AddYears(-3) }
    }

    function global:Get-ADObject {
        [CmdletBinding()] param($Identity, $Filter, $LDAPFilter, $Server, $Properties, $SearchBase, $SearchScope)
        $d = Get-FakeData
        if ($SearchBase) {
            if ($LDAPFilter -match 'objectClass=server') {
                $servers = @()
                foreach ($dc in $d.DCs) { $servers += [pscustomobject]@{ Name = $dc.Name; DistinguishedName = $dc.ServerObjectDN; dNSHostName = $dc.HostName; serverReference = $dc.ComputerObjectDN } }
                $servers += [pscustomobject]@{ Name = 'OLDDC'; DistinguishedName = ('CN=OLDDC,CN=Servers,CN=HQ,CN=Sites,' + $d.Config); dNSHostName = 'olddc.example.local'; serverReference = ('CN=OLDDC,OU=Domain Controllers,' + $d.Root) }
                return $servers
            }
            if ($LDAPFilter -match 'nTDSDSA') {
                $out = @()
                foreach ($key in $d.Ntds.Keys) {
                    $guid = $d.OldDcGuid
                    if ($d.Guids.ContainsKey($key)) { $guid = $d.Guids[$key] }
                    $out += [pscustomobject]@{ DistinguishedName = $d.Ntds[$key]; objectGUID = [guid]$guid }
                }
                return $out
            }
            if ($LDAPFilter -match 'msDFSR-Member' -and $SearchBase -match ('Domain System Volume,CN=DFSR-GlobalSettings,CN=System,' + $d.Root + '$')) {
                $members = @()
                foreach ($name in @('DC01', 'DC02', 'RODC01', 'OLDDC')) {
                    $members += [pscustomobject]@{ Name = $name; DistinguishedName = ('CN=' + $name + ',' + $SearchBase); 'msDFSR-ComputerReference' = ('CN=' + $name + ',OU=Domain Controllers,' + $d.Root) }
                }
                return $members
            }
            if ($LDAPFilter -match 'nTFRSMember' -and $SearchBase -match $d.Child) {
                return @(
                    [pscustomobject]@{ Name = 'CDC01'; DistinguishedName = ('CN=CDC01,' + $SearchBase); frsComputerReference = ('CN=CDC01,OU=Domain Controllers,' + $d.Child) }
                    [pscustomobject]@{ Name = 'OLDCHILD'; DistinguishedName = ('CN=OLDCHILD,' + $SearchBase); frsComputerReference = $null }
                )
            }
            return @()
        }
        $id = [string]$Identity
        foreach ($key in $d.Ntds.Keys) {
            if ($id -eq $d.Ntds[$key]) { return [pscustomobject]@{ DistinguishedName = $id; whenCreated = $d.Now.AddYears(-2); objectGUID = [guid]$d.Guids[$key]; options = 1 } }
        }
        switch ($id) {
            $d.Config { return [pscustomobject]@{ DistinguishedName = $id } }
            ('CN=Partitions,' + $d.Config) { return [pscustomobject]@{ DistinguishedName = $id; 'msDS-Behavior-Version' = 7; fSMORoleOwner = $d.Ntds.dc01 } }
            $d.Schema { return [pscustomobject]@{ DistinguishedName = $id; objectVersion = 88; fSMORoleOwner = $d.Ntds.dc01 } }
            $d.Root { return [pscustomobject]@{ DistinguishedName = $id; 'msDS-Behavior-Version' = 7; fSMORoleOwner = $d.Ntds.dc01 } }
            $d.Child { return [pscustomobject]@{ DistinguishedName = $id; 'msDS-Behavior-Version' = 7; fSMORoleOwner = $d.Ntds.cdc01 } }
            ('CN=RID Manager$,CN=System,' + $d.Root) { return [pscustomobject]@{ DistinguishedName = $id; fSMORoleOwner = $d.Ntds.dc01 } }
            ('CN=RID Manager$,CN=System,' + $d.Child) { return [pscustomobject]@{ DistinguishedName = $id; fSMORoleOwner = $d.Ntds.cdc01 } }
            ('CN=Infrastructure,' + $d.Root) { return [pscustomobject]@{ DistinguishedName = $id; fSMORoleOwner = $d.Ntds.dc01 } }
            ('CN=Infrastructure,' + $d.Child) { return [pscustomobject]@{ DistinguishedName = $id; fSMORoleOwner = $d.OrphanedInfrastructureOwner } }
            ('CN=Directory Service,CN=Windows NT,CN=Services,' + $d.Config) { return [pscustomobject]@{ DistinguishedName = $id; tombstoneLifetime = 180; 'msDS-deletedObjectLifetime' = $null } }
            ('CN=DFSR-GlobalSettings,CN=System,' + $d.Root) { return [pscustomobject]@{ DistinguishedName = $id; 'msDFSR-Flags' = 48 } }
            ('CN=Domain System Volume,CN=DFSR-GlobalSettings,CN=System,' + $d.Root) { return [pscustomobject]@{ DistinguishedName = $id } }
            ('CN=Domain System Volume (SYSVOL share),CN=File Replication Service,CN=System,' + $d.Child) { return [pscustomobject]@{ DistinguishedName = $id } }
            ('CN=IP,CN=Inter-Site Transports,CN=Sites,' + $d.Config) { return [pscustomobject]@{ DistinguishedName = $id; options = 0 } }
        }
        $PSCmdlet.ThrowTerminatingError((New-NotFoundError -Identity $id))
    }

    function global:Get-ADTrust {
        [CmdletBinding()] param($Filter, $Server, $Properties)
        $d = Get-FakeData
        $sidBytes = [byte[]](1, 4, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0)
        if ([string]$Server -match 'child') {
            return @([pscustomobject]@{ Name = 'example.local'; Source = $d.Child; Target = 'example.local'; Direction = 'BiDirectional'; TrustType = 'Uplevel'; TrustAttributes = 32; DisallowTransivity = $false; ForestTransitive = $false; IntraForest = $true; IsTreeParent = $false; IsTreeRoot = $false; SelectiveAuthentication = $false; SIDFilteringQuarantined = $false; SIDFilteringForestAware = $false; TGTDelegation = $false; UplevelOnly = $false; UsesAESKeys = $true; UsesRC4Encryption = $false; flatName = 'EXAMPLE'; securityIdentifier = $sidBytes; 'msDS-SupportedEncryptionTypes' = 24; whenCreated = $d.Now.AddYears(-3); whenChanged = $d.Now.AddDays(-20); DistinguishedName = ('CN=example.local,CN=System,' + $d.Child) })
        }
        @(
            [pscustomobject]@{ Name = 'child.example.local'; Source = $d.Root; Target = 'child.example.local'; Direction = 'BiDirectional'; TrustType = 'Uplevel'; TrustAttributes = 32; DisallowTransivity = $false; ForestTransitive = $false; IntraForest = $true; IsTreeParent = $true; IsTreeRoot = $false; SelectiveAuthentication = $false; SIDFilteringQuarantined = $false; SIDFilteringForestAware = $false; TGTDelegation = $false; UplevelOnly = $false; UsesAESKeys = $true; UsesRC4Encryption = $false; flatName = 'CHILD'; securityIdentifier = $sidBytes; 'msDS-SupportedEncryptionTypes' = 24; whenCreated = $d.Now.AddYears(-3); whenChanged = $d.Now.AddDays(-20); DistinguishedName = ('CN=child.example.local,CN=System,' + $d.Root) }
            [pscustomobject]@{ Name = 'partner.example'; Source = $d.Root; Target = 'partner.example'; Direction = 'BiDirectional'; TrustType = 'Uplevel'; TrustAttributes = 4; DisallowTransivity = $true; ForestTransitive = $false; IntraForest = $false; IsTreeParent = $false; IsTreeRoot = $false; SelectiveAuthentication = $false; SIDFilteringQuarantined = $true; SIDFilteringForestAware = $false; TGTDelegation = $false; UplevelOnly = $false; UsesAESKeys = $false; UsesRC4Encryption = $true; flatName = 'PARTNER'; securityIdentifier = $sidBytes; 'msDS-SupportedEncryptionTypes' = 4; whenCreated = $d.Now.AddYears(-1); whenChanged = $d.Now.AddDays(-5); DistinguishedName = ('CN=partner.example,CN=System,' + $d.Root) }
        )
    }

    function global:Get-ADReplicationSite {
        [CmdletBinding()] param($Filter, $Server, $Properties)
        $d = Get-FakeData
        @(
            [pscustomobject]@{ Name = 'HQ'; DistinguishedName = ('CN=HQ,CN=Sites,' + $d.Config); Description = 'Head office (synthetic)'; Subnets = @('CN=10.0.0.0/24,CN=Subnets,CN=Sites,' + $d.Config); InterSiteTopologyGenerator = $d.Ntds.dc01; AutomaticInterSiteTopologyGenerationEnabled = $true; AutomaticTopologyGenerationEnabled = $true; UniversalGroupCachingEnabled = $false; whenCreated = $d.Now.AddYears(-3) }
            [pscustomobject]@{ Name = 'Branch1'; DistinguishedName = ('CN=Branch1,CN=Sites,' + $d.Config); Description = 'Branch (synthetic)'; Subnets = @('CN=10.1.0.0/24,CN=Subnets,CN=Sites,' + $d.Config); InterSiteTopologyGenerator = $d.Ntds.dc02; AutomaticInterSiteTopologyGenerationEnabled = $true; AutomaticTopologyGenerationEnabled = $true; UniversalGroupCachingEnabled = $true; whenCreated = $d.Now.AddYears(-2) }
            [pscustomobject]@{ Name = 'EmptySite'; DistinguishedName = ('CN=EmptySite,CN=Sites,' + $d.Config); Description = ''; Subnets = @(); InterSiteTopologyGenerator = $null; AutomaticInterSiteTopologyGenerationEnabled = $true; AutomaticTopologyGenerationEnabled = $true; UniversalGroupCachingEnabled = $false; whenCreated = $d.Now.AddYears(-1) }
        )
    }

    function global:Get-ADReplicationSubnet {
        [CmdletBinding()] param($Filter, $Server, $Properties)
        $d = Get-FakeData
        @(
            [pscustomobject]@{ Name = '10.0.0.0/24'; Site = ('CN=HQ,CN=Sites,' + $d.Config); Location = 'HQ'; Description = '' }
            [pscustomobject]@{ Name = '10.1.0.0/24'; Site = ('CN=Branch1,CN=Sites,' + $d.Config); Location = 'Branch1'; Description = '' }
            [pscustomobject]@{ Name = '192.168.50.0/24'; Site = $null; Location = ''; Description = 'Unassigned (synthetic)' }
        )
    }

    function global:Get-ADReplicationSiteLink {
        [CmdletBinding()] param($Filter, $Server, $Properties)
        $d = Get-FakeData
        @([pscustomobject]@{ Name = 'HQ-Branch1'; SitesIncluded = @(('CN=HQ,CN=Sites,' + $d.Config), ('CN=Branch1,CN=Sites,' + $d.Config)); Cost = 100; ReplicationFrequencyInMinutes = 180; InterSiteTransportProtocol = 'IP'; Options = 1; ReplicationSchedule = $null; Description = '' })
    }

    function global:Get-ADReplicationSiteLinkBridge { [CmdletBinding()] param($Filter, $Server, $Properties) @() }

    function global:Get-ADReplicationPartnerMetadata {
        [CmdletBinding()] param($Target, $Scope, $PartnerType, $Partition)
        $d = Get-FakeData
        $links = @{
            'dc01.example.local'        = @(@{ From = 'dc02'; Domain = $d.Root })
            'dc02.example.local'        = @(@{ From = 'dc01'; Domain = $d.Root })
            'rodc01.example.local'      = @(@{ From = 'dc02'; Domain = $d.Root })
            'cdc01.child.example.local' = @(@{ From = 'dc01'; Domain = $null })
        }
        $out = @()
        foreach ($link in @($links[[string]$Target])) {
            $partitions = @($d.Config, $d.Schema)
            if ($link.Domain) { $partitions += $link.Domain }
            foreach ($p in $partitions) {
                $failures = 0; $result = 0; $success = $d.Now.AddMinutes(-30)
                if ($Target -eq 'dc02.example.local' -and $p -eq $d.Config) { $failures = 3; $result = 1722; $success = $d.Now.AddHours(-5) }
                $out += [pscustomobject]@{ Server = $Target; Partner = $d.Ntds[$link.From]; Partition = $p; LastReplicationAttempt = $d.Now.AddMinutes(-10); LastReplicationSuccess = $success; LastReplicationResult = $result; ConsecutiveReplicationFailures = $failures; IntersiteTransportType = 'Rpc'; PartnerType = 'Inbound' }
            }
        }
        $out
    }

    function global:Get-ADReplicationFailure {
        [CmdletBinding()] param($Target, $Scope)
        $d = Get-FakeData
        if ($Target -eq 'dc02.example.local') { return @([pscustomobject]@{ Server = $Target; Partner = $d.Ntds.dc01; FailureCount = 3; FailureType = 'Link'; FirstFailureTime = $d.Now.AddHours(-5); LastError = 1722 }) }
        @()
    }

    function global:Get-ADReplicationAttributeMetadata {
        [CmdletBinding()] param($Object, $Server, $Properties)
        # Like the real cmdlet, refuse a domain name: -Server must name a Domain Controller.
        if (@('example.local', 'child.example.local') -contains [string]$Server) { throw ("The specified server represents a domain or forest name '" + $Server + "'.It should instead target a domain controller or an ADLDS instance.") }
        $d = Get-FakeData
        $version = 12
        $time = $d.Now.AddDays(-1)
        if ($Object -eq $d.Child) { $version = 1; $time = $d.Now.AddYears(-3) }
        [pscustomobject]@{ Object = $Object; AttributeName = 'dSASignature'; LastOriginatingChangeTime = $time; Version = $version; Server = 'dc01.example.local'; LastOriginatingChangeDirectoryServerIdentity = $d.Ntds.dc01 }
    }

    function global:Get-ADOptionalFeature {
        [CmdletBinding()] param($Filter, $Server)
        $d = Get-FakeData
        @(
            [pscustomobject]@{ Name = 'Recycle Bin Feature'; FeatureGUID = '766ddcd8-acd0-445e-f3b9-a7f9b6744f2a'; EnabledScopes = @(('CN=Partitions,' + $d.Config)); FeatureScope = @('ForestOrConfigurationSet'); RequiredForestMode = 'Windows2008R2Forest'; IsDisableable = $false }
            [pscustomobject]@{ Name = 'Privileged Access Management Feature'; FeatureGUID = 'ec43e873-cce8-4640-b4ab-07ffe4ab5bcd'; EnabledScopes = @(); FeatureScope = @('ForestOrConfigurationSet'); RequiredForestMode = 'Windows2016Forest'; IsDisableable = $false }
        )
    }

    function global:Get-ADDefaultDomainPasswordPolicy {
        [CmdletBinding()] param($Identity, $Server)
        [pscustomobject]@{ MinPasswordLength = 14; PasswordHistoryCount = 24; MaxPasswordAge = (New-TimeSpan -Days 365); MinPasswordAge = (New-TimeSpan -Days 1); ComplexityEnabled = $true; ReversibleEncryptionEnabled = $false; LockoutThreshold = 10; LockoutDuration = (New-TimeSpan -Minutes 15); LockoutObservationWindow = (New-TimeSpan -Minutes 15) }
    }

    function global:Get-ADFineGrainedPasswordPolicy {
        [CmdletBinding()] param($Filter, $Server)
        if ([string]$Server -match 'child') { return @() }
        @([pscustomobject]@{ Name = 'Synthetic-Admins-PSO' })
    }

    function global:Get-DnsServerForwarder {
        [CmdletBinding()] param($ComputerName)
        if ($ComputerName -eq 'ns1.example.local') { throw 'The RPC server is unavailable.' }
        if ($ComputerName -eq 'rodc01.example.local') { return [pscustomobject]@{ IPAddress = @(); Timeout = 3; UseRootHint = $true } }
        [pscustomobject]@{ IPAddress = @('192.168.1.1', '192.168.1.2'); Timeout = 3; UseRootHint = $true }
    }
    function global:Get-DnsServerRecursion { [CmdletBinding()] param($ComputerName) [pscustomobject]@{ Enable = $true; Timeout = 8; AdditionalTimeout = 4; RetryInterval = 3; SecureResponse = $true } }
    function global:Get-DnsServerScavenging {
        [CmdletBinding()] param($ComputerName)
        $d = Get-FakeData
        if ($ComputerName -eq 'dc01.example.local') { return [pscustomobject]@{ ScavengingState = $true; ScavengingInterval = (New-TimeSpan -Days 7); LastScavengeTime = $d.Now.AddDays(-3) } }
        [pscustomobject]@{ ScavengingState = $false; ScavengingInterval = (New-TimeSpan -Days 0); LastScavengeTime = $null }
    }
    function global:Get-DnsServerRootHint {
        [CmdletBinding()] param($ComputerName)
        @('a.root-servers.net.', 'b.root-servers.net.') | ForEach-Object { [pscustomobject]@{ NameServer = [pscustomobject]@{ RecordData = [pscustomobject]@{ NameServer = $_ } } } }
    }
    function global:Get-DnsServerSetting { [CmdletBinding()] param($ComputerName) [pscustomobject]@{ MajorVersion = 10; MinorVersion = 0; BuildNumber = 20348 } }
    function global:Get-DnsServerZone {
        [CmdletBinding()] param($ComputerName, $Name)
        $zones = @(
            [pscustomobject]@{ ZoneName = 'example.local'; ZoneType = 'Primary'; IsAutoCreated = $false; IsDsIntegrated = $true; IsReverseLookupZone = $false; IsSigned = $false; DynamicUpdate = 'Secure'; ReplicationScope = 'Domain'; DirectoryPartitionName = 'DomainDnsZones.example.local'; ZoneFile = $null; MasterServers = $null; SecureSecondaries = 'NoTransfer'; SecondaryServers = $null; Notify = 'NoNotify' }
            [pscustomobject]@{ ZoneName = '_msdcs.example.local'; ZoneType = 'Primary'; IsAutoCreated = $false; IsDsIntegrated = $true; IsReverseLookupZone = $false; IsSigned = $false; DynamicUpdate = 'Secure'; ReplicationScope = 'Forest'; DirectoryPartitionName = 'ForestDnsZones.example.local'; ZoneFile = $null; MasterServers = $null; SecureSecondaries = 'NoTransfer'; SecondaryServers = $null; Notify = 'NoNotify' }
            [pscustomobject]@{ ZoneName = '0.10.in-addr.arpa'; ZoneType = 'Primary'; IsAutoCreated = $false; IsDsIntegrated = $true; IsReverseLookupZone = $true; IsSigned = $false; DynamicUpdate = 'Secure'; ReplicationScope = 'Forest'; DirectoryPartitionName = 'ForestDnsZones.example.local'; ZoneFile = $null; MasterServers = $null; SecureSecondaries = 'NoTransfer'; SecondaryServers = $null; Notify = 'NoNotify' }
            [pscustomobject]@{ ZoneName = 'partner.example'; ZoneType = 'Forwarder'; IsAutoCreated = $false; IsDsIntegrated = $true; IsReverseLookupZone = $false; IsSigned = $false; DynamicUpdate = 'None'; ReplicationScope = 'Forest'; DirectoryPartitionName = 'ForestDnsZones.example.local'; ZoneFile = $null; MasterServers = @('192.168.100.10'); ForwarderTimeout = 3; SecureSecondaries = $null; SecondaryServers = $null; Notify = $null }
            [pscustomobject]@{ ZoneName = 'TrustAnchors'; ZoneType = 'Primary'; IsAutoCreated = $true; IsDsIntegrated = $true; IsReverseLookupZone = $false; IsSigned = $false; DynamicUpdate = 'None'; ReplicationScope = 'Forest'; DirectoryPartitionName = 'ForestDnsZones.example.local'; ZoneFile = $null; MasterServers = $null; SecureSecondaries = 'NoTransfer'; SecondaryServers = $null; Notify = 'NoNotify' }
        )
        if ($ComputerName -eq 'dc02.example.local') { $zones += [pscustomobject]@{ ZoneName = 'legacy.example'; ZoneType = 'Forwarder'; IsAutoCreated = $false; IsDsIntegrated = $false; IsReverseLookupZone = $false; IsSigned = $false; DynamicUpdate = 'None'; ReplicationScope = 'None'; DirectoryPartitionName = $null; ZoneFile = 'legacy.example.dns'; MasterServers = @('192.168.200.53'); ForwarderTimeout = 5 } }
        if ($ComputerName -eq 'cdc01.child.example.local') { $zones += [pscustomobject]@{ ZoneName = 'child.example.local'; ZoneType = 'Primary'; IsAutoCreated = $false; IsDsIntegrated = $true; IsReverseLookupZone = $false; IsSigned = $false; DynamicUpdate = 'Secure'; ReplicationScope = 'Domain'; DirectoryPartitionName = 'DomainDnsZones.child.example.local'; ZoneFile = $null; MasterServers = $null; SecureSecondaries = 'NoTransfer'; SecondaryServers = $null; Notify = 'NoNotify' } }
        $zones
    }
    function global:Get-DnsServerZoneAging {
        [CmdletBinding()] param($Name, $ComputerName)
        [pscustomobject]@{ AgingEnabled = ($Name -eq 'example.local'); NoRefreshInterval = (New-TimeSpan -Days 7); RefreshInterval = (New-TimeSpan -Days 7); AvailForScavengeTime = $null }
    }
    function global:Get-DnsServerDnsSecZoneSetting { [CmdletBinding()] param($ZoneName, $ComputerName) throw 'Not signed (synthetic)' }
    function global:Get-DnsServerResourceRecord {
        [CmdletBinding()] param($ComputerName, $ZoneName, $RRType, $Name)
        $d = Get-FakeData
        $records = @()
        $srv = { param($n, $t) [pscustomobject]@{ HostName = $n; RecordType = 'SRV'; RecordData = [pscustomobject]@{ DomainName = ($t + '.') }; Timestamp = $d.Now.AddDays(-3); TimeToLive = '00:10:00' } }
        $ns = { param($t) [pscustomobject]@{ HostName = '@'; RecordType = 'NS'; RecordData = [pscustomobject]@{ NameServer = ($t + '.') }; Timestamp = $null; TimeToLive = '01:00:00' } }
        $a = { param($n, $ip, $static) $ts = $d.Now.AddDays(-1); if ($static) { $ts = $null }; [pscustomobject]@{ HostName = $n; RecordType = 'A'; RecordData = [pscustomobject]@{ IPv4Address = $ip }; Timestamp = $ts; TimeToLive = '00:10:00' } }
        switch ([string]$ZoneName) {
            '_msdcs.example.local' {
                foreach ($key in $d.Guids.Keys) {
                    $dc = @($d.DCs | Where-Object { $_.Key -eq $key })[0]
                    $records += [pscustomobject]@{ HostName = $d.Guids[$key]; RecordType = 'CNAME'; RecordData = [pscustomobject]@{ HostNameAlias = ($dc.HostName + '.') }; Timestamp = $d.Now.AddDays(-1); TimeToLive = '00:10:00' }
                }
                $records += [pscustomobject]@{ HostName = $d.OldDcGuid; RecordType = 'CNAME'; RecordData = [pscustomobject]@{ HostNameAlias = 'olddc.example.local.' }; Timestamp = $null; TimeToLive = '00:10:00' }
                foreach ($t in @('dc01.example.local', 'dc02.example.local', 'olddc.example.local')) { $records += & $srv '_ldap._tcp.dc' $t }
                foreach ($t in @('dc01.example.local', 'dc02.example.local')) { $records += & $srv '_kerberos._tcp.dc' $t }
                foreach ($ip in @('10.0.0.10', '10.1.0.10', '10.1.0.20', '10.0.0.30')) { $records += & $a 'gc' $ip $false }
                $records += & $ns 'dc01.example.local'
                $records += & $ns 'dc02.example.local'
            }
            'example.local' {
                foreach ($t in @('dc01.example.local', 'dc02.example.local', 'olddc.example.local')) { $records += & $srv '_ldap._tcp' $t }
                foreach ($t in @('dc01.example.local', 'dc02.example.local')) { $records += & $srv '_kerberos._tcp' $t }
                $records += & $srv '_sip._tls' 'voice.example.local'
                foreach ($t in @('dc01.example.local', 'dc02.example.local', 'ns1.example.local')) { $records += & $ns $t }
                foreach ($ip in @('10.0.0.10', '10.1.0.10', '10.0.0.99')) { $records += & $a '@' $ip $false }
                $records += & $a 'DomainDnsZones' '10.0.0.10' $false
                $records += & $a 'ForestDnsZones' '10.0.0.10' $false
                $records += & $a 'olddc' '10.0.0.99' $true
            }
            'child.example.local' {
                $records += & $srv '_ldap._tcp' 'cdc01.child.example.local'
                $records += & $ns 'cdc01.child.example.local'
                $records += & $a '@' '10.0.0.30' $false
            }
            default { throw ('The zone ' + $ZoneName + ' was not found on server ' + $ComputerName + '.') }
        }
        if ($RRType) { $records = @($records | Where-Object { $_.RecordType -eq ([string]$RRType).ToUpperInvariant() }) }
        if ($Name) { $records = @($records | Where-Object { $_.HostName -eq $Name }) }
        $records
    }
}

function Remove-FakeEnvironment {
    Remove-CommandStubs
    $global:ADVCFakeData = $null
}

# --- Fakes used by Pester mocks ---------------------------------------------------------

function global:Get-FakeCimInstance {
    param($CimSession, $ClassName, $Namespace, $Filter)
    $d = Get-FakeData
    $computer = ''
    if ($null -ne $CimSession) { $computer = [string]$CimSession.ComputerName }
    if (-not $computer) {
        switch ($ClassName) {
            'Win32_OperatingSystem' { return [pscustomobject]@{ Caption = 'Microsoft Windows Server 2022 Datacenter'; Version = '10.0.20348'; BuildNumber = '20348'; ProductType = 2 } }
            'Win32_ComputerSystem' { return [pscustomobject]@{ DomainRole = 5; PartOfDomain = $true; Domain = 'example.local' } }
            'Win32_LogicalDisk' { return [pscustomobject]@{ DeviceID = 'C:'; FreeSpace = [double]53687091200 } }
        }
        return $null
    }
    $dc = @($d.DCs | Where-Object { $_.HostName -eq $computer }) | Select-Object -First 1
    switch ($ClassName) {
        'Win32_OperatingSystem' { return [pscustomobject]@{ Caption = ('Microsoft ' + $dc.OperatingSystem); Version = '10.0.20348'; InstallDate = $d.Now.AddYears(-2); LastBootUpTime = $d.Now.AddDays(-12) } }
        'Win32_Service' {
            $names = @('NTDS', 'Netlogon', 'KDC', 'DFSR', 'DNS', 'W32Time', 'ADWS', 'IsmServ')
            return @($names | ForEach-Object { [pscustomobject]@{ Name = $_; State = 'Running'; StartMode = 'Auto' } }) + @([pscustomobject]@{ Name = 'NtFrs'; State = 'Stopped'; StartMode = 'Disabled' })
        }
        'Win32_Share' { return @([pscustomobject]@{ Name = 'SYSVOL' }, [pscustomobject]@{ Name = 'NETLOGON' }) }
        'Win32_NetworkAdapterConfiguration' {
            $dns = @('10.0.0.10', '10.1.0.10')
            if ($computer -eq 'dc01.example.local') { $dns = @('127.0.0.1', '10.1.0.10') }
            if ($computer -eq 'rodc01.example.local') { $dns = @('10.1.0.10', '8.8.8.8') }
            return [pscustomobject]@{ Description = 'Synthetic Ethernet Adapter'; InterfaceIndex = 4; IPAddress = @($dc.IPv4Address); DefaultIPGateway = @('10.0.0.1'); DNSServerSearchOrder = $dns; DNSDomain = $dc.Domain; DNSDomainSuffixSearchOrder = @($dc.Domain); DomainDNSRegistrationEnabled = $false; FullDNSRegistrationEnabled = $true }
        }
        'DfsrReplicatedFolderInfo' { return [pscustomobject]@{ ReplicatedFolderName = 'SYSVOL Share'; State = 4 } }
    }
    $null
}

function global:New-FakeCimSession {
    param($ComputerName)
    if ($ComputerName -eq 'cdc01.child.example.local') {
        throw (New-Object -TypeName System.UnauthorizedAccessException -ArgumentList 'Access is denied.')
    }
    if ($ComputerName -eq 'ns1.example.local') { throw 'WinRM cannot complete the operation (synthetic).' }
    [pscustomobject]@{ ComputerName = $ComputerName }
}

function global:Invoke-FakeResolveDnsName {
    param($Name, $Type, $Server)
    $d = Get-FakeData
    $n = ([string]$Name).ToLowerInvariant()
    $srv = @{
        '_ldap._tcp.dc._msdcs.example.local'                 = @('dc01.example.local', 'dc02.example.local', 'olddc.example.local')
        '_kerberos._tcp.dc._msdcs.example.local'             = @('dc01.example.local', 'dc02.example.local')
        '_ldap._tcp.pdc._msdcs.example.local'                = @('dc01.example.local')
        '_ldap._tcp.hq._sites.dc._msdcs.example.local'       = @('dc01.example.local')
        '_ldap._tcp.branch1._sites.dc._msdcs.example.local'  = @('dc02.example.local')
        '_ldap._tcp.dc._msdcs.child.example.local'           = @('cdc01.child.example.local')
        '_kerberos._tcp.dc._msdcs.child.example.local'       = @('cdc01.child.example.local')
        '_ldap._tcp.pdc._msdcs.child.example.local'          = @('cdc01.child.example.local')
        '_ldap._tcp.hq._sites.dc._msdcs.child.example.local' = @('cdc01.child.example.local')
        '_gc._tcp.example.local'                             = @('dc01.example.local', 'dc02.example.local', 'cdc01.child.example.local')
        '_ldap._tcp.gc._msdcs.example.local'                 = @('dc01.example.local', 'dc02.example.local', 'cdc01.child.example.local')
    }
    $type = [string]$Type
    if ($type -eq 'SRV' -and $srv.ContainsKey($n)) {
        return @($srv[$n] | ForEach-Object { [pscustomobject]@{ Name = $n; Type = 'SRV'; Section = 'Answer'; NameTarget = $_ } })
    }
    if ($type -eq 'CNAME') {
        foreach ($key in $d.Guids.Keys) {
            if ($n -eq ($d.Guids[$key] + '._msdcs.example.local')) {
                $dc = @($d.DCs | Where-Object { $_.Key -eq $key })[0]
                return @([pscustomobject]@{ Name = $n; Type = 'CNAME'; Section = 'Answer'; NameHost = $dc.HostName })
            }
        }
    }
    if ($type -eq 'NS' -and $n -eq 'example.local') {
        return @('dc01.example.local', 'dc02.example.local', 'ns1.example.local') | ForEach-Object { [pscustomobject]@{ Name = $n; Type = 'NS'; Section = 'Answer'; NameHost = $_ } }
    }
    if ($type -eq 'A' -or $type -eq 'A_AAAA') {
        if ($n -eq 'ns1.example.local') { return @([pscustomobject]@{ Name = $n; Type = 'A'; Section = 'Answer'; IPAddress = '10.0.0.53' }) }
        $dc = @($d.DCs | Where-Object { $_.HostName -eq $n }) | Select-Object -First 1
        if ($null -ne $dc) { return @([pscustomobject]@{ Name = $n; Type = 'A'; Section = 'Answer'; IPAddress = $dc.IPv4Address }) }
    }
    throw (New-Object -TypeName System.ComponentModel.Win32Exception -ArgumentList 9003)
}

function global:Invoke-FakeWinEvent {
    param($ComputerName, $FilterHashtable)
    $d = Get-FakeData
    $log = [string]$FilterHashtable.LogName
    if ($log -eq 'DFS Replication' -and $ComputerName -eq 'dc02.example.local') {
        return @([pscustomobject]@{ Id = 2213; TimeCreated = $d.Now.AddDays(-2) }, [pscustomobject]@{ Id = 2212; TimeCreated = $d.Now.AddDays(-2).AddMinutes(5) })
    }
    throw 'No events were found that match the specified selection criteria.'
}

function global:Get-FakeNativeOutput {
    param([string]$FilePath, [string[]]$Arguments)
    $d = Get-FakeData
    $tool = ([System.IO.Path]::GetFileNameWithoutExtension($FilePath)).ToLowerInvariant()
    $line = (@($Arguments) -join ' ')
    $out = @()
    $exit = 0
    switch ($tool) {
        'whoami' {
            $out = @('USER INFORMATION', '----------------', 'User Name      SID', 'example\synthetic-admin S-1-5-21-1000000001-1000000002-1000000003-500', '', 'GROUP INFORMATION', 'Mandatory Label\High Mandatory Level Label S-1-16-12288')
        }
        'nltest' {
            if ($line -match '/sc_query:(\S+)') {
                if ($line -match 'rodc01') { $out = @('I_NetLogonControl failed: Status = 5 0x5 ERROR_ACCESS_DENIED'); $exit = 5 }
                else { $out = @('Flags: 30 HAS_IP  HAS_TIMESERV', ('Trusted DC Name \\dc01.' + $Matches[1]), 'Trusted DC Connection Status Status = 0 0x0 NERR_Success', 'The command completed successfully') }
            }
            elseif ($line -match '/dsgetdc:child\.example\.local') { $out = @('           DC: \\cdc01.child.example.local', '      Address: \\10.0.0.30', '     Dom Name: child.example.local', 'The command completed successfully') }
            elseif ($line -match '/dsgetdc:') { $out = @('           DC: \\dc01.example.local', '      Address: \\10.0.0.10', '     Dom Name: example.local', 'The command completed successfully') }
            elseif ($line -match '/domain_trusts') { $out = @('List of domain trusts:', '    0: EXAMPLE example.local (NT 5) (Forest Tree Root) (Primary Domain) (Native)', '    1: CHILD child.example.local (NT 5) (Forest: 0) (Direct Outbound) (Direct Inbound) ( Attr: withinforest )', '    2: PARTNER partner.example (NT 5) (Direct Outbound) (Direct Inbound) ( Attr: quarantined )', 'The command completed successfully') }
            elseif ($line -match '/dsgetsite') { $out = @('HQ', 'The command completed successfully') }
        }
        'repadmin' {
            switch -Regex ($line) {
                '^/replsummary' {
                    $out = @('Replication Summary Start Time: 2026-12-07 10:00:00', '', 'Beginning data collection for replication summary, this may take awhile:', '', 'Source DSA          largest delta    fails/total %%   error',
                        ' DC01                      30m:00s    3 /   9   33  (1722) The RPC server is unavailable.', ' DC02                      30m:00s    0 /   6    0', '',
                        'Destination DSA     largest delta    fails/total %%   error', ' CDC01                     30m:00s    0 /   2    0', ' DC01                      30m:00s    0 /   3    0', ' DC02                      05h:00m:00s    3 /   3  100  (1722) The RPC server is unavailable.', ' RODC01                    30m:00s    0 /   3    0')
                }
                '^/showrepl' {
                    $out = @('showrepl_COLUMNS,Destination DSA Site,Destination DSA,Naming Context,Source DSA Site,Source DSA,Transport Type,Number of Failures,Last Failure Time,Last Success Time,Last Failure Status')
                    $fmt = 'yyyy-MM-dd HH:mm:ss'
                    $ok = $d.Now.AddMinutes(-30).ToString($fmt)
                    $old = $d.Now.AddHours(-5).ToString($fmt)
                    $fail = $d.Now.AddMinutes(-10).ToString($fmt)
                    $rows = @(
                        @('HQ', 'DC01', $d.Root, 'Branch1', 'DC02', 'RPC', '0', '0', $ok, '0'), @('HQ', 'DC01', $d.Config, 'Branch1', 'DC02', 'RPC', '0', '0', $ok, '0'), @('HQ', 'DC01', $d.Schema, 'Branch1', 'DC02', 'RPC', '0', '0', $ok, '0'),
                        @('Branch1', 'DC02', $d.Root, 'HQ', 'DC01', 'RPC', '0', '0', $ok, '0'), @('Branch1', 'DC02', $d.Config, 'HQ', 'DC01', 'RPC', '3', $fail, $old, '1722'), @('Branch1', 'DC02', $d.Schema, 'HQ', 'DC01', 'RPC', '0', '0', $ok, '0'),
                        @('Branch1', 'RODC01', $d.Root, 'Branch1', 'DC02', 'RPC', '0', '0', $ok, '0'), @('Branch1', 'RODC01', $d.Config, 'Branch1', 'DC02', 'RPC', '0', '0', $ok, '0'), @('Branch1', 'RODC01', $d.Schema, 'Branch1', 'DC02', 'RPC', '0', '0', $ok, '0'),
                        @('HQ', 'CDC01', $d.Config, 'HQ', 'DC01', 'RPC', '0', '0', $ok, '0'), @('HQ', 'CDC01', $d.Schema, 'HQ', 'DC01', 'RPC', '0', '0', $ok, '0'))
                    foreach ($r in $rows) { $out += ('showrepl_INFO,' + (@($r | ForEach-Object { '"' + $_ + '"' }) -join ',')) }
                }
                '^/showbackup' {
                    $t = $d.Now.AddDays(-1).ToString('yyyy-MM-dd HH:mm:ss')
                    $out = @('Repadmin: running command /showbackup against full DC dc01.example.local', $d.Root, '    Local USN                          Originating DSA  Org.USN  Org.Time/Date        Ver Attribute', '    =========                          ===============  =========  =============        === =========', ('        16410                HQ\DC01   16410  ' + $t + '   12 dSASignature'), '', $d.Config, ('        16411                HQ\DC01   16411  ' + $t + '   12 dSASignature'))
                }
                default { $out = @('repadmin ' + $line + ' (synthetic output)') }
            }
        }
        'dcdiag' {
            $server = ''
            if ($line -match '/s:(\S+)') { $server = (($Matches[1] -split '\.')[0]).ToUpperInvariant() }
            $out = @('Directory Server Diagnosis', '', 'Performing initial setup:', ('   Home Server = ' + $server))
            foreach ($m in [regex]::Matches($line, '/test:(\S+)')) {
                $test = $m.Groups[1].Value
                $result = 'passed'
                if ($server -eq 'DC02' -and $test -eq 'SystemLog') { $result = 'failed' }
                if ($server -eq 'RODC01' -and $test -eq 'KccEvent') {
                    $result = 'failed'
                    $out += ('         The event log Directory Service on server rodc01.example.local could')
                    $out += ('         not be queried, error 0x6ba "The RPC server is unavailable."')
                }
                $out += ('      ......................... ' + $server + ' ' + $result + ' test ' + $test)
            }
        }
        'w32tm' {
            if ($line -match '/computer:(\S+) /source') {
                $h = $Matches[1]
                if ($h -eq 'dc01.example.local') { $out = @('time.example.org,0x8') }
                elseif ($h -eq 'rodc01.example.local') { $out = @('Local CMOS Clock') }
                else { $out = @('dc01.example.local') }
            }
            elseif ($line -match '/computer:(\S+) /configuration') {
                $type = 'NT5DS'
                $ntp = 'time.windows.com,0x8'
                if ($Matches[1] -eq 'dc01.example.local') { $type = 'NTP'; $ntp = 'time.example.org,0x8' }
                $out = @('[Configuration]', '', 'EventLogFlags: 2 (Local)', 'AnnounceFlags: 10 (Local)', '', '[TimeProviders]', '', 'NtpClient (Local)', 'DllName: C:\Windows\system32\w32time.dll (Local)', 'Enabled: 1 (Local)', ('NtpServer: ' + $ntp + ' (Local)'), ('Type: ' + $type + ' (Local)'))
            }
            else { $out = @('w32tm ' + $line + ' (synthetic output)') }
        }
        'dfsrmig' {
            if ($line -eq '/getglobalstate') { $out = @("Current DFSR global state: 'Eliminated'", 'Succeeded.') }
            else { $out = @("All domain controllers have migrated successfully to the Global state ('Eliminated').", 'Migration has reached a consistent state on all domain controllers.', 'Succeeded.') }
        }
        'netdom' { $out = @('Schema master               dc01.example.local', 'Domain naming master        dc01.example.local', 'PDC                         dc01.example.local', 'RID pool manager            dc01.example.local', 'Infrastructure master       dc01.example.local', 'The command completed successfully.') }
        'dnscmd' { $out = @('dnscmd ' + $line + ' (synthetic output)', 'Command completed successfully.') }
        default { $out = @('(synthetic output)') }
    }
    [pscustomobject]@{ ExitCode = $exit; StdOut = $out; StdErr = @(); TimedOut = $false }
}

function Register-FakeMocks {
    <#
        Registers the Pester mocks for the synthetic environment. Call from BeforeAll.
        -ModulePrefix 'ADVC.' targets the dynamic modules of the bundled single script.
    #>
    param([string]$ModulePrefix = '')
    $remoteModules = @('PreFlight', 'DomainControllers', 'SysvolTime', 'DNS')
    foreach ($m in $remoteModules) {
        Mock -ModuleName ($ModulePrefix + $m) -CommandName Get-CimInstance -RemoveParameterType 'CimSession' -MockWith { Get-FakeCimInstance -CimSession $CimSession -ClassName $ClassName -Namespace $Namespace -Filter $Filter }
        Mock -ModuleName ($ModulePrefix + $m) -CommandName New-CimSessionOption -MockWith { [pscustomobject]@{ Protocol = $Protocol } }
        Mock -ModuleName ($ModulePrefix + $m) -CommandName New-CimSession -RemoveParameterType 'SessionOption' -MockWith { New-FakeCimSession -ComputerName $ComputerName }
        Mock -ModuleName ($ModulePrefix + $m) -CommandName Remove-CimSession -RemoveParameterType 'CimSession' -MockWith { }
    }
    foreach ($m in @('FSMO', 'DNS', 'DomainControllers', 'StaleMetadata')) {
        Mock -ModuleName ($ModulePrefix + $m) -CommandName Resolve-DnsName -MockWith { Invoke-FakeResolveDnsName -Name $Name -Type $Type -Server $Server }
    }
    foreach ($m in @('Backup', 'SysvolTime')) {
        Mock -ModuleName ($ModulePrefix + $m) -CommandName Get-WinEvent -MockWith { Invoke-FakeWinEvent -ComputerName $ComputerName -FilterHashtable @($FilterHashtable)[0] }
    }
    foreach ($m in @('PreFlight', 'DomainControllers', 'StaleMetadata')) {
        Mock -ModuleName ($ModulePrefix + $m) -CommandName Test-TcpPortBatch -MockWith {
            foreach ($t in $Targets) { [pscustomobject]@{ ComputerName = $t.ComputerName; Port = [int]$t.Port; Reachable = -not ($t.ComputerName -eq 'cdc01.child.example.local' -and [int]$t.Port -eq 5985); Method = 'TcpClient'; Detail = '' } }
        }
    }
    Mock -ModuleName ($ModulePrefix + 'DomainControllers') -CommandName Get-LdapsCertificate -MockWith {
        $days = @{ 'dc01.example.local' = 41; 'dc02.example.local' = 20; 'rodc01.example.local' = 200; 'cdc01.child.example.local' = -3 }
        $notAfter = (Get-Date).AddDays($days[$ComputerName] + 0.5)
        [pscustomobject]@{ Subject = ('CN=' + $ComputerName); Issuer = 'CN=Synthetic Issuing CA'; NotBefore = (Get-Date).AddYears(-1); NotAfter = $notAfter; Thumbprint = '00112233445566778899AABBCCDDEEFF00112233'; SubjectAltNames = ('DNS Name=' + $ComputerName) }
    }
    Mock -ModuleName ($ModulePrefix + 'FSMO') -CommandName Test-LdapBind -MockWith { $Server -ne 'oldchild.child.example.local' }
    Mock -ModuleName ($ModulePrefix + 'PreFlight') -CommandName Get-Module -ParameterFilter { $ListAvailable } -MockWith { [pscustomobject]@{ Name = @($Name)[0]; Version = [version]'1.0.1.0' } }
    Mock -ModuleName ($ModulePrefix + 'PreFlight') -CommandName Import-Module -ParameterFilter { @($Name) -contains 'ActiveDirectory' -or @($Name) -contains 'DnsServer' } -MockWith { }
    Mock -ModuleName ($ModulePrefix + 'NativeTools') -CommandName Resolve-NativeToolPath -MockWith { if ($Executable -eq 'wbadmin.exe') { $null } else { 'C:\Windows\System32\' + $Executable } }
    Mock -ModuleName ($ModulePrefix + 'NativeTools') -CommandName Invoke-NativeProcess -MockWith { Get-FakeNativeOutput -FilePath $FilePath -Arguments $Arguments }
}
