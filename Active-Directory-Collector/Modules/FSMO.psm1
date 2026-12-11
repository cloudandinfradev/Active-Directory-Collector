#Requires -Version 5.1
<#
    FSMO.psm1 - FSMO role holders (plan sections 10 and 13).

    Primary sources: Get-ADForest (Schema Master, Domain Naming Master) and Get-ADDomain
    (PDC Emulator, RID Master, Infrastructure Master). The raw fSMORoleOwner value is read
    with Get-ADObject to detect orphaned (deleted, \0ADEL:) holders. Cross-checks:
    netdom query fsmo and nltest /dsgetdc:<domain> /pdc. Roles are never moved or seized.
#>

Import-Module (Join-Path -Path $PSScriptRoot -ChildPath 'Core.psm1')
Import-Module (Join-Path -Path $PSScriptRoot -ChildPath 'NativeTools.psm1')

function Get-FsmoOwnerValue {
    <# .SYNOPSIS Reads the raw fSMORoleOwner attribute of a role object. #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [string]$ObjectDN,
        [Parameter(Mandatory = $true)] [string]$Server
    )
    $object = Get-ADObject -Identity $ObjectDN -Properties 'fSMORoleOwner' -Server $Server -ErrorAction Stop
    [string](Get-PropertyValue -InputObject $object -Name 'fSMORoleOwner')
}

function ConvertFrom-NltestDsGetDc {
    <#
    .SYNOPSIS
        Parses nltest /dsgetdc output for the "DC: \\name" line. The label is not
        localised in practice, but a missing match returns ''.
    #>
    [CmdletBinding()]
    param([AllowEmptyCollection()] [string[]]$Lines)
    foreach ($line in @($Lines)) {
        if ($line -match '^\s*DC:\s*\\\\(\S+)') { return $Matches[1].ToLowerInvariant() }
    }
    ''
}

function Test-FsmoHolder {
    <# .SYNOPSIS Runs the reachability checks for one role holder. #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [hashtable]$Context,
        [AllowEmptyString()] [string]$Holder
    )
    $result = [ordered]@{ InDcInventory = ''; ResolvesInDns = ''; LdapBind = ''; DnsRecords = @(); DnsError = '' }
    if (-not $Holder) { return $result }
    $hostName = $Holder.ToLowerInvariant()
    $result.InDcInventory = (@($Context.Environment.DomainControllers | Where-Object { $_.HostName -eq $hostName }).Count -gt 0)
    if (Test-CollectorCommand -Context $Context -Name 'Resolve-DnsName') {
        try {
            $result.DnsRecords = @(Resolve-DnsName -Name $hostName -Type A_AAAA -DnsOnly -QuickTimeout -ErrorAction Stop)
            $result.ResolvesInDns = $true
        }
        catch { $result.ResolvesInDns = $false; $result.DnsError = (Get-ErrorSummary -ErrorRecord $_) }
    }
    elseif (Test-FullLanguageMode) {
        # Windows Server 2008 R2 host: the system resolver instead of Resolve-DnsName.
        try {
            $result.DnsRecords = @(Resolve-HostNameViaSystem -HostName $hostName)
            $result.ResolvesInDns = ($result.DnsRecords.Count -gt 0)
        }
        catch { $result.ResolvesInDns = $false; $result.DnsError = ('System resolver: ' + (Get-ErrorSummary -ErrorRecord $_)) }
    }
    else { $result.DnsError = 'Resolve-DnsName is not available on this host' }
    if (Test-FullLanguageMode) { $result.LdapBind = Test-LdapBind -Server $hostName }
    else {
        try { $null = Get-ADRootDSE -Server $hostName -ErrorAction Stop; $result.LdapBind = $true } catch { $result.LdapBind = $false }
    }
    $result
}

function Get-FsmoRoleHolders {
    <# .SYNOPSIS Builds 06-FSMO-Role-Holders.csv: the two forest roles and three roles per domain. #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] [hashtable]$Context)

    $environment = $Context.Environment
    $server = $environment.DiscoveryServer
    $forest = $environment.ForestObject
    $roles = @()
    $roles += [pscustomobject]@{ Role = 'SchemaMaster'; Scope = 'Forest'; Domain = $environment.ForestRootDomain; Holder = [string]$forest.SchemaMaster; ObjectDN = $environment.SchemaNC; Server = $server; Source = 'Get-ADForest' }
    $roles += [pscustomobject]@{ Role = 'DomainNamingMaster'; Scope = 'Forest'; Domain = $environment.ForestRootDomain; Holder = [string]$forest.DomainNamingMaster; ObjectDN = ('CN=Partitions,' + $environment.ConfigurationNC); Server = $server; Source = 'Get-ADForest' }

    $pdcLocator = @{}
    foreach ($domainName in @($environment.Domains)) {
        $domain = $null
        $domainServer = Get-DomainQueryServer -Context $Context -Domain $domainName
        if ($environment.DomainObjects.ContainsKey($domainName)) { $domain = $environment.DomainObjects[$domainName] }
        if ($null -eq $domain) {
            try {
                $domain = Get-ADDomain -Identity $domainName -Server $domainServer -ErrorAction Stop
                $environment.DomainObjects[$domainName] = $domain
            }
            catch {
                $status = Get-ErrorCollectionStatus -ErrorRecord $_
                foreach ($role in @('PDCEmulator', 'RIDMaster', 'InfrastructureMaster')) {
                    New-CollectorRecord -Context $Context -Source 'Get-ADDomain' -CollectionStatus $status -Domain $domainName -SourceServer $domainServer -Data ([ordered]@{ Role = $role; Scope = 'Domain'; HealthStatus = 'NotAssessed' }) -Detail (Get-ErrorSummary -ErrorRecord $_)
                }
                continue
            }
        }
        $domainDN = [string]$domain.DistinguishedName
        $roles += [pscustomobject]@{ Role = 'PDCEmulator'; Scope = 'Domain'; Domain = $domainName; Holder = [string]$domain.PDCEmulator; ObjectDN = $domainDN; Server = $domainServer; Source = 'Get-ADDomain' }
        $roles += [pscustomobject]@{ Role = 'RIDMaster'; Scope = 'Domain'; Domain = $domainName; Holder = [string]$domain.RIDMaster; ObjectDN = ('CN=RID Manager$,CN=System,' + $domainDN); Server = $domainServer; Source = 'Get-ADDomain' }
        $roles += [pscustomobject]@{ Role = 'InfrastructureMaster'; Scope = 'Domain'; Domain = $domainName; Holder = [string]$domain.InfrastructureMaster; ObjectDN = ('CN=Infrastructure,' + $domainDN); Server = $domainServer; Source = 'Get-ADDomain' }

        try {
            $nltest = Invoke-ReadOnlyNativeTool -Tool 'nltest' -Arguments @(('/dsgetdc:' + $domainName), '/pdc') -TimeoutSeconds 60 -Context $Context
            if ($nltest.Available) {
                Add-RawEvidence -Context $Context -RelativePath ('nltest-dsgetdc-' + $domainName + '-pdc.txt') -Lines (Get-NativeEvidenceLines -Result $nltest) -Source ('nltest /dsgetdc:' + $domainName + ' /pdc') -Module 'FSMO'
                if ($nltest.Succeeded) { $pdcLocator[$domainName] = ConvertFrom-NltestDsGetDc -Lines $nltest.StdOut }
                else { $pdcLocator[$domainName] = 'Failed: ' + $nltest.Error }
            }
            else { $pdcLocator[$domainName] = 'NotAvailable' }
        }
        catch { $pdcLocator[$domainName] = 'Failed: ' + (Get-ErrorSummary -ErrorRecord $_) }
    }

    try {
        $netdom = Invoke-ReadOnlyNativeTool -Tool 'netdom' -Arguments @('query', 'fsmo') -TimeoutSeconds 120 -Context $Context
        if ($netdom.Available) { Add-RawEvidence -Context $Context -RelativePath 'netdom-query-fsmo.txt' -Lines (Get-NativeEvidenceLines -Result $netdom) -Source 'netdom query fsmo' -Module 'FSMO' }
    }
    catch { Write-CollectorLog -Context $Context -Level WARN -Module 'FSMO' -Message ('netdom query fsmo: ' + (Get-ErrorSummary -ErrorRecord $_)) }

    $checked = @{}
    $rawRoles = @()
    foreach ($role in $roles) {
        $details = @()
        $status = 'Success'
        $ownerValue = ''
        $ownerError = ''
        try { $ownerValue = Get-FsmoOwnerValue -ObjectDN $role.ObjectDN -Server $role.Server }
        catch { $status = 'Partial'; $ownerError = (Get-ErrorSummary -ErrorRecord $_); $details += ('fSMORoleOwner: ' + $ownerError) }

        $orphaned = (Test-FsmoOwnerOrphaned -Value $ownerValue) -or (Test-FsmoOwnerOrphaned -Value $role.Holder)
        $holderKey = ([string]$role.Holder).ToLowerInvariant()
        if (-not $checked.ContainsKey($holderKey)) { $checked[$holderKey] = Test-FsmoHolder -Context $Context -Holder $role.Holder }
        $checks = $checked[$holderKey]

        $locator = ''
        if ($role.Role -eq 'PDCEmulator' -and $pdcLocator.ContainsKey($role.Domain)) {
            $located = [string]$pdcLocator[$role.Domain]
            if ($located -eq 'NotAvailable' -or $located -like 'Failed:*') { $locator = $located }
            elseif ($located -eq $holderKey) { $locator = 'Match' }
            else { $locator = 'Mismatch (' + $located + ')' }
        }

        $health = 'Healthy'
        if ($orphaned) {
            $health = 'Critical'
            $details += 'Role holder refers to a deleted NTDS Settings object (orphaned role)'
        }
        else {
            if ($checks.InDcInventory -eq $false) { $health = 'Warning'; $details += 'Holder not in the discovered DC inventory' }
            if ($checks.ResolvesInDns -eq $false) { $health = 'Warning'; $details += 'Holder does not resolve in DNS' }
            if ($checks.LdapBind -eq $false) { $health = 'Warning'; $details += 'Holder did not answer an LDAP bind' }
            if ($locator -like 'Mismatch*') { $health = 'Warning'; $details += 'DC locator returned a different PDC' }
        }
        if ($status -ne 'Success' -and $health -eq 'Healthy') { $health = 'NotAssessed' }
        $rawRoles += [ordered]@{
            Role = $role.Role; Scope = $role.Scope; Domain = $role.Domain; HolderReported = $role.Holder; HolderSource = $role.Source
            RoleObjectDN = $role.ObjectDN; QueryServer = $role.Server; fSMORoleOwner = $ownerValue; fSMORoleOwnerError = $ownerError
            HolderChecks = $checks; PdcLocator = $locator
        }

        New-CollectorRecord -Context $Context -Source ($role.Source + '; Get-ADObject (fSMORoleOwner)') -CollectionStatus $status -Domain $role.Domain -SourceServer $role.Server -Data ([ordered]@{
                Role             = $role.Role
                Scope            = $role.Scope
                Holder           = $role.Holder
                RoleObjectDN     = $role.ObjectDN
                FsmoRoleOwnerDN  = $ownerValue
                IsOrphaned       = $orphaned
                InDcInventory    = $checks.InDcInventory
                ResolvesInDns    = $checks.ResolvesInDns
                LdapBind         = $checks.LdapBind
                LocatorCrossCheck = $locator
                HealthStatus     = $health
            }) -Detail ($details -join '; ')
    }
    Add-RawJsonEvidence -Context $Context -RelativePath 'FSMO-Role-Objects.json' -InputObject @($rawRoles) -Source 'Get-ADForest; Get-ADDomain; Get-ADObject (fSMORoleOwner); Resolve-DnsName; LDAP bind' -Module 'FSMO'
}

Export-ModuleMember -Function Get-FsmoOwnerValue, ConvertFrom-NltestDsGetDc, Test-FsmoHolder, Get-FsmoRoleHolders
