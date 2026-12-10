#Requires -Version 5.1
<#
    Trusts.psm1 - trust discovery and read-only secure channel status (plan section 14,
    Appendix C).

    Primary source: Get-ADTrust -Filter * -Properties * per domain, failing over to another
    DC when AD Web Services cannot be reached and then to an LDAP read of the trustedDomain
    objects. Raw evidence: nltest /domain_trusts /all_trusts /v.

    Trust validation runs on every collection and uses ONLY
    nltest /server:<DC> /sc_query:<TrustedDomain>, which reports the last known secure
    channel state. nltest /sc_verify, netdom trust /verify, Test-ComputerSecureChannel and
    the .NET Verify*TrustRelationship methods are never used: they can rebuild or repair
    the channel. A channel that cannot be queried is a collection status, not a broken trust.
#>

Import-Module (Join-Path -Path $PSScriptRoot -ChildPath 'Core.psm1')
Import-Module (Join-Path -Path $PSScriptRoot -ChildPath 'NativeTools.psm1')

# Appendix C: trustAttributes bits.
$script:TrustAttributeFlags = @(
    @{ Bit = 0x1; Name = 'NON_TRANSITIVE' }
    @{ Bit = 0x2; Name = 'UPLEVEL_ONLY' }
    @{ Bit = 0x4; Name = 'QUARANTINED_DOMAIN' }
    @{ Bit = 0x8; Name = 'FOREST_TRANSITIVE' }
    @{ Bit = 0x10; Name = 'CROSS_ORGANIZATION' }
    @{ Bit = 0x20; Name = 'WITHIN_FOREST' }
    @{ Bit = 0x40; Name = 'TREAT_AS_EXTERNAL' }
    @{ Bit = 0x80; Name = 'USES_RC4_ENCRYPTION' }
    @{ Bit = 0x200; Name = 'CROSS_ORGANIZATION_NO_TGT_DELEGATION' }
    @{ Bit = 0x400; Name = 'PIM_TRUST' }
    @{ Bit = 0x800; Name = 'CROSS_ORGANIZATION_ENABLE_TGT_DELEGATION' }
)

# msDS-SupportedEncryptionTypes bits.
$script:EncryptionTypeFlags = @(
    @{ Bit = 0x1; Name = 'DES-CBC-CRC' }
    @{ Bit = 0x2; Name = 'DES-CBC-MD5' }
    @{ Bit = 0x4; Name = 'RC4-HMAC' }
    @{ Bit = 0x8; Name = 'AES128-CTS-HMAC-SHA1-96' }
    @{ Bit = 0x10; Name = 'AES256-CTS-HMAC-SHA1-96' }
    @{ Bit = 0x20; Name = 'AES256-CTS-HMAC-SHA1-96-SK' }
)

function ConvertFrom-FlagValue {
    <# .SYNOPSIS Decodes a bit field; unknown bits are reported as UNKNOWN_0x.. so no flag is lost. #>
    [CmdletBinding()]
    param([AllowNull()] $Value, [Parameter(Mandatory = $true)] [object[]]$Flags)
    if ($null -eq $Value -or [string]$Value -eq '') { return @() }
    $remaining = [long]$Value
    $names = @()
    foreach ($flag in $Flags) {
        if (($remaining -band [long]$flag.Bit) -ne 0) {
            $names += $flag.Name
            $remaining = $remaining -band (-bnot [long]$flag.Bit)
        }
    }
    $bit = [long]1
    for ($i = 0; $i -lt 32; $i++) {
        if (($remaining -band $bit) -ne 0) { $names += ('UNKNOWN_0x{0:X}' -f $bit) }
        $bit = $bit * 2
    }
    , $names
}

function ConvertTo-EnumNumber {
    <#
    .SYNOPSIS
        Returns the numeric value of an enum or number (the ADTrust Direction and TrustType
        properties are enums of the raw trustDirection and trustType attributes), or ''.
    #>
    [CmdletBinding()]
    param([AllowNull()] $Value)
    if ($null -eq $Value) { return '' }
    if ($Value -is [System.Enum]) { return [long]$Value }
    $number = [long]0
    if ([long]::TryParse([string]$Value, [ref]$number)) { return $number }
    ''
}

function ConvertFrom-TrustAttributes {
    <# .SYNOPSIS Decodes trustAttributes with Appendix C. #>
    [CmdletBinding()]
    param([AllowNull()] $Value)
    ConvertFrom-FlagValue -Value $Value -Flags $script:TrustAttributeFlags
}

function ConvertFrom-SupportedEncryptionTypes {
    <# .SYNOPSIS Decodes msDS-SupportedEncryptionTypes. #>
    [CmdletBinding()]
    param([AllowNull()] $Value)
    ConvertFrom-FlagValue -Value $Value -Flags $script:EncryptionTypeFlags
}

function Get-TrustRc4Indicator {
    <#
    .SYNOPSIS
        Returns True (RC4 only), False (AES available) or Likely (encryption types not set
        and no AES keys flag, so the trust uses RC4 by default).
    #>
    [CmdletBinding()]
    param([AllowNull()] $SupportedEncryptionTypes, [AllowNull()] $TrustAttributes, [AllowNull()] $UsesAesKeys)
    if ($null -ne $SupportedEncryptionTypes -and [string]$SupportedEncryptionTypes -ne '' -and [long]$SupportedEncryptionTypes -ne 0) {
        $value = [long]$SupportedEncryptionTypes
        $hasAes = ($value -band 0x38) -ne 0
        $hasRc4 = ($value -band 0x4) -ne 0
        if ($hasAes) { return 'False' }
        if ($hasRc4) { return 'True' }
        return 'False'
    }
    if ($UsesAesKeys -eq $true) { return 'False' }
    if ($null -ne $TrustAttributes -and ([long]$TrustAttributes -band 0x80) -ne 0) { return 'True' }
    'Likely'
}

function Get-TrustCategory {
    <#
    .SYNOPSIS
        Names the kind of trust: ParentChild, TreeRoot, Shortcut, Forest, External, Realm or
        Unknown. Get-ADTrust only reports TrustType (Uplevel, Downlevel, MIT), which does not
        tell a forest trust from an external one.
    .DESCRIPTION
        Realm: trustType MIT (3). Within the forest (WITHIN_FOREST or IntraForest):
        TreeRoot when IsTreeRoot is set, ParentChild when one DNS name is a child of the
        other, otherwise Shortcut. Outside the forest: Forest when FOREST_TRANSITIVE or
        ForestTransitive is set, otherwise External for Windows trusts (Uplevel or Downlevel).
    #>
    [CmdletBinding()]
    param(
        [AllowNull()] $TrustType,
        [AllowNull()] $TrustAttributes,
        [AllowNull()] $IntraForest,
        [AllowNull()] $ForestTransitive,
        [AllowNull()] $IsTreeRoot,
        [string]$SourceDomain,
        [string]$TargetDomain
    )
    $typeNumber = ConvertTo-EnumNumber -Value $TrustType
    $typeName = [string]$TrustType
    $attributes = [long]0
    if ($null -ne $TrustAttributes -and [string]$TrustAttributes -ne '') { $attributes = [long]$TrustAttributes }

    if ($typeNumber -eq 3 -or $typeName -eq 'MIT' -or $typeName -eq 'Kerberos') { return 'Realm' }

    $withinForest = ($IntraForest -eq $true -or [string]$IntraForest -eq 'True' -or ($attributes -band 0x20) -ne 0)
    if ($withinForest) {
        if ($IsTreeRoot -eq $true -or [string]$IsTreeRoot -eq 'True') { return 'TreeRoot' }
        $source = ([string]$SourceDomain).ToLowerInvariant().TrimEnd('.')
        $target = ([string]$TargetDomain).ToLowerInvariant().TrimEnd('.')
        if ($source -and $target -and ($source.EndsWith('.' + $target) -or $target.EndsWith('.' + $source))) { return 'ParentChild' }
        return 'Shortcut'
    }

    if ($ForestTransitive -eq $true -or [string]$ForestTransitive -eq 'True' -or ($attributes -band 0x8) -ne 0) { return 'Forest' }
    if ($typeNumber -eq 1 -or $typeNumber -eq 2 -or $typeName -eq 'Uplevel' -or $typeName -eq 'Downlevel') { return 'External' }
    'Unknown'
}

function Get-TrustTransitivity {
    <#
    .SYNOPSIS
        Returns whether a trust is transitive. External trusts never are, whatever the
        NON_TRANSITIVE bit says. Other kinds are transitive unless NON_TRANSITIVE is set.
    #>
    [CmdletBinding()]
    param([string]$TrustCategory, [AllowNull()] $DisallowTransivity, [AllowNull()] $TrustAttributes)
    if ($TrustCategory -eq 'External') { return $false }
    if ($DisallowTransivity -eq $true -or [string]$DisallowTransivity -eq 'True') { return $false }
    if ($null -ne $TrustAttributes -and [string]$TrustAttributes -ne '' -and ([long]$TrustAttributes -band 0x1) -ne 0) { return $false }
    $true
}

function Get-TrustRelationshipKey {
    <# .SYNOPSIS Returns a key shared by both ends of the same trust (sorted lower-case pair). #>
    [CmdletBinding()]
    param([string]$Source, [string]$Target)
    $pair = @(([string]$Source).ToLowerInvariant().TrimEnd('.'), ([string]$Target).ToLowerInvariant().TrimEnd('.')) | Sort-Object
    $pair -join '<->'
}

function ConvertFrom-NltestScQuery {
    <#
    .SYNOPSIS
        Parses nltest /sc_query output. Returns Parsed, ConnectionStatusCode, StatusName,
        TrustedDC and CommandFailed (I_NetLogonControl failed, e.g. access denied or the
        DC is unreachable).
    #>
    [CmdletBinding()]
    param([AllowEmptyCollection()] [string[]]$Lines)
    $result = [ordered]@{ Parsed = $false; ConnectionStatusCode = $null; StatusName = ''; TrustedDC = ''; CommandFailed = $false; FailureCode = $null; FailureName = '' }
    foreach ($line in @($Lines)) {
        if ($line -match 'I_NetLogonControl failed:\s*Status\s*=\s*(\d+)\s+(0x[0-9a-fA-F]+)\s*(\S*)') {
            $result.Parsed = $true
            $result.CommandFailed = $true
            $result.FailureCode = [long]$Matches[1]
            $result.FailureName = $Matches[3]
        }
        elseif ($line -match 'Trusted DC Name\s+\\\\(\S+)') {
            $result.TrustedDC = $Matches[1]
        }
        elseif ($line -match 'Trusted DC Connection Status\s+Status\s*=\s*(\d+)\s+(0x[0-9a-fA-F]+)\s*(\S*)') {
            $result.Parsed = $true
            $result.ConnectionStatusCode = [long]$Matches[1]
            $result.StatusName = $Matches[3]
        }
    }
    [pscustomobject]$result
}

function Invoke-TrustSecureChannelQuery {
    <#
    .SYNOPSIS
        Queries the secure channel of one trust from every DC of the source domain with
        nltest /server:<DC> /sc_query:<TrustedDomain>. Returns an aggregate object.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [hashtable]$Context,
        [Parameter(Mandatory = $true)] [string]$SourceDomain,
        [Parameter(Mandatory = $true)] [string]$TrustedDomain
    )

    $perDc = @()
    $queried = 0
    $collected = 0
    $errors = 0
    $denied = 0
    $progressItems = @(@(Get-InScopeDomainControllers -Context $Context -Domain $SourceDomain))
    $progressIndex = 0
    foreach ($dc in $progressItems) {
        $progressIndex++
        Write-CollectorItemProgress -Context $Context -Activity ('Secure channel to ' + $TrustedDomain) -Item $dc.HostName -Index $progressIndex -Total $progressItems.Count
        $queried++
        try {
            $r = Invoke-ReadOnlyNativeTool -Tool 'nltest' -Arguments @(('/server:' + $dc.HostName), ('/sc_query:' + $TrustedDomain)) -TimeoutSeconds 60 -Context $Context
        }
        catch {
            $perDc += ($dc.Name + ': refused - ' + (Get-ErrorSummary -ErrorRecord $_))
            continue
        }
        if (-not $r.Available) {
            return [pscustomobject]@{ CollectionStatus = 'NotAvailable'; Result = 'NotAssessed'; Detail = 'nltest.exe not present'; DcsQueried = 0 }
        }
        Add-RawEvidence -Context $Context -RelativePath ('nltest-sc_query\' + $dc.Name + '-' + $TrustedDomain + '.txt') -Lines (Get-NativeEvidenceLines -Result $r) -Source ('nltest /server:' + $dc.HostName + ' /sc_query:' + $TrustedDomain) -Module 'Trusts'
        $parsed = ConvertFrom-NltestScQuery -Lines (@($r.StdOut) + @($r.StdErr))
        if ($parsed.CommandFailed) {
            if ($parsed.FailureName -eq 'ERROR_ACCESS_DENIED' -or $parsed.FailureCode -eq 5) { $denied++; $perDc += ($dc.Name + ': AccessDenied') }
            else { $perDc += ($dc.Name + ': query failed ' + $parsed.FailureCode + ' ' + $parsed.FailureName) }
        }
        elseif ($parsed.Parsed -and $null -ne $parsed.ConnectionStatusCode) {
            $collected++
            if ($parsed.ConnectionStatusCode -ne 0) { $errors++ }
            $text = $dc.Name + ': ' + $parsed.ConnectionStatusCode + ' ' + $parsed.StatusName
            if ($parsed.TrustedDC) { $text = $text + ' (' + $parsed.TrustedDC + ')' }
            $perDc += $text
        }
        else {
            $perDc += ($dc.Name + ': output not parsed (exit code ' + $r.ExitCode + ')')
        }
    }

    $status = 'Success'
    if ($queried -eq 0) { $status = 'NotAvailable' }
    elseif ($collected -eq 0) { if ($denied -eq $queried) { $status = 'AccessDenied' } else { $status = 'Failed' } }
    elseif ($collected -lt $queried) { $status = 'Partial' }

    $result = 'NotAssessed'
    if ($collected -gt 0) { if ($errors -gt 0) { $result = 'SecureChannelError' } else { $result = 'SecureChannelOK' } }
    [pscustomobject]@{ CollectionStatus = $status; Result = $result; Detail = ($perDc -join '; '); DcsQueried = $queried }
}

function ConvertFrom-LdapTrustedDomain {
    <#
    .SYNOPSIS
        Shapes a trustedDomain object read through LDAP like Get-ADTrust output, so the
        trust inventory can be built when AD Web Services is unavailable. Direction and
        TrustType are mapped from trustDirection and trustType; the Boolean properties come
        from trustAttributes and msDS-SupportedEncryptionTypes. IsTreeParent and IsTreeRoot
        are not stored on the object and are left empty.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] $Entry,
        [Parameter(Mandatory = $true)] [string]$SourceDomainDN
    )
    $directionNames = @{ 0 = 'Disabled'; 1 = 'Inbound'; 2 = 'Outbound'; 3 = 'BiDirectional' }
    $typeNames = @{ 1 = 'Downlevel'; 2 = 'Uplevel'; 3 = 'MIT'; 4 = 'DCE' }
    $directionRaw = $null
    if ($null -ne $Entry.trustDirection -and [string]$Entry.trustDirection -ne '') { $directionRaw = [int]$Entry.trustDirection }
    $typeRaw = $null
    if ($null -ne $Entry.trustType -and [string]$Entry.trustType -ne '') { $typeRaw = [int]$Entry.trustType }
    $attributes = $null
    if ($null -ne $Entry.trustAttributes -and [string]$Entry.trustAttributes -ne '') { $attributes = [long]$Entry.trustAttributes }
    $encTypes = $null
    if ($null -ne $Entry.'msDS-SupportedEncryptionTypes' -and [string]$Entry.'msDS-SupportedEncryptionTypes' -ne '') { $encTypes = [long]$Entry.'msDS-SupportedEncryptionTypes' }
    $direction = $directionRaw
    if ($null -ne $directionRaw -and $directionNames.ContainsKey($directionRaw)) { $direction = $directionNames[$directionRaw] }
    $trustType = $typeRaw
    if ($null -ne $typeRaw -and $typeNames.ContainsKey($typeRaw)) { $trustType = $typeNames[$typeRaw] }
    $a = [long]0
    if ($null -ne $attributes) { $a = $attributes }
    $usesAes = $null
    if ($null -ne $encTypes) { $usesAes = (($encTypes -band 0x18) -ne 0) }
    [pscustomobject]@{
        Name                            = [string]$Entry.name
        Source                          = $SourceDomainDN
        Target                          = [string]$Entry.trustPartner
        Direction                       = $direction
        TrustDirectionRaw               = $directionRaw
        TrustType                       = $trustType
        TrustTypeRaw                    = $typeRaw
        TrustAttributes                 = $attributes
        DisallowTransivity              = (($a -band 0x1) -ne 0)
        UplevelOnly                     = (($a -band 0x2) -ne 0)
        SIDFilteringQuarantined         = (($a -band 0x4) -ne 0)
        ForestTransitive                = (($a -band 0x8) -ne 0)
        SelectiveAuthentication         = (($a -band 0x10) -ne 0)
        IntraForest                     = (($a -band 0x20) -ne 0)
        SIDFilteringForestAware         = (($a -band 0x40) -ne 0)
        UsesRC4Encryption               = (($a -band 0x80) -ne 0)
        TGTDelegation                   = (($a -band 0x800) -ne 0)
        IsTreeParent                    = $null
        IsTreeRoot                      = $null
        UsesAESKeys                     = $usesAes
        flatName                        = [string]$Entry.flatName
        securityIdentifier              = $Entry.securityIdentifier
        'msDS-SupportedEncryptionTypes' = $encTypes
        whenCreated                     = $Entry.whenCreated
        whenChanged                     = $Entry.whenChanged
        DistinguishedName               = [string]$Entry.distinguishedName
    }
}

function Get-TrustsViaLdap {
    <#
    .SYNOPSIS
        LDAP fallback for Get-ADTrust: reads the trustedDomain objects under CN=System of
        one domain with a read-only search and returns them shaped like Get-ADTrust output.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [string]$Domain,
        [Parameter(Mandatory = $true)] [string]$Server,
        [int]$TimeoutSeconds = 60
    )
    $domainDN = ConvertTo-DomainDN -DomainName $Domain
    $properties = @('name', 'trustPartner', 'flatName', 'trustDirection', 'trustType', 'trustAttributes', 'securityIdentifier', 'msDS-SupportedEncryptionTypes', 'whenCreated', 'whenChanged', 'distinguishedName')
    foreach ($entry in @(Invoke-LdapSearch -Server $Server -SearchBase ('CN=System,' + $domainDN) -LdapFilter '(objectClass=trustedDomain)' -Scope OneLevel -Properties $properties -TimeoutSeconds $TimeoutSeconds)) {
        ConvertFrom-LdapTrustedDomain -Entry $entry -SourceDomainDN $domainDN
    }
}

function Get-TrustInventory {
    <# .SYNOPSIS Builds 07-Trusts-Full.csv: one row per source-to-target relationship. #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] [hashtable]$Context)

    try {
        $raw = Invoke-ReadOnlyNativeTool -Tool 'nltest' -Arguments @('/domain_trusts', '/all_trusts', '/v') -TimeoutSeconds 60 -Context $Context
        if ($raw.Available) { Add-RawEvidence -Context $Context -RelativePath 'nltest-domain-trusts.txt' -Lines (Get-NativeEvidenceLines -Result $raw) -Source 'nltest /domain_trusts /all_trusts /v' -Module 'Trusts' }
    }
    catch { Write-CollectorLog -Context $Context -Level WARN -Module 'Trusts' -Message ('nltest /domain_trusts: ' + (Get-ErrorSummary -ErrorRecord $_)) }

    foreach ($domainName in @($Context.Environment.Domains)) {
        $trusts = @()
        $trustSource = 'Get-ADTrust'
        $query = Invoke-AdQueryWithFailover -Context $Context -Domain $domainName -Operation 'Get-ADTrust' -ScriptBlock { param($queryServer) @(Get-ADTrust -Filter '*' -Properties '*' -Server $queryServer -ErrorAction Stop) }
        $domainServer = $query.Server
        if ($query.Success) {
            $trusts = @($query.Result)
            Add-RawJsonEvidence -Context $Context -RelativePath ('Get-ADTrust\' + $domainName + '.json') -InputObject @($trusts) -Source ('Get-ADTrust -Filter * -Properties * -Server ' + $domainServer) -Module 'Trusts'
        }
        else {
            # LDAP fallback: AD Web Services could not be used for this domain.
            $ldapOk = $false
            $ldapErrors = @()
            $timeout = [int](Get-OptionValue -Context $Context -Name 'TimeoutSeconds' -Default 60)
            foreach ($ldapServer in @(@($query.Server, $domainName) | Where-Object { $_ } | Select-Object -Unique)) {
                try {
                    $trusts = @(Get-TrustsViaLdap -Domain $domainName -Server $ldapServer -TimeoutSeconds $timeout)
                    $ldapOk = $true
                    $domainServer = $ldapServer
                    $trustSource = 'LDAP (fallback)'
                    Add-RawJsonEvidence -Context $Context -RelativePath ('Get-ADTrust\' + $domainName + '-ldap.json') -InputObject @($trusts) -Source ('LDAP (fallback) trustedDomain objects under CN=System -Server ' + $ldapServer) -Module 'Trusts'
                    Add-CollectionIssue -Context $Context -Module 'Trusts' -Target $domainName -Operation 'Get-ADTrust' -Severity Info -CollectionStatus 'Success' -Message ('Get-ADTrust failed; trusts were read through LDAP from ' + $ldapServer + ' instead (IsTreeParent and IsTreeRoot are not available). ' + $query.TriedText) -ErrorRecord $query.Error
                    break
                }
                catch { $ldapErrors += ($ldapServer + ': ' + (Get-ErrorSummary -ErrorRecord $_)) }
            }
            if (-not $ldapOk) {
                $status = Get-ErrorCollectionStatus -ErrorRecord $query.Error
                $message = 'Trusts could not be read for this domain. ' + $query.TriedText + '. LDAP fallback: ' + ($ldapErrors -join '; ')
                Add-CollectionIssue -Context $Context -Module 'Trusts' -Target $domainName -Operation 'Get-ADTrust' -Severity Warning -CollectionStatus $status -Message $message -ErrorRecord $query.Error
                New-CollectorRecord -Context $Context -Source 'Get-ADTrust; LDAP (fallback)' -CollectionStatus $status -Domain $domainName -SourceServer $domainServer -Data ([ordered]@{ SourceDomain = $domainName; HealthStatus = 'NotAssessed' }) -Detail ((Get-ErrorSummary -ErrorRecord $query.Error) + ' (' + $query.TriedText + ')')
                continue
            }
        }

        foreach ($trust in $trusts) {
            $attributes = Get-PropertyValue -InputObject $trust -Name 'TrustAttributes'
            $encTypes = Get-PropertyValue -InputObject $trust -Name 'msDS-SupportedEncryptionTypes'
            $usesAes = Get-PropertyValue -InputObject $trust -Name 'UsesAESKeys'
            $directionValue = Get-PropertyValue -InputObject $trust -Name 'Direction'
            $typeValue = Get-PropertyValue -InputObject $trust -Name 'TrustType'
            $direction = [string]$directionValue
            $trustType = [string]$typeValue
            $target = [string](Get-PropertyValue -InputObject $trust -Name 'Target')
            $source = [string](Get-PropertyValue -InputObject $trust -Name 'Source')
            # Get-ADTrust returns Source as a distinguished name (DC=example,DC=local).
            if ($source -match '^\s*DC=') { $source = ConvertTo-DomainNameFromDN -DistinguishedName $source }
            if (-not $source) { $source = $domainName }
            $sid = Get-PropertyValue -InputObject $trust -Name 'securityIdentifier'
            $category = Get-TrustCategory -TrustType $typeValue -TrustAttributes $attributes -IntraForest (Get-PropertyValue -InputObject $trust -Name 'IntraForest') -ForestTransitive (Get-PropertyValue -InputObject $trust -Name 'ForestTransitive') -IsTreeRoot (Get-PropertyValue -InputObject $trust -Name 'IsTreeRoot') -SourceDomain $source -TargetDomain $target
            $rc4 = Get-TrustRc4Indicator -SupportedEncryptionTypes $encTypes -TrustAttributes $attributes -UsesAesKeys $usesAes

            # Secure channel status: only for trusts where this domain trusts the target
            # (outbound or bidirectional) and the target is a Windows domain.
            $validation = $null
            if ($direction -notin @('Outbound', 'BiDirectional')) {
                $validation = [pscustomobject]@{ CollectionStatus = 'NotApplicable'; Result = 'NotApplicable'; Detail = 'Inbound-only or disabled trust: no secure channel from this domain'; DcsQueried = 0 }
            }
            elseif ($trustType -eq 'MIT' -or $trustType -eq 'Kerberos') {
                $validation = [pscustomobject]@{ CollectionStatus = 'NotApplicable'; Result = 'NotApplicable'; Detail = 'Realm (MIT Kerberos) trust: no Netlogon secure channel'; DcsQueried = 0 }
            }
            else {
                $validation = Invoke-TrustSecureChannelQuery -Context $Context -SourceDomain $domainName -TrustedDomain $target
            }

            $health = 'Healthy'
            $observations = @()
            if ($validation.Result -eq 'SecureChannelError') { $health = 'Critical'; $observations += 'Secure channel query reported a non-zero status' }
            elseif ($validation.Result -eq 'NotAssessed') { $health = 'NotAssessed' }
            if ($rc4 -eq 'True' -or $rc4 -eq 'Likely') {
                $observations += ('RC4-only encryption: ' + $rc4)
                if ($health -eq 'Healthy') { $health = 'Observation' }
            }

            $data = [ordered]@{
                RelationshipKey               = (Get-TrustRelationshipKey -Source $source -Target $target)
                SourceDomain                  = $source
                TargetDomain                  = $target
                TargetNetBIOSName             = [string](Get-PropertyValue -InputObject $trust -Name 'flatName')
                TargetSID                     = (ConvertTo-SidString -Bytes $sid)
                Direction                     = $direction
                TrustDirectionRaw             = $(if ($null -ne (Get-PropertyValue -InputObject $trust -Name 'TrustDirectionRaw')) { Get-PropertyValue -InputObject $trust -Name 'TrustDirectionRaw' } else { ConvertTo-EnumNumber -Value $directionValue })
                TrustType                     = $trustType
                TrustTypeRaw                  = $(if ($null -ne (Get-PropertyValue -InputObject $trust -Name 'TrustTypeRaw')) { Get-PropertyValue -InputObject $trust -Name 'TrustTypeRaw' } else { ConvertTo-EnumNumber -Value $typeValue })
                TrustCategory                 = $category
                Transitive                    = (Get-TrustTransitivity -TrustCategory $category -DisallowTransivity (Get-PropertyValue -InputObject $trust -Name 'DisallowTransivity') -TrustAttributes $attributes)
                DisallowTransivity            = (Get-PropertyValue -InputObject $trust -Name 'DisallowTransivity')
                ForestTransitive              = (Get-PropertyValue -InputObject $trust -Name 'ForestTransitive')
                IntraForest                   = (Get-PropertyValue -InputObject $trust -Name 'IntraForest')
                IsTreeParent                  = (Get-PropertyValue -InputObject $trust -Name 'IsTreeParent')
                IsTreeRoot                    = (Get-PropertyValue -InputObject $trust -Name 'IsTreeRoot')
                SelectiveAuthentication       = (Get-PropertyValue -InputObject $trust -Name 'SelectiveAuthentication')
                SIDFilteringQuarantined       = (Get-PropertyValue -InputObject $trust -Name 'SIDFilteringQuarantined')
                SIDFilteringForestAware       = (Get-PropertyValue -InputObject $trust -Name 'SIDFilteringForestAware')
                TGTDelegation                 = (Get-PropertyValue -InputObject $trust -Name 'TGTDelegation')
                UplevelOnly                   = (Get-PropertyValue -InputObject $trust -Name 'UplevelOnly')
                UsesAESKeys                   = $usesAes
                UsesRC4Encryption             = (Get-PropertyValue -InputObject $trust -Name 'UsesRC4Encryption')
                SupportedEncryptionTypesRaw   = $encTypes
                SupportedEncryptionTypes      = (ConvertFrom-SupportedEncryptionTypes -Value $encTypes)
                RC4OnlyIndicator              = $rc4
                TrustAttributesRaw            = $attributes
                TrustAttributesDecoded        = (ConvertFrom-TrustAttributes -Value $attributes)
                WhenCreatedUtc                = (ConvertTo-IsoUtcString -Value (Get-PropertyValue -InputObject $trust -Name 'whenCreated'))
                WhenChangedUtc                = (ConvertTo-IsoUtcString -Value (Get-PropertyValue -InputObject $trust -Name 'whenChanged'))
                TrustObjectDN                 = [string](Get-PropertyValue -InputObject $trust -Name 'DistinguishedName')
                ValidationMethod              = 'nltest /server:<DC> /sc_query:<TrustedDomain>'
                ValidationCollectionStatus    = $validation.CollectionStatus
                ValidationResult              = $validation.Result
                ValidationDCsQueried          = $validation.DcsQueried
                ValidationDetail              = $validation.Detail
                HealthStatus                  = $health
            }
            New-CollectorRecord -Context $Context -Source ($trustSource + '; nltest /sc_query') -CollectionStatus 'Success' -Domain $domainName -SourceServer $domainServer -Data $data -Detail ($observations -join '; ')
        }
    }
}

Export-ModuleMember -Function ConvertFrom-LdapTrustedDomain, Get-TrustsViaLdap, ConvertFrom-FlagValue, ConvertTo-EnumNumber, ConvertFrom-TrustAttributes, ConvertFrom-SupportedEncryptionTypes, Get-TrustRc4Indicator,
Get-TrustCategory, Get-TrustTransitivity, Get-TrustRelationshipKey, ConvertFrom-NltestScQuery, Invoke-TrustSecureChannelQuery, Get-TrustInventory
