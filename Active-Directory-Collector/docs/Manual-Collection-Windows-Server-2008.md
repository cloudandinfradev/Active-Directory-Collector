# Manual collection on Windows Server 2008 / 2008 R2

Use this runbook when the collector script cannot be run, for example on a Windows Server
2008 or 2008 R2 Domain Controller. You run the commands one after the other. Together they
gather the same raw evidence that the collector gathers. File names start with the number
of the collector CSV they feed (`05-...` feeds `05-Domain-Controllers.csv`), so the report
and diagrams can be built from them in the same way.

Every command is **read-only**. Only built-in tools that ship with a 2008 / 2008 R2 Domain
Controller are used: `cmd`, `csvde`, `dsquery`, `repadmin`, `dcdiag`, `nltest`, `netdom`,
`dnscmd`, `dfsrmig`, `w32tm`, `wmic`, `wevtutil`, `reg query`, `nslookup`. PowerShell is
only needed for the optional port and LDAPS checks in step 13.

> **Do not change the switches.** `csvde` without `-i` only exports. Never add `-i` (import),
> `repadmin /syncall`, `dcdiag /fix`, `nltest /sc_verify` or `/sc_reset`, `w32tm /resync`,
> `dfsrmig /setglobalstate` or any `dnscmd` switch other than the ones shown.

## Before you start

- Run on a **writable Domain Controller** that is also a **DNS server**, as a **Domain Admin**
  (or equivalent read access).
- Open **Command Prompt with "Run as administrator"**. Steps 1 to 12 are `cmd` commands,
  not PowerShell.
- The commands are written for typing or pasting at the prompt. If you put them in a `.bat`
  or `.cmd` file instead, change every `%d` to `%%d`.
- An error in one command (for example "No such object" on a forest that never had that
  feature) is evidence too. Carry on with the next command.
- dcdiag (step 7) takes a few minutes per DC.

## Step 0: Output folder and names

Find the domain and forest names:

```bat
nltest /dsgetdc:%USERDNSDOMAIN%
```

`Dom Name` is the domain, `Forest Name` is the forest. Set these variables, replacing the
example values (a DNS name such as `contoso.local` becomes `DC=contoso,DC=local`):

```bat
set DOMAIN=contoso.local
set DOMAINDN=DC=contoso,DC=local
set FOREST=contoso.local
set FORESTDN=DC=contoso,DC=local
set CONFIG=CN=Configuration,%FORESTDN%
```

```bat
mkdir C:\ADC-Manual
cd /d C:\ADC-Manual
```

Check the names are right. Each command must return one object, not an error:

```bat
dsquery * "%DOMAINDN%" -scope base -attr name
dsquery * "%CONFIG%" -scope base -attr name
```

Build the list of DCs that the per-DC commands use:

```bat
del dcs.txt 2>nul
for /f "tokens=1" %d in ('nltest /dclist:%DOMAIN% ^| findstr /l /c:"[DS]"') do @echo %d>>dcs.txt
type dcs.txt
```

`dcs.txt` must hold one DC FQDN per line. If it is empty or wrong, type the DC names into it
with Notepad (`notepad dcs.txt`).

## Step 1: Collection context (01)

```bat
whoami /all > 01-whoami-all.txt
systeminfo > 01-systeminfo-collector-host.txt 2>&1
nltest /dsgetdc:%DOMAIN% > 01-nltest-dsgetdc.txt 2>&1
nltest /dclist:%DOMAIN% > 01-nltest-dclist.txt 2>&1
ipconfig /all > 01-ipconfig-collector-host.txt
```

## Step 2: Forest, domain, suffixes, Recycle Bin, tombstone (02, 03, 04, 14, 15)

```bat
csvde -u -f 02-forest-partitions.csv -d "CN=Partitions,%CONFIG%" -p Base -l "msDS-Behavior-Version,uPNSuffixes,msDS-SPNSuffixes,fSMORoleOwner"
csvde -u -f 02-forest-crossrefs.csv -d "CN=Partitions,%CONFIG%" -p OneLevel -r "(objectClass=crossRef)" -l "cn,dnsRoot,nETBIOSName,nCName,systemFlags,msDS-Behavior-Version,msDS-NC-Replica-Locations,trustParent,rootTrust,whenCreated"
csvde -u -f 02-schema-version.csv -d "CN=Schema,%CONFIG%" -p Base -l "objectVersion,fSMORoleOwner"
csvde -u -f 03-domain-root.csv -d "%DOMAINDN%" -p Base -l "name,msDS-Behavior-Version,objectSid,minPwdLength,minPwdAge,maxPwdAge,pwdHistoryLength,pwdProperties,lockoutThreshold,lockoutDuration,lockOutObservationWindow,ms-DS-MachineAccountQuota,fSMORoleOwner,whenCreated"
csvde -u -f 03-fine-grained-password-policies.csv -d "CN=Password Settings Container,CN=System,%DOMAINDN%" -p OneLevel -r "(objectClass=msDS-PasswordSettings)" -l "cn,msDS-PasswordSettingsPrecedence,msDS-MinimumPasswordLength,msDS-PasswordHistoryLength,msDS-PasswordComplexityEnabled,msDS-PasswordReversibleEncryptionEnabled,msDS-MinimumPasswordAge,msDS-MaximumPasswordAge,msDS-LockoutThreshold,msDS-LockoutDuration,msDS-LockoutObservationWindow,msDS-PSOAppliesTo"
csvde -u -f 14-optional-features.csv -d "CN=Optional Features,CN=Directory Service,CN=Windows NT,CN=Services,%CONFIG%" -p OneLevel -l "cn,msDS-OptionalFeatureFlags,msDS-EnabledFeatureBL"
csvde -u -f 15-directory-service.csv -d "CN=Directory Service,CN=Windows NT,CN=Services,%CONFIG%" -p Base -l "tombstoneLifetime,msDS-deletedObjectLifetime,dSHeuristics"
```

Notes: `03-fine-grained-password-policies.csv` is empty when there are no policies.
`14-optional-features.csv` fails on a forest below the 2008 R2 functional level (the Recycle
Bin does not exist there). An empty `tombstoneLifetime` means the default (60 days, or 180
for a forest created on 2003 SP1 or later).

## Step 3: Domain Controllers (05)

```bat
csvde -u -f 05-dc-computer-accounts.csv -d "%DOMAINDN%" -r "(&(objectCategory=computer)(|(primaryGroupID=516)(primaryGroupID=521)))" -l "name,dNSHostName,operatingSystem,operatingSystemVersion,operatingSystemServicePack,primaryGroupID,userAccountControl,pwdLastSet,lastLogonTimestamp,whenCreated,serverReferenceBL"
csvde -u -f 05-dc-ou-members.csv -d "OU=Domain Controllers,%DOMAINDN%" -r "(objectCategory=computer)" -l "name,dNSHostName,operatingSystem,operatingSystemVersion,primaryGroupID,pwdLastSet,lastLogonTimestamp,whenCreated"
csvde -u -f 05-sites-server-objects.csv -d "CN=Sites,%CONFIG%" -r "(objectClass=server)" -l "cn,dNSHostName,serverReference,whenCreated"
csvde -u -f 05-ntds-settings.csv -d "CN=Sites,%CONFIG%" -r "(objectClass=nTDSDSA)" -l "objectGUID,options,invocationId,hasMasterNCs,msDS-hasMasterNCs,msDS-HasDomainNCs,hasPartialReplicaNCs,whenCreated"
dsquery server -forest -isgc > 05-global-catalogs.txt
dsquery server -forest -isreadonly > 05-read-only-dcs.txt 2>&1
netdom query dc > 05-netdom-query-dc.txt 2>&1
```

Per-DC details (OS, key services, shares). These use remote WMI (RPC/DCOM):

```bat
for /f %d in (dcs.txt) do wmic /node:"%d" os get Caption,Version,CSDVersion,OSArchitecture,LastBootUpTime,InstallDate /format:list > "05-os-%d.txt" 2>&1
for /f %d in (dcs.txt) do wmic /node:"%d" computersystem get Name,Domain,Manufacturer,Model,TotalPhysicalMemory,NumberOfProcessors /format:list > "05-computersystem-%d.txt" 2>&1
for /f %d in (dcs.txt) do wmic /node:"%d" service where "Name='NTDS' or Name='DNS' or Name='DFSR' or Name='NtFrs' or Name='Netlogon' or Name='W32Time' or Name='Kdc' or Name='ADWS' or Name='IsmServ'" get Name,State,StartMode /format:list > "05-services-%d.txt" 2>&1
for /f %d in (dcs.txt) do net view \\%d > "05-shares-%d.txt" 2>&1
```

## Step 4: FSMO role holders (06)

```bat
netdom query fsmo > 06-netdom-query-fsmo.txt 2>&1
nltest /dsgetdc:%DOMAIN% /pdc > 06-nltest-dsgetdc-pdc.txt 2>&1
(echo Schema & dsquery * "CN=Schema,%CONFIG%" -scope base -attr fSMORoleOwner -l) > 06-fsmo-role-objects.txt
(echo DomainNaming & dsquery * "CN=Partitions,%CONFIG%" -scope base -attr fSMORoleOwner -l) >> 06-fsmo-role-objects.txt
(echo PDC & dsquery * "%DOMAINDN%" -scope base -attr fSMORoleOwner -l) >> 06-fsmo-role-objects.txt
(echo RID & dsquery * "CN=RID Manager$,CN=System,%DOMAINDN%" -scope base -attr fSMORoleOwner -l) >> 06-fsmo-role-objects.txt
(echo Infrastructure & dsquery * "CN=Infrastructure,%DOMAINDN%" -scope base -attr fSMORoleOwner -l) >> 06-fsmo-role-objects.txt
```

A role owner that contains `\0ADEL:` or `CNF:` points to a deleted DC (orphaned role).

## Step 5: Trusts (07)

```bat
nltest /domain_trusts /all_trusts /v > 07-nltest-domain-trusts.txt 2>&1
netdom query /d:%DOMAIN% trust > 07-netdom-query-trust.txt 2>&1
csvde -u -f 07-trusted-domain-objects.csv -d "CN=System,%DOMAINDN%" -p OneLevel -r "(objectClass=trustedDomain)" -l "cn,trustPartner,flatName,trustDirection,trustType,trustAttributes,securityIdentifier,whenCreated,whenChanged"
```

For **each trusted domain** in `07-nltest-domain-trusts.txt`, query the secure channel from
every DC. Replace `TRUSTED.DOMAIN` with the trusted domain name and run once per trust:

```bat
for /f %d in (dcs.txt) do (echo ===== %d & nltest /server:%d /sc_query:TRUSTED.DOMAIN) >> 07-sc_query-TRUSTED.DOMAIN.txt 2>&1
```

## Step 6: Sites, subnets, site links, replication, backup (08, 09, 10, 11, 13)

```bat
csvde -u -f 08-sites.csv -d "CN=Sites,%CONFIG%" -p OneLevel -r "(objectClass=site)" -l "cn,description,location,whenCreated"
csvde -u -f 08-site-settings.csv -d "CN=Sites,%CONFIG%" -r "(objectClass=nTDSSiteSettings)" -l "options,interSiteTopologyGenerator"
csvde -u -f 09-subnets.csv -d "CN=Subnets,CN=Sites,%CONFIG%" -p OneLevel -r "(objectClass=subnet)" -l "cn,siteObject,location,description"
csvde -u -f 10-site-links.csv -d "CN=Inter-Site Transports,CN=Sites,%CONFIG%" -r "(objectClass=siteLink)" -l "cn,cost,replInterval,options,siteList,description"
csvde -u -f 10-site-link-bridges.csv -d "CN=Inter-Site Transports,CN=Sites,%CONFIG%" -r "(objectClass=siteLinkBridge)" -l "cn,siteLinkList"
csvde -u -f 10-inter-site-transports.csv -d "CN=Inter-Site Transports,CN=Sites,%CONFIG%" -p OneLevel -r "(objectClass=interSiteTransport)" -l "cn,options"
repadmin /istg > 10-repadmin-istg.txt 2>&1
repadmin /bridgeheads > 10-repadmin-bridgeheads.txt 2>&1
csvde -u -f 11-connection-objects.csv -d "CN=Sites,%CONFIG%" -r "(objectClass=nTDSConnection)" -l "cn,fromServer,options,enabledConnection,transportType,whenCreated"
repadmin /replsummary > 11-repadmin-replsummary.txt 2>&1
repadmin /showrepl * /csv > 11-repadmin-showrepl.csv
repadmin /showrepl * > 11-repadmin-showrepl.txt 2>&1
repadmin /showconn * > 11-repadmin-showconn.txt 2>&1
repadmin /queue * > 11-repadmin-queue.txt 2>&1
repadmin /showbackup * > 13-repadmin-showbackup.txt 2>&1
```

## Step 7: dcdiag (12)

One file per DC (a few minutes each):

```bat
for /f %d in (dcs.txt) do dcdiag /s:%d /v > "12-dcdiag-%d.txt" 2>&1
```

Recent errors and warnings from the Directory Service and DNS Server logs of each DC:

```bat
for /f %d in (dcs.txt) do wevtutil qe "Directory Service" /r:%d /c:200 /rd:true /f:text /q:"*[System[(Level=1 or Level=2 or Level=3)]]" > "12-events-directory-service-%d.txt" 2>&1
for /f %d in (dcs.txt) do wevtutil qe "DNS Server" /r:%d /c:200 /rd:true /f:text /q:"*[System[(Level=1 or Level=2 or Level=3)]]" > "12-events-dns-server-%d.txt" 2>&1
```

Optional, slow (the DNS test of dcdiag):

```bat
for /f %d in (dcs.txt) do dcdiag /s:%d /test:DNS /DnsBasic /v > "12-dcdiag-dns-%d.txt" 2>&1
```

## Step 8: DNS servers, forwarders, zones, conditional forwarders (16, 17, 18, 19)

DCs that are not DNS servers return an error here, which is expected.

```bat
for /f %d in (dcs.txt) do dnscmd %d /info > "16-dnscmd-info-%d.txt" 2>&1
for /f %d in (dcs.txt) do wmic /node:"%d" /namespace:\\root\MicrosoftDNS path MicrosoftDNS_Server get /format:list > "16-dns-server-wmi-%d.txt" 2>&1
for /f %d in (dcs.txt) do dnscmd %d /enumzones > "18-dnscmd-enumzones-%d.txt" 2>&1
for /f %d in (dcs.txt) do dnscmd %d /enumdirectorypartitions > "18-dnscmd-partitions-%d.txt" 2>&1
for /f %d in (dcs.txt) do wmic /node:"%d" /namespace:\\root\MicrosoftDNS path MicrosoftDNS_Zone get /format:list > "18-dns-zones-wmi-%d.txt" 2>&1
for /f %d in (dcs.txt) do dnscmd %d /enumzones /forwarder > "19-dnscmd-conditional-forwarders-%d.txt" 2>&1
```

Forwarders (17) are in the `Forwarders` section of `16-dnscmd-info-*.txt` and in
`16-dns-server-wmi-*.txt`.

## Step 9: SYSVOL replication (20)

```bat
dfsrmig /getglobalstate > 20-dfsrmig-getglobalstate.txt 2>&1
dfsrmig /getmigrationstate > 20-dfsrmig-getmigrationstate.txt 2>&1
csvde -u -f 20-dfsr-globalsettings.csv -d "CN=DFSR-GlobalSettings,CN=System,%DOMAINDN%" -p Base -l "msDFSR-Flags"
csvde -u -f 20-dfsr-sysvol-members.csv -d "CN=Domain System Volume,CN=DFSR-GlobalSettings,CN=System,%DOMAINDN%" -r "(objectClass=msDFSR-Member)" -l "cn,msDFSR-ComputerReference,whenCreated"
csvde -u -f 20-frs-sysvol-members.csv -d "CN=File Replication Service,CN=System,%DOMAINDN%" -r "(objectClass=nTFRSMember)" -l "cn,frsComputerReference,whenCreated"
for /f %d in (dcs.txt) do wmic /node:"%d" /namespace:\\root\MicrosoftDfs path DfsrReplicatedFolderInfo get ReplicationGroupName,ReplicatedFolderName,State /format:list > "20-dfsr-folder-state-%d.txt" 2>&1
for /f %d in (dcs.txt) do wevtutil qe "DFS Replication" /r:%d /c:100 /rd:true /f:text > "20-events-dfsr-%d.txt" 2>&1
for /f %d in (dcs.txt) do wevtutil qe "File Replication Service" /r:%d /c:100 /rd:true /f:text > "20-events-frs-%d.txt" 2>&1
```

A domain that still uses FRS returns errors for the DFSR commands, and the other way round.
That tells you which mechanism is in use. The SYSVOL and NETLOGON shares are in
`05-shares-*.txt`.

## Step 10: Time (21)

```bat
for /f %d in (dcs.txt) do w32tm /query /computer:%d /source > "21-w32tm-source-%d.txt" 2>&1
for /f %d in (dcs.txt) do w32tm /query /computer:%d /configuration > "21-w32tm-configuration-%d.txt" 2>&1
for /f %d in (dcs.txt) do w32tm /query /computer:%d /status > "21-w32tm-status-%d.txt" 2>&1
for /f %d in (dcs.txt) do reg query "\\%d\HKLM\SYSTEM\CurrentControlSet\Services\W32Time\Parameters" > "21-w32time-registry-%d.txt" 2>&1
w32tm /monitor /domain:%DOMAIN% > 21-w32tm-monitor.txt 2>&1
```

## Step 11: DC network and DNS client settings (22)

```bat
for /f %d in (dcs.txt) do wmic /node:"%d" nicconfig where "IPEnabled=TRUE" get Description,MACAddress,DHCPEnabled,IPAddress,IPSubnet,DefaultIPGateway,DNSServerSearchOrder,DNSDomain,DNSDomainSuffixSearchOrder,WINSPrimaryServer /format:list > "22-dc-network-%d.txt" 2>&1
```

## Step 12: DC locator and stale DNS records (23, 25)

```bat
nltest /dsgetsite > 23-nltest-dsgetsite.txt 2>&1
for /f %d in (dcs.txt) do (echo ===== DNS server %d & nslookup -type=SRV _ldap._tcp.dc._msdcs.%DOMAIN% %d & nslookup -type=SRV _kerberos._tcp.dc._msdcs.%DOMAIN% %d & nslookup -type=SRV _ldap._tcp.pdc._msdcs.%DOMAIN% %d & nslookup -type=SRV _ldap._tcp.gc._msdcs.%FOREST% %d & nslookup %DOMAIN% %d & nslookup gc._msdcs.%FOREST% %d) >> 23-dc-locator-srv-checks.txt 2>&1
for /f %d in (dcs.txt) do (echo ===== %d & nslookup %d) >> 25-dc-name-lookups.txt 2>&1
dnscmd . /zoneprint _msdcs.%FOREST% > 25-dns-zoneprint-_msdcs.txt 2>&1
dnscmd . /zoneprint %DOMAIN% > 25-dns-zoneprint-domain.txt 2>&1
```

`_msdcs` may be held inside the domain zone instead of its own zone; then the first
`zoneprint` fails and the records are in the second file. The domain zone print can be large.

The stale DC metadata check (25) is worked out at report time from files already collected:
`05-dc-computer-accounts.csv`, `05-sites-server-objects.csv`, `05-ntds-settings.csv`,
`06-fsmo-role-objects.txt`, `11-repadmin-showrepl.csv`, `20-*-sysvol-members.csv`, the DNS
zone prints, `25-dc-name-lookups.txt` and the port checks of step 13.

## Step 13: Ports and LDAPS certificates (24), PowerShell

Optional. Needs PowerShell 2.0 or later (built into 2008 R2; an optional feature on 2008).
Start `powershell.exe` as administrator and paste each block.

Port checks (389 and 135 are also used by the stale DC check):

```powershell
$out = 'C:\ADC-Manual'
$ports = 53,88,135,389,445,464,636,3268,3269,5985,9389
$dcs = Get-Content "$out\dcs.txt" | Where-Object { $_.Trim() } | ForEach-Object { $_.Trim() }
$rows = foreach ($dc in $dcs) {
    foreach ($p in $ports) {
        $open = $false
        $c = New-Object System.Net.Sockets.TcpClient
        try {
            $ar = $c.BeginConnect($dc, $p, $null, $null)
            if ($ar.AsyncWaitHandle.WaitOne(3000, $false)) { $c.EndConnect($ar); $open = $true }
        } catch {}
        $c.Close()
        New-Object PSObject -Property @{ DC = $dc; Port = $p; Open = $open }
    }
}
$rows | Select-Object DC, Port, Open | Export-Csv "$out\24-dc-port-checks.csv" -NoTypeInformation
```

LDAPS certificate of each DC (the certificate is only read; nothing is trusted or changed):

```powershell
$out = 'C:\ADC-Manual'
$dcs = Get-Content "$out\dcs.txt" | Where-Object { $_.Trim() } | ForEach-Object { $_.Trim() }
$rows = foreach ($dc in $dcs) {
    $r = New-Object PSObject -Property @{ DC = $dc; Subject = ''; Issuer = ''; NotBefore = ''; NotAfter = ''; Thumbprint = ''; SAN = ''; Error = '' }
    try {
        $tcp = New-Object System.Net.Sockets.TcpClient($dc, 636)
        $cb  = [System.Net.Security.RemoteCertificateValidationCallback] { $true }
        $ssl = New-Object System.Net.Security.SslStream($tcp.GetStream(), $false, $cb)
        $ssl.AuthenticateAsClient($dc)
        $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($ssl.RemoteCertificate)
        $r.Subject    = $cert.Subject
        $r.Issuer     = $cert.Issuer
        $r.NotBefore  = $cert.NotBefore.ToUniversalTime().ToString('s')
        $r.NotAfter   = $cert.NotAfter.ToUniversalTime().ToString('s')
        $r.Thumbprint = $cert.Thumbprint
        $r.SAN = ($cert.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.17' } | ForEach-Object { $_.Format($false) }) -join '; '
        $ssl.Close(); $tcp.Close()
    } catch { $r.Error = $_.Exception.Message }
    $r
}
$rows | Select-Object DC, Subject, Issuer, NotBefore, NotAfter, Thumbprint, SAN, Error | Export-Csv "$out\24-dc-ldaps-certificates.csv" -NoTypeInformation
```

## More than one domain in the forest

Steps 2 (forest rows), 6 and the `_msdcs` zone print are forest-wide and need running once.
For each other domain, make a sub-folder, set the domain variables and run steps 0 (from
`dcs.txt`), 1 and 3 to 13 again, for example:

```bat
mkdir C:\ADC-Manual\child.contoso.local
cd /d C:\ADC-Manual\child.contoso.local
set DOMAIN=child.contoso.local
set DOMAINDN=DC=child,DC=contoso,DC=local
```

In step 13 set `$out` to the same sub-folder.

## If remote queries fail

If `wmic /node`, `wevtutil /r`, `w32tm /computer` or `reg query \\DC` fail for a DC (RPC or
firewall), log on to that DC, open an elevated Command Prompt and run the local equivalents:

```bat
mkdir C:\ADC-Manual-Local
cd /d C:\ADC-Manual-Local
systeminfo > 05-systeminfo-%COMPUTERNAME%.txt
sc query NTDS > 05-services-%COMPUTERNAME%.txt & sc query DNS >> 05-services-%COMPUTERNAME%.txt & sc query DFSR >> 05-services-%COMPUTERNAME%.txt & sc query NtFrs >> 05-services-%COMPUTERNAME%.txt & sc query Netlogon >> 05-services-%COMPUTERNAME%.txt & sc query W32Time >> 05-services-%COMPUTERNAME%.txt
net share > 05-shares-%COMPUTERNAME%.txt
ipconfig /all > 22-ipconfig-%COMPUTERNAME%.txt
w32tm /query /source > 21-w32tm-source-%COMPUTERNAME%.txt
w32tm /query /configuration > 21-w32tm-configuration-%COMPUTERNAME%.txt
w32tm /query /status > 21-w32tm-status-%COMPUTERNAME%.txt
dnscmd . /info > 16-dnscmd-info-%COMPUTERNAME%.txt
dnscmd . /enumzones > 18-dnscmd-enumzones-%COMPUTERNAME%.txt
```

Copy that folder into `C:\ADC-Manual`.

## Package the evidence

1. Check that `C:\ADC-Manual` holds the files (an empty or error file is still useful).
2. Right-click the folder and choose **Send to > Compressed (zipped) folder**.
3. Treat the ZIP as **confidential**: it describes the AD topology, DC names, IP addressing,
   trusts and DNS. It holds no passwords or hashes. Delete it when no longer needed.

## Mapping to the collector output

| Collector file | Manual files |
|---|---|
| 01-PreFlight-Results | `01-*` |
| 02-Forest-Inventory | `02-forest-partitions.csv`, `02-forest-crossrefs.csv`, `02-schema-version.csv` |
| 03-Domain-Inventory | `03-domain-root.csv`, `03-fine-grained-password-policies.csv` |
| 04-UPN-SPN-Suffixes | `02-forest-partitions.csv` (`uPNSuffixes`, `msDS-SPNSuffixes`) |
| 05-Domain-Controllers | `05-*` |
| 06-FSMO-Role-Holders | `06-*` |
| 07-Trusts-Full | `07-*` |
| 08-Sites / 09-Subnets / 10-Site-Links | `08-*`, `09-*`, `10-*` |
| 11-Replication-Summary | `11-*` |
| 12-DCDiag-Summary | `12-*` |
| 13-AD-Backup-Metadata | `13-repadmin-showbackup.txt` |
| 14-Recycle-Bin | `14-optional-features.csv` |
| 15-Tombstone-Configuration | `15-directory-service.csv` |
| 16 to 19 DNS | `16-*`, `18-*`, `19-*` |
| 20-SYSVOL-Replication | `20-*`, `05-shares-*` |
| 21-DC-Time-Configuration | `21-*` |
| 22-DC-DNS-Client-Settings | `22-*` |
| 23-DC-Locator-SRV-Checks | `23-*` |
| 24-DC-Port-and-LDAPS-Checks | `24-*` |
| 25-Stale-DC-Metadata | `25-*` plus the files listed in step 12 |
