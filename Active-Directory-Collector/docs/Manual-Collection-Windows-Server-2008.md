# Manual collection: Windows Server 2008 / 2008 R2

All commands are read-only. Run them in **Command Prompt, opened with "Run as administrator"**,
as a Domain Admin. If a command shows an error, that's fine: move on to the next one.

> **Use Command Prompt (cmd), not PowerShell.** In PowerShell `%COMPUTERNAME%` is not
> expanded and `sc` means something else. If the window says `PS C:\>`, type `cmd` and press
> Enter first; the prompt changes to `C:\>`.

## Part 1: Run on EVERY Domain Controller

```bat
mkdir C:\ADC
cd /d C:\ADC
whoami /all > %COMPUTERNAME%-whoami.txt
systeminfo > %COMPUTERNAME%-systeminfo.txt
ipconfig /all > %COMPUTERNAME%-ipconfig.txt
net share > %COMPUTERNAME%-shares.txt
sc query state= all > %COMPUTERNAME%-services.txt
nltest /dsgetsite > %COMPUTERNAME%-site.txt
repadmin /showrepl > %COMPUTERNAME%-showrepl.txt
dcdiag /v > %COMPUTERNAME%-dcdiag.txt
w32tm /query /source > %COMPUTERNAME%-time-source.txt
w32tm /query /configuration > %COMPUTERNAME%-time-config.txt
w32tm /query /status > %COMPUTERNAME%-time-status.txt
dnscmd . /info > %COMPUTERNAME%-dns-info.txt
dnscmd . /enumzones > %COMPUTERNAME%-dns-zones.txt
dnscmd . /enumzones /forwarder > %COMPUTERNAME%-dns-conditional-forwarders.txt
nslookup -type=SRV _ldap._tcp.dc._msdcs.%USERDNSDOMAIN% 127.0.0.1 > %COMPUTERNAME%-dns-srv-ldap.txt
nslookup -type=SRV _kerberos._tcp.dc._msdcs.%USERDNSDOMAIN% 127.0.0.1 > %COMPUTERNAME%-dns-srv-kerberos.txt
wevtutil qe "Directory Service" /c:200 /rd:true /f:text > %COMPUTERNAME%-events-directory-service.txt
wevtutil qe "DNS Server" /c:200 /rd:true /f:text > %COMPUTERNAME%-events-dns.txt
wevtutil qe "DFS Replication" /c:100 /rd:true /f:text > %COMPUTERNAME%-events-dfsr.txt
wevtutil qe "File Replication Service" /c:100 /rd:true /f:text > %COMPUTERNAME%-events-frs.txt
```

`dcdiag` takes a few minutes. The `dnscmd` and `nslookup` lines only work on DCs that are DNS servers.

## Part 2: Run ONCE, on one Domain Controller

First set the forest name, changing `contoso.local` / `DC=contoso,DC=local` to the customer's
forest root domain:

```bat
cd /d C:\ADC
set FOREST=contoso.local
set CONFIG=CN=Configuration,DC=contoso,DC=local
```

Then:

```bat
nltest /dclist:%USERDNSDOMAIN% > dc-list.txt
netdom query dc > netdom-dc.txt
netdom query fsmo > fsmo.txt
dsquery server -forest -isgc > global-catalogs.txt
nltest /domain_trusts /all_trusts /v > trusts.txt
repadmin /replsummary > repl-summary.txt
repadmin /showrepl * /csv > repl-all.csv
repadmin /showconn * > repl-connections.txt
repadmin /showbackup * > backup.txt
repadmin /istg > istg.txt
repadmin /bridgeheads > bridgeheads.txt
w32tm /monitor > time-monitor.txt
dfsrmig /getglobalstate > sysvol-state.txt
dfsrmig /getmigrationstate > sysvol-migration.txt
dnscmd . /zoneprint _msdcs.%FOREST% > dns-msdcs-zone.txt
dnscmd . /zoneprint %USERDNSDOMAIN% > dns-domain-zone.txt
csvde -u -f domain.csv -r "(objectClass=domainDNS)" -l "name,msDS-Behavior-Version,minPwdLength,maxPwdAge,pwdHistoryLength,pwdProperties,lockoutThreshold,lockoutDuration,fSMORoleOwner"
csvde -u -f password-policies.csv -r "(objectClass=msDS-PasswordSettings)" -l "cn,msDS-PasswordSettingsPrecedence,msDS-MinimumPasswordLength,msDS-PasswordComplexityEnabled,msDS-MaximumPasswordAge,msDS-LockoutThreshold,msDS-PSOAppliesTo"
csvde -u -f dc-accounts.csv -r "(&(objectCategory=computer)(|(primaryGroupID=516)(primaryGroupID=521)))" -l "name,dNSHostName,operatingSystem,operatingSystemVersion,operatingSystemServicePack,pwdLastSet,lastLogonTimestamp,whenCreated"
csvde -u -f trust-objects.csv -r "(objectClass=trustedDomain)" -l "cn,trustPartner,flatName,trustDirection,trustType,trustAttributes,whenCreated"
csvde -u -f fsmo-rid-infrastructure.csv -r "(|(objectClass=rIDManager)(objectClass=infrastructureUpdate))" -l "cn,fSMORoleOwner"
csvde -u -f sysvol-dfsr-members.csv -r "(objectClass=msDFSR-Member)" -l "cn,msDFSR-ComputerReference"
csvde -u -f sysvol-frs-members.csv -r "(objectClass=nTFRSMember)" -l "cn,frsComputerReference"
csvde -u -f forest.csv -d "CN=Partitions,%CONFIG%" -p Base -l "msDS-Behavior-Version,uPNSuffixes,msDS-SPNSuffixes,fSMORoleOwner"
csvde -u -f forest-domains.csv -d "CN=Partitions,%CONFIG%" -r "(objectClass=crossRef)" -l "cn,dnsRoot,nETBIOSName,nCName,msDS-Behavior-Version"
csvde -u -f schema.csv -d "CN=Schema,%CONFIG%" -p Base -l "objectVersion,fSMORoleOwner"
csvde -u -f tombstone.csv -d "CN=Directory Service,CN=Windows NT,CN=Services,%CONFIG%" -p Base -l "tombstoneLifetime,msDS-deletedObjectLifetime"
csvde -u -f recycle-bin.csv -d "CN=Optional Features,CN=Directory Service,CN=Windows NT,CN=Services,%CONFIG%" -l "cn,msDS-EnabledFeatureBL"
csvde -u -f sites.csv -d "CN=Sites,%CONFIG%" -r "(objectClass=site)" -l "cn,description,location"
csvde -u -f subnets.csv -d "CN=Sites,%CONFIG%" -r "(objectClass=subnet)" -l "cn,siteObject,location,description"
csvde -u -f site-links.csv -d "CN=Sites,%CONFIG%" -r "(objectClass=siteLink)" -l "cn,cost,replInterval,options,siteList"
csvde -u -f site-servers.csv -d "CN=Sites,%CONFIG%" -r "(objectClass=server)" -l "cn,dNSHostName,serverReference"
csvde -u -f ntds-settings.csv -d "CN=Sites,%CONFIG%" -r "(objectClass=nTDSDSA)" -l "objectGUID,options"
csvde -u -f connections.csv -d "CN=Sites,%CONFIG%" -r "(objectClass=nTDSConnection)" -l "cn,fromServer,options,enabledConnection"
```

If the forest has more than one domain, run Part 2 once in each domain too (on a DC of that domain).

## Part 3: Send it back

Copy the `C:\ADC` folder from every DC into one folder, zip it, and send it back.
Treat it as **confidential** (it lists DC names, IP addresses, trusts and DNS).
