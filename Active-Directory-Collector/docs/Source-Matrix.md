# Source matrix

For each evidence file, this table lists the primary source, the fallback used when the
primary source fails, and the raw evidence kept. The `Source` column of every CSV row
names the source that produced that row. `98-Collection-Sources.csv` records, for each
file, the sources actually used and whether a fallback was used.

| File | Module | Primary source | Fallback | Raw evidence |
|---|---|---|---|---|
| 01-PreFlight-Results.csv | PreFlight | CIM Win32_OperatingSystem / Win32_ComputerSystem, `$PSVersionTable`, `whoami /all`, `Get-Module -ListAvailable`, Get-ADRootDSE, Get-ADForest, Get-ADDomainController, TCP 9389, New-CimSession | .NET WindowsPrincipal for elevation when `whoami` is missing | `whoami-all.txt`, `nltest-dsgetdc-<domain>.txt` |
| 02-Forest-Inventory.csv | ForestDomain | Get-ADForest, Get-ADRootDSE, schema `objectVersion` | none | |
| 03-Domain-Inventory.csv | ForestDomain | Get-ADDomain, Get-ADDefaultDomainPasswordPolicy, Get-ADFineGrainedPasswordPolicy | LDAP (`System.DirectoryServices`) for a domain whose AD Web Services fail: partial row | |
| 04-UPN-SPN-Suffixes.csv | ForestDomain | Get-ADForest | none | |
| 05-Domain-Controllers.csv | DomainControllers | Get-ADDomainController -Filter *, Get-ADComputer, CIM Win32_OperatingSystem / Win32_Service / Win32_Share | LDAP (primaryGroupID 516/521) when AD Web Services fail; OS details from AD when CIM fails; server objects found only in the Sites container are listed as observations | |
| 06-FSMO-Role-Holders.csv | FSMO | `fSMORoleOwner` of each role object (Get-ADObject), Get-ADForest, Get-ADDomain | none | `netdom-query-fsmo.txt`, `nltest-dsgetdc-<domain>-pdc.txt` |
| 07-Trusts-Full.csv | Trusts | Get-ADTrust -Properties *, `nltest /server:<DC> /sc_query:<domain>` | none (a secure channel that cannot be queried is a collection status) | `nltest-domain-trusts.txt`, `nltest-sc_query\<DC>-<domain>.txt` |
| 08-Sites.csv | SitesSubnets | Get-ADReplicationSite | none | |
| 09-Subnets.csv | SitesSubnets | Get-ADReplicationSubnet; DC address to subnet mapping | none | |
| 10-Site-Links.csv | SitesSubnets | Get-ADReplicationSiteLink, Get-ADReplicationSiteLinkBridge, IP transport options | none | `repadmin-bridgeheads.txt`, `repadmin-istg.txt` |
| 11-Replication-Summary.csv | Replication | `repadmin /showrepl * /csv`, `repadmin /replsummary` | Get-ADReplicationPartnerMetadata and Get-ADReplicationFailure (also used as a cross-check when repadmin works) | `repadmin-showrepl.csv`, `repadmin-replsummary.txt`, `repadmin-showconn.txt`, `repadmin-queue.txt` |
| 12-DCDiag-Summary.csv | Diagnostics | `dcdiag /s:<DC> /test:<name> ... /v` (English output parsed; other languages kept as raw only) | none | `dcdiag\<DC>-dcdiag.txt` |
| 13-AD-Backup-Metadata.csv | Backup | Get-ADReplicationAttributeMetadata (`dSASignature`) per naming context, `repadmin /showbackup *`, `wbadmin get versions` (local), Microsoft-Windows-Backup event log per DC | `repadmin /showbackup` when the AD module read fails | `repadmin-showbackup.txt`, `wbadmin-get-versions.txt` |
| 14-Recycle-Bin.csv | ForestDomain | Get-ADOptionalFeature | none | |
| 15-Tombstone-Configuration.csv | ForestDomain | Get-ADObject `CN=Directory Service` (`tombstoneLifetime`, `msDS-deletedObjectLifetime`) | none | |
| 16-DNS-Servers.csv | DNS | DnsServer module (Get-DnsServerSetting, -Forwarder, -Recursion, -Scavenging, -RootHint, -Zone) | CIM `root\MicrosoftDNS` (MicrosoftDNS_Server / MicrosoftDNS_Zone) | `dnscmd\<server>-info.txt`, `dnscmd\<server>-enumzones.txt` |
| 17-DNS-Forwarders.csv | DNS | Get-DnsServerForwarder | CIM `root\MicrosoftDNS` | |
| 18-DNS-Zones.csv | DNS | Get-DnsServerZone, Get-DnsServerZoneAging, Get-DnsServerDnsSecZoneSetting | CIM `root\MicrosoftDNS` (no DNSSEC data) | |
| 19-Conditional-Forwarders.csv | DNS | Get-DnsServerZone (Forwarder zones), compared across servers | CIM `root\MicrosoftDNS` | |
| 20-SYSVOL-Replication.csv | SysvolTime | `dfsrmig /getglobalstate` (DC only), `msDFSR-Flags`, DFSR and FRS SYSVOL objects in AD, CIM Win32_Service / Win32_Share, CIM `root\MicrosoftDfs` DfsrReplicatedFolderInfo, DFS Replication event log | `msDFSR-Flags` and object presence when `dfsrmig` is not available (member server) | `dfsrmig-getglobalstate.txt`, `dfsrmig-getmigrationstate.txt` |
| 21-DC-Time-Configuration.csv | SysvolTime | `w32tm /query /computer:<DC> /source` and `/configuration` | Registry `W32Time\Parameters` through CIM StdRegProv `GetStringValue` | `w32tm\<DC>-source.txt`, `w32tm\<DC>-configuration.txt`, `w32tm\monitor-<domain>.txt` |
| 22-DC-DNS-Client-Settings.csv | DNS | CIM Win32_NetworkAdapterConfiguration | none | |
| 23-DC-Locator-SRV-Checks.csv | DNS | Resolve-DnsName against each AD DNS server (SRV, CNAME, A) | none | `nltest-dsgetsite.txt` |
| 24-DC-Port-and-LDAPS-Checks.csv | DomainControllers | TCP connect (`System.Net.Sockets.TcpClient`), LDAPS certificate (`SslStream`, read-only) | Test-NetConnection in ConstrainedLanguage mode (no certificate data) | |

## Native tools

Every native tool command line is validated against `Config\SafetyAllowList.psd1` before it
runs. The allowed command shapes are:

| Tool | Allowed (read-only) |
|---|---|
| repadmin | `/replsummary`, `/showrepl`, `/showconn`, `/showbackup`, `/queue`, `/showutdvec`, `/istg`, `/bridgeheads` |
| dcdiag | `/s:<DC>` with named `/test:` entries, `/DnsBasic`, `/v`, `/c`, `/skip:` |
| nltest | `/dsgetdc`, `/dclist`, `/domain_trusts`, `/dsgetsite`, `/server:<DC> /sc_query:<domain>` |
| w32tm | `/query ... /source`, `/configuration`, `/status`, `/peers`, `/monitor` |
| dfsrmig | `/getglobalstate`, `/getmigrationstate` |
| dnscmd | `<server> /info`, `/enumzones`, `/enumdirectorypartitions`, `/zoneinfo <zone>` |
| wbadmin | `get versions`, `get status` |
| netdom | `query fsmo`, `query dc`, `query trust` |
| whoami | `/all`, `/fqdn`, `/upn` |
