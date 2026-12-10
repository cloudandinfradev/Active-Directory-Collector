# Source matrix

For each evidence file, this table lists the primary source, the fallback used when the
primary source fails, and the raw evidence kept. The `Source` column of every CSV row
names the source that produced that row. `98-Collection-Sources.csv` records, for each
file, the sources actually used and whether a fallback was used.

Raw evidence is under `Raw-Evidence\`. Native tool output is kept as text. Cmdlet, CIM and
probe results are kept as JSON with every property (dates in ISO 8601 UTC, enums as names,
SIDs as S-1-5-... strings, other binary values as Base64).

| File | Module | Primary source | Fallback | Raw evidence |
|---|---|---|---|---|
| 01-PreFlight-Results.csv | PreFlight | CIM Win32_OperatingSystem / Win32_ComputerSystem, `$PSVersionTable`, `whoami /all`, `Get-Module -ListAvailable`, Get-ADRootDSE, Get-ADForest, Get-ADDomainController, TCP 9389, New-CimSession | .NET WindowsPrincipal for elevation when `whoami` is missing | `PreFlight-Host.json`, `PreFlight-AD.json`, `PreFlight-Disk.json`, `whoami-all.txt`, `nltest-dsgetdc-<domain>.txt` |
| 02-Forest-Inventory.csv | ForestDomain | Get-ADForest, Get-ADRootDSE, schema `objectVersion` | none | `Get-ADForest.json` |
| 03-Domain-Inventory.csv | ForestDomain | Get-ADDomain, Get-ADDefaultDomainPasswordPolicy, Get-ADFineGrainedPasswordPolicy | LDAP (`System.DirectoryServices`) for a domain whose AD Web Services fail: partial row | `Get-ADDomain\<domain>.json` (`<domain>-ldap.json` for the LDAP fallback) |
| 04-UPN-SPN-Suffixes.csv | ForestDomain | Get-ADForest | none | `Get-ADForest.json` |
| 05-Domain-Controllers.csv | DomainControllers | Get-ADDomainController -Filter *, Get-ADComputer, CIM Win32_OperatingSystem / Win32_Service / Win32_Share | LDAP (primaryGroupID 516/521) when AD Web Services fail; OS details from AD when CIM fails; server objects found only in the Sites container are listed as observations | `Get-ADDomainController\<domain>.json` (`<domain>-ldap.json` for the LDAP fallback), `DC-Details\<DC>.json`, `Sites-Server-Objects.json` |
| 06-FSMO-Role-Holders.csv | FSMO | `fSMORoleOwner` of each role object (Get-ADObject), Get-ADForest, Get-ADDomain | none | `FSMO-Role-Objects.json`, `netdom-query-fsmo.txt`, `nltest-dsgetdc-<domain>-pdc.txt` |
| 07-Trusts-Full.csv | Trusts | Get-ADTrust -Properties *, `nltest /server:<DC> /sc_query:<domain>` | Another DC with AD Web Services, then LDAP (trustedDomain objects under CN=System; IsTreeParent and IsTreeRoot empty). A secure channel that cannot be queried is a collection status | `Get-ADTrust\<domain>.json` (`<domain>-ldap.json` for the LDAP fallback), `nltest-domain-trusts.txt`, `nltest-sc_query\<DC>-<domain>.txt` |
| 08-Sites.csv | SitesSubnets | Get-ADReplicationSite | none | `Get-ADReplicationSite.json` |
| 09-Subnets.csv | SitesSubnets | Get-ADReplicationSubnet; DC address to subnet mapping | none | `Get-ADReplicationSubnet.json` |
| 10-Site-Links.csv | SitesSubnets | Get-ADReplicationSiteLink, Get-ADReplicationSiteLinkBridge, IP transport options | none | `Get-ADReplicationSiteLink.json`, `Get-ADReplicationSiteLinkBridge.json`, `Get-ADObject-IPTransport.json`, `repadmin-bridgeheads.txt`, `repadmin-istg.txt` |
| 11-Replication-Summary.csv | Replication | `repadmin /showrepl * /csv`, `repadmin /replsummary` | Get-ADReplicationPartnerMetadata and Get-ADReplicationFailure (also used as a cross-check when repadmin works); `DomainController.GetAllReplicationNeighbors()` over RPC for a DC whose AD Web Services cannot be reached | `ReplPartners\<DC>.json` (`<DC>-rpc.json` for the RPC fallback), `repadmin-showrepl.csv`, `repadmin-replsummary.txt`, `repadmin-showconn.txt`, `repadmin-queue.txt` |
| 12-DCDiag-Summary.csv | Diagnostics | `dcdiag /s:<DC> /test:<name> ... /v` (English output parsed; other languages kept as raw only) | none | `dcdiag\<DC>-dcdiag.txt` |
| 13-AD-Backup-Metadata.csv | Backup | Get-ADReplicationAttributeMetadata (`dSASignature`) per naming context, `repadmin /showbackup *` | `repadmin /showbackup` when the AD module read fails | `Get-ADReplicationAttributeMetadata-dSASignature.json`, `repadmin-showbackup.txt` |
| 14-Recycle-Bin.csv | ForestDomain | Get-ADOptionalFeature | none | `Get-ADOptionalFeature.json` |
| 15-Tombstone-Configuration.csv | ForestDomain | Get-ADObject `CN=Directory Service` (`tombstoneLifetime`, `msDS-deletedObjectLifetime`) | none | `Get-ADObject-DirectoryService.json` |
| 16-DNS-Servers.csv | DNS | DnsServer module (Get-DnsServerSetting, -Forwarder, -Recursion, -Scavenging, -RootHint, -Zone) | CIM `root\MicrosoftDNS` (MicrosoftDNS_Server / MicrosoftDNS_Zone) | `DNS\<server>.json`, `dnscmd\<server>-info.txt`, `dnscmd\<server>-enumzones.txt` |
| 17-DNS-Forwarders.csv | DNS | Get-DnsServerForwarder | CIM `root\MicrosoftDNS` | `DNS\<server>.json` |
| 18-DNS-Zones.csv | DNS | Get-DnsServerZone, Get-DnsServerZoneAging, Get-DnsServerDnsSecZoneSetting | CIM `root\MicrosoftDNS` (no DNSSEC data) | `DNS\<server>.json` |
| 19-Conditional-Forwarders.csv | DNS | Get-DnsServerZone (Forwarder zones), compared across servers | CIM `root\MicrosoftDNS` | `DNS\<server>.json` |
| 20-SYSVOL-Replication.csv | SysvolTime | `dfsrmig /getglobalstate` (DC only), `msDFSR-Flags`, DFSR and FRS SYSVOL objects in AD, CIM Win32_Service / Win32_Share, CIM `root\MicrosoftDfs` DfsrReplicatedFolderInfo, DFS Replication event log | `msDFSR-Flags` and object presence when `dfsrmig` is not available (member server) | `SYSVOL\<domain>.json`, `SYSVOL\<DC>.json`, `DC-Details\<DC>.json`, `dfsrmig-getglobalstate.txt`, `dfsrmig-getmigrationstate.txt` |
| 21-DC-Time-Configuration.csv | SysvolTime | `w32tm /query /computer:<DC> /source` and `/configuration` | Registry `W32Time\Parameters` through CIM StdRegProv `GetStringValue` | `w32tm\<DC>-registry.json` (registry fallback only), `w32tm\<DC>-source.txt`, `w32tm\<DC>-configuration.txt`, `w32tm\monitor-<domain>.txt` |
| 22-DC-DNS-Client-Settings.csv | DNS | CIM Win32_NetworkAdapterConfiguration | none | `DC-Details\<DC>.json` (`NetworkAdapters`) |
| 23-DC-Locator-SRV-Checks.csv | DNS | Resolve-DnsName against each AD DNS server (SRV, CNAME, A) | none | `DnsLocator\<server>.json`, `nltest-dsgetsite.txt` |
| 24-DC-Port-and-LDAPS-Checks.csv | DomainControllers | TCP connect (`System.Net.Sockets.TcpClient`), LDAPS certificate (`SslStream`, read-only) | Test-NetConnection in ConstrainedLanguage mode (no certificate data) | `DC-Port-Checks.json`, `LDAPS\<DC>.json` |
| 25-Stale-DC-Metadata.csv | StaleMetadata | Get-ADComputer (DC accounts and OU=Domain Controllers), Get-ADObject (server and nTDSDSA objects under CN=Sites; `msDFSR-Member` and `nTFRSMember` SYSVOL members), the discovered DC inventory, Resolve-DnsName, TCP 389 / 135, the Replication section's rows (`repadmin /showrepl * /csv` and Get-ADReplicationPartnerMetadata), the FSMO section's rows, Get-DnsServerResourceRecord (SRV, CNAME, NS, A) | Another DC with AD Web Services, then LDAP, for the DC computer accounts; Get-ADReplicationPartnerMetadata (or RPC replication neighbors) per DC when the Replication section has no rows; Get-ADForest / Get-ADDomain when the FSMO section has no rows; DNS records NotAvailable without the DnsServer module | `StaleMetadata\DC-Computer-Accounts.json`, `StaleMetadata\Sites-DSA-Objects.json`, `StaleMetadata\Replication-Last-Success.json`, `StaleMetadata\FSMO-Holders.json`, `StaleMetadata\Reachability.json`, `StaleMetadata\Candidates.json`, `StaleMetadata\DNS-<zone>.json`, `StaleMetadata\SYSVOL-<DFSR or FRS>-Members-<domain>.json` |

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
| netdom | `query fsmo`, `query dc`, `query trust` |
| whoami | `/all`, `/fqdn`, `/upn` |
