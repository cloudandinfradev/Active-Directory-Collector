# Known limitations

## Scope

- **Security checks are not in v1.** Security checks (privileged
  groups, Kerberos delegation, stale accounts, GPO security settings and similar) are out of
  scope for this version.
- **Collection, not remediation.** The collector reports state. It never repairs, resyncs,
  resets or reconfigures anything, so it cannot confirm that a broken trust or replication
  link would recover.
- **Trust validation uses `nltest /sc_query` only.** This reports the last known secure
  channel state from each DC of the source domain. A live verification (`/sc_verify`,
  `netdom trust /verify`) is deliberately not used because it can reset the channel. An
  outbound-only or external trust whose secure channel was never used can show an error
  that does not mean the trust is broken.
- **AD Web Services (TCP 9389) decides which DC the ActiveDirectory cmdlets use.** For each
  domain the collector asks the DC locator for a DC running AD Web Services, checks TCP 9389
  and a `Get-ADRootDSE` read, and moves to the next DC when one does not answer. The DC
  chosen, and every DC rejected with the reason, is in the pre-flight results
  (`AD Web Services query server`) and `collection.log`. When no DC of a domain answers,
  trusts, DC computer accounts and the domain row are read through LDAP, and replication
  neighbors over RPC; the LDAP trust rows leave IsTreeParent and IsTreeRoot empty.
- **Public DNS resolvers are not interrogated.** A public resolver configured on a DC is
  reported as an observation in `22-DC-DNS-Client-Settings.csv`, but no query is sent to it.
- **Third-party backup products are not assessed.** AD-aware backup state comes from the
  `dSASignature` metadata (which any AD-aware backup updates, whatever the product) and
  `repadmin /showbackup`. Windows Server Backup (`wbadmin`, Microsoft-Windows-Backup event log)
  is not checked. Product-specific checks are recorded as NotAssessed.

- **Windows Server 2008 R2 is supported with reduced coverage.** On a 2008 R2 collector
  host, the Get-ADReplicationSite / Subnet / SiteLink / SiteLinkBridge cmdlets and
  Resolve-DnsName do not exist, so `08`, `09`, `10` (except the IP transport row) and `23`
  are NotTested; Get-ADReplicationPartnerMetadata and Get-ADReplicationAttributeMetadata are
  replaced by RPC replication neighbors and `repadmin /showbackup`; host name lookups use
  the system resolver (which also reads the hosts file). For 2008 R2 Domain Controllers,
  DNS uses `root\MicrosoftDNS` only, stale DNS records are read from a newer DNS server or
  are NotTested, and a failed LDAPS handshake is NotAssessed because it may be a TLS 1.0
  mismatch. A 2008 R2 DC is detected from `operatingSystemVersion` (6.1 or lower) in AD.

## Health thresholds (assumptions)

These thresholds are applied to the `HealthStatus` columns. They are reasonable defaults,
not values from a standard, and may need tuning:

- **Backup:** older than 7 days is Warning; at or beyond the tombstone lifetime is Critical;
  a `dSASignature` version of 1 or less (never backed up) is Warning.
- **Tombstone risk:** time since the last successful replication at or beyond half the
  tombstone lifetime is Approaching; at or beyond the lifetime is Exceeds.
- **LDAPS certificate:** fewer than 30 days remaining is Warning; expired is Critical.
- **Stale DC accounts:** a DC whose machine password was last set, and whose
  `lastLogonTimestamp` was last updated, 60 days ago or more is flagged (DCs change their
  password every 30 days by default, and `lastLogonTimestamp` lags by up to 14 days). An
  unreachable DC is only called a likely orphan when that, or 60 days without a successful
  replication, is also true. Replication at or beyond the tombstone lifetime is Critical.
- **Stale DC metadata findings are evidence, not proof.** A DC that is down for maintenance,
  or that this host cannot reach through a firewall, looks the same as a DC that is gone.
  TCP 389 and 135 are probed from the collector host only. Confirm a DC is permanently gone
  before following a `SuggestedCleanup` step.

## Data sources

- **dcdiag output is only parsed in English.** On a host with another UI language the dcdiag
  output is kept as raw evidence and the rows are marked `ParseStatus = NotParsed`.
  `repadmin /replsummary` parsing is also English only; `repadmin /showrepl /csv` is mapped
  by column position, so it works in any language.
- **dfsrmig runs only on a Domain Controller.** On a member server the SYSVOL mechanism is
  decided from `msDFSR-Flags` and the presence of the DFSR and FRS SYSVOL objects in AD.
  `dfsrmig` reports the state of the current domain only, so other domains always use AD.
- **The CIM fallback for DNS is partial.** Without the DnsServer module, root hints and
  DNSSEC settings are NotAvailable and the replication scope of zones is not reported.
- **Stale DNS records need the DnsServer module.** Without it the DC locator records are
  not read for the stale metadata check (`DnsZone` row NotAvailable); there is no CIM
  fallback for records. Only DC locator records are read (SRV, `_msdcs` CNAME, NS, and A
  records for the zone apex, `gc`, the DNS application partitions and flagged DCs), not the
  whole zone. NS records and zone apex addresses that are not DCs are Observations, because
  they can be deliberate.
- **Get-DnsServer full output is not saved.** `dnscmd /info` and `/enumzones` are kept as
  the raw DNS evidence instead.
- **Remote CIM is needed for per-DC host data.** If WinRM and DCOM are both blocked (or with
  `-SkipRemoteCim`), OS details come from the AD computer object, and services, shares,
  NICs, SYSVOL replicated folder state and the registry time fallback are NotAvailable for
  that DC.

## Runtime

- **Parallelism is limited to TCP port probes.** dcdiag, CIM and the other per-DC reads run
  one DC at a time, so a large forest takes longer. `-SkipDcdiag` shortens a run noticeably.
- **ConstrainedLanguage mode is supported by design but not verified.** In
  ConstrainedLanguage mode LDAPS certificate inspection, TCP timeouts, the LDAP fallback and
  native tool timeouts are NotAvailable, and port probes use Test-NetConnection. This path
  has not been tested on a host under WDAC or AppLocker enforcement.
- **Tested with mocks, not against a live domain.** The Pester suite runs every collector
  against a synthetic forest with stubbed AD, DNS, CIM and native tools on Windows
  PowerShell 5.1. A first run against a lab or production domain should be reviewed
  (especially `99-Collection-Issues.csv`) before the output is relied on.
