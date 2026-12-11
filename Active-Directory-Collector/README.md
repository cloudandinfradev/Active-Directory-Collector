# Active Directory Collector

A read-only Windows PowerShell 5.1 tool that collects evidence about an Active Directory
forest and its DNS. It runs pre-flight checks, shows a PASS / WARN / FAIL summary and asks
for confirmation. It then exports each area to its own numbered CSV file. It keeps the raw
native-tool output, writes a manifest with SHA-256 hashes and a log, and compresses the
result into one ZIP.

## What it does not do

The collector is strictly read-only.

- It makes no change to Active Directory, DNS, Group Policy, any server, service, registry
  value or scheduled task.
- It never installs, enables or downloads anything: no RSAT features, modules or updates.
- It writes only to its own output folder. Every file write is checked against that folder.
- Every native tool command line is checked against an allow-list
  ([Config/SafetyAllowList.psd1](Config/SafetyAllowList.psd1)) before it runs. Anything else
  is refused and never started. Repair or write switches such as `repadmin /syncall`,
  `dcdiag /fix`, `nltest /sc_verify`, `w32tm /resync` and `dfsrmig /setglobalstate` are
  explicitly prohibited.
- Trusts are checked with `nltest /server:<DC> /sc_query:<domain>` only. This reports the
  last known secure channel state. `nltest /sc_verify`, `netdom trust /verify` and the .NET
  trust verification methods are never used, because they can reset or repair a channel.
- A static safety lint (run by the tests) parses every script and fails the build if a
  prohibited command, method, switch or download appears anywhere in the package.
- Stale DC metadata and orphaned DCs are reported, never cleaned up. `25-Stale-DC-Metadata.csv`
  suggests the cleanup for each finding (metadata cleanup, DNS record deletion, FSMO role
  transfer or seizure) for an administrator to review and carry out. `ntdsutil` is not in
  the allow-list and `dnscmd /recorddelete` is prohibited.

## Prerequisites

| Requirement | Detail |
|---|---|
| Windows PowerShell 5.1 | `powershell.exe`, 64-bit. PowerShell 7 is not the supported runtime. |
| ActiveDirectory module | RSAT-AD-PowerShell. Present on every Domain Controller. Required: pre-flight fails without it. |
| AD DS tools | `repadmin`, `dcdiag`, `nltest`, `netdom`, `dfsrmig` (RSAT-ADDS-Tools). Missing tools are reported as NotAvailable and the matching fallbacks are used. |
| DnsServer module | RSAT-DNS-Server. Optional: without it, DNS data is read through the `root\MicrosoftDNS` CIM provider. |
| Identity | Domain Admin, or an equivalent delegated account that can read AD, DNS, event logs and remote CIM on every DC. |
| Elevation | Run from an elevated prompt. Without elevation dcdiag, event logs and some CIM data are partial (pre-flight shows WARN). |
| Network | AD Web Services (TCP 9389), LDAP, RPC, WinRM (TCP 5985) or DCOM to each DC. |

### Adding RSAT on a member server

The collector never installs anything. On a member server, an administrator must add the
features first, for example:

```powershell
Install-WindowsFeature -Name RSAT-AD-PowerShell, RSAT-ADDS-Tools, RSAT-DNS-Server
```

On Windows 10 or 11 the equivalent is the `Rsat.ActiveDirectory.DS-LDS.Tools` and
`Rsat.Dns.Tools` optional features (`Add-WindowsCapability -Online -Name ...`).
Client operating systems are not a supported execution host, but they work with a WARN.

## Where to run it

| Host | Coverage |
|---|---|
| Writable Domain Controller (recommended) | Full coverage, including `dfsrmig`. |
| Member server with RSAT | Full AD and DNS coverage. `dfsrmig` is not available, so SYSVOL state comes from `msDFSR-Flags` in AD. |
| Read-only Domain Controller | Works, but a writable DC is preferred. |
| Windows Server 2008 R2 host (WMF 5.1, .NET 4.5.2 or later) | Reduced. The Windows Server 2012 cmdlets are missing, so sites, subnets, site links and the DC locator checks are recorded as NotTested; replication and backup use repadmin; host name lookups use the system resolver. Pre-flight lists what is skipped. |

### Windows Server 2008 R2

Domain Controllers that run Windows Server 2008 R2 are collected from a newer host with
almost full coverage. Pre-flight lists each one (`Windows Server 2008 R2 Domain Controller`,
WARN) with what changes for it:

- DNS is read through the `root\MicrosoftDNS` provider and `dnscmd`, because the DnsServer
  module does not support 2008 R2. Root hints, DNSSEC and zone replication scope are
  NotAvailable for that server.
- The stale DNS record check uses a newer DNS server of the domain. When the only DNS server
  is 2008 R2 it is recorded as NotTested.
- A failed LDAPS handshake is NotAssessed with a TLS note, not a missing certificate
  warning: 2008 R2 offers only TLS 1.0 by default, which a hardened host may refuse.

Running the collector on a 2008 R2 host works, but with less coverage (see the table above).
Run it from Windows Server 2012 R2 or later where possible.

## Running it

Copy the folder to the execution host. If the files came from a ZIP downloaded from the
internet, unblock them first, or run with a process-scoped execution policy:

```powershell
Get-ChildItem -Path .\Active-Directory-Collector -Recurse | Unblock-File
```

```powershell
# Interactive: pre-flight summary, then confirmation
.\Start-ActiveDirectoryCollector.ps1

# Unattended (no prompt). Pre-flight and safety checks still run.
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Start-ActiveDirectoryCollector.ps1 -NonInteractive

# Pre-flight only
.\Start-ActiveDirectoryCollector.ps1 -ValidateOnly

# One domain of the forest, custom output root, without dcdiag
.\Start-ActiveDirectoryCollector.ps1 -Domain child.example.local -OutputPath D:\Evidence -SkipDcdiag
```

`-ExecutionPolicy Bypass` on the `powershell.exe` command line only affects that process.
The collector never changes the execution policy.

### Parameters

| Parameter | Default | Purpose |
|---|---|---|
| `-OutputPath` | `.\Output` | Output root. The collection folder is created beneath it. |
| `-Domain` | all domains | Limit collection to the named domains of the forest. |
| `-ValidateOnly` | off | Run pre-flight checks only. |
| `-NonInteractive` | off | Do not prompt. A pre-flight FAIL still stops the run with exit code 2. |
| `-SkipDcdiag` | off | Do not run dcdiag (recorded as NotTested). |
| `-SkipRemoteCim` | off | No remote CIM sessions to DCs. OS details then come from AD only. |
| `-IncludeDcdiagDns` | off | Add the slow dcdiag DNS test (`/test:DNS /DnsBasic`). |
| `-ThrottleLimit` | 8 | Parallelism for TCP port probes. |
| `-TimeoutSeconds` | 60 | Timeout for remote CIM, LDAP searches and most native tools. |
| `-Quiet` | off | Hide the console progress lines and progress bars (logs and evidence are unchanged). |

While it runs, the collector prints a timestamped line for each step: pre-flight checks, each
collection area (`[n/24]`) with its row count, status and duration, and each DC it is working
on. A progress bar shows the overall area, the current DC and how long a native tool such as
dcdiag or repadmin has been running. dcdiag is the slowest step, typically a few minutes per DC.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Completed with no warnings. |
| 1 | Completed with warnings or partial data (see `99-Collection-Issues.csv` and `collection.log`). |
| 2 | Pre-flight FAIL. No discovery was performed. |
| 3 | Cancelled by the operator at the confirmation prompt. |
| 4 | Unexpected error. Partial evidence and the log are kept. |

## Output

`Output\ActiveDirectoryCollector-<forest>-<yyyyMMdd-HHmmss>\` (UTC start time), plus
`ActiveDirectoryCollector-<forest>-<timestamp>.zip` and `.zip.sha256.txt` next to it.

| File | Content |
|---|---|
| `00-Collection-Metadata.json` | Run metadata: host, identity, versions, parameters, per-section status. |
| `01-PreFlight-Results.csv` | Pre-flight checks and their PASS / WARN / FAIL / INFO result. |
| `02` to `25` | One CSV per area: forest, domains, suffixes, DCs, FSMO, trusts, sites, subnets, site links, replication, dcdiag, backup, Recycle Bin, tombstone, DNS servers, forwarders, zones, conditional forwarders, SYSVOL, time, DC DNS client, DC locator SRV checks, ports and LDAPS, stale DC metadata and orphaned DCs. |
| `98-Collection-Sources.csv` | Primary and fallback source per file, and whether a fallback was used. |
| `99-Collection-Issues.csv` | Every problem met during collection. |
| `Raw-Evidence\` | Unmodified native tool output (repadmin, dcdiag, nltest, w32tm, dfsrmig, dnscmd, netdom, whoami). |
| `Collection-Manifest.json` | Every expected file with status, record count and SHA-256, including files that are empty, skipped or NotAvailable. |
| `collection.log` | Timestamped log (UTC). |

Every CSV row starts with the same standard columns: `CollectionId`, `CollectedUtc`,
`Forest`, `Domain`, `SourceServer`, `Source` and `CollectionStatus`, and ends with `Detail`.
CSV files are UTF-8 with BOM, so Excel opens them correctly. JSON and text files are UTF-8
without BOM. Dates are ISO 8601 UTC.

`CollectionStatus` describes the collection, not the health of AD: `Success`, `NoData`,
`Partial`, `AccessDenied`, `NotAvailable`, `Failed`, `NotApplicable` or `NotTested`.
Areas that assess health also have a `HealthStatus` column: `Healthy`, `Observation`,
`Warning`, `Critical`, `NotAssessed` or `NotApplicable`.

### Stale DC metadata and orphaned DCs

`25-Stale-DC-Metadata.csv` compares what AD says exists with what is live. The `CheckType`
column says what each row is about:

| CheckType | What is compared | Typical findings |
|---|---|---|
| `DomainController` | One row per DC identity found in any source: the discovered DCs (Get-ADDomainController), DC computer accounts (Get-ADComputer: primaryGroupID 516/521, `PasswordLastSet`, `lastLogonTimestamp`, `serverReferenceBL`, and every computer in OU=Domain Controllers), server and NTDS Settings objects under CN=Sites, and replication partners. Each is resolved in DNS and probed on TCP 389 and 135, and its last successful replication is compared with the tombstone lifetime. | `OrphanedNtdsSettings`, `EmptyServerObject`, `DcAccountWithoutNtdsSettings`, `NonDcAccountInDcOu`, `UnknownReplicationPartner`, `TombstoneLifetimeExceeded`, `LikelyOrphanedDc`, `Unreachable`, `StaleComputerAccount` |
| `FsmoRole` | FSMO roles whose owner is deleted, not found in any source, or flagged above. | `OrphanedFsmoRole`, `FsmoRoleOnStaleDc` |
| `DnsRecord` / `DnsZone` | DC locator records read with Get-DnsServerResourceRecord: `_msdcs` DSA GUID CNAMEs against the NTDS Settings objectGUIDs of live DCs, SRV and NS targets against live DC names, zone apex, `gc`, DomainDnsZones and ForestDnsZones addresses against live DC addresses, and host records of flagged DCs. One `DnsZone` row per zone checked. | `StaleDsaCname`, `StaleSrvRecord`, `StaleNsRecord`, `StaleHostRecord`, `StaleLocatorAddressRecord`, `NonDcNsRecord`, `NonDcAddressAtZoneApex` |
| `SysvolMember` / `SysvolMembers` | DFSR (`msDFSR-Member`) and FRS (`nTFRSMember`) SYSVOL members whose computer reference is missing, deleted or not a live DC. | `StaleSysvolMember`, `SysvolMemberWithoutComputer` |

Every flagged row has a `SuggestedCleanup` text. Nothing is changed: confirm a DC is
permanently gone before following any of them. The evidence is kept under
`Raw-Evidence\StaleMetadata\`.

See [docs/Source-Matrix.md](docs/Source-Matrix.md) for the primary and fallback source of
every file, and [docs/Known-Limitations.md](docs/Known-Limitations.md) for what is not
covered.

## Confidentiality

The evidence package describes the AD topology, DC names and IP addressing, trusts, DNS
configuration and backup state. It contains no passwords, hashes or secrets, but it is
useful to an attacker. Store and transfer it as confidential, and delete it when it is no
longer needed.

## Single-file release

The repository keeps the modular layout. For release, a build step bundles the start
script, every module and the safety allow-list into one self-contained script, so a single
file can be signed and copied to a Domain Controller:

```powershell
.\Build\Build-SingleScript.ps1                       # writes dist\Start-ActiveDirectoryCollector.ps1 and .sha256.txt
```

- The help and parameters are the same as the modular script. Output is written to an
  `Output` folder next to the script, as before.
- The module code is copied verbatim into dynamic modules (`ADVC.<Module>`). The same
  allow-list checks run against the embedded allow-list.
- The file is UTF-8 with BOM, ready for Authenticode signing. The build does not sign.
  Sign it with your own code-signing certificate:

```powershell
$cert = Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert | Select-Object -First 1
Set-AuthenticodeSignature -FilePath .\dist\Start-ActiveDirectoryCollector.ps1 -Certificate $cert -TimestampServer <your timestamp URL>
```

A signed script runs under an `AllSigned` execution policy, and in FullLanguage mode on
hosts with WDAC or AppLocker script enforcement that trust your signing certificate.

A test (`Tests\Bundle.Tests.ps1`) builds the bundle and runs it against the synthetic
forest. It checks that the bundle gives the same exit code, files, record counts and
statuses as the modular script. CI publishes the bundle as a build artifact, and the
**Release** workflow publishes it as a GitHub Release (see [docs/Releasing.md](docs/Releasing.md)).

## Tests

The `Tests` folder holds a Pester 5 suite that never contacts a directory: every AD, DNS,
CIM, event log, DNS lookup, TCP and native-tool call is a stub or a mock. It includes:

- the static safety lint and allow-list refusal tests,
- the stale DC metadata rules (DC identities, DNS records, SYSVOL members) and their fallbacks,
- parser tests for dcdiag, repadmin, nltest, w32tm and dfsrmig output,
- fallback tests (LDAP when AD Web Services are down, CIM when the DnsServer module is missing),
- an end-to-end run of the start script against a synthetic forest (`example.local`).

```powershell
.\Tests\Invoke-Tests.ps1
```

The runner needs Pester 5 and does not install it. GitHub Actions runs the suite on
Windows PowerShell 5.1 for every push (`.github/workflows/tests.yml`), and publishes the
synthetic sample output and a release ZIP with its SHA-256 as build artifacts.

## Layout

```
Active-Directory-Collector\
  Start-ActiveDirectoryCollector.ps1   Entry point
  Config\SafetyAllowList.psd1       Native tool and command allow-list (data only)
  Modules\                          Logging, Core, NativeTools, Export, PreFlight and one module per area
  Build\Build-SingleScript.ps1      Bundles everything into one script for release and signing
  Tests\                            Pester tests, safety lint and synthetic fakes
  docs\                             Source matrix and known limitations
  Output\                           Default output root
```
