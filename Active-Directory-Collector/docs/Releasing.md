# Releasing

Customers download the collector from the repository's **Releases** page. Each release has
three files:

| File | Purpose |
|---|---|
| `Start-ActiveDirectoryCollector.ps1` | The whole collector in one script. |
| `Start-ActiveDirectoryCollector.ps1.sha256.txt` | SHA-256 of the script, to check the download. |
| `README.md` | Prerequisites, usage, output and exit codes. |

## Publish a new version

1. Set the version in `Modules/Core.psm1`, for example `$script:CollectorVersion = '1.0.1'`,
   and merge the change to `main`.
2. On GitHub, open **Actions**, select **Release**, click **Run workflow**, enter the same
   version (for example `1.0.1`) and click **Run workflow**.
3. The workflow runs the tests, builds the single script and publishes release `v1.0.1`
   with the three files. It stops without publishing if the tests fail or the version does
   not match `Core.psm1`.

Pushing a tag such as `v1.0.1` starts the same workflow.

## What the customer does

Download `Start-ActiveDirectoryCollector.ps1` and `README.md` from the latest release, then
on a Domain Controller, in an elevated Windows PowerShell 5.1 prompt:

```powershell
Unblock-File .\Start-ActiveDirectoryCollector.ps1
.\Start-ActiveDirectoryCollector.ps1 -OutputPath C:\ADC-Output
```

If the execution policy blocks the script, run it for this session only:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Start-ActiveDirectoryCollector.ps1 -OutputPath C:\ADC-Output
```
