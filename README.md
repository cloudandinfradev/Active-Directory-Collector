# Active-Directory-Collector

Read-only Active Directory and DNS evidence collection for Windows PowerShell 5.1.

## Download

Get `Start-ActiveDirectoryCollector.ps1` and `README.md` from the
[latest release](https://github.com/cloudandinfradev/Active-Directory-Collector/releases/latest).
The single script contains the whole collector. Run it on a Domain Controller from an elevated
Windows PowerShell 5.1 prompt:

```powershell
Unblock-File .\Start-ActiveDirectoryCollector.ps1
.\Start-ActiveDirectoryCollector.ps1 -OutputPath C:\ADC-Output
```

## Source

The source lives in [Active-Directory-Collector](Active-Directory-Collector/). See its
[README](Active-Directory-Collector/README.md) for prerequisites, usage, output and exit codes.

[![Tests](https://github.com/cloudandinfradev/Active-Directory-Collector/actions/workflows/tests.yml/badge.svg)](https://github.com/cloudandinfradev/Active-Directory-Collector/actions/workflows/tests.yml)

## Info

Collector has been tested against Windows Server 2019, Windows Server 2022 and Windows Server 2025 Domain Controllers

Please note, this script has been written with the use of AI.
