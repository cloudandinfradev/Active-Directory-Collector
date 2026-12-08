# Security Policy

## Supported Versions

Only the latest release receives security fixes. Please upgrade to the newest version before reporting an issue.

| Version        | Supported          |
| -------------- | ------------------ |
| Latest release | :white_check_mark: |
| Older releases | :x:                |

## Scope

Active Directory Collector is a read-only tool. It makes no changes to Active Directory and sends no data off the machine it runs on. Its output can still contain sensitive details about your environment, so store and share it as confidential.

Relevant issues include:
- the script making unintended changes to a system
- output being written somewhere unexpected, or with weak permissions
- credentials or secrets appearing in the output or logs
- anything that lets the script be abused to run other code

## Reporting a Vulnerability

Please do **not** open a public issue. Report it privately through the **Security** tab of this repository, under "Report a vulnerability".

Include the version you ran, what you found, and steps to reproduce it. Do not include real output from a production environment.

