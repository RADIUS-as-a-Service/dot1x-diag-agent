# Security

## Reporting a vulnerability

Please report vulnerabilities privately, through GitHub's
[private vulnerability reporting](https://github.com/RADIUS-as-a-Service/dot1x-diag-agent/security/advisories/new)
for this repository - not in a public issue. (Until the repository is public, report through RADIUSaaS support.) Include the agent version (`.VERSION` in the script header), what you
found and how to reproduce it.

## Supported versions

Only the latest release on the PowerShell Gallery is supported. A fix is published as a new signed release.

## Checking a copy of the agent

A genuine `IdentityInspector.ps1` carries a valid Authenticode signature by glueckkanja AG:

```powershell
Get-AuthenticodeSignature .\IdentityInspector.ps1 | Format-List Status, SignerCertificate
```

`Status` must be `Valid` and the signer's subject must contain `O=glueckkanja AG`. Do not run a copy that fails this
check: any change to the file, however small, breaks the signature.
