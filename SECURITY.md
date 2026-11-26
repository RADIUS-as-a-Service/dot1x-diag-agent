# Security

## Reporting a vulnerability

If you have discovered a security issue in the Identity Inspector agent or any other part of RADIUSaaS, please
contact [RADIUSaaS support](https://support.radiusaas.com/support/tickets/new?ticket_form=technical_support_request_%28radiusaas%29) and describe your findings. Please
do not report it in a public issue.

If you find security bugs in third-party components that the agent uses, for example Windows or PowerShell, you can
also contact our support. In these cases, we'll try to find ways for the agent to work around the security issues
until the original vendor has fixed the issue. Note that you should also contact the original vendor in this case to
allow them to fix this issue.

## Supported versions

Only the latest release on the PowerShell Gallery is supported. A fix is published as a new signed release.

## Checking a copy of the agent

A genuine `IdentityInspector.ps1` carries a valid Authenticode signature by glueckkanja AG:

```powershell
Get-AuthenticodeSignature .\IdentityInspector.ps1 | Format-List Status, SignerCertificate
```

`Status` must be `Valid` and the signer's subject must contain `O=glueckkanja AG`. Do not run a copy that fails this
check: any change to the file, however small, breaks the signature.
