# Identity Inspector agent

The capture agent of **Identity Inspector**, the 802.1X / EAP-TLS diagnostic service that glueckkanja AG runs for
RADIUSaaS customers.

RADIUSaaS logs the RADIUS server's side of a login. This agent records the device's side, which the server never
sees: the 802.1X frames between the Windows device and the access point or switch, plus the device's 802.1X profiles,
certificates and related event logs. Identity Inspector then analyses the two halves together.

`IdentityInspector.ps1` is a single, signed PowerShell script published on the PowerShell Gallery. This repository
holds its source code and tests. The analysis service and the support portal are not part of it.

## Running the agent

Your RADIUSaaS support engineer sends you a link to a consent page. Once you have agreed there, the page shows a
code and the exact commands to run. In short:

```powershell
Save-Script -Name IdentityInspector -Path .
Get-AuthenticodeSignature .\IdentityInspector.ps1   # Status must be Valid, signed by O=glueckkanja AG
powershell -ExecutionPolicy RemoteSigned -File .\IdentityInspector.ps1 -Code 7QK4-M2XD-9HPT   # elevated
```

`-ExecutionPolicy RemoteSigned` lets this one script run whatever the machine's own policy is (Windows client
editions default to Restricted, which runs no script, signed or not).

The agent swaps the code for the settings your support engineer prepared, starts a new login, captures it and uploads
the results. Capturing needs administrator rights and Windows 10 version 2004 or later. The agent runs on Windows
PowerShell 5.1 and PowerShell 7.

**Computer without internet:** on a PC with internet, save the agent onto a USB stick and run it
from the stick with `-Code <code> -Prepare`. On the computer with the problem, run it from the stick (elevated); it
saves its results there. Back on a PC with internet, run it from the stick with `-Send`. The consent page shows the
exact command lines.

`Get-Help .\IdentityInspector.ps1 -Full` describes every parameter, including `-Local` (capture and keep the files on
the device), `-WatchMinutes` (capture until a login is slow) and `-NoTrigger` (passive capture).

## What it collects and where it goes

- **Collected:**
  - 802.1X (EAPOL) frames only, from every network adapter, with the MAC addresses in them: the EAP identity and the
    certificates of the login, and the key handshake of each Wi-Fi network the device joins or hosts during the
    capture (for a network with a shared password, it can be used to guess that password offline). pktmon is
    filtered to 802.1X traffic: if the filter cannot be set, the agent stops before capturing, and a capture it
    makes that holds anything else is deleted, not sent.
  - This device's certificates and trusted root certificates; the names and settings of all saved Wi-Fi networks,
    and the wired 802.1X profiles.
  - The network adapters, with their MAC and IP addresses, the network drivers installed, and whether another tool,
    such as Microsoft Defender for Endpoint, is using pktmon; the TPM's manufacturer and firmware version; the
    Windows policy that keeps Wi-Fi off while Ethernet is connected.
  - The computer name, Windows version, domain membership and the Windows account that runs the agent.
  - Windows event logs of the last 24 hours (EapHost, EapMethods-RasTls, WLAN-AutoConfig, Wired-AutoConfig,
    Schannel) and CAPI2 during the capture. They can contain user names (UPNs), the names and access-point MAC
    addresses of networks this device connected to, and the servers its programs connected to, with the programs'
    names.

  No passwords or user content are collected.
- **Sent to:** Identity Inspector only, over HTTPS, hosted in Microsoft Azure West Europe. The two upload addresses
  (production and test) are written into this script; a code or a settings file can only choose between them, never
  name another one. See [docs/INTERFACE.md](docs/INTERFACE.md). The analysis server checks the login's certificates
  for revocation with the OCSP responders they name, and may download their issuing CAs' certificates from the
  addresses they name; those requests carry no more than the certificates' serial numbers and issuers. No personal data is shared or
  sold.
- **Data controller:** glueckkanja AG. Retention: 90 days after upload. The agent deletes the files it saved on the
  device after a successful upload, and when it stops before sending anything. It keeps them when the upload fails or
  is not wanted (`-Local`, `-OfflineMode`, or no upload key) and when the run is interrupted. A results file made for a computer without internet is kept and
  marked as sent.

The agent shows a notice before it captures. To start a new login it restarts the 802.1X services (EapHost,
dot3svc, wlansvc) and, if needed, the Wi-Fi adapter, so the network drops briefly (`-NoTrigger` captures without
this). It puts back what it changes on the device: the event logs it enabled for the capture (CAPI2, and any
802.1X log that was off), pktmon's filters if another tool had set them (for example Microsoft Defender for Endpoint,
which then restarts its own capture), the console's QuickEdit mode, and, with `-CaptureWireless`, the wired adapters
it turned off - a SYSTEM scheduled task turns them back on after 5 minutes even if the run is interrupted.

## Development

The tests run on Windows, under both PowerShell editions:

```powershell
pwsh -NoProfile -File tests/Test-AgentLogic.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File tests/Test-AgentLogic.ps1
pwsh -NoProfile -File tests/Test-GalleryReady.ps1
```

`Test-AgentLogic.ps1` parses the agent and tests its pure functions on synthetic data; it also runs
`Test-AgentTrigger.ps1` and `Test-AgentWatch.ps1`, which execute the agent's trigger and watch code on stand-ins for
Windows. `Test-GalleryReady.ps1` checks the Gallery header, the help and PSScriptAnalyzer. `tests/Decode-Etl.ps1`
decodes a pktmon `.etl` file with the agent's own decoder.

`IdentityInspector.ps1` must stay pure ASCII: Windows PowerShell 5.1 reads a script without a byte order mark in the
machine's code page.

## Releases

A release is signed with glueckkanja AG's code-signing certificate and published to the PowerShell Gallery by the
[Publish](.github/workflows/publish.yml) workflow, then tagged `v<version>`. Every edit, including a version change,
breaks the signature, so the script is only changed for a new release. The release notes are in the script's
`.RELEASENOTES`.

## Security

To report a vulnerability, see [SECURITY.md](SECURITY.md). For help with a login problem, contact
[RADIUSaaS support](https://support.radiusaas.com/support/tickets/new?ticket_form=technical_support_request_%28radiusaas%29).

## License

[MIT](LICENSE) - Copyright (c) 2026 glueckkanja AG.
