<#PSScriptInfo

.VERSION 5.62.0

.GUID 0bf8eee0-4bd4-4211-940f-1fa4a4e7cbb1

.AUTHOR glueckkanja

.COMPANYNAME glueckkanja AG

.COPYRIGHT (c) 2026 glueckkanja AG. Licensed under the MIT License.

.TAGS PSEdition_Desktop PSEdition_Core Windows 802.1X EAP-TLS RADIUS RADIUSaaS Network Security

.LICENSEURI https://github.com/RADIUS-as-a-Service/dot1x-diag-agent/blob/main/LICENSE

.PROJECTURI https://github.com/RADIUS-as-a-Service/dot1x-diag-agent

.ICONURI

.EXTERNALMODULEDEPENDENCIES

.REQUIREDSCRIPTS

.EXTERNALSCRIPTDEPENDENCIES

.RELEASENOTES
5.62.0 - A TEAP profile is named TEAP by its real EAP type, 55; type 43 is EAP-FAST, and EAP-TTLS is named EAP-TTLS.
Each trusted-root hash of a profile records the element it came from, so TEAP's own root can be told apart from an
inner method's.
5.59.0 - The data notice names more of what the agent collects, among it the EAP-TLS method's log (RasTls), the
account that runs it, every saved Wi-Fi network and the IP addresses. The agent stops when pktmon cannot set its
802.1X filter, lists more than one filter, or cannot start or export the capture, and deletes a capture in which it
finds other packets or that it could not confirm. A run the agent stops, or that is stopped during the capture, puts
the event logs back. The network failsafe of -CaptureWireless also runs on battery.
5.58.0 - When the device was on an 802.1X network before the trigger and no login came back, says what Windows
logged (a failed login, no attempt, ...) instead of "it is re-authenticating".
5.57.0 - The project page moved to github.com/RADIUS-as-a-Service/dot1x-diag-agent. Comments only; behaves as 5.52.0.
5.52.0 - The source is published on GitHub (the project page). Comments only; behaves as 5.51.0.
5.51.0 - Uploads go to upload.identity-inspector.support.radiusaas.com (UAT: upload.identity-inspector-uat...).
5.50.0 - No Wi-Fi adapter restart when Windows connected to another network by itself; says what to do instead.
The watch decides at its time limit and takes a login it caught past the limit.
5.48.0 - The trigger works on the EAP-TLS profiles only (not hotspots or home networks). The watch does not stop
on a login that only waited for Windows' prompt about the RADIUS server's certificate.
5.45.0 - Records whether a profile lets Windows ask the user to trust an unknown RADIUS server.
5.42.0 - The trigger's waits are timed by the clock: a failing login reaches the capture in about a minute.
5.41.0 - Keeps the device from sleeping during a watch (the display still turns off and locks as usual).
5.38.0 - After a trigger that brought no Wi-Fi connection, says what Windows logged instead of guessing.
5.36.0 - Warns before the Wi-Fi restart when a Wi-Fi profile is set to connect manually (Windows will not
reconnect to it), records each profile's connection mode, and no longer prints a stray error when the
portal cannot be reached.
5.22.0 - Starts from the code on the consent page (-Code). -Prepare and -Send run it on a computer without
internet, from a USB stick. Checks for administrator rights itself, only when it captures.

.PRIVATEDATA

#>

<#
.SYNOPSIS
    Captures the device's side of an 802.1X / EAP-TLS login for analysis in Identity Inspector.

.DESCRIPTION
    Captures the device's side of an 802.1X / EAP-TLS login on Windows (the 802.1X frames, profiles,
    certificates and related event logs) and sends it to Identity Inspector for analysis by your
    RADIUSaaS support engineer. Start it with the code from your consent page (-Code). Capturing needs
    administrator rights and Windows 10 version 2004 or later; -Prepare, -Send and -UploadCapture do not
    need administrator rights.

    For a computer without internet: on a PC with internet, save the agent onto a USB stick and run it
    there with -Code and -Prepare. On the computer with the problem, run it from the stick: it saves its
    results onto the stick. Back on a PC with internet, run it from the stick with -Send.

.PARAMETER OutputDir
    Folder for the capture files. Default: 8021x-capture in your TEMP folder.

.PARAMETER TriggerReauth
    No longer needed: the agent triggers a new login by default. Kept so older command lines still run.

.PARAMETER NoTrigger
    Do NOT trigger a re-authentication (no service restart / Wi-Fi bounce). Passive capture only -
    the operator connects the 802.1X network manually during the capture window.

.PARAMETER CaptureWireless
    Force a Wi-Fi capture on a device that is on Ethernet. Windows keeps Wi-Fi off while a LAN cable
    is connected, so this mode TEMPORARILY DISABLES the wired adapter(s), captures the Wi-Fi EAP-TLS
    handshake, then re-enables them. A self-healing failsafe (a SYSTEM scheduled task) re-enables ALL
    adapters after 5 minutes even if the run is interrupted, so the device cannot be left stranded.
    A remote session over Ethernet WILL drop briefly and reconnect. Best run from an interactive
    session (console/RDP) or a scheduled task, NOT from a remote PowerShell (WinRM) session (that
    would be killed when Ethernet drops - the failsafe still restores the box, but the capture is lost).
    You are prompted to confirm unless -AcceptConsent is also passed.

.PARAMETER TimeoutSeconds
    Seconds to wait for a login after triggering it. Default: 30.

.PARAMETER WatchMinutes
    Watch mode: keep capturing until a login takes 8 seconds or longer (or is still running after 60
    seconds), capture 30 seconds more so its retry is included, then stop - or stop after this many
    minutes (1-1440). Slow logins are timed from Windows' own 802.1X log, never from the live capture;
    a login that only waited for the user to answer Windows' prompt about the RADIUS server's
    certificate is not counted as slow.
    0 = off, a normal capture of -TimeoutSeconds. A download from your support engineer may set it;
    pass -WatchMinutes 0 to turn it off or another number to change the limit. While it watches, the
    device is kept from going to sleep (no power setting is changed; keep a laptop plugged in); the
    screen still turns off as usual, so lock the device if you leave it.

.PARAMETER PcapFile
    Path to an existing pktmon text export to send instead of capturing a new one. The pre-flight
    checks still run.

.PARAMETER Upload
    Upload when the capture is done. This already happens when the agent has an upload key (from
    -Code, a settings file or a download); without one the files are packaged for email instead.

.PARAMETER FunctionUrl
    The Identity Inspector upload address of an agent downloaded from the portal (written in by the
    download); leave it unset. Not used with -Code or a settings file: they send only to Identity
    Inspector's own address, which is inside this signed script.

.PARAMETER ApiKey
    The upload key of an agent downloaded from the portal (written in by the download); leave it unset.
    -Code brings its own.

.PARAMETER Target
    Which interface to trigger: 'auto' (default, both), 'wired' (only dot3svc), or 'wireless'
    (only wlansvc + Wi-Fi adapter bounce). Also sets the report's headline-verdict focus interface.
    NOTE: Windows keeps Wi-Fi off while Ethernet is connected ("minimize simultaneous connections"),
    so '-Target wireless' cannot force Wi-Fi up on an Ethernet-connected box - capture Wi-Fi with
    Ethernet unplugged, or set fMinimizeConnections=0 (policy; usually needs a reboot).

.PARAMETER OfflineMode
    Do not upload. The files are saved and packaged as a ZIP to send to your support engineer.

.PARAMETER Local
    Capture and save files locally - no data is transmitted. Prints an -UploadCapture
    command at the end that the user can run later when ready to share.

.PARAMETER UploadCapture
    Path to a directory containing a previously saved local capture. Uploads the files and exits;
    no new capture is performed. The upload key comes from -Code, from the settings an earlier failed
    upload left in that folder, or from a downloaded agent.

.PARAMETER CaptureLabel
    A short label added to the capture's name in Identity Inspector, for example a test scenario.

.PARAMETER AcceptConsent
    Skip the interactive data-collection consent prompt. Intended for automated/unattended
    runs (e.g. the test suite). By passing this flag the caller accepts the privacy notice
    on the user's behalf.

.PARAMETER Code
    The code from your consent page, for example 7QK4-M2XD-9HPT (codes for the test environment
    start with UAT-). The agent swaps it at Identity Inspector for the settings and the upload key
    your support engineer prepared. Consent is already recorded on that page, so the agent then asks
    only for Enter.

.PARAMETER Prepare
    For a computer without internet. With -Code, on a PC with internet: writes the settings into
    IdentityInspector.config.json and a README.txt beside this script (a USB stick) and stops -
    nothing is captured. Then run the agent from the stick on the computer with the problem: it
    captures and saves its results onto the stick. Needs no administrator rights.

.PARAMETER Send
    Sends the results files (IdentityInspector-results-*.zip) that a run without internet saved beside
    this script, with the settings beside it. Each file sent is renamed to *.sent.zip. Needs no
    administrator rights.

.EXAMPLE
    .\IdentityInspector.ps1 -Code 7QK4-M2XD-9HPT

    Captures a login on this device and uploads it for the customer the code belongs to.

.EXAMPLE
    .\IdentityInspector.ps1 -Code 7QK4-M2XD-9HPT -Prepare

    Run from a USB stick on a PC with internet: puts the settings on the stick for a computer without
    internet. On that computer run E:\IdentityInspector.ps1 from the stick; later run it again with
    -Send on a PC with internet.

.EXAMPLE
    E:\IdentityInspector.ps1 -Send

    On a PC with internet: sends the results that the computer without internet saved onto the stick.

.EXAMPLE
    .\IdentityInspector.ps1

    An agent downloaded from the portal (its key written in): captures a login and uploads it.

.EXAMPLE
    .\IdentityInspector.ps1 -Code 7QK4-M2XD-9HPT -Target wireless -TimeoutSeconds 60

    Captures a Wi-Fi login and waits up to 60 seconds for it.

.EXAMPLE
    .\IdentityInspector.ps1 -Local

    Captures and keeps the files on this device; nothing is sent.

.EXAMPLE
    .\IdentityInspector.ps1 -UploadCapture "C:\temp\8021x-capture"

    Sends a capture saved earlier.
#>

# PSScriptAnalyzer looks only at the script body, not at the upload functions that read -CaptureLabel.
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', 'CaptureLabel', Justification = 'Read by the upload functions.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', 'TriggerReauth', Justification = 'Deprecated no-op, kept so older command lines still run.')]
[CmdletBinding()]
param(
    [string] $OutputDir      = "",
    [switch] $TriggerReauth,
    [switch] $NoTrigger,
    [switch] $CaptureWireless,
    [int]    $TimeoutSeconds = 0,
    [ValidateRange(0, 1440)]
    [int]    $WatchMinutes   = 0,
    [string] $PcapFile       = "",
    [switch] $Upload,
    [string] $FunctionUrl    = "",   # written in by the portal download, with the API key
    [string] $ApiKey         = "",
    [string] $Target         = "",
    [switch] $OfflineMode,
    [switch] $Local,
    [string] $UploadCapture  = "",
    [string] $CaptureLabel  = "",
    [switch] $AcceptConsent,
    [string] $Code           = "",   # from the consent page (v5.22)
    [switch] $Prepare,
    [switch] $Send
)

# The portal this environment's reports open in, and when the customer agreed on the consent page: both written in
# by the portal download (after the next line). A code or settings file sets them further down.
$script:PortalUrl = ""
$script:ConsentRecordedAt = ""
$ErrorActionPreference = "Continue"

# Assigned here (not further down) because $script:PrivacyNotice below is a double-quoted
# here-string that interpolates it AT ASSIGNMENT TIME - defining Version later renders it empty.
$script:Version = "5.62.0"
# This script's own path, for the "send it later" command (-UploadCapture) printed when an upload fails.
$script:AgentPath = $PSCommandPath

function Write-H   { param([string]$t) Write-Host ("`n" + "="*70) -ForegroundColor Cyan; Write-Host "  $t" -ForegroundColor Cyan; Write-Host ("="*70) -ForegroundColor Cyan }
function Write-OK  { param([string]$m) Write-Host "  [+] $m" -ForegroundColor Green  }
function Write-Inf { param([string]$m) Write-Host "  [*] $m" -ForegroundColor Yellow }
function Write-Err { param([string]$m) Write-Host "  [!] $m" -ForegroundColor Red    }

# Ensure TLS 1.2 for all HTTPS calls (the code swap below is the first). Windows PowerShell 5.1 / .NET Framework
# can default to TLS 1.0/1.1 depending on the machine's registry, which breaks the RADIUSaaS/Azure upload; force
# Tls12 (Tls13 enum is absent on older .NET Framework, so it's intentionally not referenced).
# No-op on PowerShell 7 / .NET Core. Guarded so a missing type can never abort the agent.
try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch {}

# -- Identity Inspector environments, codes and settings files (v5.22) -----------
# The agent from the PowerShell Gallery is the same signed file for every customer. What one run needs - whose
# capture it is, and its upload key - comes from the code on the consent page (-Code), or from the settings file
# that -Prepare writes beside the script for a computer without internet. A code or settings file only NAMES one of
# these environments: their addresses are here, inside the signed file, so neither can send a capture elsewhere.
$script:AgentEnvironments = @{
    production = @{
        Name   = "Identity Inspector"
        Portal = "https://identity-inspector.support.radiusaas.com"
        Upload = "https://upload.identity-inspector.support.radiusaas.com/api/upload"
    }
    uat = @{
        Name   = "Identity Inspector UAT"
        Portal = "https://identity-inspector-uat.support.radiusaas.com"
        Upload = "https://upload.identity-inspector-uat.support.radiusaas.com/api/upload"
    }
}
$script:ConfigSchema   = "identity-inspector.config/1"
$script:ConfigFileName = "IdentityInspector.config.json"

function ConvertFrom-AgentCode {
    # A code as typed or pasted -> @{ Code; Environment } in its canonical form (7QK4-M2XD-9HPT; UAT codes
    # UAT-7QK4-M2XD-9HPT), or $null. Spaces, lower case and missing dashes are accepted, and O / I / L read as
    # 0 / 1 / 1 - the rules of the portal's code check (server side); both are tested on the
    # same cases (tests/agent-code-vectors.json). Pure.
    param([string]$Text)
    $s = ("$Text" -replace '\s', '').ToUpperInvariant()
    $environment = "production"
    if ($s.StartsWith("UAT-", [StringComparison]::Ordinal)) { $environment = "uat"; $s = $s.Substring(4) }
    elseif ($s.StartsWith("UAT", [StringComparison]::Ordinal) -and ($s -replace '-', '').Length -eq 15) { $environment = "uat"; $s = $s.Substring(3) }
    $s = (($s -replace '-', '') -replace 'O', '0') -replace '[IL]', '1'
    if ($s -cnotmatch '^[0-9A-HJKMNP-TV-Z]{12}$') { return $null }
    $canonical = $s.Substring(0, 4) + "-" + $s.Substring(4, 4) + "-" + $s.Substring(8, 4)
    if ($environment -eq "uat") { $canonical = "UAT-" + $canonical }
    return @{ Code = $canonical; Environment = $environment }
}

function ConvertTo-UtcStamp {
    # A time as the portal writes it (ISO 8601) -> "yyyy-MM-ddTHH:mm:ssZ" in UTC, or $null. Takes a [datetime] too:
    # PowerShell 7's JSON reader turns ISO strings into dates, 5.1's does not. Culture-independent. Pure.
    param($Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [datetime]) { $dt = $Value }
    else {
        $t = "$Value".Trim()
        if ($t -notmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d{1,7})?)?(Z|[+-]\d{2}:\d{2})$') { return $null }
        $dt = [datetime]::MinValue
        if (-not [datetime]::TryParse($t, [Globalization.CultureInfo]::InvariantCulture,
                [Globalization.DateTimeStyles]"AdjustToUniversal, AssumeUniversal", [ref]$dt)) { return $null }
    }
    return $dt.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture)
}

function Format-UtcStamp {
    # A time for people: "11 November 2026, 14:02 UTC", or with -DateOnly "11 November 2026". "" when it is not a
    # time. Pure.
    param($Value, [switch]$DateOnly)
    $u = ConvertTo-UtcStamp $Value
    if (-not $u) { return "" }
    $dt = [datetime]::ParseExact($u, "yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture,
        [Globalization.DateTimeStyles]"AdjustToUniversal, AssumeUniversal")
    $fmt = if ($DateOnly) { "d MMMM yyyy" } else { "d MMMM yyyy, HH:mm 'UTC'" }
    return $dt.ToString($fmt, [Globalization.CultureInfo]::InvariantCulture)
}

function ConvertTo-PlainText {
    # Text from the server or a settings file, safe to print and to write into README.txt: no control or format
    # characters, at most $Max characters. Pure.
    param($Value, [int]$Max = 80)
    $t = ("$Value" -replace '[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]', '').Trim()
    if ($t.Length -gt $Max) { $t = $t.Substring(0, $Max).Trim() }
    return $t
}

function ConvertFrom-AgentConfig {
    # The settings from /api/agent-config or a settings file (the parsed JSON), checked -> a hashtable, or throws
    # with the reason. Only what this agent understands is kept, and never an address: the upload goes to the
    # named environment's own address. An output folder must be a local one, never a share. Pure.
    param($Data, [string]$ExpectedEnvironment = "")
    if ($null -eq $Data) { throw "it is empty" }
    if ("$($Data.schema)" -ne $script:ConfigSchema) { throw "it is not Identity Inspector settings" }
    $envName = "$($Data.environment)".ToLowerInvariant()
    if (-not $script:AgentEnvironments.ContainsKey($envName)) { throw "it names an environment this agent does not know ('$(ConvertTo-PlainText $Data.environment 20)')" }
    if ($ExpectedEnvironment -and $envName -ne $ExpectedEnvironment) { throw "it is for $envName, not $ExpectedEnvironment" }
    $key = "$($Data.apiKey)"
    if ($key -cnotmatch '^[A-Za-z0-9_-]{20,128}$') { throw "it holds no usable upload key" }
    $recorded = ConvertTo-UtcStamp $Data.consentRecordedAt
    if (-not $recorded) { throw "it does not say when consent was recorded" }
    $s = $Data.settings
    $target = "$($s.target)".ToLowerInvariant()
    if ($target -notin @("auto", "wired", "wireless")) { $target = "auto" }
    $timeout = 30
    if ("$($s.timeoutSeconds)" -match '^\d{1,4}$' -and [int]"$($s.timeoutSeconds)" -ge 5 -and [int]"$($s.timeoutSeconds)" -le 3600) { $timeout = [int]"$($s.timeoutSeconds)" }
    $watch = 0
    if ("$($s.watchMinutes)" -match '^\d{1,4}$' -and [int]"$($s.watchMinutes)" -le 1440) { $watch = [int]"$($s.watchMinutes)" }
    $out = "$($s.outputDir)"
    if ($out -notmatch '^[A-Za-z]:\\[^"*?<>|\x00-\x1F]*$') { $out = "" }
    return @{
        environment       = $envName
        apiKey            = $key
        customerName      = (ConvertTo-PlainText $Data.customerName 80)
        customerDomain    = (ConvertTo-PlainText $Data.customerDomain 80)
        consentRecordedAt = $recorded
        expiresAt         = (ConvertTo-UtcStamp $Data.expiresAt)
        target            = $target
        timeoutSeconds    = $timeout
        watchMinutes      = $watch
        outputDir         = $out
    }
}

function Test-IsAdministrator {
    # Is this PowerShell elevated? Capturing needs it (pktmon, the supplicant services, the machine's certificates,
    # profiles and logs); -Prepare, -Send and -UploadCapture do not. True for SYSTEM too (Intune).
    try {
        $p = New-Object Security.Principal.WindowsPrincipal ([Security.Principal.WindowsIdentity]::GetCurrent())
        return [bool]$p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch { return $false }
}

function Test-UploadEndpoint {
    # Is the upload endpoint reachable on 443? Returns @{ ok; ms; error }.
    #
    # This is an OPTIMISATION, not a gate - callers must still attempt the upload when it fails
    # (see the call sites). It used to be a SINGLE 3-second TcpClient probe that hard-aborted the
    # whole upload, and it ran at the least stable moment of the run: straight after the agent has
    # restarted EapHost/dot3svc/wlansvc and finished a capture, on a link that may be re-associating.
    # Measured on a real device the connect costs ~10-30ms, so a 3s failure is a momentary blip, not
    # an outage - yet it was throwing away an entire capture's upload. Retry, allow far more headroom,
    # and report the elapsed time so a future failure explains itself.
    param([string]$HostName, [int]$TimeoutMs = 10000, [int]$Attempts = 3)
    $lastErr = $null; $lastMs = 0
    for ($i = 1; $i -le $Attempts; $i++) {
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $tcp = [System.Net.Sockets.TcpClient]::new()
        $ok = $false
        try { $ok = $tcp.ConnectAsync($HostName, 443).Wait($TimeoutMs) }
        catch { $lastErr = $_.Exception.GetBaseException().Message }
        $sw.Stop(); $lastMs = [int]$sw.Elapsed.TotalMilliseconds
        try { $tcp.Dispose() } catch {}
        if ($ok) { return @{ ok = $true; ms = $lastMs; error = $null } }
        if (-not $lastErr) { $lastErr = "timed out after ${TimeoutMs}ms" }
        if ($i -lt $Attempts) { Start-Sleep -Milliseconds 1500 }
    }
    return @{ ok = $false; ms = $lastMs; error = $lastErr }
}

function Get-HttpStatus {
    # HTTP status of a failed Invoke-RestMethod call, or 0 when no answer came back (no network, DNS,
    # timeout). Windows PowerShell 5.1 (WebException) and PowerShell 7 (HttpResponseException) both carry
    # it in Exception.Response.StatusCode. 401/403 = the server refused the API key: sending the same files
    # again with the same key cannot work, so the operator is told something different.
    param($ErrorRecord)
    try {
        $resp = $ErrorRecord.Exception.Response
        if ($resp) { return [int]$resp.StatusCode }
    } catch {}
    return 0
}

function Get-UploadCaptureCommand {
    # The command that sends a saved capture later (-UploadCapture), for the operator to copy. The script's
    # full path, so it works from any folder in a new PowerShell window; single quotes, so nothing in either
    # path is expanded. Without a path (a new script, or not run from a file) the plain name from the
    # download instructions.
    param([string]$ScriptPath, [string]$Dir)
    $run = if ($ScriptPath) { "& '" + ($ScriptPath -replace "'", "''") + "'" } else { ".\IdentityInspector.ps1" }
    return $run + " -UploadCapture '" + ($Dir -replace "'", "''") + "'"
}

function Get-KitRunCommand {
    # The line that runs the agent from the folder -Prepare wrote to (a USB stick), for the operator to copy or
    # type. -ExecutionPolicy RemoteSigned lets this one local script run whatever the machine's own policy is (the
    # Windows client default, Restricted, runs no script). The path is quoted only when it needs it. Pure.
    param([string]$Dir, [switch]$Send)
    $p = $Dir.TrimEnd('\') + "\IdentityInspector.ps1"
    if ($p -notmatch '^[A-Za-z0-9:\\._-]+$') { $p = "'" + ($p -replace "'", "''") + "'" }
    $line = "powershell -ExecutionPolicy RemoteSigned -File " + $p
    if ($Send) { $line += " -Send" }
    return $line
}

function Format-WatchLimit {
    # Watch mode's time limit for people, as the consent page writes it: "45 minutes", "1 hour", "2 hours". Pure.
    param([int]$Minutes)
    if ($Minutes % 60 -eq 0) { $h = $Minutes / 60; if ($h -eq 1) { return "1 hour" }; return "$h hours" }
    return "$Minutes minutes"
}

function Get-AgentKitReadme {
    # README.txt for the USB stick -Prepare writes: what to run, where, in order. $Dir = the stick's folder as this
    # PC sees it. CRLF, for Notepad. Pure.
    param([hashtable]$Config, [string]$Dir, [string]$PreparedAt)
    $who = $Config.customerName
    if ($Config.customerDomain) { $who = if ($who) { "$who ($($Config.customerDomain))" } else { $Config.customerDomain } }
    $L = New-Object System.Collections.Generic.List[string]
    $L.Add("IDENTITY INSPECTOR - DIAGNOSTIC AGENT")
    if ($who) { $L.Add("For $who") }
    $L.Add("")
    $L.Add("This USB stick holds the Identity Inspector agent and its settings. The agent captures an 802.1X")
    $L.Add("login on a computer without internet and saves the results onto this stick. You then send them")
    $L.Add("from a PC that has internet.")
    $L.Add("")
    $L.Add("1. ON THE COMPUTER WITH THE PROBLEM")
    $L.Add("   Plug in this stick. Open PowerShell as Administrator: right-click the Start button and choose")
    $L.Add("   Terminal (Admin) or Windows PowerShell (Admin). Run this line - if the stick has another drive")
    $L.Add("   letter there, use that letter:")
    $L.Add("")
    $L.Add("       " + (Get-KitRunCommand -Dir $Dir))
    $L.Add("")
    if ($Config.watchMinutes -gt 0) {
        $L.Add("   Press Enter when the agent shows the data notice. Leave the window open: the agent keeps")
        $L.Add("   capturing until a login is slow, for up to $(Format-WatchLimit $Config.watchMinutes), and may finish sooner.")
    } else {
        $L.Add("   Press Enter when the agent shows the data notice. The agent captures one login, which takes")
        $L.Add("   about a minute.")
    }
    $L.Add("   It then saves one results file onto this stick: IdentityInspector-results-<computer>-<time>.zip")
    $L.Add("")
    $L.Add("2. ON A PC WITH INTERNET")
    $L.Add("   Plug the stick in again, open PowerShell and run:")
    $L.Add("")
    $L.Add("       " + (Get-KitRunCommand -Dir $Dir -Send))
    $L.Add("")
    $L.Add("   Or email the results file to your support engineer.")
    $L.Add("")
    $valid = if ($Config.expiresAt) { " It is valid until $(Format-UtcStamp $Config.expiresAt -DateOnly)." } else { "" }
    $L.Add("$($script:ConfigFileName) holds the upload key for this customer.$valid")
    $L.Add("When you are done, delete it and the results file from this stick.")
    $L.Add("")
    $L.Add("Prepared $(Format-UtcStamp $PreparedAt) by the Identity Inspector agent v$($script:Version).")
    return ($L -join "`r`n") + "`r`n"
}

function Invoke-AgentCodeExchange {
    # Swaps a code (from ConvertFrom-AgentCode) at its environment's portal for the settings and the upload key.
    # Returns @{ ok; config; status; error }: status 0 = no answer (network), else the HTTP status; error = what the
    # portal said, or the network error. Never throws.
    param([hashtable]$Parsed, [int]$TimeoutSec = 30)
    $envInfo = $script:AgentEnvironments[$Parsed.Environment]
    # The code goes in the body, never in the URL: proxies and request logs record URLs, and the code unlocks the key.
    $body = @{ code = $Parsed.Code } | ConvertTo-Json -Compress
    try {
        $resp = Invoke-RestMethod -Method POST -Uri ($envInfo.Portal + "/api/agent-config") -Body $body -ContentType "application/json" `
            -TimeoutSec $TimeoutSec -Headers @{ "x-agent-version" = $script:Version }
    } catch {
        $err = $_
        $status = Get-HttpStatus $err
        $msg = $null
        # No answer at all (DNS, no network) has no ErrorDetails: piping $null into ConvertFrom-Json printed a red
        # parameter-binding error that try/catch does not catch (v5.36). Parse only an answer that is there.
        if ($err.ErrorDetails -and $err.ErrorDetails.Message) {
            try { $msg = (ConvertFrom-Json -InputObject $err.ErrorDetails.Message -ErrorAction Stop).error } catch {}
        }
        if (-not $msg) { $msg = $err.Exception.GetBaseException().Message }
        return @{ ok = $false; config = $null; status = $status; error = (ConvertTo-PlainText $msg 200) }
    }
    try { $cfg = ConvertFrom-AgentConfig -Data $resp -ExpectedEnvironment $Parsed.Environment }
    catch { return @{ ok = $false; config = $null; status = 200; error = "the answer could not be used: $($_.Exception.Message)" } }
    return @{ ok = $true; config = $cfg; status = 200; error = $null }
}

function Read-AgentConfigFile {
    # A settings file (written by -Prepare, or left with a capture by a failed upload), checked. Throws with the reason.
    param([string]$Path)
    $text = [System.IO.File]::ReadAllText($Path)
    try { $data = $text | ConvertFrom-Json } catch { throw "it is not valid JSON" }
    return ConvertFrom-AgentConfig -Data $data
}

function Write-AgentConfigFile {
    # Writes checked settings as a settings file this agent reads back (UTF-8 without a BOM: a BOM breaks the server's JSON parser).
    param([hashtable]$Config, [string]$Path)
    $o = [ordered]@{
        schema            = $script:ConfigSchema
        environment       = $Config.environment
        customerName      = $Config.customerName
        customerDomain    = $Config.customerDomain
        apiKey            = $Config.apiKey
        consentRecordedAt = $Config.consentRecordedAt
        expiresAt         = $Config.expiresAt
        settings          = [ordered]@{ target = $Config.target; timeoutSeconds = $Config.timeoutSeconds
                                        watchMinutes = $Config.watchMinutes; outputDir = $Config.outputDir }
        preparedAt        = (Get-Date).ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture)
        agentVersion      = $script:Version
    }
    [System.IO.File]::WriteAllText($Path, ($o | ConvertTo-Json -Depth 4), (New-Object System.Text.UTF8Encoding $false))
}

function Invoke-UploadFile {
    # One file to Identity Inspector with this run's upload key. -DeviceName: the computer the capture was made on
    # (-Send uploads from another PC). -NoClientTime leaves out this PC's clock: the report measures how long after
    # the capture the files were sent on ONE clock, which holds only when the capture was made on this PC.
    param([string]$FilePath, [string]$FileType, [string]$AuthHeader, [string]$Ts,
          [string]$DeviceName = $env:COMPUTERNAME, [switch]$NoClientTime)
    $bytes = [System.IO.File]::ReadAllBytes($FilePath)
    $ct = switch ($FileType) {
        "capture"   { "text/plain" }
        "preflight" { "application/json" }
        "events"    { "application/json" }
        "pktmon"    { "application/json" }
        default     { "application/octet-stream" }
    }
    $headers = @{
        "Authorization"   = $AuthHeader
        "Content-Type"    = $ct
        "x-device-name"   = $DeviceName
        "x-file-type"     = $FileType
        "x-timestamp"     = $Ts
        "x-capture-label" = $CaptureLabel
    }
    # This device's clock at upload. The trace end time is on the same clock, so the report can say
    # how long after the capture the files were sent, free of any device/server clock difference.
    if (-not $NoClientTime) { $headers["x-client-time"] = (Get-Date).ToUniversalTime().ToString("o") }
    return Invoke-RestMethod -Method POST -Uri $FunctionUrl -Headers $headers -Body $bytes
}

function Remove-CaptureFiles {
    # Deletes the files a run saved on this computer once the server has them (v5.26): the trace, the
    # packet text, the pre-flight, the event export (it can hold UPNs) and the structured decode. A missing or empty
    # path is skipped; a file that cannot be deleted is reported, never thrown. Returns @{ deleted; failed } (paths).
    param([string[]]$Paths)
    $deleted = @(); $failed = @()
    foreach ($p in @($Paths)) {
        if (-not $p -or -not (Test-Path -LiteralPath $p)) { continue }
        try { Remove-Item -LiteralPath $p -Force -ErrorAction Stop; $deleted += $p } catch { $failed += $p }
    }
    return @{ deleted = @($deleted); failed = @($failed) }
}

function Send-SavedCapture {
    # Sends a capture saved earlier - an -UploadCapture folder, or a results file -Send unpacked - with this run's
    # upload key: the same files in the same order as a direct upload, the capture last (its upload starts the
    # analysis). The device name comes from the capture's own pre-flight, so a capture sent from another PC still
    # lands under the computer it was made on. Returns @{ ok; rejected; found }: rejected = the server refused the
    # key (401/403); found = the folder holds a capture.
    param([string]$Dir)
    $ucTxt = Join-Path $Dir "8021x-packets.txt"
    $ucPf  = Get-ChildItem -LiteralPath $Dir -Filter "preflight-*.json" -ErrorAction SilentlyContinue |
             Sort-Object LastWriteTime -Descending | Select-Object -First 1 -ExpandProperty FullName
    $ucEv  = Get-ChildItem -LiteralPath $Dir -Filter "events-*.json" -ErrorAction SilentlyContinue |
             Sort-Object LastWriteTime -Descending | Select-Object -First 1 -ExpandProperty FullName
    $ucPj  = Get-ChildItem -LiteralPath $Dir -Filter "pktmon-*.json" -ErrorAction SilentlyContinue |
             Sort-Object LastWriteTime -Descending | Select-Object -First 1 -ExpandProperty FullName
    if (-not (Test-Path -LiteralPath $ucTxt)) {
        Write-Err "Capture file not found in: $Dir"
        Write-Err "Expected: $ucTxt"
        return @{ ok = $false; rejected = $false; found = $false }
    }
    Write-OK "Capture    : $ucTxt"
    if ($ucPf) { Write-OK "Pre-flight : $ucPf" } else { Write-Inf "Pre-flight file not found - skipping" }
    if ($ucEv) { Write-OK "Event logs : $ucEv" } else { Write-Inf "Event log file not found - skipping" }
    if ($ucPj) { Write-OK "Structured : $ucPj" } else { Write-Inf "Structured capture not found - the report will use the text export" }

    $ucTs = Get-Date -Format "yyyy-MM-ddTHH-mm-ss"
    $device = $env:COMPUTERNAME
    if ($ucPf) {
        $ucPfBase = [System.IO.Path]::GetFileNameWithoutExtension($ucPf)
        if ($ucPfBase -match "preflight-(.+)") { $ucTs = $Matches[1] }
        try {
            $h = "$(([System.IO.File]::ReadAllText($ucPf) | ConvertFrom-Json).hostname)"
            if ($h -match '^[A-Za-z0-9_-]{1,64}$') { $device = $h }
        } catch {}
    }
    $relayed = ($device -ne $env:COMPUTERNAME)
    if ($relayed) { Write-Inf "Captured on $device - sending it from $($env:COMPUTERNAME)." }

    $uploadHost = ([System.Uri]$FunctionUrl).Host
    Write-Inf "Checking connectivity to $uploadHost..."
    $reach = Test-UploadEndpoint -HostName $uploadHost
    if ($reach.ok) {
        Write-OK "Endpoint reachable ($($reach.ms)ms)"
    } else {
        # NON-FATAL here too. This path exists to retry an upload that already failed once, so
        # hard-exiting on the same fragile probe made a stranded capture impossible to send.
        Write-Err "Endpoint probe failed for $uploadHost on port 443 after 3 attempts ($($reach.error)) - trying the upload anyway..."
    }

    $up = @{ AuthHeader = "ApiKey $ApiKey"; Ts = $ucTs; DeviceName = $device; NoClientTime = $relayed }
    $ucOk = $true
    $ucRejected = $false   # 401/403: the server refused this run's upload key
    $sent = @()            # the local copies the server now has, for the caller to delete (v5.26)
    if ($ucPf) {
        try   { Write-Inf "Uploading pre-flight..."; Invoke-UploadFile -FilePath $ucPf -FileType "preflight" @up | Out-Null; Write-OK "Pre-flight uploaded"; $sent += $ucPf }
        catch { Write-Err "Pre-flight upload failed: $_"; if ((Get-HttpStatus $_) -in 401, 403) { $ucRejected = $true } }
    }
    if ($ucEv) {
        try   { Write-Inf "Uploading event logs..."; Invoke-UploadFile -FilePath $ucEv -FileType "events" @up | Out-Null; Write-OK "Event logs uploaded"; $sent += $ucEv }
        catch { Write-Err "Event log upload failed: $_" }
    }
    if ($ucPj) {
        try   { Write-Inf "Uploading structured capture..."; Invoke-UploadFile -FilePath $ucPj -FileType "pktmon" @up | Out-Null; Write-OK "Structured capture uploaded"; $sent += $ucPj }
        catch { Write-Err "Structured capture upload failed: $_ (the report will use the text export)" }
    }
    try {
        Write-Inf "Uploading capture..."
        $ucResp = Invoke-UploadFile -FilePath $ucTxt -FileType "capture" @up
        Write-OK "Capture uploaded. The reference for your support engineer is $(Format-CaptureReference -Device $device -RunTs $ucTs)"
        $sent += @($ucTxt, (Join-Path $Dir "8021x.etl"))
        if ($ucResp -and $ucResp.blobPath -and $script:PortalUrl) {
            $rpPath = $ucResp.blobPath -replace "-capture\.txt$", "-report.html"
            Write-OK "Report: $script:PortalUrl/report.html?id=$([Uri]::EscapeDataString($rpPath))"
        }
    } catch {
        Write-Err "Capture upload failed: $_"
        $ucOk = $false
        if ((Get-HttpStatus $_) -in 401, 403) { $ucRejected = $true }
    }
    return @{ ok = $ucOk; rejected = $ucRejected; found = $true; files = @($sent) }
}

function New-CaptureZip {
    # Packs the capture's own files into $Path, by file name only. Never a settings file: the ZIP may be emailed,
    # and those hold the upload key. Throws when the ZIP cannot be written.
    param([string]$Path, [string[]]$Files)
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    if (Test-Path -LiteralPath $Path) { Remove-Item -LiteralPath $Path -Force }
    $zip = [System.IO.Compression.ZipFile]::Open($Path, "Create")
    try {
        foreach ($f in $Files) {
            if ($f -and (Test-Path -LiteralPath $f)) {
                [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, $f, [System.IO.Path]::GetFileName($f)) | Out-Null
            }
        }
    } finally { $zip.Dispose() }
}

function Expand-CaptureZip {
    # Unpacks a results ZIP's capture files into $Dir - only those, by their exact names, never a path from inside
    # the ZIP. Returns how many it unpacked, or 0 when the ZIP holds no capture.
    param([string]$Zip, [string]$Dir)
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $z = [System.IO.Compression.ZipFile]::OpenRead($Zip)
    try {
        $n = 0; $hasCapture = $false
        foreach ($e in $z.Entries) {
            if ($e.FullName -cnotmatch '^(8021x-packets\.txt|(preflight|events|pktmon)-[0-9A-Za-z-]{1,40}\.json)$') { continue }
            [System.IO.Compression.ZipFileExtensions]::ExtractToFile($e, (Join-Path $Dir $e.FullName), $true)
            $n++
            if ($e.FullName -ceq "8021x-packets.txt") { $hasCapture = $true }
        }
        if (-not $hasCapture) { return 0 }
        return $n
    } finally { $z.Dispose() }
}

function Format-CaptureReference {
    # What the customer quotes to their support engineer: the computer and the capture's start time, as the portal
    # lists the capture - "PC-0423 / 2026-11-11 14:02". Pure.
    param([string]$Device, [string]$RunTs)
    if ($RunTs -match '^(\d{4}-\d{2}-\d{2})T(\d{2})-(\d{2})') { return "$Device / $($Matches[1]) $($Matches[2]):$($Matches[3])" }
    return $Device
}

function Get-ResultsZipName {
    # IdentityInspector-results-<computer>-<run time>.zip - the one file a capture is packaged into. Pure.
    param([string]$Computer, [string]$RunTs)
    return "IdentityInspector-results-" + ($Computer -replace '[^A-Za-z0-9_-]', '_') + "-" + $RunTs + ".zip"
}

# -- What this run does, and where its settings come from (v5.22) -----------------
$script:RunMode = if ($Prepare) { "prepare" } elseif ($Send) { "send" } elseif ($UploadCapture -ne "") { "upload" } else { "capture" }
$why = $null
if ($Prepare -and $Send) { $why = "-Prepare and -Send are separate steps: run them one at a time." }
elseif (($Prepare -or $Send) -and $UploadCapture -ne "") { $why = "-UploadCapture cannot be combined with -Prepare or -Send." }
elseif ($Prepare -and -not $Code) { $why = "-Prepare needs the code from your consent page: -Code <code> -Prepare." }
elseif ($Code -and ($Local -or $OfflineMode)) { $why = "-Local and -OfflineMode send nothing, so they take no code: run them without -Code." }
elseif ($Code -and ($PSBoundParameters.ContainsKey('ApiKey') -or $PSBoundParameters.ContainsKey('FunctionUrl'))) { $why = "-Code brings its own upload key and address: leave out -ApiKey and -FunctionUrl." }
if ($why) { Write-Err $why; exit 1 }

# Capturing needs administrator rights. Checked before a code is used, so a run in a normal window does not use up
# a single-use code.
if ($script:RunMode -eq "capture" -and -not (Test-IsAdministrator)) {
    Write-Err "Capturing needs administrator rights."
    Write-Err "Open PowerShell as Administrator (right-click the Start button > Terminal (Admin)) and run the same command again."
    exit 1
}

$script:ConsentRecordedAt = ConvertTo-UtcStamp $script:ConsentRecordedAt   # a download writes it in; checked like the rest
$script:AgentConfig  = $null   # the checked settings from a code or a settings file
$script:SettingsFile = ""      # the settings file they came from, if any
$script:SettingsFrom = if ($PSBoundParameters.ContainsKey('ApiKey')) { "parameter" } elseif ($ApiKey -ne "") { "download" } else { "none" }
if ($Code) {
    $parsed = ConvertFrom-AgentCode -Text $Code
    if (-not $parsed) { Write-Err "'$(ConvertTo-PlainText $Code 40)' is not a code from the consent page (codes look like 7QK4-M2XD-9HPT)."; exit 1 }
    $envInfo = $script:AgentEnvironments[$parsed.Environment]
    Write-Inf "Getting this run's settings from $($envInfo.Name) with code $($parsed.Code)..."
    $x = Invoke-AgentCodeExchange -Parsed $parsed
    if (-not $x.ok) {
        if ($x.status -eq 0) {
            Write-Err "Could not reach $(([Uri]$envInfo.Portal).Host): $($x.error)"
            Write-Err "Check the internet connection. For a computer without internet, follow 'No internet' on the consent page."
        } elseif ($x.status -in 400, 404) {
            Write-Err "$($envInfo.Name) does not know the code $($parsed.Code). Check it against the consent page."
        } elseif ($x.status -eq 403) {
            Write-Err "$($x.error) Ask your support engineer for a new consent link."
        } else {
            Write-Err "$($envInfo.Name) could not use the code: $($x.error) Try again in a few minutes."
        }
        exit 1
    }
    $script:AgentConfig = $x.config; $script:SettingsFrom = "code"
    if ($x.config.customerName) { Write-OK "Settings for $($x.config.customerName) received." } else { Write-OK "Settings received." }
} elseif (-not $Local -and -not $PSBoundParameters.ContainsKey('ApiKey')) {
    # A settings file: beside a saved capture (a failed upload leaves one there), else beside this script (-Prepare's
    # USB stick).
    $cfgPath = ""
    if ($script:RunMode -eq "upload" -and (Test-Path -LiteralPath (Join-Path $UploadCapture $script:ConfigFileName))) { $cfgPath = Join-Path $UploadCapture $script:ConfigFileName }
    elseif ($PSScriptRoot -and (Test-Path -LiteralPath (Join-Path $PSScriptRoot $script:ConfigFileName))) { $cfgPath = Join-Path $PSScriptRoot $script:ConfigFileName }
    if ($cfgPath) {
        try { $script:AgentConfig = Read-AgentConfigFile -Path $cfgPath }
        catch {
            Write-Err "The settings file $cfgPath cannot be used: $($_.Exception.Message)."
            Write-Err "Run the -Prepare command from the consent page again."
            exit 1
        }
        $script:SettingsFile = $cfgPath; $script:SettingsFrom = "file"
        Write-OK "Settings from $cfgPath"
    }
}
if ($script:AgentConfig) {
    $c = $script:AgentConfig
    $envInfo = $script:AgentEnvironments[$c.environment]
    $ApiKey = $c.apiKey; $FunctionUrl = $envInfo.Upload; $script:PortalUrl = $envInfo.Portal
    $script:ConsentRecordedAt = $c.consentRecordedAt
    if (-not $PSBoundParameters.ContainsKey('Target'))         { $Target = $c.target }
    if (-not $PSBoundParameters.ContainsKey('TimeoutSeconds')) { $TimeoutSeconds = $c.timeoutSeconds }
    if (-not $PSBoundParameters.ContainsKey('WatchMinutes'))   { $WatchMinutes = $c.watchMinutes }
    if (-not $PSBoundParameters.ContainsKey('OutputDir') -and $c.outputDir) { $OutputDir = $c.outputDir }
    if ($c.expiresAt -and (ConvertTo-UtcStamp (Get-Date)) -gt $c.expiresAt) {
        Write-Err "The upload key in these settings expired on $(Format-UtcStamp $c.expiresAt -DateOnly): Identity Inspector will not accept it. Ask your support engineer for a new consent link."
    }
}
# A run from the USB stick -Prepare wrote: the customer said this computer has no internet, so the results go onto
# the stick for -Send (or email) instead of an upload. -Upload overrides that.
$script:KitDir = ""
if ($script:SettingsFrom -eq "file" -and $PSScriptRoot -and $script:SettingsFile -eq (Join-Path $PSScriptRoot $script:ConfigFileName)) { $script:KitDir = $PSScriptRoot }
$script:KitRun = [bool]($script:RunMode -eq "capture" -and $script:KitDir -and -not $Upload)

# -- -Prepare: the settings and a README onto the USB stick; nothing is captured --------
if ($script:RunMode -eq "prepare") {
    Write-H "Preparing the Agent for a Computer Without Internet"
    if (-not $PSScriptRoot) { Write-Err "Run -Prepare from the saved script file: powershell -ExecutionPolicy RemoteSigned -File E:\IdentityInspector.ps1 -Code <code> -Prepare"; exit 1 }
    $kitCfg    = Join-Path $PSScriptRoot $script:ConfigFileName
    $kitReadme = Join-Path $PSScriptRoot "README.txt"
    try {
        Write-AgentConfigFile -Config $script:AgentConfig -Path $kitCfg
        $now = (Get-Date).ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture)
        [System.IO.File]::WriteAllText($kitReadme, (Get-AgentKitReadme -Config $script:AgentConfig -Dir $PSScriptRoot -PreparedAt $now), (New-Object System.Text.UTF8Encoding $true))
    } catch {
        Write-Err "Could not write to $($PSScriptRoot): $($_.Exception.Message)"
        exit 1
    }
    Write-OK "Settings : $kitCfg"
    Write-OK "README   : $kitReadme"
    Write-Host ""
    Write-Host "  Nothing was captured on this PC. Now, on the computer with the problem, plug in the" -ForegroundColor Cyan
    Write-Host "  stick, open PowerShell as Administrator and run (README.txt on the stick has this line):" -ForegroundColor Cyan
    Write-Host "  $(Get-KitRunCommand -Dir $PSScriptRoot)" -ForegroundColor Green
    Write-Host ""
    exit 0
}

# -- -Send: the results a run without internet saved beside this script ---------------
if ($script:RunMode -eq "send") {
    Write-H "Sending the Results to Identity Inspector"
    $sendDir = "$PSScriptRoot"
    if (-not $script:AgentConfig -or -not $sendDir) {
        Write-Err "There are no settings beside this script ($($script:ConfigFileName)), so it cannot send."
        Write-Err "Run -Send from the USB stick that -Prepare wrote, or email the results file to your support engineer."
        exit 1
    }
    $results = @(Get-ChildItem -LiteralPath $sendDir -Filter "IdentityInspector-results-*.zip" -ErrorAction SilentlyContinue |
                 Where-Object { -not $_.PSIsContainer -and $_.Name -notlike "*.sent.zip" } | Sort-Object Name)
    if ($results.Count -eq 0) {
        Write-Inf "No results file to send in $sendDir (IdentityInspector-results-*.zip)."
        Write-Inf "Run the agent from this stick on the computer with the problem first."
        exit 0
    }
    $sentCount = 0; $failedCount = 0; $keyRefused = $false
    foreach ($r in $results) {
        Write-H "Results file $($r.Name)"
        $tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("IdentityInspector-send-" + [guid]::NewGuid().ToString("N"))
        New-Item -ItemType Directory -Path $tmp -Force | Out-Null
        try {
            $n = 0
            try { $n = Expand-CaptureZip -Zip $r.FullName -Dir $tmp } catch { Write-Err "$($r.Name) cannot be read: $($_.Exception.Message)" }
            if ($n -eq 0) { Write-Err "$($r.Name) holds no capture - not sent."; $failedCount++; continue }
            $res = Send-SavedCapture -Dir $tmp
            if ($res.ok) {
                $sentCount++
                try { Rename-Item -LiteralPath $r.FullName -NewName ($r.BaseName + ".sent.zip") -ErrorAction Stop }
                catch { Write-Inf "Sent, but $($r.Name) could not be renamed to .sent.zip: $($_.Exception.Message)" }
            } else {
                $failedCount++
                if ($res.rejected) { $keyRefused = $true; break }
            }
        } finally { Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue }
    }
    Write-Host ""
    if ($failedCount -eq 0) {
        Write-OK "Sent $sentCount results file(s). Your support engineer can open the report now."
        Write-Inf "You can delete $($script:ConfigFileName) and the results from the stick."
        exit 0
    }
    if ($keyRefused) {
        Write-Err "Identity Inspector did not accept the upload key on this stick (it may have expired or been revoked)."
        Write-Err "Email the results file to your support engineer, or ask for a new consent link and run its -Prepare step again."
    } else {
        Write-Err "Not everything was sent. Check the internet connection and run the same command again,"
        Write-Err "or email the results file to your support engineer."
    }
    exit 1
}

# -- UploadCapture: upload a previously saved local capture and exit -----------
if ($script:RunMode -eq "upload") {
    # Data transmission consent was given at capture time, so nothing is asked again.
    Write-H "Uploading Saved Capture to Identity Inspector"
    Write-Inf "Capture directory : $UploadCapture"
    if ($ApiKey -eq "" -or $FunctionUrl -eq "") {
        Write-Err "This agent has no upload key: run it with -Code and the code from your consent page,"
        Write-Err "or email the files to your support engineer."
        exit 1
    }
    Write-Inf "Destination       : $FunctionUrl"
    $res = Send-SavedCapture -Dir $UploadCapture
    if ($res.ok) {
        # Settings a failed upload left beside the capture: not needed any more, and they hold the key.
        if ($script:SettingsFile -and $script:SettingsFile -eq (Join-Path $UploadCapture $script:ConfigFileName)) {
            Remove-Item -LiteralPath $script:SettingsFile -Force -ErrorAction SilentlyContinue
        }
        # The server has the files now: delete the local copies (v5.26).
        $rm = Remove-CaptureFiles -Paths $res.files
        if ($rm.deleted.Count) { Write-OK "Deleted the local copies from $UploadCapture ($($rm.deleted.Count) file(s))" }
        if ($rm.failed.Count) { Write-Inf "Could not delete: $($rm.failed -join ', ') - delete them by hand" }
        exit 0
    }
    if ($res.rejected) {
        Write-Err "The server did not accept this upload key (it may have expired or been revoked)."
        if ($script:SettingsFrom -in @("code", "file")) {
            Write-Err "Ask your support engineer for a new consent link, then send this folder with its new code:"
            Write-Host "  $(Get-UploadCaptureCommand -ScriptPath $script:AgentPath -Dir $UploadCapture) -Code <new code>" -ForegroundColor Green
        } else {
            Write-Err "Ask your support engineer for a new download link, then run the NEW script with:"
            Write-Host "  $(Get-UploadCaptureCommand -ScriptPath '' -Dir $UploadCapture)" -ForegroundColor Green
        }
    } elseif ($res.found) {
        Write-Err "Upload incomplete. Check the internet connection and run the same command again."
    }
    exit 1
}

# -- Default output directory to user temp if not specified ----------------------
if (-not $OutputDir) { $OutputDir = Join-Path $env:TEMP "8021x-capture" }
if ($TimeoutSeconds -le 0) { $TimeoutSeconds = 30 }
# Watch mode runs for minutes to hours; -CaptureWireless's safety task re-enables every adapter after 5 minutes,
# which would end a Wi-Fi watch half-way, so the two do not combine.
if ($WatchMinutes -gt 0 -and $CaptureWireless) {
    Write-Host "  -CaptureWireless cannot be combined with watch mode (its safety task restores the network after 5 minutes); watching without it." -ForegroundColor Yellow
    $CaptureWireless = $false
}

# -- Privacy Notice --------------------------------------------------------------
$script:PrivacyNotice = @"

  ================================================================
  IDENTITY INSPECTOR v$script:Version - DATA COLLECTION NOTICE
  ================================================================
  This tool captures network packets to diagnose 802.1X
  authentication issues on this device.

  Data collected : 802.1X (EAPOL) frames only, from every network
                   adapter, with the MAC addresses in them: the
                   EAP identity and the certificates of the
                   login, and the key handshake of each Wi-Fi
                   network the device joins or hosts during the
                   capture (for a network with a shared password,
                   it can be used to guess that password
                   offline); this device's certificates and
                   trusted root certificates; the names and
                   settings of all saved Wi-Fi networks, and the
                   wired 802.1X profiles; the network adapters,
                   with their MAC and IP addresses, the network
                   drivers installed, and whether another tool,
                   such as Microsoft Defender for Endpoint, is
                   using pktmon; the TPM's manufacturer and
                   firmware version; the computer name, Windows
                   version, domain membership and the Windows
                   account that runs the agent; Windows event
                   logs of the last 24 hours (EapHost,
                   EapMethods-RasTls, WLAN-AutoConfig,
                   Wired-AutoConfig, Schannel) and CAPI2 during
                   the capture. They can contain user names
                   (UPNs), the names and access-point MAC
                   addresses of networks this device connected
                   to, and the servers its programs connected
                   to, with the programs' names.
  Data controller: glueckkanja AG
  Transmission   : HTTPS to Microsoft Azure West Europe
  Third party    : None. The analysis server checks the
                   certificates of the login for revocation with
                   the OCSP responders they name, and may
                   download the certificates of their issuing
                   CAs from the addresses they name. These
                   requests carry no more than the certificates'
                   serial numbers and issuers. No personal data
                   is shared or sold.
  Retention      : 90 days after upload, then permanently deleted
                   by a storage lifecycle rule. The agent deletes
                   the files it saved on the computer it runs on
                   after a successful upload, and when it stops
                   before sending anything; they are kept if the
                   upload fails, for manual delivery, or if the
                   run is interrupted. A results file made for a
                   computer without internet is kept and marked
                   as sent.
  Note           : No passwords or user content are collected.
  ================================================================

"@

# -- Consent ---------------------------------------------------------------------
# One consent (v5.22): a code, a settings file or a download carries the date the customer agreed on the consent
# page, so the agent shows the notice with that date and asks only for Enter. A typed YES stays for a run without
# one, and for -Local, which keeps everything on this device.
if ($Local) {
    Write-Host ""
    Write-Host "  ================================================================" -ForegroundColor Cyan
    Write-Host "  IDENTITY INSPECTOR - LOCAL CAPTURE MODE" -ForegroundColor Cyan
    Write-Host "  ================================================================" -ForegroundColor Cyan
    Write-Host "  Capture files will be saved locally on this device." -ForegroundColor Yellow
    Write-Host "  NO data will be transmitted automatically." -ForegroundColor Green
    Write-Host "  You will receive an upload command at the end that you can" -ForegroundColor Yellow
    Write-Host "  run later if you choose to share the capture for analysis." -ForegroundColor Yellow
    Write-Host "  ================================================================" -ForegroundColor Cyan
    Write-Host ""
    if (-not $AcceptConsent) {
        $script:Consent = Read-Host "  Type YES to start capture (Ctrl+C to cancel)"
        if ($script:Consent -ne "YES") {
            Write-Host "  Cancelled." -ForegroundColor Red
            exit 0
        }
    }
    Write-Host ""
} elseif ($script:ConsentRecordedAt) {
    Write-Host $script:PrivacyNotice -ForegroundColor Cyan
    $forWho = if ($script:AgentConfig -and $script:AgentConfig.customerName) { " for $($script:AgentConfig.customerName)" } else { "" }
    Write-Host "  Consent was recorded on the consent page$forWho on $(Format-UtcStamp $script:ConsentRecordedAt)." -ForegroundColor Green
    if ($script:KitRun) { Write-Host "  The results are saved onto the USB stick - nothing is sent from this computer." -ForegroundColor Green }
    if (-not $AcceptConsent) { $null = Read-Host "  Press Enter to start (Ctrl+C to cancel)" }
    Write-Host ""
} else {
    Write-Host $script:PrivacyNotice -ForegroundColor Cyan
    if (-not $AcceptConsent) {
        $script:Consent = Read-Host "  Type YES to consent and continue (Ctrl+C to cancel)"
        if ($script:Consent -ne "YES") {
            Write-Host "  Consent not given. Exiting." -ForegroundColor Red
            exit 0
        }
    }
    Write-Host ""
}
# Kept with the capture, so the report can say when and how the customer agreed.
$script:ConsentInfo = [ordered]@{
    recordedAt   = if ($script:ConsentRecordedAt -and -not $Local) { $script:ConsentRecordedAt } else { $null }
    confirmedAt  = (Get-Date).ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture)
    how          = if ($AcceptConsent) { "parameter" } elseif ($script:ConsentRecordedAt -and -not $Local) { "enter" } else { "yes" }
    settingsFrom = $script:SettingsFrom
    environment  = if ($script:AgentConfig) { $script:AgentConfig.environment } else { $null }
    usbStick     = [bool]$script:KitRun
}

# --- -CaptureWireless network failsafe -----------------------------------------
# Guarantees the machine is never left stranded: schedules a one-time SYSTEM task that re-enables
# ALL adapters after N minutes (survives this process being killed / session dropped), then the
# normal path clears it. If it ever fires, it's a completed one-shot task - harmless, overwritten
# (-Force) on the next run.
function Register-NetFailsafe {
    param([int]$Minutes = 5)
    $name = "IdentityInspector-NetFailsafe"
    try {
        $action    = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-NonInteractive -WindowStyle Hidden -Command `"Get-NetAdapter | Enable-NetAdapter -Confirm:`$false -ErrorAction SilentlyContinue`""
        $at        = (Get-Date).AddMinutes($Minutes)
        $trigger   = New-ScheduledTaskTrigger -Once -At $at
        $principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
        # Task Scheduler's defaults start a task only on AC power and skip a time missed while the device slept; the
        # failsafe must run on battery too, and as soon as it can.
        $settings  = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
        Register-ScheduledTask -TaskName $name -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force -ErrorAction Stop | Out-Null
        # When it fires, for the messages that name it.
        $script:FailsafeAt = $at
        return $name
    } catch { return $null }
}
# $true once the task is gone: a task left behind re-enables every adapter at its time.
function Remove-NetFailsafe {
    param([string]$Name)
    if (-not $Name) { return $true }
    try { Unregister-ScheduledTask -TaskName $Name -Confirm:$false -ErrorAction Stop; return $true }
    catch {
        # Gone only when the lookup says it is not found (by its error id - the message is translated); a lookup
        # that fails otherwise proves nothing.
        try { [void](Get-ScheduledTask -TaskName $Name -ErrorAction Stop); return $false }
        catch { return [bool]("$($_.FullyQualifiedErrorId)" -like 'CmdletizationQuery_NotFound*') }
    }
}

# --- pktmon coexistence ------------------------------------
# pktmon has ONE global capture and ONE global filter list, and 'pktmon filter remove' can only remove
# ALL filters. Other tools rely on it: Microsoft Defender for Endpoint's network discovery (SenseNdr)
# keeps a counters-only capture with its own filters running on every onboarded device. Pausing that
# capture is unavoidable (one capture at a time), but its FILTERS must be put back: tested on an
# onboarded laptop, Defender restarted its capture within minutes once its filters were back, and
# restored nothing at all while they stayed deleted. So: read the filter table before touching pktmon,
# re-add every filter afterwards, and check the table matches.

# Parse 'pktmon filter list' into re-add specs, one per filter, in list order. Columns come from the
# dashes line and values are classified by their SHAPE (MAC, IP, hex number, protocol name), never by
# header text: headers are translated on localized Windows. The mapping was verified on a Defender
# laptop - its 13 SenseNdr filters, re-added from these specs, gave an identical list. .Row is the row
# without its '#' (to compare two lists); values with no known pktmon option stay in .Unmapped, and the
# restore is checked against .Row either way. -Exclude skips filters by name (the agent's own filter,
# if a killed run left it behind).
function ConvertFrom-PktmonFilterList {
    param([string]$Text, [string[]]$Exclude = @())
    $specs = New-Object System.Collections.ArrayList
    $lines = @($Text -split "`r?`n")
    $dash = -1
    for ($i = 0; $i -lt $lines.Count; $i++) { if ($lines[$i] -match '^\s*-+(\s+-+)+\s*$') { $dash = $i; break } }
    if ($dash -lt 0) { return ,$specs }
    $starts = @([regex]::Matches($lines[$dash], '-+') | ForEach-Object { $_.Index })
    $header = if ($dash -gt 0) { $lines[$dash - 1] } else { "" }
    $hdrText = @{}
    for ($k = 0; $k -lt $starts.Count; $k++) {
        $s = $starts[$k]
        $e = if ($k + 1 -lt $starts.Count) { [Math]::Min($starts[$k + 1], $header.Length) } else { $header.Length }
        $hdrText[$k] = if ($e -gt $s) { $header.Substring($s, $e - $s).Trim() } else { "" }
    }
    $skipping = $false
    for ($i = $dash + 1; $i -lt $lines.Count; $i++) {
        $row = $lines[$i]
        if (-not $row.Trim()) { continue }
        # A value belongs to the last column that starts at or before its LAST character (the '#' column
        # is right-aligned: "13" starts left of its dash but ends on it).
        $cells = @{}
        foreach ($m in [regex]::Matches($row, '\S+')) {
            $endPos = $m.Index + $m.Length - 1
            $col = 0
            for ($k = 0; $k -lt $starts.Count; $k++) { if ($starts[$k] -le $endPos) { $col = $k } }
            if ($cells.ContainsKey($col)) { $cells[$col] = $cells[$col] + " " + $m.Value } else { $cells[$col] = $m.Value }
        }
        if (-not $cells.ContainsKey(0) -or $cells[0] -notmatch '^\d+$') {
            # Not a numbered filter row (a wrapped value?). Keep it with the filter above it, unmapped, so
            # the restore check fails loudly instead of silently dropping it.
            if (-not $skipping -and $specs.Count) {
                $prev = $specs[$specs.Count - 1]
                $prev.Unmapped += $row.Trim()
                $prev.Row      += "|" + ($row.Trim() -replace '\s+', ' ')
            }
            continue
        }
        $name = if ($cells.ContainsKey(1)) { $cells[1] } else { "" }
        $skipping = ($Exclude -contains $name)
        if ($skipping) { continue }
        $macs = @(); $ips = @(); $ports = @(); $flags = @(); $unmapped = @(); $ether = $null; $proto = $null; $vlan = $null
        for ($c = 2; $c -lt $starts.Count; $c++) {
            if (-not $cells.ContainsKey($c)) { continue }
            foreach ($v in ($cells[$c] -split '\s+')) {
                if     ($v -match '^[0-9A-Fa-f]{2}([-:][0-9A-Fa-f]{2}){5}$')          { $macs += $v }
                elseif ($v -match '^\d{1,3}(\.\d{1,3}){3}(/\d{1,2})?$')                 { $ips += $v }
                elseif ($v -match ':' -and $v -match '^[0-9A-Fa-f:]+(/\d{1,3})?$')      { $ips += $v }
                elseif ($v -match '^0x[0-9A-Fa-f]{1,4}$') {
                    $n = [Convert]::ToInt32($v.Substring(2), 16)
                    if     ($n -ge 0x600) { $ether = $v }            # EtherTypes start at 0x0600
                    elseif ($n -le 255)   { $proto = [string]$n }    # IP protocol numbers are one byte
                    else                  { $unmapped += $v }
                }
                elseif ($v -in @('IPv4', 'IPv6', 'ARP'))                                  { $ether = $v }
                elseif ($v -eq 'LLDP')                                                    { $ether = '0x88CC' }
                elseif ($v -in @('TCP', 'UDP', 'ICMP', 'ICMPv6'))                         { $proto = $v }
                elseif ($v -eq 'FC')                                                      { $proto = '133' }   # how pktmon shows protocol 133
                elseif ($v -in @('FIN', 'SYN', 'RST', 'PSH', 'ACK', 'URG', 'ECE', 'CWR')) { $flags += $v }     # TCP flags: -t TCP <flags>
                elseif ($v -match '^\d+$' -and $hdrText[$c] -match 'VLAN')                { $vlan = $v }
                elseif ($v -match '^\d+$' -and $hdrText[$c] -match 'Port')                { $ports += $v }
                else                                                                      { $unmapped += $v }
            }
        }
        $fa = @()
        if ($macs.Count)  { $fa += '-m'; $fa += $macs }
        if ($vlan)        { $fa += '-v'; $fa += $vlan }
        if ($ether)       { $fa += '-d'; $fa += $ether }
        if ($proto)       { $fa += '-t'; $fa += $proto }
        if ($flags.Count) { if ($proto -eq 'TCP') { $fa += $flags } else { $unmapped += $flags } }
        if ($ips.Count)   { $fa += '-i'; $fa += $ips }
        if ($ports.Count) { $fa += '-p'; $fa += $ports }
        $key = @(for ($c = 1; $c -lt $starts.Count; $c++) { if ($cells.ContainsKey($c)) { $cells[$c] } else { "" } }) -join "|"
        [void]$specs.Add([pscustomobject]@{ Name = $name; Args = $fa; Unmapped = $unmapped; Row = $key })
    }
    return ,$specs
}

# A running capture lists its monitored components by driver file name ("nwifi.sys"); a stopped one
# prints a single line. Driver file names are not translated, so this works on any Windows language.
function Test-PktmonCaptureRunning {
    param([string]$StatusText)
    return [bool]($StatusText -match '\b[\w-]+\.sys\b')
}

function Test-DefenderForEndpoint {
    try { if ((Get-Service -Name Sense -ErrorAction Stop).Status -eq 'Running') { return $true } } catch {}
    try {
        $st = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows Advanced Threat Protection\Status' -Name OnboardingState -ErrorAction Stop
        if ($st.OnboardingState -eq 1) { return $true }
    } catch {}
    return $false
}

# The lines of a script that puts the saved filters back - the fallback if this run is killed before
# it restores them (a 'finally' does not run when the process is killed).
function New-PktmonRestoreScript {
    param($Specs, [string]$ListText, [string]$Path)
    $body = @("# Puts back the Packet Monitor (pktmon) filters that were set before Identity Inspector ran.",
              "# Needed ONLY if the agent was stopped before it put them back. Run as administrator:",
              "#   powershell -ExecutionPolicy Bypass -File `"$Path`"",
              "# The filter list before the run:")
    $body += @($ListText.TrimEnd() -split "`r?`n" | ForEach-Object { "#   $_" })
    $body += 'pktmon filter remove'
    foreach ($s in $Specs) {
        $nm = if ($s.Name) { "'" + ($s.Name -replace "'", "''") + "' " } else { "" }
        $body += ('pktmon filter add {0}{1}' -f $nm, ($s.Args -join ' '))
        if ($s.Unmapped.Count) { $body += ('# ^ not mapped: ' + ($s.Unmapped -join ' ') + ' - compare with the list above') }
    }
    $body += 'pktmon filter list'
    return $body
}

# Read pktmon's state BEFORE the agent touches it, and write the restore script into the output folder.
function Save-PktmonState {
    param([string]$Pktmon, [string]$Dir, [string]$OwnFilter)
    $listText   = (& $Pktmon filter list 2>&1 | Out-String)
    $statusText = (& $Pktmon status 2>&1 | Out-String)
    $specs      = ConvertFrom-PktmonFilterList -Text $listText -Exclude @($OwnFilter)
    $state = [pscustomobject]@{
        CaptureWasRunning = (Test-PktmonCaptureRunning -StatusText $statusText)
        Specs         = $specs
        Defender      = ((Test-DefenderForEndpoint) -or [bool](@($specs | Where-Object { $_.Name -eq 'SenseNdr' }).Count))
        Unmapped      = @($specs | Where-Object { $_.Unmapped.Count })
        RestoreScript = $null
        Restored      = $false
        Verified      = $false
    }
    if ($specs.Count) {
        $p = Join-Path $Dir "restore-pktmon-filters.ps1"
        try {
            $lines = New-PktmonRestoreScript -Specs $specs -ListText $listText -Path $p
            [System.IO.File]::WriteAllText($p, ($lines -join "`r`n"), (New-Object System.Text.UTF8Encoding $true))
            $state.RestoreScript = $p
        } catch {}
    }
    return $state
}

# Tell the operator before anything changes. Silent when nothing else is using pktmon.
function Show-PktmonInUse {
    param($State)
    if (-not $State -or -not ($State.CaptureWasRunning -or $State.Specs.Count)) { return }
    $who = if ($State.Defender) { "Microsoft Defender for Endpoint (network discovery)" } else { "another tool on this device" }
    Write-Inf "Packet Monitor (pktmon) is in use by $who."
    if ($State.CaptureWasRunning) { Write-Inf "pktmon runs one capture at a time, so that capture pauses during this run." }
    if ($State.Specs.Count) {
        Write-Inf "Its $($State.Specs.Count) pktmon filter(s) are saved now and put back after the capture."
        if ($State.Unmapped.Count) { Write-Inf "Some filter values have no known pktmon option; the list will be checked after the restore." }
        if ($State.RestoreScript) { Write-Inf "If this run is killed before it finishes, put them back by running (as administrator): powershell -ExecutionPolicy Bypass -File `"$($State.RestoreScript)`"" }
    }
}

# Remove ALL filters (ours included), re-add the saved ones in their original order, then check the new
# list matches the saved one row for row. Runs once: a second call does nothing.
function Restore-PktmonFilters {
    param([string]$Pktmon, $State, [string]$OwnFilter)
    if (-not $State -or $State.Restored -or -not $State.Specs.Count) { return }
    $State.Restored = $true
    & $Pktmon filter remove 2>&1 | Out-Null
    foreach ($s in $State.Specs) {
        $fa = @($s.Args)
        if ($s.Name) { $fa = @($s.Name) + $fa }
        & $Pktmon filter add @fa 2>&1 | Out-Null
    }
    $after = ConvertFrom-PktmonFilterList -Text (& $Pktmon filter list 2>&1 | Out-String) -Exclude @($OwnFilter)
    $same = ($after.Count -eq $State.Specs.Count)
    if ($same) { for ($i = 0; $i -lt $after.Count; $i++) { if ($after[$i].Row -ne $State.Specs[$i].Row) { $same = $false; break } } }
    $State.Verified = $same
    if ($same) {
        Write-OK "Put back the $($State.Specs.Count) pktmon filter(s) that were set before this run (checked: the list is identical)."
        if ($State.Defender) { Write-OK "Microsoft Defender for Endpoint restarts its own network-discovery capture by itself within a few minutes." }
        # The restore script was only the fallback for a run that is killed: with the filters back it goes.
        if ($State.RestoreScript) {
            Remove-Item -LiteralPath $State.RestoreScript -Force -ErrorAction SilentlyContinue
            if (-not (Test-Path -LiteralPath $State.RestoreScript)) { $State.RestoreScript = $null }
        }
    } else {
        Write-Err "Could not confirm that the $($State.Specs.Count) pktmon filter(s) set before this run were put back."
        if ($State.RestoreScript) { Write-Err "To put them back, run (as administrator): powershell -ExecutionPolicy Bypass -File `"$($State.RestoreScript)`"" }
    }
}

# After the agent set its own filter, only that filter may be listed: pktmon records a frame that matches ANY of its
# filters, so a filter another tool left behind would add that tool's traffic to the capture. Counts the filters in
# pktmon's table by their row numbers alone - the words are translated and a long name may be laid out differently,
# so neither is read. 1 = only the agent's own; more = another tool's too; 0 = the list shows none it can count
# (not read, or another layout), which proves nothing either way.
function Get-PktmonFilterCount {
    param([string]$ListText)
    return ([regex]::Matches([string]$ListText, '(?m)^[ \t]*\d+[ \t]+\S')).Count
}


# --- Structured capture decoding -------------------------------------------
# The report used to read pktmon's TEXT export ("pktmon etl2txt"), whose labels Windows translates
# ("Richtung Tx", "Flussindikatoren" on German Windows) and whose layout a Windows update can change. The
# agent now also decodes the .etl itself with the documented ETW consumer API (OpenTrace/ProcessTrace) and
# TDH, which return every field BY NAME as typed values from pktmon's own manifest - numbers and raw bytes,
# nothing translated - and uploads that as pktmon-<ts>.json. The text export is still made and uploaded:
# the report compares the two and falls back to the text when the structured decode is missing or broken.
# Verified non-elevated on build 26200 under PowerShell 7 (x64) and 5.1 (x64 and x86). NOT used: the
# managed EventLogReader / Get-WinEvent -Path, which refuse .etl files on that build ("The file cannot be
# safely opened because it is not supported by this version of Windows").
$script:PktmonProviderGuid = "4d4f80d9-c8bd-4d73-bb5b-19c90402c5ac"   # Microsoft-Windows-PktMon
$script:EtlDecoderSource = @'
// Identity Inspector - structured pktmon decoder. ASCII only: it lives inside the agent.
// Reads the .etl file with the documented ETW consumer API (OpenTrace/ProcessTrace) and decodes every field
// BY NAME with TDH, typed by the provider's own manifest. The output is JSON - numbers, raw bytes as hex,
// field names from the manifest - never the translated, layout-dependent text that "pktmon etl2txt" prints.
// Only the given provider is decoded; its packet events are kept only when their link layer carries EAPOL
// (IsEapol: EtherType 0x888E where an 802.11 data frame's LLC/SNAP header or an Ethernet header puts it, the medium
// taken from pktmon's own PacketType). C# 5 (Windows PowerShell 5.1).
// The class name carries a version: a PowerShell session that compiled an older decoder keeps it, so a change in
// what the decoder does needs a new name.
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

public static class IIEtlDecoderV2
{
    [StructLayout(LayoutKind.Sequential)]
    private struct EVENT_TRACE_HEADER { public ushort Size; public ushort FieldTypeFlags; public uint Version; public uint ThreadId; public uint ProcessId; public long TimeStamp; public Guid Guid; public ulong ProcessorTime; }
    [StructLayout(LayoutKind.Sequential)]
    private struct EVENT_TRACE { public EVENT_TRACE_HEADER Header; public uint InstanceId; public uint ParentInstanceId; public Guid ParentGuid; public IntPtr MofData; public uint MofLength; public uint ClientContext; }
    [StructLayout(LayoutKind.Sequential)]
    private struct SYSTEMTIME { public ushort Year, Month, DayOfWeek, Day, Hour, Minute, Second, Milliseconds; }
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct TIME_ZONE_INFORMATION { public int Bias; [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)] public string StandardName; public SYSTEMTIME StandardDate; public int StandardBias; [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)] public string DaylightName; public SYSTEMTIME DaylightDate; public int DaylightBias; }
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct TRACE_LOGFILE_HEADER
    {
        public uint BufferSize; public uint Version; public uint ProviderVersion; public uint NumberOfProcessors; public long EndTime;
        public uint TimerResolution; public uint MaximumFileSize; public uint LogFileMode; public uint BuffersWritten;
        public uint StartBuffers; public uint PointerSize; public uint EventsLost; public uint CpuSpeedInMHz;
        public IntPtr LoggerName; public IntPtr LogFileName; public TIME_ZONE_INFORMATION TimeZone;
        public long BootTime; public long PerfFreq; public long StartTime; public uint ReservedFlags; public uint BuffersLost;
    }
    [UnmanagedFunctionPointer(CallingConvention.Winapi)] private delegate uint BufferCallbackFn(IntPtr logfile);
    [UnmanagedFunctionPointer(CallingConvention.Winapi)] private delegate void EventRecordCallbackFn(IntPtr record);
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct EVENT_TRACE_LOGFILE
    {
        [MarshalAs(UnmanagedType.LPWStr)] public string LogFileName; [MarshalAs(UnmanagedType.LPWStr)] public string LoggerName;
        public long CurrentTime; public uint BuffersRead; public uint ProcessTraceMode; public EVENT_TRACE CurrentEvent;
        public TRACE_LOGFILE_HEADER LogfileHeader; public BufferCallbackFn BufferCallback; public uint BufferSize; public uint Filled;
        public uint EventsLost; public EventRecordCallbackFn EventRecordCallback; public uint IsKernelTrace; public IntPtr Context;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct PROPERTY_DATA_DESCRIPTOR { public ulong PropertyName; public uint ArrayIndex; public uint Reserved; }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, EntryPoint = "OpenTraceW", SetLastError = true)] private static extern ulong OpenTrace(ref EVENT_TRACE_LOGFILE logfile);
    [DllImport("advapi32.dll")] private static extern uint ProcessTrace([In] ulong[] handles, uint count, IntPtr startTime, IntPtr endTime);
    [DllImport("advapi32.dll")] private static extern uint CloseTrace(ulong handle);
    [DllImport("tdh.dll")] private static extern uint TdhGetEventInformation(IntPtr evt, uint ctxCount, IntPtr ctx, IntPtr buffer, ref uint size);
    [DllImport("tdh.dll")] private static extern uint TdhGetPropertySize(IntPtr evt, uint ctxCount, IntPtr ctx, uint descCount, ref PROPERTY_DATA_DESCRIPTOR desc, out uint size);
    [DllImport("tdh.dll")] private static extern uint TdhGetProperty(IntPtr evt, uint ctxCount, IntPtr ctx, uint descCount, ref PROPERTY_DATA_DESCRIPTOR desc, uint size, [Out] byte[] buffer);

    private const uint PROCESS_TRACE_MODE_EVENT_RECORD = 0x10000000;
    private static readonly Guid EventTraceGuid = new Guid("68fdd900-4a3e-11d1-84f4-0000f80464e3");

    private sealed class Prop { public string Name; public IntPtr NamePtr; public ushort InType; public bool Skip; }
    // Cacheable = decoded from a manifest (or MOF): one layout per event id/version. TraceLogging events all
    // share id 0 with different fields, so their schema is read per event and never cached.
    private sealed class Schema { public Prop[] Props; public int PayloadIndex = -1; public int PacketTypeIndex = -1; public string Error; public bool Cacheable; }

    private static EventRecordCallbackFn _cb;
    private static StringBuilder _events;
    private static Guid _provider;
    private static int _maxKept, _total, _providerEvents, _kept, _keptPackets, _packetsSeen, _nonEapol, _untyped, _other, _errors;
    private static SortedDictionary<int, int> _cpus;                // every event's processor, the header included

    // Summary of the last Decode call, for the agent's console line.
    public static int LastPackets { get { return _lastPackets; } }
    public static int LastOtherRecords { get { return _lastOther; } }
    public static int LastNonEapol { get { return _lastNonEapol; } }
    public static int LastUntyped { get { return _lastUntyped; } }
    public static int LastErrors { get { return _lastErrors; } }
    public static bool LastTruncated { get { return _lastTruncated; } }
    public static string LastFirstError { get { return _lastFirstError; } }
    private static int _lastPackets, _lastOther, _lastNonEapol, _lastUntyped, _lastErrors;
    private static bool _lastTruncated;
    private static string _lastFirstError;
    private static bool _truncated, _keepAll;
    private static string _firstError;
    private static Dictionary<int, Schema> _schemas;

    // keepAllPackets: keep packets that carry no EAPOL too - for testing on a machine without 802.1X only.
    public static string Decode(string etlPath, string providerGuid, int maxKept, string agentVersion, bool keepAllPackets)
    {
        _keepAll = keepAllPackets;
        _events = new StringBuilder();
        _provider = new Guid(providerGuid);
        _maxKept = maxKept; _total = 0; _providerEvents = 0; _kept = 0; _keptPackets = 0; _packetsSeen = 0; _nonEapol = 0; _untyped = 0;
        _cpus = new SortedDictionary<int, int>(); _other = 0; _errors = 0;
        _truncated = false; _firstError = null;
        _schemas = new Dictionary<int, Schema>();
        _cb = new EventRecordCallbackFn(OnEvent);
        try
        {
            EVENT_TRACE_LOGFILE lf = new EVENT_TRACE_LOGFILE();
            lf.LogFileName = Path.GetFullPath(etlPath);
            lf.ProcessTraceMode = PROCESS_TRACE_MODE_EVENT_RECORD;
            lf.EventRecordCallback = _cb;
            ulong h = OpenTrace(ref lf);
            if (h == 0xFFFFFFFFFFFFFFFFUL || h == 0x00000000FFFFFFFFUL)
                throw new InvalidOperationException("OpenTrace failed (Win32 error " + Marshal.GetLastWin32Error() + ")");
            uint st;
            try { st = ProcessTrace(new ulong[] { h }, 1, IntPtr.Zero, IntPtr.Zero); }
            finally { CloseTrace(h); }
            _lastPackets = _keptPackets; _lastOther = _kept - _keptPackets; _lastNonEapol = _nonEapol; _lastUntyped = _untyped;
            _lastErrors = _errors; _lastTruncated = _truncated; _lastFirstError = _firstError;
            return Json(lf.LogfileHeader, st, agentVersion);
        }
        finally
        {
            foreach (Schema s in _schemas.Values) FreeSchema(s);
            _schemas = null; _cb = null;
        }
    }

    private static string Json(TRACE_LOGFILE_HEADER hd, uint processTrace, string agentVersion)
    {
        StringBuilder j = new StringBuilder(_events.Length + 1024);
        j.Append("{\"schema\":\"identity-inspector.pktmon/1\",\"agentVersion\":").Append(Str(agentVersion))
         .Append(",\"status\":\"ok\",\"processTrace\":").Append(processTrace).Append(",\"file\":{")
         .Append("\"bufferSize\":").Append(hd.BufferSize).Append(",\"version\":").Append(hd.Version)
         .Append(",\"providerVersion\":").Append(hd.ProviderVersion).Append(",\"numberOfProcessors\":").Append(hd.NumberOfProcessors)
         .Append(",\"maximumFileSizeMB\":").Append(hd.MaximumFileSize).Append(",\"logFileMode\":").Append(hd.LogFileMode)
         .Append(",\"buffersWritten\":").Append(hd.BuffersWritten).Append(",\"startBuffers\":").Append(hd.StartBuffers)
         .Append(",\"pointerSize\":").Append(hd.PointerSize).Append(",\"eventsLost\":").Append(hd.EventsLost)
         .Append(",\"buffersLost\":").Append(hd.BuffersLost).Append(",\"timerResolution\":").Append(hd.TimerResolution)
         .Append(",\"endTime\":").Append(Str(Iso(hd.EndTime))).Append(",\"bootTime\":").Append(Str(Iso(hd.BootTime)))
         .Append("},\"stats\":{\"events\":").Append(_total).Append(",\"providerEvents\":").Append(_providerEvents)
         .Append(",\"kept\":").Append(_kept).Append(",\"packets\":").Append(_keptPackets).Append(",\"packetsTotal\":").Append(_packetsSeen)
         .Append(",\"nonEapolPackets\":").Append(_nonEapol).Append(",\"untypedPackets\":").Append(_untyped)
         .Append(",\"otherProviders\":").Append(_other).Append(",\"decodeErrors\":").Append(_errors)
         .Append(",\"truncated\":").Append(_truncated ? "true" : "false").Append(",\"firstError\":").Append(Str(_firstError))
         .Append(",\"cpus\":{");
        bool firstCpu = true;
        foreach (KeyValuePair<int, int> kv in _cpus) { if (!firstCpu) j.Append(','); firstCpu = false; j.Append('"').Append(kv.Key).Append("\":").Append(kv.Value); }
        j.Append("},\"schemas\":[");
        bool first = true;
        foreach (KeyValuePair<int, Schema> kv in _schemas)
        {
            if (!first) j.Append(','); first = false;
            j.Append("{\"id\":").Append(kv.Key >> 8).Append(",\"ver\":").Append(kv.Key & 0xFF).Append(",\"fields\":[");
            if (kv.Value.Props != null) for (int i = 0; i < kv.Value.Props.Length; i++) { if (i > 0) j.Append(','); j.Append(Str(kv.Value.Props[i].Name)); }
            j.Append("],\"error\":").Append(Str(kv.Value.Error)).Append('}');
        }
        j.Append("]},\"events\":[").Append(_events.ToString()).Append("]}");
        return j.ToString();
    }

    private static void OnEvent(IntPtr rec)
    {
        try
        {
            _total++;
            ushort hflags = (ushort)Marshal.ReadInt16(rec, 4);
            ushort hctx = (ushort)Marshal.ReadInt16(rec, 80);
            int hcpu = ((hflags & 0x0200) != 0) ? hctx : (hctx & 0xFF);   // EVENT_HEADER_FLAG_PROCESSOR_INDEX
            int seen; _cpus.TryGetValue(hcpu, out seen); _cpus[hcpu] = seen + 1;
            Guid prov = ReadGuid(rec, 24);
            if (prov == EventTraceGuid) return;                 // the file header - read from LogfileHeader
            if (prov != _provider) { _other++; return; }
            _providerEvents++;
            ushort id = (ushort)Marshal.ReadInt16(rec, 40);
            byte ver = Marshal.ReadByte(rec, 42);
            int key = (id << 8) | ver;
            Schema sc;
            if (!_schemas.TryGetValue(key, out sc)) { sc = LoadSchema(rec); if (sc.Cacheable) _schemas[key] = sc; }
            try { Emit(rec, sc, id, ver); }
            finally { if (!sc.Cacheable) FreeSchema(sc); }
        }
        catch (Exception ex) { Fail(ex.GetType().Name + ": " + ex.Message); }
    }

    private static void Emit(IntPtr rec, Schema sc, ushort id, byte ver)
    {
        if (sc.Error != null) { Fail(sc.Error); return; }

        byte[] payload = null;
        int ordinal = 0;
        if (sc.PayloadIndex >= 0)
        {
            ordinal = ++_packetsSeen;                                 // position among ALL packets, as the text export numbers them
            payload = ReadBytes(rec, sc.Props[sc.PayloadIndex]);
            long ptype = sc.PacketTypeIndex >= 0 ? UIntLE(ReadBytes(rec, sc.Props[sc.PacketTypeIndex])) : -1;
            if (ptype < PacketTypeEthernet || ptype > PacketTypeHttp) _untyped++;    // no medium named: both rules
            if (payload == null || (!_keepAll && !IsEapol(payload, ptype))) { _nonEapol++; return; }
        }
        if (_maxKept > 0 && _kept >= _maxKept) { _truncated = true; return; }

        ushort flags = (ushort)Marshal.ReadInt16(rec, 4);
        uint tid = (uint)Marshal.ReadInt32(rec, 8), pid = (uint)Marshal.ReadInt32(rec, 12);
        long ts = Marshal.ReadInt64(rec, 16);
        byte level = Marshal.ReadByte(rec, 44), opcode = Marshal.ReadByte(rec, 45);
        ushort task = (ushort)Marshal.ReadInt16(rec, 46);
        ushort ctx = (ushort)Marshal.ReadInt16(rec, 80);
        int cpu = ((flags & 0x0200) != 0) ? ctx : (ctx & 0xFF);   // EVENT_HEADER_FLAG_PROCESSOR_INDEX

        StringBuilder e = new StringBuilder(256 + (payload == null ? 0 : payload.Length * 2));
        e.Append("{\"id\":").Append(id).Append(",\"ver\":").Append(ver);
        if (ordinal > 0) e.Append(",\"n\":").Append(ordinal);
        e.Append(",\"op\":").Append(opcode)
         .Append(",\"task\":").Append(task).Append(",\"lvl\":").Append(level).Append(",\"cpu\":").Append(cpu)
         .Append(",\"pid\":").Append(pid).Append(",\"tid\":").Append(tid)
         .Append(",\"t\":").Append(Str(Iso(ts))).Append(",\"tl\":").Append(Str(Local(ts))).Append(",\"f\":{");
        for (int i = 0; i < sc.Props.Length; i++)
        {
            Prop p = sc.Props[i];
            if (i > 0) e.Append(',');
            e.Append(Str(p.Name)).Append(':');
            if (p.Skip) { e.Append("null"); continue; }
            if (i == sc.PayloadIndex) { e.Append(Str(Hex(payload))); continue; }
            e.Append(Value(ReadBytes(rec, p), p.InType));
        }
        e.Append("}}");
        if (_kept > 0) _events.Append(',');
        _events.Append(e.ToString());
        _kept++;
        if (payload != null) _keptPackets++;
    }

    private static void FreeSchema(Schema s)
    {
        if (s.Props == null) return;
        foreach (Prop p in s.Props) if (p.NamePtr != IntPtr.Zero) { Marshal.FreeHGlobal(p.NamePtr); p.NamePtr = IntPtr.Zero; }
    }

    private static void Fail(string msg) { _errors++; if (_firstError == null) _firstError = msg; }

    // The event's top-level properties, from the provider's manifest (TRACE_EVENT_INFO).
    private static Schema LoadSchema(IntPtr rec)
    {
        Schema sc = new Schema();
        sc.Cacheable = true;                                          // a failure is cached too: one error, not one per event
        uint size = 0;
        uint st = TdhGetEventInformation(rec, 0, IntPtr.Zero, IntPtr.Zero, ref size);
        if (st != 122) { sc.Error = "TdhGetEventInformation=" + st; return sc; }   // 122 = ERROR_INSUFFICIENT_BUFFER
        IntPtr info = Marshal.AllocHGlobal((int)size);
        try
        {
            st = TdhGetEventInformation(rec, 0, IntPtr.Zero, info, ref size);
            if (st != 0) { sc.Error = "TdhGetEventInformation=" + st; return sc; }
            int source = Marshal.ReadInt32(info, 48);                // TRACE_EVENT_INFO.DecodingSource: 0 manifest, 1 MOF, 3 TraceLogging
            sc.Cacheable = source == 0 || source == 1;
            int top = Marshal.ReadInt32(info, 104);                  // TRACE_EVENT_INFO.TopLevelPropertyCount
            Prop[] props = new Prop[top];
            for (int i = 0; i < top; i++)
            {
                IntPtr epi = IntPtr.Add(info, 112 + i * 24);          // EVENT_PROPERTY_INFO[i]
                int pflags = Marshal.ReadInt32(epi, 0);
                Prop p = new Prop();
                p.Name = Marshal.PtrToStringUni(IntPtr.Add(info, Marshal.ReadInt32(epi, 4)));
                p.InType = (ushort)Marshal.ReadInt16(epi, 8);
                ushort count = (ushort)Marshal.ReadInt16(epi, 16);
                p.Skip = (pflags & 0x1) != 0 || (pflags & 0x4) != 0 || (pflags & 0x20) != 0 || count > 1;   // struct / array
                p.NamePtr = Marshal.StringToHGlobalUni(p.Name);
                props[i] = p;
                if (!p.Skip && p.Name == "Payload") sc.PayloadIndex = i;
                if (!p.Skip && p.Name == "PacketType") sc.PacketTypeIndex = i;
            }
            sc.Props = props;
        }
        finally { Marshal.FreeHGlobal(info); }
        return sc;
    }

    private static byte[] ReadBytes(IntPtr rec, Prop p)
    {
        PROPERTY_DATA_DESCRIPTOR d = new PROPERTY_DATA_DESCRIPTOR();
        d.PropertyName = (ulong)p.NamePtr.ToInt64(); d.ArrayIndex = 0xFFFFFFFF;
        uint sz;
        if (TdhGetPropertySize(rec, 0, IntPtr.Zero, 1, ref d, out sz) != 0) return null;
        byte[] b = new byte[sz];
        if (sz > 0 && TdhGetProperty(rec, 0, IntPtr.Zero, 1, ref d, sz, b) != 0) return null;
        return b;
    }

    // How pktmon says a packet is framed: its PacketType field, whose value map in pktmon's own event manifest is
    // 0 Unknown, 1 Ethernet, 2 WiFi (native 802.11), 3 IP, 4 HTTP. Real captures carry 2 for Wi-Fi packets and 1 for
    // Ethernet ones; pktmon's text export prints them as "Type WiFi" and "Type Ethernet".
    public const long PacketTypeEthernet = 1, PacketTypeWifi = 2, PacketTypeIp = 3, PacketTypeHttp = 4;

    // An EAPOL frame by its link layer, for a packet whose type is not known.
    public static bool IsEapol(byte[] b) { return IsEapol(b, -1); }

    // An EAPOL frame by its link layer. A native 802.11 data frame is decided by its own LLC/SNAP header: EAPOL when
    // that header names EtherType 0x888E, and not 802.1X when it names another protocol. An Ethernet frame is EAPOL
    // when EtherType 0x888E sits at offset 12, or after up to three VLAN tags. A packet pktmon calls Ethernet or Wi-Fi
    // is judged by that medium's rule alone, and one it calls IP or HTTP - no link layer, so no 802.1X frame - is not
    // 802.1X. A packet of any other type (Unknown, or no PacketType at all) is judged by both rules, the 802.11 one
    // first; the decoder counts those (untypedPackets). The bytes 88 8E or an LLC/SNAP signature anywhere else (in an
    // address, a port number, the payload) are not 802.1X. No EAPOL version is required: a receiver accepts any
    // version, and rejecting one would delete every capture made on a network that sends it.
    public static bool IsEapol(byte[] b, long packetType)
    {
        if (b == null) return false;
        if (packetType == PacketTypeEthernet) return EthernetEapol(b);
        if (packetType == PacketTypeIp || packetType == PacketTypeHttp) return false;
        int s = Ieee80211SnapPos(b);
        if (packetType == PacketTypeWifi) return s >= 0 && EtherTypeAt(b, s + 6);
        if (s >= 0) return EtherTypeAt(b, s + 6);
        return EthernetEapol(b);
    }

    // EtherType 0x888E where an Ethernet II header puts it: offset 12, or after up to three VLAN tags.
    private static bool EthernetEapol(byte[] b)
    {
        int o = 12;
        for (int k = 0; k < 4; k++)
        {
            if (EtherTypeAt(b, o)) return true;
            if (!IsVlanTag(b, o)) break;
            o += 4;
        }
        return false;
    }

    // An unsigned little-endian field value of up to 4 bytes, or -1.
    public static long UIntLE(byte[] v)
    {
        if (v == null || v.Length == 0 || v.Length > 4) return -1;
        long x = 0;
        for (int i = v.Length - 1; i >= 0; i--) x = (x << 8) | v[i];
        return x;
    }

    // Where the LLC/SNAP header (AA AA 03, a 3-byte OUI, the EtherType) of a native 802.11 data frame sits, or -1 when
    // the frame is not one. The frame control must name protocol version 0 and type Data, and the header must end
    // exactly there: 24 bytes, +6 with a fourth address (ToDS and FromDS), +2 for QoS data, +4 for an HT control field
    // (QoS data with the Order bit). Two layouts no real capture shows count too, because rejecting a real 802.1X frame
    // deletes the capture: a protected frame that kept its security header - 8 bytes (TKIP, CCMP, GCMP) or 4 (WEP) -
    // before the body, and QoS data with the Order bit whose HT control field is not there (4 bytes earlier; with a
    // security header kept as well, the two places of the protected frame).
    public static int Ieee80211SnapPos(byte[] b)
    {
        if (b == null || b.Length < 24) return -1;
        int fc0 = b[0], fc1 = b[1];
        if ((fc0 & 0x03) != 0 || ((fc0 >> 2) & 0x03) != 2) return -1;
        bool qos = (fc0 & 0x80) != 0, order = (fc1 & 0x80) != 0;
        int hdr = 24 + ((fc1 & 0x03) == 0x03 ? 6 : 0) + (qos ? 2 : 0) + (qos && order ? 4 : 0);
        if (SnapAt(b, hdr)) return hdr;
        if ((fc1 & 0x40) != 0)
        {
            if (SnapAt(b, hdr + 8)) return hdr + 8;
            if (SnapAt(b, hdr + 4)) return hdr + 4;
        }
        if (qos && order && SnapAt(b, hdr - 4)) return hdr - 4;
        return -1;
    }

    private static bool SnapAt(byte[] b, int i)
    {
        return b.Length >= i + 8 && b[i] == 0xAA && b[i + 1] == 0xAA && b[i + 2] == 0x03;
    }

    private static bool EtherTypeAt(byte[] b, int i)
    {
        return b.Length >= i + 2 && b[i] == 0x88 && b[i + 1] == 0x8E;
    }

    private static bool IsVlanTag(byte[] b, int i)
    {
        if (b.Length < i + 2) return false;
        int t = (b[i] << 8) | b[i + 1];
        return t == 0x8100 || t == 0x88A8 || t == 0x9100 || t == 0x9200 || t == 0x9300;
    }

    private static string Value(byte[] b, ushort inType)
    {
        if (b == null) return "null";
        try
        {
            switch (inType)
            {
                case 1: return Str(Encoding.Unicode.GetString(b).TrimEnd('\0'));
                case 2: return Str(Encoding.ASCII.GetString(b).TrimEnd('\0'));
                case 3: return ((sbyte)b[0]).ToString(CultureInfo.InvariantCulture);
                case 4: return b[0].ToString(CultureInfo.InvariantCulture);
                case 5: return BitConverter.ToInt16(b, 0).ToString(CultureInfo.InvariantCulture);
                case 6: return BitConverter.ToUInt16(b, 0).ToString(CultureInfo.InvariantCulture);
                case 7: return BitConverter.ToInt32(b, 0).ToString(CultureInfo.InvariantCulture);
                case 8: case 20: return BitConverter.ToUInt32(b, 0).ToString(CultureInfo.InvariantCulture);
                case 9: return Str(BitConverter.ToInt64(b, 0).ToString(CultureInfo.InvariantCulture));        // 64-bit: strings
                case 10: case 21: return Str(BitConverter.ToUInt64(b, 0).ToString(CultureInfo.InvariantCulture));
                case 13: return BitConverter.ToInt32(b, 0) != 0 ? "true" : "false";
                case 15: return Str(new Guid(b).ToString());
                case 17: return Str(Iso(BitConverter.ToInt64(b, 0)));
                default: return Str(Hex(b));                                                               // binary, other
            }
        }
        catch (Exception) { return Str(Hex(b)); }
    }

    private static Guid ReadGuid(IntPtr p, int off) { byte[] b = new byte[16]; Marshal.Copy(IntPtr.Add(p, off), b, 0, 16); return new Guid(b); }
    private static string Iso(long ft)
    {
        if (ft <= 0) return null;
        try { return DateTime.FromFileTimeUtc(ft).ToString("yyyy-MM-dd'T'HH:mm:ss.fffffff'Z'", CultureInfo.InvariantCulture); }
        catch (Exception) { return null; }
    }
    // Device-local time in the layout pktmon's text export uses (9 decimals), so both decodings line up.
    private static string Local(long ft)
    {
        if (ft <= 0) return null;
        try { return DateTime.FromFileTimeUtc(ft).ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss.fffffff", CultureInfo.InvariantCulture) + "00"; }
        catch (Exception) { return null; }
    }
    private static string Hex(byte[] b)
    {
        if (b == null) return null;
        StringBuilder s = new StringBuilder(b.Length * 2);
        for (int i = 0; i < b.Length; i++) s.Append(b[i].ToString("x2", CultureInfo.InvariantCulture));
        return s.ToString();
    }
    private static string Str(string v)
    {
        if (v == null) return "null";
        StringBuilder s = new StringBuilder(v.Length + 2);
        s.Append('"');
        foreach (char c in v)
        {
            if (c == '"') s.Append("\\\"");
            else if (c == '\\') s.Append("\\\\");
            else if (c < 0x20 || c > 0x7e) s.Append("\\u").Append(((int)c).ToString("x4", CultureInfo.InvariantCulture));
            else s.Append(c);
        }
        return s.Append('"').ToString();
    }
}
'@

# Decode the capture into JSON. Never fails the run: when the decode fails it writes a small JSON that says why
# (status "error"), so the report can state it and use the text export instead. When the decode worked but its file
# cannot be written, that small JSON takes its place (none is left when it cannot be written either), and the counts
# still reach the caller ("decoded").
# ProcessTrace's own result (0 = it read the whole file), from the head of a decode, before "file". $null when the head
# does not carry it - then nothing is known, and it confirms nothing.
function Get-DecodeTraceResult {
    param([string]$Json)
    if ($Json -match '^\{[^{]*?"processTrace":(\d+)') { return [long]$Matches[1] }
    return $null
}

# A small JSON in the decode's place that says why there is none (status "error"), so the report can state it and use
# the text export - and a later -UploadCapture from this folder sends this run's, not an earlier run's. $true once it is
# written; when even that fails, no file is left.
function Write-DecodeErrorJson {
    param([string]$OutFile, [string]$Message)
    try {
        $err = '{"schema":"identity-inspector.pktmon/1","agentVersion":' + (ConvertTo-Json "$($script:Version)") +
               ',"status":"error","error":' + (ConvertTo-Json $Message) + '}'
        [System.IO.File]::WriteAllText($OutFile, $err, (New-Object System.Text.UTF8Encoding $false))
        return $true
    } catch { Remove-Item -LiteralPath $OutFile -Force -ErrorAction SilentlyContinue; return $false }
}

function Export-StructuredCapture {
    param([string]$Etl, [string]$OutFile)
    $utf8 = New-Object System.Text.UTF8Encoding $false
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    try {
        if (-not (Test-Path -LiteralPath $Etl)) { throw "capture file not found: $Etl" }
        if (-not ("IIEtlDecoderV2" -as [type])) { Add-Type -TypeDefinition $script:EtlDecoderSource -Language CSharp -ErrorAction Stop }
        $json = [IIEtlDecoderV2]::Decode($Etl, $script:PktmonProviderGuid, 20000, $script:Version, $false)
        $sw.Stop()
        $pt = Get-DecodeTraceResult -Json $json
        $r = @{ ok = $true; decoded = $true; ms = $sw.ElapsedMilliseconds; packets = [IIEtlDecoderV2]::LastPackets
                other = [IIEtlDecoderV2]::LastOtherRecords; errors = [IIEtlDecoderV2]::LastErrors
                firstError = [IIEtlDecoderV2]::LastFirstError; truncated = [IIEtlDecoderV2]::LastTruncated
                nonEapol = [IIEtlDecoderV2]::LastNonEapol; untyped = [IIEtlDecoderV2]::LastUntyped; processTrace = $pt }
        # The decoder's counts stand even when its file cannot be written: packets it found that are not 802.1X stop
        # the capture whatever happens to the file. A file written in part gives way to the error JSON.
        try { [System.IO.File]::WriteAllText($OutFile, $json, $utf8) }
        catch {
            $se = $_.Exception
            while ($se.InnerException) { $se = $se.InnerException }
            $r.ok = $false; $r.error = "The structured decode could not be saved: $("$($se.Message)".Trim())"
            [void](Write-DecodeErrorJson -OutFile $OutFile -Message $r.error)
        }
        return $r
    } catch {
        $e = $_.Exception
        while ($e.InnerException) { $e = $e.InnerException }
        $msg = "$($e.Message)".Trim()
        [void](Write-DecodeErrorJson -OutFile $OutFile -Message $msg)
        return @{ ok = $false; error = $msg }
    }
}

# ---------------------------------------------------------------------------
# Pre-flight and event log functions (Identity Inspector v4.3)
# ---------------------------------------------------------------------------

function Get-ClientCertificates {
    $certs = @()
    foreach ($cert in (Get-ChildItem Cert:\LocalMachine\My -ErrorAction SilentlyContinue)) {
        $hasClientAuth = $false
        $ekus = @()
        try {
            foreach ($ext in $cert.Extensions) {
                # Match the EKU extension by OID VALUE (2.5.29.37), NEVER the localized FriendlyName.
                # "Enhanced Key Usage" is translated on non-English Windows (DA/ZH/DE/...), so the old
                # FriendlyName check silently skipped the EKU and a perfectly valid client cert was
                # wrongly reported "missing Client Authentication EKU / none usable" (this is what made
                # DK & CN devices look cert-less). Decode via the typed extension so it is locale-proof.
                if ($ext.Oid.Value -eq "2.5.29.37") {
                    $ekuExt = New-Object System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension($ext, $false)
                    foreach ($oid in $ekuExt.EnhancedKeyUsages) {
                        $ekus += $oid.Value
                        if ($oid.Value -eq "1.3.6.1.5.5.7.3.2") { $hasClientAuth = $true }
                    }
                }
            }
        } catch {}
        $daysRemaining = [math]::Floor(($cert.NotAfter - (Get-Date)).TotalDays)
        $keySize = try { $cert.PublicKey.Key.KeySize } catch { 0 }
        # MS-Organization-Access (Entra PRT) and MS-Organization-P2P-Access (RDP) certs
        # carry Client Auth EKU but are NOT used for 802.1X - exclude from evaluation.
        $is8021x = $cert.Issuer -notmatch "MS-Organization-(P2P-)?Access"
        $issues = @()
        if ($is8021x) {
            if (-not $hasClientAuth)       { $issues += "Missing Client Authentication EKU" }
            if ($daysRemaining -lt 0)      { $issues += "Certificate has expired" }
            elseif ($daysRemaining -lt 30) { $issues += "Expires in $daysRemaining days" }
        }
        # Detect private key storage provider (TPM vs software KSP).
        # try/catch cannot be a hashtable value - compute before the hashtable.
        $hasPrivKey = $cert.HasPrivateKey
        $kspName = ""
        if ($hasPrivKey) {
            try {
                $pkRsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($cert)
                if ($pkRsa -and $pkRsa -is [System.Security.Cryptography.RSACng]) {
                    $kspName = $pkRsa.Key.Provider.Provider
                }
            } catch {}
            if (-not $kspName) {
                try { $kspName = $cert.PrivateKey.CspKeyContainerInfo.ProviderName } catch {}
            }
            if (-not $kspName) { $kspName = "" }
        }
        # Offline chain build (NO network): does this cert chain to a trusted root already present on
        # the device? RevocationMode=NoCheck so it never blocks on CRL/OCSP - during 802.1X the port is
        # gated and the device is frequently offline pre-auth by design. Revocation itself is decided by
        # the RADIUS server, not here. try/catch cannot be a hashtable value - compute into vars first.
        $chainTrusted = $false
        $chainStatus  = ""
        $chainThumbs  = @()
        $issuerThumb  = ""
        if ($is8021x -and $hasClientAuth) {
            try {
                $chain = New-Object System.Security.Cryptography.X509Certificates.X509Chain
                $chain.ChainPolicy.RevocationMode = [System.Security.Cryptography.X509Certificates.X509RevocationMode]::NoCheck
                $chain.ChainPolicy.RevocationFlag = [System.Security.Cryptography.X509Certificates.X509RevocationFlag]::EntireChain
                $chainTrusted = $chain.Build($cert)
                # Thumbprints of every element the chain resolved: [0]=EE, [1]=issuing CA, ...=root. These
                # let the report compare the profile's CAHashList IssuerHash (a SHA1) to the cert's ACTUAL
                # issuing CA - catching a stale issuer pin left over from a CA migration. Populated even
                # when Build() returns false (partial/untrusted chain) as long as the CA cert is present.
                foreach ($el in $chain.ChainElements) { if ($el.Certificate -and $el.Certificate.Thumbprint) { $chainThumbs += $el.Certificate.Thumbprint.ToUpper() } }
                if ($chainThumbs.Count -ge 2) { $issuerThumb = $chainThumbs[1] }
                if (-not $chainTrusted) {
                    $st = @()
                    foreach ($cs in $chain.ChainStatus) { $st += $cs.Status.ToString() }
                    $chainStatus = (($st | Select-Object -Unique) -join ", ")
                }
            } catch { $chainStatus = "chain build error" }
        }
        # Revocation info DECLARED in the cert (extracted offline; NOT fetched). CRL DP URLs come from
        # ext 2.5.29.31; OCSP presence is detected locale-independently by the OCSP access-method OID
        # (1.3.6.1.5.5.7.48.1) DER bytes inside the AIA ext (1.3.6.1.5.5.7.1.1), never by parsing the
        # localized Format() label text (that text is translated).
        $cdpUrls = @()
        $ocspPresent = $false
        try {
            foreach ($ext in $cert.Extensions) {
                $ov = $ext.Oid.Value
                if ($ov -eq "2.5.29.31") {
                    foreach ($m in [regex]::Matches($ext.Format($false), "(?i)(https?|ldap)://[^\s,()]+")) { $cdpUrls += ($m.Value.TrimEnd('.', ',', ')')) }
                } elseif ($ov -eq "1.3.6.1.5.5.7.1.1") {
                    $raw = $ext.RawData
                    for ($bi = 0; $bi -lt ($raw.Length - 9); $bi++) {
                        if ($raw[$bi] -eq 0x06 -and $raw[$bi+1] -eq 0x08 -and $raw[$bi+2] -eq 0x2B -and $raw[$bi+3] -eq 0x06 -and $raw[$bi+4] -eq 0x01 -and $raw[$bi+5] -eq 0x05 -and $raw[$bi+6] -eq 0x05 -and $raw[$bi+7] -eq 0x07 -and $raw[$bi+8] -eq 0x30 -and $raw[$bi+9] -eq 0x01) { $ocspPresent = $true; break }
                    }
                }
            }
        } catch {}
        $certs += @{
            subject          = $cert.Subject
            issuer           = $cert.Issuer
            thumbprint       = $cert.Thumbprint
            notBefore        = $cert.NotBefore.ToString("o")
            notAfter         = $cert.NotAfter.ToString("o")
            daysRemaining    = $daysRemaining
            keyAlgorithm     = $cert.PublicKey.Oid.FriendlyName
            keySize          = $keySize
            hasClientAuthEKU = $hasClientAuth
            hasPrivateKey    = $hasPrivKey
            kspName          = $kspName
            is8021xRelevant  = $is8021x
            ekus             = $ekus
            chainTrusted     = $chainTrusted
            chainStatus      = $chainStatus
            chainThumbprints = @($chainThumbs)
            issuerThumbprint = $issuerThumb
            cdpUrls          = @($cdpUrls)
            ocspPresent      = $ocspPresent
            status           = if (-not $is8021x) { "NA" } elseif ($issues.Count -eq 0 -and $hasClientAuth) { "OK" } else { "WARN" }
            issues           = $issues
        }
    }
    return ,$certs
}

function Get-TrustedRootCAs {
    $certs = @()
    foreach ($cert in (Get-ChildItem Cert:\LocalMachine\Root -ErrorAction SilentlyContinue)) {
        $daysRemaining = [math]::Floor(($cert.NotAfter - (Get-Date)).TotalDays)
        $certs += @{
            subject       = $cert.Subject
            thumbprint    = $cert.Thumbprint
            notAfter      = $cert.NotAfter.ToString("o")
            daysRemaining = $daysRemaining
            store         = "LocalMachine\Root"
            status        = if ($daysRemaining -lt 0) { "EXPIRED" } else { "OK" }
        }
    }
    return ,$certs
}

function Get-WlanProfileNames {
    # Profile names from 'netsh wlan show profiles', read by STRUCTURE, never by a localized label.
    # Per interface netsh prints two underlined sections:
    #     Group policy profiles (read only)
    #     ---------------------------------
    #         Corp-WiFi-GPO                     <- Group Policy profile: a BARE indented name
    #     User profiles
    #     -------------
    #         All User Profile     : Corp-WiFi  <- user profile: indented 'label : name'
    # The old enumeration accepted only the 'label : name' form, so a Group Policy profile was never
    # even listed - and a real report analysed a different profile than the one that authenticated.
    # A bare line counts only inside an underlined section; the '<None>'
    # placeholder is translated but always in angle brackets, so it is skipped by shape. Names are
    # de-duplicated across interfaces (Group Policy on any interface keeps the flag). Returns
    # @(@{ name; groupPolicy }) in first-seen order.
    param([string]$Text)
    $order = New-Object System.Collections.ArrayList
    $gp = @{}
    $inSection = $false
    foreach ($line in ([string]$Text -split "\r?\n")) {
        if ($line -match '^\s*-{3,}\s*$') { $inSection = $true; continue }   # a section underline
        if ($line -notmatch '^[ \t]+\S')  { $inSection = $false; continue }  # blank line or a header
        $m = [regex]::Match($line, '^[ \t]+[^:\r\n]+:[ \t]*(\S.*?)[ \t]*$')
        if ($m.Success) {
            $name = $m.Groups[1].Value.Trim(); $isGp = $false
        } elseif ($inSection) {
            $name = $line.Trim(); $isGp = $true
            if ($name -match '^<[^>]*>$') { continue }
        } else { continue }
        if (-not $name) { continue }
        if ($gp.ContainsKey($name)) { if ($isGp) { $gp[$name] = $true } }
        else { $gp[$name] = $isGp; [void]$order.Add($name) }
    }
    $out = @()
    foreach ($n in $order) { $out += @{ name = $n; groupPolicy = [bool]$gp[$n] } }
    # Plain return (no leading comma): an internal list, so both foreach and @() see its real length.
    return $out
}

function Get-ServerPromptSetting {
    # DisableUserPromptForServerValidation (v5.45): may Windows ask the user to trust a RADIUS server whose
    # certificate it cannot validate? TRUE = never ask, the login fails; FALSE = ask (Microsoft Learn: the EAP-TLS schema
    # element, and "EAP for network access in Windows", which recommends TRUE). TEAP and EAP-TTLS name it DisablePrompt
    # (Microsoft's MS-GPWL specification for EAP-TTLS). Only the outer
    # method's ServerValidation counts - the first one in the document; a PEAP or TEAP profile nests its inner method's
    # after it - and only its own child: when the outer one has no setting, an inner one must not stand in for it.
    # Absent -> $null: not claimed either way. Pure, unit-tested; shared by the Wi-Fi and the
    # wired profile reader.
    param([xml]$Xml)
    try {
        $sv = $Xml.SelectSingleNode("//*[local-name()='ServerValidation']")
        $n = if ($sv) { $sv.SelectSingleNode("*[local-name()='DisableUserPromptForServerValidation' or local-name()='DisablePrompt']") } else { $null }
        if ($n) {
            $v = "$($n.InnerText)".Trim().ToLowerInvariant()
            if ($v -eq "true" -or $v -eq "1") { return $true }
            if ($v -eq "false" -or $v -eq "0") { return $false }
        }
    } catch {}
    return $null
}

function Get-EapMethodName {
    # The name of an EAP method by its IANA type number. TEAP is 55 (RFC 7170) - Microsoft's own WPA3-Enterprise TEAP
    # profile sample carries Type 55 - and 43 is EAP-FAST (RFC 4851), a different method. The names are the ones the
    # analysis gives the methods it sees on the wire, so a profile and its login match by name. Pure, unit-tested;
    # shared by the Wi-Fi and the wired profile reader, so both name a method the same way.
    param([int]$Type)
    switch ($Type) {
        13 { "EAP-TLS" }
        21 { "EAP-TTLS" }
        25 { "PEAP" }
        43 { "EAP-FAST" }
        55 { "TEAP" }
        default { "Type $Type" }
    }
}

function Get-TrustedRootHashes {
    # Every trusted-root hash pinned in a profile's XML, with the element it came from. The element name depends on
    # the method: TrustedRootCA (EAP-TLS, PEAP; SHA1), TrustedRootCAHashes (EAP-TTLS; SHA1) and TrustedRootCAHash
    # (TEAP; Microsoft's TEAP schema defines it as the root's SHA256 hash). A TEAP profile also holds the settings of
    # the methods it runs inside its tunnel, so without the element an inner EAP-TLS method's SHA1 pin would read as
    # TEAP's own. SHA1 = 20 bytes (40 hex digits), SHA256 = 32 bytes (64). Pure, unit-tested; shared by the Wi-Fi and
    # the wired profile reader.
    param([xml]$Xml)
    $out = @()
    try {
        foreach ($hn in $Xml.SelectNodes("//*[local-name()='TrustedRootCA' or local-name()='TrustedRootCAHash' or local-name()='TrustedRootCAHashes']")) {
            $hx = ($hn.InnerText -replace '[^0-9A-Fa-f]','')
            if ($hx) { $out += @{ hex = $hx.ToUpper(); bytes = [int]([math]::Floor($hx.Length / 2)); element = [string]$hn.LocalName } }
        }
    } catch {}
    return $out
}

function ConvertFrom-WlanProfileXml {
    # Parse ONE exported Wi-Fi profile into the fields the report uses. Pure (no I/O), so it is
    # unit-tested from tests/Test-AgentLogic.ps1. EVERY lookup is by local-name(): a profile
    # nests the WLAN, OneX, EapHostConfig and EapCommon namespaces and dotted navigation is unreliable
    # across them.
    # A profile WITHOUT 802.1X (WPA2/WPA3-Personal, a phone hotspot) has no OneX element and
    # useOneX=false. It has no EAP method to judge, so it gets NO issues: it used to be reported as
    # "EAP method is Type 0 - EAP-TLS required" + "Credential source is Unknown" (nine hotspot profiles,
    # eighteen false findings on one real report). eapType stays 0 for it - the report's 802.1X check keys on
    # oneXEnabled:false + eapType:0.
    param([xml]$Xml, [string]$Name)
    $oneXNode = $null; $useOneX = $null
    try {
        $oneXNode = $Xml.SelectSingleNode("//*[local-name()='OneX']")
        $useOneX  = $Xml.SelectSingleNode("//*[local-name()='authEncryption']/*[local-name()='useOneX']")
    } catch {}
    # Either signal is enough: a missed 802.1X profile would hide real issues, which is the worse error.
    $is8021x = ($null -ne $oneXNode) -or ($null -ne $useOneX -and "$($useOneX.InnerText)".Trim() -eq "true")
    $ssids = @()
    try {
        foreach ($sn in $Xml.SelectNodes("//*[local-name()='SSIDConfig']/*[local-name()='SSID']/*[local-name()='name']")) {
            $v = "$($sn.InnerText)".Trim(); if ($v) { $ssids += $v }
        }
    } catch {}
    # connectionMode (v5.36): "auto" or "manual". Windows reconnects by itself after the agent restarts Wi-Fi
    # only to a profile set to connect automatically - a manual one leaves the capture with no login (lab, 16 Nov).
    $connMode = ""
    try {
        $cm = $Xml.SelectSingleNode("/*[local-name()='WLANProfile']/*[local-name()='connectionMode']")
        if ($cm) { $v = "$($cm.InnerText)".Trim().ToLowerInvariant(); if ($v -in @("auto", "manual")) { $connMode = $v } }
    } catch {}
    $eapType = 0; $credSrc = "Unknown"
    # EAP method Type and credential source live across nested XML namespaces
    # (OneX / EapHostConfig / EapCommon), so the dotted path is unreliable.
    # Search by local-name instead - the same approach as Get-TrustedRootHashes. The first EapMethod Type is the outer
    # method's: a TEAP profile nests its inner methods' EapMethod elements after it.
    try {
        $tn = $Xml.SelectNodes("//*[local-name()='EapMethod']/*[local-name()='Type']")
        if ($tn -and $tn.Count -gt 0) { $eapType = [int]($tn[0].InnerText.Trim()) }
    } catch {}
    try {
        if ($Xml.SelectNodes("//*[local-name()='CredentialsSource']/*[local-name()='CertificateStore']").Count -gt 0) { $credSrc = "CertificateStore" }
        elseif ($Xml.SelectNodes("//*[local-name()='CredentialsSource']/*[local-name()='SmartCard']").Count -gt 0) { $credSrc = "SmartCard" }
    } catch {}
    $eapName = Get-EapMethodName -Type $eapType
    if (-not $is8021x) { $eapName = "None (not an 802.1X profile)"; $credSrc = "n/a" }
    # Trusted-root hash(es) from server validation, each with the element it came from (see Get-TrustedRootHashes).
    $rootHashes = @(Get-TrustedRootHashes -Xml $Xml)
    # Client-cert selection filters (TLSExtensions > FilteringInfo):
    #   CAHashList Enabled="true"        = issuer filter (forces issuer)
    #   ClientAuthEKUList Enabled="true" = EKU filter
    $issuerFilter = $false; $ekuFilter = $false; $issuerHashes = @()
    try {
        foreach ($cn in $Xml.SelectNodes("//*[local-name()='CAHashList']")) {
            if ($cn.Attributes -and $cn.Attributes["Enabled"] -and $cn.Attributes["Enabled"].Value -eq "true") {
                $issuerFilter = $true
                foreach ($ih in $cn.SelectNodes("*[local-name()='IssuerHash']")) {
                    $hx = ($ih.InnerText -replace '[^0-9A-Fa-f]','')
                    if ($hx) { $issuerHashes += $hx.ToUpper() }
                }
            }
        }
        foreach ($cn in $Xml.SelectNodes("//*[local-name()='ClientAuthEKUList']")) {
            if ($cn.Attributes -and $cn.Attributes["Enabled"] -and $cn.Attributes["Enabled"].Value -eq "true") { $ekuFilter = $true }
        }
    } catch {}
    $serverNames = @()
    try {
        foreach ($sn in $Xml.SelectNodes("//*[local-name()='ServerNames']")) {
            $sn.InnerText.Trim().Split([char[]]@(' ',';',',')) |
                Where-Object { $_ } | ForEach-Object { $serverNames += $_ }
        }
    } catch {}
    $issues = @()
    if ($is8021x) {
        if ($eapType -ne 13)                 { $issues += "EAP method is $eapName - EAP-TLS required" }
        if ($credSrc -ne "CertificateStore") { $issues += "Credential source is $credSrc" }
    }
    # "NA" mirrors the client-certificate convention for an item that is not 802.1X-relevant.
    $status = if (-not $is8021x) { "NA" } elseif ($issues.Count -eq 0) { "OK" } else { "WARN" }
    $noPrompt = if ($is8021x) { Get-ServerPromptSetting -Xml $Xml } else { $null }
    return @{
        ssid             = $Name
        ssids            = @($ssids)
        connectionMode   = $connMode
        eapType          = $eapType
        eapTypeName      = $eapName
        credentialSource = $credSrc
        oneXEnabled      = [bool]$is8021x
        trustedRootCAHashes = @($rootHashes)
        certIssuerFilter = $issuerFilter
        certIssuerHashes = @($issuerHashes)
        certEkuFilter    = $ekuFilter
        serverNames      = @($serverNames)
        disableUserPromptForServerValidation = $noPrompt
        status           = $status
        issues           = $issues
    }
}

function Get-ManualWifiProfiles {
    # The readable 802.1X Wi-Fi profiles set to connect manually (v5.36). Pure, unit-tested. The list may arrive
    # nested (ConvertTo-Json's [[...]] shape), so it is flattened first.
    param($Profiles)
    $flat = New-Object System.Collections.ArrayList
    $walk = {
        param($x)
        if ($null -eq $x) { return }
        if ($x -is [System.Collections.IDictionary] -or $x -is [System.Management.Automation.PSCustomObject]) { [void]$flat.Add($x); return }
        if ($x -is [System.Collections.IEnumerable] -and $x -isnot [string]) { foreach ($y in $x) { & $walk $y } }
    }
    & $walk $Profiles
    $out = @()
    foreach ($p in $flat) {
        if ($p.exportFailed) { continue }
        if (-not $p.oneXEnabled) { continue }
        if ("$($p.connectionMode)" -eq "manual" -and "$($p.ssid)") { $out += "$($p.ssid)" }
    }
    return $out
}

function New-UnreadableWlanProfile {
    # A Wi-Fi profile netsh LISTS but whose settings could not be read. The typical case is a Group
    # Policy profile, which 'netsh wlan export profile' does not write out; it used to be dropped
    # silently, so the report analysed the other profiles as if one of them had authenticated (a real
    # customer's in-use profile was such a profile). It is recorded so the report can say plainly that
    # the profile in use could not be read. Deliberately NO eapType / oneXEnabled / filter fields: they
    # are unknown, and an absent field cannot be misread as "Off" or "Type 0".
    param([string]$Name, [bool]$GroupPolicy, [string]$Reason = "export")
    return @{
        ssid             = $Name
        exportFailed     = $true
        readError        = $Reason
        groupPolicy      = $GroupPolicy
        eapTypeName      = "Not read (the profile could not be exported)"
        credentialSource = "Not read"
        status           = "UNREADABLE"
        issues           = @()
    }
}

function Get-WirelessProfiles {
    $profiles = @()
    try {
        $raw = netsh wlan show profiles 2>$null | Out-String
        foreach ($entry in (Get-WlanProfileNames -Text $raw)) {
            $name = $entry.name
            try {
                # Export into a fresh isolated folder and read the single XML produced - do NOT assume
                # the file is named "Wi-Fi-<name>.xml" (that prefix is the interface name, which varies).
                $expDir = Join-Path $env:TEMP ("8021x-wprof-" + [System.Guid]::NewGuid().ToString("N"))
                New-Item -ItemType Directory -Path $expDir -Force | Out-Null
                # Never ask netsh for the key in clear (v5.29): that wrote a personal network's password in
                # plain text to the temp folder for the moment before deletion, and nothing here reads key material - the export
                # keeps the password in its protected form, which is all a profile parse needs.
                netsh wlan export profile name="$name" folder="$expDir" 2>$null | Out-Null
                $xmlFile = Get-ChildItem $expDir -Filter "*.xml" -ErrorAction SilentlyContinue | Select-Object -First 1
                $xmlText = $null
                if ($xmlFile) { try { $xmlText = Get-Content $xmlFile.FullName -Raw } catch {} }
                Remove-Item $expDir -Recurse -Force -ErrorAction SilentlyContinue
                # No XML: record the profile instead of skipping it (netsh exits 0 either way, so the
                # file is the only signal). Same for XML that does not parse.
                if (-not $xmlText) { $profiles += New-UnreadableWlanProfile -Name $name -GroupPolicy ([bool]$entry.groupPolicy); continue }
                $xml = $null
                try { $xml = [xml]$xmlText } catch {}
                if (-not $xml) { $profiles += New-UnreadableWlanProfile -Name $name -GroupPolicy ([bool]$entry.groupPolicy) -Reason "parse"; continue }
                $p = ConvertFrom-WlanProfileXml -Xml $xml -Name $name
                $p.groupPolicy = [bool]$entry.groupPolicy
                $profiles += $p
            } catch {}
        }
    } catch {}
    return ,$profiles
}

function Get-WiredProfiles {
    $profiles = @()
    try {
        $svc = Get-Service -Name "dot3svc" -ErrorAction SilentlyContinue
        if (-not $svc -or $svc.Status -ne "Running") {
            return ,@(@{ interfaceName = "N/A"; status = "SKIP"
                         issues = @("dot3svc not running - start it and re-run for wired profile data") })
        }
        # Locale-independent: enumerate wired interface names via Get-NetAdapter (the netsh
        # "Interface Name" label is translated on non-English Windows). Export by name below.
        $ifaces = @(Get-NetAdapter -ErrorAction SilentlyContinue |
            Where-Object { $_.PhysicalMediaType -match "802\.3" } |
            ForEach-Object { $_.Name })
        foreach ($iface in $ifaces) {
            try {
                $expDir = Join-Path $env:TEMP ("8021x-lprof-" + [System.Guid]::NewGuid().ToString("N"))
                New-Item -ItemType Directory -Path $expDir -Force | Out-Null
                netsh lan export profile interface="$iface" folder="$expDir" 2>$null | Out-Null
                $xmlFile = Get-ChildItem $expDir -Filter "*.xml" -ErrorAction SilentlyContinue | Select-Object -First 1
                if (-not $xmlFile) { Remove-Item $expDir -Recurse -Force -ErrorAction SilentlyContinue; continue }
                # Read, then delete the export before parsing: a profile that does not parse must not leave its XML
                # in the temp folder.
                $rawXml = Get-Content $xmlFile.FullName -Raw
                Remove-Item $expDir -Recurse -Force -ErrorAction SilentlyContinue
                $xml = [xml]$rawXml
                # Namespace-agnostic, like every other lookup in this function.
                $oneXEn  = $null
                try { $oxn = $xml.SelectSingleNode("//*[local-name()='OneXEnabled']"); if ($oxn) { $oneXEn = "$($oxn.InnerText)".Trim() } } catch {}
                $eapType = 0; $credSrc = "Unknown"
                # Namespace-agnostic extraction (dotted path fails across nested namespaces)
                try {
                    $tn = $xml.SelectNodes("//*[local-name()='EapMethod']/*[local-name()='Type']")
                    if ($tn -and $tn.Count -gt 0) { $eapType = [int]($tn[0].InnerText.Trim()) }
                } catch {}
                try {
                    if ($xml.SelectNodes("//*[local-name()='CredentialsSource']/*[local-name()='CertificateStore']").Count -gt 0) { $credSrc = "CertificateStore" }
                    elseif ($xml.SelectNodes("//*[local-name()='CredentialsSource']/*[local-name()='SmartCard']").Count -gt 0) { $credSrc = "SmartCard" }
                } catch {}
                $eapName = Get-EapMethodName -Type $eapType
                # Trusted-root hash(es), each with the element it came from - the same reader as for Wi-Fi
                $rootHashes = @(Get-TrustedRootHashes -Xml $xml)
                $issuerFilter = $false; $ekuFilter = $false; $issuerHashes = @()
                try {
                    foreach ($cn in $xml.SelectNodes("//*[local-name()='CAHashList']")) {
                        if ($cn.Attributes -and $cn.Attributes["Enabled"] -and $cn.Attributes["Enabled"].Value -eq "true") {
                            $issuerFilter = $true
                            foreach ($ih in $cn.SelectNodes("*[local-name()='IssuerHash']")) {
                                $hx = ($ih.InnerText -replace '[^0-9A-Fa-f]','')
                                if ($hx) { $issuerHashes += $hx.ToUpper() }
                            }
                        }
                    }
                    foreach ($cn in $xml.SelectNodes("//*[local-name()='ClientAuthEKUList']")) {
                        if ($cn.Attributes -and $cn.Attributes["Enabled"] -and $cn.Attributes["Enabled"].Value -eq "true") { $ekuFilter = $true }
                    }
                } catch {}
                $serverNames = @()
                try {
                    foreach ($sn in $xml.SelectNodes("//*[local-name()='ServerNames']")) {
                        $sn.InnerText.Trim().Split([char[]]@(' ',';',',')) |
                            Where-Object { $_ } | ForEach-Object { $serverNames += $_ }
                    }
                } catch {}
                $issues = @()
                # 802.1X off on this interface is the one real issue; its EAP settings are then moot, so
                # they are not reported as well (they read as "Type 0" / "Unknown" - false findings).
                if ($oneXEn -ne "true") { $issues += "802.1X not enabled on $iface" }
                else {
                    if ($eapType -ne 13)                 { $issues += "EAP method is $eapName - EAP-TLS required" }
                    if ($credSrc -ne "CertificateStore") { $issues += "Credential source is $credSrc" }
                }
                $noPrompt = if ($oneXEn -eq "true") { Get-ServerPromptSetting -Xml $xml } else { $null }
                $profiles += @{
                    interfaceName    = $iface
                    oneXEnabled      = ($oneXEn -eq "true")
                    eapType          = $eapType
                    eapTypeName      = $eapName
                    credentialSource = $credSrc
                    trustedRootCAHashes = @($rootHashes)
                    certIssuerFilter = $issuerFilter
                    certIssuerHashes = @($issuerHashes)
                    certEkuFilter    = $ekuFilter
                    serverNames      = @($serverNames)
                    disableUserPromptForServerValidation = $noPrompt
                    status           = if ($issues.Count -eq 0) { "OK" } else { "WARN" }
                    issues           = $issues
                }
            } catch {}
        }
    } catch {}
    return ,$profiles
}

function Get-NetworkAdapters {
    $adapters = @()
    try {
        foreach ($a in (Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Virtual -eq $false })) {
            $ips = @()
            try {
                $ips = @((Get-NetIPAddress -InterfaceIndex $a.InterfaceIndex -AddressFamily IPv4 `
                    -ErrorAction SilentlyContinue).IPAddress)
            } catch {}
            $adapters += @{
                name        = $a.Name
                description = $a.InterfaceDescription
                type        = if ($a.Name -match "Wi-Fi|Wireless|WLAN" -or
                                   $a.InterfaceDescription -match "Wi-Fi|Wireless|802\.11") {
                                  "Wireless" } else { "Wired" }
                status      = $a.Status.ToString()
                macAddress  = $a.MacAddress
                ipAddresses = $ips
            }
        }
    } catch {}
    return ,$adapters
}

function Get-WirelessConnection {
    # Current Wi-Fi SSID, used to mark the active profile and detect "already on the target".
    # PRIMARY: Get-NetConnectionProfile (NLA) returns the SSID as .Name and does NOT require
    # Location Services - critical, because `netsh wlan` is blocked (error 5 / "Access denied")
    # whenever Location is off, which is common on enterprise/Intune machines and VMs.
    # FALLBACK: netsh (parses the non-localized 'SSID' token; ^\s*SSID excludes 'BSSID'/'AP BSSID').
    $conn = @{ ssid = ""; state = "disconnected"; locationBlocked = $false }
    try {
        $wnic = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.PhysicalMediaType -match "802\.11" -and $_.Status -eq "Up" })
        if ($wnic.Count -gt 0) {
            $prof = Get-NetConnectionProfile -InterfaceIndex $wnic[0].InterfaceIndex -ErrorAction SilentlyContinue
            if ($prof -and $prof.Name) { $conn.ssid = "$($prof.Name)".Trim(); $conn.state = "connected" }
        }
    } catch {}
    if (-not $conn.ssid) {
        try {
            $raw = netsh wlan show interfaces 2>$null | Out-String
            if ($raw -match "denied|location|error 5") { $conn.locationBlocked = $true }
            $m = [regex]::Match($raw, "(?m)^\s*SSID\s*:\s*(.+?)\s*$")
            if ($m.Success -and $m.Groups[1].Value.Trim()) {
                $conn.ssid  = $m.Groups[1].Value.Trim()
                $conn.state = "connected"
            }
        } catch {}
    }
    return $conn
}

function Compare-SsidName {
    # Does the name NLA reports for the current network correspond to this profile's SSID?
    #
    # NLA (Get-NetConnectionProfile) is the only Location-independent way to read the current
    # network, but its .Name is a NETWORK PROFILE name, NOT the SSID - Windows appends " 2",
    # " 3" ... when it registers what it considers a distinct network with the same name (seen
    # in the field: SSID "Corp-WiFi" reported as "Corp-WiFi 2"). Comparing that raw against the
    # profile SSID made the agent conclude it was on the WRONG network and bounce the adapter.
    # So compare with the disambiguation suffix stripped, case-insensitively.
    param([string]$Reported, [string]$ProfileSsid)
    if (-not $Reported -or -not $ProfileSsid) { return $false }
    $r = $Reported.Trim(); $p = $ProfileSsid.Trim()
    if ($r -ieq $p) { return $true }
    $stripped = [regex]::Replace($r, '\s+\d+$', '')
    return ($stripped -ieq $p)
}

function Get-WifiPlanName {
    # The network name the Capture Plan prints (v5.45): NLA's name only when it is the SSID of a profile on
    # this device (Compare-SsidName strips NLA's " 2"), else "". While NLA is still identifying a network its name is a
    # placeholder - "Identifying...", translated on other languages - which the plan printed as if it were the network
    # (seen in a test run). The SSIDs the profile records come first; its name only when it records none - a profile
    # name need not be its SSID (Intune's connection name). Pure, unit-tested; the profile list
    # may arrive nested ([[...]]).
    param([string]$Reported, $Profiles)
    if (-not $Reported) { return "" }
    foreach ($p in @(@($Profiles) | ForEach-Object { $_ })) {
        if (-not $p) { continue }
        $rec = @(@($p.ssids) | Where-Object { $_ })
        $names = if ($rec.Count) { $rec } else { @($p.ssid) }
        foreach ($s in $names) {
            if ($s -and (Compare-SsidName -Reported $Reported -ProfileSsid "$s")) { return "$s" }
        }
    }
    return ""
}

function Test-PlanWiredEapTls {
    # Whether the Capture Plan may say this run captures a wired EAP-TLS login: a wired profile set to EAP-TLS with
    # 802.1X switched on. An interface with 802.1X off runs no 802.1X login, whatever EAP settings its profile keeps.
    # Pure, unit-tested; the profile list may arrive nested ([[...]]).
    param($Profiles)
    foreach ($p in @(@($Profiles) | ForEach-Object { $_ })) {
        if ($p -and $p.eapType -eq 13 -and $p.oneXEnabled -eq $true) { return $true }
    }
    return $false
}

function Get-TriggerTargets {
    # The Wi-Fi profiles the re-authentication trigger works on (v5.48): the readable EAP-TLS profiles, one
    # by one. The pre-flight list arrives nested ([[...]]), and before v5.48 the trigger's EAP-TLS filter saw
    # the whole inner list as ONE item: whenever any profile was EAP-TLS, every profile passed - phone hotspots and home
    # networks became targets. Returns @{ Profiles = the profile names (what netsh wlan connect name= takes); Ssids =
    # the networks to recognise in NLA's name - each profile's recorded SSIDs, else its name (a profile name need not
    # be its SSID); Unreadable = the names of the profiles whose export failed: their type
    # is unknown, and one may be the profile in use, so the trigger treats their networks as possible
    # targets, never as "another network" }. Pure, unit-tested.
    param($Profiles)
    $names = @(); $ssids = @(); $unread = @()
    foreach ($p in @(@($Profiles) | ForEach-Object { $_ })) {
        if ($p -and $p.exportFailed) {
            if ("$($p.ssid)" -and $unread -notcontains "$($p.ssid)") { $unread += "$($p.ssid)" }
            continue
        }
        if (-not $p -or -not ($p.eapType -eq 13) -or -not "$($p.ssid)") { continue }
        if ($names -notcontains "$($p.ssid)") { $names += "$($p.ssid)" }
        $rec = @(@($p.ssids) | Where-Object { $_ })
        foreach ($s in $(if ($rec.Count) { $rec } else { @($p.ssid) })) {
            if ($ssids -notcontains "$s") { $ssids += "$s" }
        }
    }
    return @{ Profiles = $names; Ssids = $ssids; Unreadable = $unread }
}

function ConvertFrom-ReasonCodeText {
    # A reason code from an event's EventData, as a number: WLAN-AutoConfig writes it in decimal, Wired-AutoConfig
    # in hex. Anything else - empty, or the localized text Wired 15506 puts there - is $null. Pure.
    param([string]$Text)
    $t = "$Text".Trim()
    if ($t -match '^0x[0-9A-Fa-f]{1,8}$') { return [Convert]::ToInt64($t, 16) }
    if ($t -match '^\d{1,10}$') { return [int64]$t }
    return $null
}

function Get-WatchEvents {
    # Watch mode (v5.12): the supplicant's own login lifecycle since $Since, from the two AutoConfig logs -
    # never from the live capture, whose reading stops pktmon early. Each event becomes
    # {Log, RecordId, Id, Time, Iface, Reason}; Iface is the interface GUID VALUE from the message (its label is
    # translated). v5.13: Wi-Fi connected (8001) and failed to connect (8002) too, for the outage rule; Reason is
    # the failure's numeric reason code from its EventData (else $null). Right after a service restart these
    # channels can throw a transient error, so each read is tried twice; "no events found" is an empty
    # result, and so is a log this Windows does not have. Never throws.
    # v5.48: RasTls 101/107, EapHost 2086/2088 and WLAN 12014 too, for Find-WatchHit's prompt rule. RasTls and
    # EapHost name no adapter: their Iface is "*". Returns @{ Events; Failed } - Failed = the logs that could not be
    # read (both tries threw), so the watch reads them again from the same moment instead of losing their events: a
    # missed EapHost 2086 would let a stall pass as a prompt wait. Missing = RasTls or
    # EapHost when that log is disabled or absent: it answers "no events", which cannot be told from a quiet log, so the
    # watch then drops the prompt rule. Read = the logs that were read (v5.50: the watch
    # closes a span of missing events once a log is read again).
    param([datetime]$Since)
    $out = New-Object System.Collections.Generic.List[object]
    $failed = @(); $missing = @(); $readOk = @()
    $queries = @(
        @{ Short = "WLAN";    LogName = "Microsoft-Windows-WLAN-AutoConfig/Operational";    Id = @(12011, 12012, 12013, 12014, 8000, 8001, 8002, 8003, 11000, 11001, 11004, 11010) },
        @{ Short = "Wired";   LogName = "Microsoft-Windows-Wired-AutoConfig/Operational";   Id = @(15503, 15505, 15514) },
        @{ Short = "RasTls";  LogName = "Microsoft-Windows-EapMethods-RasTls/Operational";  Id = @(101, 107) },
        @{ Short = "EapHost"; LogName = "Microsoft-Windows-EapHost/Operational";            Id = @(2086, 2088) })
    foreach ($q in $queries) {
        if ($q.Short -eq "RasTls" -or $q.Short -eq "EapHost") {
            try {
                if (-not (Get-WinEvent -ListLog $q.LogName -ErrorAction Stop).IsEnabled) { $missing += $q.Short }
            } catch {
                # Only "no such log" is missing; any other ListLog error proves nothing - the read below decides
                # (counted as a failed read, a ListLog that kept failing held every hit back).
                if ("$($_.FullyQualifiedErrorId)" -like "NoMatchingLogsFound*") { $missing += $q.Short }
            }
        }
        $read = $false
        for ($try = 0; $try -lt 2; $try++) {
            try {
                $evs = @(Get-WinEvent -FilterHashtable @{ LogName = $q.LogName; Id = $q.Id; StartTime = $Since } -ErrorAction Stop)
                $read = $true
                foreach ($e in $evs) {
                    $iface = "*"
                    if ($q.Short -eq "WLAN" -or $q.Short -eq "Wired") {
                        $g = [regex]::Match([string]$e.Message, '\{[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\}')
                        if ($g.Success) { $iface = $g.Value.ToLower() }
                    }
                    $reason = $null
                    if ([int]$e.Id -eq 8002) {
                        try { $reason = ConvertFrom-ReasonCodeText -Text ((Get-EventDataMap -Xml $e.ToXml())['ReasonCode']) } catch {}
                    }
                    $out.Add([pscustomobject]@{ Log = $q.Short; RecordId = $e.RecordId; Id = [int]$e.Id; Time = $e.TimeCreated; Iface = $iface; Reason = $reason })
                }
                break
            } catch {
                $fq = "$($_.FullyQualifiedErrorId)"
                if ($fq -like "NoMatchingEventsFound*" -or $fq -like "NoMatchingLogsFound*") { $read = $true; break }
                Start-Sleep -Milliseconds 500
            }
        }
        if ($read) { $readOk += $q.Short } else { $failed += $q.Short }
    }
    # A plain array: @() around a generic List read out of a hashtable throws "Argument types do not match" in both
    # editions.
    return @{ Events = [object[]]$out.ToArray(); Failed = $failed; Missing = $missing; Read = $readOk }
}

function Find-WatchHit {
    # Watch mode (v5.12): the first login that was slow, by the REPORT's own rule:
    # per interface, a start (Wi-Fi 12011, wired 15503) paired with its success (12012 / 15505)
    # or failure (12013 / 15514), taking SlowSeconds or more; any other Wi-Fi association or connection event
    # in between ends an open attempt (a new association began); a pair over HungSeconds is a collection gap
    # (as in the report), but an attempt still OPEN that long is a hung login and counts. Only logins that
    # started at or after -After count - the agent's own trigger reconnects before the watch begins.
    # v5.13 - a Wi-Fi OUTAGE: per interface, failed connection attempts (8002) with no connection (8001) since the
    # first of them; two or more failures and OutageSeconds or more since the first = a "no-connect" hit, timed
    # from the first failure (one that a connection already ended counts too). A cancelled attempt (reason
    # 0x38001: the user or Windows cancelled it) is not a failure. Real case: a test device could not reconnect for 28
    # minutes while the 802.1X rule saw nothing to time.
    # v5.48 - a slow login that WAITED FOR WINDOWS' SERVER-CERTIFICATE PROMPT is no hit, by the report's rule:
    # a success with a RasTls 107 of its own (inside it, and inside no other login at that
    # moment - RasTls names no adapter), no failure in it (RasTls 101 / EapHost 2086), no retry after the 107 (12014 on
    # its adapter, or a new EAP session - EapHost 2088), and at least half its time after the 107. It is still a login
    # (Logins, Slowest) and is counted in Prompted. Stricter than the report, so that the watch stops rather than miss a
    # stall: every RasTls 101 / EapHost 2086 counts (the report skips another EAP method's), and every login overlaps a
    # 107 - one still running, one cut off by a new association or a new start, and one over HungSeconds too
    # (another adapter's abandoned login may own the 107). A failed login, and one still running after
    # HungSeconds, stay hits. A result with no start among the events counts as running for at most HungSeconds before
    # it, and not before its adapter's previous event (its start came before the first read, or is no event read here: a
    # wired re-authentication starts with 15504). -NoPromptRule (the watch could not read RasTls or EapHost at all):
    # every slow login is a hit, as before v5.48. -LostSpans (v5.50): the spans of
    # time whose events of a log the watch does not have, {Log, From, Until} - Until $null while still missing. What those
    # events were is unknown, so a login overlapping one of its own log's spans is not timed (its result, or a new start, may
    # be among them) and is no hung login, failed attempts overlapping a Wi-Fi log span are no outage, and a slow success
    # overlapping any span is judged without the prompt rule - a hit marked PromptUnknown (the watch stops rather than miss a
    # stall, and says why).
    # Events: {Id, Time, Iface[, Reason]} objects; those of the prompt rule carry Log too (RasTls 101/107, EapHost
    # 2086/2088, WLAN 12014). Returns {Hit, Logins, Slowest, Failing, Prompted}; Hit = {Kind slow|hung|no-connect, Start,
    # End, Seconds, Ok, Medium, Iface, Failures, PromptUnknown} or $null; Failing = the outage still going on at -Now, {Count, Since,
    # Iface}, or $null (for the status line).
    param([object[]]$Events, [datetime]$Now, [datetime]$After, [double]$SlowSeconds = 8, [double]$HungSeconds = 60, [double]$OutageSeconds = 60, [switch]$NoPromptRule,
          [object[]]$LostSpans = @())
    $specs = @(
        @{ Start = 12011; Ok = 12012; Fail = 12013; Breaks = @(8000, 8003, 11000, 11001, 11004, 11010); Medium = "Wi-Fi"; Log = "WLAN" },
        @{ Start = 15503; Ok = 15505; Fail = 15514; Breaks = @(); Medium = "wired"; Log = "Wired" })
    # Whether a span of one of $Logs overlaps $From..$To.
    $lost = @($LostSpans | Where-Object { $_ })
    $lostIn = {
        param([string[]]$Logs, [datetime]$From, [datetime]$To)
        @($lost | Where-Object { $Logs -contains "$($_.Log)" -and $_.From -lt $To -and ($null -eq $_.Until -or $_.Until -gt $From) }).Count -gt 0
    }
    # Where the events of one of $Logs stop being known within $From..$To: the start of the first span overlapping it (at the
    # earliest $From), or $null - the stretch before it is known, so a hung login or an outage is judged on it.
    $lostFrom = {
        param([string[]]$Logs, [datetime]$From, [datetime]$To)
        $c = @($lost | Where-Object { $Logs -contains "$($_.Log)" -and $_.From -lt $To -and ($null -eq $_.Until -or $_.Until -gt $From) } |
            ForEach-Object { if ($_.From -gt $From) { [datetime]$_.From } else { $From } } | Sort-Object | Select-Object -First 1)
        if ($c.Count) { $c[0] } else { $null }
    }
    $logins = 0; $slowest = $null; $hits = @(); $prompted = 0
    $atts   = New-Object System.Collections.Generic.List[object]   # every login, also before the watch: the prompt rule's overlap check
    $slowOk = New-Object System.Collections.Generic.List[object]   # slow successes: a hit unless they waited for the prompt
    foreach ($sp in $specs) {
        $ids = @($sp.Start, $sp.Ok, $sp.Fail) + $sp.Breaks
        $mine = @($Events | Where-Object { $_ -and ($ids -contains [int]$_.Id) } | Sort-Object Time)
        foreach ($grp in @($mine | Group-Object -Property Iface)) {
            $open = $null; $prev = $null
            foreach ($e in $grp.Group) {
                $pe = $prev; $prev = $e
                $id = [int]$e.Id
                if ($id -eq $sp.Start) {
                    if ($open) { $atts.Add([pscustomobject]@{ Start = $open.Time; End = $e.Time; Iface = $grp.Name }) }   # replaced by a new start
                    $open = $e; continue
                }
                if ($id -eq $sp.Ok -or $id -eq $sp.Fail) {
                    # A result with no start in the events: running at most HungSeconds before it, and not before this
                    # adapter's previous event (an unbounded start made every wired
                    # re-authentication, which starts with 15504, overlap every earlier 107).
                    if (-not $open) {
                        $from = $e.Time.AddSeconds(-$HungSeconds)
                        if ($pe -and $pe.Time -gt $from) { $from = $pe.Time }
                        $atts.Add([pscustomobject]@{ Start = $from; End = $e.Time; Iface = $grp.Name })
                    }
                    if ($open) {
                        $s = ($e.Time - $open.Time).TotalSeconds
                        $att = [pscustomobject]@{ Start = $open.Time; End = $e.Time; Iface = $grp.Name }
                        $atts.Add($att)   # every pair, also one over HungSeconds (a collection gap): it may own a 107
                        if ($s -ge 0 -and $s -le $HungSeconds -and -not (& $lostIn @($sp.Log) $open.Time $e.Time)) {
                            if ($open.Time -ge $After) {
                                $logins++
                                if ($null -eq $slowest -or $s -gt $slowest) { $slowest = $s }
                                if ($s -ge $SlowSeconds) {
                                    $h = [pscustomobject]@{ Kind = "slow"; Start = $open.Time; End = $e.Time; Seconds = [math]::Round($s, 1)
                                                            Ok = ($id -eq $sp.Ok); Medium = $sp.Medium; Iface = $grp.Name; Failures = $null; PromptUnknown = $false }
                                    if ($h.Ok) { $slowOk.Add([pscustomobject]@{ Hit = $h; Att = $att }) } else { $hits += $h }
                                }
                            }
                        }
                    }
                    $open = $null
                    continue
                }
                if ($open) { $atts.Add([pscustomobject]@{ Start = $open.Time; End = $e.Time; Iface = $grp.Name }) }   # cut off by a new association
                $open = $null
            }
            if ($open) {
                $atts.Add([pscustomobject]@{ Start = $open.Time; End = $null; Iface = $grp.Name })
                $cut = & $lostFrom @($sp.Log) $open.Time $Now
                $known = if ($null -ne $cut) { $cut } else { $Now }
                if ($open.Time -ge $After -and ($known - $open.Time).TotalSeconds -ge $HungSeconds) {
                    $hits += [pscustomobject]@{ Kind = "hung"; Start = $open.Time; End = $null; Seconds = [math]::Round(($known - $open.Time).TotalSeconds, 1)
                                                Ok = $false; Medium = $sp.Medium; Iface = $grp.Name; Failures = $null; PromptUnknown = $false }
                }
            }
        }
    }
    # The prompt rule (v5.48).
    $c107  = @($Events | Where-Object { $_ -and $_.Log -eq "RasTls" -and [int]$_.Id -eq 107 } | Sort-Object Time)
    $fails = @($Events | Where-Object { $_ -and (($_.Log -eq "RasTls" -and [int]$_.Id -eq 101) -or ($_.Log -eq "EapHost" -and [int]$_.Id -eq 2086)) })
    $again = @($Events | Where-Object { $_ -and (($_.Log -eq "WLAN" -and [int]$_.Id -eq 12014) -or ($_.Log -eq "EapHost" -and [int]$_.Id -eq 2088)) })
    foreach ($so in $slowOk) {
        $a = $so.Att; $waited = $false
        $q = @($c107 | Where-Object { $_.Time -gt $a.Start -and $_.Time -le $a.End } | Select-Object -First 1)
        # Unknown when RasTls's events of the login are missing (its 107 may be among them), or when it has a 107 and the events
        # that would rule a wait out are missing - EapHost's failure or new session, the Wi-Fi or wired log's other logins and
        # restarts. A login with RasTls read and no 107 waited for no prompt.
        $ruleOff = $NoPromptRule -or (& $lostIn @("RasTls") $a.Start $a.End) -or ($q.Count -gt 0 -and (& $lostIn @("EapHost", "WLAN", "Wired") $a.Start $a.End))
        if ($q.Count -and -not $ruleOff) {
            $at = $q[0].Time
            $shared  = @($atts | Where-Object { -not [object]::ReferenceEquals($_, $a) -and $_.Start -lt $at -and ($null -eq $_.End -or $at -le $_.End) }).Count -gt 0
            $failed  = @($fails | Where-Object { $_.Time -gt $a.Start -and $_.Time -le $a.End }).Count -gt 0
            $retried = @($again | Where-Object { $_.Time -gt $at -and $_.Time -lt $a.End -and ($_.Log -eq "EapHost" -or $_.Iface -eq $a.Iface) }).Count -gt 0
            $waited  = -not $shared -and -not $failed -and -not $retried -and ($a.End - $at).TotalSeconds -ge 0.5 * ($a.End - $a.Start).TotalSeconds
        }
        if ($waited) { $prompted++ } else { if ($ruleOff) { $so.Hit.PromptUnknown = $true }; $hits += $so.Hit }
    }
    # Wi-Fi outages.
    $failing = $null
    $conn = @($Events | Where-Object { $_ -and (@(8001, 8002) -contains [int]$_.Id) } | Sort-Object Time)
    foreach ($grp in @($conn | Group-Object -Property Iface)) {
        $first = $null; $n = 0
        foreach ($e in $grp.Group) {
            if ([int]$e.Id -eq 8001) {
                if ($first -and $n -ge 2) {
                    # Judged up to the connection - or, when Wi-Fi log events are missing in between, up to where they begin
                    # (a connection may be among them; the outage is then still going on at that point).
                    $cut = & $lostFrom @("WLAN") $first.Time $e.Time
                    $known = if ($null -ne $cut) { $cut } else { $e.Time }
                    if (($known - $first.Time).TotalSeconds -ge $OutageSeconds) {
                        $hits += [pscustomobject]@{ Kind = "no-connect"; Start = $first.Time; End = $(if ($null -ne $cut) { $null } else { $e.Time }); Seconds = [math]::Round(($known - $first.Time).TotalSeconds, 1)
                                                    Ok = ($null -eq $cut); Medium = "Wi-Fi"; Iface = $grp.Name; Failures = $n; PromptUnknown = $false }
                    }
                }
                $first = $null; $n = 0
                continue
            }
            if ($e.Time -lt $After) { continue }
            if ($null -ne $e.Reason -and [int64]$e.Reason -eq 0x38001) { continue }
            # Wi-Fi log events missing since the outage's first failure may hold a connection: the outage is judged on the
            # stretch before them, and one starts again here - so an outage before a lost span and one after it are both caught.
            if ($first) {
                $cut = & $lostFrom @("WLAN") $first.Time $e.Time
                if ($null -ne $cut) {
                    if ($n -ge 2 -and ($cut - $first.Time).TotalSeconds -ge $OutageSeconds) {
                        $hits += [pscustomobject]@{ Kind = "no-connect"; Start = $first.Time; End = $null; Seconds = [math]::Round(($cut - $first.Time).TotalSeconds, 1)
                                                    Ok = $false; Medium = "Wi-Fi"; Iface = $grp.Name; Failures = $n; PromptUnknown = $false }
                    }
                    $first = $null; $n = 0
                }
            }
            if (-not $first) { $first = $e }
            $n++
        }
        if ($first) {
            $cut = & $lostFrom @("WLAN") $first.Time $Now
            $known = if ($null -ne $cut) { $cut } else { $Now }
            $span = ($known - $first.Time).TotalSeconds
            # The status line's "Wi-Fi not connecting" only while nothing is missing: a connection may be among the lost events.
            if ($null -eq $cut -and ($null -eq $failing -or $first.Time -lt $failing.Since)) { $failing = [pscustomobject]@{ Count = $n; Since = $first.Time; Iface = $grp.Name } }
            if ($n -ge 2 -and $span -ge $OutageSeconds) {
                $hits += [pscustomobject]@{ Kind = "no-connect"; Start = $first.Time; End = $null; Seconds = [math]::Round($span, 1)
                                            Ok = $false; Medium = "Wi-Fi"; Iface = $grp.Name; Failures = $n; PromptUnknown = $false }
            }
        }
    }
    $first = @($hits | Sort-Object Start | Select-Object -First 1)
    return [pscustomobject]@{ Hit = $(if ($first.Count) { $first[0] } else { $null }); Logins = $logins; Slowest = $slowest; Failing = $failing; Prompted = $prompted }
}

# Console input mode (v5.13). In a classic console window with QuickEdit on, a click starts a text selection, and
# the window then pauses the program at its next screen write until the selection ends - one click held a watch 15
# minutes past its limit. The agent turns QuickEdit off while it captures and puts the
# window's own setting back afterwards. Windows Terminal does not pause on a selection; there the call is harmless.
$script:ConsoleModeSource = @'
using System;
using System.Runtime.InteropServices;
public static class IIConsoleModeV1 {
    [DllImport("kernel32.dll", SetLastError = true)] public static extern IntPtr GetStdHandle(int nStdHandle);
    [DllImport("kernel32.dll", SetLastError = true)] public static extern bool GetConsoleMode(IntPtr hConsoleHandle, out uint lpMode);
    [DllImport("kernel32.dll", SetLastError = true)] public static extern bool SetConsoleMode(IntPtr hConsoleHandle, uint dwMode);
}
'@
$script:QuickEditRestore = $null

function Get-QuickEditOffMode {
    # The console input mode with QuickEdit (0x40) cleared, or $null when it is already off. ENABLE_EXTENDED_FLAGS
    # (0x80) must be set or the QuickEdit bit is not applied at all. Pure.
    param([uint32]$Mode)
    $m = [int64]$Mode
    if (($m -band 0x40) -eq 0) { return $null }
    return [uint32](($m - 0x40) -bor 0x80)
}

function Disable-ConsoleQuickEdit {
    # Turns QuickEdit off for this console window and remembers the mode to put back. Does nothing without a
    # console (a scheduled task, redirected input) or when it is already off. Never throws.
    if ($null -ne $script:QuickEditRestore) { return }
    try {
        if (-not ('IIConsoleModeV1' -as [type])) { Add-Type -TypeDefinition $script:ConsoleModeSource -ErrorAction Stop }
        $h = [IIConsoleModeV1]::GetStdHandle(-10)
        $mode = [uint32]0
        if (-not [IIConsoleModeV1]::GetConsoleMode($h, [ref]$mode)) { return }
        $off = Get-QuickEditOffMode -Mode $mode
        if ($null -eq $off) { return }
        if ([IIConsoleModeV1]::SetConsoleMode($h, $off)) { $script:QuickEditRestore = $mode }
    } catch {}
}

function Restore-ConsoleQuickEdit {
    # Puts the window's own QuickEdit setting back (with 0x80, so the saved QuickEdit bit is applied). Never throws.
    if ($null -eq $script:QuickEditRestore) { return }
    try {
        $h = [IIConsoleModeV1]::GetStdHandle(-10)
        [void][IIConsoleModeV1]::SetConsoleMode($h, [uint32]([int64]$script:QuickEditRestore -bor 0x80))
    } catch {}
    $script:QuickEditRestore = $null
}

# Keeping the device awake while it watches (v5.41). A watch can run for hours, and Windows' idle
# sleep would stop it in the middle - and a time limit that passes while the device sleeps ends the watch the moment
# it wakes. So for the watch only, the agent asks Windows not to SLEEP: SetThreadExecutionState with ES_CONTINUOUS |
# ES_SYSTEM_REQUIRED. No power setting is changed, the request is released when the capture ends (and ends with the
# process), and the display is NOT kept on: the screen turns off as usual, and the screen saver and the inactivity lock
# still apply (the call does not stop a screen saver - Microsoft Learn). A device whose only lock comes with sleep would
# stay unlocked, so the watch tells the user to lock it if they leave. Microsoft Learn (PowerSetRequest) also says:
# a user can still put the device to sleep (lid, power button), and on a Modern Standby laptop on battery the request
# ends 5 minutes after its sleep timeout - hence "keep a laptop plugged in". A new class name, so a session that already
# compiled IIConsoleModeV1 from an older agent never misses the call.
$script:KeepAwakeSource = @'
using System;
using System.Runtime.InteropServices;
public static class IIKeepAwakeV1 {
    [DllImport("kernel32.dll")] public static extern uint SetThreadExecutionState(uint esFlags);
}
'@
$script:KeptAwake = $false
$script:EsSystemAwake = [uint32]2147483649   # ES_CONTINUOUS (0x80000000) | ES_SYSTEM_REQUIRED (0x1)
$script:EsReleased    = [uint32]2147483648   # ES_CONTINUOUS alone: the request ends

function Enable-WatchKeepAwake {
    # Asks Windows not to put the device to sleep. Returns $true when the request was accepted. Never throws.
    if ($script:KeptAwake) { return $true }
    try {
        if (-not ('IIKeepAwakeV1' -as [type])) { Add-Type -TypeDefinition $script:KeepAwakeSource -ErrorAction Stop }
        if ([IIKeepAwakeV1]::SetThreadExecutionState($script:EsSystemAwake) -ne 0) { $script:KeptAwake = $true }
    } catch {}
    return $script:KeptAwake
}

function Disable-WatchKeepAwake {
    # Ends the request. Does nothing when none was made. Never throws.
    if (-not $script:KeptAwake) { return }
    try { [void][IIKeepAwakeV1]::SetThreadExecutionState($script:EsReleased) } catch {}
    $script:KeptAwake = $false
}

function Get-WatchCapi2Start {
    # Watch mode (v5.12): where the report's CAPI2 window starts once a slow login is caught - a minute before
    # it, so its retry and the attempt before it are in, but never earlier than the window already was.
    param([datetime]$HitStart, $Current)
    $from = $HitStart.AddSeconds(-60)
    if ($Current -is [datetime] -and $Current -gt $from) { return $Current }
    return $from
}

function Measure-WlanAttempt {
    # A Wi-Fi connection attempt read from WLAN AutoConfig event ids (v5.42): started = a connection (8000) or an 802.1X
    # login (12011) began; succeeded = 802.1X succeeded (12012) or Windows connected (8001) - the authoritative,
    # Location-independent "we already have our handshake"; ended = an attempt that began here also finished, with a
    # success or with a failure (8002 failed to connect, 12013 802.1X failed). A failure before the first start belongs to
    # an attempt from before and does not count. Event ids read the same in any Windows language. Pure.
    # v5.48: with -Ssids / -Profiles (the targets: the
    # readable EAP-TLS profiles, and the profiles that could not be read - their type is unknown and one may be the
    # profile in use, so they count as targets, as every profile did before v5.48) only the targets' events count - a
    # phone hotspot's or a home network's 8001 is not "we already have our handshake". An event is a target's when its
    # SSID (EventData; {Ssid, Profile} on the event) is one of -Ssids or its profile name one of -Profiles; one that
    # names neither is left out. An event that names its profile counts by that name only (v5.50). 12011-12013 carry the SSID only, and a profile name need not be its SSID: a target's
    # SSID is learnt from its own 8000-8002, which carry both.
    # Attempts are followed per adapter (Iface: EventData's InterfaceGuid / DeviceGuid, one value for one adapter; "*"
    # when unknown): a target attempt is OPEN from its start until its own result, or until that adapter starts or
    # completes a connection to another network (Windows gave the attempt up). open = some adapter's target attempt is
    # open; ended = one started and none is open (a retry still running keeps it open); eap = 802.1X began on a target
    # (12011) - its frames are in the capture, unlike a connection that failed before 802.1X (8000 -> 8002); other = the
    # latest connection (8001) to another network (its SSID, else its profile name), reported only while no target
    # attempt is open - on a device with two Wi-Fi adapters the other one's hotspot must not end a wait while the target
    # login is still running. ok8021x = a target's 802.1X login succeeded (12012); okNet = the network of the latest
    # target success (an 8001 alone is a connection, not necessarily 802.1X).
    # v5.50: field by field - an event's SSID against -Ssids (the targets' SSIDs; a
    # profile that could not be read is known by its name only, so the trigger passes that name in both lists) and its
    # profile name against -Profiles. One list for both let another network count as a target when its SSID equalled a
    # target's profile name (a guest SSID "Contoso" beside an EAP-TLS profile named "Contoso" for SSID "Contoso-Secure").
    # learnt = the SSIDs learnt from a target's 8000-8002 that -Ssids does not hold. What the target events showed, kept apart
    # (one list let an SSID count as a profile name): seenProfiles = the -Profiles entries they
    # named as their profile; seenSsids = the -Ssids entries of those that name no profile (12011-12013) - an event that names
    # its profile is identified by it. The trigger asks whether a profile that could not be read showed up. others = every
    # network another profile connected to (8001), also while a target attempt is open (with two
    # adapters the latest one alone left the first adapter's network looking like an unreadable profile's).
    # For the line after the first wait (v5.58): logins / connections = how many target 802.1X logins (12011) and
    # connections (8000) began; openLogin = a target attempt is open AND its 802.1X login has begun (an attempt open by its
    # 8000 alone is still associating); unnamed = events that name no network at all (their EventData was not read) - they
    # may have been a target's, so the line cannot say what happened.
    param($Events, [string[]]$Ssids, [string[]]$Profiles)
    $ev = @($Events | Where-Object { $_ } | Sort-Object { $_.Time })
    $ts = @($Ssids | Where-Object { $_ }); $tp = @($Profiles | Where-Object { $_ })
    $targeted = ($ts.Count -gt 0 -or $tp.Count -gt 0)
    $seenSsids = @(); $seenProfiles = @(); $learnt = @(); $others = @()
    $started = $false; $succeeded = $false; $eap = $false; $other = $null; $ok8021x = $false; $okNet = ""
    $logins = 0; $connections = 0; $unnamed = 0
    $open = @{}; $loginBegun = @{}
    foreach ($e in $ev) {
        $id = [int]$e.Id
        $k = if ($e.PSObject.Properties['Iface'] -and "$($e.Iface)") { "$($e.Iface)".ToLower() } else { "*" }
        $ssid = "$($e.Ssid)"; $prof = "$($e.Profile)"
        $net = $ssid
        if ($targeted) {
            # An event that names its profile is that profile's:
            # its SSID decides only for events that name none (12011-12013) - an unreadable profile's name, standing in for
            # its SSID, made another profile's connection a target's success. Without -Profiles the SSID decides, as before.
            $bySsid = [bool]($ssid -and (-not $prof -or $tp.Count -eq 0) -and ($ts -contains $ssid -or $learnt -contains $ssid))
            $byProf = [bool]($prof -and $tp -contains $prof)
            if (-not $bySsid -and -not $byProf) {
                if (($ssid -or $prof) -and ($id -eq 8000 -or $id -eq 8001)) {
                    $open[$k] = $false
                    if ($id -eq 8001) { $other = if ($ssid) { $ssid } else { $prof }; if ($others -notcontains $other) { $others += $other } }
                }
                if (-not $ssid -and -not $prof) { $unnamed++ }
                continue
            }
            if (-not $prof -and $ssid -and $ts -contains $ssid -and $seenSsids -notcontains $ssid) { $seenSsids += $ssid }
            if ($byProf -and $seenProfiles -notcontains $prof) { $seenProfiles += $prof }
            if ($ssid -and $ts -notcontains $ssid -and $learnt -notcontains $ssid) { $learnt += $ssid }
            if (-not $net) { $net = $prof }
        }
        if ($id -eq 8000 -or $id -eq 12011) {
            $started = $true; $open[$k] = $true
            if ($id -eq 12011) { $eap = $true; $logins++; $loginBegun[$k] = $true } else { $connections++; $loginBegun[$k] = $false }
            continue
        }
        if ($id -eq 12012 -or $id -eq 8001) { $succeeded = $true; $open[$k] = $false; $okNet = $net; if ($id -eq 12012) { $ok8021x = $true }; continue }
        if ($id -eq 8002 -or $id -eq 12013) { $open[$k] = $false }
    }
    $isOpen = @($open.Values | Where-Object { $_ }).Count -gt 0
    $openLogin = @($open.Keys | Where-Object { $open[$_] -and $loginBegun[$_] }).Count -gt 0
    if ($isOpen) { $other = $null }
    return @{ started = $started; succeeded = $succeeded; ended = ($started -and -not $isOpen); open = $isOpen; eap = $eap; other = $other
              ok8021x = $ok8021x; okNet = $okNet; seenSsids = $seenSsids; seenProfiles = $seenProfiles; learnt = $learnt; others = $others
              logins = $logins; connections = $connections; openLogin = $openLogin; unnamed = $unnamed }
}

function Get-WlanAttemptSince {
    # What WLAN AutoConfig logged since $Since, as Measure-WlanAttempt reads it (v5.42). An empty answer is an answer:
    # retried only when the query THROWS - right after a wlansvc restart the channel (owned by wlansvc) can throw for a
    # moment. Its predecessor also retried "no events" 3 times, 0.8 s apart, which made every step of the trigger's
    # waits cost ~4 s: in a test run a failing login spent ~4 minutes in waits meant to last 60 s. $null when
    # the log could not be read. v5.48: with -Ssids / -Profiles, each event's SSID, profile name and adapter
    # (InterfaceGuid for 8000-8002, DeviceGuid for 12011-12013 - the same value for one adapter) come from its EventData
    # (their names, like the values, are the same in any language), and only the target networks count
    # (Measure-WlanAttempt). A disabled log answers "no events", which cannot be told from a quiet one: $null then, so
    # the waits fall back to NLA's name - only IsEnabled = false counts, a ListLog
    # that fails proves nothing.
    param([datetime]$Since, [string[]]$Ssids, [string[]]$Profiles)
    try { if (-not (Get-WinEvent -ListLog 'Microsoft-Windows-WLAN-AutoConfig/Operational' -ErrorAction Stop).IsEnabled) { return $null } } catch {}
    for ($i = 0; $i -lt 3; $i++) {
        try {
            $ev = @(Get-WinEvent -FilterHashtable @{ LogName='Microsoft-Windows-WLAN-AutoConfig/Operational'; Id=@(8000,8001,8002,12011,12012,12013); StartTime=$Since } -MaxEvents 100 -ErrorAction SilentlyContinue)
            $objs = @($ev | Where-Object { $_ } | ForEach-Object {
                $o = [pscustomobject]@{ Id = [int]$_.Id; Time = $_.TimeCreated; Ssid = $null; Profile = $null; Iface = "*" }
                if ($Ssids -or $Profiles) {
                    try {
                        $d = Get-EventDataMap -Xml $_.ToXml()
                        $o.Ssid = "$($d['SSID'])"; $o.Profile = "$($d['ProfileName'])"
                        $g = "$($d['InterfaceGuid'])$($d['DeviceGuid'])"
                        if ($g) { $o.Iface = $g.ToLower() }
                    } catch {}
                }
                $o
            })
            return (Measure-WlanAttempt -Events $objs -Ssids $Ssids -Profiles $Profiles)
        } catch {}
        Start-Sleep -Milliseconds 800
    }
    return $null
}

function Measure-WlanTriggerEvents {
    # Counts of WLAN AutoConfig event ids: connections started (8000), 802.1X logins started (12011) and succeeded
    # (12012). Event ids read the same in any Windows language. Pure.
    param([int[]]$Ids)
    $all = @($Ids)
    return @{
        connections = @($all | Where-Object { $_ -eq 8000 }).Count
        started     = @($all | Where-Object { $_ -eq 12011 }).Count
        succeeded   = @($all | Where-Object { $_ -eq 12012 }).Count
    }
}

function Get-WlanTriggerCounts {
    # What WLAN AutoConfig logged since the trigger (v5.38), as Measure-WlanTriggerEvents counts. Retried only when the
    # query throws, like Get-WlanAttemptSince: right after a wlansvc restart the channel can throw for a moment. "No
    # events found" is an empty answer, not an error (-ErrorAction SilentlyContinue - never its translated message).
    # $null when the log could not be read at all - or is disabled (v5.48: it answers "no
    # events", and the line said Windows made no attempt).
    param([datetime]$Since)
    try { if (-not (Get-WinEvent -ListLog 'Microsoft-Windows-WLAN-AutoConfig/Operational' -ErrorAction Stop).IsEnabled) { return $null } } catch {}
    for ($i = 0; $i -lt 3; $i++) {
        try {
            $ev = @(Get-WinEvent -FilterHashtable @{ LogName='Microsoft-Windows-WLAN-AutoConfig/Operational'; Id=@(8000,12011,12012); StartTime=$Since } -MaxEvents 200 -ErrorAction SilentlyContinue)
            return (Measure-WlanTriggerEvents -Ids @($ev | Where-Object { $_ } | ForEach-Object { [int]$_.Id }))
        } catch {}
        Start-Sleep -Milliseconds 800
    }
    return $null
}

function Get-WifiTriggerHint {
    # The line shown when Wi-Fi did not come up after the trigger, from what Windows logged since it (v5.38).
    # The old line - "target may be out of range - try capturing with Ethernet unplugged" - stood under
    # every failed login, on a test device with Ethernet disabled whose Wi-Fi had just tried 802.1X twice, in range.
    # Ethernet is named only when it is up and the policy holds Wi-Fi off. Pure.
    param($Counts, [bool]$WiredUp, $MinimizeValue, [string]$MinimizeText)
    if ($null -ne $Counts -and $Counts.started -gt 0) {
        $n = [int]$Counts.started
        if ($Counts.succeeded -gt 0) { return "Windows logged a successful 802.1X login since the restart - the handshake is in the capture." }
        return "Windows started the 802.1X login $n time$(if ($n -ne 1) { 's' }) since the restart and none succeeded - $(if ($n -ne 1) { 'the attempts are' } else { 'the attempt is' }) in the capture, and the report says why."
    }
    if ($WiredUp -and $MinimizeValue -ne 0) {
        return "Wi-Fi did not re-associate: Windows 'minimize simultaneous connections' [$MinimizeText] holds Wi-Fi off while Ethernet is connected. Capture with Ethernet UNPLUGGED, or an admin can set fMinimizeConnections=0 (needs reboot; may be GPO-enforced; STIG control)."
    }
    if ($null -eq $Counts) { return "Wi-Fi did not connect within 25 s, and Windows' Wi-Fi log could not be read to say why." }
    if ($Counts.connections -gt 0) {
        $n = [int]$Counts.connections
        return "Windows tried to connect to Wi-Fi $n time$(if ($n -ne 1) { 's' }) since the restart but never reached the 802.1X login - the access point may be out of range or refusing the connection."
    }
    return "Windows made no attempt to connect to Wi-Fi since the restart - the network may be out of range, or its profile is set to connect manually."
}

function Get-WasOnTargetLine {
    # The line after the trigger's first wait when the device was on a target network before the WLAN service restart and
    # no login came back during the wait (v5.58): what Windows logged since the restart. "It is re-authenticating; the
    # handshake is being captured" stood there whatever the log said - also under a login that had already failed when the
    # wait read the log, after which Windows blocks the network for minutes and does not try again by itself. So that is
    # said only while an 802.1X login is running. $Attempt = Measure-WlanAttempt's answer from a read made right before
    # the line, else from the wait's last good read; $LastReadOk = whether that read was made now - an older read is not
    # stated as now (a login it showed running may have failed since; a retry may have come). The counts cover every target
    # network, not only the one the device was on, so they name none; events that name no network leave everything open.
    # Returns @{ Ok = whether it is good news; Text }. Pure.
    param($Attempt, [bool]$LastReadOk, [string]$Ssid, [bool]$Readable, [int]$Seconds = 20)
    $lead = if ($Readable) { "Wi-Fi was on target '$Ssid' before the restart" }
            else { "Wi-Fi was on '$Ssid', the network of a profile the agent could not read, before the restart - no adapter restart" }
    if ($null -eq $Attempt -or -not $LastReadOk) {
        if ($null -ne $Attempt -and $Attempt['openLogin']) {
            return @{ Ok = $false; Text = "$lead. Windows' Wi-Fi log could not be read at the end of the wait; at its last read an 802.1X login was in progress - the capture keeps running." }
        }
        return @{ Ok = $false; Text = "$lead. Windows' Wi-Fi log could not be read to say whether it reconnected - the capture keeps running." }
    }
    if ($Attempt['succeeded']) {
        if ($Attempt['ok8021x']) { return @{ Ok = $true; Text = "$lead. Windows logged a successful 802.1X login since the restart - the handshake is in the capture." } }
        return @{ Ok = $true; Text = "$lead. Wi-Fi reconnected since the restart (WLAN-AutoConfig logged it)." }
    }
    $u = [int]$Attempt['unnamed']
    if ($u -gt 0) {
        return @{ Ok = $false; Text = "$lead. Windows logged $u event$(if ($u -ne 1) { 's' }) since the restart that name$(if ($u -eq 1) { 's' }) no network, so what happened on it cannot be told - the capture keeps running." }
    }
    $n = [int]$Attempt['logins']
    $tried = "Windows started the 802.1X login $n time$(if ($n -ne 1) { 's' }) since the restart and none succeeded"
    if ($Attempt['open']) {
        if ($Attempt['openLogin']) {
            if ($Readable) { return @{ Ok = $true; Text = "$lead - it is re-authenticating; the handshake is being captured." } }
            return @{ Ok = $true; Text = "$lead." }
        }
        if ($n -gt 0) { return @{ Ok = $false; Text = "$lead. $tried, and a new connection attempt is still associating - the capture keeps running." } }
        return @{ Ok = $false; Text = "$lead. Windows is still connecting - its 802.1X login had not begun when the wait ended; the capture keeps running." }
    }
    $other = "$($Attempt['other'])"
    if ($n -gt 0) {
        $what = "$tried - $(if ($n -ne 1) { 'the attempts are' } else { 'the attempt is' }) in the capture, and the report says why."
    } elseif ($Attempt['started']) {
        $c = [Math]::Max(1, [int]$Attempt['connections'])
        $what = "Windows tried to connect $c time$(if ($c -ne 1) { 's' }) since the restart but never reached the 802.1X login - the access point may be out of range or refusing the connection."
    } elseif ($other) {
        return @{ Ok = $false; Text = "$lead. Windows connected to '$other' since the restart instead, and logged no attempt to connect to it." }
    } else {
        $what = "Windows logged no new connection attempt to it in the $Seconds s since the restart - the capture keeps running in case it reconnects later."
    }
    if ($other) { $what += " Windows also connected to '$other' since the restart." }
    return @{ Ok = $false; Text = "$lead. $what" }
}

# ---------------------------------------------------------------------------
# Event-log helpers. Pure functions (no I/O) are unit-tested from tests/Test-AgentLogic.ps1.
# ---------------------------------------------------------------------------

function Get-EventLevelName {
    # Canonical English level name from the NUMERIC level. LevelDisplayName is TRANSLATED ("Fehler" on
    # German Windows) while the report compares against "Error" / "Warning", so the number is the source.
    param($Level)
    $n = 4
    try { $n = [int]$Level } catch {}
    switch ($n) { 1 { "Critical" } 2 { "Error" } 3 { "Warning" } 5 { "Verbose" } default { "Information" } }
}

function Get-EventDataMap {
    # <EventData><Data Name='X'>value</Data> pairs of one event, from its XML. The field NAMES come from
    # the provider manifest and are never translated, unlike the rendered message.
    param([string]$Xml)
    $data = @{}
    try {
        $xd = [xml]$Xml
        foreach ($d in $xd.SelectNodes("//*[local-name()='EventData']/*[local-name()='Data']")) {
            $n = $d.GetAttribute("Name")
            if ($n) { $data[$n] = "$($d.InnerText)" }
        }
    } catch {}
    return $data
}

function ConvertFrom-Capi2EventXml {
    # The structured, locale-free fields of ONE CAPI2 event, read from its XML. CAPI2's rendered message
    # is only the placeholder "For more details for this event, please refer to the Details section", so
    # the details ARE the event. Element and attribute names verified against real CAPI2 exports:
    #   UserData/<Operation>             op       e.g. CertGetCertificateChain, CertVerifyCertificateChainPolicy
    #   .../EventAuxInfo/@ProcessName    process  the process that asked (svchost.exe, lsass.exe, MsMpEng.exe ...)
    #   .../Result/@value                result   HRESULT hex WITHOUT 0x ('80092013'); the element text is localized
    #   .../Policy/@type                 policy   e.g. CERT_CHAIN_POLICY_SSL
    #   .../ExtendedKeyUsage/Usage/@oid  usage    the usage REQUESTED (1.3.6.1.5.5.7.3.1 server / .2 client auth)
    #   .../ErrorStatus CERT_TRUST_*     trust error flags, as constant NAMES ('true' attributes)
    #   .../CorrelationAuxInfo/@TaskId   ties the events of one operation together
    #   Certificate/@fileRef ('<SHA1>.cer') + @subjectName
    param([string]$Xml)
    $o = @{ op = ""; process = ""; resultHex = ""; policy = ""; usage = @(); trustErrors = @(); taskId = ""; certThumbs = @(); certSubjects = @() }
    if (-not $Xml) { return $o }
    $m = [regex]::Match($Xml, "<UserData>\s*<([A-Za-z0-9_]+)")
    if ($m.Success) { $o.op = $m.Groups[1].Value }
    $m = [regex]::Match($Xml, "<EventAuxInfo\b[^>]*\bProcessName='([^']*)'")
    if ($m.Success) { $o.process = $m.Groups[1].Value }
    $m = [regex]::Match($Xml, "<Result\b[^>]*\bvalue='([0-9A-Fa-f]{1,8})'")
    if ($m.Success) {
        $rn = [Convert]::ToUInt32($m.Groups[1].Value, 16)
        if ($rn -ne 0) { $o.resultHex = ("0x{0:X8}" -f $rn) }
    }
    $m = [regex]::Match($Xml, "<Policy\b[^>]*\btype='([^']*)'")
    if ($m.Success) { $o.policy = $m.Groups[1].Value }
    $m = [regex]::Match($Xml, "(?s)<ExtendedKeyUsage\b[^>]*>(.*?)</ExtendedKeyUsage>")
    if ($m.Success) {
        $u = @(); foreach ($um in [regex]::Matches($m.Groups[1].Value, "<Usage\b[^>]*\boid='([0-9.]+)'")) { $u += $um.Groups[1].Value }
        $o.usage = @($u | Select-Object -Unique)
    }
    $flags = @()
    foreach ($em in [regex]::Matches($Xml, "<ErrorStatus\b([^>]*)>")) {
        foreach ($fm in [regex]::Matches($em.Groups[1].Value, "\b(CERT_TRUST_[A-Z0-9_]+)='true'")) { $flags += $fm.Groups[1].Value }
    }
    $o.trustErrors = @($flags | Select-Object -Unique)
    $m = [regex]::Match($Xml, "<CorrelationAuxInfo\b[^>]*\bTaskId='\{?([0-9A-Fa-f-]+)\}?'")
    if ($m.Success) { $o.taskId = $m.Groups[1].Value.ToUpper() }
    $th = @(); $su = @()
    foreach ($cm in [regex]::Matches($Xml, "fileRef='([0-9A-Fa-f]{40})\.cer'")) { $th += $cm.Groups[1].Value.ToUpper() }
    foreach ($cm in [regex]::Matches($Xml, "subjectName='([^']*)'")) { $su += $cm.Groups[1].Value }
    $o.certThumbs   = @($th | Select-Object -Unique | Select-Object -First 20)
    $o.certSubjects = @($su | Select-Object -Unique | Select-Object -First 20)
    return $o
}

function Get-Capi2KnownSet {
    # The 802.1X certificate identities the agent already knows from pre-flight. CAPI2 fileRefs are SHA1
    # thumbprints, as are store thumbprints and the profile pins, so they compare directly:
    #   thumbs    - every 802.1X client certificate, every CA up its chain, every profile-pinned
    #               TrustedRootCA (SHA1 only) and IssuerHash
    #   names     - the client certificates' CNs and the profiles' ServerNames, lower-case
    #   wildcards - name suffixes from ServerNames written as '*.x' or as the regex '.*\.x'
    # The RADIUS server certificate itself is not known yet (it arrives on the wire), but its chain ends at
    # the pinned root and its name is normally a ServerName.
    param($Checks)
    $k = @{ thumbs = @{}; names = @{}; wildcards = @() }
    if (-not $Checks) { return $k }
    $cl = $Checks.clientCertificates
    if ($cl -is [array] -and $cl.Count -eq 1 -and $cl[0] -is [array]) { $cl = $cl[0] }
    foreach ($c in @($cl)) {
        if (-not $c -or $c.is8021xRelevant -eq $false) { continue }
        foreach ($t in (@($c.thumbprint) + @($c.chainThumbprints) + @($c.issuerThumbprint))) {
            $h = ("$t" -replace '[^0-9A-Fa-f]', '').ToUpper()
            if ($h.Length -eq 40) { $k.thumbs[$h] = $true }
        }
        $cm = [regex]::Match("$($c.subject)", '(?i)CN=([^,]+)')
        if ($cm.Success) { $k.names[$cm.Groups[1].Value.Trim().ToLowerInvariant()] = $true }
    }
    $wl = $Checks.wirelessProfiles
    if ($wl -is [array] -and $wl.Count -eq 1 -and $wl[0] -is [array]) { $wl = $wl[0] }
    $wd = $Checks.wiredProfiles
    if ($wd -is [array] -and $wd.Count -eq 1 -and $wd[0] -is [array]) { $wd = $wd[0] }
    foreach ($p in (@($wl) + @($wd))) {
        if (-not $p) { continue }
        foreach ($rh in @($p.trustedRootCAHashes)) {
            if (-not $rh) { continue }
            $h = ("$($rh.hex)" -replace '[^0-9A-Fa-f]', '').ToUpper()
            if ($h.Length -eq 40) { $k.thumbs[$h] = $true }
        }
        foreach ($ih in @($p.certIssuerHashes)) {
            $h = ("$ih" -replace '[^0-9A-Fa-f]', '').ToUpper()
            if ($h.Length -eq 40) { $k.thumbs[$h] = $true }
        }
        foreach ($sn in @($p.serverNames)) {
            $s = "$sn".Trim().ToLowerInvariant()
            if (-not $s) { continue }
            if ($s.StartsWith("*.") -or $s.StartsWith(".*")) {
                $suffix = $s.Substring(2) -replace '\\', ''
                if (-not $suffix.StartsWith(".")) { $suffix = "." + $suffix }
                if ($suffix.Length -gt 1) { $k.wildcards += $suffix }
            } else {
                $k.names[($s -replace '\\', '')] = $true
            }
        }
    }
    return $k
}

function Test-Capi2Relevant {
    # Is this CAPI2 event about the 802.1X authentication? CAPI2 records EVERY process's certificate work
    # (browsers, Defender, code-signing checks - ~10 events per second on a real device), so it is
    # filtered at collection time or the noise fills the cap before the authentication's own events:
    #   2 = names an 802.1X certificate: a fileRef in the known thumbprints, or a subject equal to a known
    #       name or ending in a ServerName wildcard suffix
    #   1 = a FAILED certificate check (chain build, chain policy, private-key acquisition) by a process the
    #       supplicant runs in: svchost.exe hosts EapHost, wlansvc and dot3svc (on a real capture the
    #       supplicant's own chain checks came from svchost and used CERT_CHAIN_POLICY_SSL), lsass.exe
    #       acquires the client key. It may concern the RADIUS server certificate, whose name the agent
    #       cannot know in advance. Revocation retrieval, catalog lookups and Microsoft-root / Authenticode
    #       policy checks are not certificate validation of the authentication and do not qualify.
    #   0 = anything else - dropped
    param($Evt, $Known, [int]$Level)
    if (-not $Evt) { return 0 }
    if ($Known) {
        foreach ($t in @($Evt.certThumbs)) { if ($t -and $Known.thumbs.ContainsKey("$t".ToUpper())) { return 2 } }
        foreach ($s in @($Evt.certSubjects)) {
            $sl = "$s".Trim().ToLowerInvariant()
            if (-not $sl) { continue }
            if ($Known.names.ContainsKey($sl)) { return 2 }
            foreach ($w in @($Known.wildcards)) { if ($w -and $sl.EndsWith($w)) { return 2 } }
        }
    }
    $proc = "$($Evt.process)".Trim().ToLowerInvariant()
    $validationOp = @("CertGetCertificateChain", "CertVerifyCertificateChainPolicy", "CryptAcquireCertificatePrivateKey") -contains "$($Evt.op)"
    if ($Level -ge 1 -and $Level -le 3 -and $validationOp -and "$($Evt.policy)" -notmatch "MICROSOFT_ROOT|AUTHENTICODE" -and
        ($proc -eq "svchost.exe" -or $proc -eq "lsass.exe")) { return 1 }
    return 0
}

function Format-Capi2Summary {
    # One locale-free line standing in for the CAPI2 message (whose rendered text is the placeholder).
    param($Evt)
    $s = if ($Evt.op) { "$($Evt.op)" } else { "CAPI2" }
    if ($Evt.process) { $s += " [" + $Evt.process + "]" }
    $subj = (@($Evt.certSubjects) | Select-Object -First 2) -join ", "
    if ($subj) { $s += ": " + $subj }
    if ($Evt.policy) { $s += " (" + $Evt.policy + ")" }
    if ($Evt.resultHex) { $s += " - result " + $Evt.resultHex }
    if (@($Evt.trustErrors).Count -gt 0) { $s += " [" + ((@($Evt.trustErrors) | Select-Object -First 4) -join ", ") + "]" }
    return $s
}

function Get-Capi2AuthWindow {
    # CAPI2 events for THIS capture only, read straight after it - not 24 hours of whatever the machine
    # did. Starts where the agent armed CAPI2 for the capture ($Since), keeps the events of other
    # processes only when they name an 802.1X certificate (Test-Capi2Relevant), never keeps the agent's
    # own ($PID), and records the structured details instead of the placeholder message.
    # -Path reads an exported .evtx instead of the live channel (tests and offline checks).
    param([datetime]$Since, [datetime]$TriggerTime, $Known, [int]$MaxKeep = 200, [int]$MaxScan = 20000, [string]$Path = "")
    $logName = "Microsoft-Windows-CAPI2/Operational"
    $meta = @{ maxEvents = $MaxKeep; returned = 0; scope = "capture-window"; windowStart = $Since.ToString("o")
               windowEnd = (Get-Date).ToString("o"); scanned = 0; scanCap = $MaxScan; ownProcessExcluded = 0; relevant = 0 }
    # Read with the .NET reader, NOT Get-WinEvent: under Windows PowerShell 5.1 Get-WinEvent formats every
    # event's message while reading - measured 3.8 ms per CAPI2 event against 0.08 ms for the raw reader -
    # and CAPI2's message is a placeholder anyway. Oldest first (the reader's default): the authentication
    # sits at the START of the window and the noise accumulates after it.
    $xpath = "*[System[TimeCreated[@SystemTime>='" + $Since.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.fffZ") + "']]]"
    $kept = @(); $qErr = $null
    for ($q = 1; $q -le 3; $q++) {
        $kept = @(); $meta.scanned = 0; $meta.ownProcessExcluded = 0; $reader = $null
        try {
            $query = if ($Path) { New-Object System.Diagnostics.Eventing.Reader.EventLogQuery($Path, [System.Diagnostics.Eventing.Reader.PathType]::FilePath, $xpath) }
                     else       { New-Object System.Diagnostics.Eventing.Reader.EventLogQuery($logName, [System.Diagnostics.Eventing.Reader.PathType]::LogName, $xpath) }
            $reader = New-Object System.Diagnostics.Eventing.Reader.EventLogReader($query)
            while ($meta.scanned -lt $MaxScan) {
                $e = $reader.ReadEvent()
                if ($null -eq $e) { break }
                try {
                    $meta.scanned++
                    if ($e.ProcessId -eq $PID) { $meta.ownProcessExcluded++; continue }
                    $f = ConvertFrom-Capi2EventXml -Xml $e.ToXml()
                    $lv = 4; try { $lv = [int]$e.Level } catch {}
                    $rel = Test-Capi2Relevant -Evt $f -Known $Known -Level $lv
                    if ($rel -eq 0) { continue }
                    $f.timeCreated = $e.TimeCreated.ToString("o")
                    $f.id          = $e.Id
                    $f.level       = Get-EventLevelName $lv
                    $f.levelNum    = $lv
                    $f.pid         = $e.ProcessId
                    $f.fromTrigger = ($e.TimeCreated -ge $TriggerTime)
                    $f.relevance   = $rel
                    $f.message     = Format-Capi2Summary $f
                    $kept += $f
                } finally { $e.Dispose() }
            }
            $qErr = $null; break
        } catch { $qErr = $_; Start-Sleep -Milliseconds 800 }
        finally { if ($reader) { $reader.Dispose() } }
    }
    if ($qErr) { $meta.error = "$($qErr.Exception.Message)"; return @{ events = @(); meta = $meta } }
    $meta.relevant = $kept.Count
    if ($meta.scanned -ge $MaxScan) { $meta.scanCapped = $true }
    # Over the cap: certificate-matched events first, errors before information, then time order.
    $sel = @($kept | Sort-Object @{ Expression = { -[int]$_.relevance } }, @{ Expression = { if ([int]$_.levelNum -le 3) { 0 } else { 1 } } }, @{ Expression = { $_.timeCreated } } |
             Select-Object -First $MaxKeep | Sort-Object @{ Expression = { $_.timeCreated } })
    $meta.returned = $sel.Count
    return @{ events = $sel; meta = $meta }
}

function Restore-Capi2Log {
    # Put CAPI2 back the way the agent found it: disabled again if it was off, and at its own size limit.
    # Two separate saves on purpose, so a refused size change can never leave the log enabled.
    # A log that cannot be read is said, not skipped: CAPI2 left on at 64 MB records every program's certificate work.
    if ($script:Capi2WasDisabled) {
        try {
            $l = Get-WinEvent -ListLog "Microsoft-Windows-CAPI2/Operational" -ErrorAction Stop
            if ($l.IsEnabled) { $l.IsEnabled = $false; $l.SaveChanges(); Write-Inf "CAPI2 logging disabled" }
        } catch { Write-Inf "CAPI2 logging could not be disabled again ($($_.Exception.Message)) - turn it off in Event Viewer." }
    }
    if ($null -ne $script:Capi2OrigMaxBytes) {
        try {
            $l = Get-WinEvent -ListLog "Microsoft-Windows-CAPI2/Operational" -ErrorAction Stop
            $l.MaximumSizeInBytes = [long]$script:Capi2OrigMaxBytes; $l.SaveChanges(); Write-Inf "CAPI2 log size restored to $([math]::Round($script:Capi2OrigMaxBytes / 1MB, 1)) MB"
        } catch { Write-Inf "CAPI2 log size could not be restored ($($_.Exception.Message))" }
    }
    # Done: a second call (after a run that stopped early) changes nothing.
    $script:Capi2WasDisabled = $false; $script:Capi2OrigMaxBytes = $null
}

function Restore-SupplicantLogs {
    # Disable again the supplicant Operational logs the agent enabled for the capture - the device is left as it was
    # found. Logs that were already enabled are not touched. A log that cannot be disabled is named, not counted.
    $done = 0; $failed = @()
    foreach ($ln in @($script:SupplicantLogsEnabled | Where-Object { $_ })) {
        try {
            $slg = Get-WinEvent -ListLog $ln -ErrorAction Stop
            if ($slg.IsEnabled) { $slg.IsEnabled = $false; $slg.SaveChanges() }
            $done++
        } catch { $failed += $ln }
    }
    if ($done) { Write-Inf "Supplicant Operational logs restored (disabled) - $done log(s)" }
    if ($failed.Count) { Write-Inf "Could not disable these logs again: $($failed -join ', '). Turn them off in Event Viewer if they should be off." }
    # Done: a second call changes nothing.
    $script:SupplicantLogsEnabled = @()
}

# The packets text has a fixed name, and every step that sends or packs the capture takes the file of that name, so one an
# earlier run left must never stand in for this run's export. Remove-LeftoverText removes it; $true once no such file is
# there. Test-LeftoverTextHeld changes nothing: $true when such a file is there and could not be replaced - another
# program holds it open (an exclusive open fails), or it cannot be opened at all.
function Remove-LeftoverText {
    param([string]$Path)
    if (-not $Path) { return $true }
    Remove-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
    return (-not (Test-Path -LiteralPath $Path))
}
function Test-LeftoverTextHeld {
    param([string]$Path)
    if (-not $Path -or -not (Test-Path -LiteralPath $Path)) { return $false }
    try { $fs = [System.IO.File]::Open($Path, 'Open', 'Read', 'None'); $fs.Dispose(); return $false }
    catch { return $true }
}

# A run that stops before it sends anything: turn the event logs back, delete what this run saved, say why, and
# exit. Nothing of the run is left behind; when the stop comes from inside the capture try, its finally puts
# pktmon back on the way out.
function Stop-AgentRun {
    param([string]$Reason, [string]$Advice = "", [string[]]$Files = @())
    Restore-Capi2Log
    Restore-SupplicantLogs
    $rm = Remove-CaptureFiles -Paths $Files
    Write-Err $Reason
    if (@($rm.deleted).Count) { Write-Inf "Deleted the $(@($rm.deleted).Count) file(s) this run had saved - nothing was sent." }
    if (@($rm.failed).Count) { Write-Err "Could not delete $(@($rm.failed) -join ', ') - delete it by hand; nothing was sent." }
    if ($Advice) { Write-Inf $Advice }
    exit 1
}

function Get-ServiceStatus {
    $svcs = @{}
    foreach ($name in @("EapHost","wlansvc","dot3svc")) {
        try {
            $s = Get-Service -Name $name -ErrorAction SilentlyContinue
            $svcs[$name] = @{
                status    = if ($s) { $s.Status.ToString() } else { "NotFound" }
                startType = if ($s) { $s.StartType.ToString() } else { "N/A" }
            }
        } catch {
            $svcs[$name] = @{ status = "Error"; startType = "N/A" }
        }
    }
    return $svcs
}

function Get-TpmInfo {
    # TPM manufacturer + FIRMWARE version + spec version. Certain TPM firmware versions invalidate
    # TPM-backed signatures and break EAP-TLS client-cert auth (the client calls NCryptSignHash to build
    # the TLS CertificateVerify and it fails with NTE_BAD_FLAGS 0x80090009). The report compares this
    # against the known-affected list and, when correlated with a signing failure, recommends a firmware
    # update or Software KSP. Win32_Tpm needs admin (checked before any capture).
    # (try/catch cannot be a hashtable member value, so this lives in a function.)
    $info = $null
    try {
        $t = Get-CimInstance -Namespace "root\cimv2\Security\MicrosoftTpm" -ClassName Win32_Tpm -ErrorAction SilentlyContinue
        if ($t) {
            $mfr = ""
            if ($t.ManufacturerIdTxt) { $mfr = ("$($t.ManufacturerIdTxt)" -replace "[^\x20-\x7E]","").Trim() }
            $info = @{
                present             = $true
                manufacturerId      = $mfr
                firmwareVersion     = ("$($t.ManufacturerVersion)").Trim()
                firmwareVersionFull = ("$($t.ManufacturerVersionFull20)").Trim()
                specVersion         = ("$($t.SpecVersion)").Trim()
                isEnabled           = [bool]$t.IsEnabled_InitialValue
                isActivated         = [bool]$t.IsActivated_InitialValue
            }
        }
    } catch {}
    if (-not $info) {
        # Fall back to Get-Tpm (no SpecVersion there, but at least presence + manufacturer + firmware).
        try {
            $g = Get-Tpm -ErrorAction SilentlyContinue
            if ($g) {
                $mfr2 = ""
                if ($g.ManufacturerIdTxt) { $mfr2 = ("$($g.ManufacturerIdTxt)" -replace "[^\x20-\x7E]","").Trim() }
                $info = @{
                    present             = [bool]$g.TpmPresent
                    manufacturerId      = $mfr2
                    firmwareVersion     = ("$($g.ManufacturerVersion)").Trim()
                    firmwareVersionFull = ("$($g.ManufacturerVersionFull20)").Trim()
                    specVersion         = ""
                    isEnabled           = [bool]$g.TpmEnabled
                    isActivated         = [bool]$g.TpmActivated
                }
            }
        } catch {}
    }
    if (-not $info) { $info = @{ present = $false } }
    return $info
}

function Invoke-PreFlight {
    Write-H "Pre-Flight Check"
    Write-Inf "Scanning machine configuration..."

    # Read OS build/version up front (try/catch can't be used as a hashtable value)
    $osBuild = 0
    $osDisplayVersion = ""
    try {
        $cv = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion" -ErrorAction Stop
        if ($cv.CurrentBuildNumber) { $osBuild = [int]$cv.CurrentBuildNumber }
        if ($cv.DisplayVersion)     { $osDisplayVersion = [string]$cv.DisplayVersion }
    } catch {}

    # Normalise the analysis target (wireless|wired|auto). Computed before the hashtable so
    # 'if' is never used as a hashtable member value (parser-safe).
    $targetNorm = if ($Target) { $Target.ToLower().Trim() } else { "auto" }
    if ($targetNorm -notin @("wireless","wired","auto")) { $targetNorm = "auto" }

    # Windows Connection Manager "minimize simultaneous connections" policy (READ-ONLY, never written).
    # When enabled, Windows holds Wi-Fi off while Ethernet is connected -> a wireless EAP-TLS capture is
    # impossible on an Ethernet-tethered box. Read it so the report can NAME the cause + remediation.
    # (try/catch cannot be a hashtable member value, so compute into a var first.)
    $wcmMin = $null
    try {
        $wcmRk = Get-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WcmSvc\GroupPolicy" -Name "fMinimizeConnections" -ErrorAction SilentlyContinue
        if ($wcmRk -and $null -ne $wcmRk.fMinimizeConnections) { $wcmMin = [int]$wcmRk.fMinimizeConnections }
    } catch {}

    $pf = @{
        schemaVersion    = "1.1"
        tool             = "Identity Inspector"
        toolVersion      = $script:Version
        timestamp        = (Get-Date).ToString("o")
        hostname         = $env:COMPUTERNAME
        os               = (Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue).Caption
        osBuild          = $osBuild
        osDisplayVersion = $osDisplayVersion
        domainJoined     = (Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue).PartOfDomain
        currentUser      = "$env:USERDOMAIN\$env:USERNAME"
        target           = $targetNorm
        checks           = @{
            clientCertificates = @(Get-ClientCertificates)
            trustedRootCAs     = @(Get-TrustedRootCAs)
            wirelessProfiles   = @(Get-WirelessProfiles)
            wiredProfiles      = @(Get-WiredProfiles)
            networkAdapters    = @(Get-NetworkAdapters)
            wirelessConnection = (Get-WirelessConnection)
            services           = (Get-ServiceStatus)
            wcmMinimizeConnections = $wcmMin
            tpm                = (Get-TpmInfo)
        }
        findings         = @()
        overallStatus    = "OK"
    }

    # Generate findings
    $clientCertsRaw = $pf.checks.clientCertificates
    $clientCerts = if ($clientCertsRaw -is [array] -and $clientCertsRaw.Count -eq 1 -and $clientCertsRaw[0] -is [array]) { $clientCertsRaw[0] } else { @($clientCertsRaw) }
    if ($clientCerts.Count -eq 0) {
        $pf.findings += @{ level="FAIL"; category="Certificate"; title="No client certificate found";
            detail="No certificate found in LocalMachine\My store.";
            remediation="Deploy a machine certificate profile in Intune (SCEP or PKCS). Ensure the device is Entra-joined/Intune-enrolled and the profile is assigned. Verify SCEPman is reachable." }
        $pf.overallStatus = "FAIL"
    } else {
        $validCerts = $clientCerts | Where-Object { $_.is8021xRelevant -and $_.hasClientAuthEKU -and $_.daysRemaining -gt 0 }
        if ($validCerts.Count -eq 0) {
            $pf.findings += @{ level="FAIL"; category="Certificate"; title="No valid client certificate";
                detail="Certificates found but none have a valid Client Authentication EKU.";
                remediation="Re-enroll via Intune: trigger a device sync or retire and re-enroll. Verify the SCEP profile includes Client Authentication EKU (1.3.6.1.5.5.7.3.2)." }
            $pf.overallStatus = "FAIL"
        } else {
            foreach ($c in $clientCerts) {
                $cn = ($c.subject -replace "^CN=","").Split(",")[0].Trim()
                $tp8 = if ($c.thumbprint -and $c.thumbprint.Length -ge 8) { $c.thumbprint.Substring(0,8) } else { $c.thumbprint }
                foreach ($issue in $c.issues) {
                    $remText = switch ($issue) {
                        "Missing Client Authentication EKU" { "Check the SCEP/PKCS certificate profile in Intune - ensure Extended Key Usage includes Client Authentication (1.3.6.1.5.5.7.3.2)." }
                        "Certificate has expired"           { "Re-enroll via Intune device sync. Check SCEP auto-renewal threshold (recommended 20% of cert lifetime)." }
                        default { "Re-enroll the device via Intune/SCEP to obtain a fresh certificate." }
                    }
                    $pf.findings += @{ level="WARN"; category="Certificate";
                        title="Certificate: $cn [$tp8]"; detail=$issue; remediation=$remText }
                    if ($pf.overallStatus -eq "OK") { $pf.overallStatus = "WARN" }
                }
            }
            Write-OK "Client cert: $($validCerts[0].subject) (expires $([math]::Floor($validCerts[0].daysRemaining))d)"
        }
    }

    $wifiRaw   = $pf.checks.wirelessProfiles
    $wiredRaw  = $pf.checks.wiredProfiles
    $wifiProfiles  = if ($wifiRaw -is [array] -and $wifiRaw.Count -eq 1 -and $wifiRaw[0] -is [array]) { $wifiRaw[0] } else { @($wifiRaw) }
    $wiredProfiles = (@(if ($wiredRaw -is [array] -and $wiredRaw.Count -eq 1 -and $wiredRaw[0] -is [array]) { $wiredRaw[0] } else { $wiredRaw })) | Where-Object { $_.status -ne "SKIP" }
    # Count only Wi-Fi profiles that can carry 802.1X. A hotspot / WPA2-Personal profile is not one: it
    # no longer gets false issues, so it must not quietly satisfy "a profile exists" either. A profile
    # that could not be read IS counted - its settings are unknown, not absent.
    $wifi8021x = @($wifiProfiles | Where-Object { $_ -and ($_.oneXEnabled -or $_.exportFailed) })
    $wifiOther = @($wifiProfiles | Where-Object { $_ -and -not ($_.oneXEnabled -or $_.exportFailed) })
    $pf.hasProfile = ($wifi8021x.Count -gt 0 -or @($wiredProfiles).Count -gt 0)
    if (-not $pf.hasProfile) {
        $otherNote = if ($wifiOther.Count -gt 0) { " $($wifiOther.Count) Wi-Fi profile(s) without 802.1X (for example a home network or a phone hotspot) are not counted." } else { "" }
        $pf.findings += @{ level="FAIL"; category="Profile"; title="No 802.1X profiles configured";
            detail="No wireless or wired 802.1X profiles found.$otherNote";
            remediation="Create a Wi-Fi or Wired network profile in Intune with EAP-TLS authentication. Set certificate server validation to the RADIUSaaS server FQDN. Assign to the device group." }
        $pf.overallStatus = "FAIL"
    } else {
        foreach ($p in (@($wifiProfiles) + @($wiredProfiles))) {
            foreach ($issue in $p.issues) {
                $name = if ($p.ssid) { $p.ssid } else { $p.interfaceName }
                $profRem = switch -Wildcard ($issue) {
                    "*EAP-TLS required*" { "Update the network profile in Intune to use EAP-TLS authentication method. PEAP and other methods will not work with RADIUSaaS certificate auth." }
                    "*not enabled*"      { "Enable 802.1X on the wired interface via Intune or GPO wired network policy." }
                    default              { "Review the network profile configuration in Intune and redeploy." }
                }
                $pf.findings += @{ level="WARN"; category="Profile";
                    title="Profile issue: $name"; detail=$issue; remediation=$profRem }
                if ($pf.overallStatus -eq "OK") { $pf.overallStatus = "WARN" }
            }
        }
        $okProfiles = (@($wifiProfiles) + @($wiredProfiles)) | Where-Object { $_.status -eq "OK" }
        if ($okProfiles) {
            foreach ($p in $okProfiles) {
                $n = if ($p.ssid) { $p.ssid } else { $p.interfaceName }
                Write-OK "Profile OK: $n ($($p.eapTypeName))"
            }
        }
    }
    # Not a finding of the agent's own: the report decides what an unreadable profile means for THIS
    # authentication (it can tell which profile was in use). Said here so the operator sees it too.
    foreach ($p in @($wifiProfiles | Where-Object { $_ -and $_.exportFailed })) {
        $why = if ($p.groupPolicy) { "a Group Policy profile - netsh cannot export it" } else { "netsh did not export it" }
        Write-Inf "Wi-Fi profile '$($p.ssid)' could not be read ($why); its settings are not in this capture."
    }

    $svcs = $pf.checks.services
    foreach ($svcName in @("EapHost","wlansvc")) {
        if ($svcs[$svcName].status -ne "Running") {
            $pf.findings += @{ level="FAIL"; category="Service";
                title="$svcName not running"; detail="$svcName is $($svcs[$svcName].status)";
                remediation="Run: Start-Service $svcName  Set-Service $svcName -StartupType Automatic" }
            $pf.overallStatus = "FAIL"
        }
    }

    if ($pf.overallStatus -eq "OK") {
        Write-OK "Pre-flight: PASS"
    } elseif ($pf.overallStatus -eq "WARN") {
        Write-Inf "Pre-flight: WARN - $($pf.findings.Count) issue(s) found"
    } else {
        Write-Err "Pre-flight: FAIL - $($pf.findings.Count) issue(s) found"
    }
    foreach ($f in $pf.findings) {
        if ($f.level -eq "FAIL")     { Write-Err "$($f.title): $($f.detail)" }
        elseif ($f.level -eq "WARN") { Write-Inf "$($f.title): $($f.detail)" }
    }

    return $pf
}

function Get-AuthEventLogs {
    param([datetime]$TriggerTime, [datetime]$StartTime)
    Write-H "Collecting Event Logs"
    $events = @{
        schemaVersion  = "1.0"
        hostname       = $env:COMPUTERNAME
        timestamp      = (Get-Date).ToString("o")
        triggerTime    = $TriggerTime.ToString("o")
        collectionStart = $StartTime.ToString("o")
        captureStart   = $(if ($script:CaptureStartedAt -is [datetime]) { $script:CaptureStartedAt.ToString("o") } else { $null })
        triggered      = [bool]$script:TriggerFiredAt
        noTrigger      = [bool]$NoTrigger
        logs           = @{}
        logMeta        = @{}
    }

    # CAPI2 was enabled (and its log ceiling raised) before the capture started; it is read first, below.
    # Enable WLAN-AutoConfig Operational log if not already enabled
    try {
        $wlanLog = Get-WinEvent -ListLog "Microsoft-Windows-WLAN-AutoConfig/Operational" -ErrorAction SilentlyContinue
        if ($wlanLog -and -not $wlanLog.IsEnabled) {
            $wlanLog.IsEnabled = $true
            $wlanLog.SaveChanges()
            Write-Inf "WLAN-AutoConfig log enabled"
            # Tracked like the others, so Restore-SupplicantLogs below turns it off again.
            if (@($script:SupplicantLogsEnabled) -notcontains "Microsoft-Windows-WLAN-AutoConfig/Operational") {
                $script:SupplicantLogsEnabled = @($script:SupplicantLogsEnabled) + "Microsoft-Windows-WLAN-AutoConfig/Operational"
            }
        }
    } catch {}


    # Wait for events to flush
    Start-Sleep -Seconds 3

    # CAPI2 FIRST, and only for the capture window. It is the log that overwrites
    # itself fastest, so every second spent reading the others costs it events; its settings are put back
    # straight afterwards. It is read as structured details, not the placeholder message.
    $capiSince = if ($script:Capi2WindowStart) { $script:Capi2WindowStart } else { $TriggerTime.AddMinutes(-1) }
    $pfChecks  = if ($script:PreflightData) { $script:PreflightData.checks } else { $null }
    $c2 = Get-Capi2AuthWindow -Since $capiSince -TriggerTime $TriggerTime -Known (Get-Capi2KnownSet -Checks $pfChecks)
    $events.logs["CAPI2"]    = @($c2.events)
    $events.logMeta["CAPI2"] = $c2.meta
    if ($c2.meta.error) { Write-Inf "CAPI2 : query failed after retries ($($c2.meta.error))" }
    else { Write-OK "CAPI2 : $($c2.meta.returned) event(s) about the 802.1X certificates, of $($c2.meta.scanned) logged during the capture" }
    Restore-Capi2Log

    $logSources = [ordered]@{
        "EapHost"          = "Microsoft-Windows-EapHost/Operational"
        "RasTls"           = "Microsoft-Windows-EapMethods-RasTls/Operational"
        "WLAN-AutoConfig"  = "Microsoft-Windows-WLAN-AutoConfig/Operational"
        "Wired-AutoConfig" = "Microsoft-Windows-Wired-AutoConfig/Operational"
        "Schannel"         = "System"
    }
    # WLAN-AutoConfig events that name the network they concern (EventData field names verified on a real
    # box: 8000-8003 carry ProfileName + SSID, 11010 and 12011-12014 carry SSID). Recorded as profileName /
    # ssid so the report can tell which Wi-Fi profile was in use - the event MESSAGE has the same values
    # but behind translated labels, and an SSID containing spaces cannot be cut out of it reliably.
    $wlanConnIds = @(8000, 8001, 8002, 8003, 11000, 11001, 11002, 11004, 11005, 11010, 12011, 12012, 12013, 12014)

    foreach ($key in $logSources.Keys) {
        $logName = $logSources[$key]
        $collected = @()
        $filterHash = @{
            LogName   = $logName
            StartTime = $StartTime
        }
        if ($key -eq "Schannel") { $filterHash["ProviderName"] = "Schannel" }

        # Query with retries. Right after the service restarts / adapter bounces this run performs, an
        # ETW channel (owned by wlansvc/dot3svc) can briefly throw a TRANSIENT terminating error even
        # though it is enabled and full of events. The old code caught that, mislabeled it "not
        # available", and silently LOST those events. -ErrorAction SilentlyContinue makes the benign
        # "no events found" case return empty WITHOUT a throw (locale-independent - we never match
        # localized message text); only a real terminating error reaches the catch, which we retry,
        # then report accurately with the log's record count.
        # Per-log cap. The SUPPLICANT logs get more headroom than the chatty ones: a device that
        # re-authenticates repeatedly fills a 200-event cap in minutes, which silently shrank the
        # "24h" window to a few minutes and hid the repetition entirely. (CAPI2 is collected above,
        # for the capture window only.) The cap is REPORTED in $events.logMeta so the report can
        # label a truncated window honestly instead of claiming 24h.
        $maxEv = 1000
        $evts = $null; $qErr = $null
        for ($qtry = 1; $qtry -le 3; $qtry++) {
            try { $evts = @(Get-WinEvent -FilterHashtable $filterHash -MaxEvents $maxEv -ErrorAction SilentlyContinue); $qErr = $null; break }
            catch { $qErr = $_; Start-Sleep -Milliseconds 800 }
        }
        # Fallback for WLAN-AutoConfig - try the Analytic channel if Operational returned nothing.
        if ($null -ne $evts -and $evts.Count -eq 0 -and $key -eq "WLAN-AutoConfig") {
            try { $evts = @(Get-WinEvent -FilterHashtable @{ LogName = "Microsoft-Windows-WLAN-AutoConfig/Analytic"; StartTime = $StartTime } -MaxEvents $maxEv -ErrorAction SilentlyContinue) } catch {}
        }
        if ($qErr) {
            # Real error after retries: say what actually happened, not a misleading "not available".
            $lg = Get-WinEvent -ListLog $logName -ErrorAction SilentlyContinue
            if ($lg) { Write-Inf "$key : query failed after retries ($($qErr.Exception.Message)) - log is enabled with $($lg.RecordCount) records" }
            else     { Write-Inf "$key : channel not present" }
        } else {
            foreach ($e in $evts) {
                $msg = "$($e.Message)" -replace "`r`n"," " -replace "`n"," "
                # The NUMERIC level, never LevelDisplayName: that is translated ("Fehler" on German Windows),
                # so the report saw no errors at all and no reason code was extracted.
                $lvName = Get-EventLevelName $e.Level
                $evtObj = @{
                    timeCreated = $e.TimeCreated.ToString("o")
                    id          = $e.Id
                    level       = $lvName
                    message     = $msg.Substring(0, [Math]::Min(500, $msg.Length))
                    fromTrigger = ($e.TimeCreated -ge $TriggerTime)
                }
                # For the supplicant / EAP logs, extract the STRUCTURED reason code from the event XML
                # EventData - locale-independent (NEVER the translated message text).
                # Field/format verified against real captured event XML:
                #   EapHost id 2086          <Data Name='Reason Code'>  decimal (e.g. 2148073481 = 0x80090009)
                #   EapMethods-RasTls id 101 <Data Name='uint2'>        decimal (+ uint1 = EAP type; 13 = EAP-TLS)
                #   Wired/WLAN-AutoConfig    <Data Name='ReasonCode'>   hex     (e.g. 0x50006)
                # Normalized to a canonical 0xXXXXXXXX string (reasonHex). Only Error/Critical/Warning
                # events carry a real reason; the numeric guard also rejects the localized-text-in-
                # ReasonCode case (Wired id 15506) so no false code is emitted. The report decodes it.
                # The XML is parsed once per event, and only where a field is taken from it.
                $isReasonEvt = (($key -eq "EapHost" -or $key -eq "RasTls" -or $key -eq "WLAN-AutoConfig" -or $key -eq "Wired-AutoConfig") -and
                    ($lvName -eq "Error" -or $lvName -eq "Critical" -or $lvName -eq "Warning"))
                $isWlanConn = ($key -eq "WLAN-AutoConfig" -and ($wlanConnIds -contains [int]$e.Id))
                if ($isReasonEvt -or $isWlanConn) {
                    try {
                        $data = Get-EventDataMap -Xml $e.ToXml()
                        if ($isWlanConn) {
                            if ($data['ProfileName']) { $evtObj["profileName"] = $data['ProfileName'] }
                            if ($data['SSID'])        { $evtObj["ssid"]        = $data['SSID'] }
                        }
                        if ($isReasonEvt) {
                            $raw = $null
                            if     ($data.ContainsKey('Reason Code')) { $raw = $data['Reason Code'] }   # EapHost, decimal
                            elseif ($data.ContainsKey('ReasonCode'))  { $raw = $data['ReasonCode'] }    # AutoConfig, hex
                            elseif ($data.ContainsKey('uint2'))       { $raw = $data['uint2'] }         # RasTls, decimal
                            if ($raw) {
                                $rn = [int64]0
                                if     ($raw -match '^0x[0-9A-Fa-f]+$') { $rn = [Convert]::ToInt64($raw, 16) }
                                elseif ($raw -match '^\d+$')            { $rn = [int64]$raw }
                                if ($rn -ne 0) { $evtObj["reasonHex"] = ("0x{0:X8}" -f [uint32]($rn -band 0xFFFFFFFF)) }
                            }
                            if ($key -eq "RasTls" -and $data.ContainsKey('uint1') -and $data['uint1'] -match '^\d+$') {
                                $evtObj["eapTypeCode"] = [int]$data['uint1']
                            }
                        }
                    } catch {}
                }
                $collected += $evtObj
            }
            Write-OK "$key : $($collected.Count) events"
        }
        $events.logs[$key] = $collected
        # Report the cap that was applied, so the report can say "window truncated" rather than
        # claiming a 24h window it does not actually have (a chatty log returns only its newest slice).
        $events.logMeta[$key] = @{ maxEvents = $maxEv; returned = $collected.Count }
        if ($collected.Count -ge $maxEv) {
            Write-Inf "$key : hit the $maxEv-event cap - the collected window is shorter than 24h (high event rate)"
        }
    }

    # (CAPI2 was restored right after it was read - Restore-Capi2Log above.)
    Restore-SupplicantLogs

    return $events
}



# -- Setup -----------------------------------------------------------------------
if (-not (Test-Path $OutputDir)) { New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null }
$EtlFile        = Join-Path $OutputDir "8021x.etl"
$TxtFile        = Join-Path $OutputDir "8021x-packets.txt"
$script:RunTs   = Get-Date -Format "yyyy-MM-ddTHH-mm-ss"
$PreflightFile  = Join-Path $OutputDir "preflight-$($script:RunTs).json"
$EventsFile     = Join-Path $OutputDir "events-$($script:RunTs).json"
$PktmonJsonFile = Join-Path $OutputDir "pktmon-$($script:RunTs).json"   # structured decode of the .etl

Write-H "802.1X EAP-TLS Capture & Analysis Tool"
Write-Inf "Output directory : $OutputDir"
# A packets text an earlier run left stays until this run's export replaces it: an earlier failed upload may still need
# it, and a run that stops before the export leaves it. One that another program holds open could not be replaced, so
# the run stops here (v5.59), before it changes anything on the device - found after the capture, it would cost it.
if (Test-LeftoverTextHeld -Path $TxtFile) {
    Stop-AgentRun -Reason "A packets text from an earlier run ($TxtFile) cannot be replaced - another program may have it open - so the agent stops here: nothing was captured or sent." `
        -Advice "Close the program that has it open, then run the agent again. A code that works only once then needs a new consent link."
}

# -- Pre-flight scan -------------------------------------------------------------
$script:PreflightData = Invoke-PreFlight
# When and how the customer agreed (v5.22): the report shows it.
$script:PreflightData.consent = $script:ConsentInfo
$pfJson = $script:PreflightData | ConvertTo-Json -Depth 10 -Compress
$utf8NoBom = New-Object System.Text.UTF8Encoding $false
[System.IO.File]::WriteAllText($PreflightFile, $pfJson, $utf8NoBom)
Write-OK "Pre-flight saved : $PreflightFile"

# -- Enable CAPI2 logging before capture (needs to be on during auth attempt) -----
# From here until Get-AuthEventLogs reads them, CAPI2 and any supplicant log the agent turned on stay on. A run
# that stops in between turns them back: Stop-AgentRun before it exits, and the capture try's finally after
# Ctrl+C or an error during the capture.
Write-Inf "Enabling CAPI2 logging for capture..."
$script:Capi2WasDisabled  = $false
$script:Capi2OrigMaxBytes = $null
try {
    $script:Capi2Log = Get-WinEvent -ListLog "Microsoft-Windows-CAPI2/Operational" -ErrorAction SilentlyContinue
    if ($script:Capi2Log -and -not $script:Capi2Log.IsEnabled) {
        $script:Capi2Log.IsEnabled = $true
        $script:Capi2Log.SaveChanges()
        $script:Capi2WasDisabled = $true
        Write-OK "CAPI2 logging enabled"
    } else {
        Write-Inf "CAPI2 logging already enabled"
    }
} catch { Write-Inf "Could not enable CAPI2 logging: $_" }
# CAPI2's default log is 1 MB and overwrites itself. CAPI2 records every process's certificate work, so
# 1 MB is a few hundred events - real exports from customer devices spanned 4.5 SECONDS and 4 minutes - and
# the authentication's own events were overwritten long before the agent read them.
# Raise the ceiling for this capture only; Restore-Capi2Log puts the original back. Separate save, so a
# refused resize leaves CAPI2 enabled exactly as before.
try {
    $c2 = Get-WinEvent -ListLog "Microsoft-Windows-CAPI2/Operational" -ErrorAction SilentlyContinue
    if ($c2 -and $c2.MaximumSizeInBytes -lt 64MB) {
        $orig = $c2.MaximumSizeInBytes
        $c2.MaximumSizeInBytes = 64MB
        $c2.SaveChanges()
        $script:Capi2OrigMaxBytes = $orig
        Write-OK "CAPI2 log ceiling raised to 64 MB for the capture (was $([math]::Round($orig / 1MB, 1)) MB)"
    }
} catch { Write-Inf "CAPI2 log size could not be raised ($($_.Exception.Message)) - its events may be overwritten before they are read" }
# The capture window starts here: CAPI2 is read from this moment on, not for the past 24 hours.
$script:Capi2WindowStart = (Get-Date).AddSeconds(-2)

# -- Enable supplicant Operational logs before capture, so 802.1X auth events are
#    recorded during the attempt (Wired-AutoConfig is disabled by default, which is
#    why it previously read "not available" even with dot3svc running).
$script:SupplicantLogsEnabled = @()
foreach ($ln in @("Microsoft-Windows-Wired-AutoConfig/Operational",
                  "Microsoft-Windows-WLAN-AutoConfig/Operational",
                  "Microsoft-Windows-EapHost/Operational",
                  "Microsoft-Windows-EapMethods-RasTls/Operational")) {
    try {
        $lg = Get-WinEvent -ListLog $ln -ErrorAction SilentlyContinue
        # Track the ones WE enabled so we can restore them at the end (mirror the CAPI2 pattern).
        if ($lg -and -not $lg.IsEnabled) { $lg.IsEnabled = $true; $lg.SaveChanges(); $script:SupplicantLogsEnabled += $ln }
    } catch {}
}

# -- Check pktmon ----------------------------------------------------------------
Write-H "Checking Built-in Tools"
$pktmon = $null
# Resolve the NATIVE System32 dir. In a 32-bit PowerShell on 64-bit Windows, System32 is redirected
# to SysWOW64 (where pktmon.exe does NOT exist) - 'Sysnative' is Microsoft's documented alias to reach
# true System32 from a 32-bit process. 64-bit processes must use System32 (they cannot use Sysnative).
$pktmonNative = if (-not [Environment]::Is64BitProcess -and [Environment]::Is64BitOperatingSystem) {
    Join-Path $env:WINDIR "Sysnative\pktmon.exe"
} else {
    Join-Path $env:WINDIR "System32\pktmon.exe"
}
foreach ($c in @($pktmonNative, "pktmon", (Join-Path $env:WINDIR "System32\pktmon.exe"))) {
    try {
        $out = & $c help 2>&1
        if ($LASTEXITCODE -eq 0 -or $out -match "pktmon|capture") { $pktmon = $c; break }
    } catch {}
}
if (-not $pktmon -and (Test-Path $pktmonNative)) { $pktmon = $pktmonNative }
if (-not $pktmon) { Stop-AgentRun -Reason "pktmon.exe not found. Requires Windows 10 2004+ (build 19041) for etl2txt support. (If you launched 32-bit PowerShell, re-run in 64-bit PowerShell.)" -Files @($PreflightFile) }
Write-OK "pktmon: $pktmon"

# -- Capture ---------------------------------------------------------------------
if ($PcapFile -eq "") {

    # -- Capture Plan: state IN PLAIN LANGUAGE what this run will capture, and (the common
    #    point of confusion) that Windows keeps Wi-Fi OFF while a LAN cable is connected, so a
    #    docked machine cannot capture Wi-Fi. The agent has all it needs from pre-flight, so it
    #    explains the situation at the moment of use instead of relying on the operator to know it.
    if ($script:PreflightData -and $script:PreflightData.checks) {
        Write-H "Capture Plan"
        $ethUp          = [bool](@(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.PhysicalMediaType -match "802\.3" -and $_.Status -eq "Up" }).Count)
        $wlNow          = "$((Get-WirelessConnection).ssid)"
        $hasWlEapTls    = [bool](@($script:PreflightData.checks.wirelessProfiles | Where-Object { $_ -and $_.eapType -eq 13 }).Count)
        $hasWiredEapTls = Test-PlanWiredEapTls -Profiles $script:PreflightData.checks.wiredProfiles
        $wcm            = $script:PreflightData.checks.wcmMinimizeConnections
        $wifiSuppressed = $ethUp -and (-not $wlNow) -and ($wcm -ne 0)
        if ($wlNow) {
            $wlName = Get-WifiPlanName -Reported $wlNow -Profiles $script:PreflightData.checks.wirelessProfiles
            Write-OK  "On Wi-Fi$(if ($wlName) { " '$wlName'" }) - this run will capture the WIRELESS (Wi-Fi) authentication."
            if ($ethUp) { Write-Inf "Ethernet is also up; report focus follows -Target (default: auto)." }
        } elseif ($CaptureWireless -and -not $NoTrigger -and $ethUp -and $hasWlEapTls) {
            Write-OK  "On Ethernet, but -CaptureWireless is active - this run will briefly disable Ethernet,"
            Write-OK  "capture the WIRELESS (Wi-Fi) EAP-TLS authentication, then restore Ethernet (failsafe-guarded)."
        } elseif ($hasWlEapTls -and $wifiSuppressed) {
            Write-Inf "This device is on Ethernet, and Windows keeps Wi-Fi OFF while a LAN cable is connected."
            Write-Inf "==> This run captures the WIRED authentication only (Wi-Fi cannot come up while wired)."
            Write-Inf "==> To capture Wi-Fi (RaaS): unplug Ethernet and run again; OR re-run with -CaptureWireless"
            Write-Inf "    (auto: briefly disables Ethernet, with a failsafe); OR allow both by setting"
            Write-Inf "    fMinimizeConnections=0 (HKLM\SOFTWARE\Policies\Microsoft\Windows\WcmSvc\GroupPolicy) and rebooting."
        } elseif ($ethUp -and $hasWiredEapTls) {
            Write-OK  "On Ethernet - this run will capture the WIRED authentication."
            if ($hasWlEapTls) { Write-Inf "A Wi-Fi EAP-TLS profile also exists; to test Wi-Fi, run this while the device is on Wi-Fi (Ethernet unplugged)." }
        } elseif ($hasWlEapTls) {
            Write-Inf "Wi-Fi EAP-TLS profile present but Wi-Fi is not connected - the agent will try to bring it up and capture the WIRELESS authentication."
        } else {
            Write-Inf "Capturing whatever 802.1X authentication occurs on the active interface."
        }
        if ($Target -and $Target.ToLower().Trim() -eq "wireless" -and $wifiSuppressed -and -not $CaptureWireless) {
            Write-Inf "(-Target wireless requested, but Ethernet is holding Wi-Fi off - unplug Ethernet or use -CaptureWireless.)"
        }
    }

    Write-H "Starting Packet Capture (pktmon)"
    # Other tools may be using pktmon (Microsoft Defender for Endpoint does): save their filters before
    # touching it, so they can be put back afterwards.
    $script:PktmonOwnFilter = "IdentityInspector-EAPOL"
    $script:PktmonState = Save-PktmonState -Pktmon $pktmon -Dir $OutputDir -OwnFilter $script:PktmonOwnFilter
    Show-PktmonInUse -State $script:PktmonState
    # Everything from here to "Capture stopped" runs inside this try (left un-indented). Its finally stops
    # pktmon and puts the saved filters back even on Ctrl+C or an error. Its last line marks a capture that
    # finished: one that did not (Ctrl+C, an error) also gets the event logs turned back in the finally.
    $script:CaptureTryDone = $false; $script:FilterConfirmed = $false; $script:CaptureRunning = $false; $script:TextExported = $false
    try {
    # A click in this window must not pause the capture (QuickEdit); the finally puts it back.
    Disable-ConsoleQuickEdit
    & $pktmon stop          2>&1 | Out-Null
    & $pktmon filter remove 2>&1 | Out-Null
    # Capture ONLY 802.1X/EAPOL frames (EtherType 0x888E). Without a filter, pktmon records ALL traffic on
    # every NIC and the hex export balloons - a real capture produced a 1.9 GB text file that could not be
    # uploaded. The FULL EAPOL frame is kept (--pkt-size 0) so fragmented client certs still parse; only
    # non-EAPOL traffic is dropped. (Filter MATCHING was confirmed on a real 802.1X device.)
    # The capture must hold 802.1X frames only (v5.59), which is what the data notice names. The agent stops here,
    # before it captures anything, if the filter cannot be added or the filter list read back shows more than one
    # filter (pktmon records a frame that matches ANY filter). A list that shows none it can count proves nothing;
    # then the capture is sent only if the decoder finds nothing but 802.1X in it (after the capture, below).
    # Stop-AgentRun turns the event logs back; this try's finally stops pktmon and puts other tools' filters back.
    & $pktmon filter add $script:PktmonOwnFilter -d 0x888E 2>&1 | Out-Null
    $filterExit = $LASTEXITCODE
    $script:EapolFilterOn = ($filterExit -eq 0)
    $script:FilterConfirmed = $false
    $filterStop = $null
    if (-not $script:EapolFilterOn) {
        $filterStop = "pktmon could not set its 802.1X filter (EtherType 0x888E, exit code $filterExit)"
    } else {
        $nFilters = Get-PktmonFilterCount -ListText (& $pktmon filter list 2>&1 | Out-String)
        if ($nFilters -eq 1) { $script:FilterConfirmed = $true }
        elseif ($nFilters -gt 1) { $filterStop = "pktmon lists $nFilters filters where only its own 802.1X filter may be set" }
        else { Write-Inf "pktmon's filter list shows no filter the agent can count; the capture is checked for other frames when it stops." }
    }
    if ($filterStop) {
        Stop-AgentRun -Reason "$filterStop. The capture would then hold more than 802.1X frames, so the agent stops here: nothing was captured or sent." `
            -Advice "Tell your support engineer, with this message. Restarting the computer may clear it; a code that works only once then needs a new consent link." `
            -Files @($PreflightFile)
    }
    Write-OK "Filter: EAPOL only (EtherType 0x888E) - keeps the capture small"
    # Log size = one pktmon buffer per CPU core. pktmon writes fixed 16 MB buffers,
    # one per core that handled a frame plus one for the header, and the log holds only --file-size / 16
    # of them. The flat 64 MB of v4.82 held 4 (header + 3 cores), so an 8-core laptop lost every frame
    # its cores 3-7 handled (counted 24, wrote 7). With the EAPOL filter each buffer holds only a few KB
    # of frames, so this is a ceiling, not the file size: the exported text stays ~0.1-0.5 MB either way.
    # It is the FILTER, not this number, that stopped the 1.9 GB captures. No upper clamp: a clamp would
    # bring the same loss back on a big machine.
    $cpuCount = 0
    try { $cpuCount = [int](Get-CimInstance Win32_ComputerSystem -ErrorAction Stop).NumberOfLogicalProcessors } catch {}
    if ($cpuCount -lt 1) { $cpuCount = [Environment]::ProcessorCount }
    $capFileSize = [Math]::Max(64, 16 * ($cpuCount + 2))
    Write-Inf "pktmon log ceiling: $capFileSize MB (one 16 MB buffer for each of $cpuCount logical processors, plus header and spare)"
    & $pktmon start --capture --comp nics --pkt-size 0 --log-mode circular --file-size $capFileSize --file-name $EtlFile 2>&1 | Out-Null
    if ($LASTEXITCODE -ne 0) {
        Write-Inf "Falling back to basic capture mode..."
        & $pktmon start --capture --pkt-size 0 --log-mode circular --file-size $capFileSize --file-name $EtlFile 2>&1 | Out-Null
    }
    # Whether pktmon is capturing at all (v5.59). Without a capture there is nothing this run could confirm or send - a
    # trace in the folder would be an earlier run's - so the agent stops here, before the trigger touches the network.
    $script:CaptureRunning = ($LASTEXITCODE -eq 0)
    if (-not $script:CaptureRunning) {
        Stop-AgentRun -Reason "pktmon could not start the capture (exit code $LASTEXITCODE), so the agent stops here: nothing was captured or sent." `
            -Advice "Run the agent again; if it happens again, tell your support engineer, with this message. A code that works only once then needs a new consent link." `
            -Files @($PreflightFile)
    }
    # For the report (v5.50): the capture's own start, so it can tell what Windows logged while the capture ran - also on a
    # -NoTrigger run, whose trigger time is stamped when the logs are collected, after the capture.
    $script:CaptureStartedAt = Get-Date
    Write-OK "Capture started -> $EtlFile"

    # -- -CaptureWireless: temporarily disable wired NIC(s) so Wi-Fi can come up for capture, guarded
    #    by a self-healing failsafe. One-off and remote-safe. Skipped under -NoTrigger.
    $cwWired = @(); $cwTask = $null; $wifiCameUpFromEthDisable = $false
    if ($CaptureWireless -and -not $NoTrigger) {
        $wifiHw  = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.PhysicalMediaType -match "802\.11" -and $_.Status -ne "Not Present" })
        $hasWl   = [bool](@($script:PreflightData.checks.wirelessProfiles | Where-Object { $_ -and $_.eapType -eq 13 }).Count)
        $upWired = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.PhysicalMediaType -match "802\.3" -and $_.Status -eq "Up" })
        if ($wifiHw.Count -eq 0 -or -not $hasWl) {
            Write-Err "-CaptureWireless needs a Wi-Fi adapter and a Wi-Fi EAP-TLS profile; capturing normally instead."
        } elseif ($upWired.Count -eq 0) {
            Write-Inf "-CaptureWireless: no active wired adapter to disable - Wi-Fi is not suppressed; capturing normally."
        } else {
            $names = ($upWired | ForEach-Object { $_.Name }) -join ', '
            Write-Host ""
            Write-Host "  ================================================================" -ForegroundColor Yellow
            Write-Host "  -CaptureWireless : WIRED ADAPTER WILL BE TEMPORARILY DISABLED"     -ForegroundColor Yellow
            Write-Host "  ================================================================" -ForegroundColor Yellow
            Write-Host "  Windows keeps Wi-Fi off while a LAN cable is connected. To capture" -ForegroundColor Yellow
            Write-Host "  Wi-Fi this run will:"                                              -ForegroundColor Yellow
            Write-Host "    1. Arm a failsafe (re-enables ALL adapters in 5 min no matter what)." -ForegroundColor Yellow
            Write-Host "    2. Disable wired adapter(s): $names"                             -ForegroundColor Yellow
            Write-Host "    3. Capture the Wi-Fi (EAP-TLS) authentication."                  -ForegroundColor Yellow
            Write-Host "    4. Re-enable the wired adapter(s) and upload."                   -ForegroundColor Yellow
            Write-Host ""                                                                    -ForegroundColor Yellow
            Write-Host "  If you are connected REMOTELY over Ethernet, your session WILL"    -ForegroundColor Yellow
            Write-Host "  drop for ~30-90s and reconnect once Ethernet is restored."         -ForegroundColor Yellow
            Write-Host "  ================================================================" -ForegroundColor Yellow
            $proceed = [bool]$AcceptConsent
            if (-not $proceed) {
                $ans = Read-Host "  Type YES to disable Ethernet and capture Wi-Fi (anything else = skip)"
                $proceed = ($ans -eq "YES")
            }
            if ($proceed) {
                $cwTask = Register-NetFailsafe -Minutes 5
                if (-not $cwTask) {
                    Write-Err "Could not arm the network failsafe - NOT disabling Ethernet (unsafe). Capturing normally."
                } else {
                    Write-OK  "Failsafe armed: all adapters auto-re-enable in 5 min if this run is interrupted."
                    $cwWired = $upWired
                    Write-Inf "Disabling wired adapter(s) now - a remote session will drop and reconnect shortly..."
                    foreach ($a in $cwWired) { try { Disable-NetAdapter -Name $a.Name -Confirm:$false -ErrorAction SilentlyContinue } catch {} }
                    Start-Sleep -Seconds 3
                    # Escalation: if disabling Ethernet already brought Wi-Fi up (OS auto-connect), we
                    # have our handshake - skip the wlansvc restart + bounce below so we don't fire extra
                    # redundant re-auths. On a FAILING auth 'connected' never confirms, so we fall through
                    # and still capture via the standard triggers (more handshakes, but guaranteed capture).
                    # v5.48: only the EAP-TLS profiles' networks (Get-TriggerTargets) - and the unreadable profiles', which
                    # may be the one in use - recognised with NLA's " 2" stripped.
                    $cwT = Get-TriggerTargets -Profiles $script:PreflightData.checks.wirelessProfiles
                    $tgtSsids = @(@($cwT.Ssids) + @($cwT.Unreadable))
                    $cwCur = ""
                    for ($w = 0; $w -lt 15; $w++) {
                        $cwCur = "$((Get-WirelessConnection).ssid)"
                        if ($cwCur -and @($tgtSsids | Where-Object { Compare-SsidName -Reported $cwCur -ProfileSsid $_ }).Count -gt 0) { $wifiCameUpFromEthDisable = $true; break }
                        Start-Sleep -Seconds 1
                    }
                    if ($wifiCameUpFromEthDisable) {
                        Write-OK  "Wi-Fi came up on '$cwCur' after disabling Ethernet - capturing that handshake (skipping extra re-auth triggers)."
                    } else {
                        Write-Inf "Wi-Fi not confirmed connected yet - will use the standard re-auth triggers to bring it up."
                    }
                }
            } else {
                Write-Inf "-CaptureWireless skipped by operator - capturing normally."
            }
        }
    }

    if ($wifiCameUpFromEthDisable) {
        # Wi-Fi already came up from the -CaptureWireless Ethernet disable; its handshake is being
        # captured, so no further trigger is needed (this is the escalation win: one clean handshake).
    } elseif (-not $NoTrigger) {
        Write-H "Triggering 802.1X Re-authentication"

        # Detect what this device can actually do, so we only restart relevant
        # services and don't pretend to trigger wireless on a box with no Wi-Fi.
        $wlanSvc  = Get-Service -Name "wlansvc" -ErrorAction SilentlyContinue
        $dot3Svc  = Get-Service -Name "dot3svc" -ErrorAction SilentlyContinue
        $eapSvc   = Get-Service -Name "EapHost" -ErrorAction SilentlyContinue
        $wifiNic  = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.PhysicalMediaType -match "802\.11" })
        $wiredNic = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.PhysicalMediaType -match "802\.3" })
        $canWireless = ($wifiNic.Count -gt 0)  -and ($null -ne $wlanSvc)
        $canWired    = ($wiredNic.Count -gt 0) -and ($null -ne $dot3Svc)
        $hasProfile  = [bool]$script:PreflightData.hasProfile
        # -Target scoping: 'wired' triggers only the wired NIC, 'wireless' only Wi-Fi, 'auto' both.
        $tgt         = "$($script:PreflightData.target)"
        $doWired     = $canWired    -and ($tgt -ne "wireless")
        $doWireless  = $canWireless -and ($tgt -ne "wired")

        if (-not $canWireless -and -not $canWired) {
            Write-Err "No 802.1X-capable interface detected on this device:"
            if ($wifiNic.Count -eq 0)  { Write-Err "  - no wireless adapter present" }
            if ($null -eq $wlanSvc)    { Write-Err "  - WLAN AutoConfig (wlansvc) not available" }
            if ($wiredNic.Count -eq 0) { Write-Err "  - no wired adapter present" }
            if ($null -eq $dot3Svc)    { Write-Err "  - Wired AutoConfig (dot3svc) not available" }
            Write-Inf "Capturing anyway to confirm that no authentication occurs."
        } elseif (-not $hasProfile) {
            Write-Err "No 802.1X profile is configured on this device."
            Write-Inf "The supplicant has nothing to authenticate, so no auth will occur."
            Write-Inf "Capturing anyway for confirmation - configure a profile (Intune) to test a real attempt."
        }
        if ($doWireless) {
            foreach ($mp in @(Get-ManualWifiProfiles -Profiles $script:PreflightData.checks.wirelessProfiles)) {
                Write-Err "Wi-Fi profile '$mp' is set to connect manually. After the Wi-Fi restart below, Windows will not reconnect to it by itself, so this capture may hold no login for it."
                Write-Inf "  To capture it: start the agent with -NoTrigger and connect to '$mp' by hand when it says so, or set the profile to connect automatically."
            }
        }

        # Capture the current Wi-Fi association BEFORE restarting wlansvc. The restart drops the
        # association for several seconds, so reading it afterwards would wrongly show "not connected".
        $preWifi = if ($canWireless) { Get-WirelessConnection } else { @{ ssid = ""; locationBlocked = $false } }

        # Stamp the REAL moment the trigger fires. This used to be reconstructed after the whole run
        # as (now - TimeoutSeconds), which is the capture window, NOT the trigger - so every event's
        # `fromTrigger` flag was wrong whenever the trigger block took longer than the capture wait
        # (an adapter bounce can take minutes). Analysis that leaned on `fromTrigger` was misled.
        $script:TriggerFiredAt = (Get-Date).AddSeconds(-2)
        # The moment the WLAN service restarts (v5.50): the Wi-Fi waits below judge what Windows did
        # after it - a connection logged during the EapHost and dot3svc restarts before it is no "Windows reconnected".
        $script:WlanRestartAt = $null

        # EapHost underpins EAP for both wired and wireless
        if ($eapSvc) {
            Write-Inf "Restarting EapHost..."
            try { Restart-Service -Name "EapHost" -Force -ErrorAction SilentlyContinue } catch {}
        }
        if ($doWired) {
            Write-Inf "Restarting dot3svc (wired)..."
            try { Restart-Service -Name "dot3svc" -Force -ErrorAction SilentlyContinue } catch {}
        } elseif ($canWired -and $tgt -eq "wireless") {
            Write-Inf "Skipping wired trigger (-Target wireless)."
        } elseif ($wiredNic.Count -gt 0) {
            Write-Inf "Wired adapter present but dot3svc unavailable - skipping wired trigger."
        }
        if ($doWireless) {
            Write-Inf "Restarting wlansvc (wireless)..."
            $script:WlanRestartAt = (Get-Date).AddSeconds(-1)
            try { Restart-Service -Name "wlansvc" -Force -ErrorAction SilentlyContinue } catch {}
        } elseif ($canWireless -and $tgt -eq "wired") {
            Write-Inf "Skipping wireless trigger (-Target wired)."
        } elseif ($null -ne $wlanSvc -and $wifiNic.Count -eq 0) {
            Write-Inf "No wireless adapter present - skipping wireless trigger."
        }

        # Wait for the relevant supplicant service to come back up before the
        # countdown - the auth happens right after the interface reconnects.
        $waitSvc = if ($doWireless) { "wlansvc" } elseif ($doWired) { "dot3svc" } else { $null }
        if ($waitSvc) {
            Write-Inf "Waiting for $waitSvc to come back up..."
            $svcWait = 0
            while ($svcWait -lt 20) {
                Start-Sleep -Seconds 1; $svcWait++
                $svc = Get-Service -Name $waitSvc -ErrorAction SilentlyContinue
                if ($svc -and $svc.Status -eq "Running") { Write-OK "$waitSvc is running"; break }
            }
            if ($hasProfile) {
                Write-OK "Services restarted - 802.1X auth should begin shortly"
            } else {
                Write-OK "Services restarted (no profile configured - no auth expected)"
            }
        } else {
            Write-Inf "No 802.1X supplicant to wait on - proceeding straight to capture."
        }

        # Wireless capture path. The wlansvc restart above drops and re-establishes the association
        # (auto-connect), which re-authenticates the target SSID - the reliable capture path. So we
        # first POLL for the adapter to re-associate (it was just torn down), and only fall back to an
        # explicit connect if it does NOT come back on a target SSID AND the target is in range - we
        # never knock the machine off a working network to chase an out-of-range lab SSID.
        # Skipped when the target is explicitly wired.
        if ($doWireless) {
            try {
                # v5.48: the EAP-TLS profiles one by one - the nested list let every profile through.
                $tgt = Get-TriggerTargets -Profiles $script:PreflightData.checks.wirelessProfiles
                if (@($tgt.Profiles).Count -ge 1) {
                    # The profiles that could not be read count as possible targets (their type is unknown, one may be the
                    # profile in use - as every profile did before v5.48), never as "another network". Windows' log names a
                    # target by its SSID or its profile name (a
                    # narrower rule for them was tried and dropped: it made the profile in use invisible when its name
                    # was not its SSID). v5.50:
                    # SSIDs and profile names are two lists - an SSID is compared with SSIDs, a profile
                    # name with profile names; a profile that could not be read is known by its name only, which stands in
                    # for its SSID too. $learntAll = the SSIDs Windows' log tied to a target; $seenProfAll / $seenSsidAll = the
                    # targets its events named as their profile / by the SSID alone - all since the
                    # trigger.
                    $profSsids = @(@($tgt.Ssids) + @($tgt.Unreadable))
                    $tgtProfs  = @(@($tgt.Profiles) + @($tgt.Unreadable))
                    $learntAll = @(); $seenProfAll = @(); $seenSsidAll = @(); $othersAll = @()
                    # Poll for re-association after the restart tore the connection down. Exit as soon
                    # as EITHER signal says we are done, and give NLA time to catch up (it lags 10-30s
                    # behind an association - a 12s poll routinely expired first, reported "not
                    # connected", and sent the agent straight to a destructive adapter bounce).
                    #   (a) NLA reports a name matching a profile SSID (suffix-tolerant), or
                    #   (b) the supplicant LOGGED an 802.1X success since the trigger (authoritative).
                    # v5.42: every wait below is timed by the clock, not counted in passes - a pass costs what its
                    # queries cost, and counted passes turned 20 + 25 + 15 s into ~4 minutes in a test run.
                    # v5.48: only the targets' own login or
                    # connection counts as "we already have our handshake" - a hotspot's 8001 is not one. The wait does not
                    # end because another network connected (with two Wi-Fi adapters the target's start can be logged after
                    # the other adapter's connection), and a target login still running at 20 s is waited for, up to 45 s:
                    # a slow login is what is being investigated, and the adapter restart below would cut it off.
                    $assocSsid = $null; $recentAuthSuccess = $false; $att = $null; $lastReadOk = $false
                    # v5.50: from the WLAN service restart, not from the trigger - a connection logged
                    # during the EapHost and dot3svc restarts before it is not what Windows did after it.
                    $firstSince = if ($script:WlanRestartAt -is [datetime]) { $script:WlanRestartAt } else { $script:TriggerFiredAt }
                    $pollStart = Get-Date; $pollEnd = $pollStart.AddSeconds(20); $pollHard = $pollStart.AddSeconds(45)
                    while ((Get-Date) -lt $pollEnd -or ($att -and $att.open -and (Get-Date) -lt $pollHard)) {
                        $c = Get-WirelessConnection
                        if ($c.ssid) {
                            $assocSsid = $c.ssid
                            # Only a readable EAP-TLS profile's SSID, or one Windows' log tied to a target, ends the wait: an
                            # unreadable profile's name is a guess at its SSID, so Windows' log decides
                            # (NLA's "Guest" ended the wait on an unreadable profile
                            # NAMED "Guest" while the log had another profile's connection to it).
                            $sure = @($tgt.Ssids) + @($learntAll)
                            if (@($sure | Where-Object { Compare-SsidName -Reported $c.ssid -ProfileSsid $_ }).Count -gt 0) { break }
                        }
                        # A read that failed keeps the last good one: it must not end the
                        # extension for a login still running, nor forget another network or an 802.1X start.
                        $r = Get-WlanAttemptSince -Since $firstSince -Ssids $profSsids -Profiles $tgtProfs
                        $lastReadOk = [bool]$r
                        if ($r) {
                            $att = $r
                            $learntAll = @(@($learntAll) + @($r.learnt) | Where-Object { $_ } | Select-Object -Unique)
                            $seenProfAll = @(@($seenProfAll) + @($r.seenProfiles) | Where-Object { $_ } | Select-Object -Unique)
                            $seenSsidAll = @(@($seenSsidAll) + @($r.seenSsids) | Where-Object { $_ } | Select-Object -Unique)
                            $othersAll   = @(@($othersAll) + @($r.others) | Where-Object { $_ } | Select-Object -Unique)
                        }
                        if ($att -and $att.succeeded) { $recentAuthSuccess = $true; break }
                        Start-Sleep -Seconds 1
                    }
                    # Windows' log naming ANOTHER network rules out the "was on target" shortcut: the device is there (NLA's
                    # name cannot say so - it may be a domain name). The adapter restart is due only when a
                    # target was tried too (v5.50, below).
                    $onOther  = if ($att -and $att.other) { $att.other } else { $null }
                    $eapTried = [bool]($att -and $att.eap)
                    # A name is a target's when it is a readable EAP-TLS profile's SSID, an unreadable profile's name, or an
                    # SSID Windows' log tied to one of them (an unreadable profile's SSID was not
                    # recognised) - never a readable profile's name (a profile name need not be
                    # its SSID); only a readable EAP-TLS profile's SSID says that EAP-TLS ran there.
                    # A name Windows' log gave to another profile's connection is that connection, not a target's network - any of
                    # them, on any adapter.
                    $known = @(@($profSsids) + @($learntAll) | Where-Object { $othersAll -notcontains "$_" })
                    $readSsids = @($tgt.Ssids)
                    $wasOnTarget = ($preWifi.ssid -and @($known | Where-Object { Compare-SsidName -Reported $preWifi.ssid -ProfileSsid $_ }).Count -gt 0)
                    $nowOnTarget = ($assocSsid  -and @($known | Where-Object { Compare-SsidName -Reported $assocSsid  -ProfileSsid $_ }).Count -gt 0)
                    $wasReadable = ($preWifi.ssid -and @($readSsids | Where-Object { Compare-SsidName -Reported $preWifi.ssid -ProfileSsid $_ }).Count -gt 0)
                    $nowReadable = ($assocSsid  -and @($readSsids | Where-Object { Compare-SsidName -Reported $assocSsid  -ProfileSsid $_ }).Count -gt 0)
                    if ($nowOnTarget -and $nowReadable) {
                        Write-OK "Re-associated to target Wi-Fi '$assocSsid' - the EAP-TLS handshake is being captured."
                    } elseif ($nowOnTarget) {
                        Write-OK "Wi-Fi is on '$assocSsid', the network of a profile the agent could not read - no adapter restart."
                    } elseif ($recentAuthSuccess -and $att.ok8021x) {
                        Write-OK "802.1X already re-authenticated successfully after the restart (WLAN-AutoConfig logged success) - no adapter bounce needed."
                    } elseif ($recentAuthSuccess) {
                        Write-OK "Wi-Fi already reconnected to '$($att.okNet)' after the restart (WLAN-AutoConfig logged it) - no adapter bounce needed."
                    } elseif ($wasOnTarget -and -not $onOther) {
                        # v5.58: what Windows logged since the restart - a login that already failed is not "re-authenticating".
                        # Read once more so the line covers the whole wait (the loop's last read is up to a second old); nothing
                        # is decided from this read.
                        $fin = Get-WlanAttemptSince -Since $firstSince -Ssids $profSsids -Profiles $tgtProfs
                        $ln = Get-WasOnTargetLine -Attempt $(if ($fin) { $fin } else { $att }) -LastReadOk ([bool]$fin) -Ssid "$($preWifi.ssid)" -Readable ([bool]$wasReadable) -Seconds ([int][Math]::Round(((Get-Date) - [datetime]$firstSince).TotalSeconds))
                        if ($ln.Ok) { Write-OK $ln.Text } else { Write-Inf $ln.Text }
                    } elseif ($onOther -and -not $att.started -and $lastReadOk) {
                        # v5.50: Windows reconnected to another network by itself and did
                        # not even try a target. Its own auto-connect chose that network a moment ago, and an adapter restart
                        # runs the same choice again - it drops a working connection a second time and rarely brings the
                        # EAP-TLS network (netsh never takes a device off a network it is on). Before v5.48 the agent did not
                        # restart here either, but only because a bug counted every profile as a target. A target that was
                        # tried keeps the restart: a failing login gets another attempt. So does a last read that
                        # failed: a target attempt after the last good read would be unseen.
                        # The advice works with the next run, which restarts the WLAN service again: a profile set to connect
                        # manually is never reconnected by Windows, and a network Windows prefers is chosen again.
                        $tgtList = (@($tgt.Ssids) | ForEach-Object { "'$_'" }) -join " or "
                        $manualTgt = @(Get-ManualWifiProfiles -Profiles $script:PreflightData.checks.wirelessProfiles | Where-Object { @($tgt.Profiles) -contains "$_" })
                        Write-Inf "Windows reconnected to '$onOther' by itself and did not try this device's EAP-TLS network - no adapter restart: Windows would most likely choose '$onOther' again."
                        if ($manualTgt.Count) {
                            $manList = ($manualTgt | ForEach-Object { "'$_'" }) -join " and "
                            Write-Inf "Windows does not reconnect $manList by itself: the profile is set to connect manually. To capture its login, run the agent with -NoTrigger and connect to it by hand when it says so, or set the profile to connect automatically."
                        } else {
                            Write-Inf "To capture the EAP-TLS login, turn '$onOther' off (or stop Windows from connecting to it automatically) and run the agent again - or run it with -NoTrigger and connect to $tgtList by hand when it says so."
                        }
                        # For the report (v5.50): what Windows chose, so it can say why the capture holds no EAP-TLS login.
                        $sinceRec = ([datetime]$firstSince).ToString("o")
                        $script:PreflightData.wifiTriggerResult = @{ attempted = $true; associated = $true; otherNetwork = "$onOther"; targetTried = $false; restartSkipped = $true; since = $sinceRec }
                        try {
                            $pfJsonS = $script:PreflightData | ConvertTo-Json -Depth 10 -Compress
                            [System.IO.File]::WriteAllText($PreflightFile, $pfJsonS, (New-Object System.Text.UTF8Encoding $false))
                        } catch {}
                    } else {
                        # Not on a target SSID after the wlansvc restart. On Win11 with Location Services
                        # OFF (common on managed devices), user/app-initiated Wi-Fi connect and
                        # ALL Wi-Fi scan/query (netsh wlan connect/show, WlanScan, WlanQueryInterface) are
                        # gated -> "Access is denied". But the OS's OWN auto-connect is NOT Location-gated
                        # (proven: these devices auto-connect their EAP-TLS SSID with Location off). So force
                        # the OS to re-run auto-connect by BOUNCING the Wi-Fi adapter (Disable/Enable-
                        # NetAdapter - plain cmdlets, no netsh, no Location). On an Ethernet-tethered box the
                        # wired link keeps remote access up while the Wi-Fi re-associates and does EAP-TLS.
                        $onNet = if ($onOther) { "connected to '$onOther'" } elseif ($assocSsid) { "connected to '$assocSsid'" } elseif ($preWifi.ssid) { "was on '$($preWifi.ssid)'" } else { "Wi-Fi not connected" }
                        $wAdapter = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.PhysicalMediaType -match "802\.11" -and $_.Status -ne "Not Present" })
                        if ($wAdapter.Count -ge 1) {
                            $wn = $wAdapter[0].Name
                            Write-Inf "Wi-Fi not on a target SSID ($onNet). Bouncing adapter '$wn' to force OS auto-connect (Location-independent)..."
                            try {
                                Disable-NetAdapter -Name $wn -Confirm:$false -ErrorAction SilentlyContinue
                                Start-Sleep -Seconds 3
                                Enable-NetAdapter  -Name $wn -Confirm:$false -ErrorAction SilentlyContinue
                            } catch {}
                            # Fire ONE trigger at a time. The bounce alone usually re-associates; running
                            # netsh wlan connect in the same breath produced a second, unnecessary auth.
                            # The wait ends early once the attempt the bounce started has ended (v5.42) - counted
                            # from after the adapter is back, so the attempt the disable cut off does not count.
                            # v5.48: $assoc = Wi-Fi came up at all (the netsh fallback stays for no connection at all - it
                            # never takes the device off a network it is on); $onTgt = on a target network, $otherNet =
                            # Windows' log names another network. Windows' log decides; NLA's name
                            # only when the log cannot be read - it shows the FIRST Wi-Fi adapter that is up, which on a
                            # device with two is the other one while this one restarts.
                            $bounceAt = Get-Date
                            $assoc = $false; $onTgt = $false; $otherNet = $null; $att = $null; $okAtt = $null; $nlaName = $null
                            $pollEnd = $bounceAt.AddSeconds(25); $pollHard = $bounceAt.AddSeconds(45)
                            while ((Get-Date) -lt $pollEnd -or ($att -and $att.open -and (Get-Date) -lt $pollHard)) {
                                Start-Sleep -Seconds 1
                                $r = Get-WlanAttemptSince -Since $bounceAt -Ssids $profSsids -Profiles $tgtProfs
                                if ($r) {
                                    $att = $r
                                    $learntAll = @(@($learntAll) + @($r.learnt) | Where-Object { $_ } | Select-Object -Unique)
                                    $seenProfAll = @(@($seenProfAll) + @($r.seenProfiles) | Where-Object { $_ } | Select-Object -Unique)
                                    $seenSsidAll = @(@($seenSsidAll) + @($r.seenSsids) | Where-Object { $_ } | Select-Object -Unique)
                                    $othersAll   = @(@($othersAll) + @($r.others) | Where-Object { $_ } | Select-Object -Unique)
                                    if ($att.eap) { $eapTried = $true }
                                    if ($att.succeeded) { $assoc = $true; $onTgt = $true; $okAtt = $att; break }
                                    if ($att.other) { $assoc = $true; $otherNet = $att.other; break }
                                    if ($att.ended) { break }
                                } else {
                                    # A read that failed still asks NLA: a connection it shows keeps
                                    # netsh away; $att keeps the last good read for the extension. With Location on,
                                    # Get-WirelessConnection may take the name from netsh, which can list it while Windows is
                                    # still authenticating (its state line is translated, so it cannot be told apart) - Windows is
                                    # connecting then, and netsh wlan connect would cut that attempt off too.
                                    $c = Get-WirelessConnection
                                    if ($c.ssid) {
                                        $known = @($profSsids) + @($learntAll)
                                        $assoc = $true; $nlaName = $c.ssid
                                        $onTgt = (@($known | Where-Object { Compare-SsidName -Reported $c.ssid -ProfileSsid $_ }).Count -gt 0); break
                                    }
                                }
                            }
                            # Last resort when the bounce brought no connection - nothing at all, or a login that
                            # failed (a second failed attempt is more data). WlanConnect (native) is not
                            # Location-gated per MS docs; single-profile case only. A profile that could not be read may be
                            # the one in use, and netsh would take the device to another network
                            # (before v5.48 netsh never ran on a device with two profiles) - so no netsh once one showed up:
                            # Windows' log named it since the trigger, or NLA showed its name before or since. Not merely
                            # because one exists (v5.50): devices carry profiles netsh cannot export
                            # and never use (2 of 13 on a real one), and that left a profile set to connect manually with no
                            # login to capture. Its name stands in for its SSID, so a network name counts only when it is not a
                            # readable EAP-TLS profile's SSID: that is the readable profile's network
                            # (an unreadable profile named like the readable one's SSID kept netsh away from the readable one).
                            # An event that names its profile says which profile it was.
                            $unreadSeen = $false
                            foreach ($u in @($tgt.Unreadable)) {
                                if ($seenProfAll -contains $u) { $unreadSeen = $true; break }
                                if ($seenSsidAll -contains $u -and @($tgt.Ssids) -notcontains $u) { $unreadSeen = $true; break }
                                foreach ($nm in @($preWifi.ssid, $assocSsid, $nlaName)) {
                                    if (-not $nm -or -not (Compare-SsidName -Reported $nm -ProfileSsid $u)) { continue }
                                    # A name Windows' log gave to another profile's connection is that connection
                                    # (it kept netsh away from the readable profile).
                                    if (@($othersAll | Where-Object { Compare-SsidName -Reported $nm -ProfileSsid $_ }).Count -gt 0) { continue }
                                    if (@($tgt.Ssids | Where-Object { Compare-SsidName -Reported $nm -ProfileSsid $_ }).Count -eq 0) { $unreadSeen = $true; break }
                                }
                                if ($unreadSeen) { break }
                            }
                            if (-not $assoc -and @($tgt.Profiles).Count -eq 1 -and -not $unreadSeen) {
                                $tgtName = @($tgt.Profiles)[0]
                                Write-Inf "The adapter restart brought no connection - asking Windows to connect to '$tgtName'..."
                                $netshAt = Get-Date
                                netsh wlan connect name="$tgtName" 2>$null | Out-Null
                                $att = $null
                                $pollEnd = $netshAt.AddSeconds(15); $pollHard = $netshAt.AddSeconds(35)
                                while ((Get-Date) -lt $pollEnd -or ($att -and $att.open -and (Get-Date) -lt $pollHard)) {
                                    Start-Sleep -Seconds 1
                                    $r = Get-WlanAttemptSince -Since $netshAt -Ssids $profSsids -Profiles $tgtProfs
                                    if ($r) {
                                        $att = $r
                                        $learntAll = @(@($learntAll) + @($r.learnt) | Where-Object { $_ } | Select-Object -Unique)
                                        if ($att.eap) { $eapTried = $true }
                                        if ($att.succeeded) { $assoc = $true; $onTgt = $true; $okAtt = $att; break }
                                        if ($att.other) { $assoc = $true; $otherNet = $att.other; break }
                                        if ($att.ended) { break }
                                    } else {
                                        $c = Get-WirelessConnection
                                        if ($c.ssid) {
                                            $known = @($profSsids) + @($learntAll)
                                            $assoc = $true; $nlaName = $c.ssid
                                            $onTgt = (@($known | Where-Object { Compare-SsidName -Reported $c.ssid -ProfileSsid $_ }).Count -gt 0); break
                                        }
                                    }
                                }
                            }
                            # Only a readable EAP-TLS profile's SSID says that EAP-TLS ran - also when Windows' log names the
                            # network (v5.50: a logged 802.1X login of a profile the agent could not
                            # read was announced as the EAP-TLS handshake).
                            $nlaReadable = ($nlaName -and @($tgt.Ssids | Where-Object { Compare-SsidName -Reported $nlaName -ProfileSsid $_ }).Count -gt 0)
                            $okReadable  = ($okAtt -and "$($okAtt.okNet)" -and @($tgt.Ssids | Where-Object { Compare-SsidName -Reported "$($okAtt.okNet)" -ProfileSsid $_ }).Count -gt 0)
                            if ($onTgt -and $okAtt -and -not $okAtt.ok8021x) {
                                Write-OK "Wi-Fi reconnected to '$($okAtt.okNet)' (WLAN-AutoConfig logged it)."
                            } elseif ($onTgt -and $okAtt -and -not $okReadable) {
                                Write-OK "Wi-Fi re-associated to '$($okAtt.okNet)', the network of a profile the agent could not read - its 802.1X login is in the capture."
                            } elseif ($onTgt -and -not $okAtt -and $nlaName -and -not $nlaReadable) {
                                Write-OK "Wi-Fi reconnected to '$nlaName', the network of a profile the agent could not read."
                            } elseif ($onTgt) {
                                Write-OK "Wi-Fi re-associated - the EAP-TLS handshake is being captured."
                            } elseif ($otherNet -and $eapTried) {
                                # 802.1X began on a target before Windows fell back - those frames are in the capture; a
                                # connection that failed before 802.1X (8000 -> 8002) has none.
                                Write-Inf "Windows tried this device's 802.1X network first - that attempt is in the capture - and then connected to '$otherNet'."
                            } elseif ($otherNet) {
                                Write-Inf "Wi-Fi connected to '$otherNet', which is not one of this device's EAP-TLS networks - there is no EAP-TLS login on it to capture."
                            } elseif ($assoc) {
                                Write-OK "Wi-Fi re-associated."
                            } else {
                                # Wi-Fi would not come up. Record the empirical result + the (read-only) minimize
                                # policy so the REPORT can name the cause and remediation, then re-write the
                                # pre-flight file (uploaded at the end) so the report can render the finding.
                                $wiredUp = [bool](@(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.PhysicalMediaType -match "802\.3" -and $_.Status -eq "Up" }).Count)
                                $fmv     = $script:PreflightData.checks.wcmMinimizeConnections
                                # v5.38: what Windows logged since the trigger decides the line below - and tells the
                                # report that Wi-Fi was up enough to try 802.1X (then Ethernet did not hold it off).
                                $wlanCounts = Get-WlanTriggerCounts -Since $script:TriggerFiredAt
                                $script:PreflightData.wifiTriggerResult = @{ attempted = $true; associated = $false; wiredUp = $wiredUp; fMinimizeConnections = $fmv }
                                if ($null -ne $wlanCounts) {
                                    $script:PreflightData.wifiTriggerResult.connectionsStarted = $wlanCounts.connections
                                    $script:PreflightData.wifiTriggerResult.loginsStarted      = $wlanCounts.started
                                }
                                try {
                                    $pfJson2 = $script:PreflightData | ConvertTo-Json -Depth 10 -Compress
                                    [System.IO.File]::WriteAllText($PreflightFile, $pfJson2, (New-Object System.Text.UTF8Encoding $false))
                                } catch {}
                                $fmTxt = if ($fmv -eq 0) { "allowed (fMinimizeConnections=0)" } elseif ($null -eq $fmv) { "default (minimize)" } else { "fMinimizeConnections=$fmv" }
                                Write-Inf (Get-WifiTriggerHint -Counts $wlanCounts -WiredUp $wiredUp -MinimizeValue $fmv -MinimizeText $fmTxt)
                            }
                        } else {
                            Write-Inf "No usable Wi-Fi adapter present to trigger ($onNet)."
                        }
                    }
                }
            } catch {}
        }
    } else {
        Write-Inf "Passive capture (-NoTrigger): not restarting services. Connect to your 802.1X network now to generate traffic."
    }

    if ($WatchMinutes -gt 0) {
    # Watch mode (v5.12): keep capturing until a login is slow, then $watchTailS seconds more so its retry is in
    # the capture too - or until the time limit. Slow is the report's own rule (Find-WatchHit), timed from the
    # supplicant's log every 5 seconds; logins that began before the watch (the trigger's own) do not count.
    # v5.13: Wi-Fi failing to connect for a minute stops it too, and the last check is recorded so the report can
    # say when a held-up window stopped watching.
    $watchSlowS = 8; $watchTailS = 30
    $watchStart = Get-Date
    $watchEnd   = $watchStart.AddMinutes($WatchMinutes)
    Write-H "Watch mode"
    Write-Inf "Capturing until a login takes $watchSlowS seconds or longer, or Wi-Fi fails to connect for a minute - for up to $WatchMinutes minute(s). Leave this window open."
    Write-Inf "Reconnecting helps: turn Wi-Fi off and on, or unplug and replug the cable, as often as you like."
    if (Enable-WatchKeepAwake) {
        Write-Inf "Windows will not put this device to sleep while it watches (a laptop on battery may still sleep, so keep it plugged in). The screen still turns off as usual: lock the device (Windows+L) if you leave it - the watch keeps running."
    } else {
        Write-Inf "Windows may put this device to sleep during the watch (it did not accept the request to stay awake), and the watch pauses with it."
    }
    if ($script:PktmonState -and $script:PktmonState.Defender) { Write-Inf "Defender for Endpoint's network capture stays paused until this run ends." }
    $watchSeen = @{}; $watchEvents = New-Object System.Collections.Generic.List[object]
    $watchSince = $watchStart.AddSeconds(-5); $watchHit = $null; $watchTailEnd = $null; $watchRes = $null
    $watchLastPoll = $null; $watchPolls = 0; $failHold = $false
    # The spans of time whose events of a log the watch does not have, {Log, From, Until} (Until $null while still missing);
    # $lostOpen = each log's open span, $logOkAt = each log's last good read - its events up to then are known.
    $watchLost = New-Object System.Collections.Generic.List[object]; $lostOpen = @{}; $logOkAt = @{}
    $statusW = 100
    try { $statusW = [Math]::Max(40, [Console]::WindowWidth - 1) } catch {}
    while ($true) {
        $now = Get-Date
        # A caught login gets its $watchTailS seconds, also past the limit (v5.50: the limit cut them short, so a login caught
        # near the end lost its retry). At the limit, a check that could not read a log has held its hit back (v5.48) and no
        # later check would come, so one more check decides - after the usual 5 s, which gives a passing read error time to
        # clear (v5.50: a hit held in the last check was lost - the record said no login
        # took 8 s while its slowest had taken 12 s).
        $final = $false
        if ($watchTailEnd) { if ($now -ge $watchTailEnd) { break } }
        elseif ($now -ge $watchEnd) {
            if (-not $failHold) { break }
            $final = $true
        }
        Start-Sleep -Seconds 5
        $qFrom = $watchSince.AddSeconds(-3); $pollAt = Get-Date
        $wr = Get-WatchEvents -Since $qFrom
        foreach ($e in @($wr.Events)) {
            $k = "$($e.Log)|$($e.RecordId)"
            if (-not $watchSeen.ContainsKey($k)) { $watchSeen[$k] = $true; $watchEvents.Add($e) }
        }
        # A log that could not be read is read again from the same moment at the next check (v5.48), so its events are
        # not lost - for at most two minutes, so a log that keeps failing does not make every check read more. While it
        # is held, a check takes no new hit (below); after two minutes - or at the final check - its events are given up,
        # and hits count again.
        $failHold = (@($wr.Failed).Count -gt 0 -and -not $final -and ($pollAt - $watchSince).TotalSeconds -le 120)
        if (-not $failHold) { $watchSince = $pollAt }
        # A log whose failed reads are released (above), or that Windows reports disabled or absent, misses its events from its
        # last good read on, until a check reads it again - from that check's start its events are read (v5.50; a span
        # has an end, because "from then on" was untrue once a log could be read again). Recorded for the report; Find-WatchHit leaves out what they could hide - a login whose result or new start may be among the missing
        # events is not timed and is no hung login, and a slow success is judged without the prompt rule
        # (a stall whose EapHost 2086 was never read passed as a prompt wait), while logins before and after the
        # span stay judged as usual.
        $gone = @(@($wr.Missing) + $(if (-not $failHold) { @($wr.Failed) } else { @() }))
        foreach ($lg in $gone) {
            if ($lostOpen.ContainsKey("$lg")) { continue }
            $spFrom = if ($logOkAt.ContainsKey("$lg")) { $logOkAt["$lg"] } else { $qFrom }
            $sp = [pscustomobject]@{ Log = "$lg"; From = $spFrom; Until = $null; Missing = (@($wr.Missing) -contains "$lg") }
            $watchLost.Add($sp); $lostOpen["$lg"] = $sp
        }
        foreach ($lg in @($wr.Read)) {
            if (@($wr.Missing) -contains $lg) { continue }
            if ($lostOpen.ContainsKey("$lg")) {
                # A log that could not be read has its events again from this read's start; a disabled one wrote none until
                # it was found enabled again.
                $lostOpen["$lg"].Until = $(if ($lostOpen["$lg"].Missing) { $pollAt } else { $qFrom })
                $lostOpen.Remove("$lg")
            }
            $logOkAt["$lg"] = $pollAt
        }
        $watchRes = Find-WatchHit -Events $watchEvents.ToArray() -Now (Get-Date) -After $watchStart -SlowSeconds $watchSlowS -LostSpans $watchLost.ToArray()
        $watchLastPoll = Get-Date; $watchPolls++
        # A check in which a log could not be read takes no new hit (v5.48): its events come with a later check, and they may
        # make the login a prompt wait - or a stall.
        if ($watchRes.Hit -and -not $watchHit -and -not $failHold) {
            $watchHit = $watchRes.Hit
            $watchTailEnd = (Get-Date).AddSeconds($watchTailS)
            # CAPI2 for the report from a minute before the caught login, not from the start of the watch: the
            # reader keeps the OLDEST events of its window (Get-Capi2AuthWindow), and a long watch logs thousands.
            $script:Capi2WindowStart = Get-WatchCapi2Start -HitStart $watchHit.Start -Current $script:Capi2WindowStart
            [Console]::WriteLine()
            $outcomeTxt = if ($watchHit.Ok) { "succeeded" } else { "failed" }
            $what = "a login that took $($watchHit.Seconds)s and $outcomeTxt"
            if ($watchHit.Kind -eq "hung") { $what = "a login still running after $($watchHit.Seconds)s" }
            if ($watchHit.Kind -eq "no-connect") { $what = "Wi-Fi failing to connect ($($watchHit.Failures) failed attempts in $($watchHit.Seconds)s)" }
            if ($watchHit.PromptUnknown) { $what += " - some of Windows' logs could not be read during it, so it may have waited for the certificate prompt" }
            Write-OK "Caught $what (started $($watchHit.Start.ToString('HH:mm:ss'))) - capturing $watchTailS seconds more..."
        }
        $el = (Get-Date) - $watchStart
        $nLogins = if ($watchRes) { $watchRes.Logins } else { 0 }
        $nPrompted = if ($watchRes) { [int]$watchRes.Prompted } else { 0 }
        $slowTxt = if ($watchRes -and $null -ne $watchRes.Slowest) { "slowest $([math]::Round($watchRes.Slowest, 1))s" } else { "none timed yet" }
        if ($nPrompted) { $slowTxt += ", $nPrompted waited for the certificate prompt" }
        $failTxt = ""
        if ($watchRes -and $watchRes.Failing) { $failTxt = " | Wi-Fi not connecting: $($watchRes.Failing.Count) failed since $($watchRes.Failing.Since.ToString('HH:mm:ss'))" }
        $line = "  Watching $([int][math]::Floor($el.TotalMinutes))m$($el.Seconds.ToString('00'))s of $($WatchMinutes)m | logins $nLogins, $slowTxt$failTxt"
        if ($line.Length -gt $statusW) { $line = $line.Substring(0, $statusW) }
        [Console]::Write("`r" + $line.PadRight($statusW))
    }
    [Console]::WriteLine()
    $nPrompted = if ($watchRes) { [int]$watchRes.Prompted } else { 0 }
    if ($nPrompted) {
        Write-Inf "$nPrompted login(s) waited while Windows asked whether to trust the RADIUS server's certificate - not counted as slow."
    }
    if (-not $watchHit) {
        if ($watchLost.Count) {
            Write-Inf "No slow login and no Wi-Fi outage in what Windows' logs showed in $WatchMinutes minute(s) - some of them could not be read for a while; stopping at the time limit."
        } else {
            Write-Inf "No slow login and no Wi-Fi outage in $WatchMinutes minute(s) - stopping at the time limit."
        }
        if ($watchLastPoll -and ((Get-Date) - $watchEnd).TotalSeconds -gt 60) {
            Write-Inf "The watch was held up past its limit: its last check was at $($watchLastPoll.ToString('HH:mm:ss')), so later logins were not timed."
        }
    }
    # For the report: how this capture was made and why it stopped.
    if ($script:PreflightData -is [hashtable]) {
        $watchReason = if ($watchHit) { [string]$watchHit.Kind } else { "time-limit" }
        $hitEnd = if ($watchHit -and $watchHit.End) { $watchHit.End.ToString("o") } else { $null }
        $hitFailures = if ($watchHit -and $null -ne $watchHit.Failures) { [int]$watchHit.Failures } else { $null }
        $hitRec = if ($watchHit) { @{ start = $watchHit.Start.ToString("o"); end = $hitEnd; seconds = $watchHit.Seconds; ok = [bool]$watchHit.Ok; medium = $watchHit.Medium; failures = $hitFailures; promptUnknown = [bool]$watchHit.PromptUnknown } } else { $null }
        $slowestRec = if ($watchRes -and $null -ne $watchRes.Slowest) { [math]::Round([double]$watchRes.Slowest, 1) } else { $null }
        $lastPollRec = if ($watchLastPoll) { $watchLastPoll.ToString("o") } else { $null }
        # v5.50: the spans whose events of a log the watch does not have - logins of WLAN / Wired in them were not timed, and
        # slow logins in them were judged without the prompt rule. until = $null: still missing when the watch stopped.
        $lostRec = @($watchLost | ForEach-Object { @{ log = "$($_.Log)"; from = ([datetime]$_.From).ToString("o"); until = $(if ($_.Until) { ([datetime]$_.Until).ToString("o") } else { $null }) } })
        $script:PreflightData.watch = @{
            minutes = $WatchMinutes; slowSeconds = $watchSlowS; started = $watchStart.ToString("o"); stopped = (Get-Date).ToString("o")
            reason = $watchReason; logins = [int]$nLogins; slowest = $slowestRec; hit = $hitRec; prompted = [int]$nPrompted
            lastPoll = $lastPollRec; polls = [int]$watchPolls; keptAwake = [bool]$script:KeptAwake; lost = $lostRec
        }
        try {
            $pfJsonW = $script:PreflightData | ConvertTo-Json -Depth 10 -Compress
            [System.IO.File]::WriteAllText($PreflightFile, $pfJsonW, (New-Object System.Text.UTF8Encoding $false))
        } catch {}
    }
    } else {
    # The auth itself takes only 1-3 seconds once the adapter is up.
    # We wait TimeoutSeconds (default 30) to be safe, but the real action
    # happens in the first few seconds after the adapter reconnects.
    Write-Inf "Waiting up to $TimeoutSeconds seconds..."
    $lastEtlKB = 0
    for ($i = 0; $i -lt $TimeoutSeconds; $i++) {
        Start-Sleep 1
        $pct = [int](($i / $TimeoutSeconds) * 36)
        try {
            $etlSize  = if (Test-Path $EtlFile) { (Get-Item $EtlFile -ErrorAction Stop).Length } else { 0 }
            $lastEtlKB = [math]::Round($etlSize / 1KB, 1)
        } catch { <# pktmon holds the file open; use last known size #> }
        $sizeStr = if ($lastEtlKB -gt 0) { "$($lastEtlKB)KB" } else { "..." }
        [Console]::Write("`r  [$(('#'*$pct).PadRight(36))] $($TimeoutSeconds-$i)s | ETL: $($sizeStr.PadLeft(8)) ")
    }
    [Console]::WriteLine()
    }
    $script:CaptureTryDone = $true
    } finally {
        & $pktmon stop 2>&1 | Out-Null
        if ($script:CaptureStartedAt) { Write-OK "Capture stopped" }
        # Put back the filters other tools had (this also removes ours); with none saved, remove ours so
        # no pktmon filter is left on the machine.
        if ($script:PktmonState -and $script:PktmonState.Specs.Count) {
            Restore-PktmonFilters -Pktmon $pktmon -State $script:PktmonState -OwnFilter $script:PktmonOwnFilter
        } elseif ($script:EapolFilterOn) { & $pktmon filter remove 2>&1 | Out-Null }
        # Said here, so a run that stops early says it too.
        if ($script:PktmonState -and $script:PktmonState.CaptureWasRunning -and -not $script:PktmonState.Defender) {
            Write-Inf "The pktmon capture that was running before this run is now stopped: restart it from the tool that started it."
        }
        # -CaptureWireless: the wired adapter(s) it disabled come back here, so Ctrl+C or an error does not leave
        # them off until the failsafe task fires (that task stays the backstop if this run is killed).
        if ($cwWired.Count -gt 0 -or $cwTask) {
            Write-Inf "Re-enabling wired adapter(s)..."
            foreach ($a in $cwWired) { try { Enable-NetAdapter -Name $a.Name -Confirm:$false -ErrorAction SilentlyContinue } catch {} }
            Start-Sleep -Seconds 5
            # The failsafe goes only once every adapter is back: an enable that failed quietly keeps it armed. Adapters are
            # matched by their interface GUID (a name may hold wildcard characters); one that is not found, disabled or
            # not present counts as not back.
            $nowAdapters = @(Get-NetAdapter -ErrorAction SilentlyContinue)
            $stillOff = @($cwWired | Where-Object { $_ } | Where-Object {
                $g = $_.InterfaceGuid
                $na = @($nowAdapters | Where-Object { $g -and $_.InterfaceGuid -eq $g })
                -not $na.Count -or @($na | Where-Object { $_.Status -eq 'Disabled' -or $_.Status -eq 'Not Present' }).Count })
            $due = if ($script:FailsafeAt) { $script:FailsafeAt.ToString('HH:mm:ss') } else { 'its set time' }
            if ($stillOff.Count) {
                $offNames = @($stillOff | ForEach-Object { $_.Name }) -join ', '
                if ($script:FailsafeAt -and (Get-Date) -lt $script:FailsafeAt) {
                    Write-Err "Wired adapter(s) not confirmed back: $offNames. The failsafe task stays armed: at $due it re-enables ALL network adapters."
                } else {
                    Write-Err "Wired adapter(s) not confirmed back: $offNames. The failsafe task was due at $due - turn them on in Network Connections."
                }
            } elseif (Remove-NetFailsafe -Name $cwTask) {
                Write-OK "Wired adapter(s) restored; failsafe cleared."
            } else {
                $when = if ($script:FailsafeAt -and (Get-Date) -lt $script:FailsafeAt) { "at $due it re-enables ALL network adapters" } else { "it was due at $due" }
                Write-Err "Wired adapter(s) restored, but the failsafe task '$cwTask' could not be removed: $when. Delete it in Task Scheduler."
            }
        }
        # A capture that did not finish (Ctrl+C, an error) gets the event logs turned back too: after Ctrl+C the
        # run ends here. After an error it goes on and still reads them - a log that is off again keeps its events.
        if (-not $script:CaptureTryDone) { Restore-Capi2Log; Restore-SupplicantLogs }
        Restore-ConsoleQuickEdit
        Disable-WatchKeepAwake
    }
    if ($script:PktmonState -and ($script:PktmonState.CaptureWasRunning -or $script:PktmonState.Specs.Count)) {
        # Record it for the report, so the support engineer knows whether the device was left as found.
        if ($script:PreflightData -is [hashtable]) {
            $script:PreflightData.pktmonInUse = @{
                captureWasRunning = [bool]$script:PktmonState.CaptureWasRunning
                filters           = [int]$script:PktmonState.Specs.Count
                defender          = [bool]$script:PktmonState.Defender
                restored          = [bool]$script:PktmonState.Restored
                verified          = [bool]$script:PktmonState.Verified
            }
            try {
                $pfJson3 = $script:PreflightData | ConvertTo-Json -Depth 10 -Compress
                [System.IO.File]::WriteAllText($PreflightFile, $pfJson3, (New-Object System.Text.UTF8Encoding $false))
            } catch {}
        }
    }

    # The capture decoded into structured fields - what the report prefers. Decoded BEFORE the text export
    # (v5.59): the decoder also counts the packets that are not 802.1X, and a capture that holds any - pktmon's
    # filter did not hold - is never exported to text or sent; the agent deletes it and stops.
    $sd = Export-StructuredCapture -Etl $EtlFile -OutFile $PktmonJsonFile
    if ($sd.decoded) {
        Write-OK "Structured decode: $($sd.packets) EAPOL frame(s), $($sd.other) pktmon record(s) ($($sd.ms) ms)$(if ($sd.truncated) { ' - truncated' })"
        if ($sd.errors) { Write-Inf "Structured decode: $($sd.errors) record(s) could not be decoded ($($sd.firstError))$(if ($sd.ok) { '; the report checks it against the text export' })." }
        if ($sd.untyped) { Write-Inf "Structured decode: $($sd.untyped) packet(s) without pktmon's packet type - each checked both as an Ethernet and as a Wi-Fi frame." }
        if (-not $sd.ok) { Write-Inf "$($sd.error) - the report will use the text export." }
    } else {
        Write-Inf "Structured decode failed ($($sd.error)) - the report will use the text export."
    }
    # A capture is exported and sent only when something confirmed that it holds 802.1X frames only: pktmon listed
    # exactly one filter, or the decoder read the whole capture (no record it could not decode), judged every packet by
    # the medium pktmon named for it, and found 802.1X frames and nothing else (ProcessTrace read the whole file). A
    # packet without pktmon's packet type is judged by both frame rules, which a crafted frame can pass, so the decoder
    # alone does not confirm a capture that holds one. A packet the decoder counted as not 802.1X always deletes the
    # capture. (A capture that never started stopped the run when pktmon was started.)
    $decoderRead = [bool]($sd.decoded -and $sd.processTrace -eq 0 -and $sd.errors -eq 0)
    $decoderConfirmed = [bool]($decoderRead -and $sd.packets -gt 0 -and $sd.nonEapol -eq 0 -and $sd.untyped -eq 0)
    $foreign = $null; $foreignAdvice = ""
    $once = "A code that works only once then needs a new consent link."
    if ($sd.nonEapol -gt 0) {
        $foreign = "The capture holds $($sd.nonEapol) packet(s) the agent could not confirm as 802.1X frames"
        $foreignAdvice = "Tell your support engineer, with this message. Restarting the computer may clear it; a code that works only once then needs a new consent link."
    } elseif (-not $script:FilterConfirmed -and -not $decoderConfirmed) {
        # The reason and the advice follow what kept the decoder from confirming the capture.
        $unconfirmed = "Nothing confirmed that the capture holds 802.1X frames only: pktmon's filter list showed no filter to count, and"
        if (-not $decoderRead) {
            $foreign = "$unconfirmed the decoder could not read the whole capture"
            $foreignAdvice = "Run the agent again; if it stops the same way, tell your support engineer, with this message. $once"
        } elseif (-not ($sd.packets -gt 0)) {
            # Most often no login happened during the capture; a second run, while the device connects, gives the
            # decoder 802.1X frames to confirm.
            $foreign = "$unconfirmed the decoder found no 802.1X frame in it"
            $foreignAdvice = "If the device did not connect during the capture, run the agent again and let it connect; otherwise tell your support engineer, with this message. $once"
        } elseif ($sd.untyped -ne 0) {
            # 802.1X frames were captured, but pktmon named no medium for some packets (or the count is missing): a
            # second run on this computer stops the same way.
            $foreign = "$unconfirmed pktmon gave $(if ($null -ne $sd.untyped) { "$($sd.untyped) of its packets" } else { 'packets' }) no packet type, so the decoder could not judge them by their medium"
            $foreignAdvice = "Tell your support engineer, with this message: a second run on this computer stops the same way. $once"
        } else {
            $foreign = "$unconfirmed the decoder could not confirm it"
            $foreignAdvice = "Tell your support engineer, with this message. $once"
        }
    }
    if ($foreign) {
        # The text export is not made yet: a packets file in the folder is an earlier run's, so it is left alone.
        Stop-AgentRun -Reason "$foreign, so the agent deletes it and stops: nothing was sent." -Advice $foreignAdvice `
            -Files @($EtlFile, $PktmonJsonFile, $PreflightFile)
    }
    # The packets text has a fixed name (Remove-LeftoverText): an earlier run's goes now, right before the export, and
    # when it cannot (another program opened it since the run began), the agent stops. When the export then writes no
    # text of at least 100 bytes, the agent stops too - a capture it cannot export cannot be sent. As for every stop,
    # this run's files are deleted.
    if (-not (Remove-LeftoverText -Path $TxtFile)) {
        Stop-AgentRun -Reason "A packets text ($TxtFile) is open in another program and cannot be replaced, so the agent stops: nothing was sent." `
            -Advice "Close the program that has it open, then run the agent again. A code that works only once then needs a new consent link." `
            -Files @($EtlFile, $PktmonJsonFile, $PreflightFile)
    }
    Write-Inf "Exporting ETL to hex text..."
    & $pktmon etl2txt $EtlFile -o $TxtFile --hex 2>&1 | Out-Null
    if (-not (Test-Path -LiteralPath $TxtFile) -or (Get-Item -LiteralPath $TxtFile -ErrorAction SilentlyContinue).Length -lt 100) {
        Write-Inf "Trying alternate etl2txt syntax..."
        & $pktmon etl2txt $EtlFile -o $TxtFile 2>&1 | Out-Null
    }
    $txtItem = Get-Item -LiteralPath $TxtFile -ErrorAction SilentlyContinue
    $script:TextExported = [bool]($txtItem -and $txtItem.Length -ge 100)
    if (-not $script:TextExported) {
        Stop-AgentRun -Reason "pktmon could not export the capture to text, so the agent stops: nothing was sent." `
            -Advice "Run the agent again; if it happens again, tell your support engineer, with this message. A code that works only once then needs a new consent link." `
            -Files @($EtlFile, $TxtFile, $PktmonJsonFile, $PreflightFile)
    }
    Write-OK "Text export: $TxtFile ($($txtItem.Length) bytes)"
    $PcapFile = $TxtFile
}

# -- Event Log Collection (runs after capture/reauth attempt) ------------------
# Prefer the REAL moment the trigger fired (stamped in the trigger block). The old fallback
# (now - TimeoutSeconds) describes the capture wait, not the trigger, and is wrong by however long
# the trigger block took - an adapter bounce can add minutes. Kept only for the no-trigger path and
# for runs where the trigger block never executed.
$script:TriggerTime  = if ($script:TriggerFiredAt) { $script:TriggerFiredAt }
    elseif (-not $NoTrigger) { (Get-Date).AddSeconds(-$TimeoutSeconds) } else { Get-Date }
$script:EventLogData = Get-AuthEventLogs -TriggerTime $script:TriggerTime -StartTime (Get-Date).AddHours(-24)
$evJson = $script:EventLogData | ConvertTo-Json -Depth 10 -Compress
$utf8NoBom = New-Object System.Text.UTF8Encoding $false
[System.IO.File]::WriteAllText($EventsFile, $evJson, $utf8NoBom)
Write-OK "Event logs saved : $EventsFile"

# ---------------------------------------------------------------------------
# Upload or package for offline delivery
# ---------------------------------------------------------------------------
function Invoke-PackageForManualUpload {
    # Why the files are being packaged - it decides what the operator is told to do next:
    #   upload   - the upload did not complete (network or server); the saved files can be sent later as they are
    #   rejected - the server refused this script's API key (expired or revoked); a new download link is needed
    #   nokey    - this script has no API key or no upload address (both come with the portal download), so it cannot upload
    #   offline  - -OfflineMode: the operator chose to send the files by email
    param([ValidateSet("upload", "rejected", "nokey", "offline")][string]$Reason = "upload")
    Write-H "Packaging Files for Manual Upload"
    $zipPath = Join-Path $OutputDir (Get-ResultsZipName -Computer $env:COMPUTERNAME -RunTs $script:RunTs)
    try {
        New-CaptureZip -Path $zipPath -Files @($TxtFile, $PreflightFile, $EventsFile, $PktmonJsonFile)
        Write-OK "Package created : $zipPath"
    } catch {
        Write-Err "ZIP creation failed: $_"
        $zipPath = $OutputDir
    }
    # Sending the saved files directly (-UploadCapture) needs an upload key: the one written into a downloaded
    # script, or - with a code (v5.22) - the settings kept beside the capture here, so the command needs no code
    # again (a single-use code works once). A direct upload keeps the files on the agent's own route - the report
    # then shows them as received from the agent, not as hand-uploaded from an email.
    $canResend = ($ApiKey -ne "" -and $FunctionUrl -ne "")
    if ($canResend -and $Reason -eq "upload" -and $script:SettingsFrom -eq "code") {
        try { Write-AgentConfigFile -Config $script:AgentConfig -Path (Join-Path $OutputDir $script:ConfigFileName) }
        catch { $canResend = $false; Write-Err "Could not keep the upload settings with the capture: $($_.Exception.Message)" }
    }
    $resend    = Get-UploadCaptureCommand -ScriptPath $script:AgentPath -Dir $OutputDir
    $title = switch ($Reason) {
        "upload"   { "THE UPLOAD DID NOT COMPLETE" }
        "rejected" { "THE UPLOAD WAS REFUSED" }
        "nokey"    { "THIS SCRIPT CANNOT UPLOAD (NO API KEY OR UPLOAD ADDRESS) - MANUAL UPLOAD REQUIRED" }
        default    { "MANUAL UPLOAD REQUIRED" }
    }
    Write-Host ""
    Write-Host "  ================================================================" -ForegroundColor Yellow
    Write-Host "  $title" -ForegroundColor Yellow
    Write-Host "  ================================================================" -ForegroundColor Yellow
    if ($Reason -eq "rejected" -and $canResend) {
        Write-Host "  The server did not accept this script's API key (it may have expired" -ForegroundColor Cyan
        Write-Host "  or been revoked). The capture is saved - there is no need to capture again." -ForegroundColor Cyan
        if ($script:SettingsFrom -in @("code", "file")) {
            Write-Host "  Ask your support engineer for a new consent link, then send this folder" -ForegroundColor Cyan
            Write-Host "  with its new code (in PowerShell):" -ForegroundColor Cyan
            Write-Host "  $resend -Code <new code>" -ForegroundColor Green
        } else {
            Write-Host "  Ask your support engineer for a new download link, then run the NEW" -ForegroundColor Cyan
            Write-Host "  script with this folder (in PowerShell, in the folder you saved it to):" -ForegroundColor Cyan
            Write-Host "  $(Get-UploadCaptureCommand -ScriptPath '' -Dir $OutputDir)" -ForegroundColor Green
        }
        Write-Host ""
        Write-Host "  Or email the following file to your support engineer:" -ForegroundColor Cyan
    } elseif ($Reason -eq "upload" -and $canResend) {
        Write-Host "  The capture is saved on this device. When it has internet access again," -ForegroundColor Cyan
        Write-Host "  send it as it is - there is no need to capture again. In PowerShell, run:" -ForegroundColor Cyan
        Write-Host "  $resend" -ForegroundColor Green
        Write-Host ""
        Write-Host "  If that is not possible, email the following file to your support engineer:" -ForegroundColor Cyan
    } else {
        Write-Host "  Please email the following file to your support engineer:" -ForegroundColor Cyan
    }
    Write-Host "  $zipPath" -ForegroundColor Green
    Write-Host "  They will upload it to the portal and share the report with you." -ForegroundColor Cyan
    if ($Reason -eq "offline" -and $canResend) {
        Write-Host ""
        Write-Host "  Or send it directly instead (in PowerShell):" -ForegroundColor Cyan
        Write-Host "  $resend" -ForegroundColor Green
    }
    Write-Host "  ================================================================" -ForegroundColor Yellow
    Write-Host ""
    try { Start-Process explorer.exe -ArgumentList "/select,`"$zipPath`"" } catch {}
}

function Save-KitResults {
    # A run from the USB stick -Prepare wrote (v5.22): the customer said this computer has no internet, so the
    # results go onto the stick as ONE file, for -Send on a PC with internet - or for email. Nothing is uploaded.
    # When the stick cannot be written, the file stays in the capture folder and the operator copies it over.
    Write-H "Saving the Results onto the USB Stick"
    $name  = Get-ResultsZipName -Computer $env:COMPUTERNAME -RunTs $script:RunTs
    $files = @($TxtFile, $PreflightFile, $EventsFile, $PktmonJsonFile)
    $dest  = Join-Path $script:KitDir $name
    $onStick = $true; $zipped = $false
    try { New-CaptureZip -Path $dest -Files $files; $zipped = $true }
    catch {
        Write-Err "Could not write to $($script:KitDir): $($_.Exception.Message)"
        $onStick = $false
        $dest = Join-Path $OutputDir $name
        try { New-CaptureZip -Path $dest -Files $files; $zipped = $true } catch { Write-Err "ZIP creation failed: $_"; $dest = $OutputDir }
    }
    # The results file holds the run's files (v5.59): the loose copies on this computer, and the trace, go - as after
    # an upload. Without a results file they stay: they are then all there is to send. The trace and the packets text
    # have fixed names, so they go only when this run captured them and its export wrote the packets text the
    # results file holds (a run given -PcapFile captures and exports nothing).
    if ($zipped) {
        $mine = @($PktmonJsonFile, $EventsFile, $PreflightFile)
        if ($script:CaptureRunning -and $script:TextExported) { $mine += @($EtlFile, $TxtFile) }
        $rmKit = Remove-CaptureFiles -Paths $mine
        if (@($rmKit.failed).Count) { Write-Inf "Could not delete $(@($rmKit.failed) -join ', ') - delete it by hand." }
    }
    Write-Host ""
    Write-Host "  ================================================================" -ForegroundColor Green
    Write-Host "  THE RESULTS ARE SAVED - NOTHING HAS BEEN SENT YET" -ForegroundColor Green
    Write-Host "  ================================================================" -ForegroundColor Green
    Write-Host "  Results file: $dest" -ForegroundColor Green
    if (-not $onStick) { Write-Host "  Copy it onto the USB stick, next to IdentityInspector.ps1." -ForegroundColor Yellow }
    Write-Host ""
    Write-Host "  Take the stick to a PC with internet, open PowerShell and run" -ForegroundColor Cyan
    Write-Host "  (if the stick has another drive letter there, use that letter):" -ForegroundColor Cyan
    Write-Host "  $(Get-KitRunCommand -Dir $script:KitDir -Send)" -ForegroundColor Green
    Write-Host ""
    Write-Host "  Or email the results file to your support engineer." -ForegroundColor Cyan
    Write-Host "  ================================================================" -ForegroundColor Green
    Write-Host ""
}

if ($Local) {
    Write-H "Capture Saved Locally - No Data Transmitted"
    Write-OK "Pre-flight : $PreflightFile"
    Write-OK "Event logs : $EventsFile"
    Write-OK "Capture    : $TxtFile"

    $zipPath = Join-Path $OutputDir (Get-ResultsZipName -Computer $env:COMPUTERNAME -RunTs $script:RunTs)
    try {
        New-CaptureZip -Path $zipPath -Files @($TxtFile, $PreflightFile, $EventsFile, $PktmonJsonFile)
        Write-OK "ZIP package   : $zipPath"
    } catch {
        Write-Err "ZIP creation failed: $_"
        $zipPath = $null
    }

    Write-Host ""
    Write-Host "  ================================================================" -ForegroundColor Green
    Write-Host "  No data has been sent. Files are saved on this device only." -ForegroundColor Green
    Write-Host "  ================================================================" -ForegroundColor Green
    Write-Host ""
    # A downloaded agent carries its key; the agent from the Gallery needs the code from the consent page.
    $localSend = Get-UploadCaptureCommand -ScriptPath $script:AgentPath -Dir $OutputDir
    if ($ApiKey -eq "") { $localSend += " -Code <the code from your consent page>" }
    Write-Host "  To upload for analysis when ready, run (in PowerShell):" -ForegroundColor Cyan
    Write-Host "  $localSend" -ForegroundColor Yellow
    Write-Host ""
    if ($zipPath) {
        Write-Host "  Or share this ZIP directly with your support contact:" -ForegroundColor Cyan
        Write-Host "  $zipPath" -ForegroundColor Yellow
        Write-Host ""
        try { Start-Process explorer.exe -ArgumentList "/select,`"$zipPath`"" } catch {}
    }
} elseif ($script:KitRun) {
    Save-KitResults
} elseif ($OfflineMode) {
    Invoke-PackageForManualUpload -Reason offline
} elseif ($Upload -or $ApiKey -ne "") {
    Write-H "Uploading to Identity Inspector"

    # The upload authenticates with the API key - from the code, a settings file or the download link; there is
    # no other way in.
    $authHeader = $null
    if ($ApiKey -eq "") {
        Write-Err "This agent has no upload key, so it cannot upload. Start it with -Code and the code from your consent page."
    } elseif ($FunctionUrl -eq "") {
        Write-Err "No upload address is configured in this script, so it cannot upload. Download the agent again from your consent link."
    } else {
        $authHeader = "ApiKey $ApiKey"
    }

    if ($authHeader) {
        # Health check - verify endpoint is reachable before attempting upload
        Write-Inf "Checking connectivity to upload endpoint..."
        $uploadHost = ([System.Uri]$FunctionUrl).Host
        $reach = Test-UploadEndpoint -HostName $uploadHost
        if ($reach.ok) {
            Write-OK "Endpoint reachable: $uploadHost ($($reach.ms)ms)"
        } else {
            # NON-FATAL. The probe is only an early warning; the upload below has its own error handling
            # and will fall back to packaging if it genuinely fails. Aborting here used to discard a
            # perfectly good capture over a momentary blip.
            Write-Err "Endpoint probe failed for $uploadHost on port 443 after 3 attempts ($($reach.error)) - trying the upload anyway..."
        }
    }

    if ($authHeader) {
        $uploadTs = $script:RunTs
        $uploadOk = $true
        $script:UploadedFiles = @()   # the local copies to delete once the server has them (v5.26)
        # 401/403 = the server refused the key: re-sending the same files the same way cannot work.
        $uploadRejected = $false
        # Upload preflight first (no queue trigger)
        try {
            Write-Inf "Uploading pre-flight data..."
            Invoke-UploadFile -FilePath $PreflightFile -FileType "preflight" -AuthHeader $authHeader -Ts $uploadTs | Out-Null
            Write-OK "Pre-flight uploaded"; $script:UploadedFiles += $PreflightFile
        } catch {
            Write-Err "Pre-flight upload failed: $_"; $uploadOk = $false
            if ((Get-HttpStatus $_) -in 401, 403) { $uploadRejected = $true }
        }
        # Upload event logs
        try {
            Write-Inf "Uploading event logs..."
            Invoke-UploadFile -FilePath $EventsFile -FileType "events" -AuthHeader $authHeader -Ts $uploadTs | Out-Null
            Write-OK "Event logs uploaded"; $script:UploadedFiles += $EventsFile
        } catch { Write-Err "Event log upload failed: $_" }
        # The structured decode, BEFORE the capture (the capture upload starts the analysis). Not fatal:
        # without it the report uses the text export.
        if (Test-Path $PktmonJsonFile) {
            try {
                Write-Inf "Uploading structured capture..."
                Invoke-UploadFile -FilePath $PktmonJsonFile -FileType "pktmon" -AuthHeader $authHeader -Ts $uploadTs | Out-Null
                Write-OK "Structured capture uploaded"; $script:UploadedFiles += $PktmonJsonFile
            } catch { Write-Err "Structured capture upload failed: $_ (the report will use the text export)" }
        }
        # Upload capture last - this triggers the queue and analysis
        try {
            Write-Inf "Uploading capture..."
            $upResp = Invoke-UploadFile -FilePath $TxtFile -FileType "capture" -AuthHeader $authHeader -Ts $uploadTs
            # The trace goes with its text only when this run's export wrote that text (v5.59).
            Write-OK "Capture uploaded."; $script:UploadedFiles += @($TxtFile)
            if ($script:TextExported) { $script:UploadedFiles += @($EtlFile) }
            if ($upResp -and $upResp.blobPath -and $script:PortalUrl) {
                $rpPath = $upResp.blobPath -replace "-capture\.txt$", "-report.html"
                Write-OK "Report: $script:PortalUrl/report.html?id=$([Uri]::EscapeDataString($rpPath))"
            }
        } catch {
            Write-Err "Capture upload failed: $_"
            $uploadOk = $false
            if ((Get-HttpStatus $_) -in 401, 403) { $uploadRejected = $true }
        }
        if (-not $uploadOk) {
            if ($uploadRejected) {
                Write-Inf "Upload refused by the server - packaging files for manual delivery..."
                Invoke-PackageForManualUpload -Reason rejected
            } else {
                Write-Inf "Upload incomplete - packaging files for manual delivery..."
                Invoke-PackageForManualUpload -Reason upload
            }
        } else {
            # Every file is on the server: delete the local copies (v5.26). A failed upload keeps them,
            # above, for -UploadCapture or the email package.
            $rm = Remove-CaptureFiles -Paths $script:UploadedFiles
            if ($rm.deleted.Count) { Write-OK "Deleted the local copies from $OutputDir ($($rm.deleted.Count) file(s))" }
            if ($rm.failed.Count) { Write-Inf "Could not delete: $($rm.failed -join ', ') - delete them by hand" }
            Write-Host ""
            Write-OK "Done. Tell your support engineer it is sent - the reference is $(Format-CaptureReference -Device $env:COMPUTERNAME -RunTs $uploadTs)"
        }
    } else {
        Write-Inf "Packaging files for manual delivery..."
        Invoke-PackageForManualUpload -Reason nokey
    }
} else {
    Write-H "Complete"
    Write-OK "Pre-flight : $PreflightFile"
    Write-OK "Event logs : $EventsFile"
    Write-OK "Capture    : $TxtFile"
    Write-OK "This agent has no upload key, so it cannot upload. Start it with -Code and the code from your consent page,"
    Write-OK "or run with -OfflineMode to package the files for email."
}
