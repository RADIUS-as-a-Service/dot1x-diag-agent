<#
.SYNOPSIS
    Runs the agent's Wi-Fi re-authentication trigger - its real code - on stand-ins, scenario by scenario (v5.48).

.DESCRIPTION
    The trigger restarts the WLAN service, waits for the target network's login, restarts the Wi-Fi adapter if that
    brought none, and runs `netsh wlan connect` as a last resort. Its decisions are inline code, so Test-AgentLogic could
    only check its text, and defects of v5.48 got through such checks. This test takes
    the `if ($doWireless) { ... }` block from IdentityInspector.ps1 as it is and runs it with stand-ins for the clock,
    WLAN AutoConfig's log (EventData shaped like the real events: 8000-8002 carry InterfaceGuid, ProfileName and SSID,
    12011-12013 carry DeviceGuid and SSID only), the network name Windows' Network List shows (NLA), the adapter cmdlets
    and netsh. Nothing on the machine is touched. Run by Test-AgentLogic.ps1 in the same edition; on its own:
        pwsh -NoProfile -File tests/Test-AgentTrigger.ps1
        powershell -NoProfile -ExecutionPolicy Bypass -File tests/Test-AgentTrigger.ps1
    Exit code 0 and "ALL AGENT TRIGGER TESTS PASS" = pass.
#>
param([string]$AgentPath = "")
$ErrorActionPreference = "Stop"
if (-not $AgentPath) { $AgentPath = Join-Path (Split-Path $PSScriptRoot -Parent) "IdentityInspector.ps1" }

$tokens = $null; $perr = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($AgentPath, [ref]$tokens, [ref]$perr)
if ($perr -and $perr.Count) { $perr | ForEach-Object { Write-Host ("PARSE ERROR line " + $_.Extent.StartLineNumber + ": " + $_.Message) -ForegroundColor Red }; exit 1 }
$want = @("Get-TriggerTargets", "Compare-SsidName", "Measure-WlanAttempt", "Get-WlanAttemptSince", "Get-EventDataMap",
          "Measure-WlanTriggerEvents", "Get-WlanTriggerCounts", "Get-WifiTriggerHint", "Get-ManualWifiProfiles", "Get-WasOnTargetLine")
foreach ($d in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $want -contains $n.Name }, $true)) {
    . ([scriptblock]::Create($d.Extent.Text))
}
$blk = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.IfStatementAst] -and
    $n.Clauses.Count -ge 1 -and $n.Clauses[0].Item1.Extent.Text -eq '$doWireless' -and $n.Extent.Text.Contains('$bounceAt') }, $true))

$script:pass = 0; $script:fail = 0
function Check {
    param([string]$Name, [bool]$Cond, [string]$Extra = "")
    if ($Cond) { $script:pass++; Write-Host "PASS  $Name" }
    else       { $script:fail++; Write-Host "FAIL  $Name  -- $Extra" -ForegroundColor Red }
}
$missing = @($want | Where-Object { -not (Get-Command $_ -CommandType Function -ErrorAction SilentlyContinue) })
Check "the trigger block and its functions were found in the agent" ($blk.Count -eq 1 -and $missing.Count -eq 0) "block $($blk.Count), missing: $($missing -join ', ')"
if ($blk.Count -ne 1) { exit 1 }
$blockText = $blk[0].Extent.Text

# ---- the stand-ins ----------------------------------------------------------------------------------------------------
$script:t0 = [datetime]"2026-11-20T10:00:00"
$script:now = $script:t0
$script:log = New-Object System.Collections.Generic.List[object]   # {At (seconds from t0), Id, Ssid, Profile, Guid}
$script:nla = { param($s) "" }                                      # NLA's name at second s
$script:out = New-Object System.Collections.Generic.List[string]
$script:netshCalls = New-Object System.Collections.Generic.List[string]
$script:bounces = 0; $script:failFrom = $null; $script:failTo = $null; $script:logDisabled = $false; $script:listLogThrows = $false
$ifA = "{aaaaaaaa-1111-2222-3333-444444444444}"; $ifB = "{bbbbbbbb-1111-2222-3333-444444444444}"
function Get-Date { return $script:now }
function Start-Sleep { param([int]$Seconds, [int]$Milliseconds) $script:now = $script:now.AddSeconds($Seconds).AddMilliseconds($Milliseconds) }
function Write-OK  { param($m) $script:out.Add("[+] $m") }
function Write-Inf { param($m) $script:out.Add("[*] $m") }
function Write-Err { param($m) $script:out.Add("[!] $m") }
function Get-WirelessConnection { $n = & $script:nla (($script:now - $script:t0).TotalSeconds); return @{ ssid = "$n"; state = $(if ($n) { "connected" } else { "disconnected" }); locationBlocked = $false } }
function Get-NetAdapter { param($Name, $ErrorAction)
    @([pscustomobject]@{ Name = "Wi-Fi"; PhysicalMediaType = "Native 802.11"; Status = "Up"; InterfaceIndex = 5 }) }
function Disable-NetAdapter { param($Name, $Confirm, $ErrorAction) $script:bounces++ }
function Enable-NetAdapter  { param($Name, $Confirm, $ErrorAction) }
function netsh { $script:netshCalls.Add(($args -join ' ') + " at +$(($script:now - $script:t0).TotalSeconds) s") }
function Get-WinEvent { [CmdletBinding()] param([hashtable]$FilterHashtable, [int]$MaxEvents, [string]$ListLog)
    if ($ListLog) {
        if ($script:listLogThrows) { throw "stand-in: ListLog failed for a moment" }
        return [pscustomobject]@{ LogName = $ListLog; IsEnabled = -not $script:logDisabled } }
    $sec = ($script:now - $script:t0).TotalSeconds
    if ($null -ne $script:failFrom -and $sec -ge $script:failFrom -and $sec -lt $script:failTo) { throw "stand-in: transient channel error" }
    if ($script:logDisabled) { return }
    $since = $FilterHashtable.StartTime; $ids = @($FilterHashtable.Id)
    $sel = @($script:log | Where-Object { $ids -contains $_.Id -and $script:t0.AddSeconds($_.At) -ge $since -and $script:t0.AddSeconds($_.At) -le $script:now } | Sort-Object At -Descending)
    foreach ($r in $sel) {
        if (@(8000, 8001, 8002) -contains $r.Id) { $f = "<Data Name='InterfaceGuid'>$($r.Guid)</Data><Data Name='ProfileName'>$($r.Profile)</Data><Data Name='SSID'>$($r.Ssid)</Data>" }
        else { $f = "<Data Name='Adapter'>x</Data><Data Name='DeviceGuid'>$($r.Guid)</Data><Data Name='SSID'>$($r.Ssid)</Data>" }   # 12011-12013: no ProfileName
        $o = [pscustomobject]@{ Id = $r.Id; TimeCreated = $script:t0.AddSeconds($r.At)
                                Xml = "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><EventData>$f</EventData></Event>" }
        $o | Add-Member -MemberType ScriptMethod -Name ToXml -Value { $this.Xml } -PassThru
    }
}
function Ev([double]$At, [int]$Id, [string]$Ssid, [string]$Profile = $Ssid, [string]$Guid = $ifA) {
    $script:log.Add([pscustomobject]@{ At = $At; Id = $Id; Ssid = $Ssid; Profile = $Profile; Guid = $Guid }) }
# A successful 802.1X login of a network at second $At.
function Login([double]$At, [string]$Ssid, [string]$Profile = $Ssid, [string]$Guid = $ifA, [double]$Takes = 2.5) {
    Ev $At 8000 $Ssid $Profile $Guid; Ev ($At + 0.5) 12011 $Ssid "" $Guid; Ev ($At + 0.5 + $Takes) 12012 $Ssid "" $Guid; Ev ($At + 0.7 + $Takes) 8001 $Ssid $Profile $Guid }

function Invoke-Trigger {
    # Runs the trigger block once. $Profiles: the pre-flight's wirelessProfiles (nested, as the agent stores them).
    param($Profiles, [string]$PreName, [scriptblock]$Setup)
    $script:log.Clear(); $script:out.Clear(); $script:netshCalls.Clear()
    $script:now = $script:t0; $script:bounces = 0; $script:failFrom = $null; $script:failTo = $null; $script:logDisabled = $false; $script:listLogThrows = $false
    $script:nla = { param($s) "" }; $script:WlanRestartAt = $null
    & $Setup
    $script:PreflightData = @{ checks = @{ wirelessProfiles = $Profiles; wcmMinimizeConnections = $null } }
    $PreflightFile = Join-Path ([IO.Path]::GetTempPath()) ("ii-trigger-" + [guid]::NewGuid().ToString("N") + ".json")
    $preWifi = @{ ssid = $PreName; locationBlocked = $false }   # PowerShell names are case-blind: not the parameter's name
    $doWireless = $true
    $script:TriggerFiredAt = $script:t0
    try { . ([scriptblock]::Create($blockText)) } finally { Remove-Item $PreflightFile -Force -ErrorAction SilentlyContinue }
    return [pscustomobject]@{ Out = @($script:out) -join " | "; Bounces = $script:bounces; Netsh = $script:netshCalls.Count
                              EndedAt = ($script:now - $script:t0).TotalSeconds; Result = $script:PreflightData['wifiTriggerResult'] }
}

$corp    = @{ ssid = "Corp WiFi"; ssids = @("CORP-SSID"); eapType = 13; oneXEnabled = $true }
$hotspot = @{ ssid = "PhoneHotspot"; ssids = @("PhoneHotspot"); eapType = 0; oneXEnabled = $false }

# 1-2. Healthy: the login after the wlansvc restart succeeds - NLA showing the SSID (with Windows' " 2") or the domain.
$r = Invoke-Trigger @(, @($corp, $hotspot)) "CORP-SSID" { Login 1 "CORP-SSID" "Corp WiFi"; $script:nla = { param($s) if ($s -ge 15) { "CORP-SSID 2" } else { "" } } }
Check "T1 healthy (NLA shows the SSID): the logged 802.1X success ends the wait - no adapter restart, no netsh" ($r.Bounces -eq 0 -and $r.Netsh -eq 0 -and $r.Out -like "*802.1X already re-authenticated*" -and $r.EndedAt -lt 10) "$($r.Out) / +$($r.EndedAt)s"
$r = Invoke-Trigger @(, @($corp)) "corp.example.com" { Login 1 "CORP-SSID" "Corp WiFi"; $script:nla = { param($s) if ($s -ge 15) { "corp.example.com" } else { "" } } }
Check "T2 healthy (NLA shows the domain name, not the SSID - it may): the same" ($r.Bounces -eq 0 -and $r.Netsh -eq 0 -and $r.Out -like "*802.1X already re-authenticated*") $r.Out

# 3-4. A slow first login (26 s) is waited for, also when one read of the log fails at 20 s (the channel's transient error).
$r = Invoke-Trigger @(, @($corp)) "corp.example.com" { Login 1 "CORP-SSID" "Corp WiFi" -Takes 26 }
Check "T3 a 26 s first login: waited for past 20 s - no adapter restart cutting it off" ($r.Bounces -eq 0 -and $r.Out -like "*802.1X already re-authenticated*") "$($r.Out) / +$($r.EndedAt)s"
$r = Invoke-Trigger @(, @($corp)) "corp.example.com" { Login 1 "CORP-SSID" "Corp WiFi" -Takes 26; $script:failFrom = 20; $script:failTo = 24 }
Check "T4 the same with the log unreadable from 20 to 24 s: the last good read keeps the login open" ($r.Bounces -eq 0 -and $r.Out -like "*802.1X already re-authenticated*") $r.Out

# 5. Failing on the target (it was on it before): Windows keeps trying - no adapter restart, the attempts are captured. The
#    line says what Windows logged (v5.58): it read "it is re-authenticating" over logins the wait had seen fail.
$r = Invoke-Trigger @(, @($corp)) "CORP-SSID" { foreach ($b in 1, 8, 15, 22) { Ev $b 8000 "CORP-SSID" "Corp WiFi"; Ev ($b + 0.5) 12011 "CORP-SSID" ""; Ev ($b + 2) 12013 "CORP-SSID" ""; Ev ($b + 2.1) 8002 "CORP-SSID" "Corp WiFi" } }
Check "T5 failing on the target it was on: no adapter restart, and the line counts the failed logins - not 'it is re-authenticating'" (
    $r.Bounces -eq 0 -and $r.Netsh -eq 0 -and $r.Out -notlike "*re-authenticating*" -and
    $r.Out -match "\[\*\] Wi-Fi was on target 'CORP-SSID' before the restart\. Windows started the 802\.1X login 3 times since the restart and none succeeded - the attempts are in the capture, and the report says why\.") $r.Out

# 6. A readable hotspot, and Windows did not try the EAP-TLS network: no adapter restart (v5.50) - it would run the same
#    choice again - and the operator is told what to do.
$r = Invoke-Trigger @(, @($corp, $hotspot)) "PhoneHotspot" { Ev 1 8000 "PhoneHotspot"; Ev 2.5 8001 "PhoneHotspot"
    $script:nla = { param($s) if ($s -ge 8) { "PhoneHotspot" } else { "" } } }
Check "T6 on a readable hotspot Windows chose by itself (no EAP-TLS attempt): no adapter restart, no netsh, and the line says what to do" (
    $r.Bounces -eq 0 -and $r.Netsh -eq 0 -and
    $r.Out -like "*Windows reconnected to 'PhoneHotspot' by itself and did not try this device's EAP-TLS network - no adapter restart*" -and
    $r.Out -like "*turn 'PhoneHotspot' off (or stop Windows from connecting to it automatically) and run the agent again - or run it with -NoTrigger and connect to 'CORP-SSID' by hand*" -and
    $r.Result -and $r.Result.restartSkipped -and $r.Result.otherNetwork -eq "PhoneHotspot" -and -not $r.Result.targetTried) "$($r.Out) / $($r.Result | ConvertTo-Json -Compress)"

# 7. The profile in use could not be read, and its name is not its SSID (12011-12013 name the SSID only).
$branch = @{ ssid = "Branch Secure"; exportFailed = $true; status = "UNREADABLE" }
$r = Invoke-Trigger @(, @($corp, $branch)) "corp.example.com" { Login 1 "BRANCH-SSID" "Branch Secure"; $script:nla = { param($s) if ($s -ge 6) { "corp.example.com" } else { "" } } }
Check "T7 an unreadable profile in use (name is not its SSID): its login counts - no adapter restart, no netsh off that network" (
    $r.Bounces -eq 0 -and $r.Netsh -eq 0 -and $r.Out -like "*802.1X already re-authenticated*") $r.Out

# 8. No readable EAP-TLS profile (a PEAP one and an unreadable one): the trigger's waits are not for this device.
$r = Invoke-Trigger @(, @(@{ ssid = "Home PEAP"; ssids = @("HOME"); eapType = 25; oneXEnabled = $true }, @{ ssid = "DIRECT-ab:Printer"; exportFailed = $true; status = "UNREADABLE" })) "HOME" {
    Login 1 "HOME" "Home PEAP"; $script:nla = { param($s) "HOME" } }
Check "T8 no readable EAP-TLS profile: no waits, no adapter restart, no netsh" ($r.Bounces -eq 0 -and $r.Netsh -eq 0 -and $r.Out -eq "") $r.Out

# 9. An unreadable profile that is a hotspot: its connection is a possible target's - no restart, no netsh off it, and
#    the line does not claim 802.1X.
$r = Invoke-Trigger @(, @($corp, @{ ssid = "Phone:Hotspot"; exportFailed = $true; status = "UNREADABLE" })) "Phone:Hotspot" {
    Ev 1 8000 "Phone:Hotspot"; Ev 2.5 8001 "Phone:Hotspot"; $script:nla = { param($s) "" } }
Check "T9 an unreadable hotspot: counted as a possible target - no restart, no netsh, and no claim of 802.1X" (
    $r.Bounces -eq 0 -and $r.Netsh -eq 0 -and $r.Out -like "*reconnected to 'Phone:Hotspot'*" -and $r.Out -notlike "*802.1X*") $r.Out

# 10. The first login fails at once, the one after the adapter restart takes 30 s: waited for, netsh not sent over it.
$r = Invoke-Trigger @(, @($corp)) "corp.example.com" {
    Ev 1 8000 "CORP-SSID" "Corp WiFi"; Ev 1.5 12011 "CORP-SSID" ""; Ev 3 12013 "CORP-SSID" ""; Ev 3.1 8002 "CORP-SSID" "Corp WiFi"
    Login 24 "CORP-SSID" "Corp WiFi" -Takes 30 }
Check "T10 a 30 s login after the adapter restart: waited for (no netsh during it), and the line says the handshake is captured" (
    $r.Bounces -eq 1 -and $r.Netsh -eq 0 -and $r.Out -like "*re-associated - the EAP-TLS handshake is being captured*") "$($r.Out) / +$($r.EndedAt)s"

# 11. The target fails before 802.1X, Windows connects to a readable hotspot, and the last read of the first wait fails.
$r = Invoke-Trigger @(, @($corp, $hotspot)) "CORP-SSID" {
    Ev 1 8000 "CORP-SSID" "Corp WiFi"; Ev 2 8002 "CORP-SSID" "Corp WiFi"; Ev 3 8000 "PhoneHotspot"; Ev 4.5 8001 "PhoneHotspot"
    Ev 25 8000 "PhoneHotspot"; Ev 26.5 8001 "PhoneHotspot"; $script:failFrom = 19; $script:failTo = 21 }
Check "T11 on another network (seen before a read failed): the 'was on target' shortcut is not taken - the adapter is restarted; no 802.1X began, so the line does not say an attempt is in the capture" (
    $r.Bounces -eq 1 -and $r.Netsh -eq 0 -and $r.Out -like "*not one of this device's EAP-TLS networks*" -and $r.Out -notlike "*that attempt is in the capture*") $r.Out

# 12. WLAN AutoConfig's log is disabled (it answers 'no events'): NLA's name decides, as before v5.48.
$r = Invoke-Trigger @(, @($corp)) "corp.example.com" { $script:logDisabled = $true
    $script:nla = { param($s) if (($s -ge 6 -and $s -lt 20) -or $s -ge 27) { "corp.example.com" } else { "" } } }
Check "T12 the log disabled: after the adapter restart NLA's name counts - no netsh, no 'Windows made no attempt'" (
    $r.Bounces -eq 1 -and $r.Netsh -eq 0 -and $r.Out -like "*Wi-Fi re-associated.*" -and $null -eq $r.Result) $r.Out

# 13. Two Wi-Fi adapters: B connects to a hotspot before A starts the target login.
$r = Invoke-Trigger @(, @($corp, $hotspot)) "corp.example.com" { Ev 1 8000 "PhoneHotspot" "PhoneHotspot" $ifB; Ev 2 8001 "PhoneHotspot" "PhoneHotspot" $ifB; Login 3 "CORP-SSID" "Corp WiFi" $ifA -Takes 6 }
Check "T13 two adapters, B on a hotspot first: A's target login counts - no adapter restart" ($r.Bounces -eq 0 -and $r.Out -like "*802.1X already re-authenticated*") $r.Out

# 14. The first attempt fails and Windows retries; the retry is still running at 20 s.
$r = Invoke-Trigger @(, @($corp)) "corp.example.com" {
    Ev 1 8000 "CORP-SSID" "Corp WiFi"; Ev 1.5 12011 "CORP-SSID" ""; Ev 3 12013 "CORP-SSID" ""; Ev 5 12011 "CORP-SSID" ""; Ev 25 12012 "CORP-SSID" ""; Ev 25.2 8001 "CORP-SSID" "Corp WiFi" }
Check "T14 a retry still running at 20 s is waited for - no adapter restart" ($r.Bounces -eq 0 -and $r.Out -like "*802.1X already re-authenticated*") "$($r.Out) / +$($r.EndedAt)s"

# 15. The target is out of range and nothing comes up: restart, netsh, and the result recorded for the report.
$r = Invoke-Trigger @(, @($corp)) "" { }
Check "T15 nothing comes up: one adapter restart, then netsh, and the report's record says Wi-Fi did not associate" (
    $r.Bounces -eq 1 -and $r.Netsh -eq 1 -and $r.Result -and $r.Result.attempted -and -not $r.Result.associated) "$($r.Out) / $($r.Result | ConvertTo-Json -Compress)"

# 16. 802.1X began on the target after the adapter restart and failed - netsh follows (a failing login gets a second
#     attempt) - and Windows then connected to a readable hotspot.
$r = Invoke-Trigger @(, @($corp, $hotspot)) "" {
    Ev 24 8000 "CORP-SSID" "Corp WiFi"; Ev 24.5 12011 "CORP-SSID" ""; Ev 26 12013 "CORP-SSID" ""; Ev 26.1 8002 "CORP-SSID" "Corp WiFi"
    Ev 27 8000 "PhoneHotspot"; Ev 28.5 8001 "PhoneHotspot" }
Check "T16 the target's 802.1X failed after the restart: netsh follows, and when a hotspot comes up the line says the attempt is in the capture" (
    $r.Bounces -eq 1 -and $r.Netsh -eq 1 -and $r.Out -like "*tried this device's 802.1X network first - that attempt is in the capture*") $r.Out

# Unreadable profiles, failed reads and NLA (v5.48).
# 17. An unreadable profile is the one in use (its name is not its SSID) and its login fails, before and after the adapter
#     restart: netsh is not sent to the readable profile - it would take the device to another network.
$fail17 = { param($b) Ev $b 8000 "BRANCH-SSID" "Branch Secure"; Ev ($b + 0.5) 12011 "BRANCH-SSID" ""; Ev ($b + 2) 12013 "BRANCH-SSID" ""; Ev ($b + 2.1) 8002 "BRANCH-SSID" "Branch Secure" }
$r = Invoke-Trigger @(, @($corp, $branch)) "corp.example.com" { & $fail17 1; & $fail17 24 }
Check "T17 an unreadable profile in use whose login fails: no netsh to the readable profile" ($r.Bounces -eq 1 -and $r.Netsh -eq 0) "$($r.Out)"
# 18. The same device was on that network before the restart (NLA showed its SSID): the shortcut applies - Windows'
#     log tied the SSID to the profile - and the line does not claim EAP-TLS.
$r = Invoke-Trigger @(, @($corp, $branch)) "BRANCH-SSID" { foreach ($b in 1, 8, 15) { & $fail17 $b } }
Check "T18 it was on the unreadable profile's network (its SSID learnt from the log): no adapter restart, no EAP-TLS claim, and the failed logins said (v5.58)" (
    $r.Bounces -eq 0 -and $r.Netsh -eq 0 -and $r.Out -like "*'BRANCH-SSID', the network of a profile the agent could not read*" -and $r.Out -notlike "*EAP-TLS*" -and
    $r.Out -match "no adapter restart\. Windows started the 802\.1X login 3 times since the restart and none succeeded") $r.Out
# 19. After the adapter restart one read works, then the log fails; NLA shows a hotspot: Wi-Fi is up - no netsh.
$r = Invoke-Trigger @(, @($corp, $hotspot)) "" { $script:failFrom = 25; $script:failTo = 90; $script:nla = { param($s) if ($s -ge 28) { "PhoneHotspot" } else { "" } } }
Check "T19 the log failing after one good read: NLA's name still counts - no netsh while the device is on a network" ($r.Bounces -eq 1 -and $r.Netsh -eq 0) $r.Out
# 20. Nothing after the adapter restart, so netsh; its login takes 25 s - waited for (35 s), and reported.
$r = Invoke-Trigger @(, @($corp)) "" { Login 50 "CORP-SSID" "Corp WiFi" -Takes 25 }
Check "T20 a 25 s login after netsh: waited for, and the line says the handshake is captured (no failure recorded)" (
    $r.Netsh -eq 1 -and $r.Out -like "*re-associated - the EAP-TLS handshake is being captured*" -and $null -eq $r.Result) "$($r.Out) / +$($r.EndedAt)s"
# 21. The log disabled and nothing comes up: the line says the log could not be read, not that Windows made no attempt.
$r = Invoke-Trigger @(, @($corp)) "" { $script:logDisabled = $true }
Check "T21 the log disabled and nothing comes up: no 'Windows made no attempt', and the report's record has no counts" (
    $r.Netsh -eq 1 -and $r.Out -notlike "*made no attempt*" -and $r.Result -and -not $r.Result.ContainsKey('connectionsStarted')) "$($r.Out) / $($r.Result | ConvertTo-Json -Compress)"
# 22. NLA names an unreadable hotspot: on a possible target - no restart - and no claim of EAP-TLS.
$r = Invoke-Trigger @(, @($corp, @{ ssid = "Phone:Hotspot"; exportFailed = $true; status = "UNREADABLE" })) "" { $script:nla = { param($s) if ($s -ge 5) { "Phone:Hotspot" } else { "" } } }
Check "T22 NLA names an unreadable profile's network: no restart, no EAP-TLS claim" ($r.Bounces -eq 0 -and $r.Out -like "*'Phone:Hotspot', the network of a profile the agent could not read*" -and $r.Out -notlike "*EAP-TLS*") $r.Out
# 23. Windows' -ListLog failing for a moment proves nothing: the log is read as usual.
$r = Invoke-Trigger @(, @($corp)) "corp.example.com" { Login 1 "CORP-SSID" "Corp WiFi"; $script:listLogThrows = $true }
Check "T23 a ListLog that fails proves nothing: the logged success still ends the wait" ($r.Bounces -eq 0 -and $r.Out -like "*802.1X already re-authenticated*") $r.Out

# Windows chose another network by itself; SSIDs vs profile names (v5.50).
# 24. The device was on the EAP-TLS network before the trigger, and Windows now chose a hotspot without trying it: no
#     adapter restart either.
$r = Invoke-Trigger @(, @($corp, $hotspot)) "CORP-SSID" { Ev 1 8000 "PhoneHotspot"; Ev 2.5 8001 "PhoneHotspot" }
Check "T24 on the target before, on a hotspot Windows chose now (no EAP-TLS attempt): no adapter restart, and advice that works with a new run (turn the hotspot off, or -NoTrigger)" (
    $r.Bounces -eq 0 -and $r.Netsh -eq 0 -and $r.Out -like "*Windows reconnected to 'PhoneHotspot' by itself*" -and $r.Out -like "*turn 'PhoneHotspot' off*" -and
    $r.Out -like "*-NoTrigger*" -and $r.Out -notlike "*connect this device to*") $r.Out
# 25. Windows' log is disabled and NLA shows a hotspot: nothing says whether the EAP-TLS network was tried - the restart stays.
$r = Invoke-Trigger @(, @($corp, $hotspot)) "" { $script:logDisabled = $true; $script:nla = { param($s) if ($s -ge 5) { "PhoneHotspot" } else { "" } } }
Check "T25 the log disabled, NLA on a hotspot: the adapter restart stays (no log, no proof that the target was not tried)" ($r.Bounces -eq 1 -and $r.Out -notlike "*by itself*") $r.Out
# 26. One EAP-TLS profile and a profile that could not be read and never shows up (a real device had 2 of 13 such): the
#     restart brought nothing, so netsh runs - the unreadable profile is not in play.
$r = Invoke-Trigger @(, @($corp, @{ ssid = "NS-5AC:E063DAFC5207"; exportFailed = $true; status = "UNREADABLE" })) "" { }
Check "T26 an unreadable profile that never shows up does not block netsh: restart, then netsh" ($r.Bounces -eq 1 -and $r.Netsh -eq 1) $r.Out
# 27. NLA showed an unreadable profile's name before the trigger; the target was tried and Windows fell back to a hotspot,
#     so the adapter is restarted; nothing comes back - no netsh to the readable profile (the unreadable one may be in use).
$r = Invoke-Trigger @(, @($corp, $branch)) "Branch Secure" { Ev 1 8000 "CORP-SSID" "Corp WiFi"; Ev 2 8002 "CORP-SSID" "Corp WiFi"; Ev 3 8000 "PhoneHotspot"; Ev 4.5 8001 "PhoneHotspot" }
Check "T27 NLA named an unreadable profile before the trigger: after a restart that brought nothing, no netsh" ($r.Bounces -eq 1 -and $r.Netsh -eq 0) $r.Out
# 28-29. An EAP-TLS profile NAMED "Contoso" for SSID "Contoso-Secure", and a guest SSID "Contoso" (profile "Contoso 2"): the
#     guest network is not the profile's - by Windows' log (28) or by NLA's name (29).
$contoso = @{ ssid = "Contoso"; ssids = @("Contoso-Secure"); eapType = 13; oneXEnabled = $true }
$guest   = @{ ssid = "Contoso 2"; ssids = @("Contoso"); eapType = 0; oneXEnabled = $false }
$r = Invoke-Trigger @(, @($contoso, $guest)) "" { Ev 1 8000 "Contoso" "Contoso 2"; Ev 2.5 8001 "Contoso" "Contoso 2"; $script:nla = { param($s) if ($s -ge 5) { "Contoso" } else { "" } } }
Check "T28 a guest SSID equal to the EAP-TLS profile's name is another network (Windows' log): no restart, and no claim that it is a target" (
    $r.Bounces -eq 0 -and $r.Out -like "*Windows reconnected to 'Contoso' by itself*" -and $r.Out -like "*connect to 'Contoso-Secure' by hand*" -and
    $r.Out -notlike "*already reconnected*" -and $r.Out -notlike "*could not read*") $r.Out
$r = Invoke-Trigger @(, @($contoso, $guest)) "" { $script:nla = { param($s) if ($s -ge 5) { "Contoso" } else { "" } } }
Check "T29 the same with nothing in Windows' log: NLA's 'Contoso' is not the profile's network - the adapter is restarted" (
    $r.Bounces -eq 1 -and $r.Out -notlike "*could not read*" -and $r.Out -notlike "*EAP-TLS handshake*") $r.Out
# 30. After the restart a profile that could not be read logs a successful 802.1X login: its network is named, no EAP-TLS claim.
$r = Invoke-Trigger @(, @($corp, $branch)) "" { Login 24 "BRANCH-SSID" "Branch Secure" }
Check "T30 an unreadable profile's 802.1X login after the restart (Windows' log): the line names its network and does not claim EAP-TLS" (
    $r.Bounces -eq 1 -and $r.Netsh -eq 0 -and $r.Out -like "*re-associated to 'BRANCH-SSID', the network of a profile the agent could not read*" -and
    $r.Out -notlike "*EAP-TLS handshake*") $r.Out
# 31. Nothing after the restart, so netsh; in its wait one read works, then the log fails, and NLA shows the target: Wi-Fi
#     came up - nothing is recorded as "did not associate" (with Ethernet up the report would blame Windows for holding Wi-Fi off).
$r = Invoke-Trigger @(, @($corp)) "" { $script:failFrom = 50; $script:failTo = 999; $script:nla = { param($s) if ($s -ge 55) { "CORP-SSID" } else { "" } } }
Check "T31 netsh's wait: the log fails after one good read, NLA shows the target - Wi-Fi came up, no failure recorded" (
    $r.Netsh -eq 1 -and $null -eq $r.Result -and $r.Out -like "*re-associated - the EAP-TLS handshake is being captured*") "$($r.Out) / $($r.Result | ConvertTo-Json -Compress)"
# 32. After the restart the log fails, and NLA shows an unreadable profile's name: the line says so.
$r = Invoke-Trigger @(, @($corp, @{ ssid = "Phone:Hotspot"; exportFailed = $true; status = "UNREADABLE" })) "" { $script:failFrom = 21; $script:failTo = 999
    $script:nla = { param($s) if ($s -ge 30) { "Phone:Hotspot" } else { "" } } }
Check "T32 the restart's wait, log failing, NLA on an unreadable profile's network: the line names it, no netsh" (
    $r.Bounces -eq 1 -and $r.Netsh -eq 0 -and $r.Out -like "*reconnected to 'Phone:Hotspot', the network of a profile the agent could not read*") $r.Out
# 33. The first wait: NLA shows the SSID Windows' log tied to an unreadable profile (its 30 s login still running) - the
#     wait ends at once.
$r = Invoke-Trigger @(, @($corp, $branch)) "corp.example.com" { Login 1 "BRANCH-SSID" "Branch Secure" -Takes 30; $script:nla = { param($s) if ($s -ge 5) { "BRANCH-SSID" } else { "" } } }
Check "T33 the first wait ends as soon as NLA shows an SSID the log tied to an unreadable profile - no restart" (
    $r.Bounces -eq 0 -and $r.EndedAt -lt 10 -and $r.Out -like "*'BRANCH-SSID', the network of a profile the agent could not read*") "$($r.Out) / +$($r.EndedAt)s"
# 34. Two adapters: B connects to a hotspot, then A tries the target and fails - a target was tried, so the restart stays
#     (a failing login gets another attempt).
$r = Invoke-Trigger @(, @($corp, $hotspot)) "" { Ev 1 8000 "PhoneHotspot" "PhoneHotspot" $ifB; Ev 2 8001 "PhoneHotspot" "PhoneHotspot" $ifB
    Ev 8 8000 "CORP-SSID" "Corp WiFi" $ifA; Ev 8.5 12011 "CORP-SSID" "" $ifA; Ev 10 12013 "CORP-SSID" "" $ifA; Ev 10.1 8002 "CORP-SSID" "Corp WiFi" $ifA }
Check "T34 two adapters, a hotspot on B and a failed target login on A: the adapter restart stays" ($r.Bounces -eq 1 -and $r.Out -notlike "*by itself*") $r.Out

# A failed last read, manual profiles, names shared by an SSID and a profile (v5.50).
# 35. The EAP-TLS profile is set to connect manually: Windows never reconnects it by itself, so the advice is -NoTrigger or
#     connecting automatically - another run would restart the WLAN service and end the same way.
$corpManual = @{ ssid = "Corp WiFi"; ssids = @("CORP-SSID"); eapType = 13; oneXEnabled = $true; connectionMode = "manual" }
$r = Invoke-Trigger @(, @($corpManual, $hotspot)) "CORP-SSID" { Ev 1 8000 "PhoneHotspot"; Ev 2.5 8001 "PhoneHotspot" }
Check "T35 the EAP-TLS profile connects manually: no restart, and the advice is -NoTrigger or connecting automatically" (
    $r.Bounces -eq 0 -and $r.Out -like "*Windows does not reconnect 'Corp WiFi' by itself: the profile is set to connect manually*" -and $r.Out -like "*-NoTrigger*") $r.Out
# 36. Two adapters: B's hotspot is read, then the log fails while A tries the target - the skip must not decide from the
#     stale read: the restart stays.
$r = Invoke-Trigger @(, @($corp, $hotspot)) "" { Ev 1 8000 "PhoneHotspot" "PhoneHotspot" $ifB; Ev 2.5 8001 "PhoneHotspot" "PhoneHotspot" $ifB
    Ev 10 8000 "CORP-SSID" "Corp WiFi" $ifA; Ev 10.5 12011 "CORP-SSID" "" $ifA; Ev 12 12013 "CORP-SSID" "" $ifA; Ev 12.1 8002 "CORP-SSID" "Corp WiFi" $ifA
    $script:failFrom = 4; $script:failTo = 21 }
Check "T36 the last read failed after a good read showed a hotspot: the restart stays (an unseen target attempt is possible)" ($r.Bounces -eq 1 -and $r.Out -notlike "*by itself*") $r.Out
# 37. A hotspot connection logged before the WLAN service restart (during the EapHost restart) is not what Windows did after
#     it: nothing came after the restart, so the adapter is restarted.
$r = Invoke-Trigger @(, @($corp, $hotspot)) "" { Ev 1 8000 "PhoneHotspot"; Ev 2 8001 "PhoneHotspot"; $script:WlanRestartAt = $script:t0.AddSeconds(4) }
Check "T37 a connection logged before the WLAN service restart does not count as Windows' choice: the restart stays" ($r.Bounces -eq 1 -and $r.Out -notlike "*by itself*") $r.Out

# An unreadable profile is known by its name only, which stands in for its SSID - but a name that
# is a readable EAP-TLS profile's SSID is that profile's network, and an event that names its profile says which it was.
# 38. A leftover unreadable profile NAMED like the EAP-TLS profile's SSID; the target's login fails after the adapter
#     restart (12011-12013 name the SSID only): netsh follows, as for a device without that profile (T16).
$corpNamed = @{ ssid = "CORP-SSID"; exportFailed = $true; status = "UNREADABLE" }
$r = Invoke-Trigger @(, @($corp, $corpNamed)) "" { Ev 25 8000 "CORP-SSID" "Corp WiFi"; Ev 25.5 12011 "CORP-SSID" ""; Ev 27 12013 "CORP-SSID" ""; Ev 27.1 8002 "CORP-SSID" "Corp WiFi" }
Check "T38 an unreadable profile named like the EAP-TLS profile's SSID: the target's failed login does not count as that profile - netsh follows" (
    $r.Bounces -eq 1 -and $r.Netsh -eq 1) $r.Out
# 39. The same profiles; NLA showed that SSID before the trigger, the target was tried, Windows fell back to a hotspot and the
#     adapter restart brought nothing: netsh follows (it connects the profile whose SSID NLA showed - no other network).
$r = Invoke-Trigger @(, @($corp, $hotspot, $corpNamed)) "CORP-SSID" { Ev 1 8000 "CORP-SSID" "Corp WiFi"; Ev 2 8002 "CORP-SSID" "Corp WiFi"; Ev 3 8000 "PhoneHotspot"; Ev 4.5 8001 "PhoneHotspot" }
Check "T39 NLA named the EAP-TLS profile's SSID before the trigger, which is also an unreadable profile's name: after a restart that brought nothing, netsh follows" (
    $r.Bounces -eq 1 -and $r.Netsh -eq 1) $r.Out
# 40. Control: the unreadable profile names itself in Windows' log (its 8000) and fails - no netsh to the readable profile.
$r = Invoke-Trigger @(, @($corp, $corpNamed)) "" { Ev 25 8000 "CORP-SSID" "CORP-SSID"; Ev 25.5 12011 "CORP-SSID" ""; Ev 27 12013 "CORP-SSID" ""; Ev 27.1 8002 "CORP-SSID" "CORP-SSID" }
Check "T40 control: the unreadable profile named in Windows' log as the profile of the failed login - no netsh" ($r.Bounces -eq 1 -and $r.Netsh -eq 0) $r.Out
# 41. An unreadable profile NAMED "Guest" beside a readable PSK profile "Guest-PSK" for SSID
#     "Guest". Windows connects to the PSK network by itself - its events name their profile, so that is another network:
#     no restart, the skip recorded with the moment it judged from (before, the connection counted as a target's success).
$r = Invoke-Trigger @(, @($corp, @{ ssid = "Guest"; exportFailed = $true; status = "UNREADABLE" }, @{ ssid = "Guest-PSK"; ssids = @("Guest"); eapType = 0; oneXEnabled = $false })) "" {
    Ev 1 8000 "Guest" "Guest-PSK"; Ev 2.5 8001 "Guest" "Guest-PSK" }
Check "T41 another profile's connection to an SSID equal to an unreadable profile's name: another network - no restart, the skip recorded with its moment" (
    $r.Bounces -eq 0 -and $r.Out -like "*Windows reconnected to 'Guest' by itself*" -and $r.Out -notlike "*already reconnected*" -and
    $r.Result -and $r.Result.restartSkipped -and $r.Result.since) "$($r.Out) / $($r.Result | ConvertTo-Json -Compress)"
# 42. The same with NLA showing "Guest" from +5 s - NLA's name matched the unreadable profile's
#     NAME and ended the wait as "on a profile the agent could not read", with no record; Windows' log decides.
$r = Invoke-Trigger @(, @($corp, @{ ssid = "Guest"; exportFailed = $true; status = "UNREADABLE" }, @{ ssid = "Guest-PSK"; ssids = @("Guest"); eapType = 0; oneXEnabled = $false })) "" {
    Ev 1 8000 "Guest" "Guest-PSK"; Ev 2.5 8001 "Guest" "Guest-PSK"; $script:nla = { param($s) if ($s -ge 5) { "Guest" } else { "" } } }
Check "T42 the same with NLA showing 'Guest': Windows' log decides - another network, no restart, the skip recorded" (
    $r.Bounces -eq 0 -and $r.Out -like "*Windows reconnected to 'Guest' by itself*" -and $r.Out -notlike "*could not read*" -and
    $r.Result -and $r.Result.restartSkipped) "$($r.Out) / $($r.Result | ConvertTo-Json -Compress)"
# 43. NLA shows "Guest" from the start, before Windows' log has the connection: an unreadable
#     profile's name does not end the wait - the log does.
$guestU = @{ ssid = "Guest"; exportFailed = $true; status = "UNREADABLE" }; $guestP = @{ ssid = "Guest-PSK"; ssids = @("Guest"); eapType = 0; oneXEnabled = $false }
$r = Invoke-Trigger @(, @($corp, $guestU, $guestP)) "" { Ev 1 8000 "Guest" "Guest-PSK"; Ev 2.5 8001 "Guest" "Guest-PSK"; $script:nla = { param($s) "Guest" } }
Check "T43 NLA showing an unreadable profile's name from the start does not end the wait: Windows' log names another network - no restart, the skip recorded" (
    $r.Bounces -eq 0 -and $r.Out -like "*Windows reconnected to 'Guest' by itself*" -and $r.Result -and $r.Result.restartSkipped) "$($r.Out) / $($r.Result | ConvertTo-Json -Compress)"
# 44. Two adapters: A connects to Guest (the PSK profile), then B to Home; NLA shows A's "Guest". Every network another
#     profile connected to counts, not only the latest.
$r = Invoke-Trigger @(, @($corp, $guestU, $guestP, @{ ssid = "Home-PSK"; ssids = @("Home"); eapType = 0; oneXEnabled = $false })) "" {
    Ev 1 8000 "Guest" "Guest-PSK" $ifA; Ev 2.5 8001 "Guest" "Guest-PSK" $ifA; Ev 3 8000 "Home" "Home-PSK" $ifB; Ev 4.5 8001 "Home" "Home-PSK" $ifB
    $script:nla = { param($s) if ($s -ge 5) { "Guest" } else { "" } } }
Check "T44 two adapters on two other networks, NLA on the first: not an unreadable profile's network - no restart, the skip recorded" (
    $r.Bounces -eq 0 -and $r.Out -notlike "*could not read*" -and $r.Result -and $r.Result.restartSkipped) "$($r.Out) / $($r.Result | ConvertTo-Json -Compress)"
# 45. The target fails on A, the PSK profile connects to Guest on B and NLA shows it; the adapter restart brings nothing:
#     "Guest" is that connection, not the unreadable profile - netsh follows.
$r = Invoke-Trigger @(, @($corp, $guestU, $guestP)) "" { Ev 1 8000 "CORP-SSID" "Corp WiFi" $ifA; Ev 1.5 12011 "CORP-SSID" "" $ifA; Ev 3 12013 "CORP-SSID" "" $ifA; Ev 3.1 8002 "CORP-SSID" "Corp WiFi" $ifA
    Ev 4 8000 "Guest" "Guest-PSK" $ifB; Ev 5.5 8001 "Guest" "Guest-PSK" $ifB; $script:nla = { param($s) if ($s -ge 6 -and $s -lt 18) { "Guest" } else { "" } } }
Check "T45 another profile's connection named like an unreadable profile does not keep netsh away: restart, then netsh" ($r.Bounces -eq 1 -and $r.Netsh -eq 1) $r.Out

# The device was on a target before the restart and no login came back: the line says what Windows logged since the restart
# (v5.58) - "it is re-authenticating; the handshake is being captured" only while a login is still running. The decisions do
# not change: no adapter restart in any of these.
# 46. One login that fails seconds after the restart, and no other: after an EAP failure Windows blocks the network for minutes.
$r = Invoke-Trigger @(, @($corp)) "CORP-SSID" { Ev 6 8000 "CORP-SSID" "Corp WiFi"; Ev 12.5 12011 "CORP-SSID" ""; Ev 12.7 12013 "CORP-SSID" ""; Ev 13.3 8002 "CORP-SSID" "Corp WiFi" }
Check "T46 on the target before, one failed login and no other (Windows blocks the network): no adapter restart, and the line says the login failed - not 're-authenticating'" (
    $r.Bounces -eq 0 -and $r.Netsh -eq 0 -and $r.Out -notlike "*re-authenticating*" -and
    $r.Out -match "\[\*\] Wi-Fi was on target 'CORP-SSID' before the restart\. Windows started the 802\.1X login 1 time since the restart and none succeeded - the attempt is in the capture") $r.Out
# 47. Control: a login still running when the wait ends (45 s) - 're-authenticating' is true there.
$r = Invoke-Trigger @(, @($corp)) "CORP-SSID" { Ev 2 8000 "CORP-SSID" "Corp WiFi"; Ev 2.5 12011 "CORP-SSID" "" }
Check "T47 control: a login still running when the wait ends - 'it is re-authenticating; the handshake is being captured', waited for to 45 s" (
    $r.Bounces -eq 0 -and $r.Out -match "\[\+\] Wi-Fi was on target 'CORP-SSID' before the restart - it is re-authenticating; the handshake is being captured\." -and $r.EndedAt -ge 44) "$($r.Out) / +$($r.EndedAt)s"
# 48. Nothing logged since the restart (the log readable): Windows has not tried - the line says so, counting the seconds from
#     the WLAN service restart (6 s before the wait began, as a slow service start makes it), not from the wait's start.
$r = Invoke-Trigger @(, @($corp)) "CORP-SSID" { $script:WlanRestartAt = $script:t0.AddSeconds(-6) }
Check "T48 on the target before and nothing logged since the restart: the line says Windows logged no new attempt in the 26 s since the restart - not 're-authenticating'" (
    $r.Bounces -eq 0 -and $r.Netsh -eq 0 -and $r.Out -match "Windows logged no new connection attempt to it in the 26 s since the restart" -and $r.Out -notlike "*re-authenticating*") $r.Out
# 49. Windows' log cannot be read at all: the line claims nothing.
$r = Invoke-Trigger @(, @($corp)) "CORP-SSID" { $script:failFrom = 0; $script:failTo = 999 }
Check "T49 on the target before and the log unreadable throughout: the line says the log could not be read - no login claimed" (
    $r.Bounces -eq 0 -and $r.Out -match "Windows' Wi-Fi log could not be read to say whether it reconnected" -and $r.Out -notlike "*re-authenticating*" -and $r.Out -notlike "*none succeeded*") $r.Out
# 50. A connection that failed before 802.1X (8000 -> 8002): no login began.
$r = Invoke-Trigger @(, @($corp)) "CORP-SSID" { Ev 3 8000 "CORP-SSID" "Corp WiFi"; Ev 4 8002 "CORP-SSID" "Corp WiFi" }
Check "T50 on the target before, a connection that failed before 802.1X: the line says Windows never reached the 802.1X login" (
    $r.Bounces -eq 0 -and $r.Out -match "Windows tried to connect 1 time since the restart but never reached the 802\.1X login" -and $r.Out -notlike "*re-authenticating*") $r.Out
# 51. A login running at the last good read, then the log fails until the wait ends: that read is not stated as now - the
#     login may have failed since.
$r = Invoke-Trigger @(, @($corp)) "CORP-SSID" { Ev 2 8000 "CORP-SSID" "Corp WiFi"; Ev 2.5 12011 "CORP-SSID" ""; $script:failFrom = 30; $script:failTo = 999 }
Check "T51 a login running at the last good read, the later reads failing: the log could not be read, a login was in progress at its last read - not 're-authenticating'" (
    $r.Bounces -eq 0 -and $r.Out -match "could not be read at the end of the wait; at its last read an 802\.1X login was in progress" -and $r.Out -notlike "*re-authenticating*") $r.Out
# 52. A failed login was read, then the later reads fail: a retry after it would be unseen - the line does not say 'none succeeded'.
$r = Invoke-Trigger @(, @($corp)) "CORP-SSID" { Ev 3 8000 "CORP-SSID" "Corp WiFi"; Ev 3.5 12011 "CORP-SSID" ""; Ev 4 12013 "CORP-SSID" ""; Ev 4.1 8002 "CORP-SSID" "Corp WiFi"
    $script:failFrom = 15; $script:failTo = 999 }
Check "T52 a failed login read before the log started failing: the line says the log could not be read - not 'none succeeded'" (
    $r.Bounces -eq 0 -and $r.Out -match "could not be read" -and $r.Out -notlike "*none succeeded*" -and $r.Out -notlike "*re-authenticating*") $r.Out
# 53. A login Windows gives up without a 12013 (12011, then 8002 "cancelled" - it waits for the user to trust the server): counted.
$r = Invoke-Trigger @(, @($corp)) "CORP-SSID" { Ev 6 8000 "CORP-SSID" "Corp WiFi"; Ev 8 12011 "CORP-SSID" ""; Ev 9 8002 "CORP-SSID" "Corp WiFi" }
Check "T53 a login ended by 8002 alone: the line counts it as a failed 802.1X login - not 'never reached the 802.1X login'" (
    $r.Bounces -eq 0 -and $r.Out -match "Windows started the 802\.1X login 1 time since the restart and none succeeded" -and $r.Out -notlike "*never reached*") $r.Out
# 54. A connection still associating when the wait ends (its 8000, no 802.1X yet, through 45 s): not "re-authenticating".
$r = Invoke-Trigger @(, @($corp)) "CORP-SSID" { Ev 2 8000 "CORP-SSID" "Corp WiFi" }
Check "T54 a connection still associating at 45 s: the line says Windows is still connecting, its 802.1X login not begun - not 're-authenticating'" (
    $r.Bounces -eq 0 -and $r.Out -match "Windows is still connecting - its 802\.1X login had not begun when the wait ended" -and $r.Out -notlike "*re-authenticating*" -and $r.EndedAt -ge 44) "$($r.Out) / +$($r.EndedAt)s"
# 55. A login that starts in the wait's last second (after its last read): the read right before the line sees it.
$r = Invoke-Trigger @(, @($corp)) "CORP-SSID" { Ev 19.4 8000 "CORP-SSID" "Corp WiFi"; Ev 19.6 12011 "CORP-SSID" "" }
Check "T55 a login that starts in the wait's last second: the line sees it (re-authenticating) - not 'no new connection attempt'" (
    $r.Bounces -eq 0 -and $r.Out -like "*it is re-authenticating; the handshake is being captured*" -and $r.Out -notlike "*no new connection attempt*") $r.Out
# 56. Two EAP-TLS profiles: the device was on one, and Windows tried the other and failed. The count names no network.
$lab = @{ ssid = "Corp Lab"; ssids = @("LAB-SSID"); eapType = 13; oneXEnabled = $true }
$r = Invoke-Trigger @(, @($corp, $lab)) "CORP-SSID" { Ev 5 8000 "LAB-SSID" "Corp Lab"; Ev 6 12011 "LAB-SSID" ""; Ev 7 12013 "LAB-SSID" ""; Ev 7.1 8002 "LAB-SSID" "Corp Lab" }
Check "T56 two EAP-TLS profiles, the other one tried and failed: the line counts the login without pinning it on the network the device was on" (
    $r.Bounces -eq 0 -and $r.Out -match "Wi-Fi was on target 'CORP-SSID' before the restart\. Windows started the 802\.1X login 1 time since the restart and none succeeded" -and $r.Out -notmatch "login there") $r.Out
# 57. A connection whose event names no network (its EventData empty): no claim that Windows did not try.
$r = Invoke-Trigger @(, @($corp)) "CORP-SSID" { Ev 3 8000 "" "" }
Check "T57 a connection whose event names no network: the line says what happened cannot be told - not 'no new connection attempt'" (
    $r.Bounces -eq 0 -and $r.Out -match "Windows logged 1 event since the restart that names no network, so what happened on it cannot be told" -and $r.Out -notlike "*no new connection attempt*") $r.Out
# 58. Windows tries a PEAP network (not a target) and fails, and nothing on the EAP-TLS network: its login is not counted.
$homePeap = @{ ssid = "Home PEAP"; ssids = @("HOME"); eapType = 25; oneXEnabled = $true }
$r = Invoke-Trigger @(, @($corp, $homePeap)) "CORP-SSID" { Ev 3 8000 "HOME" "Home PEAP"; Ev 4 12011 "HOME" ""; Ev 5 12013 "HOME" ""; Ev 5.1 8002 "HOME" "Home PEAP" }
Check "T58 another network's failed 802.1X login (a PEAP profile) is not counted: the line says no new attempt to the EAP-TLS network" (
    $r.Bounces -eq 0 -and $r.Out -match "Windows logged no new connection attempt to it" -and $r.Out -notlike "*started the 802.1X login*") $r.Out
# 59. The loop's reads work, the read right before the line fails: the loop's older read is not stated as now.
$r = Invoke-Trigger @(, @($corp)) "CORP-SSID" { Ev 3 8000 "CORP-SSID" "Corp WiFi"; Ev 3.5 12011 "CORP-SSID" ""; Ev 4 12013 "CORP-SSID" ""; Ev 4.1 8002 "CORP-SSID" "Corp WiFi"
    $script:failFrom = 20; $script:failTo = 999 }
Check "T59 only the read right before the line fails: the line says the log could not be read - not the loop's 'none succeeded'" (
    $r.Bounces -eq 0 -and $r.Out -match "could not be read to say whether it reconnected" -and $r.Out -notlike "*none succeeded*") $r.Out
# 60. Windows connects to another network in the wait's last second (after its last read): the line says so.
$r = Invoke-Trigger @(, @($corp, @{ ssid = "Guest-PSK"; ssids = @("Guest"); eapType = 0; oneXEnabled = $false })) "CORP-SSID" { Ev 19.4 8000 "Guest" "Guest-PSK"; Ev 19.7 8001 "Guest" "Guest-PSK" }
Check "T60 another network connected in the wait's last second: the line names it - not 'in case it reconnects later'" (
    $r.Bounces -eq 0 -and $r.Out -match "Windows connected to 'Guest' since the restart instead, and logged no attempt to connect to it" -and $r.Out -notlike "*reconnects later*") $r.Out

Write-Host ""
if ($script:fail -eq 0) { Write-Host "ALL AGENT TRIGGER TESTS PASS ($($script:pass) checks, PowerShell $($PSVersionTable.PSVersion))" -ForegroundColor Green; exit 0 }
Write-Host "$($script:fail) AGENT TRIGGER TEST(S) FAILED" -ForegroundColor Red
exit 1
