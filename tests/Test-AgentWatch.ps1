<#
.SYNOPSIS
    Runs the agent's watch loop - its real code - on stand-ins, scenario by scenario (v5.50).

.DESCRIPTION
    Watch mode keeps capturing until a login is slow: every 5 seconds it reads the
    supplicant's own logs (Get-WatchEvents), times the logins (Find-WatchHit), captures 30 seconds more once it caught one,
    and stops at its time limit otherwise. Its loop is inline code, so Test-AgentLogic could only check its text, and two defects
    of v5.48 got through such checks. This test takes the
    `if ($WatchMinutes -gt 0) { ... }` block from IdentityInspector.ps1 as it is - with the real Find-WatchHit and
    Get-WatchCapi2Start - and runs it with stand-ins for the clock, the console messages and Get-WatchEvents (events per
    log, a log that cannot be read for a while, a log Windows says is missing). Nothing on the machine is touched. Run by
    Test-AgentLogic.ps1 in the same edition; on its own:
        pwsh -NoProfile -File tests/Test-AgentWatch.ps1
        powershell -NoProfile -ExecutionPolicy Bypass -File tests/Test-AgentWatch.ps1
    Exit code 0 and "ALL AGENT WATCH TESTS PASS" = pass.
#>
param([string]$AgentPath = "")
$ErrorActionPreference = "Stop"
if (-not $AgentPath) { $AgentPath = Join-Path (Split-Path $PSScriptRoot -Parent) "IdentityInspector.ps1" }

$tokens = $null; $perr = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($AgentPath, [ref]$tokens, [ref]$perr)
if ($perr -and $perr.Count) { $perr | ForEach-Object { Write-Host ("PARSE ERROR line " + $_.Extent.StartLineNumber + ": " + $_.Message) -ForegroundColor Red }; exit 1 }
$want = @("Find-WatchHit", "Get-WatchCapi2Start")
foreach ($d in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $want -contains $n.Name }, $true)) {
    . ([scriptblock]::Create($d.Extent.Text))
}
$blk = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.IfStatementAst] -and
    $n.Clauses.Count -ge 1 -and $n.Clauses[0].Item1.Extent.Text -eq '$WatchMinutes -gt 0' -and $n.Extent.Text.Contains('Find-WatchHit') }, $true))

$script:pass = 0; $script:fail = 0
function Check {
    param([string]$Name, [bool]$Cond, [string]$Extra = "")
    if ($Cond) { $script:pass++; Write-Host "PASS  $Name" }
    else       { $script:fail++; Write-Host "FAIL  $Name  -- $Extra" -ForegroundColor Red }
}
$missing = @($want | Where-Object { -not (Get-Command $_ -CommandType Function -ErrorAction SilentlyContinue) })
Check "the watch block and its functions were found in the agent" ($blk.Count -eq 1 -and $missing.Count -eq 0) "block $($blk.Count), missing: $($missing -join ', ')"
if ($blk.Count -ne 1) { exit 1 }
$blockText = $blk[0].Extent.Text

# ---- the stand-ins ----------------------------------------------------------------------------------------------------
$script:t0 = [datetime]"2026-11-24T10:00:00"
$script:now = $script:t0
$script:out = New-Object System.Collections.Generic.List[string]
$script:evs = @()
$script:failLog = @(); $script:failFrom = 0; $script:failTo = 0   # these logs cannot be read from failFrom to failTo (s)
$script:missLog = @(); $script:missFrom = 0; $script:missTo = 0   # Windows says these logs are disabled from missFrom to missTo
$ifA = "{aaaaaaaa-1111-2222-3333-444444444444}"
function Get-Date { return $script:now }
function Start-Sleep { param([int]$Seconds, [int]$Milliseconds) $script:now = $script:now.AddSeconds($Seconds).AddMilliseconds($Milliseconds) }
function Write-H   { param($m) }
function Write-OK  { param($m) $script:out.Add("[+] $m") }
function Write-Inf { param($m) $script:out.Add("[*] $m") }
function Write-Err { param($m) $script:out.Add("[!] $m") }
function Enable-WatchKeepAwake { return $true }
function Get-WatchEvents { param([datetime]$Since)
    # A loop that reads without the clock moving would never end here (the stand-in clock moves only with Start-Sleep):
    # stop it, so a broken loop fails its scenario instead of hanging the test.
    $script:reads++
    if ($script:reads -gt 5000) { throw "stand-in: the watch read its logs 5000 times - its loop does not end" }
    $s = ($script:now - $script:t0).TotalSeconds
    $failed = @(); if ($s -ge $script:failFrom -and $s -lt $script:failTo) { $failed = @($script:failLog) }
    # Logs that cannot be read in windows of their own: @{ <log> = @(from, to) } (s).
    foreach ($lg in @($script:failWins.Keys)) { $w = $script:failWins[$lg]; if ($s -ge $w[0] -and $s -lt $w[1] -and $failed -notcontains $lg) { $failed += $lg } }
    $miss   = @(); if ($s -ge $script:missFrom -and $s -lt $script:missTo) { $miss = @($script:missLog) }
    $e = @($script:evs | Where-Object { $_.Time -ge $Since -and $_.Time -le $script:now -and $failed -notcontains $_.Log -and $miss -notcontains $_.Log })
    # Read = the logs whose read worked, as the real one - a disabled log answers "no events", so it is among them.
    $read = @(@("WLAN", "Wired", "RasTls", "EapHost") | Where-Object { $failed -notcontains $_ })
    return @{ Events = [object[]]$e; Failed = $failed; Missing = $miss; Read = $read } }
$script:rid = 0
# An event of a log at second $At (WLAN events carry the adapter, RasTls and EapHost name none).
function E([string]$Log, [int]$Id, [double]$At) {
    $script:rid++
    [pscustomobject]@{ Log = $Log; RecordId = $script:rid; Id = $Id; Time = $script:t0.AddSeconds($At); Iface = $(if ($Log -eq "WLAN") { $ifA } else { "*" }); Reason = $null } }

function Invoke-Watch {
    # Runs the watch block once for $Minutes. Returns the record it writes for the report, when it stopped (s) and what it said.
    param([int]$Minutes, [scriptblock]$Setup)
    $script:now = $script:t0; $script:out.Clear(); $script:evs = @(); $script:reads = 0
    $script:failLog = @(); $script:failFrom = 0; $script:failTo = 0; $script:missLog = @(); $script:missFrom = 0; $script:missTo = 0; $script:failWins = @{}
    & $Setup
    $WatchMinutes = $Minutes
    $script:PreflightData = @{ checks = @{} }
    $script:PktmonState = $null; $script:Capi2WindowStart = $script:t0; $script:KeptAwake = $false
    $PreflightFile = Join-Path ([IO.Path]::GetTempPath()) ("ii-watch-" + [guid]::NewGuid().ToString("N") + ".json")
    # The status line goes straight to the console; keep it out of the test's output.
    $consoleOut = [Console]::Out; $sink = New-Object System.IO.StringWriter
    [Console]::SetOut($sink)
    $err = $null
    try { . ([scriptblock]::Create($blockText)) | Out-Null }
    catch { $err = "$($_.Exception.Message)" }
    finally { [Console]::SetOut($consoleOut); Remove-Item $PreflightFile -Force -ErrorAction SilentlyContinue }
    $w = if ($err) { $null } else { $script:PreflightData['watch'] }
    return [pscustomobject]@{ W = $w; StoppedAt = ($script:now - $script:t0).TotalSeconds; Out = @($script:out) -join " | "; Error = $err }
}
function Show($r) {
    if ($r.Error) { return "ERROR: $($r.Error)" }
    "stopped +$($r.StoppedAt)s, reason $($r.W.reason), slowest $($r.W.slowest), prompted $($r.W.prompted), hit $($r.W.hit | ConvertTo-Json -Compress) / $($r.Out)" }

# 1. A slow login (12 s, no certificate prompt): caught, then 30 s more.
$r = Invoke-Watch 10 { $script:evs = @((E WLAN 12011 20), (E WLAN 12012 32)) }
Check "W1 a 12 s login: caught at the next check, then 30 s more" (
    $r.W.reason -eq "slow" -and $r.W.hit.seconds -eq 12 -and $r.StoppedAt -ge 64 -and $r.StoppedAt -le 70) (Show $r)
# 2. A login that waited for Windows' server-certificate prompt (RasTls 107 at once, success 16.5 s later): no hit.
$r = Invoke-Watch 2 { $script:evs = @((E WLAN 12011 20), (E RasTls 107 20.5), (E WLAN 12012 37)) }
Check "W2 a prompt wait: no hit, counted as prompted, the watch runs to its limit" (
    $r.W.reason -eq "time-limit" -and $r.W.prompted -eq 1 -and $r.StoppedAt -ge 120 -and $r.StoppedAt -lt 126) (Show $r)
# 3. A stall with a 107 and an EapHost 2086 inside it, EapHost readable: the failure makes it a hit.
$r = Invoke-Watch 10 { $script:evs = @((E WLAN 12011 20), (E RasTls 107 21), (E EapHost 2086 25), (E WLAN 12012 35)) }
Check "W3 a 107 with a failure inside it is no prompt wait: caught" ($r.W.reason -eq "slow" -and $r.W.prompted -eq 0) (Show $r)
# 4. EapHost cannot be read for the whole watch, and the same stall comes after the first two-minute hold: its 2086 is never
#    read, so the prompt rule must not call it a prompt wait (v5.48 did).
$r = Invoke-Watch 10 { $script:evs = @((E WLAN 12011 200), (E RasTls 107 201), (E EapHost 2086 205), (E WLAN 12012 215))
    $script:failLog = @("EapHost"); $script:failFrom = 0; $script:failTo = 99999 }
Check "W4 EapHost unreadable for the whole watch: a slow login with a 107 is still caught (no prompt rule once EapHost's events are given up)" (
    $r.W.reason -eq "slow" -and $r.W.prompted -eq 0 -and $r.W.hit.seconds -eq 15) (Show $r)
# 5. A 2-minute watch; a 12 s login ends at +112 s, and EapHost cannot be read from +110 s on: the checks at +115 and +120 s
#    hold the hit back, and the limit comes - one more check, 5 s later, decides (v5.48 lost the hit and said no login was
#    slow). EapHost's events from then on are given up, and the record says from when.
$r = Invoke-Watch 2 { $script:evs = @((E WLAN 12011 100), (E WLAN 12012 112)); $script:failLog = @("EapHost"); $script:failFrom = 110; $script:failTo = 99999 }
$lostE = @(@($r.W.lost) | Where-Object { $_.log -eq "EapHost" })
Check "W5 a hit held back by a failed read at the time limit is taken, then 30 s more; the record names the log given up" (
    $r.W.reason -eq "slow" -and $r.W.hit.seconds -eq 12 -and $r.StoppedAt -ge 149 -and $r.StoppedAt -le 161 -and $r.Out -like "*Caught a login that took 12s*" -and
    $lostE.Count -eq 1 -and ([datetime]$lostE[0].from) -le $script:t0.AddSeconds(105) -and ([datetime]$lostE[0].from) -ge $script:t0.AddSeconds(100) -and $null -eq $lostE[0].until) (Show $r)
# 6. The same login with every log readable is caught at +115 s: its 30 s run past the limit.
$r = Invoke-Watch 2 { $script:evs = @((E WLAN 12011 100), (E WLAN 12012 112)) }
Check "W6 a login caught near the limit gets its 30 s, also past the limit" ($r.W.reason -eq "slow" -and $r.StoppedAt -ge 144 -and $r.StoppedAt -le 151) (Show $r)
# 7. RasTls is disabled at the first checks and enabled by +15 s (spans have an end since v5.50 - until
#    then the rule stayed off for the rest of the watch): a prompt wait after it is back has all its events, so the prompt
#    rule judges it - no hit; the same login while it was off is judged without the rule - caught, marked as possibly a prompt
#    wait, and the console says so.
$r = Invoke-Watch 10 { $script:evs = @((E WLAN 12011 50), (E RasTls 107 50.5), (E WLAN 12012 67)); $script:missLog = @("RasTls"); $script:missFrom = 0; $script:missTo = 12 }
$lostR = @(@($r.W.lost) | Where-Object { $_.log -eq "RasTls" })
Check "W7 RasTls disabled at the start and back by +15 s: a later prompt wait is judged by the rule (no hit), and the span has its end" (
    $r.W.reason -eq "time-limit" -and $r.W.prompted -eq 1 -and $lostR.Count -eq 1 -and $lostR[0].until -and ([datetime]$lostR[0].until) -le $script:t0.AddSeconds(16)) (Show $r)
$r = Invoke-Watch 10 { $script:evs = @((E WLAN 12011 20), (E RasTls 107 20.5), (E WLAN 12012 37)); $script:missLog = @("RasTls"); $script:missFrom = 0; $script:missTo = 60 }
Check "W7b the same login while RasTls was off: caught, marked as possibly a prompt wait, and the console says so" (
    $r.W.reason -eq "slow" -and $r.W.hit.promptUnknown -eq $true -and $r.Out -like "*may have waited for the certificate prompt*") (Show $r)
# 8. A login still running after 60 s: caught as hung.
$r = Invoke-Watch 10 { $script:evs = @((E WLAN 12011 20)) }
Check "W8 a login still running after 60 s: caught as hung" ($r.W.reason -eq "hung" -and $r.StoppedAt -le 120) (Show $r)
# 9. Nothing slow and every log readable: the watch stops at its limit - not later.
$r = Invoke-Watch 2 { $script:evs = @((E WLAN 12011 20), (E WLAN 12012 22)) }
Check "W9 no slow login: stops at the limit, slowest 2 s" ($r.W.reason -eq "time-limit" -and $r.W.slowest -eq 2 -and $r.StoppedAt -ge 120 -and $r.StoppedAt -lt 126) (Show $r)

# Further cases.
# 10-11. A prompt wait judged long BEFORE a prompt log stops being readable stays a prompt wait: only logins that end after
#     the loss lose the prompt rule (v5.50's first draft dropped it for the whole watch and stopped on the old login).
$pw = { @((E WLAN 12011 20), (E RasTls 107 20.5), (E WLAN 12012 37)) }
$r = Invoke-Watch 10 { $script:evs = & $pw; $script:failLog = @("RasTls"); $script:failFrom = 200; $script:failTo = 400 }
Check "W10 a prompt wait at +20 s, RasTls unreadable from +200 to +400 s: still a prompt wait - no hit, the watch runs to its limit" (
    $r.W.reason -eq "time-limit" -and $r.W.prompted -eq 1 -and @(@($r.W.lost) | Where-Object { $_.log -eq "RasTls" }).Count -eq 1) (Show $r)
$r = Invoke-Watch 2 { $script:evs = & $pw; $script:failLog = @("RasTls"); $script:failFrom = 112; $script:failTo = 99999 }
Check "W11 the same with RasTls failing from +112 s to the end: the final check keeps the old prompt wait - no hit" ($r.W.reason -eq "time-limit" -and $r.W.prompted -eq 1) (Show $r)
# 12. WLAN AutoConfig unreadable from +110 s: the login that started at +100 s cannot be timed, and the record says from when
#     the Wi-Fi log was given up (the report must not say that no login started).
$r = Invoke-Watch 2 { $script:evs = @((E WLAN 12011 100), (E WLAN 12012 112)); $script:failLog = @("WLAN"); $script:failFrom = 110; $script:failTo = 99999 }
Check "W12 the Wi-Fi log given up at the end: no login timed, and the record names WLAN with its moment" (
    $r.W.reason -eq "time-limit" -and $r.W.logins -eq 0 -and @(@($r.W.lost) | Where-Object { $_.log -eq "WLAN" }).Count -eq 1) (Show $r)

# The spans have an end, and what they could hide is left out.
# 13. WLAN AutoConfig unreadable from +108 to +400 s in a 10-minute watch: the login that started at +100 s has its result
#     among the events never read - not timed, and no hung login (before, it stopped the watch as "still running after 60 s");
#     the login after the log is back is timed, and the span has its end.
$r = Invoke-Watch 10 { $script:evs = @((E WLAN 12011 100), (E WLAN 12012 112), (E WLAN 12011 450), (E WLAN 12012 452)); $script:failLog = @("WLAN"); $script:failFrom = 108; $script:failTo = 400 }
$lostW = @(@($r.W.lost) | Where-Object { $_.log -eq "WLAN" })
Check "W13 the Wi-Fi log unreadable for 5 minutes: no hung hit for the login it cut off, the later login is timed, the span has its end" (
    $r.W.reason -eq "time-limit" -and $r.W.logins -eq 1 -and $r.W.slowest -eq 2 -and $lostW.Count -eq 1 -and $lostW[0].until -and
    ([datetime]$lostW[0].from) -le $script:t0.AddSeconds(105) -and ([datetime]$lostW[0].until) -ge $script:t0.AddSeconds(220) -and
    ([datetime]$lostW[0].until) -le $script:t0.AddSeconds(405) -and $r.Out -like "*no Wi-Fi outage in what Windows' logs showed*") (Show $r)
# 14. Two failed connections read (+100, +110 s), then the Wi-Fi log unreadable to +400 s with the connection at +120 s among
#     the lost events: no outage hit.
$r = Invoke-Watch 10 { $script:evs = @((E WLAN 8002 100), (E WLAN 8002 110), (E WLAN 8001 120)); $script:failLog = @("WLAN"); $script:failFrom = 113; $script:failTo = 400 }
Check "W14 an outage whose end is among the lost Wi-Fi events: no outage hit" ($r.W.reason -eq "time-limit" -and $null -eq $r.W.hit) (Show $r)
# 15. RasTls unreadable from +15 s to +400 s: a 16 s login at +200 s with a 107 is judged without the prompt rule - caught as
#     possibly a prompt wait, and the record says so.
$r = Invoke-Watch 10 { $script:evs = @((E WLAN 12011 200), (E RasTls 107 200.5), (E WLAN 12012 216)); $script:failLog = @("RasTls"); $script:failFrom = 15; $script:failTo = 400 }
Check "W15 a slow success while RasTls's events are missing: caught, marked as possibly a prompt wait" (
    $r.W.reason -eq "slow" -and $r.W.hit.promptUnknown -eq $true -and $r.W.prompted -eq 0) (Show $r)
# 16. Two failures read, the Wi-Fi log unreadable from +113 to +300 s, then a real outage -
#     a failure every 10 s from +350 s and no connection: the failures after the span start a new outage, which is caught
#     (before, the span between the first failure and them hid every later outage).
$r = Invoke-Watch 10 { $script:evs = @((E WLAN 8002 100), (E WLAN 8002 110)) + @(foreach ($t in 35..59) { E WLAN 8002 ($t * 10) })
    $script:failLog = @("WLAN"); $script:failFrom = 113; $script:failTo = 300 }
Check "W16 a real outage after a lost Wi-Fi log span is caught - timed from the first failure after it" (
    $r.W.reason -eq "no-connect" -and ([datetime]$r.W.hit.start) -ge $script:t0.AddSeconds(350) -and $r.StoppedAt -lt 480) (Show $r)
# 17-18. An outage - or a hung login - already proven before a span began is caught. A failure every
#     10 s from +100 s; EapHost unreadable from +150 s (the hits are held), the Wi-Fi log from +172 s: 8 failures over 70 s
#     were read before its events went missing (before, the span after them hid the outage, and the watch said there was none).
$r = Invoke-Watch 10 { $script:evs = @(foreach ($t in 10..50) { E WLAN 8002 ($t * 10) }); $script:failWins = @{ EapHost = @(150, 99999); WLAN = @(172, 99999) } }
Check "W17 an outage proven before the Wi-Fi log's events went missing is caught, its end unknown" (
    $r.W.reason -eq "no-connect" -and ([datetime]$r.W.hit.start) -eq $script:t0.AddSeconds(100) -and -not $r.W.hit.ok) (Show $r)
$r = Invoke-Watch 10 { $script:evs = @((E WLAN 12011 100)); $script:failWins = @{ EapHost = @(150, 99999); WLAN = @(165, 99999) } }
Check "W18 a login still open 60 s before the Wi-Fi log's events went missing is caught as hung" ($r.W.reason -eq "hung") (Show $r)

Write-Host ""
if ($script:fail -eq 0) { Write-Host "ALL AGENT WATCH TESTS PASS ($($script:pass) checks, PowerShell $($PSVersionTable.PSVersion))" -ForegroundColor Green; exit 0 }
Write-Host "$($script:fail) AGENT WATCH TEST(S) FAILED" -ForegroundColor Red
exit 1
