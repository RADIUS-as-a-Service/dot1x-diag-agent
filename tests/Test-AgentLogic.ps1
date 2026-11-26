<#
.SYNOPSIS
    Unit tests for the agent's pure-logic functions, run WITHOUT running the agent.

.DESCRIPTION
    Each function under test is AST-extracted from IdentityInspector.ps1 and loaded on its own,
    then called with synthetic inputs whose SHAPE
    was verified against real data: netsh output (a real box and a published Group Policy listing),
    Microsoft's WPA2-Personal profile sample and a real Intune EAP-TLS profile (values replaced), real
    WLAN-AutoConfig EventData names, and real CAPI2 event XML (values replaced). No admin rights, no
    pktmon, no network, no customer data.

    Runs under PowerShell 7 AND Windows PowerShell 5.1 (the agent runs under both):
        pwsh -NoProfile -File tests/Test-AgentLogic.ps1
        powershell -NoProfile -ExecutionPolicy Bypass -File tests/Test-AgentLogic.ps1
    Exit code 0 and "ALL AGENT LOGIC TESTS PASS" = pass.

    No customer data: inputs are synthetic, except section 8's pktmon filter list - Microsoft Defender for
    Endpoint's own filters, as found on a test laptop - and 11j, which reads this machine's own event logs.
#>
param([string] $AgentPath = "")

$ErrorActionPreference = "Stop"
if (-not $AgentPath) { $AgentPath = Join-Path (Split-Path $PSScriptRoot -Parent) "IdentityInspector.ps1" }
$agentFileUnderTest = $AgentPath   # some sections below reuse $AgentPath for a made-up path
$repo = Split-Path $AgentPath -Parent

$tokens = $null; $perr = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($AgentPath, [ref]$tokens, [ref]$perr)
if ($perr -and $perr.Count) { $perr | ForEach-Object { Write-Host ("PARSE ERROR line " + $_.Extent.StartLineNumber + ": " + $_.Message) -ForegroundColor Red }; exit 1 }

$want = @("Get-WlanProfileNames", "ConvertFrom-WlanProfileXml", "New-UnreadableWlanProfile", "Get-EventLevelName",
          "Get-EventDataMap", "ConvertFrom-Capi2EventXml", "Get-Capi2KnownSet", "Test-Capi2Relevant",
          "Format-Capi2Summary", "Compare-SsidName",
          "ConvertFrom-PktmonFilterList", "Test-PktmonCaptureRunning", "New-PktmonRestoreScript", "Show-PktmonInUse",
          "Restore-PktmonFilters", "Write-OK", "Write-Inf", "Write-Err",
          "Get-HttpStatus", "Get-UploadCaptureCommand", "Invoke-PackageForManualUpload", "Write-H",
          "Get-WatchEvents", "Find-WatchHit", "Get-WatchCapi2Start",
          "ConvertFrom-ReasonCodeText", "Get-QuickEditOffMode", "Disable-ConsoleQuickEdit", "Restore-ConsoleQuickEdit",
          # v5.22: codes, settings files and the USB stick
          "ConvertFrom-AgentCode", "ConvertTo-UtcStamp", "Format-UtcStamp", "ConvertTo-PlainText", "ConvertFrom-AgentConfig",
          "Test-IsAdministrator", "Get-KitRunCommand", "Format-WatchLimit", "Get-AgentKitReadme", "Invoke-AgentCodeExchange",
          "Read-AgentConfigFile", "Write-AgentConfigFile", "Invoke-UploadFile", "Send-SavedCapture", "New-CaptureZip",
          "Expand-CaptureZip", "Get-ResultsZipName", "Test-UploadEndpoint", "Format-CaptureReference", "Remove-CaptureFiles",
          # v5.36: a Wi-Fi profile set to connect manually
          "Get-ManualWifiProfiles",
          # v5.38: the line after a trigger that brought no connection, from what Windows logged
          "Measure-WlanTriggerEvents", "Get-WifiTriggerHint",
          # v5.41: the device kept from sleeping during a watch
          "Enable-WatchKeepAwake", "Disable-WatchKeepAwake",
          # v5.42: the trigger's waits, timed by the clock
          "Measure-WlanAttempt", "Get-WlanAttemptSince",
          # v5.45: the profile's prompt for an untrusted server, and the Capture Plan's network name
          "Get-ServerPromptSetting", "Get-WifiPlanName",
          # v5.48: the trigger's target profiles
          "Get-TriggerTargets")
$defs = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true) |
        Where-Object { $want -contains $_.Name }
foreach ($d in $defs) { . ([scriptblock]::Create($d.Extent.Text)) }
# The agent's own tables for codes and settings files (v5.22), exactly as the agent assigns them.
foreach ($name in @('$script:AgentEnvironments', '$script:ConfigSchema', '$script:ConfigFileName')) {
    $a = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq $name }, $true))
    if ($a.Count -eq 1) { . ([scriptblock]::Create($a[0].Extent.Text)) }
}

$script:pass = 0; $script:fail = 0
function Check {
    param([string]$Name, [bool]$Cond, [string]$Extra = "")
    if ($Cond) { $script:pass++; Write-Host "PASS  $Name" }
    else       { $script:fail++; Write-Host "FAIL  $Name  -- $Extra" -ForegroundColor Red }
}
$missing = @($want | Where-Object { -not (Get-Command $_ -CommandType Function -ErrorAction SilentlyContinue) })
Check "all functions under test were extracted from the agent" ($missing.Count -eq 0) ("missing: " + ($missing -join ", "))
$CRLF = "`r`n"

# =====================================================================================================
# 1. Get-WlanProfileNames - netsh 'show profiles' read by structure (item 3: Group Policy profiles)
# =====================================================================================================
# Shape of a real listing with Group Policy profiles: GP entries are BARE indented names, user entries are
# indented 'label : name' (published example: Extreme Networks article 000062342).
$enGp = ($CRLF + "Profiles on interface Wi-Fi:" + $CRLF + $CRLF +
         "Group policy profiles (read only)" + $CRLF + "---------------------------------" + $CRLF +
         "    CORP-GP" + $CRLF + "    CORP Guest GP" + $CRLF + $CRLF +
         "User profiles" + $CRLF + "-------------" + $CRLF +
         "    All User Profile     : Fabrikam-WiFi" + $CRLF + "    All User Profile     : iPhone" + $CRLF +
         "    Current User Profile : Home Net" + $CRLF + $CRLF)
$r = Get-WlanProfileNames -Text $enGp
Check "1a GP + user listing: all five names, in order" ((@($r | ForEach-Object { $_.name }) -join "|") -eq "CORP-GP|CORP Guest GP|Fabrikam-WiFi|iPhone|Home Net") ((@($r | ForEach-Object { $_.name }) -join "|"))
Check "1b bare entries are Group Policy, labelled entries are not" ((@($r | ForEach-Object { [int]$_.groupPolicy }) -join "") -eq "11000") ((@($r | ForEach-Object { [int]$_.groupPolicy }) -join ""))
# The exact shape seen on a real Windows 11 box without Group Policy profiles.
$enNone = ($CRLF + "Profiles on interface Wi-Fi:" + $CRLF + $CRLF + "Group policy profiles (read only)" + $CRLF +
           "---------------------------------" + $CRLF + "    <None>" + $CRLF + $CRLF + "User profiles" + $CRLF +
           "-------------" + $CRLF + "    All User Profile     : Alpha" + $CRLF + "    All User Profile     : Beta" + $CRLF + $CRLF)
$r = Get-WlanProfileNames -Text $enNone
Check "1c '<None>' placeholder is not a profile" ((@($r | ForEach-Object { $_.name }) -join "|") -eq "Alpha|Beta") ((@($r | ForEach-Object { $_.name }) -join "|"))
# Localized output (German labels, ASCII-folded here): headers and the placeholder are translated, the
# placeholder keeps its angle brackets, and the user label is different - none of it is read.
$de = ($CRLF + "Profile auf Schnittstelle WLAN:" + $CRLF + $CRLF + "Gruppenrichtlinienprofile (schreibgeschuetzt)" + $CRLF +
       "---------------------------------------------" + $CRLF + "    FIRMA-WLAN" + $CRLF + $CRLF + "Benutzerprofile" + $CRLF +
       "---------------" + $CRLF + "    Profil fuer alle Benutzer : Zuhause" + $CRLF + $CRLF +
       "Profile auf Schnittstelle WLAN 2:" + $CRLF + $CRLF + "Gruppenrichtlinienprofile (schreibgeschuetzt)" + $CRLF +
       "---------------------------------------------" + $CRLF + "    <Keine>" + $CRLF + $CRLF + "Benutzerprofile" + $CRLF +
       "---------------" + $CRLF + "    Profil fuer alle Benutzer : Zuhause" + $CRLF + "    Profil fuer alle Benutzer : FIRMA-WLAN" + $CRLF)
$r = Get-WlanProfileNames -Text $de
Check "1d localized listing: names found, '<Keine>' skipped, duplicates across interfaces merged" ((@($r | ForEach-Object { $_.name }) -join "|") -eq "FIRMA-WLAN|Zuhause") ((@($r | ForEach-Object { $_.name }) -join "|"))
Check "1e a name that is Group Policy on any interface stays Group Policy" ((@($r | Where-Object { $_.name -eq "FIRMA-WLAN" })[0].groupPolicy) -eq $true -and (@($r | Where-Object { $_.name -eq "Zuhause" })[0].groupPolicy) -eq $false) ""
$r = Get-WlanProfileNames -Text ("The Wireless AutoConfig Service (wlansvc) is not running." + $CRLF)
Check "1f service-not-running text yields no profiles" (@($r).Count -eq 0) ""
$r = Get-WlanProfileNames -Text ("Profiles on interface Wi-Fi:" + $CRLF + "    stray indented note" + $CRLF + $CRLF + "User profiles" + $CRLF + "-------------" + $CRLF + "    All User Profile     : Only" + $CRLF)
Check "1g a bare indented line OUTSIDE an underlined section is ignored" ((@($r | ForEach-Object { $_.name }) -join "|") -eq "Only") ((@($r | ForEach-Object { $_.name }) -join "|"))
# Parity: every name the OLD enumeration regex found is still found (no regression for user profiles).
$old = @([regex]::Matches($enGp, "(?m)^[ \t]+[^:\r\n]+:[ \t]*(\S.*?)[ \t]*$") | ForEach-Object { $_.Groups[1].Value.Trim() })
$new = @(Get-WlanProfileNames -Text $enGp | ForEach-Object { $_.name })
Check "1h parity: every name the old regex found is still found" (@($old | Where-Object { $new -notcontains $_ }).Count -eq 0) (($old -join ",") + " vs " + ($new -join ","))
Check "1i empty input => no profiles" (@(Get-WlanProfileNames -Text "").Count -eq 0) ""

# =====================================================================================================
# 2. ConvertFrom-WlanProfileXml - OneX detection by local-name; no issues for a non-802.1X profile (item 1)
# =====================================================================================================
# Microsoft's documented WPA2-Personal sample (nativewifi/wpa2-personal-profile-sample) with the real
# namespace and a sharedKey element.
$psk = '<?xml version="1.0"?><WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1"><name>SampleWPA2PSK</name><SSIDConfig><SSID><hex>53616D706C65575041325053</hex><name>SampleWPA2PSK</name></SSID></SSIDConfig><connectionType>ESS</connectionType><connectionMode>auto</connectionMode><MSM><security><authEncryption><authentication>WPA2PSK</authentication><encryption>AES</encryption><useOneX>false</useOneX></authEncryption><sharedKey><keyType>passPhrase</keyType><protected>true</protected><keyMaterial>01000000D08C9DDF0115D1118C7A00C04FC297EB</keyMaterial></sharedKey></security></MSM></WLANProfile>'
$p = ConvertFrom-WlanProfileXml -Xml ([xml]$psk) -Name "SampleWPA2PSK"
Check "2a WPA2-Personal: not 802.1X" ($p.oneXEnabled -eq $false) ""
Check "2b WPA2-Personal: eapType stays 0 (what the report is8021xProfile keys on)" ($p.eapType -eq 0) "$($p.eapType)"
Check "2c WPA2-Personal: NO issues (was 'EAP method is Type 0' + 'Credential source is Unknown')" (@($p.issues).Count -eq 0) ((@($p.issues)) -join "; ")
Check "2d WPA2-Personal: status NA, not OK or WARN" ($p.status -eq "NA") $p.status
Check "2e SSID read from SSIDConfig" ((@($p.ssids) -join "|") -eq "SampleWPA2PSK") ((@($p.ssids)) -join "|")
$sae = $psk -replace 'WPA2PSK</authentication>', 'WPA3SAE</authentication>'
Check "2f WPA3-Personal (SAE): not 802.1X, no issues" ((ConvertFrom-WlanProfileXml -Xml ([xml]$sae) -Name "x").oneXEnabled -eq $false -and @((ConvertFrom-WlanProfileXml -Xml ([xml]$sae) -Name "x").issues).Count -eq 0) ""
$open = '<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1"><name>Cafe</name><SSIDConfig><SSID><name>Cafe</name></SSID></SSIDConfig><MSM><security><authEncryption><authentication>open</authentication><encryption>none</encryption><useOneX>false</useOneX></authEncryption></security></MSM></WLANProfile>'
Check "2g open network: not 802.1X, no issues" (@((ConvertFrom-WlanProfileXml -Xml ([xml]$open) -Name "Cafe").issues).Count -eq 0) ""

# A real Intune-generated EAP-TLS profile's structure, every value replaced (fake hashes and names).
$tls = '<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1"><name>LAB-EAPTLS</name><SSIDConfig><SSID><hex>4C41422D454150544C53</hex><name>LAB-EAPTLS</name></SSID><nonBroadcast>false</nonBroadcast></SSIDConfig><connectionType>ESS</connectionType><connectionMode>auto</connectionMode><MSM><security><authEncryption><authentication>WPA2</authentication><encryption>AES</encryption><useOneX>true</useOneX><FIPSMode xmlns="http://www.microsoft.com/networking/WLAN/profile/v2">false</FIPSMode></authEncryption><PMKCacheMode>enabled</PMKCacheMode><OneX xmlns="http://www.microsoft.com/networking/OneX/v1"><authMode>machine</authMode><EAPConfig><EapHostConfig xmlns="http://www.microsoft.com/provisioning/EapHostConfig"><EapMethod><Type xmlns="http://www.microsoft.com/provisioning/EapCommon">13</Type><VendorId xmlns="http://www.microsoft.com/provisioning/EapCommon">0</VendorId></EapMethod><Config><Eap xmlns="http://www.microsoft.com/provisioning/BaseEapConnectionPropertiesV1"><Type>13</Type><EapType xmlns="http://www.microsoft.com/provisioning/EapTlsConnectionPropertiesV1"><CredentialsSource><CertificateStore><SimpleCertSelection>true</SimpleCertSelection></CertificateStore></CredentialsSource><ServerValidation><DisableUserPromptForServerValidation>false</DisableUserPromptForServerValidation><ServerNames>radius.lab.example;*.lab.example</ServerNames><TrustedRootCA>aa bb cc dd ee ff 00 11 22 33 44 55 66 77 88 99 aa bb cc dd</TrustedRootCA><TrustedRootCA>0102030405060708090a0b0c0d0e0f1011121314</TrustedRootCA></ServerValidation><TLSExtensions xmlns="http://www.microsoft.com/provisioning/EapTlsConnectionPropertiesV2"><FilteringInfo xmlns="http://www.microsoft.com/provisioning/EapTlsConnectionPropertiesV3"><AllPurposeEnabled>false</AllPurposeEnabled><CAHashList Enabled="true"><IssuerHash>11 22 33 44 55 66 77 88 99 00 aa bb cc dd ee ff 11 22 33 44</IssuerHash></CAHashList><ClientAuthEKUList Enabled="true"><EKUMapInList><EKUName>Client Authentication</EKUName></EKUMapInList></ClientAuthEKUList></FilteringInfo></TLSExtensions></EapType></Eap></Config></EapHostConfig></EAPConfig></OneX></security></MSM></WLANProfile>'
$p = ConvertFrom-WlanProfileXml -Xml ([xml]$tls) -Name "LAB-EAPTLS"
Check "2h EAP-TLS (Intune shape): 802.1X detected across namespaces" ($p.oneXEnabled -eq $true) ""
Check "2i EAP-TLS: EapMethod Type 13 (not the Config/Eap Type)" ($p.eapType -eq 13 -and $p.eapTypeName -eq "EAP-TLS") "$($p.eapType) $($p.eapTypeName)"
Check "2j EAP-TLS: CertificateStore credential source" ($p.credentialSource -eq "CertificateStore") $p.credentialSource
Check "2k EAP-TLS: both pinned roots, normalized, 20 bytes" ((@($p.trustedRootCAHashes | ForEach-Object { $_.hex }) -join ",") -eq "AABBCCDDEEFF00112233445566778899AABBCCDD,0102030405060708090A0B0C0D0E0F1011121314" -and @($p.trustedRootCAHashes | Where-Object { $_.bytes -ne 20 }).Count -eq 0) ((@($p.trustedRootCAHashes | ForEach-Object { $_.hex })) -join ",")
Check "2l EAP-TLS: issuer filter + IssuerHash, EKU filter" ($p.certIssuerFilter -eq $true -and (@($p.certIssuerHashes) -join "") -eq "11223344556677889900AABBCCDDEEFF11223344" -and $p.certEkuFilter -eq $true) ""
Check "2m EAP-TLS: server names split" ((@($p.serverNames) -join "|") -eq "radius.lab.example|*.lab.example") ((@($p.serverNames)) -join "|")
Check "2n EAP-TLS: no issues, status OK" (@($p.issues).Count -eq 0 -and $p.status -eq "OK") ($p.status + " " + ((@($p.issues)) -join "; "))
$peap = $tls -replace '>13</Type>', '>25</Type>' -replace '<CredentialsSource><CertificateStore><SimpleCertSelection>true</SimpleCertSelection></CertificateStore></CredentialsSource>', ''
$p = ConvertFrom-WlanProfileXml -Xml ([xml]$peap) -Name "LAB-PEAP"
Check "2o 802.1X PEAP profile still gets its real issues" ($p.oneXEnabled -eq $true -and $p.eapType -eq 25 -and (@($p.issues) -join "; ") -eq "EAP method is PEAP - EAP-TLS required; Credential source is Unknown" -and $p.status -eq "WARN") ((@($p.issues)) -join "; ")
# OneX under a PREFIXED namespace: dotted navigation by element name would miss it, local-name() does not.
$pref = $tls -replace '<OneX xmlns="http://www.microsoft.com/networking/OneX/v1">', '<ox:OneX xmlns:ox="http://www.microsoft.com/networking/OneX/v1">' -replace '</OneX>', '</ox:OneX>' -replace '<useOneX>true</useOneX>', ''
Check "2p OneX found under a prefixed namespace (no useOneX element at all)" ((ConvertFrom-WlanProfileXml -Xml ([xml]$pref) -Name "x").oneXEnabled -eq $true) ""
# useOneX=true with no OneX element: still an 802.1X profile (missing a real one would hide its issues).
$noOnex = $psk -replace '<useOneX>false</useOneX>', '<useOneX>true</useOneX>' -replace 'WPA2PSK', 'WPA2'
$p = ConvertFrom-WlanProfileXml -Xml ([xml]$noOnex) -Name "x"
Check "2q useOneX=true without a OneX element: treated as 802.1X, its unreadable method reported" ($p.oneXEnabled -eq $true -and @($p.issues).Count -eq 2) ((@($p.issues)) -join "; ")
# v5.36: connectionMode (a direct child of WLANProfile, documented "auto" | "manual").
$man = ConvertFrom-WlanProfileXml -Xml ([xml]($tls -replace '<connectionMode>auto</connectionMode>', '<connectionMode>manual</connectionMode>')) -Name "LAB-EAPTLS"
$none = ConvertFrom-WlanProfileXml -Xml ([xml]($tls -replace '<connectionMode>auto</connectionMode>', '')) -Name "LAB-EAPTLS"
$odd = ConvertFrom-WlanProfileXml -Xml ([xml]($tls -replace '<connectionMode>auto</connectionMode>', '<connectionMode> Manual </connectionMode>')) -Name "LAB-EAPTLS"
Check "2r connectionMode read: auto / manual / missing = empty / case and spaces ignored" ((ConvertFrom-WlanProfileXml -Xml ([xml]$tls) -Name "x").connectionMode -eq "auto" -and $man.connectionMode -eq "manual" -and $none.connectionMode -eq "" -and $odd.connectionMode -eq "manual") "$($man.connectionMode)|$($none.connectionMode)|$($odd.connectionMode)"
$hot = ConvertFrom-WlanProfileXml -Xml ([xml]($psk -replace '<connectionMode>auto</connectionMode>', '<connectionMode>manual</connectionMode>')) -Name "Phone"
$gp = New-UnreadableWlanProfile -Name "CORP-GP" -GroupPolicy $true
$mw = @(Get-ManualWifiProfiles -Profiles @(,@($man, $hot, $gp, (ConvertFrom-WlanProfileXml -Xml ([xml]$tls) -Name "AUTO-ONE"))))
Check "2s Get-ManualWifiProfiles: only readable 802.1X profiles set to manual (not a hotspot, not an unreadable one), from the nested [[...]] shape too" (($mw -join "|") -eq "LAB-EAPTLS" -and @(Get-ManualWifiProfiles -Profiles $null).Count -eq 0 -and @(Get-ManualWifiProfiles -Profiles @($man)).Count -eq 1) ($mw -join "|")

# =====================================================================================================
# 3. New-UnreadableWlanProfile - a listed profile whose settings could not be read (item 3)
# =====================================================================================================
$u = New-UnreadableWlanProfile -Name "CORP-GP" -GroupPolicy $true
Check "3a recorded with exportFailed + groupPolicy, no issues" ($u.exportFailed -eq $true -and $u.groupPolicy -eq $true -and @($u.issues).Count -eq 0 -and $u.status -eq "UNREADABLE" -and $u.readError -eq "export") ""
Check "3b no eapType / oneXEnabled / filter fields (unknown, so absent - never 'Type 0' or 'Off')" (-not $u.ContainsKey("eapType") -and -not $u.ContainsKey("oneXEnabled") -and -not $u.ContainsKey("certIssuerFilter") -and -not $u.ContainsKey("trustedRootCAHashes")) ""
$j = $u | ConvertTo-Json -Compress
Check "3c serializes with exportFailed:true and ssid" ($j -match '"exportFailed":true' -and $j -match '"ssid":"CORP-GP"') $j
Check "3d parse failure is recorded with its reason" ((New-UnreadableWlanProfile -Name "x" -GroupPolicy $false -Reason "parse").readError -eq "parse") ""

# =====================================================================================================
# 4. Event helpers - numeric level names; EventData by field name
# =====================================================================================================
Check "4a level names from the NUMBER (LevelDisplayName is translated)" ((@(1, 2, 3, 4, 5, 0) | ForEach-Object { Get-EventLevelName $_ }) -join "," -eq "Critical,Error,Warning,Information,Verbose,Information") ""
Check "4b unparseable level => Information" ((Get-EventLevelName $null) -eq "Information" -and (Get-EventLevelName "x") -eq "Information") ""
# Every log's level comes from the number: LevelDisplayName is translated, so the report saw no errors on
# German Windows and the reason-code extraction (gated on "Error") never ran.
$lvlTok = @($tokens | Where-Object { $_.Kind -ne 'Comment' -and $_.Text -match 'LevelDisplayName' })
Check "4g the agent never reads LevelDisplayName (outside comments)" ($lvlTok.Count -eq 0) ("lines: " + (($lvlTok | ForEach-Object { $_.Extent.StartLineNumber }) -join ","))
# Field names as seen on a real WLAN-AutoConfig 8001 event (values replaced).
$ev8001 = "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-WLAN-AutoConfig'/><EventID>8001</EventID></System><EventData><Data Name='InterfaceGuid'>{00000000-0000-0000-0000-000000000000}</Data><Data Name='InterfaceDescription'>Test Adapter</Data><Data Name='ConnectionMode'>Automatic connection with a profile</Data><Data Name='ProfileName'>CORP-GP</Data><Data Name='SSID'>CORP Wi-Fi</Data><Data Name='BSSType'>Infrastructure</Data><Data Name='OnexEnabled'>true</Data><Data Name='NonBroadcast'/></EventData></Event>"
$dm = Get-EventDataMap -Xml $ev8001
Check "4c WLAN 8001: ProfileName and SSID by field name (SSID with a space intact)" ($dm["ProfileName"] -eq "CORP-GP" -and $dm["SSID"] -eq "CORP Wi-Fi") ($dm["ProfileName"] + " / " + $dm["SSID"])
Check "4d empty Data element => empty string, not an error" ($dm.ContainsKey("NonBroadcast") -and $dm["NonBroadcast"] -eq "") ""
$ev2086 = "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><EventData><Data Name='Reason Code'>2148073481</Data></EventData></Event>"
Check "4e EapHost 'Reason Code' (name with a space) unchanged" ((Get-EventDataMap -Xml $ev2086)["Reason Code"] -eq "2148073481") ""
Check "4f invalid XML => empty map" ((Get-EventDataMap -Xml "<not xml").Count -eq 0) ""

# =====================================================================================================
# 5. CAPI2 - structured fields from the event XML (item 2). Shapes from real CAPI2 exports, values replaced.
# =====================================================================================================
$SRV = "1111111111111111111111111111111111111111"; $ROOT = "2222222222222222222222222222222222222222"
$CLI = "3333333333333333333333333333333333333333"; $ISS = "4444444444444444444444444444444444444444"
# The supplicant (svchost) building the RADIUS server chain before the port is open: revocation offline.
$capiSrv = "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-CAPI2' Guid='{5bbca4a8-b209-48dc-a8c7-b23d3e5216fb}'/><EventID>11</EventID><Level>2</Level><Execution ProcessID='9236' ThreadID='1'/></System><UserData><CertGetCertificateChain><Certificate fileRef='$SRV.cer' subjectName='radius.lab.example'/><ValidationTime>2026-01-01T00:00:00.000Z</ValidationTime><AdditionalStore><Certificate fileRef='$ROOT.cer' subjectName='Lab Root CA'/></AdditionalStore><ExtendedKeyUsage><Usage oid='1.3.6.1.5.5.7.3.1' name='Server Authentication'/></ExtendedKeyUsage><Flags value='40000000' CERT_CHAIN_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT='true'/><CertificateChain chainRef='{0}'><TrustStatus><ErrorStatus value='1000040' CERT_TRUST_REVOCATION_STATUS_UNKNOWN='true' CERT_TRUST_IS_OFFLINE_REVOCATION='true'/><InfoStatus value='100' CERT_TRUST_HAS_PREFERRED_ISSUER='true'/></TrustStatus><ChainElement><Certificate fileRef='$SRV.cer' subjectName='radius.lab.example'/><TrustStatus><ErrorStatus value='1000040' CERT_TRUST_REVOCATION_STATUS_UNKNOWN='true' CERT_TRUST_IS_OFFLINE_REVOCATION='true'/></TrustStatus><ApplicationUsage><Usage oid='1.3.6.1.5.5.7.3.2' name='Client Authentication'/></ApplicationUsage></ChainElement><ChainElement><Certificate fileRef='$ROOT.cer' subjectName='Lab Root CA'/><TrustStatus><ErrorStatus value='0'/></TrustStatus><ApplicationUsage any='true'/></ChainElement></CertificateChain><EventAuxInfo ProcessName='svchost.exe'/><CorrelationAuxInfo TaskId='{AbCdEf01-2345-6789-ABCD-EF0123456789}' SeqNumber='3'/><Result value='80092013'>The revocation function was unable to check revocation because the revocation server was offline.</Result></CertGetCertificateChain></UserData></Event>"
$c = ConvertFrom-Capi2EventXml -Xml $capiSrv
Check "5a operation, process, task id" ($c.op -eq "CertGetCertificateChain" -and $c.process -eq "svchost.exe" -and $c.taskId -eq "ABCDEF01-2345-6789-ABCD-EF0123456789") ($c.op + " " + $c.process + " " + $c.taskId)
Check "5b result as canonical hex from the VALUE (the element text is localized)" ($c.resultHex -eq "0x80092013") $c.resultHex
Check "5c requested usage only - ApplicationUsage inside a chain element is not 'requested'" ((@($c.usage) -join ",") -eq "1.3.6.1.5.5.7.3.1") ((@($c.usage)) -join ",")
Check "5d trust error flags as constant names, de-duplicated" ((@($c.trustErrors | Sort-Object) -join ",") -eq "CERT_TRUST_IS_OFFLINE_REVOCATION,CERT_TRUST_REVOCATION_STATUS_UNKNOWN") ((@($c.trustErrors)) -join ",")
Check "5e certificate thumbprints + subjects, de-duplicated" ((@($c.certThumbs) -join ",") -eq "$SRV,$ROOT" -and (@($c.certSubjects) -join "|") -eq "radius.lab.example|Lab Root CA") ((@($c.certThumbs)) -join ",")
$capiPol = "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><UserData><CertVerifyCertificateChainPolicy><Policy type='CERT_CHAIN_POLICY_SSL' constant='4'/><Certificate fileRef='$SRV.cer' subjectName='radius.lab.example'/><CertificateChain chainRef='{0}'/><Flags value='0'/><Status chainIndex='0' elementIndex='-1'/><EventAuxInfo ProcessName='svchost.exe'/><CorrelationAuxInfo TaskId='{AbCdEf01-2345-6789-ABCD-EF0123456789}' SeqNumber='4'/><Result value='800B0109'>A certificate chain processed, but terminated in a root certificate which is not trusted by the trust provider.</Result></CertVerifyCertificateChainPolicy></UserData></Event>"
$c2 = ConvertFrom-Capi2EventXml -Xml $capiPol
Check "5f chain policy event: policy name + result" ($c2.policy -eq "CERT_CHAIN_POLICY_SSL" -and $c2.resultHex -eq "0x800B0109" -and @($c2.usage).Count -eq 0) ($c2.policy + " " + $c2.resultHex)
$capiOk = $capiPol -replace "value='800B0109'", "value='0'"
Check "5g a zero result is no result" ((ConvertFrom-Capi2EventXml -Xml $capiOk).resultHex -eq "") ""
Check "5h empty XML => empty record, no throw" ((ConvertFrom-Capi2EventXml -Xml "").op -eq "") ""

# =====================================================================================================
# 6. CAPI2 - the known 802.1X certificate set and relevance (what survives the collection filter)
# =====================================================================================================
# The pre-flight shape the agent holds in memory: lists wrapped one level deeper ([[...]]).
$checks = @{
    clientCertificates = @(, @(
        @{ subject = "CN=LAB-PC01.lab.example"; thumbprint = $CLI; chainThumbprints = @($CLI, $ISS, $ROOT); issuerThumbprint = $ISS; is8021xRelevant = $true },
        @{ subject = "CN=MS-Organization-Access"; thumbprint = "5555555555555555555555555555555555555555"; is8021xRelevant = $false }))
    wirelessProfiles = @(, @(
        @{ ssid = "LAB-EAPTLS"; trustedRootCAHashes = @(@{ hex = $ROOT; bytes = 20 }, @{ hex = ("AB" * 32); bytes = 32 }); certIssuerHashes = @($ISS); serverNames = @("Radius.Lab.Example", "*.wild.example", ".*\.rx\.example") },
        @{ ssid = "CORP-GP"; exportFailed = $true; groupPolicy = $true; status = "UNREADABLE"; issues = @() }))
    wiredProfiles = @(, @(@{ interfaceName = "N/A"; status = "SKIP"; issues = @("dot3svc not running") }))
}
$k = Get-Capi2KnownSet -Checks $checks
Check "6a client cert, its chain and the pinned SHA1 root are known thumbprints" ($k.thumbs.ContainsKey($CLI) -and $k.thumbs.ContainsKey($ISS) -and $k.thumbs.ContainsKey($ROOT)) ""
Check "6b a non-802.1X certificate (MS-Organization) is not" (-not $k.thumbs.ContainsKey("5555555555555555555555555555555555555555")) ""
Check "6c a SHA256 pin is not a CAPI2 (SHA1) thumbprint" ($k.thumbs.Count -eq 3) "$($k.thumbs.Count)"
Check "6d names: client CN + ServerName (lower-case); wildcards from '*.x' and '.*\.x'" ($k.names.ContainsKey("lab-pc01.lab.example") -and $k.names.ContainsKey("radius.lab.example") -and (@($k.wildcards | Sort-Object) -join ",") -eq ".rx.example,.wild.example") ((@($k.wildcards)) -join ",")
Check "6e no checks => empty set, no throw" ((Get-Capi2KnownSet -Checks $null).thumbs.Count -eq 0) ""
Check "6f server chain build (subject = ServerName) is relevant" ((Test-Capi2Relevant -Evt $c -Known $k -Level 2) -eq 2) ""
$cliEvt = @{ certThumbs = @($CLI); certSubjects = @("LAB-PC01.lab.example"); process = "lsass.exe" }
Check "6g client chain (thumbprint) is relevant at any level" ((Test-Capi2Relevant -Evt $cliEvt -Known $k -Level 4) -eq 2) ""
Check "6h wildcard ServerName suffix matches" ((Test-Capi2Relevant -Evt @{ certSubjects = @("nps1.wild.example") } -Known $k -Level 4) -eq 2) ""
$codeSign = @{ certThumbs = @("6666666666666666666666666666666666666666"); certSubjects = @("Microsoft Time-Stamp Service", "Microsoft Code Signing PCA 2011"); process = "MsMpEng.exe" }
Check "6i code-signing work of another process (the noise that filled the log) is dropped, even as an error" ((Test-Capi2Relevant -Evt $codeSign -Known $k -Level 2) -eq 0) ""
$svcErr = @{ op = "CertGetCertificateChain"; certThumbs = @("7777777777777777777777777777777777777777"); certSubjects = @("unknown.server"); process = "svchost.exe" }
Check "6j an unmatched supplicant-process chain-build ERROR is kept (may be the server cert)" ((Test-Capi2Relevant -Evt $svcErr -Known $k -Level 2) -eq 1) ""
Check "6k ...but an unmatched supplicant-process INFORMATION event is not" ((Test-Capi2Relevant -Evt $svcErr -Known $k -Level 4) -eq 0) ""
Check "6l no known set => only the process rule applies" ((Test-Capi2Relevant -Evt $cliEvt -Known $null -Level 4) -eq 0 -and (Test-Capi2Relevant -Evt $svcErr -Known $null -Level 3) -eq 1) ""
# Operations that are not the authentication's certificate validation (real names from a customer log).
$cat = @{ op = "CryptCATAdminEnumCatalogFromHash"; process = "svchost.exe"; resultHex = "0x000001EA" }
$rev = @{ op = "CertVerifyRevocation"; process = "svchost.exe"; resultHex = "0x80092013"; certSubjects = @("unknown.server") }
$msr = @{ op = "CertVerifyCertificateChainPolicy"; policy = "CERT_CHAIN_POLICY_MICROSOFT_ROOT"; process = "lsass.exe"; resultHex = "0x800B0109" }
Check "6o unmatched catalog lookups, revocation retrieval and Microsoft-root policy errors are dropped" ((Test-Capi2Relevant -Evt $cat -Known $k -Level 2) -eq 0 -and (Test-Capi2Relevant -Evt $rev -Known $k -Level 2) -eq 0 -and (Test-Capi2Relevant -Evt $msr -Known $k -Level 2) -eq 0) ""
$ssl = @{ op = "CertVerifyCertificateChainPolicy"; policy = "CERT_CHAIN_POLICY_SSL"; process = "svchost.exe"; resultHex = "0x800B0109"; certSubjects = @("unknown.server") }
Check "6p an unmatched supplicant SSL-policy failure is kept" ((Test-Capi2Relevant -Evt $ssl -Known $k -Level 2) -eq 1) ""
Check "6q a revocation event that NAMES an 802.1X certificate is kept (the report decides what it means)" ((Test-Capi2Relevant -Evt @{ op = "CertVerifyRevocation"; certThumbs = @($CLI) } -Known $k -Level 2) -eq 2) ""
$sum = Format-Capi2Summary $c
Check "6m summary line names the operation, process, certificate, result and flags" ($sum -match "CertGetCertificateChain \[svchost\.exe\]: radius\.lab\.example" -and $sum -match "result 0x80092013" -and $sum -match "CERT_TRUST_IS_OFFLINE_REVOCATION") $sum

# =====================================================================================================
# 7. Compare-SsidName (existing helper, still pure)
# =====================================================================================================
Check "7a NLA ' 2' suffix tolerated, case-insensitive" ((Compare-SsidName -Reported "Fabrikam-WiFi 2" -ProfileSsid "fabrikam-wifi") -eq $true) ""
Check "7b a different network is not a match" ((Compare-SsidName -Reported "fabrikam.example" -ProfileSsid "Fabrikam-GPO") -eq $false) ""

# =====================================================================================================
# 8. pktmon coexistence: save other tools' filters, put them back, check the list matches
# =====================================================================================================
# REAL output from a Defender-onboarded laptop (pktmon filter list / pktmon status, 2026-10-23), and the
# 13 'pktmon filter add' commands that re-created that list IDENTICALLY on the same laptop.
$realList = @(
    'Packet Filters:',
    '     # Name     MAC Address       EtherType Protocol',
    '     - ----     -----------       --------- --------',
    '     1 SenseNdr                             UDP',
    '     2 SenseNdr 01-00-0C-CC-CC-CC',
    '     3 SenseNdr                   ARP',
    '     4 SenseNdr                             TCP',
    '     5 SenseNdr                   LLDP',
    '     6 SenseNdr                             ICMP',
    '     7 SenseNdr                             ICMPv6',
    '     8 SenseNdr                             0x2',
    '     9 SenseNdr                             0x32',
    '    10 SenseNdr                             0x33',
    '    11 SenseNdr                             0x2f',
    '    12 SenseNdr                             0x73',
    '    13 SenseNdr                             FC') -join $CRLF
$realStatus = (@('', 'Collected Data:', '    Counters', '', 'Capture Type:', '    Flow packets only', '', 'Monitored Components:',
                 '    Id Driver    Name', '    -- ------    ----', '    79 nwifi.sys Native WiFi Filter Driver', '') -join $CRLF) + $realList
$verifiedAdds = @('SenseNdr -t UDP', 'SenseNdr -m 01-00-0C-CC-CC-CC', 'SenseNdr -d ARP', 'SenseNdr -t TCP', 'SenseNdr -d 0x88CC',
                  'SenseNdr -t ICMP', 'SenseNdr -t ICMPv6', 'SenseNdr -t 2', 'SenseNdr -t 50', 'SenseNdr -t 51', 'SenseNdr -t 47',
                  'SenseNdr -t 115', 'SenseNdr -t 133')
$own = "IdentityInspector-EAPOL"
$specOf = { param($s) (@($s.Name) + @($s.Args)) -join ' ' }

$sp = ConvertFrom-PktmonFilterList -Text $realList
Check "8a REAL list: 13 filters, each mapped to the add command verified on the laptop, in order" ((@($sp | ForEach-Object { & $specOf $_ }) -join ';') -eq ($verifiedAdds -join ';')) ((@($sp | ForEach-Object { & $specOf $_ }) -join ';'))
Check "8b REAL list: nothing unmapped; row key ignores the '#' column" (@($sp | Where-Object { $_.Unmapped.Count }).Count -eq 0 -and $sp[0].Row -eq 'SenseNdr|||UDP' -and $sp[9].Row -eq 'SenseNdr|||0x33') "$($sp[0].Row) / $($sp[9].Row)"
Check "8c REAL status: Defender's running capture is detected (nwifi.sys); 'not running' and access denied are not" ((Test-PktmonCaptureRunning -StatusText $realStatus) -and -not (Test-PktmonCaptureRunning -StatusText "Packet Monitor is not running.") -and -not (Test-PktmonCaptureRunning -StatusText "Failed to communicate with the PktMon driver: Access is denied.")) ""
Check "8d no table (REAL access-denied text, empty) -> no filters" ((ConvertFrom-PktmonFilterList -Text "Failed to communicate with the PktMon driver: Access is denied.").Count -eq 0 -and (ConvertFrom-PktmonFilterList -Text "").Count -eq 0) ""

# A fake pktmon for the restore path. It renders 'filter list' the way the real one does (columns sized to
# their content, '#' right-aligned, dashes as long as the header) and shows each add command the way the
# real pktmon showed it on the laptop. 8e checks it reproduces the real list byte for byte.
function ConvertTo-FakeCells {
    param([string]$Spec)
    $t = $Spec -split ' '
    $c = @{ Name = $t[0]; Mac = ''; Ether = ''; Proto = '' }
    for ($i = 1; $i -lt $t.Count; $i += 2) {
        $v = $t[$i + 1]
        switch ($t[$i]) {
            '-m'    { $c.Mac = $v }
            '-d'    { $c.Ether = if ($v -eq '0x88CC') { 'LLDP' } else { $v } }
            '-t'    { $c.Proto = if ($v -eq '133') { 'FC' } elseif ($v -match '^\d+$') { '0x' + ([int]$v).ToString('x') } else { $v } }
            default { $c.Proto = '?' }
        }
    }
    return $c
}
function Format-FakePktmonList {
    param($Specs)
    if (-not $Specs -or $Specs.Count -eq 0) { return "There are no packet filters." }
    $cells = @($Specs | ForEach-Object { ConvertTo-FakeCells -Spec $_ })
    $cols  = @(@{ H = 'Name'; K = 'Name' }, @{ H = 'MAC Address'; K = 'Mac' }, @{ H = 'EtherType'; K = 'Ether' }, @{ H = 'Protocol'; K = 'Proto' })
    foreach ($col in $cols) { $col.W = [Math]::Max($col.H.Length, [int](@($cells | ForEach-Object { $_[$col.K].Length }) | Measure-Object -Maximum).Maximum) }
    $hdr = '     #'; $dsh = '     -'
    foreach ($col in $cols) { $hdr += ' ' + $col.H.PadRight($col.W); $dsh += ' ' + ('-' * $col.H.Length).PadRight($col.W) }
    $out = @('Packet Filters:', $hdr.TrimEnd(), $dsh.TrimEnd())
    for ($i = 0; $i -lt $cells.Count; $i++) {
        $r = '{0,6}' -f ($i + 1)
        foreach ($col in $cols) { $r += ' ' + $cells[$i][$col.K].PadRight($col.W) }
        $out += $r.TrimEnd()
    }
    return ($out -join $CRLF)
}
$script:FakeFilters = New-Object System.Collections.ArrayList
$script:FakeDrop = ''
function FakePktmon {
    $a = @($args | ForEach-Object { "$_" })
    if ($a.Count -ge 2 -and $a[0] -eq 'filter' -and $a[1] -eq 'remove') { $script:FakeFilters.Clear(); return 'Removed all filters.' }
    if ($a.Count -ge 3 -and $a[0] -eq 'filter' -and $a[1] -eq 'add') {
        $spec = $a[2..($a.Count - 1)] -join ' '
        if ($spec -ne $script:FakeDrop) { [void]$script:FakeFilters.Add($spec) }
        return 'Filter added.'
    }
    if ($a.Count -ge 2 -and $a[0] -eq 'filter' -and $a[1] -eq 'list') { return (Format-FakePktmonList -Specs $script:FakeFilters) }
    return "unexpected: $($a -join ' ')"
}
function Set-FakeFilters { param([string[]]$Specs) $script:FakeFilters.Clear(); foreach ($x in $Specs) { [void]$script:FakeFilters.Add($x) } }
function New-TestState { param($Specs) [pscustomobject]@{ CaptureWasRunning = $true; Specs = $Specs; Defender = $true; Unmapped = @(); RestoreScript = $null; Restored = $false; Verified = $false } }

Set-FakeFilters $verifiedAdds
Check "8e the fake pktmon renders the 13 verified commands exactly as the real laptop did" ((FakePktmon filter list) -eq $realList) ""

# A run that was killed left the agent's own filter behind, at #1: it must not be saved as another tool's.
# The longer name also widens the Name column, so this checks the parse does not depend on the layout.
Set-FakeFilters (@("$own -d 0x888E") + $verifiedAdds)
$sp2 = ConvertFrom-PktmonFilterList -Text (FakePktmon filter list) -Exclude @($own)
Check "8f the agent's own leftover filter is skipped; the rest parse the same in a wider layout" ((@($sp2 | ForEach-Object { & $specOf $_ }) -join ';') -eq ($verifiedAdds -join ';')) ((@($sp2 | ForEach-Object { & $specOf $_ }) -join ';'))

# Restore round trip: the agent's capture replaced the 13 filters with its own; the restore puts them back.
Set-FakeFilters @("$own -d 0x888E")
$st = New-TestState $sp
$msg = (Restore-PktmonFilters -Pktmon 'FakePktmon' -State $st -OwnFilter $own) 6>&1 | Out-String
Check "8g restore: verified, and pktmon now holds exactly the 13 original filters in order" ($st.Verified -and $st.Restored -and (($script:FakeFilters -join ';') -eq ($verifiedAdds -join ';'))) (($script:FakeFilters -join ';'))
Check "8h restore: tells the operator, naming Defender" ($msg -match 'Put back the 13 pktmon filter' -and $msg -match 'Microsoft Defender for Endpoint') $msg
Set-FakeFilters @('changed -t UDP')
[void]((Restore-PktmonFilters -Pktmon 'FakePktmon' -State $st -OwnFilter $own) 6>&1)
Check "8i restore runs once: a second call changes nothing" (($script:FakeFilters -join ';') -eq 'changed -t UDP') ""

# A filter that does not come back is caught by the check, not reported as restored.
$script:FakeDrop = 'SenseNdr -d 0x88CC'
Set-FakeFilters @("$own -d 0x888E")
$st3 = New-TestState $sp
$st3.RestoreScript = 'C:\Temp\restore-pktmon-filters.ps1'
$msg3 = (Restore-PktmonFilters -Pktmon 'FakePktmon' -State $st3 -OwnFilter $own) 6>&1 | Out-String
$script:FakeDrop = ''
Check "8j a filter that did not come back -> not verified, and the operator gets the restore command" (-not $st3.Verified -and $msg3 -match 'Could not confirm' -and $msg3 -match 'restore-pktmon-filters\.ps1') $msg3

# Columns the Defender list does not have. SYNTHETIC: their display format is not verified on a real box,
# so these only check the parse mechanics; the restore check is what guards a real mismatch.
$synth = @(
    'Packet Filters:',
    '     # Name    MAC Address VLAN EtherType Protocol IP Address Port Encap',
    '     - ----    ----------- ---- --------- -------- ---------- ---- -----',
    '     1 web                 10   IPv4      TCP SYN  10.0.0.1   443',
    '     2                                    UDP',
    '     3 vx                                                          Yes',
    '               continued value') -join $CRLF
$sp4 = ConvertFrom-PktmonFilterList -Text $synth
Check "8k SYNTHETIC: VLAN, TCP flags, IP and port map to -v/-t TCP SYN/-i/-p" ((& $specOf $sp4[0]) -eq 'web -v 10 -d IPv4 -t TCP SYN -i 10.0.0.1 -p 443') (& $specOf $sp4[0])
Check "8l SYNTHETIC: an unnamed filter is kept, with no name" ($sp4.Count -eq 3 -and $sp4[1].Name -eq '' -and (($sp4[1].Args -join ' ') -eq '-t UDP')) "$($sp4.Count) / '$($sp4[1].Name)' / $($sp4[1].Args -join ' ')"
Check "8m SYNTHETIC: an unknown value and a wrapped line stay unmapped (so the restore check fails loudly)" ((($sp4[2].Unmapped -join ' ') -eq 'Yes continued value') -and $sp4[2].Row -match 'continued value') ($sp4[2].Unmapped -join ' ')

# The fallback script: valid PowerShell, one add per filter, names quoted safely.
$odd = New-Object System.Collections.ArrayList
foreach ($x in $sp) { [void]$odd.Add($x) }
[void]$odd.Add([pscustomobject]@{ Name = "O'Brien `$x"; Args = @('-t', 'UDP'); Unmapped = @(); Row = '' })
[void]$odd.Add([pscustomobject]@{ Name = ''; Args = @('-t', 'TCP'); Unmapped = @('Yes'); Row = '' })
$rs = (New-PktmonRestoreScript -Specs $odd -ListText $realList -Path 'C:\Temp\restore-pktmon-filters.ps1') -join $CRLF
$rt = $null; $re = $null
[void][System.Management.Automation.Language.Parser]::ParseInput($rs, [ref]$rt, [ref]$re)
$adds = @($rs -split $CRLF | Where-Object { $_ -match '^pktmon filter add ' })
Check "8n restore script: parses, 15 adds, odd name single-quoted, unnamed add has no name, unmapped value noted" (($re.Count -eq 0) -and $adds.Count -eq 15 -and ($adds -contains "pktmon filter add 'O''Brien `$x' -t UDP") -and ($adds -contains 'pktmon filter add -t TCP') -and $rs -match '# \^ not mapped: Yes') "$($re.Count) parse errors, $($adds.Count) adds"

# What the operator is told before the capture.
$msg5 = (Show-PktmonInUse -State ([pscustomobject]@{ CaptureWasRunning = $true; Specs = $sp; Defender = $true; Unmapped = @(); RestoreScript = 'C:\Temp\restore-pktmon-filters.ps1' })) 6>&1 | Out-String
$msg6 = (Show-PktmonInUse -State ([pscustomobject]@{ CaptureWasRunning = $false; Specs = @(); Defender = $true; Unmapped = @(); RestoreScript = $null })) 6>&1 | Out-String
Check "8o operator message names Defender, the paused capture, the 13 filters and the fallback; silent when pktmon is idle" ($msg5 -match 'Microsoft Defender for Endpoint' -and $msg5 -match 'pauses' -and $msg5 -match '13 pktmon filter' -and $msg5 -match 'restore-pktmon-filters' -and -not $msg6.Trim()) $msg5

# Wiring in the agent: the state is saved BEFORE the first destructive pktmon call, and the restore sits in
# the finally of the try that holds the capture - so Ctrl+C or an error still puts the filters back.
$tries = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.TryStatementAst] }, $true) |
           Where-Object { $_.Finally -and $_.Finally.Extent.Text -match 'Restore-PktmonFilters' })
$saveCall = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Save-PktmonState' }, $true))
$capOk = $tries.Count -eq 1 -and $tries[0].Body.Extent.Text -match 'pktmon stop' -and $tries[0].Body.Extent.Text -match 'filter remove' -and
         $tries[0].Body.Extent.Text -match 'start --capture' -and $tries[0].Finally.Extent.Text -match 'pktmon stop' -and
         $saveCall.Count -eq 1 -and $saveCall[0].Extent.StartOffset -lt $tries[0].Extent.StartOffset
Check "8p agent: filters saved before the try; stop/remove/start inside it; stop + restore in its finally" $capOk "$($tries.Count) try/finally, $($saveCall.Count) save call(s)"

# =====================================================================================================
# 9. Structured capture decoding: the embedded ETW decoder, compiled from the agent's own source
# =====================================================================================================
$assign = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] }, $true))
$srcAst = @($assign | Where-Object { $_.Left.Extent.Text -eq '$script:EtlDecoderSource' })
$guidAst = @($assign | Where-Object { $_.Left.Extent.Text -eq '$script:PktmonProviderGuid' })
$script:EtlDecoderSource = if ($srcAst.Count -eq 1) { $srcAst[0].Right.Expression.Value } else { "" }
$script:PktmonProviderGuid = if ($guidAst.Count -eq 1) { $guidAst[0].Right.Expression.Value } else { "" }
$script:Version = "test"
$exp = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Export-StructuredCapture' }, $true))
foreach ($d in $exp) { . ([scriptblock]::Create($d.Extent.Text)) }
Check "9a the decoder source, provider GUID and Export-StructuredCapture are in the agent" ($script:EtlDecoderSource.Length -gt 5000 -and $script:PktmonProviderGuid -eq '4d4f80d9-c8bd-4d73-bb5b-19c90402c5ac' -and $exp.Count -eq 1) ""
$compiled = $false; $cErr = ""
try { if (-not ("IIEtlDecoderV1" -as [type])) { Add-Type -TypeDefinition $script:EtlDecoderSource -Language CSharp -ErrorAction Stop }; $compiled = [bool]("IIEtlDecoderV1" -as [type]) } catch { $cErr = "$($_.Exception.Message)" }
Check "9b the embedded decoder compiles (C# 5 - Windows PowerShell 5.1 compiles it with the .NET Framework compiler)" $compiled $cErr
$tmp = Join-Path ([IO.Path]::GetTempPath()) ("ii-decode-test-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
    $out = Join-Path $tmp "pktmon.json"
    $r1 = Export-StructuredCapture -Etl (Join-Path $tmp "missing.etl") -OutFile $out
    $j1 = [IO.File]::ReadAllText($out) | ConvertFrom-Json
    Check "9c a missing capture file: no exception, an error JSON that says why" (-not $r1.ok -and $j1.status -eq "error" -and $j1.schema -eq "identity-inspector.pktmon/1" -and "$($j1.error)" -match "not found") "$($j1.error)"
    $junk = Join-Path $tmp "junk.etl"
    [IO.File]::WriteAllBytes($junk, [byte[]](0..4095 | ForEach-Object { $_ % 251 }))
    $r2 = Export-StructuredCapture -Etl $junk -OutFile $out
    $j2 = [IO.File]::ReadAllText($out) | ConvertFrom-Json
    Check "9d a corrupt capture file: no crash, an error JSON naming OpenTrace's error" (-not $r2.ok -and $j2.status -eq "error" -and "$($j2.error)" -match "OpenTrace failed") "$($j2.error)"
} finally { Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue }
# Wiring: decoded right after the text export; uploaded BEFORE the capture (whose upload starts the analysis);
# packaged in both ZIPs; re-sent by -UploadCapture.
$agentText = [IO.File]::ReadAllText($AgentPath)
$iDecode = $agentText.IndexOf('Export-StructuredCapture -Etl $EtlFile'); $iExport = $agentText.IndexOf('& $pktmon etl2txt $EtlFile -o $TxtFile --hex')
$iUpJson = $agentText.IndexOf('-FilePath $PktmonJsonFile -FileType "pktmon"'); $iUpCap = $agentText.IndexOf('-FilePath $TxtFile -FileType "capture"')
Check "9f agent wiring: decode after the text export, structured upload before the capture upload, in all three ZIPs (email, -Local, USB stick), in -UploadCapture" ($iExport -gt 0 -and $iDecode -gt $iExport -and $iUpJson -gt 0 -and $iUpJson -lt $iUpCap -and ([regex]::Matches($agentText, '\$EventsFile, \$PktmonJsonFile\)')).Count -eq 3 -and $agentText.Contains('Invoke-UploadFile -FilePath $ucPj -FileType "pktmon" @up')) "decode $iDecode export $iExport upJson $iUpJson upCap $iUpCap"

# =====================================================================================================
# 10. A failed upload: the operator is told to send the SAVED files later with -UploadCapture -
#     so they reach the portal on the agent's own route - unless the server refused the API key, when only a
#     new script can send them. Email stays the fallback.
# =====================================================================================================
# 10a The command is copied by the operator: it must parse to exactly the script and the folder, whatever is
# in the paths (a quote in a user name, spaces).
$cmdText = Get-UploadCaptureCommand -ScriptPath "C:\Users\O'Brien\My Downloads\IdentityInspector.ps1" -Dir "C:\Users\O'Brien\AppData\Local\Temp\8021x-capture"
$t2 = $null; $e2 = $null
$cmdAst = [System.Management.Automation.Language.Parser]::ParseInput($cmdText, [ref]$t2, [ref]$e2)
$ca = @($cmdAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true))[0]
Check "10a the -UploadCapture command parses to the script path and the folder exactly (quote in the path, spaces)" (
    @($e2).Count -eq 0 -and $ca.InvocationOperator -eq "Ampersand" -and $ca.CommandElements[0].Value -eq "C:\Users\O'Brien\My Downloads\IdentityInspector.ps1" -and
    $ca.CommandElements[1].ParameterName -eq "UploadCapture" -and $ca.CommandElements[2].Value -eq "C:\Users\O'Brien\AppData\Local\Temp\8021x-capture") $cmdText
Check "10a2 without a script path: the plain name from the download instructions" ((Get-UploadCaptureCommand -ScriptPath "" -Dir "C:\t\x") -eq ".\IdentityInspector.ps1 -UploadCapture 'C:\t\x'") (Get-UploadCaptureCommand -ScriptPath "" -Dir "C:\t\x")

# 10b A REAL refused upload: a local listener answers HTTP 401, as the upload service does for an expired or revoked key,
# so the exception is this edition's own type (WebException in 5.1, HttpResponseException in 7).
$listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
$listener.Start(); $port = $listener.LocalEndpoint.Port
$srv = [powershell]::Create()
[void]$srv.AddScript({
    param($l)
    $cl = $l.AcceptTcpClient(); $st = $cl.GetStream(); $st.ReadTimeout = 2000
    $buf = New-Object byte[] 16384
    Start-Sleep -Milliseconds 300
    try { [void]$st.Read($buf, 0, $buf.Length) } catch {}
    $resp = [Text.Encoding]::ASCII.GetBytes("HTTP/1.1 401 Unauthorized`r`nContent-Type: application/json`r`nContent-Length: 2`r`nConnection: close`r`n`r`n{}")
    $st.Write($resp, 0, $resp.Length); $st.Flush(); Start-Sleep -Milliseconds 200; $cl.Close()
}).AddArgument($listener)
$srvH = $srv.BeginInvoke()
$st401 = -1
try { Invoke-RestMethod -Method POST -Uri "http://127.0.0.1:$port/api/upload" -Body ([byte[]](1, 2, 3)) -ContentType "text/plain" -TimeoutSec 10 | Out-Null }
catch { $st401 = Get-HttpStatus $_ }
try { [void]$srv.EndInvoke($srvH) } catch {}
$srv.Dispose(); $listener.Stop()
Check "10b a real HTTP 401 from Invoke-RestMethod reads as 401 (the 'key refused' branch)" ($st401 -eq 401) "status $st401"
$stNone = -1
try { Invoke-RestMethod -Method POST -Uri "http://127.0.0.1:$port/api/upload" -Body ([byte[]](1)) -ContentType "text/plain" -TimeoutSec 5 | Out-Null }
catch { $stNone = Get-HttpStatus $_ }
Check "10b2 no answer at all (nothing listening) reads as 0 - a network failure, so re-sending later is the advice" ($stNone -eq 0) "status $stNone"

# 10c What the operator is told, per reason. Start-Process is stubbed so no Explorer window opens.
function Start-Process { }
$pkgDir = Join-Path ([IO.Path]::GetTempPath()) ("ii-pkg-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $pkgDir | Out-Null
try {
    $OutputDir = $pkgDir
    $TxtFile = Join-Path $pkgDir "8021x-packets.txt"; $PreflightFile = Join-Path $pkgDir "preflight-T.json"
    $EventsFile = Join-Path $pkgDir "events-T.json"; $PktmonJsonFile = Join-Path $pkgDir "pktmon-T.json"
    foreach ($f in @($TxtFile, $PreflightFile, $EventsFile, $PktmonJsonFile)) { Set-Content -Path $f -Value "x" -Encoding ASCII }
    $script:AgentPath = "C:\Users\Op\Downloads\IdentityInspector.ps1"
    $script:SettingsFrom = "download"
    $pcName = $env:COMPUTERNAME -replace '[^A-Za-z0-9_-]', '_'
    $n = 0
    $say = { param($reason, $key)
        $script:RunTs = "T" + ($script:n++); $ApiKey = $key
        # The messages themselves, not Out-String: under 5.1 it wraps long lines at the console width.
        ((& { Invoke-PackageForManualUpload -Reason $reason } 6>&1 | ForEach-Object { "$_" }) -join "`n") }
    $resend = "& 'C:\Users\Op\Downloads\IdentityInspector.ps1' -UploadCapture '$pkgDir'"
    $o = & $say "upload" "k"
    Check "10c upload failed (network/server) + API key: send the saved files later with -UploadCapture, email as the fallback" (
        $o.Contains("THE UPLOAD DID NOT COMPLETE") -and $o.Contains($resend) -and $o.Contains("no need to capture again") -and $o.Contains("If that is not possible, email") -and $o.Contains("IdentityInspector-results-$pcName-T0.zip")) $o
    $o = & $say "upload" ""
    Check "10c2 ...without an API key no -UploadCapture is offered - it needs the key" (-not $o.Contains("-UploadCapture") -and $o.Contains("Please email")) $o
    $o = & $say "rejected" "k"
    Check "10c3 key refused: a new download link, then the NEW script with this folder - not 'try again'" (
        $o.Contains("THE UPLOAD WAS REFUSED") -and $o.Contains("new download link") -and $o.Contains(".\IdentityInspector.ps1 -UploadCapture '$pkgDir'") -and -not $o.Contains($resend) -and $o.Contains("Or email")) $o
    $o = & $say "nokey" ""
    Check "10c4 no API key or upload address in the script: email only" ($o.Contains("THIS SCRIPT CANNOT UPLOAD (NO API KEY OR UPLOAD ADDRESS)") -and -not $o.Contains("-UploadCapture") -and $o.Contains("Please email")) $o
    $o = & $say "offline" "k"
    Check "10c5 -OfflineMode with a key: email, or send it directly" ($o.Contains("MANUAL UPLOAD REQUIRED") -and $o.Contains("Or send it directly instead") -and $o.Contains($resend)) $o
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $z = [System.IO.Compression.ZipFile]::OpenRead((Join-Path $pkgDir "IdentityInspector-results-$pcName-T0.zip"))
    $names = @($z.Entries | ForEach-Object { $_.Name } | Sort-Object); $z.Dispose()
    Check "10c6 the ZIP still holds the four files" (($names -join ",") -eq "8021x-packets.txt,events-T.json,pktmon-T.json,preflight-T.json") ($names -join ",")
    # v5.22: a run started with a code keeps its settings beside the saved capture, so the same command sends it later
    # without the code (a single-use code works once) - and never puts them in the ZIP, which may be emailed.
    $script:SettingsFrom = "code"
    $script:AgentConfig = @{ environment = "uat"; apiKey = ("k" * 43); customerName = "Contoso"; customerDomain = "contoso.example"
                             consentRecordedAt = "2026-11-11T14:02:33Z"; expiresAt = $null; target = "auto"; timeoutSeconds = 30; watchMinutes = 0; outputDir = "" }
    $o = & $say "upload" ("k" * 43)
    $kept = Join-Path $pkgDir "IdentityInspector.config.json"
    $z = [System.IO.Compression.ZipFile]::OpenRead((Join-Path $pkgDir "IdentityInspector-results-$pcName-T5.zip"))
    $names = @($z.Entries | ForEach-Object { $_.Name }); $z.Dispose()
    Check "10c7 a code run: settings kept beside the saved capture, the same -UploadCapture command, and not in the ZIP" (
        (Test-Path $kept) -and $o.Contains($resend) -and -not ($names -contains "IdentityInspector.config.json") -and
        (Read-AgentConfigFile -Path $kept).apiKey -eq ("k" * 43)) $o
    Remove-Item $kept -ErrorAction SilentlyContinue
    $o = & $say "rejected" ("k" * 43)
    Check "10c8 a code run whose key is refused: a new consent link and the new code - and no settings kept (the key is dead)" (
        $o.Contains("new consent link") -and $o.Contains("$resend -Code <new code>") -and -not (Test-Path $kept)) $o
    $script:SettingsFrom = "download"
} finally { Remove-Item -Recurse -Force $pkgDir -ErrorAction SilentlyContinue; Remove-Item Function:\Start-Process -ErrorAction SilentlyContinue }

# 10d Wiring: each failure path names its reason; a 401/403 is detected on the upload and on -UploadCapture;
# the helpers exist before the -UploadCapture block runs (it runs and exits early); both upload helpers send
# the device's clock (the report's delay after the capture); -Local prints the same command.
$iHelp = $agentText.IndexOf("function Get-HttpStatus"); $iUc = $agentText.IndexOf("# -- UploadCapture: upload a previously saved local capture")
Check "10d wiring: reasons passed, 401/403 checked on both upload paths, helpers defined before -UploadCapture runs, x-client-time sent by the one upload helper, -Local uses the command helper" (
    $agentText.Contains("Invoke-PackageForManualUpload -Reason offline") -and $agentText.Contains("Invoke-PackageForManualUpload -Reason nokey") -and
    $agentText.Contains("Invoke-PackageForManualUpload -Reason upload") -and $agentText.Contains("Invoke-PackageForManualUpload -Reason rejected") -and
    ([regex]::Matches($agentText, '\(Get-HttpStatus \$_\) -in 401, 403\) \{ \$uploadRejected = \$true \}')).Count -eq 2 -and
    ([regex]::Matches($agentText, '\(Get-HttpStatus \$_\) -in 401, 403\) \{ \$ucRejected = \$true \}')).Count -eq 2 -and
    $iHelp -gt 0 -and $iHelp -lt $iUc -and ([regex]::Matches($agentText, '\$headers\["x-client-time"\] = \(Get-Date\)\.ToUniversalTime\(\)\.ToString\("o"\)')).Count -eq 1 -and
    ([regex]::Matches($agentText, 'x-client-time')).Count -eq 1 -and
    $agentText.Contains('$localSend = Get-UploadCaptureCommand -ScriptPath $script:AgentPath -Dir $OutputDir') -and $agentText.Contains('$script:AgentPath = $PSCommandPath')) "helpers $iHelp uploadCapture $iUc"

# =====================================================================================================
# 11. Watch mode (v5.12): capture until a login is slow. Find-WatchHit applies the REPORT's own rule
#     (the report's rule: 8 s, the same Windows events): per interface, start -> success/failure, a new association
#     in between ends an open attempt, a pair over 60 s is a collection gap, an attempt still open after 60 s
#     is hung. Logins that began before the watch (the agent's own trigger) never count.
# =====================================================================================================
$w0 = [datetime]"2026-10-27T09:00:00"
$ifA = "{11111111-2222-3333-4444-555555555555}"; $ifB = "{99999999-8888-7777-6666-555555555555}"
function WEv($id, $s, $iface = $ifA) { [pscustomobject]@{ Id = $id; Time = $w0.AddSeconds($s); Iface = $iface } }
$fast = @((WEv 12011 10), (WEv 12012 11.2), (WEv 12011 70), (WEv 12012 70.6))
$r = Find-WatchHit -Events $fast -Now $w0.AddSeconds(120) -After $w0
Check "11a fast logins: no hit, both timed, the slowest reported" ($null -eq $r.Hit -and $r.Logins -eq 2 -and [math]::Round($r.Slowest, 1) -eq 1.2) "logins $($r.Logins) slowest $($r.Slowest)"
$r = Find-WatchHit -Events ($fast + @((WEv 12011 200), (WEv 12012 221.7))) -Now $w0.AddSeconds(230) -After $w0
Check "11b a 21.7 s Wi-Fi login (the shape of a real stall) is a slow hit that succeeded" ($r.Hit -and $r.Hit.Kind -eq "slow" -and $r.Hit.Seconds -eq 21.7 -and $r.Hit.Ok -and $r.Hit.Medium -eq "Wi-Fi" -and $r.Logins -eq 3) "$($r.Hit | ConvertTo-Json -Compress)"
$r = Find-WatchHit -Events @((WEv 12011 10), (WEv 8003 15), (WEv 12012 30)) -Now $w0.AddSeconds(40) -After $w0
Check "11c a disconnect (8003) between start and success ends the attempt: no 20 s login invented" ($null -eq $r.Hit -and $r.Logins -eq 0) "$($r.Hit | ConvertTo-Json -Compress)"
$r = Find-WatchHit -Events @((WEv 12011 -5), (WEv 12012 15)) -Now $w0.AddSeconds(20) -After $w0
Check "11d a login that began before the watch (the agent's own trigger) never counts" ($null -eq $r.Hit -and $r.Logins -eq 0) ""
$r = Find-WatchHit -Events @((WEv 12011 10)) -Now $w0.AddSeconds(75) -After $w0
Check "11e an attempt still open after 60 s is a hung login" ($r.Hit -and $r.Hit.Kind -eq "hung" -and $r.Hit.Seconds -eq 65 -and -not $r.Hit.Ok) "$($r.Hit | ConvertTo-Json -Compress)"
$r = Find-WatchHit -Events @((WEv 15503 10), (WEv 15514 19)) -Now $w0.AddSeconds(30) -After $w0
Check "11f wired: 15503 -> 15514 after 9 s is a slow hit that failed" ($r.Hit -and $r.Hit.Medium -eq "wired" -and $r.Hit.Seconds -eq 9 -and -not $r.Hit.Ok) "$($r.Hit | ConvertTo-Json -Compress)"
$r = Find-WatchHit -Events @((WEv 12011 10 $ifA), (WEv 12011 11 $ifB), (WEv 12012 12 $ifA), (WEv 12012 22 $ifB)) -Now $w0.AddSeconds(30) -After $w0
Check "11g two adapters interleaved are paired per adapter: A 2 s, B 11 s (B is the hit)" ($r.Hit -and $r.Hit.Iface -eq $ifB -and $r.Hit.Seconds -eq 11 -and $r.Logins -eq 2) "$($r.Hit | ConvertTo-Json -Compress)"
$r = Find-WatchHit -Events @((WEv 12011 100), (WEv 12012 112), (WEv 12011 10 $ifB), (WEv 12013 20 $ifB)) -Now $w0.AddSeconds(130) -After $w0
Check "11h with several slow logins the EARLIEST is the hit" ($r.Hit -and $r.Hit.Start -eq $w0.AddSeconds(10)) "$($r.Hit | ConvertTo-Json -Compress)"
$r = Find-WatchHit -Events @((WEv 12011 10), (WEv 12012 100)) -Now $w0.AddSeconds(110) -After $w0
Check "11i a pair over 60 s is a collection gap, as in the report - not a slow login" ($null -eq $r.Hit -and $r.Logins -eq 0) ""
$ge = $null; $geErr = $null
try { $ge = @((Get-WatchEvents -Since (Get-Date).AddDays(-2)).Events) } catch { $geErr = $_.Exception.Message }
Check "11j Get-WatchEvents reads this machine's real logs without throwing; every event has Log, RecordId, Id, Time, Iface" (
    $null -eq $geErr -and @($ge | Where-Object { -not ($_.Log -and $null -ne $_.RecordId -and $_.Id -and $_.Time -is [datetime] -and $_.Iface) }).Count -eq 0) "error: $geErr; events: $(@($ge).Count)"
# The download's default: -WatchMinutes from the key unless the customer passed it - 0 included.
$wtmp = Join-Path ([IO.Path]::GetTempPath()) ("ii-watch-" + [guid]::NewGuid().ToString("N") + ".ps1")
Set-Content -Path $wtmp -Encoding ASCII -Value "param([ValidateRange(0, 1440)][int] `$WatchMinutes = 0)`r`n`$ErrorActionPreference = 'Continue'`r`nif (-not `$PSBoundParameters.ContainsKey('WatchMinutes')) { `$WatchMinutes = 120 }`r`n`$WatchMinutes"
try {
    $d1 = & $wtmp; $d2 = & $wtmp -WatchMinutes 0; $d3 = & $wtmp -WatchMinutes 30
    $d4 = $null; try { & $wtmp -WatchMinutes 5000 | Out-Null; $d4 = "accepted" } catch { $d4 = "refused" }
} finally { Remove-Item $wtmp -Force -ErrorAction SilentlyContinue }
Check "11k the key's default applies only when -WatchMinutes is not passed: 120 / 0 / 30; over 24 h refused" ($d1 -eq 120 -and $d2 -eq 0 -and $d3 -eq 30 -and $d4 -eq "refused") "$d1 / $d2 / $d3 / $d4"
$iLoop = $agentText.IndexOf('$watchRes = Find-WatchHit -Events $watchEvents.ToArray() -Now (Get-Date) -After $watchStart')
Check "11l wiring: the parameter (0-1440), the watch loop over Get-WatchEvents + Find-WatchHit, the result recorded for the report, -CaptureWireless refused" (
    $agentText.Contains('[ValidateRange(0, 1440)]') -and $agentText.Contains('[int]    $WatchMinutes   = 0,') -and $iLoop -gt 0 -and
    $agentText.Contains('$wr = Get-WatchEvents -Since $qFrom') -and $agentText.Contains('foreach ($e in @($wr.Events))') -and $agentText.Contains('$script:PreflightData.watch = @{') -and
    $agentText.Contains('if ($WatchMinutes -gt 0 -and $CaptureWireless) {') -and $agentText.Contains('.PARAMETER WatchMinutes')) "loop $iLoop"
# CAPI2 after a hit: the reader keeps the OLDEST events of its window, so a long watch moves the window to a
# minute before the caught login - never earlier than it already was.
$c1 = Get-WatchCapi2Start -HitStart $w0.AddMinutes(90) -Current $w0.AddSeconds(-2)
$c2 = Get-WatchCapi2Start -HitStart $w0.AddSeconds(30) -Current $w0.AddSeconds(-2)
$c3 = Get-WatchCapi2Start -HitStart $w0.AddMinutes(90) -Current $null
Check "11m CAPI2 window after a hit: a minute before the login (90 min in), kept when the watch began later, set when none was" (
    $c1 -eq $w0.AddMinutes(89) -and $c2 -eq $w0.AddSeconds(-2) -and $c3 -eq $w0.AddMinutes(89) -and
    $agentText.Contains('$script:Capi2WindowStart = Get-WatchCapi2Start -HitStart $watchHit.Start -Current $script:Capi2WindowStart')) "$c1 / $c2 / $c3"

# v5.13 - a Wi-Fi OUTAGE stops the watch too: failed connection attempts (8002) with no connection (8001).
# Reasons are the numbers Windows writes in EventData: 229378 = 0x38002, 163851 = 0x2800B, 229377 = 0x38001 (cancelled).
function WCx($id, $s, $reason = $null, $iface = $ifA) { [pscustomobject]@{ Id = $id; Time = $w0.AddSeconds($s); Iface = $iface; Reason = $reason } }
$r = Find-WatchHit -Events @((WCx 8002 10 229378), (WCx 8002 45 229378)) -Now $w0.AddSeconds(75) -After $w0
Check "11n two failed connections and 65 s without one: a no-connect hit, timed from the first failure" (
    $r.Hit -and $r.Hit.Kind -eq "no-connect" -and $r.Hit.Failures -eq 2 -and $r.Hit.Seconds -eq 65 -and -not $r.Hit.Ok -and $r.Hit.Medium -eq "Wi-Fi" -and
    $r.Failing.Count -eq 2 -and $r.Failing.Since -eq $w0.AddSeconds(10)) "$($r.Hit | ConvertTo-Json -Compress)"
$r = Find-WatchHit -Events @((WCx 8002 10 163851), (WCx 8001 15)) -Now $w0.AddSeconds(120) -After $w0
Check "11o a failed first attempt that connects 5 s later (every reconnect on a test device): no hit, nothing failing" ($null -eq $r.Hit -and $null -eq $r.Failing) "$($r.Hit | ConvertTo-Json -Compress)"
$r = Find-WatchHit -Events @((WCx 8002 10 229378), (WCx 8002 40 229378), (WCx 8002 70 229378), (WCx 8001 95)) -Now $w0.AddSeconds(100) -After $w0
Check "11p an outage a connection already ended still counts (a check can miss the moment): hit, connected again" (
    $r.Hit -and $r.Hit.Kind -eq "no-connect" -and $r.Hit.Ok -and $r.Hit.Seconds -eq 85 -and $r.Hit.Failures -eq 3 -and $null -eq $r.Failing) "$($r.Hit | ConvertTo-Json -Compress)"
$r = Find-WatchHit -Events @((WCx 8002 10 229377), (WCx 8002 20 229377)) -Now $w0.AddSeconds(120) -After $w0
Check "11q cancelled attempts (0x38001) are not failures" ($null -eq $r.Hit -and $null -eq $r.Failing) ""
$r = Find-WatchHit -Events @((WCx 8002 -30 229378), (WCx 8002 -5 229378)) -Now $w0.AddSeconds(60) -After $w0
Check "11r failures before the watch began (the agent's own reconnect) never count" ($null -eq $r.Hit -and $null -eq $r.Failing) ""
$r = Find-WatchHit -Events @((WCx 8002 10 229378)) -Now $w0.AddSeconds(200) -After $w0
Check "11s one failure alone is not an outage (Wi-Fi may simply be off), but the status line shows it" ($null -eq $r.Hit -and $r.Failing.Count -eq 1) ""
$r = Find-WatchHit -Events @((WCx 8002 10 229378 $ifA), (WCx 8002 50 229378 $ifB), (WCx 8001 55 $null $ifB)) -Now $w0.AddSeconds(80) -After $w0
Check "11t failures are counted per adapter: one on each, no outage" ($null -eq $r.Hit -and $r.Failing.Count -eq 1 -and $r.Failing.Iface -eq $ifA) ""
# A real outage on a test device as the watch would have seen it: failed at 13:00:51 and 13:01:26.
$o0 = [datetime]"2026-10-27T13:00:42"
$real = @([pscustomobject]@{ Id = 8002; Time = $o0.AddSeconds(9); Iface = $ifA; Reason = 163851 }, [pscustomobject]@{ Id = 8002; Time = $o0.AddSeconds(44); Iface = $ifA; Reason = 229378 })
$r1 = Find-WatchHit -Events $real -Now $o0.AddSeconds(65) -After $w0
$r2 = Find-WatchHit -Events $real -Now $o0.AddSeconds(70) -After $w0
Check "11u a real outage: not yet 56 s after the first failure, a hit at the first check past 60 s" ($null -eq $r1.Hit -and $r2.Hit -and $r2.Hit.Kind -eq "no-connect" -and $r2.Hit.Failures -eq 2) ""
Check "11v reason codes from EventData: WLAN decimal, Wired hex, anything else nothing" (
    (ConvertFrom-ReasonCodeText -Text "229378") -eq 229378 -and (ConvertFrom-ReasonCodeText -Text "0x00038002") -eq 229378 -and (ConvertFrom-ReasonCodeText -Text " 163851 ") -eq 163851 -and
    $null -eq (ConvertFrom-ReasonCodeText -Text "") -and $null -eq (ConvertFrom-ReasonCodeText -Text "Die Authentifizierung wurde abgebrochen")) ""
$ge8002 = @($ge | Where-Object { $_.Id -eq 8002 })
Check "11j2 real logs: every failed connection (8002) Get-WatchEvents read carries its numeric reason" (@($ge8002 | Where-Object { $null -eq $_.Reason }).Count -eq 0) "8002 events: $($ge8002.Count)"
# A click in the window must not pause the agent: QuickEdit off while it captures.
Check "11w QuickEdit off: its bit cleared and ENABLE_EXTENDED_FLAGS set; already off -> nothing to do" (
    (Get-QuickEditOffMode -Mode 0x1F7) -eq 0x1B7 -and (Get-QuickEditOffMode -Mode 0x47) -eq 0x87 -and $null -eq (Get-QuickEditOffMode -Mode 0x87) -and $null -eq (Get-QuickEditOffMode -Mode 0)) ""
$qeAst = @($assign | Where-Object { $_.Left.Extent.Text -eq '$script:ConsoleModeSource' })
$script:ConsoleModeSource = if ($qeAst.Count -eq 1) { $qeAst[0].Right.Expression.Value } else { "" }
$script:QuickEditRestore = $null; $qeErr = ""
try { Disable-ConsoleQuickEdit; Restore-ConsoleQuickEdit } catch { $qeErr = "$($_.Exception.Message)" }
Check "11x the console helper compiles, runs without throwing, and leaves nothing to restore" ($script:ConsoleModeSource.Length -gt 200 -and [bool]('IIConsoleModeV1' -as [type]) -and $qeErr -eq "" -and $null -eq $script:QuickEditRestore) $qeErr
$iOff = $agentText.IndexOf("    Disable-ConsoleQuickEdit`n"); if ($iOff -lt 0) { $iOff = $agentText.IndexOf("    Disable-ConsoleQuickEdit`r`n") }
$iStop = $agentText.IndexOf('& $pktmon stop          2>&1 | Out-Null'); $iBack = $agentText.IndexOf('        Restore-ConsoleQuickEdit')
Check "11y wiring: QuickEdit off at the start of the capture and back in its finally; the watch records its last check; connections and failures are read" (
    $iOff -gt 0 -and $iOff -lt $iStop -and $iBack -gt $iStop -and $agentText.Contains('lastPoll = $lastPollRec; polls = [int]$watchPolls') -and
    $agentText.Contains('Id = @(12011, 12012, 12013, 12014, 8000, 8001, 8002, 8003, 11000, 11001, 11004, 11010)') -and $agentText.Contains('if ($watchHit.Kind -eq "no-connect")')) "off $iOff stop $iStop back $iBack"

# =====================================================================================================
# 12. The code on the consent page (v5.22): read exactly as the portal reads it, swapped for checked settings, kept
#     in a settings file on a USB stick - and the stick's own runs, -Prepare and -Send, end to end against a local
#     stand-in for Identity Inspector (no admin rights, no internet).
# =====================================================================================================
$vec = [IO.File]::ReadAllText((Join-Path $repo "tests\agent-code-vectors.json")) | ConvertFrom-Json
$bad = @()
foreach ($v in @($vec.cases)) {
    $r = ConvertFrom-AgentCode -Text $v.in
    $got = if ($r) { "$($r.Code)|$($r.Environment)" } else { "null" }
    $exp = if ($null -ne $v.code) { "$($v.code)|$($v.environment)" } else { "null" }
    if ($got -ne $exp) { $bad += "'$($v.in)' -> $got (expected $exp)" }
}
Check "12a codes are read exactly as the portal reads them ($(@($vec.cases).Count) shared cases)" ($bad.Count -eq 0) ($bad -join "; ")
Check "12a2 the agent knows exactly two environments, each with an https portal and upload address" (
    (@($script:AgentEnvironments.Keys | Sort-Object) -join ",") -eq "production,uat" -and
    @($script:AgentEnvironments.Values | Where-Object { $_.Portal -notmatch '^https://[a-z0-9.-]+$' -or $_.Upload -notmatch '^https://[a-z0-9.-]+/api/upload$' }).Count -eq 0) ""

$key = "A" * 43
$good = @{ schema = $script:ConfigSchema; environment = "uat"; customerName = "Contoso Ltd"; customerDomain = "contoso.example"; apiKey = $key
           consentRecordedAt = "2026-11-11T14:02:33.123Z"; expiresAt = "2026-12-10T09:00:00.000Z"
           settings = @{ target = "wireless"; timeoutSeconds = 60; watchMinutes = 120; outputDir = "C:\Temp\ii" } }
$c = ConvertFrom-AgentConfig -Data $good -ExpectedEnvironment "uat"
Check "12b settings from the portal, checked: environment, key, consent and expiry in UTC, the run's settings" (
    $c.environment -eq "uat" -and $c.apiKey -eq $key -and $c.consentRecordedAt -eq "2026-11-11T14:02:33Z" -and $c.expiresAt -eq "2026-12-10T09:00:00Z" -and
    $c.target -eq "wireless" -and $c.timeoutSeconds -eq 60 -and $c.watchMinutes -eq 120 -and $c.outputDir -eq "C:\Temp\ii" -and $c.customerName -eq "Contoso Ltd") ($c | ConvertTo-Json -Compress)
# PowerShell 7's JSON reader hands over dates, 5.1's strings: both must give the same stamp.
$asDate = $good.Clone(); $asDate.consentRecordedAt = [datetime]::SpecifyKind([datetime]::ParseExact("2026-11-11 14:02:33", "yyyy-MM-dd HH:mm:ss", [Globalization.CultureInfo]::InvariantCulture), [DateTimeKind]::Utc)
$fromJson = ConvertFrom-AgentConfig -Data (($good | ConvertTo-Json -Depth 4) | ConvertFrom-Json)
Check "12b2 a date object (PowerShell 7) and parsed JSON (either edition) read the same" (
    (ConvertFrom-AgentConfig -Data $asDate).consentRecordedAt -eq "2026-11-11T14:02:33Z" -and $fromJson.consentRecordedAt -eq "2026-11-11T14:02:33Z" -and
    $fromJson.expiresAt -eq "2026-12-10T09:00:00Z" -and (Format-UtcStamp "2026-11-11T14:02:33Z") -eq "11 November 2026, 14:02 UTC") ""
$accepted = @()
foreach ($t in @(
        @{ n = "schema";      f = { param($d) $d.schema = "something-else/1" } },
        @{ n = "environment"; f = { param($d) $d.environment = "staging" } },
        @{ n = "expected";    f = { param($d) $d.environment = "production" } },
        @{ n = "key";         f = { param($d) $d.apiKey = "short" } },
        @{ n = "key2";        f = { param($d) $d.apiKey = ("A" * 40) + "<x>" } },
        @{ n = "consent";     f = { param($d) $d.consentRecordedAt = "yesterday" } },
        @{ n = "noconsent";   f = { param($d) $d.Remove("consentRecordedAt") } })) {
    $d = $good.Clone(); & $t.f $d
    $threw = $false
    try { [void](ConvertFrom-AgentConfig -Data $d -ExpectedEnvironment "uat") } catch { $threw = $true }
    if (-not $threw) { $accepted += $t.n }
}
Check "12c refused with a reason: another schema, an unknown or the other environment, an unusable key, no consent date" ($accepted.Count -eq 0) ("accepted: " + ($accepted -join ", "))
$d = $good.Clone(); $d.settings = @{ target = "everything"; timeoutSeconds = 2; watchMinutes = 5000; outputDir = "\\server\share\x" }
$c2 = ConvertFrom-AgentConfig -Data $d
$d.settings = @{ timeoutSeconds = "60; Remove-Item x"; watchMinutes = -1; outputDir = 'C:\a"b' }
$c3 = ConvertFrom-AgentConfig -Data $d
Check "12d settings outside their range fall back: target auto, timeout 30, watch off, an output folder only on a local drive" (
    $c2.target -eq "auto" -and $c2.timeoutSeconds -eq 30 -and $c2.watchMinutes -eq 0 -and $c2.outputDir -eq "" -and
    $c3.timeoutSeconds -eq 30 -and $c3.watchMinutes -eq 0 -and $c3.outputDir -eq "") ""
$d = $good.Clone(); $d.customerName = "Contoso" + [char]13 + [char]10 + "Ltd" + [char]7
$d.upload = "https://elsewhere.example/api/upload"; $d.portal = "https://elsewhere.example"; $d.uploadUrl = "https://elsewhere.example"
$c4 = ConvertFrom-AgentConfig -Data $d
Check "12e text is cleaned for the console and README, and an address in the settings is never read" (
    $c4.customerName -eq "ContosoLtd" -and @($c4.Keys | Where-Object { $_ -match 'upload|portal|url' }).Count -eq 0 -and
    @($c4.Values | Where-Object { "$_" -match 'elsewhere' }).Count -eq 0) ($c4.customerName)

$cfgDir = Join-Path ([IO.Path]::GetTempPath()) ("ii-cfg-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $cfgDir | Out-Null
try {
    $cfgFile = Join-Path $cfgDir $script:ConfigFileName
    Write-AgentConfigFile -Config $c -Path $cfgFile
    $bytes = [IO.File]::ReadAllBytes($cfgFile)
    $back = Read-AgentConfigFile -Path $cfgFile
    $raw = [IO.File]::ReadAllText($cfgFile)
    Check "12f settings file round trip: UTF-8 without a BOM, the same settings back, no address in it" (
        $bytes[0] -eq 0x7B -and $back.apiKey -eq $c.apiKey -and $back.consentRecordedAt -eq $c.consentRecordedAt -and $back.expiresAt -eq $c.expiresAt -and
        $back.watchMinutes -eq 120 -and $back.target -eq "wireless" -and $back.environment -eq "uat" -and $raw -notmatch 'https?://') $raw
    [IO.File]::WriteAllText($cfgFile, "{ not json")
    $why = ""; try { [void](Read-AgentConfigFile -Path $cfgFile) } catch { $why = $_.Exception.Message }
    Check "12f2 a damaged settings file is refused, saying why" ($why -match 'JSON') $why
} finally { Remove-Item -Recurse -Force $cfgDir -ErrorAction SilentlyContinue }

$k1 = Get-KitRunCommand -Dir "E:\"; $k2 = Get-KitRunCommand -Dir "E:\diag\" -Send; $k3 = Get-KitRunCommand -Dir "F:\Bob's Tools"
$t3 = $null; $e3 = $null
$k3Ast = [System.Management.Automation.Language.Parser]::ParseInput($k3, [ref]$t3, [ref]$e3)
$k3Cmd = @($k3Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true))[0]
Check "12g the stick's command lines: drive root, a folder with -Send, and a path with a space and a quote that parses back to it" (
    $k1 -eq "powershell -ExecutionPolicy RemoteSigned -File E:\IdentityInspector.ps1" -and
    $k2 -eq "powershell -ExecutionPolicy RemoteSigned -File E:\diag\IdentityInspector.ps1 -Send" -and
    @($e3).Count -eq 0 -and $k3Cmd.CommandElements[4].Value -eq "F:\Bob's Tools\IdentityInspector.ps1") "$k1 | $k2 | $k3"

$readme = Get-AgentKitReadme -Config $c -Dir "E:\" -PreparedAt "2026-11-11T14:05:00Z"
$c0 = $c.Clone(); $c0.watchMinutes = 0; $c0.expiresAt = $null; $c0.customerName = ""; $c0.customerDomain = ""
$readme0 = Get-AgentKitReadme -Config $c0 -Dir "E:\" -PreparedAt "2026-11-11T14:05:00Z"
Check "12h README.txt: who it is for, both command lines, the watch limit, the key's expiry, ASCII with CRLF" (
    $readme.Contains("For Contoso Ltd (contoso.example)") -and $readme.Contains("       powershell -ExecutionPolicy RemoteSigned -File E:\IdentityInspector.ps1`r`n") -and
    $readme.Contains("E:\IdentityInspector.ps1 -Send`r`n") -and $readme.Contains("for up to 2 hours") -and $readme.Contains("valid until 10 December 2026") -and
    $readme.Contains("Prepared 11 November 2026, 14:05 UTC by the Identity Inspector agent") -and $readme -notmatch '[^\x00-\x7F]' -and
    ($readme -replace "`r`n", "") -notmatch "`n" -and $readme0.Contains("takes`r`n   about a minute") -and -not $readme0.Contains("valid until") -and -not $readme0.Contains("For ")) $readme
Check "12i2 the reference the customer quotes: computer and the capture's start, as the portal lists it" (
    (Format-CaptureReference -Device "PC-0423" -RunTs "2026-11-11T14-02-33") -eq "PC-0423 / 2026-11-11 14:02" -and (Format-CaptureReference -Device "PC-0423" -RunTs "x") -eq "PC-0423") ""
Check "12i the results file's name: computer and run time, unsafe characters replaced" (
    (Get-ResultsZipName -Computer "PC-0423" -RunTs "2026-11-11T14-02-33") -eq "IdentityInspector-results-PC-0423-2026-11-11T14-02-33.zip" -and
    (Get-ResultsZipName -Computer "PC 04/23" -RunTs "T") -eq "IdentityInspector-results-PC_04_23-T.zip") ""

$zDir = Join-Path ([IO.Path]::GetTempPath()) ("ii-zip-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path (Join-Path $zDir "src"), (Join-Path $zDir "out"), (Join-Path $zDir "evil") | Out-Null
try {
    $src = Join-Path $zDir "src"
    $f4 = @("8021x-packets.txt", "preflight-2026-11-11T14-02-33.json", "events-2026-11-11T14-02-33.json", "pktmon-2026-11-11T14-02-33.json") |
          ForEach-Object { $p = Join-Path $src $_; Set-Content -Path $p -Value $_ -Encoding ASCII; $p }
    $zp = Join-Path $zDir "r.zip"
    New-CaptureZip -Path $zp -Files ($f4 + @((Join-Path $src "missing.json")))
    $n1 = Expand-CaptureZip -Zip $zp -Dir (Join-Path $zDir "out")
    $outNames = @(Get-ChildItem (Join-Path $zDir "out") | ForEach-Object { $_.Name } | Sort-Object) -join ","
    # A crafted ZIP: paths out of the folder, a sub-folder, a settings file and a README beside the capture.
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $ev = Join-Path $zDir "crafted.zip"
    $zw = [System.IO.Compression.ZipFile]::Open($ev, "Create")
    foreach ($nm in @("8021x-packets.txt", "..\escaped.txt", "../escaped2.json", "sub/preflight-x.json", "IdentityInspector.config.json", "README.txt", "events-T.json")) {
        $en = $zw.CreateEntry($nm); $sw = New-Object System.IO.StreamWriter($en.Open()); $sw.Write("x"); $sw.Dispose()
    }
    $zw.Dispose()
    $n2 = Expand-CaptureZip -Zip $ev -Dir (Join-Path $zDir "evil")
    $evilNames = @(Get-ChildItem -Recurse (Join-Path $zDir "evil") | ForEach-Object { $_.Name } | Sort-Object) -join ","
    $escaped = (Test-Path (Join-Path $zDir "escaped.txt")) -or (Test-Path (Join-Path $zDir "escaped2.json"))
    $nc = Join-Path $zDir "nocap.zip"; New-CaptureZip -Path $nc -Files @($f4[1])
    $n3 = Expand-CaptureZip -Zip $nc -Dir (Join-Path $zDir "out")
    Check "12j results ZIP: the four files in and out by name; a crafted ZIP gives up only capture files, nothing outside the folder; no capture -> 0" (
        $n1 -eq 4 -and $outNames -eq "8021x-packets.txt,events-2026-11-11T14-02-33.json,pktmon-2026-11-11T14-02-33.json,preflight-2026-11-11T14-02-33.json" -and
        $n2 -eq 2 -and $evilNames -eq "8021x-packets.txt,events-T.json" -and -not $escaped -and $n3 -eq 0) "n1 $n1 out $outNames n2 $n2 crafted $evilNames escaped $escaped n3 $n3"
} finally { Remove-Item -Recurse -Force $zDir -ErrorAction SilentlyContinue }

# A local stand-in for Identity Inspector: answers each request with the next reply and keeps each request's head.
function Start-TestServer {
    param([object[]]$Replies)
    $l = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0); $l.Start()
    $log = [System.Collections.ArrayList]::Synchronized((New-Object System.Collections.ArrayList))
    $ps = [powershell]::Create()
    [void]$ps.AddScript({
        param($l, $replies, $log)
        foreach ($rep in $replies) {
            $cl = $l.AcceptTcpClient(); $st = $cl.GetStream(); $st.ReadTimeout = 5000
            $buf = New-Object byte[] 1048576; $got = 0; $text = ""
            while ($true) {
                $k = $st.Read($buf, $got, $buf.Length - $got); if ($k -le 0) { break }; $got += $k
                $text = [Text.Encoding]::ASCII.GetString($buf, 0, $got); if ($text.Contains("`r`n`r`n")) { break }
            }
            $end = $text.IndexOf("`r`n`r`n"); $head = if ($end -ge 0) { $text.Substring(0, $end) } else { $text }
            $len = 0; if ($head -match '(?im)^Content-Length:\s*(\d+)') { $len = [int]$Matches[1] }
            if ($head -match '(?im)^Expect:\s*100-continue') { $c100 = [Text.Encoding]::ASCII.GetBytes("HTTP/1.1 100 Continue`r`n`r`n"); $st.Write($c100, 0, $c100.Length) }
            try { while ($got -lt $end + 4 + $len) { $k = $st.Read($buf, $got, $buf.Length - $got); if ($k -le 0) { break }; $got += $k } } catch {}
            $bodyText = if ($end -ge 0 -and $got -gt $end + 4) { [Text.Encoding]::UTF8.GetString($buf, $end + 4, $got - $end - 4) } else { "" }
            [void]$log.Add($head + "`r`n`r`n" + $bodyText)
            $b = [Text.Encoding]::UTF8.GetBytes([string]$rep.Body)
            $h = [Text.Encoding]::ASCII.GetBytes("HTTP/1.1 $($rep.Status)`r`nContent-Type: application/json`r`nContent-Length: $($b.Length)`r`nConnection: close`r`n`r`n")
            $st.Write($h, 0, $h.Length); $st.Write($b, 0, $b.Length); $st.Flush(); Start-Sleep -Milliseconds 50; $cl.Close()
        }
    }).AddArgument($l).AddArgument($Replies).AddArgument($log)
    $handle = $ps.BeginInvoke()
    return [pscustomobject]@{ Port = $l.LocalEndpoint.Port; Log = $log; Listener = $l; PS = $ps; Handle = $handle }
}
function Stop-TestServer { param($S) try { $S.Listener.Stop() } catch {}; try { $S.PS.Stop(); $S.PS.Dispose() } catch {} }
function Get-HeaderValue { param([string]$Head, [string]$Name) if ($Head -match "(?im)^$([regex]::Escape($Name)):\s*(.*?)\s*$") { return $Matches[1] }; return $null }

$okBody = (@{ schema = $script:ConfigSchema; environment = "production"; customerName = "Contoso Ltd"; customerDomain = "contoso.example"; apiKey = $key
              consentRecordedAt = "2026-11-11T14:02:33.123Z"; expiresAt = $null
              settings = @{ target = "auto"; timeoutSeconds = 30; watchMinutes = 0; outputDir = "" } } | ConvertTo-Json -Depth 4)
$realEnv = $script:AgentEnvironments
$srv = Start-TestServer -Replies @(
    @{ Status = "200 OK"; Body = $okBody },
    @{ Status = "403 Forbidden"; Body = '{"error":"This code has expired."}' },
    @{ Status = "200 OK"; Body = ($okBody -replace '"production"', '"uat"') })
$script:AgentEnvironments = @{ production = @{ Name = "Test"; Portal = "http://127.0.0.1:$($srv.Port)"; Upload = "http://127.0.0.1:$($srv.Port)/api/upload" }; uat = $realEnv.uat }
try {
    $p = ConvertFrom-AgentCode -Text "7QK4-M2XD-9HPT"
    $x1 = Invoke-AgentCodeExchange -Parsed $p -TimeoutSec 10
    $x2 = Invoke-AgentCodeExchange -Parsed $p -TimeoutSec 10
    $x3 = Invoke-AgentCodeExchange -Parsed $p -TimeoutSec 10
} finally { Stop-TestServer $srv }
$dead = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0); $dead.Start(); $deadPort = $dead.LocalEndpoint.Port; $dead.Stop()
$script:AgentEnvironments = @{ production = @{ Name = "Test"; Portal = "http://127.0.0.1:$deadPort"; Upload = "http://127.0.0.1:$deadPort/api/upload" }; uat = $realEnv.uat }
# Everything the call writes to the error stream: the old code printed a non-terminating ConvertFrom-Json error here.
$x4all = @(& { Invoke-AgentCodeExchange -Parsed $p -TimeoutSec 5 } 2>&1)
$bindErr = @($x4all | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] })
$x4 = @($x4all | Where-Object { $_ -is [hashtable] })[-1]
$script:AgentEnvironments = $realEnv
$req1 = "$($srv.Log[0])"
Check "12k the code swap: settings on 200; the portal's own words on 403; an answer for the other environment refused; no answer = status 0" (
    $x1.ok -and $x1.config.apiKey -eq $key -and $x1.config.environment -eq "production" -and $x1.config.consentRecordedAt -eq "2026-11-11T14:02:33Z" -and
    -not $x2.ok -and $x2.status -eq 403 -and $x2.error -eq "This code has expired." -and
    -not $x3.ok -and $x3.error -match 'for uat, not production' -and -not $x4.ok -and $x4.status -eq 0) "$($x2.status) $($x2.error) | $($x3.error) | $($x4.status) $($x4.error)"
Check "12k1 no answer at all: no red ConvertFrom-Json error printed (v5.36 - a real run showed one), the network error kept" ($bindErr.Count -eq 0 -and "$($x4.error)" -ne "") "$($bindErr.Count) | $($x4.error) | $(@($bindErr | ForEach-Object { $_.FullyQualifiedErrorId }) -join ' ;; ')"
Check "12k2 the swap: POST /api/agent-config with the code in the JSON body - never in the URL - and the agent's version" (
    $req1 -match '^POST /api/agent-config HTTP/1\.1' -and $req1.Contains('{"code":"7QK4-M2XD-9HPT"}') -and
    ($req1 -split "`r`n")[0] -notmatch '7QK4' -and (Get-HeaderValue $req1 "x-agent-version") -eq $script:Version) $req1

# Sending saved results: the device name comes from the capture's own pre-flight, so results carried from the computer
# without internet land under that computer - and that run's clock is not sent from this PC's.
$sDir = Join-Path ([IO.Path]::GetTempPath()) ("ii-send-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $sDir | Out-Null
try {
    Set-Content -Path (Join-Path $sDir "8021x-packets.txt") -Value "capture" -Encoding ASCII
    Set-Content -Path (Join-Path $sDir "preflight-2026-11-11T14-02-33.json") -Value '{"hostname":"PC-0423","toolVersion":"5.22.0"}' -Encoding ASCII
    Set-Content -Path (Join-Path $sDir "events-2026-11-11T14-02-33.json") -Value '{}' -Encoding ASCII
    Set-Content -Path (Join-Path $sDir "pktmon-2026-11-11T14-02-33.json") -Value '{}' -Encoding ASCII
    $okUp = @{ Status = "200 OK"; Body = '{"ok":true}' }
    $srv = Start-TestServer -Replies @($okUp, $okUp, $okUp, @{ Status = "200 OK"; Body = '{"blobPath":"contoso.example/PC-0423/2026-11-11T14-02-33-capture.txt"}' })
    $FunctionUrl = "http://127.0.0.1:$($srv.Port)/api/upload"; $ApiKey = $key; $script:PortalUrl = "https://portal.example"; $CaptureLabel = ""
    function Test-UploadEndpoint { param($HostName) @{ ok = $true; ms = 1; error = $null } }
    try { $all = @(& { Send-SavedCapture -Dir $sDir } 6>&1) } finally { Stop-TestServer $srv }
    $res = @($all | Where-Object { $_ -is [hashtable] })[0]
    $said = (@($all | Where-Object { $_ -isnot [hashtable] } | ForEach-Object { "$_" }) -join "`n")
    $heads = @($srv.Log)
    $types = (@($heads | ForEach-Object { Get-HeaderValue $_ "x-file-type" }) -join ",")
    Check "12l -Send's upload: pre-flight, events, structured, capture last - all named after PC-0423, the capture's run time, without this PC's clock" (
        $res.ok -and -not $res.rejected -and $types -eq "preflight,events,pktmon,capture" -and
        @($heads | Where-Object { (Get-HeaderValue $_ "x-device-name") -ne "PC-0423" -or (Get-HeaderValue $_ "x-timestamp") -ne "2026-11-11T14-02-33" -or
                                  $null -ne (Get-HeaderValue $_ "x-client-time") -or (Get-HeaderValue $_ "Authorization") -ne "ApiKey $key" }).Count -eq 0 -and
        $said.Contains("Captured on PC-0423") -and $said.Contains("The reference for your support engineer is PC-0423 / 2026-11-11 14:02") -and
        $said.Contains("https://portal.example/report.html?id=contoso.example%2FPC-0423%2F2026-11-11T14-02-33-report.html")) "$types | $said"
    # The same capture sent from the computer it was made on: its clock goes along.
    Set-Content -Path (Join-Path $sDir "preflight-2026-11-11T14-02-33.json") -Value ('{"hostname":"' + $env:COMPUTERNAME + '"}') -Encoding ASCII
    $srv = Start-TestServer -Replies @($okUp, $okUp, $okUp, $okUp)
    $FunctionUrl = "http://127.0.0.1:$($srv.Port)/api/upload"
    try { $null = @(& { Send-SavedCapture -Dir $sDir } 6>&1) } finally { Stop-TestServer $srv }
    $heads2 = @($srv.Log)
    $deny = @{ Status = "401 Unauthorized"; Body = '{"error":"Invalid API key"}' }
    $srv = Start-TestServer -Replies @($deny, $deny, $deny, $deny)
    $FunctionUrl = "http://127.0.0.1:$($srv.Port)/api/upload"
    try { $all3 = @(& { Send-SavedCapture -Dir $sDir } 6>&1) } finally { Stop-TestServer $srv }
    $res3 = @($all3 | Where-Object { $_ -is [hashtable] })[0]
    Check "12l2 sent from the computer it was made on, its clock goes along; a refused key reads as rejected" (
        $heads2.Count -eq 4 -and @($heads2 | Where-Object { $null -eq (Get-HeaderValue $_ "x-client-time") }).Count -eq 0 -and
        -not $res3.ok -and $res3.rejected -and $res3.found) "heads $($heads2.Count) res3 $($res3 | ConvertTo-Json -Compress)"
} finally {
    Remove-Item -Recurse -Force $sDir -ErrorAction SilentlyContinue
    Remove-Item Function:\Test-UploadEndpoint -ErrorAction SilentlyContinue
    $d0 = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq "Test-UploadEndpoint" }, $true))[0]
    . ([scriptblock]::Create($d0.Extent.Text))
}

# End to end: a copy of the agent whose two production addresses point at the local stand-in runs -Prepare onto a
# "stick" folder, then -Send from it, as separate PowerShell processes of this edition - exactly the customer's steps
# on the PCs with internet. Neither needs administrator rights.
$stick = Join-Path ([IO.Path]::GetTempPath()) ("ii-stick-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $stick | Out-Null
$exe = (Get-Process -Id $PID).Path
try {
    $okUp = @{ Status = "200 OK"; Body = '{"ok":true}' }
    $srv = Start-TestServer -Replies @(@{ Status = "200 OK"; Body = $okBody }, $okUp, $okUp,
                                       @{ Status = "200 OK"; Body = '{"blobPath":"contoso.example/PC-0423/2026-11-11T14-02-33-capture.txt"}' })
    $copyText = $agentText.Replace("https://identity-inspector.support.radiusaas.com", "http://127.0.0.1:$($srv.Port)").Replace(
                    "https://upload.identity-inspector.support.radiusaas.com/api/upload", "http://127.0.0.1:$($srv.Port)/api/upload")
    $copy = Join-Path $stick "IdentityInspector.ps1"
    [IO.File]::WriteAllText($copy, $copyText, (New-Object System.Text.UTF8Encoding $false))
    try {
        $o1 = (& $exe -NoProfile -ExecutionPolicy Bypass -File $copy -Code "7qk4 m2xd 9hpt" -Prepare 2>&1 | Out-String); $rc1 = $LASTEXITCODE
        $kitCfg = Join-Path $stick "IdentityInspector.config.json"; $kitReadme = Join-Path $stick "README.txt"
        $kitOk = (Test-Path $kitCfg) -and (Test-Path $kitReadme)
        $kitBack = if ($kitOk) { Read-AgentConfigFile -Path $kitCfg } else { $null }
        $readmeText = if ($kitOk) { [IO.File]::ReadAllText($kitReadme) } else { "" }
        # The computer without internet would now leave its results beside the script; made here from test files.
        $made = Join-Path $stick "made"; New-Item -ItemType Directory -Path $made | Out-Null
        Set-Content -Path (Join-Path $made "8021x-packets.txt") -Value "capture" -Encoding ASCII
        Set-Content -Path (Join-Path $made "preflight-2026-11-11T14-02-33.json") -Value '{"hostname":"PC-0423"}' -Encoding ASCII
        Set-Content -Path (Join-Path $made "events-2026-11-11T14-02-33.json") -Value '{}' -Encoding ASCII
        $resultsZip = Join-Path $stick "IdentityInspector-results-PC-0423-2026-11-11T14-02-33.zip"
        New-CaptureZip -Path $resultsZip -Files @(Get-ChildItem $made | ForEach-Object { $_.FullName })
        Remove-Item -Recurse -Force $made
        $o2 = (& $exe -NoProfile -ExecutionPolicy Bypass -File $copy -Send 2>&1 | Out-String); $rc2 = $LASTEXITCODE
        $o3 = (& $exe -NoProfile -ExecutionPolicy Bypass -File $copy -Send 2>&1 | Out-String); $rc3 = $LASTEXITCODE
    } finally { Stop-TestServer $srv }
    $heads = @($srv.Log)
    Check "12m -Prepare onto the stick: one code swap, the settings and README beside the script, nothing captured" (
        $rc1 -eq 0 -and $kitOk -and $kitBack.apiKey -eq $key -and $kitBack.environment -eq "production" -and
        $readmeText.Contains("powershell -ExecutionPolicy RemoteSigned -File ") -and $readmeText.Contains("For Contoso Ltd (contoso.example)") -and
        $heads.Count -ge 1 -and $heads[0] -match '^POST /api/agent-config ' -and $heads[0].Contains('{"code":"7QK4-M2XD-9HPT"}') -and $o1.Contains("Nothing was captured on this PC")) $o1
    $up = @($heads | Select-Object -Skip 1)
    Check "12m2 -Send from the stick: the results uploaded under PC-0423 with the stick's key, the file renamed .sent.zip, a second -Send has nothing to do" (
        $rc2 -eq 0 -and $up.Count -eq 3 -and (@($up | ForEach-Object { Get-HeaderValue $_ "x-file-type" }) -join ",") -eq "preflight,events,capture" -and
        @($up | Where-Object { (Get-HeaderValue $_ "x-device-name") -ne "PC-0423" -or (Get-HeaderValue $_ "Authorization") -ne "ApiKey $key" }).Count -eq 0 -and
        -not (Test-Path $resultsZip) -and (Test-Path ($resultsZip -replace '\.zip$', '.sent.zip')) -and $o2.Contains("Sent 1 results file(s)") -and
        $rc3 -eq 0 -and $o3.Contains("No results file to send")) "rc2 $rc2 up $($up.Count)`n$o2`n$o3"
    if (-not (Test-IsAdministrator)) {
        $o4 = (& $exe -NoProfile -ExecutionPolicy Bypass -File $copy -Code "7QK4-M2XD-9HPT" 2>&1 | Out-String); $rc4 = $LASTEXITCODE
        Check "12m3 capturing without administrator rights stops before the code is used" ($rc4 -eq 1 -and $o4.Contains("Capturing needs administrator rights") -and -not $o4.Contains("Getting this run's settings")) $o4
    } else { Write-Host "SKIP  12m3 capturing without administrator rights - this test runs elevated" }
    $o5 = (& $exe -NoProfile -ExecutionPolicy Bypass -File $copy -Code "7QK4-M2XD-9HPU" -Prepare 2>&1 | Out-String); $rc5 = $LASTEXITCODE
    $o6 = (& $exe -NoProfile -ExecutionPolicy Bypass -File $copy -Code "7QK4-M2XD-9HPT" -Local 2>&1 | Out-String); $rc6 = $LASTEXITCODE
    $o7 = (& $exe -NoProfile -ExecutionPolicy Bypass -File $copy -Prepare 2>&1 | Out-String); $rc7 = $LASTEXITCODE
    Check "12m4 refused before anything runs: a mistyped code, -Code with -Local, -Prepare without a code" (
        $rc5 -eq 1 -and $o5.Contains("is not a code from the consent page") -and $rc6 -eq 1 -and $o6.Contains("send nothing, so they take no code") -and
        $rc7 -eq 1 -and $o7.Contains("-Prepare needs the code")) "$o5`n$o6`n$o7"
} finally { Remove-Item -Recurse -Force $stick -ErrorAction SilentlyContinue }

# Wiring: no #Requires (the agent checks rights itself, only to capture); the rights check before the code is used;
# the runs that capture nothing exit before the notice; a download's consent date read after the injection point;
# the consent in the pre-flight; the stick's run saves instead of uploading; one consent prompt per kind of run.
$iAdmin = $agentText.IndexOf('if ($script:RunMode -eq "capture" -and -not (Test-IsAdministrator))'); $iSwap = $agentText.IndexOf('$x = Invoke-AgentCodeExchange -Parsed $parsed')
$iPrep = $agentText.IndexOf('if ($script:RunMode -eq "prepare") {'); $iSend = $agentText.IndexOf('if ($script:RunMode -eq "send") {'); $iUp = $agentText.IndexOf('if ($script:RunMode -eq "upload") {')
$iNotice = $agentText.IndexOf('$script:PrivacyNotice = @"'); $iCra = $agentText.IndexOf('$script:ConsentRecordedAt = ""'); $iAnchor = $agentText.IndexOf('$ErrorActionPreference = "Continue"')
$iCheck = $agentText.IndexOf('$script:ConsentRecordedAt = ConvertTo-UtcStamp $script:ConsentRecordedAt'); $iPfC = $agentText.IndexOf('$script:PreflightData.consent = $script:ConsentInfo')
$iPfJ = $agentText.IndexOf('$pfJson = $script:PreflightData | ConvertTo-Json'); $iKit = $agentText.IndexOf('} elseif ($script:KitRun) {'); $iOff = $agentText.IndexOf('} elseif ($OfflineMode) {')
Check "12n wiring: no #Requires; rights checked before the code swap; -Prepare/-Send/-UploadCapture exit before the notice; the download's consent date read after its injection point; consent in the pre-flight; the stick's run before -OfflineMode" (
    ($null -eq $ast.ScriptRequirements -or -not $ast.ScriptRequirements.IsElevationRequired) -and $iAdmin -gt 0 -and $iAdmin -lt $iSwap -and
    $iPrep -gt $iSwap -and $iSend -gt $iPrep -and $iUp -gt $iSend -and $iNotice -gt $iUp -and $iCra -gt 0 -and $iCra -lt $iAnchor -and $iAnchor -lt $iCheck -and
    $iPfC -gt 0 -and $iPfC -lt $iPfJ -and $iKit -gt 0 -and $iKit -lt $iOff -and
    ([regex]::Matches($agentText, 'Read-Host "  Type YES to (start capture|consent and continue)')).Count -eq 2 -and ([regex]::Matches($agentText, 'Read-Host "  Press Enter to start')).Count -eq 1) "admin $iAdmin swap $iSwap prep $iPrep send $iSend up $iUp notice $iNotice cra $iCra anchor $iAnchor check $iCheck pfc $iPfC pfj $iPfJ kit $iKit off $iOff"
Check "12o Test-IsAdministrator answers true or false" ((Test-IsAdministrator) -is [bool]) ""

# 13. The local copies are deleted after a confirmed upload (v5.26): the helper, the notice, the wiring.
$t13 = Join-Path ([IO.Path]::GetTempPath()) ("ii-rm-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $t13 | Out-Null
try {
    $f13 = @("8021x.etl", "8021x-packets.txt", "preflight-x.json") | ForEach-Object { $p = Join-Path $t13 $_; Set-Content -LiteralPath $p -Value "x"; $p }
    $r13 = Remove-CaptureFiles -Paths (@($f13) + @((Join-Path $t13 "missing.json"), "", $null))
    Check "13a Remove-CaptureFiles deletes the files it is given, skips missing and empty paths, and reports what went" (
        @($r13.deleted).Count -eq 3 -and @($r13.failed).Count -eq 0 -and @($f13 | Where-Object { Test-Path -LiteralPath $_ }).Count -eq 0) "$(@($r13.deleted).Count) deleted, $(@($r13.failed).Count) failed"
} finally { Remove-Item -Recurse -Force $t13 -ErrorAction SilentlyContinue }
$n13 = [regex]::Match($agentText, '(?s)\$script:PrivacyNotice = @"(.*?)"@').Groups[1].Value
Check "13b the notice names the OCSP check, says the local files are deleted after a successful upload, and names no vendor lookup" (
    $n13.Contains("OCSP responder") -and $n13.Contains("deleted after a") -and -not $n13.Contains("macvendors") -and -not $agentText.Contains("api.macvendors.com")) ""
$iUpOk = $agentText.IndexOf('Write-OK "Capture uploaded."'); $iFail13 = $agentText.IndexOf('if (-not $uploadOk) {'); $iRm = $agentText.IndexOf('$rm = Remove-CaptureFiles -Paths $script:UploadedFiles')
$iDone = $agentText.IndexOf('Write-OK "Done. Tell your support engineer'); $iRm2 = $agentText.IndexOf('$rm = Remove-CaptureFiles -Paths $res.files'); $iExit0 = $agentText.IndexOf('        exit 0', $iRm2)
Check "13c wiring: the copies go only in the success branch, after the capture upload and before Done; -UploadCapture deletes what it sent before it exits; every uploaded file is tracked" (
    $iUpOk -gt 0 -and $iFail13 -gt $iUpOk -and $iRm -gt $iFail13 -and $iRm -lt $iDone -and $iRm2 -gt 0 -and $iRm2 -lt $iExit0 -and $iRm2 -lt $iUpOk -and
    ([regex]::Matches($agentText, '\$script:UploadedFiles \+= ')).Count -eq 4) "$iUpOk $iFail13 $iRm $iDone $iRm2 $iExit0"

# 14. The Wi-Fi profile export never asks for the password in clear (v5.29): nothing here reads key material.
Check "14a netsh wlan export profile runs without key=clear, and the agent never asks for a key in clear anywhere" (
    -not $agentText.Contains("key=clear") -and $agentText.Contains('netsh wlan export profile name="$name" folder="$expDir"')) ""

# 15. After a trigger that brought no Wi-Fi connection, the line says what Windows logged (v5.38). A test run
# printed "target may be out of range - try capturing with Ethernet unplugged" in every failing scenario, on
# a device with Ethernet disabled whose Wi-Fi had started 802.1X twice after the trigger (12011 x2), in range.
$c15 = Measure-WlanTriggerEvents -Ids @(11000, 8000, 12011, 8002, 8000, 12011, 12013, 8002)
Check "15a the counts: connections started (8000), logins started (12011) and succeeded (12012); nothing -> zeros" (
    $c15.connections -eq 2 -and $c15.started -eq 2 -and $c15.succeeded -eq 0 -and (Measure-WlanTriggerEvents -Ids @()).started -eq 0) "$($c15.connections)/$($c15.started)/$($c15.succeeded)"
$h1 = Get-WifiTriggerHint -Counts $c15 -WiredUp $false -MinimizeValue $null -MinimizeText "default (minimize)"
Check "15b the test-run case (two 802.1X logins, none succeeded, Ethernet off): says so - no 'out of range', no Ethernet" (
    $h1 -match '^Windows started the 802\.1X login 2 times since the restart and none succeeded - the attempts are in the capture' -and $h1 -notmatch 'out of range|Ethernet') $h1
$h1b = Get-WifiTriggerHint -Counts @{ connections = 1; started = 1; succeeded = 0 } -WiredUp $true -MinimizeValue $null -MinimizeText "default (minimize)"
Check "15c one login, even with Ethernet up: Wi-Fi did try, so Ethernet is not blamed ('1 time', 'the attempt is')" (
    $h1b -match 'login 1 time since' -and $h1b -match 'the attempt is in the capture' -and $h1b -notmatch 'Ethernet') $h1b
$h2 = Get-WifiTriggerHint -Counts @{ connections = 0; started = 0; succeeded = 0 } -WiredUp $true -MinimizeValue $null -MinimizeText "default (minimize)"
$h2b = Get-WifiTriggerHint -Counts @{ connections = 0; started = 0; succeeded = 0 } -WiredUp $true -MinimizeValue 0 -MinimizeText "allowed (fMinimizeConnections=0)"
Check "15d no attempt with Ethernet up and the policy minimising: the policy line (it names Ethernet); with the policy off it does not" (
    $h2 -match "minimize simultaneous connections' \[default \(minimize\)\] holds Wi-Fi off while Ethernet is connected" -and $h2b -notmatch 'Ethernet') "$h2 | $h2b"
$h3 = Get-WifiTriggerHint -Counts @{ connections = 3; started = 0; succeeded = 0 } -WiredUp $false -MinimizeValue $null -MinimizeText ""
$h4 = Get-WifiTriggerHint -Counts @{ connections = 0; started = 0; succeeded = 0 } -WiredUp $false -MinimizeValue $null -MinimizeText ""
$h5 = Get-WifiTriggerHint -Counts $null -WiredUp $false -MinimizeValue $null -MinimizeText ""
$h6 = Get-WifiTriggerHint -Counts @{ connections = 1; started = 1; succeeded = 1 } -WiredUp $false -MinimizeValue $null -MinimizeText ""
Check "15e connections that never reached 802.1X / no attempt at all (manual profile or out of range) / an unreadable log / a late success" (
    $h3 -match 'tried to connect to Wi-Fi 3 times since the restart but never reached the 802\.1X login' -and
    $h4 -match 'made no attempt to connect to Wi-Fi since the restart - the network may be out of range, or its profile is set to connect manually' -and
    $h5 -match 'could not be read' -and $h6 -match 'successful 802\.1X login' -and ($h3 + $h4 + $h5 + $h6) -notmatch 'Ethernet') "$h3 | $h4 | $h5 | $h6"
$iCnt = $agentText.IndexOf('$wlanCounts = Get-WlanTriggerCounts -Since $script:TriggerFiredAt'); $iRes = $agentText.IndexOf('$script:PreflightData.wifiTriggerResult = @{', $iCnt)
$iLog = $agentText.IndexOf('wifiTriggerResult.loginsStarted', $iRes); $iWr = $agentText.IndexOf('WriteAllText($PreflightFile, $pfJson2', $iLog); $iHint = $agentText.IndexOf('Write-Inf (Get-WifiTriggerHint -Counts $wlanCounts', $iWr)
Check "15f wiring: counted after the bounce, recorded in the trigger result before the pre-flight is re-written, the hint printed; the old line is gone" (
    $iCnt -gt 0 -and $iRes -gt $iCnt -and $iLog -gt $iRes -and $iWr -gt $iLog -and $iHint -gt $iWr -and -not $agentText.Contains('(target may be out of range) - try capturing with Ethernet unplugged')) "$iCnt $iRes $iLog $iWr $iHint"

# 16. A watch keeps the device from SLEEPING, never the display on (v5.41). Compiled and wired here, never
# called: no test changes this machine's power state.
$kaAst = @($assign | Where-Object { $_.Left.Extent.Text -eq '$script:KeepAwakeSource' })
$kaSrc = if ($kaAst.Count -eq 1) { $kaAst[0].Right.Expression.Value } else { "" }
$kaErr = ""
try { if (-not ('IIKeepAwakeV1' -as [type])) { Add-Type -TypeDefinition $kaSrc -ErrorAction Stop } } catch { $kaErr = "$($_.Exception.Message)" }
$kaFlags = @($assign | Where-Object { $_.Left.Extent.Text -in @('$script:EsSystemAwake', '$script:EsReleased') } | ForEach-Object { $_.Extent.Text })
foreach ($f in $kaFlags) { Invoke-Expression $f }
Check "16a the keep-awake helper compiles (a class of its own), and the flags are ES_CONTINUOUS|ES_SYSTEM_REQUIRED and ES_CONTINUOUS - never ES_DISPLAY_REQUIRED" (
    $kaErr -eq "" -and [bool]('IIKeepAwakeV1' -as [type]) -and $kaFlags.Count -eq 2 -and $script:EsSystemAwake -eq [uint32]0x80000001L -and $script:EsReleased -eq [uint32]0x80000000L -and
    (($script:EsSystemAwake -band 2) -eq 0) -and -not $agentText.Contains('2147483651') -and -not $agentText.Contains('2147483650')) $kaErr
$script:KeptAwake = $false; $kaThrew = $false
try { Disable-WatchKeepAwake } catch { $kaThrew = $true }
Check "16b releasing with nothing requested does nothing and never throws" (-not $kaThrew -and -not $script:KeptAwake) ""
$iW = $agentText.IndexOf('    if ($WatchMinutes -gt 0) {'); $iEn = $agentText.IndexOf('if (Enable-WatchKeepAwake) {', $iW)
$iNormal = $agentText.IndexOf('Write-Inf "Waiting up to $TimeoutSeconds seconds..."'); $iFin = $agentText.IndexOf('        Restore-ConsoleQuickEdit', $iNormal)
$iDis = $agentText.IndexOf('        Disable-WatchKeepAwake', $iFin)
Check "16c wiring: asked for only inside the watch, released in the capture's finally (also on exit), recorded as keptAwake; the agent says to lock the device" (
    $iW -gt 0 -and $iEn -gt $iW -and $iEn -lt $iNormal -and $iDis -gt $iFin -and ($iDis - $iFin) -lt 80 -and
    ([regex]::Matches($agentText, 'Enable-WatchKeepAwake\)')).Count -eq 1 -and $agentText.Contains('keptAwake = [bool]$script:KeptAwake') -and
    $agentText.Contains('lock the device (Windows+L) if you leave it')) "$iW $iEn $iNormal $iFin $iDis"

# 17. The trigger's waits are timed by the clock, and an empty event-log answer is an answer (v5.42). In a test
# run every pass of the three waits (meant as 20 + 25 + 15 s) cost ~4 s - the old success check retried "no
# events" 3 times, 0.8 s apart - so a failing login spent ~4 minutes in them, most of it with no output.
$t17 = [datetime]'2026-11-18T12:23:10'
function New-WlanEv17 { param([int]$Id, [int]$S) [pscustomobject]@{ Id = $Id; Time = $t17.AddSeconds($S) } }
$a1 = Measure-WlanAttempt -Events @((New-WlanEv17 8000 1), (New-WlanEv17 11001 5), (New-WlanEv17 12011 5), (New-WlanEv17 12013 6), (New-WlanEv17 8002 7))
$a2 = Measure-WlanAttempt -Events @((New-WlanEv17 8002 0), (New-WlanEv17 8004 0))
$a3 = Measure-WlanAttempt -Events @((New-WlanEv17 8000 1), (New-WlanEv17 12011 4), (New-WlanEv17 12012 6), (New-WlanEv17 8001 7))
$a4 = Measure-WlanAttempt -Events @()
$a5 = Measure-WlanAttempt -Events @((New-WlanEv17 12012 2))
$a6 = Measure-WlanAttempt -Events @((New-WlanEv17 8002 5), (New-WlanEv17 12011 2))
# WrongTrustedRoot's failure has no 12013: 12011 -> RasTls 101 -> 8002 (0x38001), so 8002 alone must end an attempt.
$a7 = Measure-WlanAttempt -Events @((New-WlanEv17 8000 0), (New-WlanEv17 12011 3), (New-WlanEv17 8002 4))
Check "17a an attempt that started and failed has ended (also by 8002 alone); a failure from before it does not count; a success ends it; order by time" (
    $a1.started -and $a1.ended -and -not $a1.succeeded -and -not $a2.started -and -not $a2.ended -and $a3.succeeded -and $a3.ended -and
    -not ($a4.started -or $a4.ended -or $a4.succeeded) -and $a5.succeeded -and -not $a5.ended -and $a6.ended -and $a7.ended -and -not $a7.succeeded) ""
$script:gweCalls = 0; $script:gweFilter = $null; $script:gweAnswer = @()
function Get-WinEvent { [CmdletBinding()] param([hashtable]$FilterHashtable, [int]$MaxEvents)
    $script:gweCalls++; $script:gweFilter = $FilterHashtable; return $script:gweAnswer }
$sw = [System.Diagnostics.Stopwatch]::StartNew()
$g1 = Get-WlanAttemptSince -Since $t17
$sw.Stop()
Check "17b no events since the step began: ONE query, an answer of 'nothing', no retry and no sleep" (
    $script:gweCalls -eq 1 -and $null -ne $g1 -and -not $g1.started -and -not $g1.ended -and $sw.ElapsedMilliseconds -lt 600 -and
    $script:gweFilter.StartTime -eq $t17 -and @(Compare-Object @($script:gweFilter.Id) @(8000, 8001, 8002, 12011, 12012, 12013)).Count -eq 0) "calls $($script:gweCalls), $($sw.ElapsedMilliseconds) ms"
$script:gweCalls = 0
$script:gweAnswer = @([pscustomobject]@{ Id = 8002; TimeCreated = $t17.AddSeconds(4) }, [pscustomobject]@{ Id = 12011; TimeCreated = $t17.AddSeconds(3) }, [pscustomobject]@{ Id = 8000; TimeCreated = $t17.AddSeconds(1) })
$g2 = Get-WlanAttemptSince -Since $t17
Check "17c events come newest first from the log: read in time order - started, then failed = ended" ($script:gweCalls -eq 1 -and $g2.started -and $g2.ended -and -not $g2.succeeded) "calls $($script:gweCalls)"
# v5.48: with -Ssids only the target networks' events count. A hotspot's connection is no
# handshake of ours; it comes back as `other`. The SSID and profile name come from the event's EventData.
function New-Rec17 { param([int]$Id, [int]$S, [string]$Ssid, [string]$Prof)
    $o = [pscustomobject]@{ Id = $Id; TimeCreated = $t17.AddSeconds($S)
        Xml = "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><EventData><Data Name='ProfileName'>$Prof</Data><Data Name='SSID'>$Ssid</Data></EventData></Event>" }
    $o | Add-Member -MemberType ScriptMethod -Name ToXml -Value { $this.Xml }
    $o }
$script:gweAnswer = @((New-Rec17 8001 3 "PhoneHotspot" "PhoneHotspot"), (New-Rec17 8000 1 "PhoneHotspot" "PhoneHotspot"))
$g3 = Get-WlanAttemptSince -Since $t17 -Ssids @("Corp-Net") -Profiles @("CORP")
$g3old = Get-WlanAttemptSince -Since $t17
$script:gweAnswer = @((New-Rec17 12012 4 "Corp-Net" "CORP"), (New-Rec17 12011 2 "Corp-Net" "CORP"), (New-Rec17 8001 1 "PhoneHotspot" "PhoneHotspot"))
$g4 = Get-WlanAttemptSince -Since $t17 -Ssids @("Corp-Net") -Profiles @("CORP")
$script:gweAnswer = @((New-Rec17 8001 3 "" "CORP"), [pscustomobject]@{ Id = 8001; TimeCreated = $t17.AddSeconds(5) })
$g5 = Get-WlanAttemptSince -Since $t17 -Ssids @("Corp-Net") -Profiles @("CORP")
$script:gweAnswer = @([pscustomobject]@{ Id = 8001; TimeCreated = $t17.AddSeconds(5) })
$g6 = Get-WlanAttemptSince -Since $t17 -Ssids @("Corp-Net") -Profiles @("CORP")
Check "17e only the target networks count: a hotspot's connection is no success but 'other' (without -Ssids it still is one, as before); the target's login succeeds; its profile name alone is enough; an event that names no network is left out" (
    -not $g3.succeeded -and -not $g3.started -and $g3.other -eq "PhoneHotspot" -and $g3old.succeeded -and
    $g4.succeeded -and $g4.started -and $g4.ended -and $g4.other -eq "PhoneHotspot" -and
    $g5.succeeded -and -not $g6.succeeded -and $null -eq $g6.other) "$($g3 | ConvertTo-Json -Compress) / $($g6 | ConvertTo-Json -Compress)"
Remove-Item Function:\Get-WinEvent
# Attempts are followed per adapter (EventData's InterfaceGuid / DeviceGuid) and per attempt.
# The events are shaped like the real ones: 8000-8002 carry ProfileName and SSID, 12011-12013 the SSID only.
function New-Att17 { param([int]$Id, [double]$S, [string]$Ssid, [string]$If = "*", [string]$Prof = $Ssid)
    $p = if (@(8000, 8001, 8002) -contains $Id) { $Prof } else { "" }
    [pscustomobject]@{ Id = $Id; Time = $t17.AddSeconds($S); Ssid = $Ssid; Profile = $p; Iface = $If } }
$tg17 = @("Corp-Net", "CORP"); $ifA17 = "{aaaaaaaa-1111-2222-3333-444444444444}"; $ifB17 = "{bbbbbbbb-1111-2222-3333-444444444444}"
# Two Wi-Fi adapters: the target login runs on A while B connects to a hotspot - in either order.
$a17g = Measure-WlanAttempt -Events @((New-Att17 8000 1 "Corp-Net" $ifA17), (New-Att17 12011 2 "Corp-Net" $ifA17), (New-Att17 8001 3 "PhoneHotspot" $ifB17)) -Ssids $tg17
$a17g1 = Measure-WlanAttempt -Events @((New-Att17 8001 1 "PhoneHotspot" $ifB17), (New-Att17 8000 2 "Corp-Net" $ifA17), (New-Att17 12011 3 "Corp-Net" $ifA17)) -Ssids $tg17
$a17g2 = Measure-WlanAttempt -Events @((New-Att17 8000 1 "Corp-Net" $ifA17), (New-Att17 12011 2 "Corp-Net" $ifA17), (New-Att17 8001 3 "PhoneHotspot" $ifB17), (New-Att17 12013 5 "Corp-Net" $ifA17)) -Ssids $tg17
# One adapter: the first attempt failed and Windows retries (still open); a target attempt given up for a hotspot (over).
$a17r = Measure-WlanAttempt -Events @((New-Att17 12011 1 "Corp-Net"), (New-Att17 12013 3 "Corp-Net"), (New-Att17 12011 4 "Corp-Net"), (New-Att17 8001 5 "PhoneHotspot" $ifB17)) -Ssids $tg17
$a17c = Measure-WlanAttempt -Events @((New-Att17 8000 1 "Corp-Net" $ifA17), (New-Att17 8000 2 "PhoneHotspot" $ifA17), (New-Att17 8001 3 "PhoneHotspot" $ifA17)) -Ssids $tg17
# A connection that failed before 802.1X (8000 -> 8002, e.g. 0x2800B) has no frames in the capture: no 'eap'.
$a17e = Measure-WlanAttempt -Events @((New-Att17 8000 1 "Corp-Net"), (New-Att17 8002 2 "Corp-Net")) -Ssids $tg17
Check "17g per adapter and attempt: B's hotspot is not 'other' while A's target login runs (B first or A first); after A's attempt ended it is; a retry still running keeps it open; a target attempt given up for a hotspot on the same adapter is over" (
    $a17g.open -and -not $a17g.ended -and $null -eq $a17g.other -and $a17g1.open -and $null -eq $a17g1.other -and
    $a17g2.ended -and -not $a17g2.open -and -not $a17g2.succeeded -and $a17g2.other -eq "PhoneHotspot" -and
    $a17r.open -and -not $a17r.ended -and $null -eq $a17r.other -and $a17r.eap -and
    -not $a17c.open -and $a17c.ended -and $a17c.other -eq "PhoneHotspot" -and -not $a17e.eap -and $a17e.ended) (
    "$($a17g | ConvertTo-Json -Compress) / $($a17r | ConvertTo-Json -Compress) / $($a17c | ConvertTo-Json -Compress)")
# A profile that could not be read counts as a possible target. 12011-12013 name its SSID
# only - learnt from its own 8000, which names both: a profile named "Fabrikam-GPO" whose SSID is "Fabrikam-GPO-WiFi".
$gpo17 = @(, @(@{ ssid = "Fabrikam-Staff"; eapType = 13; ssids = @("Fabrikam-Staff") }, @{ ssid = "Fabrikam-GPO"; exportFailed = $true; groupPolicy = $true; status = "UNREADABLE" }))
$t17m = Get-TriggerTargets -Profiles $gpo17
# The trigger's two lists (v5.50): SSIDs (the readable profiles' SSIDs, an unreadable profile's name standing in for its
# SSID) and profile names (the readable EAP-TLS profiles' and the unreadable ones').
$ss17m = @(@($t17m.Ssids) + @($t17m.Unreadable)); $pp17m = @(@($t17m.Profiles) + @($t17m.Unreadable))
$a17h = Measure-WlanAttempt -Events @((New-Att17 8000 1 "Fabrikam-GPO-WiFi" -Prof "Fabrikam-GPO"), (New-Att17 12011 2 "Fabrikam-GPO-WiFi"), (New-Att17 12012 3 "Fabrikam-GPO-WiFi"), (New-Att17 8001 4 "Fabrikam-GPO-WiFi" -Prof "Fabrikam-GPO")) -Ssids $ss17m -Profiles $pp17m
$a17h2 = Measure-WlanAttempt -Events @((New-Att17 12011 2 "Fabrikam-GPO-WiFi"), (New-Att17 12012 3 "Fabrikam-GPO-WiFi")) -Ssids $ss17m -Profiles $pp17m
$a17h3 = Measure-WlanAttempt -Events @((New-Att17 8000 1 "Phone:Hotspot"), (New-Att17 8001 2 "Phone:Hotspot")) -Ssids @("CORP", "Phone:Hotspot")
Check "17h an unreadable profile is a possible target: its SSID is learnt from its own 8000, so its 802.1X login counts (12011/12012 name the SSID only); without that 8000 they do not; a plain connection succeeds but is no 802.1X success" (
    (@($t17m.Unreadable) -join "|") -eq "Fabrikam-GPO" -and (@($t17m.Profiles) -join "|") -eq "Fabrikam-Staff" -and
    $a17h.succeeded -and $a17h.eap -and $a17h.ok8021x -and $a17h.okNet -eq "Fabrikam-GPO-WiFi" -and $null -eq $a17h.other -and
    (@($a17h.learnt) -join "|") -eq "Fabrikam-GPO-WiFi" -and (@($a17h.seenProfiles) -join "|") -eq "Fabrikam-GPO" -and @($a17h.seenSsids).Count -eq 0 -and
    -not $a17h2.succeeded -and $a17h3.succeeded -and -not $a17h3.ok8021x -and $a17h3.okNet -eq "Phone:Hotspot") (
    "$($a17h | ConvertTo-Json -Compress) / $($a17h3 | ConvertTo-Json -Compress)")
# v5.50: field by field - an SSID against SSIDs, a profile name against profile names.
# An EAP-TLS profile NAMED "Contoso" for SSID "Contoso-Secure", and a guest SSID "Contoso" (profile "Contoso 2"): the guest's
# events are another network's. Another profile NAMED like the target SSID is not the target either.
$a17i = Measure-WlanAttempt -Events @((New-Att17 8000 1 "Contoso" -Prof "Contoso 2"), (New-Att17 8001 2 "Contoso" -Prof "Contoso 2")) -Ssids @("Contoso-Secure") -Profiles @("Contoso")
$a17i2 = Measure-WlanAttempt -Events @((New-Att17 8000 1 "Contoso-Secure" -Prof "Contoso"), (New-Att17 12011 2 "Contoso-Secure"), (New-Att17 12012 4 "Contoso-Secure")) -Ssids @("Contoso-Secure") -Profiles @("Contoso")
$a17i3 = Measure-WlanAttempt -Events @((New-Att17 8000 1 "Lobby" -Prof "Contoso-Secure"), (New-Att17 8001 2 "Lobby" -Prof "Contoso-Secure")) -Ssids @("Contoso-Secure") -Profiles @("Contoso")
Check "17i an SSID is compared with SSIDs and a profile name with profile names: a guest SSID equal to the target's profile name, and a profile named like the target's SSID, are other networks; the target's own login names both" (
    -not $a17i.started -and -not $a17i.succeeded -and $a17i.other -eq "Contoso" -and @($a17i.seenProfiles).Count -eq 0 -and @($a17i.seenSsids).Count -eq 0 -and
    $a17i2.succeeded -and $a17i2.ok8021x -and (@($a17i2.seenSsids) -join "|") -eq "Contoso-Secure" -and (@($a17i2.seenProfiles) -join "|") -eq "Contoso" -and @($a17i2.learnt).Count -eq 0 -and
    -not $a17i3.started -and $a17i3.other -eq "Lobby") (
    "$($a17i | ConvertTo-Json -Compress) / $($a17i2 | ConvertTo-Json -Compress) / $($a17i3 | ConvertTo-Json -Compress)")
# What the events showed is kept apart - a profile name an event names as its profile, an SSID only
# from an event that names no profile (12011-12013). An unreadable profile NAMED "Guest" (its name stands in for its SSID)
# beside a readable PSK profile "Guest-PSK" for SSID "Guest": the PSK profile's 8000/8001 name their profile, so "Guest" is
# not seen as an SSID; a 12011 for SSID "Guest" (no profile named) is.
$a17j = Measure-WlanAttempt -Events @((New-Att17 8000 1 "Guest" -Prof "Guest-PSK"), (New-Att17 8001 2 "Guest" -Prof "Guest-PSK")) -Ssids @("CORP", "Guest") -Profiles @("Corp WiFi", "Guest")
$a17j2 = Measure-WlanAttempt -Events @((New-Att17 12011 1 "Guest"), (New-Att17 12013 2 "Guest")) -Ssids @("CORP", "Guest") -Profiles @("Corp WiFi", "Guest")
Check "17j an event that names its profile counts by that name only - the PSK profile's connection is another network, not a target's success; an SSID is seen only from an event that names none" (
    @($a17j.seenSsids).Count -eq 0 -and @($a17j.seenProfiles).Count -eq 0 -and -not $a17j.succeeded -and $a17j.other -eq "Guest" -and
    (@($a17j2.seenSsids) -join "|") -eq "Guest" -and @($a17j2.seenProfiles).Count -eq 0) (
    "$($a17j | ConvertTo-Json -Compress) / $($a17j2 | ConvertTo-Json -Compress)")
Check "17d wiring: the three waits are 20 / 25 / 15 s (45 / 45 / 35 while a target login runs) by the clock, from their own start; the old counted loops and retry-on-empty check are gone" (
    $agentText.Contains('$pollStart = Get-Date; $pollEnd = $pollStart.AddSeconds(20); $pollHard = $pollStart.AddSeconds(45)') -and
    $agentText.Contains('$pollEnd = $bounceAt.AddSeconds(25); $pollHard = $bounceAt.AddSeconds(45)') -and
    $agentText.Contains('$pollEnd = $netshAt.AddSeconds(15); $pollHard = $netshAt.AddSeconds(35)') -and
    ([regex]::Matches($agentText, 'while \(\(Get-Date\) -lt \$pollEnd -or \(\$att -and \$att\.open -and \(Get-Date\) -lt \$pollHard\)\)')).Count -eq 3 -and
    -not $agentText.Contains('Test-RecentWlanAuth') -and -not $agentText.Contains('for ($w = 0; $w -lt 20; $w++)') -and -not $agentText.Contains('for ($w = 0; $w -lt 25; $w++)')) ""
Check "17f wiring: the waits read the targets' events by SSID and by profile name (readable EAP-TLS profiles and unreadable ones) - the behaviour itself is section 21's" (
    ([regex]::Matches($agentText, 'Get-WlanAttemptSince -Since \$(firstSince|bounceAt|netshAt) -Ssids \$profSsids -Profiles \$tgtProfs\r?\n')).Count -eq 3 -and
    $agentText.Contains('$firstSince = if ($script:WlanRestartAt -is [datetime]) { $script:WlanRestartAt } else { $script:TriggerFiredAt }') -and
    $agentText.Contains('$script:WlanRestartAt = (Get-Date).AddSeconds(-1)') -and
    $agentText.Contains('$profSsids = @(@($tgt.Ssids) + @($tgt.Unreadable))') -and $agentText.Contains('$tgtProfs  = @(@($tgt.Profiles) + @($tgt.Unreadable))') -and
    $agentText.Contains('if (@($tgt.Profiles).Count -ge 1) {') -and -not $agentText.Contains('-Unknown') -and
    $agentText.Contains('$tgtSsids = @(@($cwT.Ssids) + @($cwT.Unreadable))') -and
    $agentText.Contains('if (-not $assoc -and @($tgt.Profiles).Count -eq 1 -and -not $unreadSeen) {') -and
    -not $agentText.Contains('$tgtNames') -and -not $agentText.Contains('.targets')) ""

# 18. The profile's prompt for a RADIUS server Windows cannot validate (DisableUserPromptForServerValidation), and the
# Capture Plan's network name (v5.45). Both real Intune EAP-TLS profiles on file carry "false" - the $tls
# sample above keeps that shape.
$p18 = ConvertFrom-WlanProfileXml -Xml ([xml]$tls) -Name "LAB-EAPTLS"
$on18 = ConvertFrom-WlanProfileXml -Xml ([xml]($tls -replace '<DisableUserPromptForServerValidation>false<', '<DisableUserPromptForServerValidation>true<')) -Name "LAB-EAPTLS"
$one18 = ConvertFrom-WlanProfileXml -Xml ([xml]($tls -replace '<DisableUserPromptForServerValidation>false<', '<DisableUserPromptForServerValidation> 1 <')) -Name "LAB-EAPTLS"
$none18 = ConvertFrom-WlanProfileXml -Xml ([xml]($tls -replace '<DisableUserPromptForServerValidation>false</DisableUserPromptForServerValidation>', '')) -Name "LAB-EAPTLS"
$hot18 = ConvertFrom-WlanProfileXml -Xml ([xml]$psk) -Name "SampleWPA2PSK"
Check "18a the prompt setting is read: false / true / 1 / absent = null; a profile without 802.1X gets null" (
    $p18.disableUserPromptForServerValidation -eq $false -and $p18.ContainsKey('disableUserPromptForServerValidation') -and
    $on18.disableUserPromptForServerValidation -eq $true -and $one18.disableUserPromptForServerValidation -eq $true -and
    $null -eq $none18.disableUserPromptForServerValidation -and $null -eq $hot18.disableUserPromptForServerValidation) "$($p18.disableUserPromptForServerValidation)|$($on18.disableUserPromptForServerValidation)|$($none18.disableUserPromptForServerValidation)"
# A PEAP profile nests the inner method's ServerValidation: the outer (first) one counts. TEAP names it DisablePrompt.
$nested18 = [xml]'<EapHostConfig><Config><ServerValidation><DisableUserPromptForServerValidation>true</DisableUserPromptForServerValidation></ServerValidation><Inner><ServerValidation><DisableUserPromptForServerValidation>false</DisableUserPromptForServerValidation></ServerValidation></Inner></Config></EapHostConfig>'
$teap18 = [xml]'<EapHostConfig><Config><ServerValidation><DisablePrompt>false</DisablePrompt></ServerValidation></Config></EapHostConfig>'
$odd18 = [xml]'<EapHostConfig><Config><ServerValidation><DisableUserPromptForServerValidation>maybe</DisableUserPromptForServerValidation></ServerValidation></Config></EapHostConfig>'
# An outer ServerValidation WITHOUT the setting must not take the inner method's.
$innerOnly18 = [xml]'<EapHostConfig><Config><ServerValidation><ServerNames>radius.example.org</ServerNames></ServerValidation><Inner><ServerValidation><DisableUserPromptForServerValidation>true</DisableUserPromptForServerValidation></ServerValidation></Inner></Config></EapHostConfig>'
Check "18b the outer method's setting wins over a nested one; an outer one without it gives null, never the inner one's; TEAP's DisablePrompt is read; an unknown value is null" (
    (Get-ServerPromptSetting -Xml $nested18) -eq $true -and (Get-ServerPromptSetting -Xml $teap18) -eq $false -and $null -eq (Get-ServerPromptSetting -Xml $odd18) -and
    $null -eq (Get-ServerPromptSetting -Xml $innerOnly18)) ""
$plan18 = @(, @(@{ ssid = "Fabrikam-WiFi"; ssids = @("Fabrikam-WiFi") }, @{ ssid = "Phone"; ssids = @() }))
# A profile NAME need not be its SSID (Intune's connection name): the recorded SSIDs come first.
$named18 = @(@{ ssid = "Office"; ssids = @("CORP-WIFI") })
Check "18c the Capture Plan names the network only when NLA's name is a profile's SSID: not NLA's placeholder, with NLA's ' 2' stripped, nested list, recorded SSIDs before the profile name" (
    (Get-WifiPlanName -Reported "Identifying..." -Profiles $plan18) -eq "" -and (Get-WifiPlanName -Reported "Fabrikam-WiFi 2" -Profiles $plan18) -eq "Fabrikam-WiFi" -and
    (Get-WifiPlanName -Reported "fabrikam-wifi" -Profiles $plan18) -eq "Fabrikam-WiFi" -and (Get-WifiPlanName -Reported "" -Profiles $plan18) -eq "" -and
    (Get-WifiPlanName -Reported "Phone" -Profiles @(@{ ssid = "Phone" })) -eq "Phone" -and
    (Get-WifiPlanName -Reported "CORP-WIFI" -Profiles $named18) -eq "CORP-WIFI" -and (Get-WifiPlanName -Reported "Office" -Profiles $named18) -eq "") ""
Check "18d wiring: both profile readers record the setting, and the Capture Plan prints only the matched name" (
    ([regex]::Matches($agentText, 'disableUserPromptForServerValidation = \$noPrompt')).Count -eq 2 -and
    $agentText.Contains('$wlName = Get-WifiPlanName -Reported $wlNow -Profiles $script:PreflightData.checks.wirelessProfiles') -and
    -not $agentText.Contains('Write-OK  "On Wi-Fi ''$wlNow''')) ""

# =====================================================================================================
# 19. The trigger's targets (v5.48): the EAP-TLS profiles one by one. The pre-flight list is nested
#     ([[...]]), and the filter before v5.48 let every profile through whenever one was EAP-TLS.
# =====================================================================================================
$prof19 = @(, @(@{ ssid = "CORP"; eapType = 13; oneXEnabled = $true; ssids = @("Corp-Net") },
                @{ ssid = "PhoneHotspot"; eapType = 0; oneXEnabled = $false; ssids = @("PhoneHotspot") },
                @{ ssid = "HomeWiFi"; eapType = 0; oneXEnabled = $false },
                @{ ssid = "LAB-PEAP"; eapType = 25; oneXEnabled = $true; ssids = @("LAB-PEAP") },
                @{ ssid = "CORP-GP"; exportFailed = $true; groupPolicy = $true; status = "UNREADABLE" }))
$t19 = Get-TriggerTargets -Profiles $prof19
$t19flat = Get-TriggerTargets -Profiles $prof19[0]
Check "19a only the EAP-TLS profile is a target - not the hotspot, the home network, the PEAP or the unreadable profile (which is listed apart); nested or flat list" (
    (@($t19.Profiles) -join "|") -eq "CORP" -and (@($t19.Ssids) -join "|") -eq "Corp-Net" -and (@($t19.Unreadable) -join "|") -eq "CORP-GP" -and
    (@($t19flat.Unreadable) -join "|") -eq "CORP-GP" -and
    (@($t19flat.Profiles) -join "|") -eq "CORP" -and (@($t19flat.Ssids) -join "|") -eq "Corp-Net") "$(@($t19.Profiles) -join '|') / $(@($t19.Ssids) -join '|')"
$t19two = Get-TriggerTargets -Profiles @(, @(@{ ssid = "CORP"; eapType = 13 }, @{ ssid = "CORP-2"; eapType = 13; ssids = @() }, @{ ssid = "CORP"; eapType = 13 }))
Check "19b a profile's name stands in when it records no SSID; two EAP-TLS profiles are two targets, a repeated one counts once; nothing in, nothing out" (
    (@($t19two.Profiles) -join "|") -eq "CORP|CORP-2" -and (@($t19two.Ssids) -join "|") -eq "CORP|CORP-2" -and
    @((Get-TriggerTargets -Profiles $null).Profiles).Count -eq 0 -and @((Get-TriggerTargets -Profiles @(, @())).Ssids).Count -eq 0) "$(@($t19two.Profiles) -join '|')"
$old19 = @(@($prof19 | Where-Object { $_ -and $_.eapType -eq 13 -and $_.ssid }) | ForEach-Object { $_.ssid })
Check "19c the filter before v5.48 took every profile of the same list (the bug)" ($old19.Count -eq 5) "$($old19 -join '|')"
Check "19d wiring: both trigger sites take Get-TriggerTargets, the old filter is gone, netsh connect gets the profile name, the -CaptureWireless check strips NLA's ' 2'" (
    ([regex]::Matches($agentText, 'Get-TriggerTargets -Profiles \$script:PreflightData\.checks\.wirelessProfiles')).Count -eq 2 -and
    -not $agentText.Contains('checks.wirelessProfiles | Where-Object { $_ -and $_.eapType -eq 13 -and $_.ssid }') -and
    $agentText.Contains('netsh wlan connect name="$tgtName"') -and -not $agentText.Contains('$profSsids.Count -eq 1') -and
    $agentText.Contains('if ($cwCur -and @($tgtSsids | Where-Object { Compare-SsidName -Reported $cwCur -ProfileSsid $_ }).Count -gt 0)')) ""

# =====================================================================================================
# 20. The watch and Windows' server-certificate prompt (v5.48): a slow success that waited for the prompt
#     is no hit, by the report's rule. The shape of a real login: RasTls 107 0.3 s in,
#     success 16.5 s after it. A failure, a retry or a 107 inside another login at the same time keeps it a hit.
# =====================================================================================================
function PEv($log, $id, $s, $iface = "*") { [pscustomobject]@{ Log = $log; Id = $id; Time = $w0.AddSeconds($s); Iface = $iface } }
$pw = @((PEv WLAN 12011 10 $ifA), (PEv RasTls 107 10.3), (PEv WLAN 12012 26.8 $ifA))
$r = Find-WatchHit -Events $pw -Now $w0.AddSeconds(40) -After $w0
Check "20a a 16.8 s login whose time came after its RasTls 107: no hit, still a login (and the slowest), counted as prompted" (
    $null -eq $r.Hit -and $r.Logins -eq 1 -and $r.Prompted -eq 1 -and [math]::Round($r.Slowest, 1) -eq 16.8) "$($r | ConvertTo-Json -Compress -Depth 3)"
$r1 = Find-WatchHit -Events ($pw + @(PEv RasTls 101 20)) -Now $w0.AddSeconds(40) -After $w0
$r2 = Find-WatchHit -Events ($pw + @(PEv EapHost 2086 20)) -Now $w0.AddSeconds(40) -After $w0
$r3 = Find-WatchHit -Events ($pw + @(PEv WLAN 12014 15 $ifA)) -Now $w0.AddSeconds(40) -After $w0
$r4 = Find-WatchHit -Events ($pw + @(PEv EapHost 2088 15)) -Now $w0.AddSeconds(40) -After $w0
Check "20b a failure in it (RasTls 101, EapHost 2086) or a retry after the 107 (12014 on its adapter, EapHost 2088) keeps it a slow hit" (
    $r1.Hit.Kind -eq "slow" -and $r2.Hit.Kind -eq "slow" -and $r3.Hit.Kind -eq "slow" -and $r4.Hit.Kind -eq "slow" -and
    $r1.Prompted -eq 0 -and $r2.Prompted -eq 0 -and $r3.Prompted -eq 0 -and $r4.Prompted -eq 0) ""
$r5 = Find-WatchHit -Events ($pw + @(PEv WLAN 12014 15 $ifB)) -Now $w0.AddSeconds(40) -After $w0
$r6 = Find-WatchHit -Events ($pw + @((PEv WLAN 12014 10.1 $ifA), (PEv EapHost 2088 10.2))) -Now $w0.AddSeconds(40) -After $w0
Check "20c a restart on another adapter, or the routine restart and EAP start before the 107, is no retry" (
    $null -eq $r5.Hit -and $null -eq $r6.Hit -and $r5.Prompted -eq 1 -and $r6.Prompted -eq 1) ""
$r7 = Find-WatchHit -Events @((PEv WLAN 12011 10 $ifA), (PEv RasTls 107 19), (PEv WLAN 12012 26.8 $ifA)) -Now $w0.AddSeconds(40) -After $w0
Check "20d most of its time BEFORE the 107 (7.8 of 16.8 s after it): a slow hit" ($r7.Hit.Kind -eq "slow" -and $r7.Prompted -eq 0) ""
$r8 = Find-WatchHit -Events ($pw + @((PEv WLAN 12011 9 $ifB), (PEv WLAN 12012 12 $ifB))) -Now $w0.AddSeconds(40) -After $w0
$r9 = Find-WatchHit -Events ($pw + @(PEv WLAN 12011 9 $ifB)) -Now $w0.AddSeconds(40) -After $w0
Check "20e a 107 inside two logins at once (two adapters, or one still running) belongs to neither: a slow hit" (
    $r8.Hit.Kind -eq "slow" -and $r8.Hit.Iface -eq $ifA -and $r8.Prompted -eq 0 -and $r8.Logins -eq 2 -and
    $r9.Hit.Kind -eq "slow" -and $r9.Prompted -eq 0) "$($r8.Hit | ConvertTo-Json -Compress)"
$r10 = Find-WatchHit -Events @((PEv WLAN 12011 10 $ifA), (PEv RasTls 107 10.3), (PEv WLAN 12013 26.8 $ifA)) -Now $w0.AddSeconds(40) -After $w0
$r11 = Find-WatchHit -Events @((PEv WLAN 12011 10 $ifA), (PEv RasTls 107 10.3), (PEv WLAN 12012 12 $ifA)) -Now $w0.AddSeconds(40) -After $w0
Check "20f a FAILED slow login stays a hit, prompt or not; a fast login with a 107 is just a fast login" (
    $r10.Hit.Kind -eq "slow" -and -not $r10.Hit.Ok -and $r10.Prompted -eq 0 -and $null -eq $r11.Hit -and $r11.Prompted -eq 0 -and $r11.Logins -eq 1) ""
$r12 = Find-WatchHit -Events ($pw + @((PEv WLAN 12011 100 $ifA), (PEv WLAN 12012 121.7 $ifA))) -Now $w0.AddSeconds(130) -After $w0
Check "20g after a prompt wait a real stall is still caught: the stall is the hit" (
    $r12.Hit.Kind -eq "slow" -and $r12.Hit.Start -eq $w0.AddSeconds(100) -and $r12.Prompted -eq 1 -and $r12.Logins -eq 2) "$($r12.Hit | ConvertTo-Json -Compress)"
# Another adapter's login that was cut off (a new association), replaced (a new start) or
# timed over 60 s may own the 107 too - A's slow login stays a hit.
$r13 = Find-WatchHit -Events ($pw + @((PEv WLAN 12011 9 $ifB), (PEv WLAN 8003 11 $ifB))) -Now $w0.AddSeconds(40) -After $w0
$r14 = Find-WatchHit -Events ($pw + @((PEv WLAN 12011 9 $ifB), (PEv WLAN 12011 11 $ifB), (PEv WLAN 12012 12 $ifB))) -Now $w0.AddSeconds(40) -After $w0
$r15 = Find-WatchHit -Events ($pw + @((PEv WLAN 12011 5 $ifB), (PEv WLAN 12012 70 $ifB))) -Now $w0.AddSeconds(80) -After $w0
$r16 = Find-WatchHit -Events ($pw + @((PEv WLAN 12011 2 $ifB), (PEv WLAN 8003 5 $ifB))) -Now $w0.AddSeconds(40) -After $w0
Check "20i another adapter's login that was cut off, replaced or over 60 s, at the 107's moment, keeps A's slow login a hit; one that ended before the 107 does not" (
    $r13.Hit.Kind -eq "slow" -and $r13.Prompted -eq 0 -and $r14.Hit.Kind -eq "slow" -and $r14.Prompted -eq 0 -and
    $r15.Hit.Kind -eq "slow" -and $r15.Prompted -eq 0 -and $r15.Logins -eq 1 -and $null -eq $r16.Hit -and $r16.Prompted -eq 1) "$($r13.Prompted) $($r14.Prompted) $($r15.Prompted) $($r16.Prompted)"
# A login whose start came before the watch's first read - only its result was read - may
# own the 107 as much as one that was read whole.
$r17 = Find-WatchHit -Events @((PEv WLAN 12011 0.5 $ifA), (PEv RasTls 107 1), (PEv WLAN 12012 12 $ifA), (PEv WLAN 12012 15 $ifB)) -Now $w0.AddSeconds(40) -After $w0
Check "20j another adapter's login seen only by its result (its start was before the first read) keeps A's slow login a hit" (
    $r17.Hit.Kind -eq "slow" -and $r17.Hit.Iface -eq $ifA -and $r17.Prompted -eq 0 -and $r17.Logins -eq 1) "$($r17 | ConvertTo-Json -Compress -Depth 3)"
# ...but such a result reaches back at most 60 s, and not before its adapter's previous event:
# a wired re-authentication starts with 15504, which the watch does not read, so each of its results has no start - an
# unbounded start made every one of them overlap every earlier 107).
$pw2 = @((PEv WLAN 12011 10 $ifA), (PEv RasTls 107 10.3), (PEv WLAN 12012 26.8 $ifA))
$r18 = Find-WatchHit -Events ($pw2 + @(PEv Wired 15505 900 "{cccccccc-1111-2222-3333-444444444444}")) -Now $w0.AddSeconds(910) -After $w0
$r19 = Find-WatchHit -Events ($pw2 + @(PEv WLAN 12012 600 $ifA)) -Now $w0.AddSeconds(610) -After $w0
$r20 = Find-WatchHit -Events ($pw2 + @((PEv WLAN 12011 40 $ifB), (PEv WLAN 8003 50 $ifB), (PEv WLAN 12012 55 $ifB))) -Now $w0.AddSeconds(60) -After $w0
Check "20m a result with no start reaches back at most 60 s and not before its adapter's previous event: a wired re-authentication's 15505 15 min later, a Wi-Fi result 10 min later, one right after a disconnect - the prompt wait stays one" (
    $null -eq $r18.Hit -and $r18.Prompted -eq 1 -and $null -eq $r19.Hit -and $r19.Prompted -eq 1 -and $null -eq $r20.Hit -and $r20.Prompted -eq 1) (
    "$($r18.Prompted) $($r19.Prompted) $($r20.Prompted)")
$r21 = Find-WatchHit -Events $pw2 -Now $w0.AddSeconds(40) -After $w0 -NoPromptRule
Check "20n without RasTls or EapHost (disabled or absent) the watch drops the prompt rule: the same prompt wait is a slow hit, as before v5.48" (
    $r21.Hit.Kind -eq "slow" -and $r21.Prompted -eq 0) "$($r21.Hit | ConvertTo-Json -Compress)"
# v5.50: -LostSpans {Log, From, Until} - the spans whose events of a log the watch does not have (Until $null = still missing;
# spans have an end since v5.50). A prompt wait that does not overlap a RasTls / EapHost span stays one;
# one that does is a hit, marked PromptUnknown; after the span ended the rule applies again.
function New-LostSpan([string]$Log, [double]$From, $Until) { [pscustomobject]@{ Log = $Log; From = $w0.AddSeconds($From); Until = $(if ($null -ne $Until) { $w0.AddSeconds([double]$Until) } else { $null }) } }
$r22 = Find-WatchHit -Events $pw2 -Now $w0.AddSeconds(40) -After $w0 -LostSpans @(New-LostSpan RasTls 30 $null)
$r23 = Find-WatchHit -Events $pw2 -Now $w0.AddSeconds(40) -After $w0 -LostSpans @(New-LostSpan EapHost 26 $null)
$r24 = Find-WatchHit -Events $pw2 -Now $w0.AddSeconds(40) -After $w0 -LostSpans @()
$r24b = Find-WatchHit -Events $pw2 -Now $w0.AddSeconds(40) -After $w0 -LostSpans @(New-LostSpan RasTls 2 9)
Check "20o -LostSpans: a prompt wait after a span stays one; one a span overlaps is a hit marked PromptUnknown; no spans = the rule as usual; a span that ended before it changes nothing" (
    $null -eq $r22.Hit -and $r22.Prompted -eq 1 -and $r23.Hit.Kind -eq "slow" -and $r23.Hit.PromptUnknown -eq $true -and $r23.Prompted -eq 0 -and
    $null -eq $r24.Hit -and $r24.Prompted -eq 1 -and $null -eq $r24b.Hit -and $r24b.Prompted -eq 1) (
    "$($r22.Prompted) $($r23.Prompted) $($r23.Hit | ConvertTo-Json -Compress) $($r24.Prompted) $($r24b.Prompted)")
# Events of the login's own log that the watch does not have may hold its result or a new start:
# an open login overlapping a Wi-Fi log span is no hung login - before, a login whose 12012 fell into the span
# stopped the watch as "still running"; failed connections overlapping one are no outage; a pair across one is not timed.
$o20 = @(PEv WLAN 12011 10 $ifA)
$r25 = Find-WatchHit -Events $o20 -Now $w0.AddSeconds(200) -After $w0
$r26 = Find-WatchHit -Events $o20 -Now $w0.AddSeconds(200) -After $w0 -LostSpans @(New-LostSpan WLAN 12 150)
$f20 = @((PEv WLAN 8002 10 $ifA), (PEv WLAN 8002 20 $ifA))
$r27 = Find-WatchHit -Events $f20 -Now $w0.AddSeconds(200) -After $w0
$r28 = Find-WatchHit -Events $f20 -Now $w0.AddSeconds(200) -After $w0 -LostSpans @(New-LostSpan WLAN 22 $null)
$q20 = @((PEv WLAN 12011 10 $ifA), (PEv WLAN 12012 40 $ifA))
$r29 = Find-WatchHit -Events $q20 -Now $w0.AddSeconds(50) -After $w0 -LostSpans @(New-LostSpan WLAN 12 38)
$r30 = Find-WatchHit -Events $q20 -Now $w0.AddSeconds(50) -After $w0 -LostSpans @(New-LostSpan Wired 12 38)
$r30b = Find-WatchHit -Events ($q20 + @(PEv RasTls 107 11)) -Now $w0.AddSeconds(50) -After $w0 -LostSpans @(New-LostSpan Wired 12 38)
Check "20p a lost Wi-Fi log span hides a hung login, an outage's end and a pair's real result: no hit from them, the pair not timed; another log's span leaves them alone" (
    $r25.Hit.Kind -eq "hung" -and $null -eq $r26.Hit -and $r27.Hit.Kind -eq "no-connect" -and $r27.Failing -and $null -eq $r28.Hit -and $null -eq $r28.Failing -and
    $null -eq $r29.Hit -and $r29.Logins -eq 0 -and $r30.Hit.Kind -eq "slow" -and $r30.Logins -eq 1) (
    "$($r26.Hit | ConvertTo-Json -Compress) / $($r28.Hit | ConvertTo-Json -Compress) / $($r29 | ConvertTo-Json -Compress) / $($r30.Hit | ConvertTo-Json -Compress)")
# A hung login or an outage is judged on the stretch whose events are known - before a span of
# missing events begins. One proven before the span is still caught; one that could have ended inside it is not.
$f20b = @(foreach ($t in 1..8) { PEv WLAN 8002 ($t * 10) $ifA })
$r31 = Find-WatchHit -Events $f20b -Now $w0.AddSeconds(300) -After $w0 -LostSpans @(New-LostSpan WLAN 82 $null)
$r32 = Find-WatchHit -Events @(PEv WLAN 12011 10 $ifA) -Now $w0.AddSeconds(300) -After $w0 -LostSpans @(New-LostSpan WLAN 75 200)
$r33 = Find-WatchHit -Events ($f20b + @(PEv WLAN 8001 250 $ifA)) -Now $w0.AddSeconds(300) -After $w0 -LostSpans @(New-LostSpan WLAN 82 200)
Check "20r proven before a span: 8 failures over 70 s, then the Wi-Fi log lost - an outage (its end unknown); a login open 65 s before the span - hung; a connection read after the span does not make it 'ended'" (
    $r31.Hit.Kind -eq "no-connect" -and $r31.Hit.Seconds -eq 72 -and -not $r31.Hit.Ok -and $null -eq $r31.Hit.End -and $null -eq $r31.Failing -and
    $r32.Hit.Kind -eq "hung" -and $r32.Hit.Seconds -eq 65 -and $r33.Hit.Kind -eq "no-connect" -and -not $r33.Hit.Ok -and $null -eq $r33.Hit.End) (
    "$($r31.Hit | ConvertTo-Json -Compress) / $($r32.Hit | ConvertTo-Json -Compress) / $($r33.Hit | ConvertTo-Json -Compress)")
# The outage cut inside the loop - failures read after a span end the earlier outage at the span
# (judged there: 8 failures over 72 s - a hit with no end) and start a new one.
$r34 = Find-WatchHit -Events ($f20b + @((PEv WLAN 8002 210 $ifA), (PEv WLAN 8002 220 $ifA))) -Now $w0.AddSeconds(240) -After $w0 -LostSpans @(New-LostSpan WLAN 82 200)
Check "20s failures after a span: the outage before it is judged up to the span (a hit, no end), and a new one starts after it" (
    $r34.Hit.Kind -eq "no-connect" -and ([datetime]$r34.Hit.Start) -eq $w0.AddSeconds(10) -and $r34.Hit.Seconds -eq 72 -and $null -eq $r34.Hit.End -and $r34.Failing -and ([datetime]$r34.Failing.Since) -eq $w0.AddSeconds(210)) (
    "$($r34.Hit | ConvertTo-Json -Compress) / $($r34.Failing | ConvertTo-Json -Compress)")
Check "20q PromptUnknown only when a prompt wait cannot be ruled out: RasTls read and no 107 = a slow login; a 107 with another log's events missing = unknown" (
    $r30.Hit.PromptUnknown -eq $false -and $r30b.Hit.Kind -eq "slow" -and $r30b.Hit.PromptUnknown -eq $true -and $r30b.Prompted -eq 0) (
    "$($r30.Hit | ConvertTo-Json -Compress) / $($r30b.Hit | ConvertTo-Json -Compress)")
# Get-WatchEvents on a stand-in for Get-WinEvent: each log's events with their labels, and the logs it could not read.
$script:gwe20 = @{}; $script:gwe20Off = @(); $script:gwe20ListErr = @()
function Get-WinEvent { [CmdletBinding()] param([hashtable]$FilterHashtable, [int]$MaxEvents, [string]$ListLog)
    if ($ListLog) {
        if ($script:gwe20ListErr -contains $ListLog) { throw "stand-in: ListLog failed for a moment" }
        if ($script:gwe20[$ListLog] -eq "NoMatchingLogsFound") { $PSCmdlet.ThrowTerminatingError((New-Object System.Management.Automation.ErrorRecord ((New-Object System.Exception "stand-in: no log"), "NoMatchingLogsFound", ([System.Management.Automation.ErrorCategory]::ObjectNotFound), $null))) }
        return [pscustomobject]@{ LogName = $ListLog; IsEnabled = ($script:gwe20Off -notcontains $ListLog) }
    }
    $a = $script:gwe20["$($FilterHashtable.LogName)"]
    if ($a -is [string]) { $PSCmdlet.ThrowTerminatingError((New-Object System.Management.Automation.ErrorRecord ((New-Object System.Exception "stand-in: $a"), $a, ([System.Management.Automation.ErrorCategory]::NotSpecified), $null))) }
    return $a }
$script:gwe20["Microsoft-Windows-WLAN-AutoConfig/Operational"] = @([pscustomobject]@{ Id = 12011; RecordId = 11; TimeCreated = $w0.AddSeconds(1)
    Message = "Wireless 802.1x authentication started.`r`n`r`nNetwork Adapter: Wi-Fi`r`nInterface GUID: {AABBCCDD-1111-2222-3333-444455556666}" })
$script:gwe20["Microsoft-Windows-Wired-AutoConfig/Operational"] = "NoMatchingEventsFound"
$script:gwe20["Microsoft-Windows-EapMethods-RasTls/Operational"] = @([pscustomobject]@{ Id = 107; RecordId = 12; TimeCreated = $w0.AddSeconds(2)
    Message = "Server Certificate Thumbprint: 530EEF. Session {99999999-8888-7777-6666-555555555555}" })
$script:gwe20["Microsoft-Windows-EapHost/Operational"] = "SomeTransientError"
$gw = Get-WatchEvents -Since $w0
$script:gwe20["Microsoft-Windows-EapHost/Operational"] = "NoMatchingLogsFound"
$gw2 = Get-WatchEvents -Since $w0
$script:gwe20["Microsoft-Windows-EapHost/Operational"] = @()
$script:gwe20Off = @("Microsoft-Windows-EapMethods-RasTls/Operational")
$gw3 = Get-WatchEvents -Since $w0
$script:gwe20Off = @(); $script:gwe20ListErr = @("Microsoft-Windows-EapMethods-RasTls/Operational")
$gw4 = Get-WatchEvents -Since $w0
Remove-Item Function:\Get-WinEvent
Check "20k Get-WatchEvents: the adapter GUID only from WLAN/Wired messages (lower case), '*' for RasTls; 'no events' and a missing log are no failure; a log that throws twice is named in Failed" (
    @($gw.Events).Count -eq 2 -and @($gw.Events | Where-Object { $_.Log -eq "WLAN" })[0].Iface -eq "{aabbccdd-1111-2222-3333-444455556666}" -and
    @($gw.Events | Where-Object { $_.Log -eq "RasTls" })[0].Iface -eq "*" -and (@($gw.Failed) -join "|") -eq "EapHost" -and
    @($gw2.Failed).Count -eq 0 -and @($gw2.Events).Count -eq 2 -and
    @($gw.Missing).Count -eq 0 -and (@($gw2.Missing) -join "|") -eq "EapHost" -and (@($gw3.Missing) -join "|") -eq "RasTls" -and
    @($gw4.Missing).Count -eq 0 -and @($gw4.Failed).Count -eq 0) (
    "events $(@($gw.Events).Count), failed $(@($gw.Failed) -join ',') / $(@($gw2.Failed) -join ','), missing $(@($gw2.Missing) -join ',') / $(@($gw3.Missing) -join ',')")
# (20l, the watch loop's hold and release, is run by its behaviour since v5.50: section 22.)
Check "20h wiring: Get-WatchEvents reads RasTls 101/107, EapHost 2086/2088 and WLAN 12014, a log Windows does not have is no error, and the status line, the closing line and the report's record carry the count" (
    $agentText.Contains('@{ Short = "RasTls";  LogName = "Microsoft-Windows-EapMethods-RasTls/Operational";  Id = @(101, 107) }') -and
    $agentText.Contains('@{ Short = "EapHost"; LogName = "Microsoft-Windows-EapHost/Operational";            Id = @(2086, 2088) }') -and
    $agentText.Contains('Id = @(12011, 12012, 12013, 12014, 8000,') -and $agentText.Contains('$fq -like "NoMatchingLogsFound*"') -and
    $agentText.Contains('if ($nPrompted) { $slowTxt += ') -and $agentText.Contains('prompted = [int]$nPrompted')) ""

# =====================================================================================================
# 21. The trigger itself (v5.48): tests/Test-AgentTrigger.ps1 runs the agent's real Wi-Fi trigger block on stand-ins
#     for the clock, WLAN AutoConfig's log, NLA, the adapter cmdlets and netsh - in this edition, in its own process
#     (its stand-ins replace Get-Date and Start-Sleep).
# =====================================================================================================
$trigScript = Join-Path $PSScriptRoot "Test-AgentTrigger.ps1"
$trigExe = (Get-Process -Id $PID).Path
$trigOut = @(& $trigExe -NoProfile -ExecutionPolicy Bypass -File $trigScript -AgentPath $agentFileUnderTest 2>&1 | ForEach-Object { "$_" -replace '\[[0-9;]*m', '' })
$trigCode = $LASTEXITCODE
Check "21 the trigger's own behaviour, scenario by scenario (Test-AgentTrigger.ps1, this edition)" (
    $trigCode -eq 0 -and @($trigOut | Where-Object { $_ -like "ALL AGENT TRIGGER TESTS PASS*" }).Count -eq 1) (
    "exit $trigCode; " + (@($trigOut | Where-Object { $_ -like "FAIL*" -or $_ -like "*ERROR*" -or $_ -like "*Exception*" } | Select-Object -First 4) -join " | ") + " || last: " + (@($trigOut | Select-Object -Last 2) -join " | "))

# =====================================================================================================
# 22. The watch loop itself (v5.50): tests/Test-AgentWatch.ps1 runs the agent's real watch block - with the real
#     Find-WatchHit - on stand-ins for the clock and Get-WatchEvents, in this edition, in its own process.
# =====================================================================================================
$watchScript = Join-Path $PSScriptRoot "Test-AgentWatch.ps1"
$watchOut = @(& $trigExe -NoProfile -ExecutionPolicy Bypass -File $watchScript -AgentPath $agentFileUnderTest 2>&1 | ForEach-Object { "$_" -replace '\[[0-9;]*m', '' })
$watchCode = $LASTEXITCODE
Check "22 the watch loop's own behaviour, scenario by scenario (Test-AgentWatch.ps1, this edition)" (
    $watchCode -eq 0 -and @($watchOut | Where-Object { $_ -like "ALL AGENT WATCH TESTS PASS*" }).Count -eq 1) (
    "exit $watchCode; " + (@($watchOut | Where-Object { $_ -like "FAIL*" -or $_ -like "*ERROR*" -or $_ -like "*Exception*" } | Select-Object -First 4) -join " | ") + " || last: " + (@($watchOut | Select-Object -Last 2) -join " | "))

Write-Host ""
if ($script:fail -eq 0) { Write-Host "ALL AGENT LOGIC TESTS PASS ($($script:pass) checks, PowerShell $($PSVersionTable.PSVersion))" -ForegroundColor Green; exit 0 }
Write-Host "$($script:fail) AGENT LOGIC TEST(S) FAILED" -ForegroundColor Red
exit 1
