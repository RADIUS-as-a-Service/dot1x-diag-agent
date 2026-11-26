<#
.SYNOPSIS
    Checks that the agent meets the PowerShell Gallery's requirements for a script, in this PowerShell edition.

.DESCRIPTION
    In both editions: the agent parses, PowerShell finds its help (synopsis, description and a description for every
    parameter), the agent checks for administrator rights itself (no #Requires -RunAsAdministrator, so -Prepare and
    -Send run without them), the version in the Gallery header equals $script:Version, and PowerShellGet's
    Test-ScriptFileInfo accepts the header.
    In PowerShell 7 also: PSResourceGet's Test-PSScriptFileInfo accepts it, and PSScriptAnalyzer with the
    repository's PSScriptAnalyzerSettings.psd1 reports nothing.
    Prints "ALL GALLERY CHECKS PASS" when every check passes. Run it under both editions:
        pwsh -NoProfile -File tests/Test-GalleryReady.ps1
        powershell -NoProfile -ExecutionPolicy Bypass -File tests/Test-GalleryReady.ps1

.PARAMETER AgentPath
    The agent to check. Default: IdentityInspector.ps1 in the repository root.

.PARAMETER AnalyzerVersion
    Use exactly this PSScriptAnalyzer version (CI pins one). Default: the newest one installed.
#>
param([string] $AgentPath = "", [string] $AnalyzerVersion = "")

$ErrorActionPreference = "Stop"
$repo = Split-Path $PSScriptRoot -Parent
if (-not $AgentPath) { $AgentPath = Join-Path $repo "IdentityInspector.ps1" }
$edition = if ($PSVersionTable.PSEdition -eq "Core") { "PowerShell $($PSVersionTable.PSVersion)" } else { "Windows PowerShell $($PSVersionTable.PSVersion)" }
Write-Host "Gallery checks for $AgentPath under $edition"

$script:failed = 0
function Check([string]$Name, [bool]$Ok, [string]$Detail = "") {
    if ($Ok) { Write-Host "  PASS  $Name" -ForegroundColor Green }
    else { $script:failed++; Write-Host "  FAIL  $Name" -ForegroundColor Red; if ($Detail) { Write-Host "        $Detail" } }
}

# The file name is the package name on the Gallery, and it cannot change once published.
Check "the agent is named IdentityInspector.ps1" ((Split-Path $AgentPath -Leaf) -ceq "IdentityInspector.ps1") (Split-Path $AgentPath -Leaf)

$tokens = $null; $errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($AgentPath, [ref]$tokens, [ref]$errors)
Check "the agent parses" (@($errors).Count -eq 0) ((@($errors) | Select-Object -First 3 | ForEach-Object { "line $($_.Extent.StartLineNumber): $($_.Message)" }) -join "; ")

# Help: PowerShell only finds the help block where it expects one (a #Requires directly above it once hid it).
$help = $ast.GetHelpContent()
Check "PowerShell finds the help" ($null -ne $help)
if ($help) {
    Check "the help has a synopsis and a description (the Gallery page shows the description)" (
        "$($help.Synopsis)".Trim() -ne "" -and "$($help.Description)".Trim() -ne "")
    $declared = @($ast.ParamBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath })
    $missing = @($declared | Where-Object { $n = $_; -not ($help.Parameters.Keys | Where-Object { $_ -ieq $n -and "$($help.Parameters[$_])".Trim() -ne "" }) })
    Check "every parameter has a description ($($declared.Count))" ($missing.Count -eq 0) ("undocumented: " + ($missing -join ", "))
    $extra = @($help.Parameters.Keys | Where-Object { $k = $_; -not ($declared | Where-Object { $_ -ieq $k }) })
    Check "the help describes no parameter the script does not have" ($extra.Count -eq 0) ("unknown: " + ($extra -join ", "))
}
$text = [System.IO.File]::ReadAllText($AgentPath)
# v5.22: -Prepare, -Send and -UploadCapture need no administrator rights, so the script no longer demands them up
# front; it checks them itself before it captures (tests/Test-AgentLogic.ps1, 12m3 and 12n).
Check "no #Requires -RunAsAdministrator: the agent checks for administrator rights itself, before it captures" (
    -not ($ast.ScriptRequirements -and $ast.ScriptRequirements.IsElevationRequired) -and
    $text.Contains('if ($script:RunMode -eq "capture" -and -not (Test-IsAdministrator))'))

# One version: the Gallery header's .VERSION must equal the runtime $script:Version.
$hdr = [regex]::Match($text, '(?m)^\.VERSION ([0-9.]+)\s*$').Groups[1].Value
$rt  = [regex]::Match($text, '(?m)^\$script:Version = "([0-9.]+)"').Groups[1].Value
Check "the Gallery header's version equals the runtime version (v$hdr / v$rt)" ($hdr -ne "" -and $hdr -eq $rt)
Check "the version has three parts, as the Gallery asks" ($hdr -match '^\d+\.\d+\.\d+$') $hdr

# PowerShellGet - the cmdlet Publish-Script uses to read the header.
if (Get-Command Test-ScriptFileInfo -ErrorAction SilentlyContinue) {
    $info = $null; $why = ""
    try { $info = Test-ScriptFileInfo -Path $AgentPath -ErrorAction Stop } catch { $why = $_.Exception.Message }
    Check "Test-ScriptFileInfo accepts the header (PowerShellGet $((Get-Command Test-ScriptFileInfo).Version))" ($null -ne $info) $why
    if ($info) {
        Check "the header names glueckkanja, version v$($info.Version)" ("$($info.Author)" -eq "glueckkanja" -and "$($info.Version)" -eq $hdr) "$($info.Author) / $($info.Version)"
    }
} else {
    Check "Test-ScriptFileInfo is available (PowerShellGet)" $false "PowerShellGet is missing in this edition"
}

if ($PSVersionTable.PSEdition -eq "Core") {
    # PSResourceGet - the newer client the Gallery documents for PowerShell 7.
    if (Get-Command Test-PSScriptFileInfo -ErrorAction SilentlyContinue) {
        $ok = $false; $why = ""
        try { $ok = [bool](Test-PSScriptFileInfo -Path $AgentPath -ErrorAction Stop) } catch { $why = $_.Exception.Message }
        Check "Test-PSScriptFileInfo accepts the header (PSResourceGet)" $ok $why
    } else {
        Check "Test-PSScriptFileInfo is available (PSResourceGet)" $false "Microsoft.PowerShell.PSResourceGet is missing"
    }

    # PSScriptAnalyzer - the Gallery scans every upload with it.
    $pssa = Get-Module -ListAvailable PSScriptAnalyzer | Sort-Object Version -Descending
    if ($AnalyzerVersion) { $pssa = $pssa | Where-Object { "$($_.Version)" -eq $AnalyzerVersion } }
    $pssa = $pssa | Select-Object -First 1
    if ($pssa) {
        Import-Module $pssa.Path -Force
        $settings = Join-Path $repo "PSScriptAnalyzerSettings.psd1"
        $found = @(Invoke-ScriptAnalyzer -Path $AgentPath -Settings $settings)
        $summary = ($found | Group-Object RuleName | ForEach-Object { "$($_.Name) x$($_.Count) (line $($_.Group[0].Line))" }) -join "; "
        Check "PSScriptAnalyzer $($pssa.Version) with the repository's settings reports nothing" ($found.Count -eq 0) $summary
        $errorsOnly = @(Invoke-ScriptAnalyzer -Path $AgentPath -Severity Error, ParseError)
        Check "PSScriptAnalyzer's default rules find no errors (what the Gallery reports to the owner)" ($errorsOnly.Count -eq 0) (($errorsOnly | ForEach-Object { "$($_.RuleName) line $($_.Line)" }) -join "; ")
    } else {
        $want = if ($AnalyzerVersion) { " $AnalyzerVersion" } else { "" }
        Check "PSScriptAnalyzer$want is installed" $false "Install-PSResource -Name PSScriptAnalyzer -TrustRepository"
    }
}

Write-Host ""
if ($script:failed -eq 0) { Write-Host "ALL GALLERY CHECKS PASS" -ForegroundColor Green; exit 0 }
Write-Host "$($script:failed) GALLERY CHECK(S) FAILED" -ForegroundColor Red
exit 1
