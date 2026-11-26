<#
.SYNOPSIS
    Decodes a pktmon .etl file with the AGENT's own structured decoder and writes the JSON.

.DESCRIPTION
    The decoder's C# source and provider GUID are taken from IdentityInspector.ps1 itself (AST), so this always runs
    exactly what the agent runs. Needs no admin rights. Used by the tests (the real pktmon sample) and handy for
    looking at a capture a customer sent:

        pwsh -NoProfile -File tests/Decode-Etl.ps1 -Etl C:\temp\8021x.etl -Out C:\temp\8021x.json
        pwsh -NoProfile -File tests/Decode-Etl.ps1 -Etl sample.etl -Out sample.json -KeepAllPackets

    -KeepAllPackets keeps packets that carry no EAPOL too (the agent keeps EAPOL only) - for a capture made on a
    machine without 802.1X, such as a ping capture.
#>
param(
    [Parameter(Mandatory = $true)] [string] $Etl,
    [Parameter(Mandatory = $true)] [string] $Out,
    [switch] $KeepAllPackets,
    [string] $AgentPath = ""
)
$ErrorActionPreference = "Stop"
if (-not $AgentPath) { $AgentPath = Join-Path (Split-Path $PSScriptRoot -Parent) "IdentityInspector.ps1" }
$tokens = $null; $perr = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($AgentPath, [ref]$tokens, [ref]$perr)
$assign = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] }, $true))
$src  = @($assign | Where-Object { $_.Left.Extent.Text -eq '$script:EtlDecoderSource' })[0].Right.Expression.Value
$guid = @($assign | Where-Object { $_.Left.Extent.Text -eq '$script:PktmonProviderGuid' })[0].Right.Expression.Value
if (-not ("IIEtlDecoderV1" -as [type])) { Add-Type -TypeDefinition $src -Language CSharp }
$json = [IIEtlDecoderV1]::Decode((Resolve-Path $Etl).Path, $guid, 0, "Decode-Etl", [bool]$KeepAllPackets)
[System.IO.File]::WriteAllText($Out, $json, (New-Object System.Text.UTF8Encoding $false))
Write-Host ("Decoded {0}: {1} packet record(s), {2} other pktmon record(s), {3} decode error(s) -> {4}" -f $Etl,
    [IIEtlDecoderV1]::LastPackets, [IIEtlDecoderV1]::LastOtherRecords, [IIEtlDecoderV1]::LastErrors, $Out)
