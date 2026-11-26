# PSScriptAnalyzer settings for the agent (IdentityInspector.ps1). tests/Test-GalleryReady.ps1 runs the analyzer
# with these settings and fails on ANY finding, so a new kind of problem cannot slip in. The PowerShell Gallery runs
# the analyzer with its own defaults on every upload and reports errors to the owner; these exclusions only cover
# rules the agent breaks on purpose, each with its reason.
@{
    ExcludeRules = @(
        # A console tool run by an operator: Write-Host is its output, by design.
        'PSAvoidUsingWriteHost',
        # Best-effort probes and clean-ups that must never stop a capture. Not yet reviewed one by one:
        # any that could hide a real failure should report it - an open follow-up.
        'PSAvoidUsingEmptyCatchBlock',
        # Internal helper names; tests/Test-AgentLogic.ps1 loads the helpers by these names.
        'PSUseSingularNouns',
        # Internal helpers of one script; the operator confirms the run as a whole.
        'PSUseShouldProcessForStateChangingFunctions'
    )
}
