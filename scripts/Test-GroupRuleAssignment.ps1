<#
.SYNOPSIS
    Safely tests what a real Okta group rule's CONDITION would produce, by cloning
    that condition onto a brand-new, throwaway 'TEST'-prefixed group + group rule,
    activating it, and comparing the resulting membership against the real group(s)
    the source rule actually targets.

.DESCRIPTION
    Okta group rules are hard to test in place: editing a live rule's condition (or
    the group it targets) affects real access immediately. This script lets you
    validate a rule's condition logic without ever touching the live rule or any
    live group's membership:

      1. Reads the SOURCE rule (by -SourceRuleId or -SourceRuleName). Read-only.
      2. Creates a new Okta group named -TestGroupName (MUST start with 'TEST').
      3. Creates a new group rule that copies the source rule's CONDITION
         (Conditions.Expression, and Conditions.People if present) verbatim, but
         whose ACTION is hard-coded to assign users into ONLY the new test group -
         never into any real/live group. The rule's name also MUST start with 'TEST'.
      4. Activates the test rule (Okta evaluates it near-real-time) and polls the
         test group's membership until it stabilizes or -MaxWaitSeconds elapses.
      5. For EVERY real target group the source rule actually assigns into
         (Actions.AssignUserToGroups.GroupIds - there can be more than one), takes a
         snapshot of that group's current membership and checks it is a SUBSET of the
         test group's membership. The test PASSES for that target when every one of
         its current members also landed in the test group. The real group is allowed
         to have additional members sourced by other rules - that is expected and not
         a failure. Extra members in the test group beyond the real group are also not
         a failure (the point is "does the condition capture everyone it should").
      6. Records every created resource in a JSON manifest so it (and only it) can be
         torn down later with -Cleanup, and writes CSV/console reports of the result.

    SAFETY (read this before running):
      - The source rule is NEVER modified: only Get-OktaGroupRule / Invoke-OktaListGroupRules
        (read-only calls) are used against it, and its own target groups are only ever
        LISTED (Invoke-OktaListGroupUsers) for the membership snapshot, never assigned to.
      - -TestGroupName (and -TestRuleName, generated or supplied) MUST start with the
        literal 'TEST' (case-sensitive, ordinal) or the script throws before making any
        Okta API call that could change anything. This is checked (a) on the requested
        name before creation, (b) again on Okta's own response right after creation, and
        (c) a third time on the exact payload sent to New-OktaGroupRule, which asserts the
        action's GroupIds array is the single-element array containing ONLY the new test
        group's id - it can never contain a real/live group id.
      - The same 'TEST' prefix re-check runs again in -Cleanup, immediately before every
        deactivate/delete call, re-reading the LIVE resource's name from Okta - regardless
        of whether the resource was selected via -ManifestPath or by name. A resource whose
        live name does not start with 'TEST' is skipped (with a warning), never touched.
      - Every write (New-OktaGroup, New-OktaGroupRule, Invoke-OktaActivateGroupRule, and in
        -Cleanup: Invoke-OktaDeactivateGroupRule / Invoke-OktaDeleteGroupRule /
        Invoke-OktaDeleteGroup) is also gated by SupportsShouldProcess, so -WhatIf previews
        the whole run with no changes made, and -Confirm prompts per call.

    Modularity: the actual work happens in two internal functions,
    Invoke-GroupRuleAssignmentTest (run one source-rule -> test-group job) and
    Remove-TestGroupRuleResources (tear down one job's resources). The -InputCsv batch
    mode simply calls Invoke-GroupRuleAssignmentTest once per row and merges the results,
    so testing many rules (now, or in a later consolidated run) is a CSV away - no new
    script needed. A future "test every active rule" driver can dot-source this file and
    call Invoke-GroupRuleAssignmentTest directly in its own loop.

.PARAMETER SourceRuleId
    Id (00r...) of the live group rule whose condition should be tested. Single-job mode.

.PARAMETER SourceRuleName
    Exact name of the live group rule to test, instead of -SourceRuleId. Must resolve to
    exactly one rule (a name matching zero or more than one rule is an error, not a guess).

.PARAMETER TestGroupName
    Name for the new throwaway group. MUST start with 'TEST' (case-sensitive) - this is
    the safety boundary the whole script is built around. Required in single-job mode.

.PARAMETER TestRuleName
    Name for the new throwaway group rule. MUST start with 'TEST'. Defaults to
    "TEST rule <timestamp> <last 6 chars of the source rule id>" when omitted.

.PARAMETER InputCsv
    Batch mode: a CSV with columns SourceRuleId (or SourceRuleName), TestGroupName, and
    optionally TestRuleName - one row per job. Each row is run through the same
    Invoke-GroupRuleAssignmentTest function as single-job mode; one bad row is recorded as
    FAILED and does not stop the rest of the batch.

.PARAMETER Cleanup
    Switch mode: tear down previously created TEST resources instead of running a test.
    Combine with -ManifestPath (preferred - precise, from a prior run) or
    -CleanupTestGroupName (ad hoc, resolved live and still 'TEST'-prefix-guarded).

.PARAMETER ManifestPath
    -Cleanup only: path to a _test_resources_manifest.json written by a prior run. Every
    entry's group and rule are re-validated live (name still starts with 'TEST') before
    being deactivated/deleted.

.PARAMETER CleanupTestGroupName
    -Cleanup only: ad hoc cleanup by exact group name (must start with 'TEST') when no
    manifest is available. Any group rule whose action assigns into this group is located,
    re-validated as 'TEST'-prefixed, deactivated and deleted, then the group itself is
    deleted.

.PARAMETER CleanupTestRuleName
    -Cleanup only: optionally also (or instead) clean up a specific rule by exact name
    (must start with 'TEST'), independent of -CleanupTestGroupName.

.PARAMETER OutputDirectory
    Folder for the manifest and CSV reports. Defaults to a timestamped
    grouprule_test_<stamp> folder beside this script.

.PARAMETER MaxWaitSeconds
    How long to poll the test group's membership after activation before giving up and
    reporting whatever was observed. Defaults to 120.

.PARAMETER PollIntervalSeconds
    Delay between membership polls. Defaults to 5.

.PARAMETER PageSize
    Page size for live Okta list calls. Defaults to 200.

.PARAMETER MaxRetries
    Retries on HTTP 429 (rate limit) before giving up. Defaults to 5. 0 disables.

.PARAMETER ThrottleMilliseconds
    Optional pause before each live Okta list call. Defaults to 0.

.EXAMPLE
    .\Test-GroupRuleAssignment.ps1 -SourceRuleId 00rabc123 -TestGroupName 'TEST-rbac-check' -WhatIf

    Preview: shows what would be created/activated, makes no changes.

.EXAMPLE
    .\Test-GroupRuleAssignment.ps1 -SourceRuleName 'rbac - engineers' -TestGroupName 'TEST-rbac-Engineering'

    Clones the named rule's condition onto a new TEST group + rule, activates it, and
    reports whether every current member of the rule's real target group(s) also landed
    in the TEST group.

.EXAMPLE
    .\Test-GroupRuleAssignment.ps1 -InputCsv .\rules_to_test.csv

    Batch mode. CSV columns: SourceRuleId,TestGroupName[,TestRuleName].

.EXAMPLE
    .\Test-GroupRuleAssignment.ps1 -Cleanup -ManifestPath .\grouprule_test_20260720_140000\_test_resources_manifest.json

    Tears down every TEST group/rule recorded in that run's manifest.

.EXAMPLE
    .\Test-GroupRuleAssignment.ps1 -Cleanup -CleanupTestGroupName 'TEST-rbac-Engineering'

    Ad hoc cleanup by name when no manifest is at hand.

.NOTES
    Requires the Okta.PowerShell module (Install-Module Okta.PowerShell) and a token with
    okta.groups.manage + okta.groups.read scopes (unlike its read-only sibling scripts in
    this repo, this one performs writes - but only ever to 'TEST'-prefixed resources it
    creates itself). Verified against Okta.PowerShell 2.0.2: New-OktaGroup, New-OktaGroupRule,
    Invoke-OktaActivateGroupRule, Invoke-OktaDeactivateGroupRule, Invoke-OktaDeleteGroupRule,
    Invoke-OktaDeleteGroup, Get-OktaGroup, Get-OktaGroupRule, Invoke-OktaListGroupRules,
    Invoke-OktaListGroupUsers, and the Initialize-OktaGroup* / Initialize-OktaGroupRule*
    object builders. Group rule Status is an enum with ACTIVE/INACTIVE/INVALID values;
    a rule must be deactivated before it can be deleted, which is why -Cleanup always
    deactivates before it deletes.

    Set-OktaConfigurationMaxRetries (below) turns on the Okta.PowerShell SDK's OWN
    internal 429 retry loop using the same -MaxRetries count this script's own
    Invoke-OktaCallWithRetry/Invoke-OktaPaginated wrappers use - the same pattern the
    sibling scripts in this repo use. The two layers can stack under sustained rate
    limiting (up to roughly (MaxRetries+1)^2 attempts for one logical call rather than
    MaxRetries), so -MaxRetries is a soft floor on patience, not a hard cap on total
    attempts. This only makes the script wait longer before giving up, never behave
    incorrectly, so it has been left as-is for consistency with the rest of the repo.
#>

[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium', DefaultParameterSetName = 'Single')]
param(
    [Parameter(ParameterSetName = 'Single')]
    [string]$SourceRuleId,

    [Parameter(ParameterSetName = 'Single')]
    [string]$SourceRuleName,

    [Parameter(ParameterSetName = 'Single')]
    [string]$TestGroupName,

    [Parameter(ParameterSetName = 'Single')]
    [string]$TestRuleName,

    [Parameter(ParameterSetName = 'Batch', Mandatory)]
    [string]$InputCsv,

    [Parameter(ParameterSetName = 'Cleanup', Mandatory)]
    [switch]$Cleanup,

    [Parameter(ParameterSetName = 'Cleanup')]
    [string]$ManifestPath,

    [Parameter(ParameterSetName = 'Cleanup')]
    [string]$CleanupTestGroupName,

    [Parameter(ParameterSetName = 'Cleanup')]
    [string]$CleanupTestRuleName,

    [Parameter()]
    [string]$OutputDirectory,

    [Parameter()]
    [int]$MaxWaitSeconds = 120,

    [Parameter()]
    [int]$PollIntervalSeconds = 5,

    [Parameter()]
    [int]$PageSize = 200,

    [Parameter()]
    [int]$MaxRetries = 5,

    [Parameter()]
    [int]$ThrottleMilliseconds = 0
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

#region Safety gate: the ONE place resource names are judged 'TEST' or not -------

function Test-IsTestResourceName {
    <#  Hard safety boundary: TRUE only for names starting with the literal 'TEST'
        (case-sensitive, ordinal - not -like, not -eq, not culture-aware). Every
        create/activate/deactivate/delete call in this script is gated on this. #>
    param([string]$Name)
    if ([string]::IsNullOrEmpty($Name)) { return $false }
    return $Name.StartsWith('TEST', [System.StringComparison]::Ordinal)
}

function Assert-IsTestResourceName {
    <#  Throws (does not warn-and-continue) when called before a CREATE, because at
        that point nothing exists yet - safe to abort the whole job. Cleanup uses
        Test-IsTestResourceName directly instead, so ONE bad entry can be skipped
        without aborting the rest of a batch cleanup. #>
    param([string]$Name, [string]$Context)
    if (-not (Test-IsTestResourceName $Name)) {
        throw "SAFETY ABORT: '$Name' does not start with 'TEST' ($Context). Refusing to proceed."
    }
}

#endregion

#region Module / connection ------------------------------------------------------

if (-not (Get-Module -ListAvailable -Name Okta.PowerShell)) {
    throw "Okta.PowerShell module not found. Install it with: Install-Module Okta.PowerShell"
}
Import-Module Okta.PowerShell -ErrorAction Stop

if ($MaxRetries -gt 0 -and (Get-Command Set-OktaConfigurationMaxRetries -ErrorAction SilentlyContinue)) {
    Set-OktaConfigurationMaxRetries -MaxRetries $MaxRetries | Out-Null
}

$Configuration = Get-OktaConfiguration
$Configuration.BaseUrl = ''
$Configuration.ClientId = ''
# okta.groups.manage is required to create/activate/delete the TEST group + rule;
# okta.groups.read to list/compare membership. No other scope is needed - this
# script never touches apps, roles, users, or the system log.
$Configuration.Scope = "okta.groups.manage okta.groups.read"
# Invoke-OktaEstablishAccessToken

#endregion

#region Pagination + rate-limit helpers (same shape as the sibling scripts) ------

function Get-NextAfterCursor {
    param($Headers)
    if (-not $Headers) { return $null }
    $link = $null
    foreach ($key in 'Link', 'link') {
        try { if ($Headers.ContainsKey($key)) { $link = $Headers[$key]; break } }
        catch { $link = $Headers[$key]; if ($link) { break } }
    }
    if (-not $link) { return $null }
    foreach ($entry in @($link)) {
        foreach ($part in ($entry -split ',(?=\s*<)')) {
            if ($part -match 'rel="next"' -and $part -match '[?&]after=([^&>]+)') {
                return [uri]::UnescapeDataString($matches[1])
            }
        }
    }
    return $null
}

function Test-IsRateLimited {
    param($ErrorRecord)
    $ex = $ErrorRecord.Exception
    try {
        if ($ex.PSObject.Properties['StatusCode'] -and $null -ne $ex.StatusCode -and [int]$ex.StatusCode -eq 429) { return $true }
    }
    catch { }
    return ($ex.Message -match '429|E0000047|exceeded rate limit')
}

function Get-RateLimitDelaySeconds {
    param($ErrorRecord, [int]$Attempt)
    $maxWait = 120
    $reset = $null
    try {
        $headers = $ErrorRecord.Exception.Headers
        if ($headers -and $headers['x-rate-limit-reset']) { $reset = @($headers['x-rate-limit-reset'])[0] }
    }
    catch { }
    if ($reset) {
        $resetUtc = ([DateTime]'1970-01-01T00:00:00Z').ToUniversalTime().AddSeconds([double]$reset)
        $wait = [int][math]::Ceiling(($resetUtc - (Get-Date).ToUniversalTime()).TotalSeconds) + 1
        if ($wait -gt 0) { return [math]::Min($wait, $maxWait) }
    }
    return [math]::Min([int][math]::Pow(2, $Attempt), $maxWait)
}

function Invoke-OktaPaginated {
    param(
        [Parameter(Mandatory)][string]$FunctionName,
        [hashtable]$Parameters = @{}
    )
    $results = [System.Collections.Generic.List[object]]::new()
    $after = $null
    do {
        $callParams = $Parameters.Clone()
        $callParams['Limit'] = $PageSize
        $callParams['WithHttpInfo'] = $true
        if ($after) { $callParams['After'] = $after }

        if ($ThrottleMilliseconds -gt 0) { Start-Sleep -Milliseconds $ThrottleMilliseconds }

        $http = $null
        $attempt = 0
        while ($true) {
            try { $http = & $FunctionName @callParams; break }
            catch {
                $attempt++
                if (-not (Test-IsRateLimited $_) -or $attempt -gt $MaxRetries) { throw }
                $wait = Get-RateLimitDelaySeconds -ErrorRecord $_ -Attempt $attempt
                Write-Warning ("Rate limited by Okta ({0}); waiting {1}s then retrying (attempt {2}/{3})..." -f $FunctionName, $wait, $attempt, $MaxRetries)
                Start-Sleep -Seconds $wait
            }
        }

        $page = if ($null -ne $http -and $http.ContainsKey('Response')) { $http.Response } else { $http }
        foreach ($item in @($page)) { if ($null -ne $item) { $results.Add($item) } }

        $headers = if ($null -ne $http -and $http.ContainsKey('Headers')) { $http.Headers } else { $null }
        $after = Get-NextAfterCursor $headers
    } while ($after)
    return $results
}

function Invoke-OktaCallWithRetry {
    <#  Single (non-paginated) Okta cmdlet call with the same 429 retry/back-off as
        Invoke-OktaPaginated, for the one-shot create/activate/delete calls below. #>
    param(
        [Parameter(Mandatory)][string]$FunctionName,
        [hashtable]$Parameters = @{}
    )
    $attempt = 0
    while ($true) {
        try { return & $FunctionName @Parameters }
        catch {
            $attempt++
            if (-not (Test-IsRateLimited $_) -or $attempt -gt $MaxRetries) { throw }
            $wait = Get-RateLimitDelaySeconds -ErrorRecord $_ -Attempt $attempt
            Write-Warning ("Rate limited by Okta ({0}); waiting {1}s then retrying (attempt {2}/{3})..." -f $FunctionName, $wait, $attempt, $MaxRetries)
            Start-Sleep -Seconds $wait
        }
    }
}

#endregion

#region Membership snapshot helper ------------------------------------------------

function Get-GroupMemberSnapshot {
    <#  Returns @{ Ids = HashSet[string]; LoginById = hashtable } for one group's
        CURRENT membership. Fetched fresh every call - no caching across polls,
        since the whole point is to observe convergence over time. #>
    param([Parameter(Mandatory)][string]$GroupId)
    $users = Invoke-OktaPaginated -FunctionName 'Invoke-OktaListGroupUsers' -Parameters @{ GroupId = $GroupId }
    $ids = [System.Collections.Generic.HashSet[string]]::new()
    $loginById = @{}
    foreach ($u in $users) {
        $uid = try { [string]$u.Id } catch { $null }
        if (-not $uid) { continue }
        [void]$ids.Add($uid)
        $login = $null
        try { $login = [string]$u.Profile.Login } catch { $login = $null }
        if ($login) { $loginById[$uid] = $login }
    }
    return [PSCustomObject]@{ Ids = $ids; LoginById = $loginById }
}

#endregion

#region Core: resolve a source rule ----------------------------------------------

function Get-SourceGroupRule {
    <#  Read-only. Resolves -SourceRuleId or -SourceRuleName to the live rule object.
        Never modifies anything referenced here. #>
    param([string]$RuleId, [string]$RuleName)

    if ($RuleId) {
        try { return Invoke-OktaCallWithRetry -FunctionName 'Get-OktaGroupRule' -Parameters @{ RuleId = $RuleId } }
        catch { throw "Source rule id '$RuleId' not found or inaccessible: $($_.Exception.Message)" }
    }
    if ($RuleName) {
        $all = Invoke-OktaPaginated -FunctionName 'Invoke-OktaListGroupRules'
        $matched = @($all | Where-Object { $_.Name -eq $RuleName })
        if ($matched.Count -eq 0) { throw "No group rule named '$RuleName' found." }
        if ($matched.Count -gt 1) { throw "Multiple ($($matched.Count)) group rules named '$RuleName' found; pass -SourceRuleId instead." }
        return $matched[0]
    }
    throw "Specify -SourceRuleId or -SourceRuleName."
}

#endregion

#region Core: run one test job ---------------------------------------------------

function Invoke-GroupRuleAssignmentTest {
    <#
    .SYNOPSIS
        Runs one full test job: clone a source rule's condition onto a new TEST
        group + rule, activate, poll, and compare against the source rule's real
        target group(s). Returns a result object; never re-throws to its caller.
        Both an ordinary Okta API error AND a safety-gate ("SAFETY ABORT") violation
        are recorded as a FAILED result with the message preserved in .Error, so a
        batch caller always keeps going to the next row. A SAFETY ABORT in .Error
        means a safety gate rejected this job (bad TestGroupName/TestRuleName, or an
        unexpected Okta response) - treat it as a configuration problem to fix, not a
        transient failure worth retrying as-is.
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')]
    param(
        [Parameter()][string]$SourceRuleId,
        [Parameter()][string]$SourceRuleName,
        [Parameter(Mandatory)][string]$TestGroupName,
        [Parameter()][string]$TestRuleName,
        [Parameter(Mandatory)][System.Collections.Generic.List[object]]$Manifest,
        [Parameter(Mandatory)][string]$ManifestFilePath
    )

    $startedAt = Get-Date
    $result = [PSCustomObject]@{
        SourceRuleId       = $SourceRuleId
        SourceRuleName     = $SourceRuleName
        SourceRuleStatus   = $null
        TestGroupId        = $null
        TestGroupName      = $TestGroupName
        TestRuleId         = $null
        TestRuleName       = $TestRuleName
        Activated          = $false
        TargetGroupCount   = 0
        TargetGroupsPassed = 0
        TargetGroupsFailed = 0
        OverallVerdict     = 'FAILED'
        ElapsedSeconds     = 0
        Error              = ''
    }
    $comparisonRows = [System.Collections.Generic.List[object]]::new()

    try {
        # ---- Safety gate #1: judge the REQUESTED names before any Okta call. ----
        Assert-IsTestResourceName -Name $TestGroupName -Context 'TestGroupName, before create'
        if (-not $TestRuleName) {
            $stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
            $ruleIdTail = if ($SourceRuleId) {
                $SourceRuleId.Substring([Math]::Max(0, $SourceRuleId.Length - 6))
            }
            elseif ($SourceRuleName) {
                $sanitized = ($SourceRuleName -replace '[^A-Za-z0-9]', '')
                if ($sanitized) { $sanitized.Substring(0, [Math]::Min(6, $sanitized.Length)) } else { 'byname' }
            }
            else { 'job' }
            # A random suffix - not just the to-the-second timestamp - guarantees two jobs in
            # the same batch (e.g. an -InputCsv driven purely by SourceRuleName) can never
            # collide on a default name, even if they reach this line in the same second.
            $randomSuffix = [guid]::NewGuid().ToString('N').Substring(0, 4)
            $TestRuleName = "TEST rule $stamp $ruleIdTail $randomSuffix"
            $result.TestRuleName = $TestRuleName
        }
        Assert-IsTestResourceName -Name $TestRuleName -Context 'TestRuleName, before create'

        # ---- Read-only: resolve the source rule and its real target groups. ----
        $sourceRule = Get-SourceGroupRule -RuleId $SourceRuleId -RuleName $SourceRuleName
        $result.SourceRuleId = [string]$sourceRule.Id
        $result.SourceRuleName = [string]$sourceRule.Name
        $result.SourceRuleStatus = [string]$sourceRule.Status
        if ($result.SourceRuleStatus -ne 'ACTIVE') {
            Write-Warning ("Source rule '{0}' status is {1}, not ACTIVE - its real target group(s) may not reflect this condition right now." -f $result.SourceRuleName, $result.SourceRuleStatus)
        }

        $sourceExprType = $null; $sourceExprValue = $null
        try { $sourceExprType = [string]$sourceRule.Conditions.Expression.Type } catch { $sourceExprType = $null }
        try { $sourceExprValue = [string]$sourceRule.Conditions.Expression.Value } catch { $sourceExprValue = $null }
        if (-not $sourceExprValue) { throw "Source rule '$($result.SourceRuleName)' has no condition expression to clone." }

        $realTargetGroupIds = @()
        try { $realTargetGroupIds = @($sourceRule.Actions.AssignUserToGroups.GroupIds | Where-Object { $_ }) } catch { $realTargetGroupIds = @() }
        if ($realTargetGroupIds.Count -eq 0) { throw "Source rule '$($result.SourceRuleName)' assigns into no target group; nothing to validate against." }
        $result.TargetGroupCount = $realTargetGroupIds.Count

        # Optional People condition (explicit include/exclude groups/users) - cloned
        # verbatim for fidelity. Read-only against the source; affects only WHO the
        # new rule considers, never WHERE it assigns them.
        $peopleCondition = $null
        try {
            $srcPeople = $sourceRule.Conditions.People
            if ($srcPeople) {
                $groupsCond = $null
                try {
                    if ($srcPeople.Groups -and (@($srcPeople.Groups.Include).Count -gt 0 -or @($srcPeople.Groups.Exclude).Count -gt 0)) {
                        $groupsCond = Initialize-OktaGroupRuleGroupCondition -Include @($srcPeople.Groups.Include) -Exclude @($srcPeople.Groups.Exclude)
                    }
                }
                catch { $groupsCond = $null }
                $usersCond = $null
                try {
                    if ($srcPeople.Users -and (@($srcPeople.Users.Include).Count -gt 0 -or @($srcPeople.Users.Exclude).Count -gt 0)) {
                        $usersCond = Initialize-OktaGroupRuleUserCondition -Include @($srcPeople.Users.Include) -Exclude @($srcPeople.Users.Exclude)
                    }
                }
                catch { $usersCond = $null }
                if ($groupsCond -or $usersCond) {
                    $peopleCondition = Initialize-OktaGroupRulePeopleCondition -Groups $groupsCond -Users $usersCond
                }
            }
        }
        catch { $peopleCondition = $null }

        # ---- Write #1: create the TEST group. ----
        $groupDesc = "TEST group created by Test-GroupRuleAssignment.ps1 to validate group rule '$($result.SourceRuleName)' ($($result.SourceRuleId)). Safe to delete; see -Cleanup."
        $groupProfile = Initialize-OktaGroupProfile -Name $TestGroupName -Description $groupDesc
        $groupPayload = Initialize-OktaGroup -VarProfile $groupProfile

        if (-not $PSCmdlet.ShouldProcess($TestGroupName, 'Create TEST Okta group')) {
            $result.Error = 'Skipped by -WhatIf/-Confirm (no changes made).'
            $result.OverallVerdict = 'WHATIF'
            return $result
        }
        $createdGroup = Invoke-OktaCallWithRetry -FunctionName 'New-OktaGroup' -Parameters @{ Group = $groupPayload }
        $createdGroupName = try { [string]$createdGroup.Profile.Name } catch { $null }
        $createdGroupId = try { [string]$createdGroup.Id } catch { $null }

        # Record the manifest entry BEFORE the safety re-check below, not after: the group
        # already exists in Okta the instant New-OktaGroup returns, so it must be durably
        # trackable for -Cleanup even in the unlikely case the re-check itself throws (e.g.
        # an unreadable response). A SAFETY ABORT immediately below still aborts the job -
        # it just no longer also orphans an untracked live resource while doing so.
        $Manifest.Add([PSCustomObject]@{
            RunTimestamp   = $startedAt.ToString('s')
            SourceRuleId   = $result.SourceRuleId
            SourceRuleName = $result.SourceRuleName
            TestGroupId    = $createdGroupId
            TestGroupName  = $createdGroupName
            TestRuleId     = $null
            TestRuleName   = $TestRuleName
            Activated      = $false
        })
        Save-TestResourceManifest -Manifest $Manifest -Path $ManifestFilePath

        # ---- Safety gate #2: re-check Okta's OWN response, not just our request. ----
        Assert-IsTestResourceName -Name $createdGroupName -Context 'created group, re-checked from Okta response'
        $result.TestGroupId = $createdGroupId

        # ---- Build the rule payload: cloned CONDITION, hard-coded ACTION. ----
        $expr = Initialize-OktaGroupRuleExpression -Type $sourceExprType -Value $sourceExprValue
        $conditions = if ($peopleCondition) { Initialize-OktaGroupRuleConditions -Expression $expr -People $peopleCondition } else { Initialize-OktaGroupRuleConditions -Expression $expr }
        $assignment = Initialize-OktaGroupRuleGroupAssignment -GroupIds @($createdGroup.Id)
        $action = Initialize-OktaGroupRuleAction -AssignUserToGroups $assignment
        $rulePayload = Initialize-OktaGroupRule -Name $TestRuleName -Conditions $conditions -Actions $action -Type 'group_rule'

        # ---- Safety gate #3: the payload's action must target ONLY the new test
        #      group - never any real id, never more than one id. This is checked
        #      against the object we are ABOUT TO SEND, independent of gates #1/#2. ----
        $payloadTargetIds = @($rulePayload.actions.assignUserToGroups.groupIds)
        if ($payloadTargetIds.Count -ne 1 -or $payloadTargetIds[0] -ne $createdGroup.Id) {
            throw "SAFETY ABORT: rule payload targets [$($payloadTargetIds -join ', ')], expected only the TEST group '$($createdGroup.Id)'. Refusing to create rule. (TEST group '$createdGroupName' still exists - use -Cleanup to remove it.)"
        }

        # ---- Write #2: create the TEST rule. ----
        if (-not $PSCmdlet.ShouldProcess($TestRuleName, 'Create TEST group rule')) {
            $result.Error = 'Group created; rule creation skipped by -WhatIf/-Confirm.'
            $result.OverallVerdict = 'WHATIF'
            return $result
        }
        $createdRule = Invoke-OktaCallWithRetry -FunctionName 'New-OktaGroupRule' -Parameters @{ GroupRule = $rulePayload }
        $createdRuleName = try { [string]$createdRule.Name } catch { $null }
        $createdRuleId = try { [string]$createdRule.Id } catch { $null }

        # Same durability-first ordering as the group above: record the rule's id into the
        # manifest BEFORE the safety re-check, so a gate #4 failure still leaves the rule
        # trackable for -Cleanup instead of orphaned with TestRuleId permanently $null.
        $manifestEntry = $Manifest | Where-Object { $_.TestGroupId -eq $createdGroupId } | Select-Object -Last 1
        if ($manifestEntry) { $manifestEntry.TestRuleId = $createdRuleId; $manifestEntry.TestRuleName = $createdRuleName }
        Save-TestResourceManifest -Manifest $Manifest -Path $ManifestFilePath

        # ---- Safety gate #4: re-check Okta's OWN response for the rule too. ----
        Assert-IsTestResourceName -Name $createdRuleName -Context 'created rule, re-checked from Okta response'
        $createdRuleTargets = @()
        try { $createdRuleTargets = @($createdRule.Actions.AssignUserToGroups.GroupIds) } catch { $createdRuleTargets = @() }
        if ($createdRuleTargets.Count -ne 1 -or $createdRuleTargets[0] -ne $createdGroupId) {
            throw "SAFETY ABORT: Okta's created-rule response targets [$($createdRuleTargets -join ', ')], expected only '$createdGroupId'. The rule was created but NOT activated - use -Cleanup to remove both it and the TEST group immediately."
        }
        $result.TestRuleId = $createdRuleId

        # ---- Write #3: activate. ----
        if (-not $PSCmdlet.ShouldProcess($TestRuleName, 'Activate TEST group rule')) {
            $result.Error = 'Group + rule created; activation skipped by -WhatIf/-Confirm.'
            $result.OverallVerdict = 'WHATIF'
            return $result
        }
        Invoke-OktaCallWithRetry -FunctionName 'Invoke-OktaActivateGroupRule' -Parameters @{ RuleId = $createdRule.Id } | Out-Null
        $result.Activated = $true
        if ($manifestEntry) { $manifestEntry.Activated = $true }
        Save-TestResourceManifest -Manifest $Manifest -Path $ManifestFilePath

        # ---- Read-only: snapshot each real target group ONCE (the baseline the
        #      TEST group must cover), then poll the TEST group until it covers
        #      every one of them or -MaxWaitSeconds elapses. ----
        $realSnapshots = @{}
        foreach ($gid in $realTargetGroupIds) { $realSnapshots[$gid] = Get-GroupMemberSnapshot -GroupId $gid }

        $deadline = (Get-Date).AddSeconds($MaxWaitSeconds)
        $testSnapshot = $null
        do {
            $testSnapshot = Get-GroupMemberSnapshot -GroupId $createdGroup.Id
            $allCovered = $true
            foreach ($gid in $realTargetGroupIds) {
                if (@($realSnapshots[$gid].Ids | Where-Object { -not $testSnapshot.Ids.Contains($_) }).Count -gt 0) { $allCovered = $false; break }
            }
            if ($allCovered) { break }
            if ((Get-Date) -ge $deadline) { break }
            Start-Sleep -Seconds $PollIntervalSeconds
        } while ($true)

        foreach ($gid in $realTargetGroupIds) {
            $realSnap = $realSnapshots[$gid]
            $missingIds = @($realSnap.Ids | Where-Object { -not $testSnapshot.Ids.Contains($_) })
            $missingLabels = @($missingIds | ForEach-Object { if ($realSnap.LoginById.ContainsKey($_)) { $realSnap.LoginById[$_] } else { $_ } })
            $verdict = if ($missingIds.Count -eq 0) { 'PASS' } else { 'FAIL' }
            if ($verdict -eq 'PASS') { $result.TargetGroupsPassed++ } else { $result.TargetGroupsFailed++ }
            $comparisonRows.Add([PSCustomObject]@{
                SourceRuleId         = $result.SourceRuleId
                SourceRuleName       = $result.SourceRuleName
                TestGroupId          = $result.TestGroupId
                TestGroupName        = $createdGroupName
                RealGroupId          = $gid
                RealMemberCount      = $realSnap.Ids.Count
                TestGroupMemberCount = $testSnapshot.Ids.Count
                MissingMemberCount   = $missingIds.Count
                MissingMembers       = ($missingLabels -join '; ')
                Verdict              = $verdict
            })
        }

        $result.OverallVerdict = if ($result.TargetGroupsFailed -eq 0) { 'PASS' } else { 'FAIL' }
    }
    catch {
        $result.Error = $_.Exception.Message
        $result.OverallVerdict = 'FAILED'
        Write-Warning ("Job failed for source rule '{0}': {1}" -f ($SourceRuleName, $SourceRuleId -join ''), $_.Exception.Message)
    }
    finally {
        $result.ElapsedSeconds = [math]::Round(((Get-Date) - $startedAt).TotalSeconds, 1)
    }

    return [PSCustomObject]@{ Summary = $result; Comparisons = $comparisonRows }
}

#endregion

#region Manifest persistence ------------------------------------------------------

function Save-TestResourceManifest {
    <#  Local file write, not an Okta call - always executes regardless of ambient
        -WhatIf, so a manifest entry is durable the instant a real resource exists
        (crash-resilience for -Cleanup), matching the sibling scripts' pattern of
        always writing their audit CSV even on a dry run. #>
    param([System.Collections.Generic.List[object]]$Manifest, [string]$Path)
    $dir = Split-Path -Parent $Path
    if ($dir -and -not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    $Manifest | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $Path -Encoding UTF8
}

#endregion

#region Core: cleanup -------------------------------------------------------------

function Remove-TestGroupRuleResources {
    <#
    .SYNOPSIS
        Deactivates + deletes one TEST rule, then deletes one TEST group. Every id
        passed in is re-resolved live and re-checked against Test-IsTestResourceName
        immediately before each destructive call - a bad entry is skipped (warned),
        never trusted, and never aborts the rest of a batch cleanup.
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')]
    param(
        [string]$GroupId,
        [string]$RuleId
    )
    $rows = [System.Collections.Generic.List[object]]::new()

    if ($RuleId) {
        $rule = $null
        try { $rule = Get-OktaGroupRule -RuleId $RuleId }
        catch { $rows.Add([PSCustomObject]@{ ResourceType = 'Rule'; Id = $RuleId; Name = ''; Action = 'SKIPPED_NOT_FOUND'; Error = $_.Exception.Message }) }
        if ($rule) {
            $ruleName = try { [string]$rule.Name } catch { $null }
            if (-not (Test-IsTestResourceName $ruleName)) {
                Write-Warning "Skipping rule '$ruleName' ($RuleId): live name does not start with 'TEST'."
                $rows.Add([PSCustomObject]@{ ResourceType = 'Rule'; Id = $RuleId; Name = $ruleName; Action = 'SKIPPED_NOT_TEST_PREFIXED'; Error = '' })
            }
            else {
                try {
                    $status = [string]$rule.Status
                    if ($status -eq 'ACTIVE') {
                        if ($PSCmdlet.ShouldProcess("$ruleName ($RuleId)", 'Deactivate TEST group rule')) {
                            Invoke-OktaCallWithRetry -FunctionName 'Invoke-OktaDeactivateGroupRule' -Parameters @{ RuleId = $RuleId } | Out-Null
                        }
                    }
                    if ($PSCmdlet.ShouldProcess("$ruleName ($RuleId)", 'Delete TEST group rule')) {
                        Invoke-OktaCallWithRetry -FunctionName 'Invoke-OktaDeleteGroupRule' -Parameters @{ RuleId = $RuleId } | Out-Null
                        $rows.Add([PSCustomObject]@{ ResourceType = 'Rule'; Id = $RuleId; Name = $ruleName; Action = 'DELETED'; Error = '' })
                    }
                    else {
                        $rows.Add([PSCustomObject]@{ ResourceType = 'Rule'; Id = $RuleId; Name = $ruleName; Action = 'WHATIF'; Error = '' })
                    }
                }
                catch {
                    $rows.Add([PSCustomObject]@{ ResourceType = 'Rule'; Id = $RuleId; Name = $ruleName; Action = 'FAILED'; Error = $_.Exception.Message })
                }
            }
        }
    }

    if ($GroupId) {
        $group = $null
        try { $group = Get-OktaGroup -GroupId $GroupId }
        catch { $rows.Add([PSCustomObject]@{ ResourceType = 'Group'; Id = $GroupId; Name = ''; Action = 'SKIPPED_NOT_FOUND'; Error = $_.Exception.Message }) }
        if ($group) {
            $groupName = try { [string]$group.Profile.Name } catch { $null }
            if (-not (Test-IsTestResourceName $groupName)) {
                Write-Warning "Skipping group '$groupName' ($GroupId): live name does not start with 'TEST'."
                $rows.Add([PSCustomObject]@{ ResourceType = 'Group'; Id = $GroupId; Name = $groupName; Action = 'SKIPPED_NOT_TEST_PREFIXED'; Error = '' })
            }
            else {
                try {
                    if ($PSCmdlet.ShouldProcess("$groupName ($GroupId)", 'Delete TEST group')) {
                        Invoke-OktaCallWithRetry -FunctionName 'Invoke-OktaDeleteGroup' -Parameters @{ GroupId = $GroupId } | Out-Null
                        $rows.Add([PSCustomObject]@{ ResourceType = 'Group'; Id = $GroupId; Name = $groupName; Action = 'DELETED'; Error = '' })
                    }
                    else {
                        $rows.Add([PSCustomObject]@{ ResourceType = 'Group'; Id = $GroupId; Name = $groupName; Action = 'WHATIF'; Error = '' })
                    }
                }
                catch {
                    $rows.Add([PSCustomObject]@{ ResourceType = 'Group'; Id = $GroupId; Name = $groupName; Action = 'FAILED'; Error = $_.Exception.Message })
                }
            }
        }
    }

    return $rows
}

function Find-TestRuleIdsTargetingGroup {
    <#  Read-only scan for ad hoc cleanup: which rule(s) assign into $GroupId. #>
    param([string]$GroupId)
    $all = Invoke-OktaPaginated -FunctionName 'Invoke-OktaListGroupRules'
    $hits = [System.Collections.Generic.List[string]]::new()
    foreach ($r in $all) {
        $targets = @()
        try { $targets = @($r.Actions.AssignUserToGroups.GroupIds) } catch { $targets = @() }
        if ($targets -contains $GroupId) { $hits.Add([string]$r.Id) }
    }
    return $hits
}

#endregion

#region Main ----------------------------------------------------------------------

if (-not $OutputDirectory) {
    $stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
    $OutputDirectory = Join-Path $PSScriptRoot "grouprule_test_$stamp"
}
if (-not (Test-Path -LiteralPath $OutputDirectory)) { New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null }

switch ($PSCmdlet.ParameterSetName) {

    'Cleanup' {
        if (-not $ManifestPath -and -not $CleanupTestGroupName -and -not $CleanupTestRuleName) {
            throw "Specify -ManifestPath, -CleanupTestGroupName, and/or -CleanupTestRuleName with -Cleanup."
        }

        $cleanupRows = [System.Collections.Generic.List[object]]::new()

        if ($ManifestPath) {
            if (-not (Test-Path -LiteralPath $ManifestPath)) { throw "Manifest not found: $ManifestPath" }
            $entries = @(Get-Content -LiteralPath $ManifestPath -Raw | ConvertFrom-Json)
            Write-Host ("Cleaning up {0} manifest entr{1} from {2}..." -f $entries.Count, $(if ($entries.Count -eq 1) { 'y' } else { 'ies' }), $ManifestPath)
            $entryIndex = 0
            foreach ($e in $entries) {
                $entryIndex++
                try {
                    # StrictMode throws on a property that is genuinely ABSENT (not just
                    # null) from an entry's JSON, e.g. a hand-trimmed/older-format manifest -
                    # guard the read, and catch the whole entry, so one bad entry is skipped
                    # (recorded FAILED) rather than aborting the rest of the cleanup batch
                    # and losing the CSV of everything already cleaned up before it.
                    $entryGroupId = if ($e.PSObject.Properties.Name -contains 'TestGroupId') { $e.TestGroupId } else { $null }
                    $entryRuleId = if ($e.PSObject.Properties.Name -contains 'TestRuleId') { $e.TestRuleId } else { $null }
                    $rows = Remove-TestGroupRuleResources -GroupId $entryGroupId -RuleId $entryRuleId
                    foreach ($row in $rows) { $cleanupRows.Add($row) }
                }
                catch {
                    Write-Warning ("Manifest entry #{0} could not be processed: {1}" -f $entryIndex, $_.Exception.Message)
                    $cleanupRows.Add([PSCustomObject]@{ ResourceType = 'ManifestEntry'; Id = "#$entryIndex"; Name = ''; Action = 'FAILED'; Error = $_.Exception.Message })
                }
            }
        }

        if ($CleanupTestRuleName) {
            $all = Invoke-OktaPaginated -FunctionName 'Invoke-OktaListGroupRules'
            $matched = @($all | Where-Object { $_.Name -eq $CleanupTestRuleName })
            if ($matched.Count -eq 0) { Write-Warning "No rule named '$CleanupTestRuleName' found - nothing to clean up for it." }
            foreach ($m in $matched) {
                $rows = Remove-TestGroupRuleResources -RuleId $m.Id
                foreach ($row in $rows) { $cleanupRows.Add($row) }
            }
        }

        if ($CleanupTestGroupName) {
            if (-not (Test-IsTestResourceName $CleanupTestGroupName)) {
                Write-Warning "'-CleanupTestGroupName $CleanupTestGroupName' does not start with 'TEST' - refusing to look it up for cleanup."
            }
            else {
                $allGroups = Invoke-OktaPaginated -FunctionName 'Invoke-OktaListGroups'
                $matched = @($allGroups | Where-Object { (try { $_.Profile.Name } catch { $null }) -eq $CleanupTestGroupName })
                if ($matched.Count -eq 0) { Write-Warning "No group named '$CleanupTestGroupName' found - nothing to clean up for it." }
                foreach ($g in $matched) {
                    $ruleIds = Find-TestRuleIdsTargetingGroup -GroupId $g.Id
                    if ($ruleIds.Count -eq 0) {
                        $rows = Remove-TestGroupRuleResources -GroupId $g.Id
                        foreach ($row in $rows) { $cleanupRows.Add($row) }
                    }
                    else {
                        foreach ($rid in $ruleIds) {
                            $rows = Remove-TestGroupRuleResources -GroupId $g.Id -RuleId $rid
                            foreach ($row in $rows) { $cleanupRows.Add($row) }
                        }
                    }
                }
            }
        }

        $cleanupPath = Join-Path $OutputDirectory '_cleanup_results.csv'
        $cleanupRows | Export-Csv -LiteralPath $cleanupPath -NoTypeInformation -Encoding UTF8 -WhatIf:$false

        Write-Host ""
        Write-Host ("Cleanup results written to: {0}" -f $cleanupPath)
        $cleanupRows | Format-Table ResourceType, Id, Name, Action -AutoSize

        $failed = @($cleanupRows | Where-Object { $_.Action -eq 'FAILED' }).Count
        if ($failed -gt 0) { Write-Warning "$failed cleanup action(s) failed - see $cleanupPath." }
        return
    }

    'Batch' {
        if (-not (Test-Path -LiteralPath $InputCsv)) { throw "InputCsv not found: $InputCsv" }
        $rows = @(Import-Csv -LiteralPath $InputCsv)
        if ($rows.Count -eq 0) { Write-Warning "InputCsv has no rows: $InputCsv"; return }
        $cols = $rows[0].PSObject.Properties.Name
        $hasRuleId = $cols -contains 'SourceRuleId'
        $hasRuleName = $cols -contains 'SourceRuleName'
        if (-not $hasRuleId -and -not $hasRuleName) { throw "InputCsv must have a 'SourceRuleId' or 'SourceRuleName' column. Found: $($cols -join ', ')" }
        if ($cols -notcontains 'TestGroupName') { throw "InputCsv must have a 'TestGroupName' column. Found: $($cols -join ', ')" }
        $hasRuleNameOverride = $cols -contains 'TestRuleName'

        $manifest = [System.Collections.Generic.List[object]]::new()
        $manifestPathOut = Join-Path $OutputDirectory '_test_resources_manifest.json'
        $summaries = [System.Collections.Generic.List[object]]::new()
        $comparisons = [System.Collections.Generic.List[object]]::new()

        $n = 0
        foreach ($row in $rows) {
            $n++
            $rid = if ($hasRuleId) { [string]$row.SourceRuleId } else { $null }
            $rnm = if ($hasRuleName) { [string]$row.SourceRuleName } else { $null }
            $tgn = [string]$row.TestGroupName
            $trn = if ($hasRuleNameOverride -and $row.TestRuleName) { [string]$row.TestRuleName } else { $null }
            Write-Host ("[{0}/{1}] Testing source rule '{2}' -> TEST group '{3}'..." -f $n, $rows.Count, ($rid, $rnm -join ''), $tgn)

            $jobResult = Invoke-GroupRuleAssignmentTest -SourceRuleId $rid -SourceRuleName $rnm -TestGroupName $tgn -TestRuleName $trn -Manifest $manifest -ManifestFilePath $manifestPathOut
            $summaries.Add($jobResult.Summary)
            foreach ($c in $jobResult.Comparisons) { $comparisons.Add($c) }
            Write-Host ("  -> {0}" -f $jobResult.Summary.OverallVerdict) -ForegroundColor $(switch ($jobResult.Summary.OverallVerdict) { 'PASS' { 'Green' } 'FAIL' { 'Yellow' } 'WHATIF' { 'Cyan' } default { 'Red' } })
        }

        $summaryPath = Join-Path $OutputDirectory '_test_summary.csv'
        $comparisonPath = Join-Path $OutputDirectory '_target_group_comparison.csv'
        $summaries | Export-Csv -LiteralPath $summaryPath -NoTypeInformation -Encoding UTF8 -WhatIf:$false
        $comparisons | Export-Csv -LiteralPath $comparisonPath -NoTypeInformation -Encoding UTF8 -WhatIf:$false

        Write-Host ""
        Write-Host ("Batch complete. Manifest: {0}" -f $manifestPathOut)
        Write-Host ("Summary:    {0}" -f $summaryPath)
        Write-Host ("Comparison: {0}" -f $comparisonPath)
        $summaries | Format-Table SourceRuleName, TestGroupName, OverallVerdict, TargetGroupsPassed, TargetGroupsFailed, ElapsedSeconds -AutoSize
        return
    }

    default {
        # 'Single'
        if (-not $SourceRuleId -and -not $SourceRuleName) { throw "Specify -SourceRuleId or -SourceRuleName." }
        if (-not $TestGroupName) { throw "Specify -TestGroupName (must start with 'TEST')." }

        $manifest = [System.Collections.Generic.List[object]]::new()
        $manifestPathOut = Join-Path $OutputDirectory '_test_resources_manifest.json'

        $jobResult = Invoke-GroupRuleAssignmentTest -SourceRuleId $SourceRuleId -SourceRuleName $SourceRuleName -TestGroupName $TestGroupName -TestRuleName $TestRuleName -Manifest $manifest -ManifestFilePath $manifestPathOut

        $summaryPath = Join-Path $OutputDirectory '_test_summary.csv'
        $comparisonPath = Join-Path $OutputDirectory '_target_group_comparison.csv'
        @($jobResult.Summary) | Export-Csv -LiteralPath $summaryPath -NoTypeInformation -Encoding UTF8 -WhatIf:$false
        $jobResult.Comparisons | Export-Csv -LiteralPath $comparisonPath -NoTypeInformation -Encoding UTF8 -WhatIf:$false

        Write-Host ""
        Write-Host ("Manifest:   {0}" -f $manifestPathOut)
        Write-Host ("Summary:    {0}" -f $summaryPath)
        Write-Host ("Comparison: {0}" -f $comparisonPath)
        Write-Host ""
        $verdictColor = switch ($jobResult.Summary.OverallVerdict) { 'PASS' { 'Green' } 'FAIL' { 'Yellow' } 'WHATIF' { 'Cyan' } default { 'Red' } }
        Write-Host ("Result: {0}" -f $jobResult.Summary.OverallVerdict) -ForegroundColor $verdictColor
        if ($jobResult.Summary.Error) { Write-Host ("  {0}" -f $jobResult.Summary.Error) -ForegroundColor DarkYellow }
        $jobResult.Comparisons | Format-Table RealGroupId, RealMemberCount, TestGroupMemberCount, MissingMemberCount, Verdict -AutoSize
        if ($jobResult.Summary.TestGroupId -or $jobResult.Summary.TestRuleId) {
            Write-Host ("Remember to run -Cleanup -ManifestPath '{0}' when done." -f $manifestPathOut) -ForegroundColor DarkGray
        }
        return
    }
}

#endregion
