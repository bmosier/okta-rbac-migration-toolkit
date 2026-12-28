<#
.SYNOPSIS
    Copies the members of one or more Okta groups into another
    snapshotting every group to CSV first so the change can be
    verified and rolled back.

.DESCRIPTION
    Sync-GroupMembership.ps1 already drives a BULK migration from the CSV output of a
    Compare-*.ps1 run. This script is the self-contained counterpart: you name the
    source group(s) and one target group and it does the whole safe cycle in one run,
    with no prior Compare output required and with a first-class undo:

      1. SNAPSHOT   Both groups' full memberships are captured to CSV before anything
                    is touched (_snapshot_source_pre.csv / _snapshot_target_pre.csv).
                    These are the rollback baseline.
      2. DIFF       The two snapshots are compared user-by-user into _diff_pre.csv,
                    every member classified IN_BOTH / MISSING_FROM_TARGET /
                    ONLY_IN_TARGET, and the intended changes written to _plan.csv.
      3. REPORT     The plan is printed and written to CSV *before* the prompt, so a
                    dry run (or an aborted run) still leaves a complete audit trail.
      4. CONFIRM    You are asked to confirm the exact add/remove counts. Nothing is
                    called until you answer yes AND -Execute was passed.
      5. APPLY      Members are assigned (and, only with -Mirror, unassigned).
      6. VERIFY     After a short settle pause (-VerifyDelaySeconds), the target group
                    is re-read from Okta and diffed again (_snapshot_target_post.csv /
                    _diff_post.csv). Every planned change is confirmed landed, and any
                    DRIFT - a membership change this run did not make - is reported.
                    Okta membership reads are not read-your-writes consistent, so a
                    change that isn't visible yet is re-checked (-VerifyRetries) rather
                    than reported as a failure.

    ROLLBACK: -Rollback replays a previous run's _results.csv in reverse - every user
    this tool ADDED is removed, every user it REMOVED is re-added - then verifies the
    target group matches _snapshot_target_pre.csv again. Because the undo is driven by
    what the run actually DID (not by blindly restoring a snapshot), users who were
    already in the target beforehand are never touched, and re-running a rollback is
    a no-op rather than a second round of damage.

    SAFETY: the script makes NO changes unless you pass -Execute. By default (and
    under -WhatIf) it reports each assignment as WOULD-ADD and writes the full snapshot
    and plan CSVs, but calls nothing. Users whose status is DEPROVISIONED are skipped
    by default because Okta rejects assignment for deactivated users. The target must
    be a native OKTA_GROUP; APP_GROUPs are read-only in Okta, so the run
    stops early rather than failing per user.

    Cmdlets verified against Okta.PowerShell 2.0.2:
      Invoke-OktaListGroups / Get-OktaGroup / Invoke-OktaListGroupUsers
      Add-OktaUserToGroup -GroupId <id> -UserId <id>
      Remove-OktaUserFromGroup -GroupId <id> -UserId <id>

.PARAMETER SourceGroup
    The group(s) to copy members FROM - each either an exact group name
    (case-insensitive) or an Okta group id (00g...). Names are resolved from a single
    up-front group enumeration.

    Accepts a LIST, in which case the memberships are UNIONED: a user in several sources
    is added once, and the SourceGroups column records every source they came from. This
    is how you populate one target from two groups that share the same name - pass both
    ids. Listing the same group twice (or by both name and id) is de-duplicated with a
    warning.

    A NAME that matches more than one group is refused, because silently populating a
    target from one of several same-named groups would under-grant access. The run then
    prints ready-to-paste commands with the ids filled in: one per candidate group, plus
    one unioning them all. See -TargetGroup for the target-side equivalent.

.PARAMETER TargetGroup
    The single group to copy members INTO - exact group name or Okta group id. Must
    resolve to a native OKTA_GROUP unless -AllowNonNativeTarget is passed, and must not
    also appear in -SourceGroup. Only one target is allowed (you can only write into one
    group), so an ambiguous target name yields per-candidate commands and never a union.

.PARAMETER Mirror
    Also REMOVE members that are in the target but in NONE of the source groups, making
    the target an exact mirror of the (unioned) source. Off by default: a copy is purely
    additive, matching Sync-GroupMembership.ps1 (no one is ever removed). Removals are
    rolled back by -Rollback just like additions.

    With several sources this is only safe as ONE run over the full source list - the
    union is what defines "should not be here". Do NOT mirror one source at a time: each
    run would prune the previous run's additions.

.PARAMETER IncludeDeprovisioned
    Attempt to assign users whose Okta status is DEPROVISIONED instead of skipping
    them. Okta will normally reject these.

.PARAMETER Execute
    Perform the membership changes for real. Without it the script is a safe dry run
    that reports WOULD-ADD / WOULD-REMOVE and changes nothing. -WhatIf always wins
    over -Execute.

.PARAMETER Force
    Skip the interactive "apply N changes?" confirmation (for unattended runs). The
    -Execute gate still applies.

.PARAMETER Rollback
    Undo a previous run instead of copying. Reads that run's _results.csv, removes every
    user it ADDED, re-adds every user it REMOVED, then verifies the target group matches
    the run's _snapshot_target_pre.csv again. Needs -Execute to act, like any other
    change.

    With no -InputDirectory it picks the newest run beside this script that actually
    APPLIED something, reporting each dry-run / no-op folder it skips on the way. If
    that run has already been rolled back it stops and says so rather than silently
    reaching further back - undoing a run you didn't name would be a surprise, so pass
    -InputDirectory explicitly to undo an older one.

.PARAMETER InputDirectory
    -Rollback only: the exact run folder to undo. Taken at face value - if it holds no
    _results.csv the rollback stops rather than guessing.

.PARAMETER OutputDirectory
    Where the snapshot / diff / plan / results CSVs are written. Defaults to a
    timestamped group_membership_copy_<stamp> folder beside this script, following the
    repo's "newest beside the script" convention.

.PARAMETER PageSize
    Page size for Okta list calls. Defaults to 200 (Okta's max for these).

.PARAMETER MaxRetries
    Retries on HTTP 429 (rate limit) before giving up; 0 disables.

.PARAMETER ThrottleMilliseconds
    Pause before each Okta call to proactively avoid 429s (try 100-250 on big groups).

.PARAMETER VerifyDelaySeconds
    Seconds to wait after applying changes before reading the target group back to
    verify (default 5). Okta group membership is not read-your-writes consistent, so
    verifying immediately can report a member as missing that really was added. Skipped
    entirely when nothing was applied (dry runs never wait).

.PARAMETER VerifyRetries
    How many extra times to re-read the target if some applied change still isn't
    visible (default 3), waiting -VerifyDelaySeconds before each. Worst-case total wait
    is VerifyDelaySeconds * (VerifyRetries + 1). Drift never triggers a retry - only
    changes this run applied and cannot yet see.

.EXAMPLE
    .\Copy-GroupMembership.ps1 -SourceGroup 'RBAC - Mailsrv Admin' -TargetGroup 'App - Mailsrv - Developer'

    Dry run: snapshots both groups, writes the diff/plan CSVs, reports every member it
    WOULD-ADD, and changes nothing.

.EXAMPLE
    .\Copy-GroupMembership.ps1 -SourceGroup 'RBAC - Mailsrv Admin' -TargetGroup 'App - Mailsrv - Developer' -Execute

    The real copy: same snapshots and report, then prompts for confirmation, applies
    the assignments, and re-diffs to confirm every one landed.

.EXAMPLE
    .\Copy-GroupMembership.ps1 -SourceGroup '00gabc2d34fxg6h7i68','00gzt8xw6v5u4t3s32' -TargetGroup 'App - Vanta' -Execute

    Two same-named source groups unioned into one target in a SINGLE run - so there is
    one rollback baseline covering both, and a member in both sources is added once.
    Prefer this over one run per source: undoing a per-source run would remove members
    the other source still legitimately contributes.

.EXAMPLE
    .\Copy-GroupMembership.ps1 -Rollback -Execute

    Undoes the most recent run in this folder - removes everyone it added - and
    verifies the target group is back to its pre-run snapshot.

.EXAMPLE
    .\Copy-GroupMembership.ps1 -Rollback -InputDirectory .\group_membership_copy_20260729_141230 -Execute

    Undoes one specific run.

.NOTES
    Requires the Okta.PowerShell module (Install-Module Okta.PowerShell) and a token
    with okta.groups.manage (to assign/unassign) and okta.groups.read + okta.users.read
    (to snapshot). Assignment only works on OKTA_GROUP-type groups, which is why
    migration is strictly read-source -> write-target.

    Group rules can re-add a user you remove. If the post-run verification reports
    DRIFT or a rollback leaves users behind, check for a group rule targeting the group
    (Compare-RbacGroupRules.ps1 / Test-GroupRuleAssignment.ps1) before retrying.
#>

[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium', DefaultParameterSetName = 'Copy')]
param(
    [Parameter(Mandatory, ParameterSetName = 'Copy', Position = 0)]
    [ValidateNotNullOrEmpty()]
    [string[]]$SourceGroup,

    # Deliberately NOT positional. -SourceGroup is an array, so with a positional target
    # the natural two-source form ".\Copy-GroupMembership.ps1 00gSrcA 00gSrcB" binds
    # 00gSrcB as the TARGET and copies A's members into a group you meant as a source.
    # Requiring the name means that typo fails on a missing mandatory parameter instead.
    [Parameter(Mandatory, ParameterSetName = 'Copy')]
    [ValidateNotNullOrEmpty()]
    [string]$TargetGroup,

    [Parameter(ParameterSetName = 'Copy')]
    [switch]$Mirror,

    [Parameter(ParameterSetName = 'Copy')]
    [switch]$AllowNonNativeTarget,

    [Parameter(ParameterSetName = 'Copy')]
    [string]$OutputDirectory,

    [Parameter(Mandatory, ParameterSetName = 'Rollback')]
    [switch]$Rollback,

    [Parameter(ParameterSetName = 'Rollback')]
    [string]$InputDirectory,

    [Parameter()]
    [switch]$IncludeDeprovisioned,

    [Parameter()]
    [switch]$Execute,

    [Parameter()]
    [switch]$Force,

    [Parameter()]
    [int]$PageSize = 200,

    [Parameter()]
    [int]$MaxRetries = 5,

    [Parameter()]
    [int]$ThrottleMilliseconds = 0,

    [Parameter()]
    [int]$VerifyDelaySeconds = 5,

    [Parameter()]
    [int]$VerifyRetries = 3
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Captured at script scope so the "re-run with ids" suggestions can echo back exactly
# what this run was invoked with. Read inside functions via $script: - a nested advanced
# function has its OWN $PSCmdlet/$PSBoundParameters, so neither is safe to reach for.
$script:BoundParams = $PSBoundParameters

$isRollback = $PSCmdlet.ParameterSetName -eq 'Rollback'

#region Module / connection ------------------------------------------------------

if (-not (Get-Module -ListAvailable -Name Okta.PowerShell)) {
    throw "Okta.PowerShell module not found. Install it with: Install-Module Okta.PowerShell"
}
Import-Module Okta.PowerShell -ErrorAction Stop

# Turn ON the SDK's built-in rate-limit retry (OFF by default). With MaxRetries > 0 the
# client honors Okta's 'x-rate-limit-reset' header and waits before retrying a 429.
if ($MaxRetries -gt 0 -and (Get-Command Set-OktaConfigurationMaxRetries -ErrorAction SilentlyContinue)) {
    Set-OktaConfigurationMaxRetries -MaxRetries $MaxRetries | Out-Null
}

# Authenticate: same block as the other Okta/groups scripts. Copying membership needs
# okta.groups.manage to write, plus okta.groups.read / okta.users.read to snapshot.
$Configuration = Get-OktaConfiguration
$Configuration.BaseUrl = ''
$Configuration.ClientId = ''
$Configuration.Scope = "okta.groups.manage okta.groups.read okta.users.read"

# Invoke-OktaEstablishAccessToken

#endregion

#region Pagination / retry helpers -----------------------------------------------
# Same helpers as Get-AppRoleGrants.ps1 / New-AppControlGroups.ps1.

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
        # -WithHttpInfo returns an object with Response + Headers.
        $page = if ($null -ne $http -and $http.ContainsKey('Response')) { $http.Response } else { $http }
        foreach ($item in @($page)) { if ($null -ne $item) { $results.Add($item) } }
        $headers = if ($null -ne $http -and $http.ContainsKey('Headers')) { $http.Headers } else { $null }
        $after = Get-NextAfterCursor $headers
    } while ($after)
    return $results
}

function Invoke-OktaCallWithRetry {
    param(
        [Parameter(Mandatory)][string]$FunctionName,
        [hashtable]$Parameters = @{}
    )
    $attempt = 0
    while ($true) {
        if ($ThrottleMilliseconds -gt 0) { Start-Sleep -Milliseconds $ThrottleMilliseconds }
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

#region Group resolution / snapshot ----------------------------------------------

# Enumerated lazily and cached: only a NAME selector needs the full group list, so a
# run driven by two group ids makes no list-groups call at all.
$script:AllGroups = $null

function Get-AllGroupsCached {
    if ($null -eq $script:AllGroups) {
        Write-Host "Retrieving all Okta groups (to resolve group names)..."
        $script:AllGroups = @(Invoke-OktaPaginated -FunctionName 'Invoke-OktaListGroups')
        Write-Host ("  Retrieved {0} group(s)." -f $script:AllGroups.Count)
    }
    return $script:AllGroups
}

function Get-GroupProfileName {
    # StrictMode-safe: a group with no profile/name must not blow up the enumeration.
    param($Group)
    try { return [string]$Group.Profile.Name } catch { return '' }
}

function Get-GroupIdSafe {
    # StrictMode-safe id read, for building error text out of half-formed objects.
    param($Group)
    try { return [string]$Group.Id } catch { return '' }
}

function Get-GroupTypeSafe {
    # StrictMode-safe type read. A function, not an inline (try{}catch{}), because
    # (try ...) in an argument or -f operand position PARSES but fails at runtime -
    # PowerShell reads it as a command named 'try'. Only $(try ...) or an assignment
    # works there, so a named helper keeps every call site correct by construction.
    param($Group)
    try { return [string]$Group.Type } catch { return '' }
}

function Test-IsGroupIdSelector {
    param([string]$Selector)
    return ($Selector -match '^00g[a-zA-Z0-9]{6,}$')
}

function Resolve-GroupSelector {
    <#
    .SYNOPSIS
        Resolves one group name or id to a single Okta group object.
    .DESCRIPTION
        Returns the group, or $null when the NAME is ambiguous - the caller collects
        those and reports them together via Write-AmbiguousSelectorReport, so one run
        surfaces every ambiguity instead of making the user rediscover them one at a
        time. A name that matches nothing is still a hard throw: there is no
        disambiguation to offer.
    #>
    param(
        [Parameter(Mandatory)][string]$Selector,
        [Parameter(Mandatory)][string]$Role,   # canonical 'source' / 'target'
        # How to name this selector in messages, e.g. 'source #2 of 3'. With several
        # sources, "no group is named X (the source group)" wouldn't say WHICH element
        # was the typo. Defaults to $Role for the single-selector cases.
        [Parameter()][string]$RoleLabel,
        # Optional List to append ambiguities to (a List is already a reference type, so
        # no [ref] needed). Omit it - as -Rollback does, resolving the target by id from
        # the results CSV - and an ambiguous name simply throws as it always did.
        [Parameter()]$AmbiguousOut
    )

    if (-not $RoleLabel) { $RoleLabel = $Role }

    if (Test-IsGroupIdSelector $Selector) {
        try {
            $g = Invoke-OktaCallWithRetry -FunctionName 'Get-OktaGroup' -Parameters @{ GroupId = $Selector }
        }
        catch {
            throw ("Could not read the {0} group by id '{1}': {2}" -f $RoleLabel, $Selector, $_.Exception.Message)
        }
        if (-not $g) { throw "The $RoleLabel group id '$Selector' returned nothing." }
        return $g
    }

    $matched = @(Get-AllGroupsCached | Where-Object { (Get-GroupProfileName $_) -eq $Selector })
    if ($matched.Count -eq 0) {
        throw ("No Okta group is named '{0}' (the {1} selector). Names must match exactly (case-insensitive); pass the 00g... group id instead if you meant a specific group." -f $Selector, $RoleLabel)
    }
    if ($matched.Count -gt 1) {
        if ($null -eq $AmbiguousOut) {
            $ids = (@($matched | ForEach-Object { Get-GroupIdSafe $_ })) -join ', '
            throw ("The name '{0}' ({1}) matches {2} groups (ids: {3}). Pass the 00g... group id to disambiguate." -f $Selector, $RoleLabel, $matched.Count, $ids)
        }
        $AmbiguousOut.Add([PSCustomObject]@{
            Role     = $Role
            Selector = $Selector
            Groups   = $matched
        })
        return $null
    }
    return $matched[0]
}

function Format-PowerShellLiteral {
    # Single-quoted PowerShell literal; embedded single quotes are doubled.
    param([string]$Value)
    return "'" + ($Value -replace "'", "''") + "'"
}

function Format-PassthroughArguments {
    <#
    .SYNOPSIS
        Re-renders the arguments this run was invoked with, minus the named ones.
    .DESCRIPTION
        So a suggested command is genuinely re-runnable: whatever else the caller passed
        (-Execute, -Mirror, -VerifyDelaySeconds 10, ...) is preserved verbatim rather
        than silently dropped, which would otherwise turn a real run into a dry run.
    #>
    param([string[]]$Exclude = @())

    $parts = [System.Collections.Generic.List[string]]::new()
    foreach ($name in ($script:BoundParams.Keys | Sort-Object)) {
        if ($Exclude -contains $name) { continue }
        $value = $script:BoundParams[$name]

        if ($value -is [System.Management.Automation.SwitchParameter]) {
            if ($value.IsPresent) { $parts.Add("-$name") }
            continue
        }
        if ($null -eq $value) { continue }
        if ($value -is [string]) { $parts.Add("-$name " + (Format-PowerShellLiteral $value)); continue }
        if ($value -is [array]) {
            $rendered = @($value | ForEach-Object { Format-PowerShellLiteral ([string]$_) }) -join ','
            $parts.Add("-$name $rendered")
            continue
        }
        # ints, bools and anything else: emit unquoted.
        $parts.Add("-$name $value")
    }
    return ($parts -join ' ')
}

function Write-AmbiguousSelectorReport {
    <#
    .SYNOPSIS
        Reports every ambiguous name and prints ready-to-paste commands using ids.
    .DESCRIPTION
        For an ambiguous SOURCE: one command per candidate group, plus one command that
        unions them all (a copy can legitimately draw from several groups). For an
        ambiguous TARGET: per-candidate commands only - you can only write into one
        group, so a union target is meaningless and is never offered.

        Unambiguous selectors are pinned to their resolved ids in the suggestions too,
        so the re-run needs no name lookup and cannot drift onto a different group.
    #>
    param(
        [Parameter(Mandatory)]$Ambiguities,
        [Parameter(Mandatory)]$ResolvedSourceIds,   # ids for the sources that DID resolve
        [Parameter(Mandatory)][string]$TargetToken  # resolved target id, or its raw selector
    )

    $scriptName = '.\' + (Split-Path -Leaf $PSCommandPath)
    $tail = Format-PassthroughArguments -Exclude @('SourceGroup', 'TargetGroup')

    Write-Host ""
    Write-Host "=== AMBIGUOUS GROUP NAME(S) - nothing was changed ===" -ForegroundColor Red

    foreach ($a in $Ambiguities) {
        Write-Host ""
        Write-Host ("{0} name '{1}' matches {2} Okta groups:" -f $a.Role.ToUpperInvariant(), $a.Selector, @($a.Groups).Count) -ForegroundColor Yellow
        $i = 0
        foreach ($g in $a.Groups) {
            $i++
            $gType = try { [string]$g.Type } catch { '?' }
            Write-Host ("  [{0}] {1}  {2}" -f $i, (Get-GroupIdSafe $g), $gType) -ForegroundColor Yellow
        }
    }

    # A target ambiguity must be settled first - every suggested command needs exactly
    # one concrete target - so it drives the suggestions when both sides are ambiguous.
    $targetAmbiguity = @($Ambiguities | Where-Object { $_.Role -eq 'target' }) | Select-Object -First 1
    $sourceAmbiguities = @($Ambiguities | Where-Object { $_.Role -eq 'source' })

    # Union of every source id we know about: the ones that resolved, plus every
    # candidate of each ambiguous source name.
    $allSourceIds = [System.Collections.Generic.List[string]]::new()
    foreach ($id in $ResolvedSourceIds) { if ($id) { $allSourceIds.Add($id) } }
    foreach ($a in $sourceAmbiguities) {
        foreach ($g in $a.Groups) { $id = Get-GroupIdSafe $g; if ($id) { $allSourceIds.Add($id) } }
    }
    $sourceUnionToken = (@($allSourceIds) | ForEach-Object { Format-PowerShellLiteral $_ }) -join ','

    Write-Host ""
    Write-Host "Re-run with group ids instead of the ambiguous name(s):" -ForegroundColor Cyan

    if ($targetAmbiguity) {
        Write-Host "  (the TARGET is ambiguous - pick exactly one; a union target is impossible)" -ForegroundColor DarkGray
        $i = 0
        foreach ($g in $targetAmbiguity.Groups) {
            $i++
            $tid = Get-GroupIdSafe $g
            Write-Host ""
            Write-Host ("  # target [{0}] {1}" -f $i, $tid) -ForegroundColor DarkGray
            Write-Host ("  {0} -SourceGroup {1} -TargetGroup {2}{3}" -f $scriptName, $sourceUnionToken, (Format-PowerShellLiteral $tid), $(if ($tail) { " $tail" } else { '' }))
        }
        if ($sourceAmbiguities.Count -gt 0) {
            Write-Host ""
            Write-Host ("  NOTE: the source name(s) are ambiguous too - the commands above UNION all {0} source group(s). Drop ids from -SourceGroup to narrow it." -f $allSourceIds.Count) -ForegroundColor DarkYellow
        }
        return
    }

    # Target is fine: offer one command per candidate source, then the union.
    foreach ($a in $sourceAmbiguities) {
        $i = 0
        foreach ($g in $a.Groups) {
            $i++
            $sid = Get-GroupIdSafe $g
            # Substitute this candidate for the ambiguous name, keeping the other sources.
            $tokens = [System.Collections.Generic.List[string]]::new()
            foreach ($id in $ResolvedSourceIds) { if ($id) { $tokens.Add((Format-PowerShellLiteral $id)) } }
            $tokens.Add((Format-PowerShellLiteral $sid))
            Write-Host ""
            Write-Host ("  # '{0}' [{1}] only  ->  {2}" -f $a.Selector, $i, $sid) -ForegroundColor DarkGray
            Write-Host ("  {0} -SourceGroup {1} -TargetGroup {2}{3}" -f $scriptName, ($tokens -join ','), (Format-PowerShellLiteral $TargetToken), $(if ($tail) { " $tail" } else { '' }))
        }
    }

    Write-Host ""
    Write-Host ("  # ALL {0} source group(s), unioned into the one target" -f $allSourceIds.Count) -ForegroundColor DarkGray
    Write-Host ("  {0} -SourceGroup {1} -TargetGroup {2}{3}" -f $scriptName, $sourceUnionToken, (Format-PowerShellLiteral $TargetToken), $(if ($tail) { " $tail" } else { '' })) -ForegroundColor Green
}

function Get-GroupMemberRecords {
    <#
    .SYNOPSIS
        Returns a normalized member list for a single Okta group id.
        Same shape as Compare-OktaADGroups.ps1 so the CSVs line up.
    #>
    param([Parameter(Mandatory)][string]$GroupId)

    $users = Invoke-OktaPaginated -FunctionName 'Invoke-OktaListGroupUsers' -Parameters @{ GroupId = $GroupId }

    foreach ($u in $users) {
        $p = $u.Profile
        [PSCustomObject]@{
            UserId    = [string]$u.Id
            Login     = $p.Login
            Email     = $p.Email
            FirstName = $p.FirstName
            LastName  = $p.LastName
            Status    = $u.Status
        }
    }
}

function New-GroupSnapshot {
    <#
    .SYNOPSIS
        Reads a group's membership and returns snapshot rows plus a UserId index.
    #>
    param(
        [Parameter(Mandatory)]$Group,
        [Parameter(Mandatory)][ValidateSet('Source', 'Target')][string]$Side,
        [Parameter(Mandatory)][ValidateSet('PRE', 'POST')][string]$Phase
    )

    $groupId   = [string]$Group.Id
    $groupName = Get-GroupProfileName $Group
    $groupType = try { [string]$Group.Type } catch { '' }
    $capturedUtc = (Get-Date).ToUniversalTime().ToString('o')

    Write-Host ("Snapshotting {0} group '{1}' ({2})..." -f $Side.ToLowerInvariant(), $groupName, $groupId)
    $members = @(Get-GroupMemberRecords -GroupId $groupId)
    Write-Host ("  {0} member(s)." -f $members.Count)

    $rows = [System.Collections.Generic.List[object]]::new()
    # Ordinal-ignore-case because Okta ids are opaque and case-stable; this only guards
    # against a hand-edited CSV differing in case from the API.
    $index = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::OrdinalIgnoreCase)

    foreach ($m in $members) {
        $row = [PSCustomObject]@{
            Side        = $Side
            Phase       = $Phase
            GroupName   = $groupName
            GroupId     = $groupId
            GroupType   = $groupType
            UserId      = $m.UserId
            Login       = $m.Login
            Email       = $m.Email
            FirstName   = $m.FirstName
            LastName    = $m.LastName
            UserStatus  = $m.Status
            CapturedUtc = $capturedUtc
        }
        $rows.Add($row)
        if (-not $index.ContainsKey($m.UserId)) { $index[$m.UserId] = $row }
    }

    return [PSCustomObject]@{
        GroupId   = $groupId
        GroupName = $groupName
        GroupType = $groupType
        Rows      = $rows
        Index     = $index
    }
}

function New-UnionSourceSnapshot {
    <#
    .SYNOPSIS
        Snapshots every source group and unions their memberships into one view.
    .DESCRIPTION
        A member present in several sources yields exactly ONE entry in the index - so
        the plan holds one row and Okta is called once - while SourceGroups records every
        group they came from, for traceability (same column convention as
        Sync-GroupMembership.ps1's collision case).

        The returned object is shape-compatible with New-GroupSnapshot, so
        Compare-Membership treats one source and fifty identically. GroupName/GroupId
        carry a combined label for a multi-source run and the plain values for a single
        source, so single-source CSVs are byte-identical to before this feature existed.
    #>
    param([Parameter(Mandatory)]$Groups)

    $groups = @($Groups)
    $rows  = [System.Collections.Generic.List[object]]::new()
    $index = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::OrdinalIgnoreCase)
    # UserId -> the source group names holding them, in the order the sources were given.
    $origins = [System.Collections.Generic.Dictionary[string, System.Collections.Generic.List[string]]]::new([System.StringComparer]::OrdinalIgnoreCase)

    foreach ($g in $groups) {
        $snap = New-GroupSnapshot -Group $g -Side 'Source' -Phase 'PRE'
        # Provenance is labelled "Name (id)" and de-duplicated on the ID, never the name.
        # The whole reason this feature exists is same-named groups: keying on name would
        # collapse 'X (00gA)' and 'X (00gB)' into one entry and lose the fact that a
        # member is in BOTH - the exact thing the column is here to record.
        $origin = "{0} ({1})" -f $snap.GroupName, $snap.GroupId
        foreach ($row in $snap.Rows) {
            # Keep every per-group row: the source snapshot CSV is the record of which
            # group each member was read from, and it is the rollback-side evidence.
            $rows.Add($row)
            if (-not $origins.ContainsKey($row.UserId)) {
                $origins[$row.UserId] = [System.Collections.Generic.List[string]]::new()
            }
            if (-not $origins[$row.UserId].Contains($origin)) {
                $origins[$row.UserId].Add($origin)
            }
            # First source wins for the identity columns; all sources are listed below.
            if (-not $index.ContainsKey($row.UserId)) { $index[$row.UserId] = $row }
        }
    }

    # Stamp the origin list onto each indexed member. Add-Member because the snapshot
    # rows are built by New-GroupSnapshot and don't carry SourceGroups natively.
    foreach ($userId in @($index.Keys)) {
        $joined = ($origins[$userId] -join '; ')
        $rec = $index[$userId]
        if ($rec.PSObject.Properties['SourceGroups']) { $rec.SourceGroups = $joined }
        else { $rec | Add-Member -NotePropertyName 'SourceGroups' -NotePropertyValue $joined -Force }
    }

    $names = @($groups | ForEach-Object { Get-GroupProfileName $_ })
    $ids   = @($groups | ForEach-Object { Get-GroupIdSafe $_ })

    return [PSCustomObject]@{
        # Single source: the plain values, so nothing about existing output changes.
        # Multiple: a combined label, with the full list available in Groups/Rows.
        GroupName  = if ($groups.Count -eq 1) { $names[0] } else { ($names -join '; ') }
        GroupId    = if ($groups.Count -eq 1) { $ids[0] }   else { ($ids -join '; ') }
        GroupType  = if ($groups.Count -eq 1) { (Get-GroupTypeSafe ) } else { 'MULTIPLE' }
        GroupNames = $names
        GroupIds   = $ids
        Groups     = $groups
        Rows       = $rows
        Index      = $index
    }
}

function Export-Snapshot {
    # -WhatIf:$false throughout: the snapshot/diff/plan CSVs are the audit trail and
    # the rollback baseline, so they must be written even on a dry run (Export-Csv
    # otherwise inherits the -WhatIf preference and would silently write nothing).
    param(
        [Parameter(Mandatory)]$Rows,
        [Parameter(Mandatory)][string]$Path
    )
    @($Rows) | Export-Csv -LiteralPath $Path -NoTypeInformation -Encoding UTF8 -WhatIf:$false
}

#endregion

#region Diff ---------------------------------------------------------------------

function Compare-Membership {
    <#
    .SYNOPSIS
        Diffs a source and target snapshot into one row per distinct member.
    .DESCRIPTION
        Status values match the Compare-*.ps1 vocabulary so these CSVs read the same
        way as the rest of the repo's migration output:
          IN_BOTH             already captured in the target
          MISSING_FROM_TARGET in the source only - the users to copy
          ONLY_IN_TARGET      extra target members (left alone unless -Mirror)
    #>
    param(
        [Parameter(Mandatory)]$SourceSnapshot,
        [Parameter(Mandatory)]$TargetSnapshot,
        [Parameter(Mandatory)][ValidateSet('PRE', 'POST')][string]$Phase
    )

    $allIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($id in $SourceSnapshot.Index.Keys) { [void]$allIds.Add($id) }
    foreach ($id in $TargetSnapshot.Index.Keys) { [void]$allIds.Add($id) }

    $rows = [System.Collections.Generic.List[object]]::new()
    foreach ($id in $allIds) {
        $inSource = $SourceSnapshot.Index.ContainsKey($id)
        $inTarget = $TargetSnapshot.Index.ContainsKey($id)
        # Prefer the source record for identity columns - it is the authority for who
        # is being migrated - and fall back to the target for ONLY_IN_TARGET members.
        $m = if ($inSource) { $SourceSnapshot.Index[$id] } else { $TargetSnapshot.Index[$id] }

        $status = if ($inSource -and $inTarget) { 'IN_BOTH' }
                  elseif ($inSource)            { 'MISSING_FROM_TARGET' }
                  else                          { 'ONLY_IN_TARGET' }

        # Which specific source group(s) this member came from. Only the unioned source
        # snapshot carries it, and never for an ONLY_IN_TARGET member (they came from no
        # source), so read it defensively - StrictMode is on.
        $sourceGroups = ''
        if ($inSource -and $m.PSObject.Properties['SourceGroups']) { $sourceGroups = [string]$m.SourceGroups }

        $rows.Add([PSCustomObject]@{
            Phase           = $Phase
            SourceGroupName = $SourceSnapshot.GroupName
            SourceGroupId   = $SourceSnapshot.GroupId
            SourceGroups    = $sourceGroups
            TargetGroupName = $TargetSnapshot.GroupName
            TargetGroupId   = $TargetSnapshot.GroupId
            UserId          = $id
            Login           = $m.Login
            Email           = $m.Email
            FirstName       = $m.FirstName
            LastName        = $m.LastName
            UserStatus      = $m.UserStatus
            InSource        = $inSource
            InTarget        = $inTarget
            Status          = $status
        })
    }

    return @($rows | Sort-Object Status, Login)
}

function Write-DiffSummary {
    param(
        [Parameter(Mandatory)]$DiffRows,
        [Parameter(Mandatory)][string]$Title
    )
    $inBoth   = @($DiffRows | Where-Object { $_.Status -eq 'IN_BOTH' }).Count
    $missing  = @($DiffRows | Where-Object { $_.Status -eq 'MISSING_FROM_TARGET' }).Count
    $onlyTgt  = @($DiffRows | Where-Object { $_.Status -eq 'ONLY_IN_TARGET' }).Count

    Write-Host ""
    Write-Host $Title
    Write-Host ("  IN_BOTH             {0}" -f $inBoth)
    Write-Host ("  MISSING_FROM_TARGET {0}" -f $missing) -ForegroundColor $(if ($missing -gt 0) { 'Yellow' } else { 'DarkGray' })
    Write-Host ("  ONLY_IN_TARGET      {0}" -f $onlyTgt)
}

#endregion

#region Apply --------------------------------------------------------------------

function Invoke-MembershipChange {
    <#
    .SYNOPSIS
        Applies one planned ADD / REMOVE and returns the result record.
    .DESCRIPTION
        Honors, in order: the DEPROVISIONED skip, -WhatIf/-Confirm (ShouldProcess),
        and the -Execute arming switch. Failures are captured per user rather than
        aborting the batch, so one bad user can't strand the rest half-migrated - the
        results CSV records exactly what happened either way.
    #>
    param(
        [Parameter(Mandatory)][ValidateSet('ADD', 'REMOVE')][string]$Action,
        [Parameter(Mandatory)][string]$GroupId,
        [Parameter(Mandatory)][string]$GroupName,
        [Parameter(Mandatory)]$Member,
        [Parameter(Mandatory)][string]$Reason,

        # Rollback's re-add leg: the user WAS in the group before this tool removed
        # them, so restore them regardless of status rather than silently skipping.
        [switch]$AllowDeprovisioned
    )

    $userId     = [string]$Member.UserId
    $login      = if ($Member.PSObject.Properties['Login']) { $Member.Login } else { '' }
    $userStatus = if ($Member.PSObject.Properties['UserStatus']) { $Member.UserStatus } else { '' }
    $userLabel  = if ($login) { $login } else { $userId }

    $record = [PSCustomObject]@{
        Action      = $Action
        Reason      = $Reason
        GroupName   = $GroupName
        GroupId     = $GroupId
        UserId      = $userId
        Login       = $login
        Email       = if ($Member.PSObject.Properties['Email']) { $Member.Email } else { '' }
        UserStatus  = $userStatus
        # Which source group(s) this member came from, for traceability in a multi-source
        # run (same column convention as Sync-GroupMembership.ps1).
        SourceGroups = if ($Member.PSObject.Properties['SourceGroups']) { $Member.SourceGroups } else { '' }
        Result      = $null
        Error       = ''
        VerifiedPost = 'NOT_CHECKED'
    }

    # Okta rejects assignment for deactivated users; skip rather than collect failures.
    # Removal of a deprovisioned user is still allowed - it is the safe direction.
    if ($Action -eq 'ADD' -and $userStatus -eq 'DEPROVISIONED' -and -not $IncludeDeprovisioned -and -not $AllowDeprovisioned) {
        Write-Host ("  SKIP  {0} (DEPROVISIONED)" -f $userLabel) -ForegroundColor DarkYellow
        $record.Result = 'SKIPPED_DEPROVISIONED'
        return $record
    }

    $description = if ($Action -eq 'ADD') {
        "user '{0}' -> group '{1}' ({2})" -f $userLabel, $GroupName, $GroupId
    }
    else {
        "user '{0}' <- REMOVE from group '{1}' ({2})" -f $userLabel, $GroupName, $GroupId
    }
    $operation = if ($Action -eq 'ADD') { 'Assign to Okta group' } else { 'Unassign from Okta group' }

    if (-not $PSCmdlet.ShouldProcess($description, $operation)) {
        $record.Result = 'WHATIF'
        return $record
    }

    try {
        if ($Execute) {
            if ($Action -eq 'ADD') {
                # Verified for Okta.PowerShell 2.0.2: Add-OktaUserToGroup -GroupId -UserId.
                Invoke-OktaCallWithRetry -FunctionName 'Add-OktaUserToGroup' -Parameters @{ GroupId = $GroupId; UserId = $userId } | Out-Null
                Write-Host ("  ADDED {0}" -f $userLabel) -ForegroundColor Green
                $record.Result = 'ADDED'
            }
            else {
                # Verified for Okta.PowerShell 2.0.2: Remove-OktaUserFromGroup -GroupId -UserId.
                Invoke-OktaCallWithRetry -FunctionName 'Remove-OktaUserFromGroup' -Parameters @{ GroupId = $GroupId; UserId = $userId } | Out-Null
                Write-Host ("  REMOVED {0}" -f $userLabel) -ForegroundColor Magenta
                $record.Result = 'REMOVED'
            }
        }
        else {
            # Safe default: without -Execute, make no changes and report honestly.
            if ($Action -eq 'ADD') {
                Write-Host ("  WOULD-ADD {0} (re-run with -Execute to apply)" -f $userLabel) -ForegroundColor Cyan
                $record.Result = 'WOULDADD_DISABLED'
            }
            else {
                Write-Host ("  WOULD-REMOVE {0} (re-run with -Execute to apply)" -f $userLabel) -ForegroundColor Cyan
                $record.Result = 'WOULDREMOVE_DISABLED'
            }
        }
    }
    catch {
        Write-Warning ("  FAILED {0} ({1}): {2}" -f $userLabel, $Action, $_.Exception.Message)
        $record.Result = 'FAILED'
        $record.Error  = $_.Exception.Message
    }

    return $record
}

function Confirm-Apply {
    <#
    .SYNOPSIS
        The batch-level "are you sure" gate, shown once with the real counts.
    .DESCRIPTION
        Only prompts when the run is actually about to change something (-Execute and
        not -WhatIf) - a dry run should never stop to ask. -Force skips it.
    #>
    param(
        [Parameter(Mandatory)][int]$AddCount,
        [Parameter(Mandatory)][int]$RemoveCount,
        [Parameter(Mandatory)][string]$TargetName,
        [Parameter(Mandatory)][string]$Verb
    )

    if (-not $Execute -or $WhatIfPreference) { return $true }
    if ($Force) {
        Write-Host "-Force supplied; skipping the interactive confirmation." -ForegroundColor DarkYellow
        return $true
    }

    $query = "{0}: apply {1} addition(s) and {2} removal(s) to Okta group '{3}'?" -f $Verb, $AddCount, $RemoveCount, $TargetName
    $caption = 'Confirm Okta group membership changes'
    return $PSCmdlet.ShouldContinue($query, $caption)
}

#endregion

#region Verification -------------------------------------------------------------

function Test-AppliedChanges {
    <#
    .SYNOPSIS
        Re-reads the target group and confirms every applied change actually landed.
    .DESCRIPTION
        Stamps VerifiedPost on each result record (TRUE / FALSE / N/A) and reports
        DRIFT: members the post-snapshot has (or lacks) that this run cannot account
        for. Drift usually means a group rule or another admin changed the group while
        we ran - worth knowing before signing the migration off.
    #>
    param(
        [Parameter(Mandatory)]$Results,
        [Parameter(Mandatory)]$TargetPreSnapshot,
        [Parameter(Mandatory)]$TargetPostSnapshot
    )

    $applied   = @($Results | Where-Object { $_.Result -in @('ADDED', 'REMOVED') })
    $verified  = 0
    $unverified = [System.Collections.Generic.List[object]]::new()

    foreach ($r in $Results) {
        if ($r.Result -eq 'ADDED') {
            $present = $TargetPostSnapshot.Index.ContainsKey($r.UserId)
            $r.VerifiedPost = if ($present) { 'TRUE' } else { 'FALSE' }
            if ($present) { $verified++ } else { $unverified.Add($r) }
        }
        elseif ($r.Result -eq 'REMOVED') {
            $absent = -not $TargetPostSnapshot.Index.ContainsKey($r.UserId)
            $r.VerifiedPost = if ($absent) { 'TRUE' } else { 'FALSE' }
            if ($absent) { $verified++ } else { $unverified.Add($r) }
        }
        else {
            # Nothing was called for this row, so there is nothing to verify.
            $r.VerifiedPost = 'N/A'
        }
    }

    # Expected post-state = pre-state, plus what we added, minus what we removed.
    $expected = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($id in $TargetPreSnapshot.Index.Keys) { [void]$expected.Add($id) }
    foreach ($r in $Results) {
        if ($r.Result -eq 'ADDED')   { [void]$expected.Add($r.UserId) }
        if ($r.Result -eq 'REMOVED') { [void]$expected.Remove($r.UserId) }
    }

    $driftAdded   = @($TargetPostSnapshot.Index.Keys | Where-Object { -not $expected.Contains($_) })
    $driftRemoved = @($expected | Where-Object { -not $TargetPostSnapshot.Index.ContainsKey($_) })

    return [PSCustomObject]@{
        AppliedCount    = $applied.Count
        VerifiedCount   = $verified
        Unverified      = $unverified
        DriftAddedIds   = $driftAdded
        DriftRemovedIds = $driftRemoved
    }
}

function Get-SettledTargetSnapshot {
    <#
    .SYNOPSIS
        Pauses for Okta to settle, then re-reads the target group until every applied
        change is visible (or the retries run out).
    .DESCRIPTION
        Okta group membership is NOT read-your-writes consistent: a snapshot taken
        immediately after a successful assignment can still omit the new member, which
        surfaces as a false "NOT confirmed" even though every call succeeded and every
        user really was added. So wait -VerifyDelaySeconds before the first read, and if
        anything is still not visible, re-read up to -VerifyRetries more times before
        believing it. Worst-case wait is VerifyDelaySeconds * (VerifyRetries + 1).

        Only *unverified applied changes* justify another read. Drift is a real finding
        about someone else's write, not propagation lag, so it never triggers a retry.
    #>
    param(
        [Parameter(Mandatory)]$Group,
        [Parameter(Mandatory)]$Results,
        [Parameter(Mandatory)]$TargetPreSnapshot
    )

    $applied = @($Results | Where-Object { $_.Result -in @('ADDED', 'REMOVED') }).Count

    # Nothing was written (dry run, -WhatIf, or a no-op), so there is nothing to wait
    # for - never make a dry run sit through the settle delay.
    if ($applied -eq 0) {
        $snap = New-GroupSnapshot -Group $Group -Side 'Target' -Phase 'POST'
        return [PSCustomObject]@{
            Snapshot     = $snap
            Verification = Test-AppliedChanges -Results $Results -TargetPreSnapshot $TargetPreSnapshot -TargetPostSnapshot $snap
            Attempts     = 1
        }
    }

    $attempt = 0
    $snap = $null
    $verification = $null
    while ($true) {
        $attempt++
        if ($VerifyDelaySeconds -gt 0) {
            Write-Host ("  Waiting {0}s for Okta to propagate the change before verifying..." -f $VerifyDelaySeconds) -ForegroundColor DarkGray
            Start-Sleep -Seconds $VerifyDelaySeconds
        }

        $snap = New-GroupSnapshot -Group $Group -Side 'Target' -Phase 'POST'
        $verification = Test-AppliedChanges -Results $Results -TargetPreSnapshot $TargetPreSnapshot -TargetPostSnapshot $snap

        $pending = @($verification.Unverified).Count
        if ($pending -eq 0) {
            if ($attempt -gt 1) {
                Write-Host ("  All changes visible after {0} read(s)." -f $attempt) -ForegroundColor DarkGray
            }
            break
        }
        if ($attempt -gt $VerifyRetries) {
            Write-Warning ("  {0} change(s) still not visible after {1} read(s) over ~{2}s." -f $pending, $attempt, ($VerifyDelaySeconds * $attempt))
            break
        }
        Write-Host ("  {0} change(s) not visible yet - re-reading the group (attempt {1} of {2})..." -f $pending, ($attempt + 1), ($VerifyRetries + 1)) -ForegroundColor DarkYellow
    }

    return [PSCustomObject]@{ Snapshot = $snap; Verification = $verification; Attempts = $attempt }
}

function Write-VerificationReport {
    param([Parameter(Mandatory)]$Verification)

    Write-Host ""
    Write-Host "Post-change verification (target group re-read from Okta):"
    Write-Host ("  Changes applied:  {0}" -f $Verification.AppliedCount)
    Write-Host ("  Confirmed landed: {0}" -f $Verification.VerifiedCount) -ForegroundColor Green

    if (@($Verification.Unverified).Count -gt 0) {
        Write-Warning ("  NOT confirmed:    {0} - these calls reported success but the change is not visible:" -f @($Verification.Unverified).Count)
        foreach ($u in $Verification.Unverified) {
            $label = if ($u.Login) { $u.Login } else { $u.UserId }
            Write-Warning ("    {0} ({1} {2})" -f $label, $u.Action, $u.UserId)
        }
    }

    $driftAdd = @($Verification.DriftAddedIds).Count
    $driftDel = @($Verification.DriftRemovedIds).Count
    if ($driftAdd -gt 0 -or $driftDel -gt 0) {
        Write-Warning ("  DRIFT: {0} unexpected member(s) present, {1} unexpectedly gone - the group changed outside this run (group rule? another admin?)." -f $driftAdd, $driftDel)
        foreach ($id in $Verification.DriftAddedIds)   { Write-Warning ("    unexpected member:  {0}" -f $id) }
        foreach ($id in $Verification.DriftRemovedIds) { Write-Warning ("    unexpectedly gone:  {0}" -f $id) }
    }
    else {
        Write-Host "  No drift: the target's membership is exactly the pre-state plus this run's changes." -ForegroundColor DarkGray
    }
}

#endregion

#region Copy mode ----------------------------------------------------------------

function Invoke-CopyMode {

    if (-not $OutputDirectory) {
        # The stamp is per-second, so two runs in the same second would otherwise share a
        # folder and the second would overwrite the first's rollback baseline. Suffix
        # until the name is free - a run's snapshots must never be clobbered.
        $stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
        $base  = Join-Path $PSScriptRoot ("group_membership_copy_{0}" -f $stamp)
        $OutputDirectory = $base
        $suffix = 2
        while (Test-Path -LiteralPath $OutputDirectory) {
            $OutputDirectory = "{0}_{1}" -f $base, $suffix
            $suffix++
        }
    }
    elseif (Test-Path -LiteralPath (Join-Path $OutputDirectory '_results.csv')) {
        # An explicit -OutputDirectory is honored as given, but say so out loud: that
        # existing _results.csv is a previous run's undo record.
        Write-Warning ("{0} already contains a _results.csv from an earlier run; it will be overwritten and that run will no longer be rollback-able." -f $OutputDirectory)
    }
    if (-not (Test-Path -LiteralPath $OutputDirectory)) {
        New-Item -ItemType Directory -Path $OutputDirectory -Force -WhatIf:$false | Out-Null
    }

    #--- Resolve every source, plus the target -----------------------------------
    # Ambiguous NAMES are collected rather than thrown on, so a run reports every
    # ambiguity at once (with re-runnable commands) instead of one per attempt.
    $ambiguous = [System.Collections.Generic.List[object]]::new()

    $srcGroups = [System.Collections.Generic.List[object]]::new()
    $seenSourceIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $selectorList = @(@($SourceGroup) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    $selectorIndex = 0
    foreach ($selector in $selectorList) {
        $selectorIndex++
        $roleLabel = if ($selectorList.Count -eq 1) { 'source' } else { "source #$selectorIndex of $($selectorList.Count)" }
        $g = Resolve-GroupSelector -Selector $selector -Role 'source' -RoleLabel $roleLabel -AmbiguousOut $ambiguous
        if ($null -eq $g) { continue }   # ambiguous; recorded above
        $gid = Get-GroupIdSafe $g
        # The same group named twice (or by both name and id) must not be snapshotted
        # twice - it would double the source rows and skew the member counts.
        if (-not $seenSourceIds.Add($gid)) {
            Write-Warning ("Source '{0}' resolves to {1}, which is already in the source list - ignoring the duplicate." -f $selector, $gid)
            continue
        }
        $srcGroups.Add($g)
    }

    $tgtGroup = Resolve-GroupSelector -Selector $TargetGroup -Role 'target' -AmbiguousOut $ambiguous

    if ($ambiguous.Count -gt 0) {
        $targetToken = if ($null -ne $tgtGroup) { Get-GroupIdSafe $tgtGroup } else { $TargetGroup }
        Write-AmbiguousSelectorReport -Ambiguities $ambiguous -ResolvedSourceIds @($seenSourceIds) -TargetToken $targetToken
        throw ("{0} group name(s) matched more than one Okta group. Nothing was changed - re-run with the group ids shown above." -f $ambiguous.Count)
    }

    if ($srcGroups.Count -eq 0) { throw "No source groups resolved. Nothing to copy." }

    $tgtId = Get-GroupIdSafe $tgtGroup
    # Copying a group into itself is a no-op at best; if it is one of several sources the
    # user almost certainly named the wrong group, so refuse either way.
    if ($seenSourceIds.Contains($tgtId)) {
        if ($srcGroups.Count -eq 1) {
            throw ("Source and target resolve to the same group ({0}). Nothing to copy." -f $tgtId)
        }
        throw ("The target group ({0}) is also one of the {1} source groups. Nothing to copy - remove it from -SourceGroup." -f $tgtId, $srcGroups.Count)
    }

    # StrictMode-safe type reads: a group object missing .Type must not abort the run.
    $tgtType = try { [string]$tgtGroup.Type } catch { '' }
    # AD-mastered APP_GROUPs are read-only in Okta - fail fast with the reason instead
    # of letting every single assignment fail one by one.
    if ($tgtType -ne 'OKTA_GROUP' -and -not $AllowNonNativeTarget) {
        throw ("Target group '{0}' is type '{1}', not OKTA_GROUP. Membership of app-sourced groups is managed by their source and cannot be written through Okta. Pass -AllowNonNativeTarget only if you are certain this one is writable." -f (Get-GroupProfileName $tgtGroup), $tgtType)
    }

    Write-Host ""
    if ($srcGroups.Count -eq 1) {
        $only = $srcGroups[0]
        Write-Host ("Source: '{0}' ({1}, {2})" -f (Get-GroupProfileName $only), (Get-GroupIdSafe $only), (Get-GroupTypeSafe ))
    }
    else {
        Write-Host ("Source: {0} groups, UNIONED -" -f $srcGroups.Count) -ForegroundColor Cyan
        foreach ($g in $srcGroups) {
            Write-Host ("          '{0}' ({1}, {2})" -f (Get-GroupProfileName $g), (Get-GroupIdSafe $g), (Get-GroupTypeSafe ))
        }
    }
    Write-Host ("Target: '{0}' ({1}, {2})" -f (Get-GroupProfileName $tgtGroup), $tgtId, $tgtType)
    Write-Host ("Mode:   {0}" -f $(if ($Mirror) { 'MIRROR (adds + removes)' } else { 'COPY (additive only)' }))
    if ($Mirror -and $srcGroups.Count -gt 1) {
        Write-Host "        -Mirror prunes only members present in NONE of the source groups." -ForegroundColor DarkYellow
    }
    Write-Host ("Output: {0}" -f (Resolve-Path -LiteralPath $OutputDirectory))

    #--- 1. Snapshot -------------------------------------------------------------
    Write-Host ""
    Write-Host "== 1. Snapshot ==" -ForegroundColor Cyan
    $srcPre = New-UnionSourceSnapshot -Groups $srcGroups
    $tgtPre = New-GroupSnapshot -Group $tgtGroup -Side 'Target' -Phase 'PRE'
    if ($srcGroups.Count -gt 1) {
        Write-Host ("  Union of {0} source group(s): {1} distinct member(s) from {2} membership row(s)." -f $srcGroups.Count, $srcPre.Index.Count, $srcPre.Rows.Count) -ForegroundColor Cyan
    }

    $srcPrePath = Join-Path $OutputDirectory '_snapshot_source_pre.csv'
    $tgtPrePath = Join-Path $OutputDirectory '_snapshot_target_pre.csv'
    Export-Snapshot -Rows $srcPre.Rows -Path $srcPrePath
    Export-Snapshot -Rows $tgtPre.Rows -Path $tgtPrePath
    Write-Host ("  Snapshots written: {0} / {1}" -f (Split-Path -Leaf $srcPrePath), (Split-Path -Leaf $tgtPrePath))

    if ($srcPre.Rows.Count -eq 0) {
        Write-Warning $(if ($srcGroups.Count -gt 1) { "None of the source groups has any members. Nothing to copy." } else { "The source group has no members. Nothing to copy." })
    }

    #--- 2. Diff -----------------------------------------------------------------
    Write-Host ""
    Write-Host "== 2. Diff ==" -ForegroundColor Cyan
    $diffPre = Compare-Membership -SourceSnapshot $srcPre -TargetSnapshot $tgtPre -Phase 'PRE'
    $diffPrePath = Join-Path $OutputDirectory '_diff_pre.csv'
    Export-Snapshot -Rows $diffPre -Path $diffPrePath
    Write-DiffSummary -DiffRows $diffPre -Title "Membership diff (before any change):"

    #--- 3. Plan / report --------------------------------------------------------
    $toAdd    = @($diffPre | Where-Object { $_.Status -eq 'MISSING_FROM_TARGET' })
    $toRemove = if ($Mirror) { @($diffPre | Where-Object { $_.Status -eq 'ONLY_IN_TARGET' }) } else { @() }

    $plan = [System.Collections.Generic.List[object]]::new()
    foreach ($m in $toAdd) {
        $skip = ($m.UserStatus -eq 'DEPROVISIONED' -and -not $IncludeDeprovisioned)
        $plan.Add([PSCustomObject]@{
            Action     = if ($skip) { 'SKIP' } else { 'ADD' }
            Reason     = if ($skip) { 'DEPROVISIONED user - Okta rejects assignment' } else { 'in source, missing from target' }
            UserId     = $m.UserId
            Login      = $m.Login
            Email      = $m.Email
            UserStatus = $m.UserStatus
            TargetGroupName = $m.TargetGroupName
            TargetGroupId   = $m.TargetGroupId
            SourceGroupName = $m.SourceGroupName
            SourceGroupId   = $m.SourceGroupId
            SourceGroups    = $m.SourceGroups
        })
    }
    foreach ($m in $toRemove) {
        $plan.Add([PSCustomObject]@{
            Action     = 'REMOVE'
            # With several sources the bar for removal is membership of NONE of them.
            Reason     = $(if ($srcGroups.Count -gt 1) { 'in target, not in ANY source (-Mirror)' } else { 'in target, not in source (-Mirror)' })
            UserId     = $m.UserId
            Login      = $m.Login
            Email      = $m.Email
            UserStatus = $m.UserStatus
            TargetGroupName = $m.TargetGroupName
            TargetGroupId   = $m.TargetGroupId
            SourceGroupName = $m.SourceGroupName
            SourceGroupId   = $m.SourceGroupId
            SourceGroups    = $m.SourceGroups
        })
    }

    $planPath = Join-Path $OutputDirectory '_plan.csv'
    Export-Snapshot -Rows $plan -Path $planPath

    $plannedAdds    = @($plan | Where-Object { $_.Action -eq 'ADD' }).Count
    $plannedRemoves = @($plan | Where-Object { $_.Action -eq 'REMOVE' }).Count
    $plannedSkips   = @($plan | Where-Object { $_.Action -eq 'SKIP' }).Count

    Write-Host ""
    Write-Host "== 3. Planned changes ==" -ForegroundColor Cyan
    Write-Host ("  ADD:    {0}" -f $plannedAdds)
    Write-Host ("  REMOVE: {0}{1}" -f $plannedRemoves, $(if ($Mirror) { '' } else { ' (copy is additive; pass -Mirror to prune extras)' }))
    Write-Host ("  SKIP:   {0} (deprovisioned)" -f $plannedSkips)
    Write-Host ("  Plan written to: {0}" -f $planPath)

    foreach ($p in ($plan | Sort-Object Action, Login)) {
        $label = if ($p.Login) { $p.Login } else { $p.UserId }
        Write-Host ("    {0,-7} {1}" -f $p.Action, $label) -ForegroundColor DarkGray
    }

    if ($plannedAdds -eq 0 -and $plannedRemoves -eq 0) {
        Write-Host ""
        Write-Host "Nothing to do: the target already captures the source membership." -ForegroundColor Green
        Write-Host ("Snapshots and diff retained in: {0}" -f (Resolve-Path -LiteralPath $OutputDirectory))
        return
    }

    #--- 4. Confirm --------------------------------------------------------------
    Write-Host ""
    Write-Host "== 4. Confirm ==" -ForegroundColor Cyan
    if (-not (Confirm-Apply -AddCount $plannedAdds -RemoveCount $plannedRemoves -TargetName $tgtPre.GroupName -Verb 'Copy membership')) {
        Write-Warning "Aborted at the confirmation prompt. No changes were made."
        Write-Host ("Snapshots, diff and plan retained in: {0}" -f (Resolve-Path -LiteralPath $OutputDirectory))
        return
    }
    if (-not $Execute) {
        Write-Host "Dry run (-Execute not supplied): reporting only, nothing will be called." -ForegroundColor Cyan
    }

    #--- 5. Apply ----------------------------------------------------------------
    Write-Host ""
    Write-Host "== 5. Apply ==" -ForegroundColor Cyan
    $results = [System.Collections.Generic.List[object]]::new()

    foreach ($p in $plan) {
        if ($p.Action -eq 'SKIP') {
            $results.Add([PSCustomObject]@{
                # Column order/shape must match Invoke-MembershipChange's record exactly:
                # Export-Csv takes its headers from the FIRST row, so a missing property
                # here would silently drop that column from the whole results CSV.
                Action = 'ADD'; Reason = $p.Reason
                GroupName = $tgtPre.GroupName; GroupId = $tgtPre.GroupId
                UserId = $p.UserId; Login = $p.Login; Email = $p.Email; UserStatus = $p.UserStatus
                SourceGroups = $p.SourceGroups
                Result = 'SKIPPED_DEPROVISIONED'; Error = ''; VerifiedPost = 'N/A'
            })
            $label = if ($p.Login) { $p.Login } else { $p.UserId }
            Write-Host ("  SKIP  {0} (DEPROVISIONED)" -f $label) -ForegroundColor DarkYellow
            continue
        }
        $results.Add((Invoke-MembershipChange -Action $p.Action -GroupId $tgtPre.GroupId -GroupName $tgtPre.GroupName -Member $p -Reason $p.Reason))
    }

    #--- 6. Verify --------------------------------------------------------------
    Write-Host ""
    Write-Host "== 6. Verify ==" -ForegroundColor Cyan
    $settled = Get-SettledTargetSnapshot -Group $tgtGroup -Results $results -TargetPreSnapshot $tgtPre
    $tgtPost = $settled.Snapshot
    $verification = $settled.Verification
    Export-Snapshot -Rows $tgtPost.Rows -Path (Join-Path $OutputDirectory '_snapshot_target_post.csv')

    $diffPost = Compare-Membership -SourceSnapshot $srcPre -TargetSnapshot $tgtPost -Phase 'POST'
    Export-Snapshot -Rows $diffPost -Path (Join-Path $OutputDirectory '_diff_post.csv')
    Write-DiffSummary -DiffRows $diffPost -Title "Membership diff (after the change):"

    Write-VerificationReport -Verification $verification

    # Written after verification so VerifiedPost is populated - this file is what
    # -Rollback replays, so it must reflect reality, not intent.
    $resultsPath = Join-Path $OutputDirectory '_results.csv'
    Export-Snapshot -Rows $results -Path $resultsPath

    #--- Summary -----------------------------------------------------------------
    $added    = @($results | Where-Object { $_.Result -eq 'ADDED' }).Count
    $removed  = @($results | Where-Object { $_.Result -eq 'REMOVED' }).Count
    $would    = @($results | Where-Object { $_.Result -in @('WOULDADD_DISABLED', 'WOULDREMOVE_DISABLED') }).Count
    $whatif   = @($results | Where-Object { $_.Result -eq 'WHATIF' }).Count
    $skipped  = @($results | Where-Object { $_.Result -eq 'SKIPPED_DEPROVISIONED' }).Count
    $failed   = @($results | Where-Object { $_.Result -eq 'FAILED' }).Count
    $residual = @($diffPost | Where-Object { $_.Status -eq 'MISSING_FROM_TARGET' }).Count

    Write-Host ""
    Write-Host ("Copy '{0}' -> '{1}' complete." -f $srcPre.GroupName, $tgtPre.GroupName)
    Write-Host ("  Added:       {0}" -f $added)
    if ($removed -gt 0) { Write-Host ("  Removed:     {0} (-Mirror)" -f $removed) }
    if ($would -gt 0)   { Write-Host ("  Would-do:    {0} (dry run - re-run with -Execute to apply)" -f $would) -ForegroundColor Cyan }
    if ($whatif -gt 0)  { Write-Host ("  WhatIf:      {0} (no changes made)" -f $whatif) }
    Write-Host ("  Skipped:     {0} (deprovisioned)" -f $skipped)
    Write-Host ("  Failed:      {0}" -f $failed)
    Write-Host ("  Still missing from target: {0}" -f $residual)
    Write-Host ("  Results written to: {0}" -f $resultsPath)

    if ($failed -gt 0) {
        Write-Warning "Some changes failed - review $resultsPath before re-running."
    }
    if (@($verification.Unverified).Count -gt 0) {
        Write-Warning ("Some applied changes could not be confirmed in the post-snapshot - see the verification report above. The Okta calls all succeeded, so this is most often propagation lag rather than a real failure: re-run with a longer -VerifyDelaySeconds (currently {0}s) / -VerifyRetries (currently {1}), or just re-run the script - already-present members show as IN_BOTH and nothing is added twice." -f $VerifyDelaySeconds, $VerifyRetries)
    }
    if ($Execute -and $failed -eq 0 -and @($verification.Unverified).Count -eq 0 -and $residual -eq $skipped) {
        Write-Host "  VERIFIED: every planned change landed." -ForegroundColor Green
    }

    if ($added -gt 0 -or $removed -gt 0) {
        Write-Host ""
        Write-Host "To undo this run:" -ForegroundColor Yellow
        Write-Host ("  .\Copy-GroupMembership.ps1 -Rollback -InputDirectory '{0}' -Execute" -f (Resolve-Path -LiteralPath $OutputDirectory)) -ForegroundColor Yellow
    }
}

#endregion

#region Rollback mode ------------------------------------------------------------

function Get-UndoableRows {
    <#
    .SYNOPSIS
        The rows of a run's _results.csv that actually changed Okta.
    .DESCRIPTION
        Only ADDED / REMOVED rows touched Okta. WHATIF, WOULD*_DISABLED, SKIPPED_* and
        NOOP rows never called anything, so there is nothing to revert - which is also
        why re-running a rollback is a no-op rather than a second round of damage.
    #>
    param([Parameter(Mandatory)][string]$ResultsPath)

    $rows = @(Import-Csv -LiteralPath $ResultsPath)
    if ($rows.Count -eq 0) { return @() }
    # StrictMode-safe: a truncated or hand-edited CSV may not carry Result at all.
    if ($rows[0].PSObject.Properties.Name -notcontains 'Result') {
        throw "'$ResultsPath' has no 'Result' column - it is not a Copy-GroupMembership.ps1 results file."
    }
    return @($rows | Where-Object { $_.Result -in @('ADDED', 'REMOVED') })
}

function Get-RunSkipReason {
    <#
    .SYNOPSIS
        Returns $null if a run folder has applied changes to undo, else why it doesn't.
    #>
    param([Parameter(Mandatory)][string]$RunDirectory)

    $rp = Join-Path $RunDirectory '_results.csv'
    if (-not (Test-Path -LiteralPath $rp)) { return 'the run changed nothing (no _results.csv)' }
    if (-not (Test-Path -LiteralPath (Join-Path $RunDirectory '_snapshot_target_pre.csv'))) {
        return 'no baseline snapshot to verify against'
    }
    try { $undoable = Get-UndoableRows -ResultsPath $rp }
    catch { return ("unreadable _results.csv ({0})" -f $_.Exception.Message) }
    if (@($undoable).Count -eq 0) { return 'dry run - nothing was applied' }
    return $null
}

function Invoke-RollbackMode {

    #--- Locate the run to undo --------------------------------------------------
    # "Undo my change" means the newest run that actually CHANGED something. Dry runs
    # and no-op runs also leave folders behind, and blindly taking the newest one would
    # either hard-error or - worse - report "nothing to roll back" and leave the user
    # believing an earlier real change had been undone. So skip over them, out loud.
    if (-not $InputDirectory) {
        $candidates = @(Get-ChildItem -LiteralPath $PSScriptRoot -Directory -Filter 'group_membership_copy_*' -ErrorAction SilentlyContinue |
            Sort-Object Name -Descending)
        if ($candidates.Count -eq 0) {
            throw "No group_membership_copy_* folder found beside this script. Pass -InputDirectory with the run you want to undo."
        }

        $skipped = [System.Collections.Generic.List[string]]::new()
        foreach ($c in $candidates) {
            $reason = Get-RunSkipReason -RunDirectory $c.FullName
            if ($reason) { $skipped.Add(("{0} - {1}" -f $c.Name, $reason)); continue }
            $InputDirectory = $c.FullName
            break
        }

        foreach ($s in $skipped) { Write-Host ("  Skipping {0}" -f $s) -ForegroundColor DarkGray }
        if (-not $InputDirectory) {
            Write-Host "No run beside this script has an applied change left to undo. Nothing to roll back." -ForegroundColor Green
            return
        }
        if ($skipped.Count -gt 0) {
            Write-Host ("  Selected the newest run with applied changes: {0}" -f (Split-Path -Leaf $InputDirectory)) -ForegroundColor Cyan
        }
    }
    if (-not (Test-Path -LiteralPath $InputDirectory)) {
        throw "Input directory not found: $InputDirectory"
    }

    # An explicit -InputDirectory is taken at face value, so be strict about it.
    $resultsPath = Join-Path $InputDirectory '_results.csv'
    if (-not (Test-Path -LiteralPath $resultsPath)) {
        throw "No _results.csv in $InputDirectory - there is no record of what that run did, so it cannot be rolled back. (A run that changed nothing writes no results.)"
    }
    $tgtPrePath = Join-Path $InputDirectory '_snapshot_target_pre.csv'
    if (-not (Test-Path -LiteralPath $tgtPrePath)) {
        throw "No _snapshot_target_pre.csv in $InputDirectory - the rollback baseline is missing."
    }

    Write-Host ("Rolling back run: {0}" -f (Resolve-Path -LiteralPath $InputDirectory))

    $priorPreRows = @(Import-Csv -LiteralPath $tgtPrePath)
    $toUndo = @(Get-UndoableRows -ResultsPath $resultsPath)

    if ($toUndo.Count -eq 0) {
        Write-Host "That run made no changes to Okta (no ADDED/REMOVED rows). Nothing to roll back." -ForegroundColor Green
        return
    }

    # Every changed row targets the same group; take the id from the data, and refuse
    # if the file somehow spans more than one so we can't write to the wrong group.
    $groupIds = @($toUndo | ForEach-Object { $_.GroupId } | Sort-Object -Unique)
    if ($groupIds.Count -ne 1) {
        throw ("_results.csv references {0} different target group ids ({1}); refusing to roll back an ambiguous run." -f $groupIds.Count, ($groupIds -join ', '))
    }
    $tgtId = $groupIds[0]

    $tgtGroup = Resolve-GroupSelector -Selector $tgtId -Role 'target'
    $tgtName  = Get-GroupProfileName $tgtGroup

    $undoAdds    = @($toUndo | Where-Object { $_.Result -eq 'REMOVED' })   # re-add what we removed
    $undoRemoves = @($toUndo | Where-Object { $_.Result -eq 'ADDED' })     # remove what we added

    Write-Host ""
    Write-Host ("Target: '{0}' ({1})" -f $tgtName, $tgtId)
    Write-Host ("That run added {0} and removed {1} member(s)." -f $undoRemoves.Count, $undoAdds.Count)

    #--- 1. Snapshot the current state ------------------------------------------
    Write-Host ""
    Write-Host "== 1. Snapshot (current state, before undo) ==" -ForegroundColor Cyan
    $curr = New-GroupSnapshot -Group $tgtGroup -Side 'Target' -Phase 'PRE'
    $stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
    Export-Snapshot -Rows $curr.Rows -Path (Join-Path $InputDirectory ("_rollback_snapshot_pre_{0}.csv" -f $stamp))

    #--- 2. Plan the undo -------------------------------------------------------
    Write-Host ""
    Write-Host "== 2. Planned undo ==" -ForegroundColor Cyan

    $plan = [System.Collections.Generic.List[object]]::new()
    foreach ($r in $undoRemoves) {
        # If the user is already gone, someone else undid it - don't call and don't
        # report a failure; record the no-op so the rollback CSV stays truthful.
        $present = $curr.Index.ContainsKey($r.UserId)
        $plan.Add([PSCustomObject]@{
            Action = if ($present) { 'REMOVE' } else { 'NOOP' }
            Reason = if ($present) { 'undo: this run ADDED the user' } else { 'undo: already absent from target' }
            UserId = $r.UserId; Login = $r.Login
            Email = if ($r.PSObject.Properties['Email']) { $r.Email } else { '' }
            UserStatus = if ($r.PSObject.Properties['UserStatus']) { $r.UserStatus } else { '' }
        })
    }
    foreach ($r in $undoAdds) {
        $present = $curr.Index.ContainsKey($r.UserId)
        $plan.Add([PSCustomObject]@{
            Action = if ($present) { 'NOOP' } else { 'ADD' }
            Reason = if ($present) { 'undo: already present in target' } else { 'undo: this run REMOVED the user' }
            UserId = $r.UserId; Login = $r.Login
            Email = if ($r.PSObject.Properties['Email']) { $r.Email } else { '' }
            UserStatus = if ($r.PSObject.Properties['UserStatus']) { $r.UserStatus } else { '' }
        })
    }

    $planAdds    = @($plan | Where-Object { $_.Action -eq 'ADD' }).Count
    $planRemoves = @($plan | Where-Object { $_.Action -eq 'REMOVE' }).Count
    $planNoops   = @($plan | Where-Object { $_.Action -eq 'NOOP' }).Count

    Write-Host ("  REMOVE (undo an add):    {0}" -f $planRemoves)
    Write-Host ("  ADD    (undo a removal): {0}" -f $planAdds)
    Write-Host ("  NOOP   (already undone): {0}" -f $planNoops)
    foreach ($p in ($plan | Sort-Object Action, Login)) {
        $label = if ($p.Login) { $p.Login } else { $p.UserId }
        Write-Host ("    {0,-7} {1}" -f $p.Action, $label) -ForegroundColor DarkGray
    }

    if ($planAdds -eq 0 -and $planRemoves -eq 0) {
        Write-Host ""
        Write-Host "Nothing left to undo - the target is already back to its pre-run state." -ForegroundColor Green
        # Deliberately stop here rather than walking back to an older run: undoing a run
        # the caller didn't name would be a surprise. Point at the earlier rollback and
        # let them pass -InputDirectory explicitly if that is really what they want.
        $priorRollbacks = @(Get-ChildItem -LiteralPath $InputDirectory -Filter '_rollback_results_*.csv' -ErrorAction SilentlyContinue)
        if ($priorRollbacks.Count -gt 0) {
            Write-Host ("This run was already rolled back ({0}). To undo an EARLIER run, pass its folder with -InputDirectory." -f (($priorRollbacks | Select-Object -Last 1).Name)) -ForegroundColor DarkGray
        }
        return
    }

    #--- 3. Confirm -------------------------------------------------------------
    Write-Host ""
    Write-Host "== 3. Confirm ==" -ForegroundColor Cyan
    if (-not (Confirm-Apply -AddCount $planAdds -RemoveCount $planRemoves -TargetName $tgtName -Verb 'Rollback')) {
        Write-Warning "Aborted at the confirmation prompt. No changes were made."
        return
    }
    if (-not $Execute) {
        Write-Host "Dry run (-Execute not supplied): reporting only, nothing will be called." -ForegroundColor Cyan
    }

    #--- 4. Apply the undo ------------------------------------------------------
    Write-Host ""
    Write-Host "== 4. Apply undo ==" -ForegroundColor Cyan
    $results = [System.Collections.Generic.List[object]]::new()
    foreach ($p in $plan) {
        if ($p.Action -eq 'NOOP') {
            $results.Add([PSCustomObject]@{
                # Shape must match Invoke-MembershipChange's record - see the note in
                # Invoke-CopyMode about Export-Csv taking headers from the first row.
                Action = 'NOOP'; Reason = $p.Reason
                GroupName = $tgtName; GroupId = $tgtId
                UserId = $p.UserId; Login = $p.Login; Email = $p.Email; UserStatus = $p.UserStatus
                SourceGroups = ''
                Result = 'NOOP'; Error = ''; VerifiedPost = 'N/A'
            })
            continue
        }
        $results.Add((Invoke-MembershipChange -Action $p.Action -GroupId $tgtId -GroupName $tgtName -Member $p -Reason $p.Reason -AllowDeprovisioned))
    }

    #--- 5. Verify against the original pre-snapshot ---------------------------
    Write-Host ""
    Write-Host "== 5. Verify (against the run's pre-snapshot) ==" -ForegroundColor Cyan
    # Same propagation lag applies to the undo: a just-removed user can still read back
    # as a member, which would look like an incomplete rollback. Settle, then re-read.
    # (VerifiedPost is stamped on each result row by the verification pass.)
    $settled = Get-SettledTargetSnapshot -Group $tgtGroup -Results $results -TargetPreSnapshot $curr
    $post = $settled.Snapshot
    Export-Snapshot -Rows $post.Rows -Path (Join-Path $InputDirectory ("_rollback_snapshot_post_{0}.csv" -f $stamp))

    # The real question a rollback has to answer: does the group match its baseline?
    $baseline = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($row in $priorPreRows) { if ($row.UserId) { [void]$baseline.Add([string]$row.UserId) } }

    $extra   = @($post.Index.Keys | Where-Object { -not $baseline.Contains($_) })
    $missing = @($baseline | Where-Object { -not $post.Index.ContainsKey($_) })

    $recon = [System.Collections.Generic.List[object]]::new()
    foreach ($id in $extra) {
        $m = $post.Index[$id]
        $recon.Add([PSCustomObject]@{ Discrepancy = 'EXTRA_VS_BASELINE'; UserId = $id; Login = $m.Login; UserStatus = $m.UserStatus })
    }
    foreach ($id in $missing) {
        $recon.Add([PSCustomObject]@{ Discrepancy = 'MISSING_VS_BASELINE'; UserId = $id; Login = ''; UserStatus = '' })
    }

    Write-Host ("  Baseline membership (pre-run):  {0}" -f $baseline.Count)
    Write-Host ("  Current membership (post-undo): {0}" -f $post.Index.Count)

    if ($extra.Count -eq 0 -and $missing.Count -eq 0) {
        Write-Host "  ROLLBACK VERIFIED: the target group matches its pre-run snapshot exactly." -ForegroundColor Green
    }
    elseif (-not $Execute) {
        Write-Host "  (Dry run - the group still differs from the baseline because nothing was undone.)" -ForegroundColor Cyan
    }
    else {
        Write-Warning ("  ROLLBACK INCOMPLETE: {0} extra member(s), {1} missing vs the baseline." -f $extra.Count, $missing.Count)
        foreach ($d in $recon) { Write-Warning ("    {0}: {1} {2}" -f $d.Discrepancy, $d.UserId, $d.Login) }
        Write-Warning "  A group rule may be re-adding members - check Test-GroupRuleAssignment.ps1 / Compare-RbacGroupRules.ps1."
    }

    $rollbackResultsPath = Join-Path $InputDirectory ("_rollback_results_{0}.csv" -f $stamp)
    Export-Snapshot -Rows $results -Path $rollbackResultsPath
    if ($recon.Count -gt 0) {
        Export-Snapshot -Rows $recon -Path (Join-Path $InputDirectory ("_rollback_reconciliation_{0}.csv" -f $stamp))
    }

    $undone  = @($results | Where-Object { $_.Result -in @('ADDED', 'REMOVED') }).Count
    $failed  = @($results | Where-Object { $_.Result -eq 'FAILED' }).Count
    $would   = @($results | Where-Object { $_.Result -in @('WOULDADD_DISABLED', 'WOULDREMOVE_DISABLED') }).Count

    Write-Host ""
    Write-Host ("Rollback of {0} complete." -f (Split-Path -Leaf $InputDirectory))
    Write-Host ("  Undone:   {0}" -f $undone)
    if ($would -gt 0) { Write-Host ("  Would-do: {0} (dry run - re-run with -Execute to apply)" -f $would) -ForegroundColor Cyan }
    Write-Host ("  Failed:   {0}" -f $failed)
    Write-Host ("  Results written to: {0}" -f $rollbackResultsPath)

    if ($failed -gt 0) {
        Write-Warning "Some undo calls failed - review $rollbackResultsPath and re-run the rollback (it is idempotent)."
    }
}

#endregion

#region Dispatch -----------------------------------------------------------------

if ($isRollback) { Invoke-RollbackMode } else { Invoke-CopyMode }

#endregion
