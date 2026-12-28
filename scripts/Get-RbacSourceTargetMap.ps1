<#
.SYNOPSIS
    Builds a complete SOURCE -> TARGET RBAC map from the Okta group rules. For every
    group used to SOURCE membership (i.e. referenced in a rule's condition) it lists
    every TARGET group that rule assigns users into, so you can see exactly which
    entitlements each source group confers before consolidating / migrating them.

.DESCRIPTION
    Okta group rules are the RBAC glue: a rule's CONDITION reads one or more source
    groups (isMemberOfAnyGroup("00g...")) and its ACTION assigns the matching users
    INTO one or more target groups (assignUserToGroups.groupIds). This script pulls
    every group and every group rule, then expands each rule into the set of
    (source group -> target group) edges it creates and rolls those edges up three ways:

        rule "App - AWS"
          IF   isMemberOfAnyGroup("00g...","00g...", ...)   <- SOURCE groups
          THEN assign user to "00g..."                         <- TARGET group(s)

        => edges:  BIdept -> AWS,  CloudEngdept -> AWS,  ...

    Output (all written to -OutputDirectory, all read-only against Okta):

      - _source_target_map.csv  the core edge list: one row per (source, target) pair,
                                with every rule that creates the edge rolled up. This is
                                the "complete RBAC map" - every target for each source.
      - _source_groups.csv      one row per SOURCE group (a group used to source
                                membership): the rules that read it and every target it
                                confers. Answers "what does this group grant?".
      - _target_groups.csv      one row per TARGET group (reverse index): every source
                                group and group-sourced rule that feeds into it. This is
                                the view you want when a target entitlement is MIGRATING -
                                it names the source-group rules to repoint. NOTE: a target
                                assigned ONLY by a non-group/attribute rule (e.g.
                                user.login) has no source-group edge, so it appears in
                                _rules.csv / _discrepancies.csv, not here.
      - _rules.csv              one row per rule: its sources, its targets, edge count,
                                and any note (non-group condition, no targets, unresolved
                                source/target refs).
      - _discrepancies.csv      things that need a human: condition/target ids that don't
                                resolve to a live group (deleted group still referenced),
                                rules with a non-group condition (e.g. user.login), rules
                                with no targets, and name-based conditions.
      - _transitive_map.csv     (only with -IncludeTransitive) source -> reachable target
                                following edges whose target is itself a source (rule
                                chaining). POTENTIAL reach for planning - Okta does not
                                reliably chain rules in real time; treat as advisory.

    Source resolution: the tenant's rules reference source and target groups by id
    (isMemberOfAnyGroup("00g...")). Name-based conditions (isMemberOfGroupName /
    ...StartsWith / ...Contains / ...Regex) are also parsed and resolved against the
    group inventory where present, and flagged in _discrepancies.csv.

.PARAMETER GroupsCsv
    Optional groups export (Id/Name/Type, or id + name/'profile.name' + type). If
    omitted, groups are listed live from Okta.

.PARAMETER GroupRulesCsv
    Optional "Export Group Rules" CSV (id,name,status,if,assignToGroupIds,...). The
    assignToGroupIds column is ';'-delimited. If omitted, rules are listed live.

.PARAMETER DumpGroupsCsv
    On a live run, also write the id,name,type inventory here so later runs can use
    -GroupsCsv and skip authentication.

.PARAMETER DumpGroupRulesCsv
    On a live run, also write the rules (id,name,status,if,assignToGroupIds) here so
    later runs can be fully offline with -GroupRulesCsv.

.PARAMETER RuleNameFilter
    Optional wildcard scoping which rules are considered (e.g. '[*] RBAC -*' or
    'App -*'). '*'/'?' are wildcards; '['/']' are literal so bracketed names
    (e.g. '[EMP] ...') match as written. Default: all rules.

.PARAMETER SourceGroupNameFilter
    Optional wildcard restricting the map to source groups whose name matches (handy
    when planning one consolidation). Edges whose source doesn't match are dropped.
    Same bracket-literal wildcard rules as -RuleNameFilter. Default: all sources.

.PARAMETER ActiveRulesOnly
    Only consider ACTIVE rules. Off by default: the map includes INACTIVE / INVALID
    rules too (each edge carries the rule status and a HasActiveRule flag) so a
    consolidation view is complete. Flip this on to see only what is live today.

.PARAMETER IncludeTransitive
    Also emit _transitive_map.csv: for each source, the targets reachable by following
    edges whose target is itself a source group (rule chaining). Advisory only.

.PARAMETER OutputDirectory
    Folder for the CSVs. Defaults to a timestamped rbac_source_target_map_<stamp>
    folder beside this script.

.PARAMETER PageSize
    Page size for live Okta list calls. Defaults to 200.

.PARAMETER MaxRetries
    Retries on HTTP 429 (rate limit) before giving up. Defaults to 5. 0 disables.

.PARAMETER ThrottleMilliseconds
    Optional pause before each live Okta list call to stay under the rate limit.
    Defaults to 0.

.EXAMPLE
    .\Get-RbacSourceTargetMap.ps1 -DumpGroupsCsv .\okta_groups_cache.csv -DumpGroupRulesCsv .\okta_rules_cache.csv

    First live run: builds the full map and caches groups + rules for offline re-runs.

.EXAMPLE
    .\Get-RbacSourceTargetMap.ps1 -GroupsCsv .\okta_groups_cache.csv -GroupRulesCsv '.\Export Group Rules.csv'

    Fully offline (no auth) from cached exports.

.EXAMPLE
    .\Get-RbacSourceTargetMap.ps1 -SourceGroupNameFilter 'EXT * (RBAC)' -IncludeTransitive

    Map only the AD RBAC source groups and also compute their transitive (chained) reach.

.NOTES
    Requires the Okta.PowerShell module + okta.groups.read for live listing
    (device-code auth), OR supply both -GroupsCsv and -GroupRulesCsv to run offline.
    Read-only: lists groups and rules, never modifies Okta. Companion to
    Compare-RbacGroupRules.ps1 / Get-GroupRemovalDependencies.ps1 in this repo.
#>

[CmdletBinding()]
param(
    [Parameter()]
    [string]$GroupsCsv,

    [Parameter()]
    [string]$GroupRulesCsv,

    [Parameter()]
    [string]$DumpGroupsCsv,

    [Parameter()]
    [string]$DumpGroupRulesCsv,

    [Parameter()]
    [string]$RuleNameFilter,

    [Parameter()]
    [string]$SourceGroupNameFilter,

    [Parameter()]
    [switch]$ActiveRulesOnly,

    [Parameter()]
    [switch]$IncludeTransitive,

    [Parameter()]
    [string]$OutputDirectory,

    [Parameter()]
    [int]$PageSize = 200,

    [Parameter()]
    [int]$MaxRetries = 5,

    [Parameter()]
    [int]$ThrottleMilliseconds = 0
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

#region Resolve inputs -----------------------------------------------------------

if (-not $OutputDirectory) {
    $stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
    $OutputDirectory = Join-Path $PSScriptRoot "rbac_source_target_map_$stamp"
}

$needLive = (-not $GroupsCsv) -or (-not $GroupRulesCsv)

#endregion

#region Module / connection ------------------------------------------------------

if ($needLive) {
    if (-not (Get-Module -ListAvailable -Name Okta.PowerShell)) {
        throw "Okta.PowerShell module not found (needed for live group/rule listing). Install it with: Install-Module Okta.PowerShell, or supply both -GroupsCsv and -GroupRulesCsv for a fully offline run."
    }
    Import-Module Okta.PowerShell -ErrorAction Stop

    # Turn ON the SDK's built-in 429 retry (OFF by default) so a large tenant list
    # honours Okta's rate-limit reset rather than failing mid-run.
    if ($MaxRetries -gt 0 -and (Get-Command Set-OktaConfigurationMaxRetries -ErrorAction SilentlyContinue)) {
        Set-OktaConfigurationMaxRetries -MaxRetries $MaxRetries | Out-Null
    }

    $Configuration = Get-OktaConfiguration
    $Configuration.BaseUrl = ''
    $Configuration.ClientId = ''
    $Configuration.Scope = "okta.groups.read"   # listing rules also requires read on group rules
    # Invoke-OktaEstablishAccessToken
}

#endregion

#region Pagination + rate-limit helpers (shared shape with the sibling scripts) ---

function Get-NextAfterCursor {
    <#  Extracts the 'after' cursor from an Okta response's Link header (rel="next"). #>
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

#endregion

#region Small shared helpers ------------------------------------------------------

function Test-NameMatch {
    <#  Wildcard match where * and ? are wildcards but [ ] are LITERAL (group/rule names
        contain literal brackets like "[EMP]", which -like would treat as a class). #>
    param([string]$Name, [string]$Pattern)
    if (-not $Name) { return $false }
    if (-not $Pattern) { return $true }
    $rx = '^' + (([regex]::Escape($Pattern) -replace '\\\*', '.*') -replace '\\\?', '.') + '$'
    return $Name -imatch $rx
}

function Get-CsvColumn {
    <#  Case-insensitive column picker: returns the first actual column name from
        $Columns that matches any candidate in $Names, or $null. #>
    param([string[]]$Columns, [string[]]$Names)
    foreach ($n in $Names) {
        # Select-Object -First 1 yields $null (not a throw) on no match; indexing
        # @(...)[0] would throw "Index was outside the bounds of the array" under
        # Set-StrictMode -Version Latest whenever a candidate doesn't match.
        $hit = @($Columns | Where-Object { $_ -ieq $n }) | Select-Object -First 1
        if ($hit) { return $hit }
    }
    return $null
}

#endregion

#region Group inventory (id <-> name <-> type) -----------------------------------

$idToGroup   = @{}    # id -> [PSCustomObject]{ Id, Name, Type }
$nameToIds   = @{}    # lower(name) -> List[id]  (all types, for name-based conditions)
$allGroups   = [System.Collections.Generic.List[object]]::new()   # {Id,Name,Type} for scans

function Add-GroupToIndex {
    param([string]$Id, [string]$Name, [string]$Type)
    if (-not $Id) { return }
    $obj = [PSCustomObject]@{ Id = $Id; Name = $Name; Type = $Type }
    $idToGroup[$Id] = $obj
    $allGroups.Add($obj)
    if ($Name) {
        $key = $Name.ToLowerInvariant()
        if (-not $nameToIds.ContainsKey($key)) { $nameToIds[$key] = [System.Collections.Generic.List[string]]::new() }
        $nameToIds[$key].Add($Id)
    }
}

if ($GroupsCsv) {
    if (-not (Test-Path -LiteralPath $GroupsCsv)) { throw "Groups CSV not found: $GroupsCsv" }
    Write-Host "Reading groups from CSV: $GroupsCsv"
    $rawGroups = @(Import-Csv -LiteralPath $GroupsCsv)
    if ($rawGroups.Count -gt 0) {
        $cols = $rawGroups[0].PSObject.Properties.Name
        $idCol   = Get-CsvColumn -Columns $cols -Names @('id')
        $nameCol = Get-CsvColumn -Columns $cols -Names @('name', 'profile.name', 'profileName', 'Profile.Name')
        $typeCol = Get-CsvColumn -Columns $cols -Names @('type')
        if (-not $idCol -or -not $nameCol) {
            throw "Groups CSV must have an 'id' column and a name column ('name' or 'profile.name'). Found: $($cols -join ', ')"
        }
        foreach ($g in $rawGroups) {
            $t = if ($typeCol) { [string]$g.$typeCol } else { '' }
            Add-GroupToIndex -Id ([string]$g.$idCol) -Name ([string]$g.$nameCol) -Type $t
        }
    }
}
else {
    Write-Host "Retrieving all Okta groups..."
    $liveGroups = Invoke-OktaPaginated -FunctionName 'Invoke-OktaListGroups'
    foreach ($g in $liveGroups) {
        $nm = $null
        try { if ($g.PSObject.Properties.Name -contains 'Profile' -and $g.Profile) { $nm = [string]$g.Profile.Name } } catch { $nm = $null }
        Add-GroupToIndex -Id ([string]$g.Id) -Name $nm -Type ([string]$g.Type)
    }
    if ($DumpGroupsCsv) {
        $idToGroup.Values | Select-Object Id, Name, Type |
            Export-Csv -LiteralPath $DumpGroupsCsv -NoTypeInformation -Encoding UTF8
        Write-Host ("  Group inventory written to: {0}" -f $DumpGroupsCsv)
    }
}
Write-Host ("  {0} group(s) indexed." -f $idToGroup.Count)

function Get-GroupName { param([string]$Id) if ($Id -and $idToGroup.ContainsKey($Id)) { return $idToGroup[$Id].Name } return $null }
function Get-GroupType { param([string]$Id) if ($Id -and $idToGroup.ContainsKey($Id)) { return $idToGroup[$Id].Type } return $null }

#endregion

#region Group rules ---------------------------------------------------------------

function Get-ConditionGroupIds {
    <#  Group ids referenced in a rule's condition (isMemberOfAnyGroup("00g...")). #>
    param([string]$Expression)
    $ids = [System.Collections.Generic.List[string]]::new()
    if ($Expression) {
        foreach ($m in [regex]::Matches($Expression, '"(00g[A-Za-z0-9]+)"')) { $ids.Add($m.Groups[1].Value) }
    }
    return $ids
}

function Get-ConditionNameRefs {
    <#  Name-based membership references in a condition (rare in this tenant, but
        parsed for completeness). Returns [PSCustomObject]{ Func, Arg } items. The
        \( anchor keeps isMemberOfGroupName from also matching ...StartsWith etc. #>
    param([string]$Expression)
    $refs = [System.Collections.Generic.List[object]]::new()
    if (-not $Expression) { return $refs }
    $patterns = @{
        'NAME'          = 'isMemberOfGroupName\s*\(\s*"([^"]*)"'
        'NAME_STARTS'   = 'isMemberOfGroupNameStartsWith\s*\(\s*"([^"]*)"'
        'NAME_CONTAINS' = 'isMemberOfGroupNameContains\s*\(\s*"([^"]*)"'
        'NAME_REGEX'    = 'isMemberOfGroupNameRegex\s*\(\s*"([^"]*)"'
    }
    foreach ($func in $patterns.Keys) {
        foreach ($m in [regex]::Matches($Expression, $patterns[$func])) {
            $refs.Add([PSCustomObject]@{ Func = $func; Arg = $m.Groups[1].Value })
        }
    }
    return $refs
}

function Resolve-NameRefToIds {
    <#  Expands a name-based condition reference to concrete group ids using the
        inventory. Exact name -> that group; prefix/contains/regex -> every matching
        group name. Returns @() when nothing matches. #>
    param([string]$Func, [string]$Arg)
    if (-not $Arg) { return @() }
    switch ($Func) {
        'NAME' {
            $key = $Arg.ToLowerInvariant()
            if ($nameToIds.ContainsKey($key)) { return @($nameToIds[$key]) }
            return @()
        }
        'NAME_STARTS'   { $needle = $Arg.ToLowerInvariant(); return @($allGroups | Where-Object { $_.Name -and $_.Name.ToLowerInvariant().StartsWith($needle) } | ForEach-Object { $_.Id }) }
        'NAME_CONTAINS' { $needle = $Arg.ToLowerInvariant(); return @($allGroups | Where-Object { $_.Name -and $_.Name.ToLowerInvariant().Contains($needle) } | ForEach-Object { $_.Id }) }
        'NAME_REGEX'    { try { $rx = [regex]$Arg } catch { return @() }; return @($allGroups | Where-Object { $_.Name -and $rx.IsMatch($_.Name) } | ForEach-Object { $_.Id }) }
        default { return @() }
    }
}

$rules = [System.Collections.Generic.List[object]]::new()
if ($GroupRulesCsv) {
    if (-not (Test-Path -LiteralPath $GroupRulesCsv)) { throw "Group rules CSV not found: $GroupRulesCsv" }
    Write-Host "Reading group rules from CSV: $GroupRulesCsv"
    $rawRules = @(Import-Csv -LiteralPath $GroupRulesCsv)
    if ($rawRules.Count -gt 0) {
        $rcols   = $rawRules[0].PSObject.Properties.Name
        $ridCol  = Get-CsvColumn -Columns $rcols -Names @('id')
        $rnmCol  = Get-CsvColumn -Columns $rcols -Names @('name')
        $rstCol  = Get-CsvColumn -Columns $rcols -Names @('status')
        $rifCol  = Get-CsvColumn -Columns $rcols -Names @('if', 'expression', 'conditions')
        $rasCol  = Get-CsvColumn -Columns $rcols -Names @('assignToGroupIds', 'assignUserToGroups', 'groupIds')
        if (-not $ridCol -or -not $rifCol -or -not $rasCol) {
            throw "Group rules CSV must have 'id', 'if', and 'assignToGroupIds' columns. Found: $($rcols -join ', ')"
        }
        foreach ($r in $rawRules) {
            $expr = [string]$r.$rifCol
            $rules.Add([PSCustomObject]@{
                Id        = [string]$r.$ridCol
                Name      = if ($rnmCol) { [string]$r.$rnmCol } else { '' }
                Status    = if ($rstCol) { [string]$r.$rstCol } else { '' }
                Expr      = $expr
                CondIds   = @(Get-ConditionGroupIds -Expression $expr)
                NameRefs  = @(Get-ConditionNameRefs -Expression $expr)
                AssignIds = @([string]$r.$rasCol -split ';' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
            })
        }
    }
}
else {
    Write-Host "Retrieving all Okta group rules..."
    foreach ($r in (Invoke-OktaPaginated -FunctionName 'Invoke-OktaListGroupRules')) {
        $expr = $null; $assign = @()
        try { $expr = [string]$r.Conditions.Expression.Value } catch { $expr = $null }
        try { $assign = @($r.Actions.AssignUserToGroups.GroupIds) } catch { $assign = @() }
        $rules.Add([PSCustomObject]@{
            Id        = [string]$r.Id
            Name      = [string]$r.Name
            Status    = [string]$r.Status
            Expr      = $expr
            CondIds   = @(Get-ConditionGroupIds -Expression $expr)
            NameRefs  = @(Get-ConditionNameRefs -Expression $expr)
            AssignIds = @($assign | Where-Object { $_ })
        })
    }
    if ($DumpGroupRulesCsv) {
        $rules | Select-Object `
            @{N = 'id'; E = { $_.Id } }, `
            @{N = 'name'; E = { $_.Name } }, `
            @{N = 'status'; E = { $_.Status } }, `
            @{N = 'if'; E = { $_.Expr } }, `
            @{N = 'assignToGroupIds'; E = { $_.AssignIds -join ';' } } |
            Export-Csv -LiteralPath $DumpGroupRulesCsv -NoTypeInformation -Encoding UTF8
        Write-Host ("  Group rules written to: {0}" -f $DumpGroupRulesCsv)
    }
}
Write-Host ("  {0} group rule(s) loaded." -f $rules.Count)

# Scope by rule name / status.
$scopedRules = @($rules)
if ($RuleNameFilter) {
    $scopedRules = @($scopedRules | Where-Object { Test-NameMatch $_.Name $RuleNameFilter })
    Write-Host ("  {0} rule(s) match name filter '{1}'." -f $scopedRules.Count, $RuleNameFilter)
}
if ($ActiveRulesOnly) {
    $before = $scopedRules.Count
    $scopedRules = @($scopedRules | Where-Object { $_.Status -eq 'ACTIVE' })
    Write-Host ("  {0} of {1} rule(s) are ACTIVE (-ActiveRulesOnly)." -f $scopedRules.Count, $before)
}

#endregion

#region Expand rules into source -> target edges ---------------------------------

if (-not (Test-Path -LiteralPath $OutputDirectory)) { New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null }

$discrepancies = [System.Collections.Generic.List[object]]::new()
function Add-Discrepancy { param([string]$Category, [string]$Item, [string]$Detail, [string]$Note)
    $discrepancies.Add([PSCustomObject]@{ Category = $Category; Item = $Item; Detail = $Detail; Note = $Note }) }

# Per-rule expansion for _rules.csv, and the raw edge accumulation.
$ruleRows = [System.Collections.Generic.List[object]]::new()

# edgeKey "src|tgt" -> aggregate of the rules that create it.
$edges = @{}
function Get-OrAdd-Edge {
    param([string]$SourceId, [string]$TargetId)
    $key = "$SourceId|$TargetId"
    if (-not $edges.ContainsKey($key)) {
        $edges[$key] = [PSCustomObject]@{
            SourceId = $SourceId; TargetId = $TargetId
            RuleIds = [System.Collections.Generic.List[string]]::new()
            RuleNames = [System.Collections.Generic.List[string]]::new()
            RuleStatuses = [System.Collections.Generic.HashSet[string]]::new()
            ActiveRuleIds = [System.Collections.Generic.HashSet[string]]::new()   # only the ACTIVE contributors
            HasActiveRule = $false
        }
    }
    return $edges[$key]
}

# Track the set of ids that act as a source and as a target (chaining detection).
$sourceIdSet = [System.Collections.Generic.HashSet[string]]::new()
$targetIdSet = [System.Collections.Generic.HashSet[string]]::new()

# Full (UNFILTERED by -SourceGroupNameFilter) source->target adjacency, used only for
# the transitive closure so a chain can pass through an intermediate that doesn't match
# the source-name filter. Keyed source id -> HashSet[target id].
$fullAdj = @{}

foreach ($rule in $scopedRules) {
    # ---- Resolve this rule's SOURCE group ids (id-based + name-based) ----
    $srcIds = [System.Collections.Generic.List[string]]::new()
    $seenSrc = [System.Collections.Generic.HashSet[string]]::new()
    foreach ($cid in $rule.CondIds) { if ($seenSrc.Add($cid)) { $srcIds.Add($cid) } }

    foreach ($ref in $rule.NameRefs) {
        $resolved = @(Resolve-NameRefToIds -Func $ref.Func -Arg $ref.Arg)
        Add-Discrepancy 'NAME_BASED_CONDITION' $rule.Name ("{0}(""{1}"") -> {2} group(s)" -f $ref.Func, $ref.Arg, $resolved.Count) `
            'Condition references source group(s) by name, not id; resolved against the current inventory.'
        foreach ($rid in $resolved) { if ($seenSrc.Add($rid)) { $srcIds.Add($rid) } }
    }

    # ---- Resolve this rule's TARGET group ids ----
    $tgtIds = [System.Collections.Generic.List[string]]::new()
    $seenTgt = [System.Collections.Generic.HashSet[string]]::new()
    foreach ($tid in $rule.AssignIds) { if ($tid -and $seenTgt.Add($tid)) { $tgtIds.Add($tid) } }

    # ---- Flag rule-level anomalies ----
    $conditionType = if ($srcIds.Count -gt 0) { 'GROUP_MEMBERSHIP' } else { 'OTHER' }
    if ($srcIds.Count -eq 0) {
        Add-Discrepancy 'RULE_NO_GROUP_CONDITION' $rule.Name ($rule.Expr) `
            'Rule condition references no source group (e.g. user.login/attribute-based); it creates no source->target edge.'
    }
    if ($tgtIds.Count -eq 0) {
        Add-Discrepancy 'RULE_NO_TARGETS' $rule.Name '' 'Rule assigns users into no target group.'
    }

    # ---- Unresolved id checks (deleted groups still referenced) ----
    foreach ($sid in $srcIds) {
        if (-not $idToGroup.ContainsKey($sid)) {
            Add-Discrepancy 'SOURCE_GROUP_UNRESOLVED' $sid ("rule '{0}'" -f $rule.Name) 'Condition references a group id not in the inventory (deleted group or stale export).'
        }
    }
    foreach ($tid in $tgtIds) {
        if (-not $idToGroup.ContainsKey($tid)) {
            Add-Discrepancy 'TARGET_GROUP_UNRESOLVED' $tid ("rule '{0}'" -f $rule.Name) 'Assignment references a group id not in the inventory (deleted group or stale export).'
        }
    }

    # ---- Full-graph source/target sets + adjacency, built from the UNFILTERED sources
    #      (before -SourceGroupNameFilter) so the chaining flags and the transitive closure
    #      reflect the whole scoped rule graph, not just the reported (filtered) slice. Only
    #      an edge-producing rule (has both a group source and a target) contributes. ----
    if ($srcIds.Count -gt 0 -and $tgtIds.Count -gt 0) {
        foreach ($tid in $tgtIds) { [void]$targetIdSet.Add($tid) }
        foreach ($sid in $srcIds) {
            [void]$sourceIdSet.Add($sid)
            if ($IncludeTransitive) {
                if (-not $fullAdj.ContainsKey($sid)) { $fullAdj[$sid] = [System.Collections.Generic.HashSet[string]]::new() }
                foreach ($tid in $tgtIds) { [void]$fullAdj[$sid].Add($tid) }
            }
        }
    }

    # ---- Optional source-name scope: keep only matching sources ----
    if ($SourceGroupNameFilter) {
        $srcIds = [System.Collections.Generic.List[string]]@($srcIds | Where-Object { Test-NameMatch (Get-GroupName $_) $SourceGroupNameFilter })
    }

    # ---- Per-rule row (render unresolved ids as <unresolved:id>, matching the
    #      rollup CSVs; note any non-group condition / missing targets / dangling refs) ----
    $unresolvedSrc = @($srcIds | Where-Object { -not $idToGroup.ContainsKey($_) }).Count
    $unresolvedTgt = @($tgtIds | Where-Object { -not $idToGroup.ContainsKey($_) }).Count
    $noteParts = [System.Collections.Generic.List[string]]::new()
    if ($conditionType -eq 'OTHER') { $noteParts.Add('non-group condition') }
    if ($tgtIds.Count -eq 0) { $noteParts.Add('no targets') }
    if ($unresolvedSrc -gt 0) { $noteParts.Add("$unresolvedSrc unresolved source ref(s)") }
    if ($unresolvedTgt -gt 0) { $noteParts.Add("$unresolvedTgt unresolved target ref(s)") }

    $ruleRows.Add([PSCustomObject]@{
        RuleId          = $rule.Id
        RuleName        = $rule.Name
        RuleStatus      = $rule.Status
        ConditionType   = $conditionType
        SourceCount     = $srcIds.Count
        SourceGroupIds  = ($srcIds -join ';')
        SourceGroupNames = (@($srcIds | ForEach-Object { $n = Get-GroupName $_; if ($n) { $n } else { "<unresolved:$_>" } }) -join '; ')
        TargetCount     = $tgtIds.Count
        TargetGroupIds  = ($tgtIds -join ';')
        TargetGroupNames = (@($tgtIds | ForEach-Object { $n = Get-GroupName $_; if ($n) { $n } else { "<unresolved:$_>" } }) -join '; ')
        EdgeCount       = ($srcIds.Count * $tgtIds.Count)
        Note            = ($noteParts -join '; ')
    })

    # ---- Accumulate edges for the reported map (respects -SourceGroupNameFilter). The
    #      full-graph source/target sets were already populated above, pre-filter. ----
    if ($tgtIds.Count -gt 0) {
        foreach ($sid in $srcIds) {
            foreach ($tid in $tgtIds) {
                $edge = Get-OrAdd-Edge -SourceId $sid -TargetId $tid
                $edge.RuleIds.Add($rule.Id)
                $edge.RuleNames.Add($rule.Name)
                [void]$edge.RuleStatuses.Add($rule.Status)
                if ($rule.Status -eq 'ACTIVE') { $edge.HasActiveRule = $true; [void]$edge.ActiveRuleIds.Add($rule.Id) }
            }
        }
    }
}

#endregion

#region Build the edge list + source/target rollups ------------------------------

$mapRows = [System.Collections.Generic.List[object]]::new()

# source id -> { targets HashSet, ruleIds HashSet, ruleNames HashSet, activeRuleIds HashSet }
$bySource = @{}
$byTarget = @{}
function Get-OrAdd-Roll { param([hashtable]$Table, [string]$Id)
    if (-not $Table.ContainsKey($Id)) {
        $Table[$Id] = [PSCustomObject]@{
            Others   = [System.Collections.Generic.List[string]]::new()   # ordered distinct opposite-end ids
            OthersSet = [System.Collections.Generic.HashSet[string]]::new()
            RuleIds  = [System.Collections.Generic.HashSet[string]]::new()
            ActiveRuleIds = [System.Collections.Generic.HashSet[string]]::new()
        }
    }
    return $Table[$Id]
}

foreach ($edge in $edges.Values) {
    $srcName = Get-GroupName $edge.SourceId
    $tgtName = Get-GroupName $edge.TargetId
    $srcIsTgt = $targetIdSet.Contains($edge.SourceId)
    $tgtIsSrc = $sourceIdSet.Contains($edge.TargetId)

    $mapRows.Add([PSCustomObject]@{
        SourceGroupId   = $edge.SourceId
        SourceGroupName = if ($srcName) { $srcName } else { '<unresolved>' }
        SourceGroupType = $(if ($idToGroup.ContainsKey($edge.SourceId)) { Get-GroupType $edge.SourceId } else { 'UNKNOWN' })
        TargetGroupId   = $edge.TargetId
        TargetGroupName = if ($tgtName) { $tgtName } else { '<unresolved>' }
        TargetGroupType = $(if ($idToGroup.ContainsKey($edge.TargetId)) { Get-GroupType $edge.TargetId } else { 'UNKNOWN' })
        RuleCount       = $edge.RuleIds.Count
        RuleIds         = ($edge.RuleIds -join ';')
        RuleNames       = ($edge.RuleNames -join ' | ')
        RuleStatuses    = (($edge.RuleStatuses | Sort-Object) -join ';')
        HasActiveRule   = $edge.HasActiveRule
        SourceIsAlsoTarget = $srcIsTgt
        TargetIsAlsoSource = $tgtIsSrc
    })

    # Source rollup (ActiveRuleIds are the specific ACTIVE contributors to this edge,
    # so an inactive rule sharing the edge is not miscounted as active)
    $sRoll = Get-OrAdd-Roll -Table $bySource -Id $edge.SourceId
    if ($sRoll.OthersSet.Add($edge.TargetId)) { $sRoll.Others.Add($edge.TargetId) }
    foreach ($rid in $edge.RuleIds) { [void]$sRoll.RuleIds.Add($rid) }
    foreach ($rid in $edge.ActiveRuleIds) { [void]$sRoll.ActiveRuleIds.Add($rid) }

    # Target rollup
    $tRoll = Get-OrAdd-Roll -Table $byTarget -Id $edge.TargetId
    if ($tRoll.OthersSet.Add($edge.SourceId)) { $tRoll.Others.Add($edge.SourceId) }
    foreach ($rid in $edge.RuleIds) { [void]$tRoll.RuleIds.Add($rid) }
    foreach ($rid in $edge.ActiveRuleIds) { [void]$tRoll.ActiveRuleIds.Add($rid) }
}

# _source_groups.csv
$sourceRows = [System.Collections.Generic.List[object]]::new()
foreach ($sid in $bySource.Keys) {
    $roll = $bySource[$sid]
    $nm = Get-GroupName $sid
    $sourceRows.Add([PSCustomObject]@{
        SourceGroupId    = $sid
        SourceGroupName  = if ($nm) { $nm } else { '<unresolved>' }
        SourceGroupType  = $(if ($idToGroup.ContainsKey($sid)) { Get-GroupType $sid } else { 'UNKNOWN' })
        RuleCount        = $roll.RuleIds.Count
        ActiveRuleCount  = $roll.ActiveRuleIds.Count
        RuleIds          = (($roll.RuleIds | Sort-Object) -join ';')
        TargetGroupCount = $roll.Others.Count
        TargetGroupIds   = ($roll.Others -join ';')
        TargetGroupNames = (@($roll.Others | ForEach-Object { $n = Get-GroupName $_; if ($n) { $n } else { "<unresolved:$_>" } }) -join '; ')
        IsAlsoTarget     = $targetIdSet.Contains($sid)
    })
}

# _target_groups.csv (reverse index for migration/consolidation)
$targetRows = [System.Collections.Generic.List[object]]::new()
foreach ($tid in $byTarget.Keys) {
    $roll = $byTarget[$tid]
    $nm = Get-GroupName $tid
    $targetRows.Add([PSCustomObject]@{
        TargetGroupId    = $tid
        TargetGroupName  = if ($nm) { $nm } else { '<unresolved>' }
        TargetGroupType  = $(if ($idToGroup.ContainsKey($tid)) { Get-GroupType $tid } else { 'UNKNOWN' })
        SourceGroupCount = $roll.Others.Count
        SourceGroupIds   = ($roll.Others -join ';')
        SourceGroupNames = (@($roll.Others | ForEach-Object { $n = Get-GroupName $_; if ($n) { $n } else { "<unresolved:$_>" } }) -join '; ')
        RuleCount        = $roll.RuleIds.Count
        ActiveRuleCount  = $roll.ActiveRuleIds.Count
        RuleIds          = (($roll.RuleIds | Sort-Object) -join ';')
        IsAlsoSource     = $sourceIdSet.Contains($tid)
    })
}

#endregion

#region Optional transitive closure (rule chaining) ------------------------------

$transitiveRows = [System.Collections.Generic.List[object]]::new()
if ($IncludeTransitive) {
    # Traverse the FULL adjacency ($fullAdj, unfiltered by -SourceGroupNameFilter) but
    # START only from the in-scope source groups (those that produced a mapped edge), so
    # a chain from an in-scope source can pass through an out-of-scope intermediate.
    $startIds = @($bySource.Keys | Sort-Object)
    foreach ($startId in $startIds) {
        if (-not $fullAdj.ContainsKey($startId)) { continue }
        # BFS following edges whose intermediate node is itself a source (chaining).
        $visited = [System.Collections.Generic.HashSet[string]]::new()
        [void]$visited.Add($startId)
        $queue = [System.Collections.Generic.Queue[object]]::new()
        # queue items: PSCustomObject { Id, Depth, Path(List) }
        $queue.Enqueue([PSCustomObject]@{ Id = $startId; Depth = 0; Path = [System.Collections.Generic.List[string]]@($startId) })
        while ($queue.Count -gt 0) {
            $node = $queue.Dequeue()
            if (-not $fullAdj.ContainsKey($node.Id)) { continue }
            # Sort neighbours so the emitted Path/Depth is stable across runs / PS versions
            # (HashSet iteration order is otherwise unspecified).
            foreach ($nextId in @($fullAdj[$node.Id] | Sort-Object)) {
                if ($visited.Contains($nextId)) { continue }
                [void]$visited.Add($nextId)
                $depth = $node.Depth + 1
                $path = [System.Collections.Generic.List[string]]::new($node.Path)
                $path.Add($nextId)
                if ($depth -gt 1) {
                    # Only emit genuinely transitive reach (depth 1 is already the direct map).
                    $startNm = Get-GroupName $startId
                    $reachNm = Get-GroupName $nextId
                    $transitiveRows.Add([PSCustomObject]@{
                        SourceGroupId       = $startId
                        SourceGroupName     = if ($startNm) { $startNm } else { '<unresolved>' }
                        ReachableTargetId   = $nextId
                        ReachableTargetName = if ($reachNm) { $reachNm } else { '<unresolved>' }
                        Depth               = $depth
                        Path                = (@($path | ForEach-Object { $n = Get-GroupName $_; if ($n) { $n } else { $_ } }) -join ' -> ')
                    })
                }
                # Continue chaining only if this node is itself a source group.
                if ($fullAdj.ContainsKey($nextId)) {
                    $queue.Enqueue([PSCustomObject]@{ Id = $nextId; Depth = $depth; Path = $path })
                }
            }
        }
    }
}

#endregion

#region Write --------------------------------------------------------------------

$mapPath = Join-Path $OutputDirectory '_source_target_map.csv'
$mapRows | Sort-Object SourceGroupName, TargetGroupName | Export-Csv -LiteralPath $mapPath -NoTypeInformation -Encoding UTF8

$sourcePath = Join-Path $OutputDirectory '_source_groups.csv'
$sourceRows | Sort-Object @{Expression = 'TargetGroupCount'; Descending = $true }, SourceGroupName | Export-Csv -LiteralPath $sourcePath -NoTypeInformation -Encoding UTF8

$targetPath = Join-Path $OutputDirectory '_target_groups.csv'
$targetRows | Sort-Object @{Expression = 'SourceGroupCount'; Descending = $true }, TargetGroupName | Export-Csv -LiteralPath $targetPath -NoTypeInformation -Encoding UTF8

$rulesPath = Join-Path $OutputDirectory '_rules.csv'
$ruleRows | Sort-Object RuleName | Export-Csv -LiteralPath $rulesPath -NoTypeInformation -Encoding UTF8

$discrepancyPath = Join-Path $OutputDirectory '_discrepancies.csv'
$discrepancies | Sort-Object Category, Item | Export-Csv -LiteralPath $discrepancyPath -NoTypeInformation -Encoding UTF8

if ($IncludeTransitive) {
    $transitivePath = Join-Path $OutputDirectory '_transitive_map.csv'
    $transitiveRows | Sort-Object SourceGroupName, Depth, ReachableTargetName | Export-Csv -LiteralPath $transitivePath -NoTypeInformation -Encoding UTF8
}

#endregion

#region Report -------------------------------------------------------------------

Write-Host ""
Write-Host ("RBAC map built from {0} scoped rule(s)." -f $scopedRules.Count)
Write-Host ("  {0} source group(s) confer entitlements via {1} target group(s) over {2} source->target edge(s)." -f $sourceRows.Count, $targetRows.Count, $mapRows.Count)
Write-Host ("Output written to: {0}" -f (Resolve-Path $OutputDirectory))
Write-Host ("  Edge map:      {0}" -f (Split-Path $mapPath -Leaf))
Write-Host ("  Source groups: {0}" -f (Split-Path $sourcePath -Leaf))
Write-Host ("  Target groups: {0}" -f (Split-Path $targetPath -Leaf))
Write-Host ("  Per-rule:      {0}" -f (Split-Path $rulesPath -Leaf))
Write-Host ("  Discrepancies: {0}" -f (Split-Path $discrepancyPath -Leaf))
if ($IncludeTransitive) { Write-Host ("  Transitive:    {0} ({1} chained edge(s))" -f (Split-Path $transitivePath -Leaf), $transitiveRows.Count) }

Write-Host ""
Write-Host "Top source groups by number of target entitlements:" -ForegroundColor Cyan
$sourceRows | Sort-Object @{Expression = 'TargetGroupCount'; Descending = $true }, SourceGroupName |
    Select-Object -First 15 |
    Format-Table SourceGroupName, SourceGroupType, RuleCount, TargetGroupCount, IsAlsoTarget -AutoSize

$byCategory = $discrepancies | Group-Object Category | Sort-Object Name
if ($byCategory) {
    Write-Host "Discrepancies (see _discrepancies.csv):" -ForegroundColor Yellow
    foreach ($c in $byCategory) {
        $color = switch ($c.Name) {
            'SOURCE_GROUP_UNRESOLVED' { 'Red' }
            'TARGET_GROUP_UNRESOLVED' { 'Red' }
            default { 'DarkYellow' }
        }
        Write-Host ("  {0,-26} {1}" -f $c.Name, $c.Count) -ForegroundColor $color
    }
}
else { Write-Host "No discrepancies: every rule condition/target resolved cleanly." -ForegroundColor Green }

$chained = @($mapRows | Where-Object { $_.TargetIsAlsoSource }).Count
if ($chained -gt 0) {
    Write-Host ""
    Write-Host ("{0} edge(s) point at a target that is itself a source group (potential rule chaining). Re-run with -IncludeTransitive to expand the chained reach." -f $chained) -ForegroundColor DarkCyan
}

#endregion
