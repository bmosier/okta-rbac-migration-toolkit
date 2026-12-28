<#
.SYNOPSIS
    Reports every "App Con" Okta group's membership-rule coverage and, live from
    Okta, which application(s) it is actually assigned to - so orphaned App Con
    groups (no rule feeding them, and/or not assigned to any app) can be spotted.

.DESCRIPTION
    In the App con / native-RBAC model an App Con group's membership is meant
    to be fed by a group rule (isMemberOfAnyGroup(...) -> assign into the App Con
    group), and the group itself is assigned to an application (usually carrying a
    role). Two things can be missing:

      - no group RULE targets the group  -> no automated membership feed
                                             (members, if any, were added directly)
      - the group is assigned to no APP   -> it grants nothing; likely a leftover shell

    This script determines both, entirely read-only:

      1. Lists all groups and all group rules once (live). A group "has a rule" if any
         rule's assignment action targets its id.
      2. Selects the native App Con groups (Type OKTA_GROUP, name 'App Con*').
         By default only those with NO targeting rule are reported; -IncludeAll emits
         every App Con group with a HasGroupRule column.
      3. For each selected group, lists its assigned applications live
         (Invoke-OktaListAssignedApplicationsForGroup) and records them.

    Each group gets a Verdict:
      - ASSIGNED_NO_RULE    assigned to >=1 app but no rule feeds it (membership is
                            manual/direct - the case the remap is meant to fix)
      - UNASSIGNED_NO_RULE  no rule AND assigned to no app (likely an orphan shell)
      - RULE_AND_ASSIGNED   (only with -IncludeAll) healthy: fed by a rule and assigned
      - RULE_NO_APP         (only with -IncludeAll) fed by a rule but assigned to no app

    Nothing is modified. Verified against Okta.PowerShell 2.0.2 cmdlets
    Invoke-OktaListGroups, Invoke-OktaListGroupRules,
    Invoke-OktaListAssignedApplicationsForGroup.

.PARAMETER IncludeAll
    Emit every App Con group (with HasGroupRule / Verdict), not just the rule-less
    ones. Default: only groups with no targeting rule.

.PARAMETER NamePrefix
    Group-name prefix that identifies an App Con group. Default 'App Con'.

.PARAMETER OutputDirectory
    Where the CSV is written. Defaults to a timestamped file beside this script.

.EXAMPLE
    .\Get-AppControlGroupCoverage.ps1

    Live report of the App Con groups with no membership rule, each annotated with
    the app(s) it is assigned to and a Verdict.

.EXAMPLE
    .\Get-AppControlGroupCoverage.ps1 -IncludeAll

    Same enrichment for EVERY App Con group, healthy ones included.

.NOTES
    Requires Okta.PowerShell (Install-Module Okta.PowerShell) and a token with
    okta.groups.read + okta.apps.read. Read-only.
#>

[CmdletBinding()]
param(
    [Parameter()]
    [switch]$IncludeAll,

    [Parameter()]
    [string]$NamePrefix = 'App Con',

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

if (-not $OutputDirectory) { $OutputDirectory = $PSScriptRoot }
if (-not (Test-Path -LiteralPath $OutputDirectory)) {
    New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
}

#region Module / connection ------------------------------------------------------

if (-not (Get-Module -ListAvailable -Name Okta.PowerShell)) {
    throw "Okta.PowerShell module not found. Install it with: Install-Module Okta.PowerShell"
}
Import-Module Okta.PowerShell -ErrorAction Stop

if ($MaxRetries -gt 0 -and (Get-Command Set-OktaConfigurationMaxRetries -ErrorAction SilentlyContinue)) {
    Set-OktaConfigurationMaxRetries -MaxRetries $MaxRetries | Out-Null
}

# Authenticate: uncomment/fill this block (or dot-source the shared .env) first.
# Needs okta.groups.read to list groups+rules and okta.apps.read to list a group's apps.
$Configuration = Get-OktaConfiguration
$Configuration.BaseUrl = ''
$Configuration.ClientId = ''
$Configuration.Scope = "okta.groups.read okta.apps.read"

# Invoke-OktaEstablishAccessToken

#endregion

#region Pagination / retry helpers -----------------------------------------------
# Same helpers as Get-AppRoleGrants.ps1 / Get-GroupRemovalDependencies.ps1.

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

#endregion

#region Gather groups + rules ----------------------------------------------------

Write-Host "Retrieving all Okta groups..."
$allGroups = Invoke-OktaPaginated -FunctionName 'Invoke-OktaListGroups'
Write-Host ("  {0} group(s)." -f @($allGroups).Count)

Write-Host "Retrieving all group rules..."
$allRules = Invoke-OktaPaginated -FunctionName 'Invoke-OktaListGroupRules'
Write-Host ("  {0} rule(s)." -f @($allRules).Count)

# Group ids that are the assignment TARGET of at least one rule (any status), plus a
# by-id map of the rule names/statuses feeding each so the CSV can name them.
$ruleNamesByTarget = @{}
foreach ($r in $allRules) {
    $targetIds = @()
    try { $targetIds = @($r.Actions.AssignUserToGroups.GroupIds) } catch { $targetIds = @() }
    # Fallback: some shapes expose it as a flat string/property - scan for ids.
    if (@($targetIds).Count -eq 0) {
        $flat = try { ($r | ConvertTo-Json -Depth 6 -Compress) } catch { '' }
        $targetIds = [regex]::Matches($flat, '00g[0-9a-zA-Z]+') | ForEach-Object { $_.Value }
    }
    $rStatus = try { [string]$r.Status } catch { '' }
    $rName = try { [string]$r.Name } catch { '' }
    foreach ($tid in $targetIds) {
        if ([string]::IsNullOrWhiteSpace($tid)) { continue }
        if (-not $ruleNamesByTarget.ContainsKey($tid)) { $ruleNamesByTarget[$tid] = [System.Collections.Generic.List[string]]::new() }
        $ruleNamesByTarget[$tid].Add(("{0} [{1}]" -f $rName, $rStatus))
    }
}

$appControl = @($allGroups | Where-Object {
        $n = try { [string]$_.Profile.Name } catch { $null }
        $t = try { [string]$_.Type } catch { $null }
        $n -like "$NamePrefix*" -and $t -eq 'OKTA_GROUP'
    })

$selected = if ($IncludeAll) { $appControl } else { @($appControl | Where-Object { -not $ruleNamesByTarget.ContainsKey($_.Id) }) }

Write-Host ("App Con groups: {0} total; reporting {1}{2}." -f `
        @($appControl).Count, @($selected).Count, $(if ($IncludeAll) { ' (all)' } else { ' with no rule' }))

#endregion

#region Enrich with live app assignments -----------------------------------------

$rows = [System.Collections.Generic.List[object]]::new()
$i = 0
foreach ($g in ($selected | Sort-Object { $_.Profile.Name })) {
    $i++
    $gid = [string]$g.Id
    $gName = try { [string]$g.Profile.Name } catch { '' }
    Write-Host ("  [{0}/{1}] {2}" -f $i, @($selected).Count, $gName)

    $apps = @()
    $appErr = ''
    try { $apps = @(Invoke-OktaPaginated -FunctionName 'Invoke-OktaListAssignedApplicationsForGroup' -Parameters @{ GroupId = $gid }) }
    catch { $appErr = $_.Exception.Message; $apps = @() }

    $activeApps = @($apps | Where-Object { $_.PSObject.Properties['Status'] -and [string]$_.Status -eq 'ACTIVE' })
    $hasRule = $ruleNamesByTarget.ContainsKey($gid)
    $assigned = @($apps).Count -gt 0

    $verdict =
    if ($hasRule -and $assigned) { 'RULE_AND_ASSIGNED' }
    elseif ($hasRule -and -not $assigned) { 'RULE_NO_APP' }
    elseif (-not $hasRule -and $assigned) { 'ASSIGNED_NO_RULE' }
    else { 'UNASSIGNED_NO_RULE' }

    $rows.Add([PSCustomObject]@{
            GroupId           = $gid
            GroupName         = $gName
            HasGroupRule      = $hasRule
            RuleNames         = if ($hasRule) { ($ruleNamesByTarget[$gid] -join '; ') } else { '' }
            AssignedToApp     = $assigned
            AppCount          = @($apps).Count
            ActiveAppCount    = @($activeApps).Count
            ApplicationLabels = (@($apps | ForEach-Object { $_.Label }) -join '; ')
            ApplicationStatuses = (@($apps | ForEach-Object { $_.Status }) -join '; ')
            SignOnModes       = (@($apps | ForEach-Object { if ($_.PSObject.Properties.Name -contains 'SignOnMode') { $_.SignOnMode } }) -join '; ')
            Verdict           = $verdict
            Error             = $appErr
        })
}

#endregion

#region Output -------------------------------------------------------------------

$stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
$suffix = if ($IncludeAll) { 'all' } else { 'no_rule' }
$outPath = Join-Path $OutputDirectory ("app_control_group_coverage_{0}_{1}.csv" -f $suffix, $stamp)
$rows | Export-Csv -LiteralPath $outPath -NoTypeInformation -Encoding UTF8

Write-Host ""
foreach ($grp in ($rows | Group-Object Verdict | Sort-Object Name)) {
    Write-Host ("  {0,-20} {1}" -f $grp.Name, $grp.Count)
}
Write-Host ("Rows: {0}. Written to: {1}" -f @($rows).Count, $outPath)

#endregion
