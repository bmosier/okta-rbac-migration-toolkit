# 4-Stage Okta RBAC Migration Playbook

This playbook describes how the four scripts in `scripts/` work together during a live enterprise Okta RBAC consolidation or AD-to-Okta group migration.

---

## Stage 1 — Map the Existing RBAC Graph (`Get-RbacSourceTargetMap.ps1`)

Capture a read-only baseline and cache the tenant's groups and rules locally so subsequent slicing and planning runs require zero API calls:

```powershell
./scripts/Get-RbacSourceTargetMap.ps1 `
  -DumpGroupsCsv ./cache_groups.csv `
  -DumpGroupRulesCsv ./cache_rules.csv `
  -IncludeTransitive
```

Review the generated CSVs:
- `_source_groups.csv`: Answers *"What downstream entitlements does each source group confer?"*
- `_target_groups.csv`: Reverse index — answers *"Which rules must be repointed when migrating a target entitlement?"*
- `_transitive_map.csv`: Identifies chained rules (`A -> B -> C`) where Okta real-time evaluation may lag or surprise operators.
- `_discrepancies.csv`: Highlights deleted group IDs still referenced in live rules, attribute-only rules, and name-based rules.

---

## Stage 2 — Identify Orphaned or Manually Managed App Control Groups (`Get-AppControlGroupCoverage.ps1`)

Before migrating application assignments, surface App Control groups that have no automated Group Rule feeding them or no applications assigned:

```powershell
./scripts/Get-AppControlGroupCoverage.ps1 -IncludeAll
```

Prioritize groups marked **`ASSIGNED_NO_RULE`** (granting live app access via manual membership) and schedule **`UNASSIGNED_NO_RULE`** shells for cleanup.

---

## Stage 3 — Shadow-Test Rule Conditions Without Touching Production (`Test-GroupRuleAssignment.ps1`)

Before modifying or consolidating any Group Rule, validate its condition safely against throwaway `TEST`-prefixed resources:

```powershell
# Preview first
./scripts/Test-GroupRuleAssignment.ps1 `
  -SourceRuleName '[RBAC] App Con - AWS SSO' `
  -TestGroupName 'TEST-rbac-aws-sso' `
  -WhatIf

# Run shadow test (or batch via -InputCsv ./samples/rules_to_test.example.csv)
./scripts/Test-GroupRuleAssignment.ps1 `
  -SourceRuleName '[RBAC] App Con - AWS SSO' `
  -TestGroupName 'TEST-rbac-aws-sso'

# Tear down TEST resources using the generated manifest
./scripts/Test-GroupRuleAssignment.ps1 `
  -Cleanup `
  -ManifestPath ./grouprule_test_<timestamp>/_test_resources_manifest.json
```

---

## Stage 4 — Copy, Verify, and Retain Exact-Delta Rollback (`Copy-GroupMembership.ps1`)

Always run a dry run first to produce pre-change snapshots and review `_plan.csv`:

```powershell
# 1. Dry run (no changes)
./scripts/Copy-GroupMembership.ps1 `
  -SourceGroup 'RBAC - Platform Engineering','RBAC - Cloud Security' `
  -TargetGroup 'App Con - AWS SSO'

# 2. Apply with interactive confirmation and eventual-consistency verification
./scripts/Copy-GroupMembership.ps1 `
  -SourceGroup 'RBAC - Platform Engineering','RBAC - Cloud Security' `
  -TargetGroup 'App Con - AWS SSO' `
  -Execute

# 3. Roll back exact delta if needed (never touches pre-existing target members)
./scripts/Copy-GroupMembership.ps1 -Rollback -Execute
```
