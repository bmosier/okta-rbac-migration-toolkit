# Okta RBAC Migration Toolkit

[![CI](https://github.com/bmosier/okta-rbac-migration-toolkit/actions/workflows/ci.yml/badge.svg)](https://github.com/bmosier/okta-rbac-migration-toolkit/actions/workflows/ci.yml)
[![PowerShell 7](https://img.shields.io/badge/PowerShell-7.2%2B-5391FE?logo=powershell&logoColor=white)](scripts/)
[![Okta PowerShell SDK](https://img.shields.io/badge/Okta.PowerShell-2.0.2-007DC1?logo=okta&logoColor=white)](https://github.com/okta/okta-sdk-powershell)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

A production-hardened PowerShell toolkit for **discovering, auditing, shadow-testing, and safely migrating Okta RBAC group memberships and Group Rules** — built with zero-trust safety boundaries, full pre/post CSV snapshots, eventual-consistency verification, and first-class exact-delta rollback.

---

## Why This Toolkit Exists

Large enterprise Okta tenants accumulate years of overlapping AD-synced `APP_GROUP`s, native `OKTA_GROUP`s, chained Group Rules (`isMemberOfAnyGroup(...)`), orphaned App Control groups, and manual direct assignments. Migrating or consolidating those entitlements in place is high-risk:

- Editing a live Group Rule immediately grants or revokes production SSO access.
- Blindly copying memberships across same-named groups (`AD` vs. `Okta`) under-grants or leaves no safe undo path.
- Okta group membership endpoints are **not read-your-writes consistent** and enforce strict HTTP `429` rate limits.

This toolkit breaks an enterprise Okta RBAC migration into **four safe, auditable, repeatable stages**.

---

## 4-Stage Migration Architecture

```mermaid
flowchart TB
    subgraph Stage1["1. Discover — Graph Mapping (Read-Only / Offline)"]
        direction LR
        MapScript["Get-RbacSourceTargetMap.ps1"]
        MapOut["6 CSV Views: Edges, Sources, Targets, Rules, Discrepancies, Transitive BFS"]
        MapScript --> MapOut
    end

    subgraph Stage2["2. Audit — Coverage & Orphan Detection (Read-Only)"]
        direction LR
        CovScript["Get-AppControlGroupCoverage.ps1"]
        CovOut["Verdicts: ASSIGNED_NO_RULE | UNASSIGNED_NO_RULE | RULE_AND_ASSIGNED | RULE_NO_APP"]
        CovScript --> CovOut
    end

    subgraph Stage3["3. Validate — Isolated Shadow Testing (TEST-Prefix Guarded)"]
        direction LR
        TestScript["Test-GroupRuleAssignment.ps1"]
        TestOut["Clones Rule Condition -> Throwaway TEST Group -> Subset Check -> Manifest Cleanup"]
        TestScript --> TestOut
    end

    subgraph Stage4["4. Migrate — Snapshot, Apply, Verify & Exact Rollback"]
        direction LR
        CopyScript["Copy-GroupMembership.ps1"]
        CopyOut["Snapshot -> Diff -> Confirm -> Apply -> Retry-Verify -> Delta Rollback"]
        CopyScript --> CopyOut
    end

    Stage1 --> Stage2 --> Stage3 --> Stage4
```

### Safe Copy, Eventual-Consistency Verify & Exact-Delta Rollback (`Copy-GroupMembership.ps1`)

```mermaid
sequenceDiagram
    autonumber
    participant Operator as IAM Engineer
    participant Tool as Copy-GroupMembership.ps1
    participant Okta as Okta REST API
    participant Audit as Local Run Folder (CSVs)

    Operator->>Tool: Run dry-run (default, no -Execute)
    Tool->>Okta: Paginated read of Source(s) & Target memberships
    Tool->>Audit: Write _snapshot_source_pre.csv, _snapshot_target_pre.csv, _diff_pre.csv, _plan.csv
    Tool->>Operator: Print exact WOULD-ADD / WOULD-REMOVE plan

    Operator->>Tool: Re-run with -Execute (interactive confirmation gate)
    Tool->>Okta: Add/Remove members (429 backoff + Deprovisioned skip)
    Tool->>Audit: Write _results.csv (exact applied delta)
    loop VerifyRetries (eventual-consistency polling)
        Tool->>Okta: Re-read Target membership after VerifyDelaySeconds
    end
    Tool->>Audit: Write _snapshot_target_post.csv & _diff_post.csv (flags external drift)

    Note over Operator,Audit: Optional Undo (-Rollback -Execute)
    Operator->>Tool: Replay _results.csv in reverse
    Tool->>Okta: Remove only users THIS run added and re-add only users THIS run removed
    Tool->>Audit: Re-verify target matches _snapshot_target_pre.csv
```

---

## Scripts Overview

| Script | Mode | Purpose | Key Safety & Engineering Features |
| :--- | :--- | :--- | :--- |
| [`Get-RbacSourceTargetMap.ps1`](scripts/Get-RbacSourceTargetMap.ps1) | Read-only (live or **100% offline CSV**) | Parses `isMemberOfAnyGroup(...)` and name-based Okta Group Rules into a complete `(source -> target)` entitlement graph. | 6 CSV views, reverse target index, BFS transitive reach (`-IncludeTransitive`), deleted/dangling group discrepancy detection, offline cache dump/replay. |
| [`Get-AppControlGroupCoverage.ps1`](scripts/Get-AppControlGroupCoverage.ps1) | Read-only (live) | Audits every App Control (`OKTA_GROUP`) for feeding Group Rules and assigned Okta Applications. | Classifies every group into `ASSIGNED_NO_RULE`, `UNASSIGNED_NO_RULE`, `RULE_AND_ASSIGNED`, or `RULE_NO_APP`. |
| [`Test-GroupRuleAssignment.ps1`](scripts/Test-GroupRuleAssignment.ps1) | Isolated writes (**`TEST`-prefixed only**) | Clones a live Group Rule's condition onto a throwaway `TEST*` group + rule, polls stabilization, and asserts real target membership is a subset. | Triple-checked ordinal `TEST` prefix guard (pre-create, post-create, and live re-read before `-Cleanup`), JSON resource manifest, CSV batch mode, full `-WhatIf`/`-Confirm`. |
| [`Copy-GroupMembership.ps1`](scripts/Copy-GroupMembership.ps1) | Dry-run default (`-Execute` required) | Copies (or `-Mirror`s) one or unioned multiple source groups into a native `OKTA_GROUP` target. | Pre/post CSV snapshots, ambiguous-name refusal with copy-paste ID commands, `DEPROVISIONED` guard, eventual-consistency verify retries, external drift detection, exact-delta `-Rollback`. |

---

## Instant Offline Quickstart (Zero Okta Credentials Required)

Try the full Group Rule graph mapper, transitive BFS expansion, and discrepancy detector immediately using the included synthetic Okta exports in [`samples/`](samples/):

```powershell
git clone https://github.com/bmosier/okta-rbac-migration-toolkit.git
cd okta-rbac-migration-toolkit

# Run Get-RbacSourceTargetMap completely offline against synthetic Okta CSVs
./scripts/Get-RbacSourceTargetMap.ps1 `
  -GroupsCsv ./samples/okta_groups.csv `
  -GroupRulesCsv ./samples/okta_group_rules.csv `
  -IncludeTransitive

# Run the Pester AST syntax & offline graph analysis test suite
Invoke-Pester -Path ./tests -Output Detailed
```

---

## Live Okta Prerequisites & Scopes

1. Install PowerShell 7.2+ and the official SDK (`Okta.PowerShell` 2.0.2+):
   ```powershell
   Install-Module Okta.PowerShell -Scope CurrentUser
   ```
2. Configure OAuth 2.0 device-code / client authentication in your session (`BaseUrl`, `ClientId`) with least-privilege scopes per script:
   - `Get-RbacSourceTargetMap.ps1`: `okta.groups.read` (or none in offline CSV mode)
   - `Get-AppControlGroupCoverage.ps1`: `okta.groups.read okta.apps.read`
   - `Test-GroupRuleAssignment.ps1`: `okta.groups.read okta.groups.manage`
   - `Copy-GroupMembership.ps1`: `okta.groups.read okta.groups.manage`

All four scripts share consistent RFC 5988 `Link` header cursor pagination (`Get-NextAfterCursor`), automatic HTTP `429` retry using Okta's `x-rate-limit-reset` header, and optional `-ThrottleMilliseconds` pacing for large enterprise tenants.

---

## Documentation

- [4-Stage Okta RBAC Migration Playbook](docs/migration-playbook.md)
- Companion IAM portfolio repos:
  - [`juicer`](https://github.com/bmosier/juicer) — Event-driven Entra ID → Jira identity audit streaming on Azure Durable Functions
  - [`rbac-on-abac`](https://github.com/bmosier/rbac-on-abac) — Declarative RBAC-on-ABAC reconciliation for Entra ID Dynamic Groups & Exchange Online

---

## License

MIT — see [LICENSE](LICENSE).
