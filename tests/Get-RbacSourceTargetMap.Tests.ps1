# Offline end-to-end verification tests for Get-RbacSourceTargetMap.ps1 and AST syntax validation
# Run with: Invoke-Pester -Path ./tests -Output Detailed

BeforeAll {
    $script:RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
    $script:ScriptsDir = Join-Path $script:RepoRoot 'scripts'
    $script:SamplesDir = Join-Path $script:RepoRoot 'samples'
}

Describe 'PowerShell Script Syntax & Structure' {
    It 'parses all scripts cleanly with zero PowerShell AST syntax errors' {
        $files = Get-ChildItem -Path $script:ScriptsDir -Filter '*.ps1'
        $files.Count | Should -Be 4

        foreach ($file in $files) {
            $tokens = $null
            $parseErrors = $null
            [System.Management.Automation.Language.Parser]::ParseFile(
                $file.FullName,
                [ref]$tokens,
                [ref]$parseErrors
            ) | Out-Null

            $parseErrors.Count | Should -Be 0 -Because "$($file.Name) must have zero syntax errors"
        }
    }
}

Describe 'Get-RbacSourceTargetMap.ps1 Offline Graph Analysis' {
    BeforeAll {
        $script:OutDir = Join-Path ([System.IO.Path]::GetTempPath()) ("okta_rbac_test_" + [guid]::NewGuid().ToString('N'))
        $mapScript = Join-Path $script:ScriptsDir 'Get-RbacSourceTargetMap.ps1'

        & $mapScript `
            -GroupsCsv (Join-Path $script:SamplesDir 'okta_groups.csv') `
            -GroupRulesCsv (Join-Path $script:SamplesDir 'okta_group_rules.csv') `
            -IncludeTransitive `
            -OutputDirectory $script:OutDir | Out-Null
    }

    AfterAll {
        if ($script:OutDir -and (Test-Path -LiteralPath $script:OutDir)) {
            Remove-Item -LiteralPath $script:OutDir -Recurse -Force
        }
    }

    It 'emits all 6 expected CSV artifacts' {
        foreach ($name in @(
            '_source_target_map.csv',
            '_source_groups.csv',
            '_target_groups.csv',
            '_rules.csv',
            '_discrepancies.csv',
            '_transitive_map.csv'
        )) {
            Test-Path -LiteralPath (Join-Path $script:OutDir $name) | Should -BeTrue -Because "$name should be generated"
        }
    }

    It 'expands multi-source, multi-target, and name-based rules into accurate edges' {
        $edges = @(Import-Csv -LiteralPath (Join-Path $script:OutDir '_source_target_map.csv'))
        # Expected edges:
        #   Rule 1: SRC1->TGT10, SRC2->TGT10 (2)
        #   Rule 2: SRC1->TGT11, SRC1->TGT12, SRC3->TGT11, SRC3->TGT12 (4)
        #   Rule 3: TGT10->TGT13 (1)
        #   Rule 4: SRC4->TGT14 (1)
        #   Rule 6: DELETED99->TGT11 (1)
        $edges.Count | Should -Be 9
    }

    It 'computes transitive rule chaining (Platform Eng & Cloud Sec -> AWS Prod Admin)' {
        $trans = @(Import-Csv -LiteralPath (Join-Path $script:OutDir '_transitive_map.csv'))
        $awsProdRows = @($trans | Where-Object { $_.ReachableTargetId -eq '00gTGT000000000013' })
        $awsProdRows.Count | Should -BeGreaterOrEqual 2
    }

    It 'flags deleted group references, name-based rules, and attribute-only rules in discrepancies' {
        $disc = @(Import-Csv -LiteralPath (Join-Path $script:OutDir '_discrepancies.csv'))
        $categories = @($disc | ForEach-Object { $_.Category })
        $categories | Should -Contain 'SOURCE_GROUP_UNRESOLVED'
        $categories | Should -Contain 'NAME_BASED_CONDITION'
        $categories | Should -Contain 'RULE_NO_GROUP_CONDITION'
        $raw = Get-Content -LiteralPath (Join-Path $script:OutDir '_discrepancies.csv') -Raw
        $raw | Should -Match '00gDELETED000000099'
        $raw | Should -Match 'Finance Department Rule'
    }

    It 'respects -ActiveRulesOnly by excluding INACTIVE rules' {
        $activeOut = Join-Path ([System.IO.Path]::GetTempPath()) ("okta_rbac_active_" + [guid]::NewGuid().ToString('N'))
        try {
            & (Join-Path $script:ScriptsDir 'Get-RbacSourceTargetMap.ps1') `
                -GroupsCsv (Join-Path $script:SamplesDir 'okta_groups.csv') `
                -GroupRulesCsv (Join-Path $script:SamplesDir 'okta_group_rules.csv') `
                -ActiveRulesOnly `
                -OutputDirectory $activeOut | Out-Null

            $activeEdges = @(Import-Csv -LiteralPath (Join-Path $activeOut '_source_target_map.csv'))
            $activeEdges.Count | Should -Be 8
        }
        finally {
            if (Test-Path -LiteralPath $activeOut) {
                Remove-Item -LiteralPath $activeOut -Recurse -Force
            }
        }
    }
}
