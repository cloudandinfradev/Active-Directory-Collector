#Requires -Version 5.1
<#
    SafetyLint.psm1 - static safety lint (plan section 39.3).

    Parses every package script with the built-in PowerShell parser
    ([System.Management.Automation.Language.Parser]) and reports:
      * any command outside the allow-list, or matching a prohibited pattern
      * write commands outside the files allowed to use them
      * Invoke-CimMethod other than the StdRegProv read methods (literal names only)
      * dynamic invocation (& $variable) outside the native-tool wrapper and the section runner
      * prohibited .NET / ADSI methods (CommitChanges, Put, DeleteTree, Verify*Trust..., downloads)
      * prohibited text in strings or type names (Win32_Product, WebClient, Install-Module, URLs...)
      * prohibited native-tool switches (/sc_verify, /syncall, /fix, ...) in string literals
      * file-writing .NET types outside the export module
#>

function Get-PackageScriptFiles {
    <# .SYNOPSIS Returns the package .ps1 and .psm1 files (tests excluded). #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)] [string]$PackageRoot)
    $files = @()
    $files += @(Get-ChildItem -LiteralPath $PackageRoot -Filter '*.ps1' -File)
    $files += @(Get-ChildItem -LiteralPath (Join-Path -Path $PackageRoot -ChildPath 'Modules') -Filter '*.psm1' -File)
    $files | ForEach-Object { $_.FullName }
}

function Invoke-SafetyLint {
    <#
    .SYNOPSIS
        Lints script files against the safety allow-list. Returns one finding per problem;
        no findings means the code passes.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [string[]]$Path,
        [Parameter(Mandatory = $true)] [hashtable]$AllowList
    )

    $findings = New-Object -TypeName System.Collections.ArrayList
    $asts = @{}
    $defined = @{}
    foreach ($file in $Path) {
        $tokens = $null
        $errors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($file, [ref]$tokens, [ref]$errors)
        foreach ($e in @($errors)) {
            [void]$findings.Add([pscustomobject]@{ File = (Split-Path -Path $file -Leaf); Line = $e.Extent.StartLineNumber; Rule = 'ParseError'; Text = $e.Message })
        }
        $asts[$file] = $ast
        foreach ($fn in $ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)) {
            $defined[$fn.Name.ToLowerInvariant()] = $true
        }
    }

    $prohibitedSwitches = @()
    foreach ($tool in $AllowList.NativeTools.Keys) {
        foreach ($p in @($AllowList.NativeTools[$tool].Prohibited)) {
            if (([string]$p).StartsWith('/')) { $prohibitedSwitches += ([string]$p).ToLowerInvariant() }
        }
    }

    foreach ($file in $Path) {
        $ast = $asts[$file]
        $leaf = Split-Path -Path $file -Leaf

        foreach ($command in $ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.CommandAst] }, $true)) {
            $name = $command.GetCommandName()
            $line = $command.Extent.StartLineNumber
            if (-not $name) {
                if ($AllowList.DynamicInvocationFiles -notcontains $leaf) {
                    [void]$findings.Add([pscustomobject]@{ File = $leaf; Line = $line; Rule = 'DynamicInvocation'; Text = $command.Extent.Text })
                }
                continue
            }
            if ($defined.ContainsKey($name.ToLowerInvariant())) { continue }

            $isException = @($AllowList.ProhibitedCommandExceptions) -contains $name
            $prohibited = $false
            foreach ($pattern in @($AllowList.ProhibitedCommands)) { if ($name -like $pattern) { $prohibited = $true } }
            if ($prohibited -and -not $isException) {
                [void]$findings.Add([pscustomobject]@{ File = $leaf; Line = $line; Rule = 'ProhibitedCommand'; Text = $name })
                continue
            }
            $allowed = $false
            foreach ($pattern in @($AllowList.AllowedCommands)) { if ($name -like $pattern) { $allowed = $true } }
            if (-not $allowed) {
                [void]$findings.Add([pscustomobject]@{ File = $leaf; Line = $line; Rule = 'CommandNotAllowed'; Text = $name })
                continue
            }
            if ($AllowList.RestrictedWriteCommands.ContainsKey($name)) {
                if (@($AllowList.RestrictedWriteCommands[$name]) -notcontains $leaf) {
                    [void]$findings.Add([pscustomobject]@{ File = $leaf; Line = $line; Rule = 'WriteCommandOutsideExport'; Text = $name })
                }
            }
            if ($name -eq 'Invoke-CimMethod') {
                $className = $null
                $methodName = $null
                $elements = @($command.CommandElements)
                for ($i = 0; $i -lt $elements.Count; $i++) {
                    $element = $elements[$i]
                    if ($element -is [System.Management.Automation.Language.CommandParameterAst] -and ($i + 1) -lt $elements.Count) {
                        $next = $elements[$i + 1]
                        $value = $null
                        if ($next -is [System.Management.Automation.Language.StringConstantExpressionAst]) { $value = $next.Value }
                        if ($element.ParameterName -eq 'ClassName') { $className = $value }
                        if ($element.ParameterName -eq 'MethodName') { $methodName = $value }
                    }
                }
                $allowedMethods = @()
                if ($className -and $AllowList.AllowedCimMethods.ContainsKey($className)) { $allowedMethods = @($AllowList.AllowedCimMethods[$className]) }
                if (-not $className -or -not $methodName -or $allowedMethods -notcontains $methodName) {
                    [void]$findings.Add([pscustomobject]@{ File = $leaf; Line = $line; Rule = 'CimMethodNotAllowed'; Text = $command.Extent.Text })
                }
            }
        }

        foreach ($member in $ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.InvokeMemberExpressionAst] }, $true)) {
            if ($member.Member -is [System.Management.Automation.Language.StringConstantExpressionAst]) {
                $methodName = $member.Member.Value
                if (@($AllowList.ProhibitedMethods) -contains $methodName) {
                    [void]$findings.Add([pscustomobject]@{ File = $leaf; Line = $member.Extent.StartLineNumber; Rule = 'ProhibitedMethod'; Text = $member.Extent.Text })
                }
            }
            else {
                [void]$findings.Add([pscustomobject]@{ File = $leaf; Line = $member.Extent.StartLineNumber; Rule = 'DynamicMethodName'; Text = $member.Extent.Text })
            }
        }

        $strings = @($ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.StringConstantExpressionAst] -or $node -is [System.Management.Automation.Language.ExpandableStringExpressionAst] }, $true))
        foreach ($s in $strings) {
            $value = [string]$s.Value
            foreach ($text in @($AllowList.ProhibitedText)) {
                if ($value.IndexOf($text, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
                    [void]$findings.Add([pscustomobject]@{ File = $leaf; Line = $s.Extent.StartLineNumber; Rule = 'ProhibitedText'; Text = $value })
                }
            }
            $lower = $value.ToLowerInvariant()
            foreach ($switch in $prohibitedSwitches) {
                if ($lower -eq $switch -or $lower.StartsWith($switch + ':')) {
                    [void]$findings.Add([pscustomobject]@{ File = $leaf; Line = $s.Extent.StartLineNumber; Rule = 'ProhibitedNativeSwitch'; Text = $value })
                }
            }
        }

        $types = @($ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.TypeExpressionAst] -or $node -is [System.Management.Automation.Language.TypeConstraintAst] }, $true))
        foreach ($t in $types) {
            $typeName = [string]$t.TypeName.FullName
            foreach ($text in @($AllowList.ProhibitedText)) {
                if ($typeName.IndexOf($text, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
                    [void]$findings.Add([pscustomobject]@{ File = $leaf; Line = $t.Extent.StartLineNumber; Rule = 'ProhibitedType'; Text = $typeName })
                }
            }
            foreach ($restricted in $AllowList.RestrictedTypes.Keys) {
                if ($typeName -eq $restricted -and @($AllowList.RestrictedTypes[$restricted]) -notcontains $leaf) {
                    [void]$findings.Add([pscustomobject]@{ File = $leaf; Line = $t.Extent.StartLineNumber; Rule = 'RestrictedType'; Text = $typeName })
                }
            }
        }
    }
    , $findings
}

Export-ModuleMember -Function Get-PackageScriptFiles, Invoke-SafetyLint
