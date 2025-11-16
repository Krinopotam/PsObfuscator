using namespace System.Management.Automation.Language

using module ".\vars-mapper.psm1"
using module "..\core\ast-model.psm1"
using module "..\core\var-info.psm1"

Class VarReplacer {
    [hashtable]$config
    [AstModel]$astModel

    VarReplacer (
        [hashtable]$Config,
        [AstModel]$AstModel
    ) {
        $this.config = $Config
        $this.astModel = $AstModel
    }

    [System.Collections.ArrayList]GetReplacements() {
        $varsMapper = [VarsMapper]::new($this.config, $this.astModel)
        $varsMap = $varsMapper.GetMap()

        $replacements = [System.Collections.ArrayList]::new()
        Write-Host "        Generating variable replacements..." -ForegroundColor Green
        $this.FillVarReplacements($this.AstModel.ast, $varsMap, $replacements)
        Write-Host "        Variable replacements generated. Total replacements: $($replacements.Count)" -ForegroundColor Green
        return $replacements
    }

    [void]FillVarReplacements(
        [ScriptBlockAst]$SbAst,
        [hashtable]$VarsMap,
        [System.Collections.ArrayList]$Replacements
    ) {

        if (-not $SbAst -is [ScriptBlockAst]) { throw "Expected ScriptBlockAst" }
                
        $this.SetVarReplacementsForSb($VarsMap, $SbAst, $Replacements)

        [ScriptBlockAst[]]$childrenSb = $this.astModel.FindAstChildrenByType($SbAst, [ScriptBlockAst], "firstChildren", $null)
            
        foreach ($childSb in $childrenSb) {
            $this.FillVarReplacements($childSb, $VarsMap, $Replacements)
        }
    }

    # fill $Replacements for variables replacement
    SetVarReplacementsForSb(
        [hashtable]$VarsMap,
        [ScriptBlockAst]$SbAst,
        [System.Collections.ArrayList]$Replacements
    ) {
        

        $varsAst = $sbAst.FindAll({ 
                param($node)
                $node -is [VariableExpressionAst]
            }, $false)

        foreach ($varAst in $varsAst) {
            $varInfo = $this.astModel.GetAstVariableInfo($varAst, $SbAst)
            $specialVarInfo = $this.ProcessSpecialVars($varInfo, $SbAst)
            if ($specialVarInfo) { $varInfo = $specialVarInfo }
            if (-not $varInfo) { continue }
            #TODO: implement text strings variable names in Get-Variable -Name "my1" -Scope Local -ValueOnly
        
            [VarInfo]$assignedVarInfo = $this.FindAssignedVarInfo($VarsMap, $varInfo, $SbAst)
            if (-not $assignedVarInfo) { 
                if (-not $varInfo.IsScoped -and -not $varInfo.IsParameter -and -not  $this.astModel.builtinVars.Contains($varInfo.OriginalName)) {
                    Write-Warning "The '$($varInfo.OriginalName)' is not defined. It may cause side effects. Line: $($varAst.Extent.StartLineNumber), column: $($varAst.Extent.StartColumnNumber)."
                }
                continue 
            }

            # not obfuscate variables assigned in function parameters
            if ($assignedVarInfo.IsParameter) { continue }

            $obfuscatedName = $assignedVarInfo.ObfuscatedName
            if ($varInfo.IsScoped) { $obfuscatedName = $varInfo.Scope + ":" + $obfuscatedName }

            # 1 char offset is needed because obfuscatedName is returned without the beginning character of the variable ($), so we save the beginning character of the variable (it can be not only $, but also @)
            $startOffset = 1
            $lengthOffset = $startOffset
            if ($varInfo.IsString) { $lengthOffset++ } # if variable is string, we need to keep the quotes
            [void]$Replacements.Add(@{ Start = $varInfo.Ast.Extent.StartOffset + $startOffset; Length = $varInfo.Ast.Extent.EndOffset - $varInfo.Ast.Extent.StartOffset - $lengthOffset; Replacement = $obfuscatedName })
        }
    }

    # recursively find variable assigning in current and parent scriptblocks
    [VarInfo]FindAssignedVarInfo(
        [hashtable]$VarsMap,
        [VarInfo]$VarInfo,
        [ScriptBlockAst]$SbAst
    ) {
        if (-not $VarInfo -or $VarInfo.IsParameter) { return $null }

        # get current scriptblock assigned variables
        $assignVarsInfo = $VarsMap[$SbAst]

        # if variable is assigned in current scriptblock
        if ($assignVarsInfo -and $assignVarsInfo.ContainsKey($VarInfo.FullName)) {
            return  $assignVarsInfo[$VarInfo.FullName]
        }

        # else find variable in parent scriptblock
        $parentSb = $this.astModel.GetAstParentScriptBlock($SbAst)

        # if no parent scriptblock then we are in root scriptblock
        if (-not $parentSb -and $VarsMap.ContainsKey($SbAst)) { 
            $assignVarsInfo = $VarsMap[$SbAst]

            # if variable is global or script then we need to find it in root scriptblock only
            if ($VarInfo.Scope -eq "global" -or $VarInfo.Scope -eq "script") { 
                if ($assignVarsInfo.ContainsKey($VarInfo.FullName)) { return $assignVarsInfo[$VarInfo.FullName] }
                return $null
            }
            # if variable is local but scope is not directly defined then we need to find it in root scriptblock global and script scoped variables
            elseif (-not $VarInfo.IsScoped -and $VarInfo.Scope -eq "local" ) {
                $scriptName = "script:" + $VarInfo.Name
                if ($assignVarsInfo.ContainsKey($scriptName)) { return $assignVarsInfo[$scriptName] }

                $globalName = "global:" + $VarInfo.Name
                if ($assignVarsInfo.ContainsKey($globalName)) { return $assignVarsInfo[$globalName] }
            }

            return $null 
        }

        return $this.FindAssignedVarInfo($VarsMap, $VarInfo, $parentSb)
    }

    # Check if variable is special. If not then return original VarInfo, else return special VarInfo
    [VarInfo]ProcessSpecialVars([VarInfo]$VarInfo, [ScriptBlockAst]$SbAst) {
        if (-not $VarInfo) { return $VarInfo }

        if ($VarInfo.Name -eq "ExecutionContext") { return $this.GetVarInfoFromExecutionContext($VarInfo, $SbAst) }
        return $VarInfo
    }

    # Get variable info from ExecutionContext (like $ExecutionContext.SessionState.PSVariable.GetValue("VarName"))
    [VarInfo]GetVarInfoFromExecutionContext([VarInfo]$VarInfo, [ScriptBlockAst]$SbAst) {
        $executionContextAst = $VarInfo.Ast
        if ($executionContextAst.Parent -isnot [MemberExpressionAst] -or $executionContextAst.Parent.Member -isnot [CommandElementAst] -or $executionContextAst.Parent.Member.Value -ne "SessionState") { return $null }
        
        $sessionStateAst = $executionContextAst.Parent
        if ($sessionStateAst.Parent -isnot [MemberExpressionAst] -or $sessionStateAst.Parent.Member -isnot [CommandElementAst] -or $sessionStateAst.Parent.Member.Value -ne "PSVariable") { return $null }
        
        $psVariableAst = $sessionStateAst.Parent
        if ($psVariableAst.Parent -isnot [InvokeMemberExpressionAst] -or $psVariableAst.Parent.Member -isnot [CommandElementAst] -or $psVariableAst.Parent.Member.Value -ne "GetValue") { return $null }
        
        $getValueAst = $psVariableAst.Parent
        if (-not $getValueAst.arguments -or $getValueAst.arguments[0] -isnot [StringConstantExpressionAst]) { return $null }

        $varName = $getValueAst.arguments[0].Value
        
        return [VarInfo]::new(
            $varName, #Name: name without scope    
            "local:$varName", #FullName: name with scope
            $varName, #OriginalName: name as it was in code
            "local", #Scope: "local", "global", "script" and so on
            $false, #IsScoped: Is scope defined
            $false, #IsSplatted: Is variable splatted (used @ instead $)
            $false, #IsParameter: Is variable in function parameter
            $getValueAst.arguments[0], #Ast: Ast instance
            $SbAst, #ScriptBlockAst: Parent script block instance Ast
            $true #isString
        )
    }
}