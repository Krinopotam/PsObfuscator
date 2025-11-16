using namespace System.Management.Automation.Language

Class VarInfo {
    # short name without scope
    [string]$Name
    # full name with scope
    [string]$FullName
    # original name, as it was in code
    [string]$OriginalName
    # Scope: "local", "global", "script" and so on
    [string]$Scope
    # Is scope defined
    [bool]$IsScoped
    # Is variable splatted (used @ instead $)
    [bool]$IsSplatted
    # Ast instance
    [Ast]$Ast
    # Parent script block instance Ast
    [ScriptBlockAst]$ScriptBlockAst
    # Is variable in function parameter
    [bool]$IsParameter
    # obfuscated name
    [string]$ObfuscatedName=""
    # special variable, passed as string
    [bool]$IsString = $false

    VarInfo (
        [string]$Name,
        [string]$FullName,
        [string]$OriginalName,
        [string]$Scope,
        [bool]$IsScoped,
        [bool]$IsSplatted,
        [bool]$IsParameter,
        [Ast]$Ast,
        [ScriptBlockAst]$ScriptBlockAst,
        [bool]$IsString
    ) {
        $this.Name = $Name
        $this.FullName = $FullName
        $this.OriginalName = $OriginalName
        $this.Scope = $Scope
        $this.IsScoped = $IsScoped
        $this.IsSplatted = $IsSplatted
        $this.IsParameter = $IsParameter
        $this.Ast = $Ast
        $this.ScriptBlockAst = $ScriptBlockAst
        $this.ObfuscatedName = $OriginalName
        $this.IsString = $IsString
    }
}