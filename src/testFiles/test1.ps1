[CmdletBinding()]
param(
    [boolean]$gui = $true
)

Set-StrictMode -Version 2
Class MyClass {
    [string]$S_VAR1 = "Test"

    [string]MyMethod1($var) {
        $var2 = $var + "_Modified"
        return $var2
    }
}



function Use-Function1 {
    $script:S_VAR1 = "Fun 1"
}   

function Use-Function2 {
    Write-Host  $S_VAR1
}   

Use-Function2


