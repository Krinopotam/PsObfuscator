

function Use-Function1 {
    $script:S_VAR1 = "Fun 1"
}   

function Use-Function2 {
    Write-Host  $S_VAR1
}   

Use-Function2


