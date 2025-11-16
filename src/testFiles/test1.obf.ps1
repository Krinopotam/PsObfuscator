
Class MyClass {
    [string]$S_VAR1 = "Test"

    [string]MyMethod1($var) {
        $NodeEventCell = $var + "_Modified"
        return $NodeEventCell
    }
}



function Save-CacheCountQuery {
    $script:TaskRecordLength = "Fun 1"
}   

function Sync-StackEntryPatternMethod {
    Write-Host  $TaskRecordLength
}   

Sync-StackEntryPatternMethod


