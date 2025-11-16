###################################### PSBundler #########################################
#Author: Zaytsev Maksim
#Version: 2.1.0
#requires -Version 5.1
##########################################################################################


$script:ChildIdQueue = @{}


$script:ChildIdQueue["567da506-6bd7-41e8-acd6-34946c945f90"] = {
    function Initialize-TargetSizeDataIndex {    
        Write-Host "Use-Test1 OK"
    }
}

Remove-Module PsBundler -ErrorAction SilentlyContinue
Import-Module (New-Module -ScriptBlock ($ExecutionContext.SessionState.PSVariable.GetValue("ChildIdQueue"))["567da506-6bd7-41e8-acd6-34946c945f90"]) -Force -DisableNameChecking
Initialize-TargetSizeDataIndex -verbose
