###################################### PSBundler #########################################
#Author: Zaytsev Maksim
#Version: 2.1.0
#requires -Version 5.1
##########################################################################################


$script:__PS_BUNDLER_MODULES__ = @{}


$script:__PS_BUNDLER_MODULES__["567da506-6bd7-41e8-acd6-34946c945f90"] = {
    function Use-Test1 {    
        Write-Host "Use-Test1 OK"
    }
}

Remove-Module PsBundler -ErrorAction SilentlyContinue
Import-Module (New-Module -ScriptBlock ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["567da506-6bd7-41e8-acd6-34946c945f90"]) -Force -DisableNameChecking
Use-Test1 -verbose
