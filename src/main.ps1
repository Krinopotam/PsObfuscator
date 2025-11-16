###################################### PsObfuscator ######################################
#Author: Zaytsev Maksim
#Version: 1.0.2
#requires -Version 5.1
##########################################################################################

using module .\core\ps-obfuscator.psm1

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [string]$Path,

    [Parameter(Mandatory = $false)]
    [string]$OutPath,

    [Parameter(Mandatory = $false)]
    [string[]]$VarsExclude = @(),

    [Parameter(Mandatory = $false)]
    [string[]]$FuncsExclude = @(),

    # Mode: Natural or Hard
    [Parameter(Mandatory = $false)]
    [string]$Mode = "Natural" 
)
    
Set-StrictMode -Version 2

function Start-Obfuscation {
    param(
        [string]$Path,
        [string]$OutPath,
        [string[]]$VarsExclude = @(),
        [string[]]$FuncsExclude = @(),
        # Mode: Natural or Hard
        [string]$Mode = "Natural" 
    )

    $psObfuscator = [PsObfuscator]::new($Path, $OutPath, $VarsExclude, $FuncsExclude, $Mode)
    $psObfuscator.Start()
}

Start-Obfuscation -Path $Path -OutPath $OutPath -VarsExclude $VarsExclude -FuncsExclude $FuncsExclude -Mode $Mode
##########################################################################################