##########################################################################################
#Author: Zaytsev Maksim
#Version: 1.4.38
#requires -Version 2.0
#recommended -Version 5.1
##########################################################################################

[CmdletBinding()]
param(
    [boolean]$gui = $true,

    [hashTable[]]$locations = @(
        @{ Type = 'Folder'; Value = 'd:\downloads'; Selected = $true }
        #@{ Type = 'Folder'; Value = $pwd.path },
        #@{ Type = 'IP Range'; Value = '244.178.44.111 - 244.178.44.115\C$' }
        #@{ Type = 'Host'; Value = 'msk.rn.ru' }
    ),

    [hashtable[]]$searchPatterns = @(
        @{ 
            Type     = 'Content'
            Pattern  = '\bsqlplus\s*[a-zа-яё0-9.#_-]+\/\S+'
            Desc     = 'Oracle SQLPlus credentials' 
            Selected = $true
        },
        @{ 
            Type     = 'Content'
            Pattern  = '\bmysql\b.*?\s+-p\s?\S+'
            Desc     = 'MySQL command with password' 
            Selected = $true
        },
        @{
            Type     = 'Content'
            Pattern  = '\bmongo\b.*\s-p\s+\S+' 
            Desc     = 'MongoDB command with password' 
            Selected = $true
        },
        @{ Type      = 'Content'
            Pattern  = '\bredis-cli\b.*\s-a\s+\S+'
            Desc     = 'Redis CLI command with password' 
            Selected = $true
        },
        @{ 
            Type     = 'Content'
            Pattern  = '\bnet\s{1,}user\s+[a-zа-яё0-9.#_-]+\s+\S{1,33}'
            Desc     = 'Windows “net user” password' 
            Selected = $true
        },
        @{
            Type     = 'Content'
            Pattern  = '\bschtasks\b.*?(?:/p|/rp)\s+\S{1,33}' 
            Desc     = 'Scheduled task password' 
            Selected = $true
        },
        @{ 
            Type     = 'Content' 
            Pattern  = '\bcurl\b.*?\s-u\s+\S+:\S{1,33}' 
            Desc     = 'Curl command with password' 
            Selected = $true
        },
        @{ 
            Type     = 'Content' 
            Pattern  = '\b(?!(?:mailto|smtp|e?-?mail|https?)\b)(?<=(?:^|[\s/\\]))[a-zа-я][a-zа-яё0-9.#_+-]{2,32}:[a-z0-9!#№$%^&*()_+\=\[\]{}\\|;''"",.<>\/?~`-]{1,32}@[a-z0-9#$_\-\[\]\\:.\/~]{4,32}'
            Desc     = 'Login:password@host pattern' 
            Selected = $true
        },
        @{ 
            Type     = 'Content'
            Pattern  = '\bbearer[ ]*[:= ][ ]*[a-z0-9\-_\.]{10,}' 
            Desc     = 'Bearer/JWT token' 
            Selected = $true
        },
        @{ 
            Type     = 'Content'
            Pattern  = '[''""]?(?<![a-z0-9_-])(?![a-z0-9_-]*public[a-z0-9_-]*token\b)[a-z-_]*token\b[''""]?\s*(?:value)?[:=> ]\s*[''""]?([a-z0-9_\-\.\/\+\=\~]{8,})[''""]?' 
            Desc     = 'Auth token' 
            Selected = $true
        },
        @{ 
            Type          = 'Content'
            Pattern       = '(?-m)^\s*[a-z0-9!@#№$%^&*()_+\-=\[\]{}\\|;''"",.<>\/?~`]{5,32}\s*$' 
            includedMasks = "*.txt, *.docx, *.docx"
            Desc          = 'Single line password file' 
            Selected      = $true
        },
        @{ 
            Type             = 'Content' 
            Pattern          = '(?-m)(?<=^|\r?\n\s*\r?\n)[a-zа-яё#@0-9\\/_ .-]{2,30}\r?\n((?=.*[a-z0-9])[a-z0-9!@#№$%^&*()_+\-=\[\]{}\\|;:''"",.<>\/?~]{6,32})(?=\r?\n\s*\r?\n|$|\r?\n$)' 
            includedMasks    = "*.txt, *.docx, *.docx"
            MaxContentLength = 10000
            Desc             = 'Login/password 2-line pair' 
            Selected         = $true
        },
        @{ 
            Type     = 'Content'
            Pattern  = '(?:password|passwd|[a-z_-]+pass[0-9]?|pwd|auth[-_ ]?key|api[-_ ]?key|secret[-_ ]?key|private[-_ ]?key|site[-_ ]?key|private[-_ ]?line)[''""]?\s*(?:value)?\s*[/]?[=: >]\s*[''""]?\S{1,33}'
            Desc     = 'Secret assignment (password=value)' 
            Selected = $true
        },
        @{ 
            Type     = 'Content'
            Pattern  = '(?:логин\s|парол|кодовая|фраза|учетка|учетная запись|русскими буквами|- новый)' 
            Desc     = "User's password note" 
            Selected = $true
        },
        @{ 
            Type     = 'Content'
            Pattern  = 'коммерческая тайна|конфиденциально' 
            Desc     = "Confidential information note" 
            Selected = $true
        },
        @{ 
            Type     = 'Filename' 
            Pattern  = '(?:парол|password|учетка|логин|доступ|нужное|нужная|\bличное|\bличная|auth|credent|api[-_]?key|secret|private|site[-_]?key|новый текстовый документ|new text document|Документ Microsoft Word)'
            Desc     = 'Password-related file' 
            Selected = $true
        },
        @{ 
            Type     = 'Filename' 
            Pattern  = '(?:passport|pasport|snils|voenn|pension|inn\b|паспорт|пенсион|инн\b|снилс|резюме|диплом|военны).*\.(pdf|png|jpg|jpeg|tiff|bmp|zip|rar)$' 
            Desc     = 'Personal documents' 
            Selected = $true
        },
        @{ 
            Type     = 'Filename' 
            Pattern  = '^\d{1,12}(\.txt|$)' 
            Desc     = 'Numeric filename (like: 123.txt)' 
            Selected = $true
        },
        @{ 
            Type     = 'Filename'
            Pattern  = '\.(crt|cer|pem|der|pfx|p12|p7b|p7c|spc|csr|key|dst)$' 
            Desc     = 'Certificate or key file' 
            Selected = $true
        },
        @{ 
            Type     = 'Filename'
            Pattern  = '\.(tib|tibx|iso|img|vhd|vhdx|vmdk|dmg|vdi|xva)$' 
            Desc     = 'Disk image or backup' 
            Selected = $true
        },
        @{ 
            Type     = 'Filename' 
            Pattern  = '^(?:xmrig|xmrig-proxy|xmrigcc|xmr-stak|t-?rex|trexminer-pro|nbminer|gmine?r?|teamredminer|phoenixminer|lolminer|cryptodredge|bminer|cudominer|ethdcrminer64|ethminer|cpuminer|cpuminer-multi|minerd|cgminer|bfgminer|kawpowminer|multi-?miner|miner|ergominer|ravencoinminer)(?:[-_.\s]?v?\d+(?:\.\d+)*)?(?:[-_.\s]?(?:64|x64|amd64))?(?:\.(?:exe|bat|cmd|ps1|sh|run|bin|out|app|zip|tar|tar\.gz|tgz|7z|rar))?$'
            Desc     = 'Miners' 
            Selected = $true
        },
        @{ 
            Type     = 'Filename' 
            Pattern  = '^(\.htpasswd|htpasswd|\.pgpass|mysql\.conf|\.my\.cnf|users\.xml|passwd|shadow|\.netrc|\.env[-.]?(?:bak|back)?)$' 
            Desc     = 'Critical auth/config file' 
            Selected = $true
        },
        @{ 
            Type    = 'Filename' 
            Pattern = '^(?!(?:package\.json|package-lock\.json|tsconfig\.json|pom\.xml|php\.ini|desktop\.ini|default\.ini|autorun\.ini)$).*\.(ini|cfg|cnf|conf|config|json|yml|yaml|xml|properties|env)$'
            Desc    = 'General config file' 
        },
        @{ 
            Type    = 'Filename' 
            Pattern = '^(?!thumbs\.db$).*\.(mdb|accdb|db|sqlite|sqlite3|db3|sdb|mdf|dbf|dbase|ibd|myd|myi|dump)$' 
            Desc    = 'Database file' 
        }
    ),

    #[string]$allowedMasks = '*.me, *.txt, *.log, *.conf, *.sql, *.ini, *.cmd, *.bat, *.sh, *.config, *.etc, *.env, *.ps1, *.vb, *.vbs, *.cs, *.json, *.yaml, *.yml, *.xml, *.properties, *.toml, *.reg, *.pl, *.py, *.rb, *.go, *.ts, *.js, *.cjs, *.mjs, *.key, *.asc, *.credentials, *.vault, *.out, *.err, *.mobileconfig, *.plist, *.tfvars',
    [string]$allowedMasks = '*.*',

    [string]$excludedMasks = '*.bin, *.cab, *.dll, *.exe, *.lib, *.msi, *.msm, *.mst, *.ocx, *.pak, *.rll, *.so, *.sys, *.wcx, ' + `
        '*.7zip, *7z, *.gz, *.iso, *.rar, ' + `
        '*.dot, *.pdf, *.pptp, *.pptx, ' + `
        '*.chm, *.dat, *.md, *.lng, *.mui, *.url, ' + `
        '*.otf, *.ttf, ' + `
        '*.bmp, *.gif, *.ico, *.jpeg, *.jpg, *.png, *.tif, *.tiff, ' + `
        '*.avi, *.mkv, *.mov, *.mp4, ' + `
        '*.acc, *.flac, *.wmv, *.mp3, *.wav, ' + `
        '*.apk, *.bpl, *.class, *.css, *.htm, *.html, *.jar, *.pyd, *.pyc, *.opa, *.opal, *.swf, *.wasm, ' + `
        '*.utm',

    [string]$maxFileSize = '3mb',

    #[string]$encodings = 'windows-1251, utf-8, utf-16, koi8-r, utf-16',
    [string]$encodings = 'windows-1251, utf-8',

    [string]$resultFilePath = 'autosaved-results.csv',

    # Add 5 chars before found text
    [int]$searchResultHead = 10, 

    # Add 15 chars after found text
    [int]$searchResultTrail = 15,

    [string]$fileDateStart = "",
    
    [string]$fileDateEnd = ""
)


function JOiN-fILEGroUPSEtTINGprOFilE {
    param (
        [hashtable]$params
    )

    Write-Host "$($ScrIpT:scriPTcellerrOR) v$($SCRiPT:FilTERfOrmaTcOMMAnd)"

    $params.onError = REmoVE-nOdEdaTaFOLdEr
    $params.onSearchStart = seNd-caChESIZEveRSioNLOCK
    $params.onSearchStop = Get-valuEFiltEriTeMiNDex
    $params.addToResult = ReCEIvE-clIenTitemCounT 
    $params.setStatusText = GRoUp-sTatuSiNdExaRrAy

    $cElLTypetOKEnvalUe = recEIve-drivERSCRIpTValUEvaLue -params $params
    if ($CELlTYpEtOkEnvALue) {
        &$params.onError $CeLlTYPETOKenvalUE
        return
    }

    $QuEuEERRoRLOCK = UNDO-procESSsTaTEcoUNTACtION -params $params

    $ceLltYpEtokENValUE = LOCk-TaRGEtSTAtUsLiST -searchParams $QueUeErrORlocK

    if ($CELLTypeToKenVaLUe) {
        &$params.onError $CellTyPEToKenVALUe
        return
    }
    
    CONVERt-groupcoUnTreCOrdsEt -searchParams $quEUEeRRorlOcK | Out-Null
}
function sEt-ITEmeveNtPaTtern {
    param (
        [string]$text,
        [string]$pattern
    )
    if ($pattern -eq "") { return $null }
    try {
        $iteMCaCHEForMAT = [regex]::Matches($text, $pattern, [System.Text.RegularExpressions.RegexOptions]::IgnoreCase -bor [System.Text.RegularExpressions.RegexOptions]::Multiline) 
        return $ITEMcAchEformAt
    }
    catch {
        return $null
    }
}

function MouNt-MEthOdproFiletokeN {
    param (
        [string]$pattern
    )

    try {        
        $null = New-Object regex $pattern 
        return $true
    }
    catch {
        return $false
    }
}

function swItCH-FilElEngtHacTioNQUEuE {
    param (
        [string]$str
    )
    
    [int]$qUeuEGRoupsOURCeENgiNe = 0
    if ([int]::TryParse($str, [ref]$qUEUEGrouPSOurceenGINE)) { return $QuEueGRoUPSOUrCeENgInE }
    else { return $null }
}

function aDd-listsTreamprOCESsVaLUE {
    param (
        [string]$str
    )
    
    [long]$tiMeKeyiD = 0
    if ([long]::TryParse($str, [ref]$tIMEKeYid)) { return $tImEKeYId }
    else { return $null }
}

function ComPReSs-kEyrEPORTsOurce {
    param (
        [string]$str
    )

    try {
        $str = $str.Trim().ToLower()
        if ($str -eq "true" -or $str -eq "1") { return $true }
        if ($str -eq "false" -or $str -eq "0") { return $false }
        return [bool]$str
    }
    catch {
        return $false
    }
}

function rEAD-mESsagEbUffervAluETOkEN {
    param (
        [object]$val
    )

    if (-not $val) { return $null }

    if ($val -is [datetime]) { return $val }

    try {
        if ($val -match '^\d{4}$') { $val = "$val-01-01" }
        
        $lImITsTaTUSoPtIOn = [datetime]::Parse($val)
        if ($LIMITSTAtuSoPTIOn.Year -ge 1900 -and $LimitstATUSoPTioN.Year -le 2999) { return $LImiTstAtUsOptION }
        else { return $null }
    }
    catch {
        return $null
    }
}

function INvoke-cOunTINDexsOuRCEgRoUP {
    param (
        [string]$size
    )

    $SiZEActIONVaLUEKey = @{
        B  = 1
        KB = 1KB
        MB = 1MB
        GB = 1GB
        TB = 1TB
    }

    $size = $size.Trim().ToUpper()
    
    if ($size -match '^(\d+(?:[.,]\d+)?)\s*([KMGT]?B)$') {
        $TOKeNvALueEngInethreAd = $matches[1] -replace ',', '.' 
        $SCRiptrOwHaNDle = $matches[2]
        if ($sIZEACtIonvaLUEkEY.ContainsKey($SCRIPTrowHaNdLE)) {
            return [math]::Round([double]$toKenVALUeenginEThrEaD * $SIzeActIonvaluEKEY[$sCRIPtRowHANDlE])
        }
        
        return $null
    }
    else {
        return SWItcH-fIlelengTHActIonqUeue -str $size
    }
}

function upDAtE-kEySeTTINgFIltER {
    param (
        [string]$str
    )
    

    $REpoRTPatTErNthrEaDCOmMAnd = rEsET-StATeOBJECtdesTINatiOn $str
    if ($rEPOrtpatterNThrEadcoMMAND) { return $true }
        
    try {
        $fiLENAMEflAG = [uint32]$str
        if ($FILenAMeFlaG -ge 0 -and $fileNamEflAg -le 4294967295) { return $true }
    }
    catch {}

    return $false
}

function rESet-STAtEoBjECtDESTinatION {
    param (
        [string]$str
    )

    if ( $str -match '^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$') { return $true }
    
    return $false
}

function rEsolVE-tRACeobJecTCommand {
    param (
        [string]$str
    )

    if ($str.Length -lt 1 -or $str.Length -gt 253) { return $false }
    
    if (-not ($str -match '^(?!\-)([a-zA-Z0-9_\-]{1,63})(\.([a-zA-Z0-9_\-]{1,63}))*$')) { return $false }

    return $true
}


function unlOCK-comMaNDraNGEqUerY {
    param (
        [string]$startIp,
        [string]$endIp
    )
    
    if (-not (UpDAtE-KeYSetTINGFILtEr $startIp)) { return "Invalid start IP address: $startIp" }
    if (-not (UPdATe-kEysEttinGfiltER $endIp)) { return "Invalid end IP address: $endIp" }
    
    $CHildSeTtIngfilTEr = SAVe-dRivErmeTHODstrEAM $startIp
    $optIONROwSoUrcEindEX = sAvE-DRiVeRmEtHOdstREaM $endIp

    if ($ChILDSeTtinGfIlTEr -gt $oPTionroWsourcEinDEX) { return "Start IP $startIp is greater than end IP $endIp" }

    if ($oPTIONrOwSouRceinDEx - $chiLdSeTtingfIltEr -gt 10000) { return "IP range is too large: $($opTiONroWSoURCEIndex - $cHildSEttIngFiLTEr) addresses" }

    return $null
}

function puSH-TARgETTypElevel {
    param (
        [string]$hostName
    )

    if (-not (ReSOLVE-TraCEoBJectCoMmAND $hostName) -and -not (ReSEt-StAteobJEctdESTInATION $hostName)) { return "Invalid host name or IP: $hostName" }
    return $null
}

function set-pAThTokenmESsAGECOnteXT {
    param (
        [string]$str
    )
    
    if (rEset-stATEobJEcTdesTInaTiOn $str) {
        $vAlueTYPEtable = $str.Split('.') | ForEach-Object { [int]$_ }
        return ($VALuETYPEtabLE -join '.')
    }
    
    try {
        $sTreamIdTYpEconteXT = [uint32]$str
        if ($strEAMIDtyPecONTexT -lt 0 -or $StREAMiDTYpecONTeXt -gt 4294967295) { throw "Out of range" }

        $SEttiNGItemdATa = [math]::Floor($sTReamiDtYPeCoNtEXt / 16777216)
        $dATareCORDqUEuE = $STReAMidTYPECOnTeXT % 16777216

        $EnTRYvALUElEVelRoW = [math]::Floor($DaTArEcOrDqueUe / 65536)
        $DATArecordQUEUE = $DaTARECoRdQUeUe % 65536

        $MEtHODresuLtcoNFiG = [math]::Floor($daTAREcORDqueUe / 256)
        $DateOptIONOptiONLIST = $dataRecOrdQUEUE % 256

        return "$sETTingiTEMDaTa.$EnTryVaLueLevElrOw.$mETHoDRESuLTCONFig.$DaTEoPTIonoPTioNLIST"
    }
    catch {
        throw "Invalid IP address: $str"
    }
}


function UpDATE-chILdresUlTkEY {
    param (
        [string]$startIp,
        [string]$endIp
    )
    
    $VersioNLiMItCOUNT = SAVE-driVErmEthOdstReAm $startIp
    $iNPuTfILteRstATe = SAVE-drivermEtHoDstREAM $endIp

    $sTatUscountrecOrd = @()
    for ($IDTraCEkEyTOKeN = $veRsIoNliMItcOUnt; $IdTracEkeYToKeN -le $inPuTFIltErstAtE; $IdtrAcEKeyToKen++) {        
        $PATHqUerYvAluEOuTpuT = [math]::Floor($IDtracekeYToKEn / 16777216)       
        $recorDSethEAdeRTASk = [math]::Floor(($IdTrAcEkEyTOKeN % 16777216) / 65536)
        $CAchEpARAmnAmEMESSaGe = [math]::Floor(($IdTRACEkeytokeN % 65536) / 256)
        $COunTtracEQUEry = $IdtrAcEKeyTokEN % 256
        $sTAtuScOuntrecorD += "$pATHQUeryvaLueoutPut.$rEcOrDsETHeADErTaSK.$cACHEPaRAmnaMeMESSagE.$COUntTraCEquEry"
    }

    return , $StaTUScoUNtrEcORD
}

function SAve-drIVerMeTHODsTREaM {
    param (
        [string]$ipOrInt
    )
    
    try {
        $nOdeAcTIONtIMeKEy = [uint32]$ipOrInt
        return $noDEacTiontImEkEy
    }
    catch {}
    
    if (-not (REset-sTateOBJEctDesTINaTIon $ipOrInt)) { throw "Invalid IP address format: $ipOrInt" }

    $cOmMANDErrOrpAram = $ipOrInt.Split('.')
    if ($cOMmaNDeRrORpAraM.Count -ne 4) { throw "Invalid IP: not 4 octets" }

    $sTrEamDRiveRSIzeaCTiON = [uint32]$commAnDErROrPARam[0]
    $aCtiONversiOnCELl = [uint32]$CoMMaNderRorpaRAM[1]
    $nodEsTReAmID = [uint32]$cOMmaNderrOrpaRAm[2]
    $qUeRYsEttInGenTRyhandle = [uint32]$CommanderRoRpARam[3]
    
    $LimITvaLUePAthINdeX = ($stReAMdrIvERsizEacTION * 16777216) + ($ACTiONVERsIONCelL * 65536) + ($noDestReAMiD * 256) + $queRYsEtTINgeNtrYHAndLE
    return $limItvaluEpaTHindEX
}

function SeLeCt-reCorDsETFlageVenTsiZE {
    param (
        [string]$str
    )
    
    $LoCkkEyparAM = $str
    $tIMECOLuMnCoNFIg = ""
    $RanGEQUErYTAskARRaY = $str.IndexOf('\')

    if ($rAngEqUeRytAskArRaY -ge 0) {
        $LoCKKeyPARAM = $str.Substring(0, $raNGeQUeryTAsKaRray)
        $TimEcOLumnConFiG = $str.Substring($rANGeQUERyTASKarraY)
    }

    $RaNgefORMatOUTPUTReCoRDseT = $lOcKKeyPARAM
    $veRsioNaRrAystackClIeNt = ""
    $rAnGeQueRYtASkArRaY = $LOckKeypARam.IndexOf('-')
    
    if ($raNGeQueRYTAsKArRAy -lt 0) { return $null }
    
    $RANgefOrmAtoUTPuTREcOrdseT = $LOcKKeYPARaM.Substring(0, $rANGeQUerYTASKArrAY).Trim()
    $VERSIoNarraYSTACkclIENt = $locKkeYpArAm.Substring($rangeQUERyTASKaRRAY + 1).Trim()  

    return @{
        startIp = $rangEFORmATOuTpuTrEcOrdsET
        endIp   = $VErSiOnaRRaYsTaCKClIenT
        folder  = $tiMECoLUMNcOnfIG
    }
}


function SPlIt-folDErIndeXpaRENteRrOr {
    param (
        [string]$str,
        [string]$separator = ","
    )

    $str = $str.Trim()
    if (-not $str) { return , @() }

    $DRIVerlENgThsoURceoPtIon = New-Object System.Collections.ArrayList

    $paTTeRnLOcKFolDeR = $str -split $separator

    foreach ($RANGerEsULTOPTION in $pAttERNlOCKfOldeR) {
        $LiStmodEFiElD = $rAnGerEsUltOptiOn.Trim()
        if ([string]::IsNullOrEmpty($lIsTMoDEfiEld)) { continue }
        $null = $dRIVErleNgTHsOuRcEOPTIOn.Add($lIstmodEfIEld)
    }

    return , $dRIvERLengTHsoURcEOPTion.ToArray() 
}

function convERt-CELlRePORThAndlE {
    param (
        [string]$name
    )   

    $name = $name.ToLower()
    if ($name -eq "windows-1251" -or $name -eq "windows1251" -or $name -eq "win-1251" -or $name -eq "win1251" -or $name -eq "cp1251") { return "windows-1251" } 
    if ($name -eq "utf-8" -or $name -eq "utf8") { return "utf-8" }
    if ($name -eq "utf-16" -or $name -eq "utf16") { return "utf-16" }
    if ($name -eq "koi8-r" -or $name -eq "koi8r" -or $name -eq "koi8-ru" -or $name -eq "koi8") { return "koi8-r" }
    return ""
}

function EXiT-OUTPUTArrAYCLientCoNTExt {
    param (
        [string]$encodings
    )
    
    $dEsTInATiOnTImEvALUerAnge = SPlIt-FoLDErINdeXPAREnTERROr -str $encodings -separator ","

    $kEYDAtaLiST = @()
    foreach ($LIStaRrAyLEveLdEsTinatiON in $DeStINAtIONtImEVAlUerANGE) {
        $kEYCouNtRepORT = convErT-CEllrepoRthANDle -name $lIStARrayLeVeLDEStinATion.ToLower()
        if ($KEYcOuNtrePorT.Length -eq 0) { 
            Write-Verbose "Unknown encoding: $listArraYLEVEldeStINaTiOn, skipping"
            continue 
        }
        $kEYDAtaLIsT += $KEycounTreport
    }

    return , $KeydatAlISt
}

function groUP-KeysCRIptPATTERNtRAcE {
    param(
        [System.Management.Automation.ErrorRecord]$err,
        [string]$prefix = "Error:"
    )
    $fIlteRSEttInGFiLtEROFFsET = "$prefix
    Message: $($err.Exception.Message)
    Category: $($err.CategoryInfo.Category)
    Target: $($err.InvocationInfo.MyCommand)
    Script: $($err.InvocationInfo.ScriptName)
    Line: $($err.InvocationInfo.ScriptLineNumber)
    Position: $($err.InvocationInfo.OffsetInLine)
    StackTrace:
    $($err.ScriptStackTrace)"

    return $FiLTErSeTTiNgfilTeROffset
}

function loCK-QUEUErEPORTcoUNt {
    param(
        [System.Management.Automation.ErrorRecord]$err
    )

    $desTiNaTIONfoRMATrEpORT = $err.Exception
    while ($deSTINaTioNFOrMaTreport) {
        if ($DESTINAtioNfOrMAtrEPOrT -is [System.Runtime.InteropServices.COMException]) {
            return $DEstINATIoNfORmaTRePorT.ErrorCode
        }
        $DEStInatIOnfoRMaTrePoRT = $DestInATiONformatrEpORt.InnerException
    }

    return $null
}

function nEW-ROWcolUMncOUnt {
    param (
        [string]$str
    )
        
    $ObjECTNodecLieNt = '[\u00A0-\u00FF]'

    return $str -match $ObjeCTnodeCLient
}

function suBMiT-lEvElsTAtUscelL {
    param([string]$wrongName)
    $TiMegRoUPnOdeqUEUe = [System.Text.Encoding]::GetEncoding(1251).GetBytes($wrongName)
    return [System.Text.Encoding]::GetEncoding(866).GetString($TimeGroUPNOdeQUeUE)
}


function OPEN-cOnfigtYPeCliEnTMEssAGE {
    param(
        [string]$Text
    )

    if (-not $Text) { return $Text }

    if ($Text.StartsWith('"') -and $Text.EndsWith('"') -and $Text.Length -ge 2) {
        return $Text.Substring(1, $Text.Length - 2)
    }

    if ($Text.StartsWith("'") -and $Text.EndsWith("'") -and $Text.Length -ge 2) {
        return $Text.Substring(1, $Text.Length - 2)
    }

    return $Text
}

function splIt-seSsiOnCOmMandNODE {
    param(
        [byte[]]$Buffer
    )

    if ($Buffer.Length -ge 3 -and $Buffer[0] -eq 0xEF -and $Buffer[1] -eq 0xBB -and $Buffer[2] -eq 0xBF) {        
        return (New-Object System.Text.UTF8Encoding $false)
    }
    elseif ($Buffer.Length -ge 2 -and $Buffer[0] -eq 0xFF -and $Buffer[1] -eq 0xFE) {        
        return [System.Text.Encoding]::Unicode
    }
    elseif ($Buffer.Length -ge 2 -and $Buffer[0] -eq 0xFE -and $Buffer[1] -eq 0xFF) {        
        return [System.Text.Encoding]::BigEndianUnicode
    }

    return $null
}

function reSIze-vALueSCrIpTiTEm {
    param(
        [double]$seconds
    )

    $MethoDkEYenGInEvaluE = [Math]::Round($seconds, 2)
    $cHILDRecordDEsTInatioN = [System.TimeSpan]::FromSeconds($MetHODkeyengINEvaLuE)

    $FlaGpaTTERNidGROup = @()

    if ($cHILdrECordDESTiNatioN.Days -gt 0) { $FlagpattErnIDGROuP += "$($chIlDrECOrDdEStINATIon.Days) $(wRiTE-ErrORitEMnAmE $cHiLdREcOrDdestinaTIon.Days 'day' 'days')" }
    if ($cHildrecorDDesTiNatION.Hours -gt 0) { $fLAgpaTTErnIDgrOuP += "$($CHildrECoRDDESTiNaTiON.Hours) $(wRiTe-ERrOriTEmNAmE $cHILDrecoRddEsTInatioN.Hours 'hour' 'hours')" }
    if ($CHiLDrEcORddestINaTIOn.Minutes -gt 0) { $FlAGPATTERNIdGroup += "$($cHiLDrEcOrddesTINaTioN.Minutes) $(WRItE-ERrorItEmNAmE $CHILdRECOrDdestInATIon.Minutes 'minute' 'minutes')" }

    $FlaGERRORkeYstate = $ChiLDReCoRddEsTInAtIOn.Seconds + $chilDrECORdDEstiNATIoN.Milliseconds / 1000.0
    if ($flAGPaTteRnIdgrOuP.Count -eq 0 -or $flaGerRORkEYsTaTE -gt 0) { $flaGPAtTernIDgroUp += "$FLAGERroRkeYStAte $(wrITE-erroRitEmnAme $flAgErROrkEYSTate 'second' 'seconds')" }    

    return ($FlaGpaTTErnidgRoup -join " ")
}

function WRite-erroRItemNAmE {
    param(
        [int]$value,
        [string]$singular,
        [string]$plural
    )
    if ($value -le 1) { return "$singular" }
    else { return "$plural" }
}

function entER-CHILDvErsIONColUmnTRACE {
    param(
        [string]$str
    )
    return [System.Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($str))
}

function remOVE-nodetAblElisTsOurCe {
    param(
        [string]$str
    )
    return [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String($str))
}
function coPy-LoGfilTeRtYpeiD {
    param (
        [hashtable]$searchParams,
        [string]$fileName,
        [string]$filePath,
        [long]$fileSize,
        [datetime]$fileDate,
        [hashtable]$deduplicatedMatches = @{},
        [string]$prefix = "",
        [string]$postfix = ""
    )

    $ActIoNHANdlEStatUs = $searchParams.filenamePatterns

    foreach ($p in $ACTIonhaNDlEsTaTUS) {
        if ($searchParams.appContext.state -ne "running") { return }
        if ($null -ne $p.MinFileSize -and $fileSize -lt $p.MinFileSize) { continue }
        if ($null -ne $p.MaxFileSize -and $fileSize -gt $p.MaxFileSize) { continue }

        $VErSiOndEsTiNAtIOnCONFIG = [regex]::Matches($fileName, $p.Pattern, [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)

        if ($vERsioNdeStINATioNConFiG.Count -lt 1) { continue }

        $CONtEXtCELLStaCK = "$prefix[Filename match]: $($VErSIOndEsTInATioNcOnFiG[0].Value)$postfix"

        if ($deduplicatedMatches.ContainsKey($coNtExtcElLsTacK)) { continue }
        $deduplicatedMatches.Add($contexTcElLSTAck, $null)

        $fILEOUTpuTroWcHiLd = New-Object System.Collections.Specialized.OrderedDictionary
        $filEoutPUTROWchILD.Add("#", 0)
        $FileOUTpuTrOwCHIld.Add("FilePath", $filePath)
        $fiLeoUTputROwCHIlD.Add("FileSize", $fileSize)
        $FiLeOuTPUTrowchilD.Add("FileDate", $fileDate)
        $FilEoUTPuTROWcHIlD.Add("Content", $coNTEXTCELlStAck)
        $FIleoUtPuTrOWChIlD.Add("RuleDesc", $p.desc)

        &$searchParams.addToResult -searchParams $searchParams -values $FILeoUtputROWcHiLD | Out-Null
        return 
    }
}

function enter-VALuerecOrdREpoRTActiON {
    param (
        [hashtable]$searchParams,
        [string]$fileName,
        [string]$extension,
        [long]$fileSize,
        [datetime]$fileDate 
    )

    if (-not $fileSize) {return $true}
    if ($null -ne $searchParams.maxFileSize -and $fileSize -gt $searchParams.maxFileSize) {return $true}
    if (-not (aDd-KeYoutpuTtArgeTSOURCe -fileName $fileName -extension $extension -masks $searchParams.allowedMasks)) {return $true}
    if (ADD-KeyoUtPuTTArgEtSOUrCe -fileName $fileName -extension $extension -masks $searchParams.excludedMasks) {return $true}

    return $false
}

function pOp-bufFERvAlueINdExsetTiNg {
    param (
        [hashtable]$searchParams,
        [string]$content,
        [string]$filePath,
        [string]$fileName,
        [long]$fileSize,
        [datetime]$fileDate,
        [hashtable]$deduplicatedMatches,
        [string]$prefix = "",
        [string]$postfix = ""
    )
    

    if ([string]::IsNullOrEmpty($content)) { return }

    $StreaMObJECTTHREADSOuRCe = [System.IO.Path]::GetExtension($fileName)

    $CoMmaNdHEAderpathPAtterN = $searchParams.contentPatterns

    foreach ($p in $cOMmanDheaderPathPATtern) {
        if ($searchParams.appContext.state -ne "running") { return }

        if ($null -ne $p.MaxContentLength -and $content.Length -gt $p.MaxContentLength) { continue }
        if ($p.IncludedMasks -and -not (AdD-KeYOuTPUTtArGeTsoUrCe -fileName $fileName -extension $StrEaMoBjEcTThrEadsOurCE -masks $p.IncludedMasks)) { continue }
        if ($p.ExcludedMasks -and (Add-keyoUtpUtTarGeTSOUrcE -fileName $fileName -extension $StReaMObJECTTHreaDsouRCE -masks $p.ExcludedMasks)) { continue }

        $MeSSaGEiNDeXMethOdId = set-ItEmEVENTPATtErN -text $content -pattern $p.Pattern
        if (-not $mESsaGEINDEXmeThODiD) { continue }

        $STreAmveRsIOnfIlTeRinDex = 0
        foreach ($actIOnstAckTasKScRIPT in $mesSAGEinDExMEthodID) {
            $sTReaMVerSiONFILTerINdEX++
            if ($STreamVeRSIONfilTERINdEX -ge 10) { break } 

            $EVEnttimeOPtIOn = neW-StAcktArGeTRowTYPE -searchParams $searchParams -content $content -match $actioNsTACKTaSKScRIpt
            $COLUMNacTionleVEltHreaD = SwiTcH-INDexParaMMODE -searchParams $searchParams -content $content -match $AcTIONSTacKTasKscript

            $FieLDcacHedriVer = $actIoNstackTaskScrIPt.Value -replace '(\r?\n)+', "`r`n"
            $PROceSSHeAdeRSTaCKTHReaD = "$prefix$EventtImEOpTiOn$fIeLdcacHedRivER$coLuMnActionLEVeLTHreAd$postfix"
            if ($PRocessheAdErStaCkthREaD.Length -gt 200) {
                $ProCESsheAdeRSTAcKtHREAD = $PRocEsSheadERstaCKTHReAD.Substring(0, 200)
            }

            if ($deduplicatedMatches.ContainsKey($pROCEsShEadERStackTHREAd)) { continue }
            $deduplicatedMatches.Add($prOCessHeadeRSTaCKThREaD, $null)

            $eNGinenOdElOG = New-Object System.Collections.Specialized.OrderedDictionary
            $ENGiNeNOdeLoG.Add("#", 0)
            $engINeNODeLoG.Add("FilePath", $filePath)
            $eNgiNenOdELoG.Add("FileSize", $fileSize)
            $engINeNodElOg.Add("FileDate", $fileDate)
            $enGINEnoDeLog.Add("Content", $PROcESsheaDerSTAcKThreAd)
            $EnGinEnODeLOg.Add("RuleDesc", $p.desc)

            &$searchParams.addToResult -searchParams $searchParams -values $eNGinEnodELog | Out-Null
        }
    }
}

function NeW-sTacKtaRGETRowTypE {
    param (
        [hashtable]$searchParams,
        [string]$content,
        [System.Text.RegularExpressions.Match]$match
    )

    $OPTionSETtingSTATeTASk = ""
    $PrOFileMessAGeCOUntRaNgE = $searchParams.searchResultHead
    if (-not $PRoFiLEmessAgECOuntRaNgE -or $match.Index -le 0) { return $oPtiOnseTtIngsTATeTaSk }

    $TrAcEpROFileeNTrYMethod = $prOFILEmESSagEcoUNTRaNGE
    $tYPEkeystATUS = "..."
    if ($match.Index -le $proFIlemESSagecOUNTRANge) {
        $trACepROfIlEENtryMeTHod = $match.Index
        $TYPeKEYstaTUs = ""
    }
    $TarGEtQueUeSEssIONTYPe = $match.Index - $TRaCEPrOFiLEEntrymetHOd

    $opTIONsettINGStATetASk = $content.Substring($taRGeTqUEueseSsiontYpe, $tRaceproFIlEenTRyMeTHoD)
    return "$typEkEYsTAtUs$opTionsEtTINGstaTEtASk"
}

function SWitcH-IndeXpAraMmOde {
    param (
        [hashtable]$searchParams,
        [string]$content,
        [System.Text.RegularExpressions.Match]$match
    )

    $arRAYcONFigParENt = ""
    $STatUSCOUNTFilTeR = $searchParams.searchResultTrail
    if (-not $stATuscoUnTFilTer) { return $aRrayCOnFigPArENT }

    $oPtiONGrOuPverSion = $match.Index + $match.Length
    if ($OPTIoNgroupVerSiOn -ge $content.Length) { return $ARraYcoNFIGPAreNT }

    $INDexseSSiONSouRcE = $statuscOUnTfilTER
    $ENTRYEveNTOffSEt = "..."
    if (($content.Length - $OpTiONGroUPVERsiON) -le $statUscountfIltER) {
        $indexseSsioNSouRcE = $content.Length - $optIoNgROuPVersIOn
        $EntryEVENTOfFset = ""
    }

    $ARRAyCOnfIGPArENT = $content.Substring($OPTiOngRouPvErsiOn, $IndEXSESSIonSOurce)
    return "$aRraycoNFIgPaREnT$entRYEVEntOffsET"
}
function pOP-HandlEVAlUEclient {
    param ([string] $msg)
    Add-Type -AssemblyName System.Windows.Forms
    [void][System.Windows.Forms.MessageBox]::Show($sCrIpt:INPUtVerSioNCOLUMNmEtHoD.form, $msg, "Error", [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Error)
}

function undo-sTreAmobjeCtEveNt {
    param ([string] $msg)
    Add-Type -AssemblyName System.Windows.Forms
    [void][System.Windows.Forms.MessageBox]::Show($Script:InPUTVerSionCOLuMNMEthOd.form, $msg, "Info", [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Information)
}
function get-filelockItem {
    param (
        [string[]]$Arr
    )   

    if (-not $Arr) { return ,@() }

    $arrAyCHildbUFFERCoUNT = New-Object System.Collections.Specialized.OrderedDictionary
    foreach ($PATHREcorDsettaRgET in $Arr) {
        if ($ARRAYChiLdBUFfERCoUnT.Contains($paThRECorDSettaRgEt)) { continue }        
        $arRAYCHIldBuffERCoUNt[$pAthrEcorDSetTARgEt] = $true
    }
    return $ARraYcHIldbUFFeRcoUNT.Keys
}

function seArCh-namearrayENTry {
    param (
        $hash 
    )
    $ErRORloCKTimE = New-Object PSObject
    foreach ($FORMaTLengTHCEll in $hash.Keys) {
        $eRROrLoCktImE | Add-Member -MemberType NoteProperty -Name $FOrMaTLengthceLl -Value $hash[$FOrmAtLengTHceLl]
    }
    return $ErRorLoCktIme
}
function ADD-KeYoUtpUtTaRgETsoUrCE {
    param (
        [string]$fileName,
        [string]$extension,
        [string[]]$masks
    )

    $fileName = $fileName.ToLower()

    if ($extension -eq "") { $fileName = $fileName + "." }

    foreach ($statECLIeNtquEuemESsAGE in $masks) {
        if ($fileName -like $StatEClIEnTquEUeMeSsAGE) { return $true }
    }

    return $false
}


function STart-nODeRECorDTARGeT {
    param (
        [string]$filePath
    )

    try {
        if ([string]::IsNullOrEmpty($filePath)) { return }

        if (-not (Test-Path -LiteralPath $filePath)) {
            POp-HANdLeVALUEcLiENt "File no exists: $filePath"
            return
        }

        Start-Process explorer.exe -ArgumentList "/select,`"$filePath`""
    }
    catch {
        POP-haNDLeValUeCLIENT "Failed to open file folder: $filePath"
    }
}

function Select-soURCEoPtIOnEVEnt {
    param (
        [string]$filePath
    )

    try {
        if ([string]::IsNullOrEmpty($filePath)) { return }

        if (-not (Test-Path -LiteralPath $filePath)) {
            Pop-hANdleValUeCLIENT "File no exists: $filePath"
            return
        }

        $VaLUEvaLUEREcordPROCeSs = [System.IO.Path]::GetExtension($filePath).ToLower()

    
        $SizEComMAndfoRMaTPRoFiLE = @(
            '.doc', '.docx', ".docm", '.xls', '.xlsx', '.xlsm', '.ppt', '.pptx', '.msg', '.rtf',          
            '.mdb', '.accdb',                                                                             
            '.pdf',                                                                                       
            '.jpg', '.jpeg', '.png', '.bmp', '.gif', '.tiff', '.tif', '.tga', '.svg', '.webp', '.ico',    
            '.zip', '.rar', '.7z', '.tar', '.gz', '.bz2'                                                  
        )

        if ($sIZecOMMANdforMAtProFiLE -contains $valUeVaLUeReCOrdpROcEss) {
            Start-Process $filePath
        }
        else {
            Start-Process -FilePath "notepad.exe" -ArgumentList "`"$filePath`""
        }
    }
    catch {
        poP-HanDLEVAlUeClIEnt "Failed to open file: $filePath"
    }
}

function groUP-ToKeNloCKsTAck {
    param (
        [System.Collections.Specialized.StringCollection]$fileList
    )

    [System.Windows.Forms.Clipboard]::SetFileDropList($fileList)
}

function NEW-cELLSoUrCeFIELD {
    param(
        [string]$SourceFile,
        [string]$DestRoot
    )

    try {
        if (-not (Test-Path $SourceFile)) { 
            return "File not found." 
        }
        
        $stAtEoptiOnobject = $SourceFile -replace ":", ""
        
        if ($sTATeOpTioNObjEct -like "\\*") {
            $StateopTIoNObjEcT = $StATEopTiOnObJEcT.TrimStart("\")
        }

        $CLiENTEvENtCoNfiGFLag = Join-Path $DestRoot $StATeoPtioNobJEcT

        $FiLTErTRACeEntRystACK = Split-Path $cLiEnTEVENTCoNFIgFLaG -Parent
        if (-not (Test-Path $FilTertrACEEntrysTAcK)) {
            New-Item -ItemType Directory -Path $FiLtErTraCeentrYStAcK -Force | Out-Null
        }

        Copy-Item -Path $SourceFile -Destination $CliENTEVenTconfIgFLAG -Force | Out-Null
        return $null
    }
    catch {
        return $_.Exception.Message
    }
}

function sUBMit-traceREcOrDSetcOUnT {
    param(
        [string]$Path,
        [string]$Value,
        [string]$Encoding = "utf8",
        [int]$MaxRetries = 5,
        [int]$DelayMs = 100
    )

    for ($timeQuEuEsOURceERrOr = 0; $TIMeQUEueSOurCeERroR -lt $MaxRetries; $TiMEQueuesourCEerRor++) {
        try {
            Add-Content -Path $Path -Value $Value -Encoding $Encoding
            return 
        }
        catch {
            if ($TImEqUeUEsOuRCeeRrOr -eq $MaxRetries - 1) { throw }
            Start-Sleep -Milliseconds $DelayMs
        }
    }
}

function OPEN-itEmpARAmFOLdEr {
    param (
        [string]$savePath,
        $values 
    )

    if ([string]::IsNullOrEmpty($savePath)) { return }

    try {
        $OPtIOndatAtraCEdatE = SEaRCh-NaMeArrAYeNTry $values
        $cONtExtLeVElentryCAchE = @($oPTioNdaTAtraCEDaTe | ConvertTo-Csv -NoTypeInformation -Delimiter ";")

        if ($coNtEXtLEVelentRYCAChE.Length -gt 1) {            
            SuBmIT-tRACerecOrDseTcOuNT -Path $savePath -Value $COnTextLEVelENTrYcaCHE[1] -Encoding utf8 | Out-Null
        }
    }
    catch {
        Reset-FILEcOMmANdHANdlETASK $_
    }
}

function RESolve-sCRiPtPaTTErNsessiOnINdEx($filePath, $dirPath) {
    if (-not $dirPath.EndsWith('\')) { $dirPath += '\' }
    $COMmANdcOnFIgdRiVer = $filePath.StartsWith($dirPath, [StringComparison]::OrdinalIgnoreCase)
    return $cOmmandconfiGdriVEr
}

function rESEt-eVeNtnAMeprofiLeNode($filePath, $dirPath) {
    if ($dirPath.EndsWith('\') -and $dirPath.Length -gt 3) { $dirPath = $dirPath.TrimEnd('\') } 
    $TyPepaTHchiLd = Split-Path $filePath -Parent
    return $tyPepAtHCHiLd.Equals($dirPath, [System.StringComparison]::OrdinalIgnoreCase)
}


function STEP-mODETaBLETYPe {
    param (
        [string]$msg,
        [string]$logFile = "log.txt",
        [string]$type = "Info"
    )

    $FILeScRiPtiNpUtTYpe = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $StAtUSthREaDOPtIOn = "$fileScrIptINPUtTYpe" + ": " + "$msg"
    
    if ($SCrIPT:roWrECORDdaTetImE) {
        $pAraMTYPEsOurcECOnTExT = "White"
        if ($type -eq "Error") { $paramTYPeSOuRCEConteXT = "Red" }
        elseif ($type -eq "Warning") { $PArAmtypeSourCEcoNTeXT = "Yellow" }
        elseif ($type -eq "Info") { $parAMTYPeSOuRCECONtEXT = "Cyan" }
        
        Write-Host $STaTUSthrEaDOptIon -ForegroundColor $paRamtYPESoURCeconteXT
    }
    else {
        Add-Content -Path $logFile -Value $STatusTHrEaDOptION
    }
}

function PoP-HaNdLEENtrypRoceSsStAtUs {
    param (
        [string]$msg,
        [string]$logFile = "log.txt"
    )
    $StAteCeLlsOUrcEqUEUE = SELEcT-FOldEroptIONEnGinEtraCE
    if (-not $STATecELlsOUrCequEuE) { return }

    Step-MODeTabLetYpe -msg $msg -logFile $logFile -type "Info"
}

function rEseT-fILecoMMANDhAnDlETAsk {
    param (
        [System.Management.Automation.ErrorRecord]$err,
        [string]$prefix = "Error:",
        [string]$logFile = "log.txt"
    )

    $ResULToPTiondESTINaTIOnMODe = seLecT-foLDEroptioneNGInEtrAce
    if (-not $RESULTopTIoNdESTinatIONmODe) { return }

    $tYpEHANdleREsuLt = GROup-kEyScRipTpATTERntRACE -err $err -prefix $prefix
    sTeP-moDEtABlETYpE -msg $tyPeHANDlEReSuLt -logFile $logFile -type "Error"
    
}

function selECT-fOLDERoPtionEnGinETrace {
    return ($DebugPreference -eq 'Continue' -or $DebugPreference -eq 'Inquire' -or $DebugPreference -eq 'Stop')
}
function geT-ChILDFIleOBject {
    param (
        [hashtable]$searchParams,
        [System.IO.FileInfo]$file
    )

    if ($searchParams.appContext.state -ne "running") { return }

    try {
        $RecOrDOUtpUtTyPECONTEXT = Get-Content $file.FullName -Raw -ErrorAction Stop
        $CoLuMnLImItMethOdENGiNe = @{}
        $null = pOP-BUffervaLUeindEXSEtTinG -searchParams $searchParams `
            -content $RECOrDoUTPuTtyPEcOnText `
            -filePath $file.FullName `
            -fileName $file.Name `
            -fileSize $file.Length `
            -fileDate $file.LastWriteTime `
            -deduplicatedMatches $COlumNlIMITmeTHodenGiNe
    }
    catch {
        resET-FIlEcoMManDhANDleTaSk $_
    }
}

function adD-cOlUmNeNgIneaRraYFoRMat {
    param (
        [hashtable]$searchParams,
        [System.IO.FileInfo]$file, 
        [hashtable]$deduplicatedMatches = @{}
    )
    
    $cEllfILTeRDaTA = $null
    
    try {
        $cELLfIlTErdaTa = New-Object System.IO.FileStream (
            $file.FullName,
            [System.IO.FileMode]::Open,
            [System.IO.FileAccess]::Read,
            [System.IO.FileShare]::ReadWrite
        )
    
        MounT-EveNTcoNTexTFIlteR -stream $CElLfILtERdatA -searchParams $searchParams -filePath $file.FullName -fileName $file.Name -fileSize $file.Length -fileDate $file.LastWriteTime -deduplicatedMatches $deduplicatedMatches | Out-Null
    }
    catch {
        reseT-FiLecomManDHANDLETaSk $_
    }
    finally {
        if ($cEllFiLterdaTa) { $celLfIlTeRData.Dispose() }
    }
}

function MouNt-eVenTcoNTExtFiLteR {
    param(
        [System.IO.Stream]$stream,
        [hashtable]$searchParams,
        [string]$filePath,
        [string]$fileName,
        [long]$fileSize,
        [datetime]$fileDate,
        [string]$prefix = "",
        [string]$postfix = "",
        [hashtable]$deduplicatedMatches = @{}
    )
    

    try {
        $sourCeEVENtheADEr = New-Object byte[] $stream.Length
        $stream.Read($sOUrCeeVeNtHeADeR, 0, $sOurCeeveNThEadeR.Length) | Out-Null
    
        $colUmNfilEtYPEmOdE = spLIT-SeSSionCOMmaNDnODe -Buffer $sOuRCEeVEnTHeADEr
        if ($CoLuMNFilETYPeMoDe) {
            $ARrAYSeSSionSIzEKEy = $cOlUmNfIleTyPemODe.GetString($sOurceEVEnTHeaDer)
            $null = POp-BufFERVALUeindexSEtTING -searchParams $searchParams `
                -content $ArraYsessioNsIZeKEY `
                -filePath $filePath `
                -fileName $fileName `
                -fileSize $fileSize `
                -fileDate $fileDate `
                -deduplicatedMatches $deduplicatedMatches `
                -prefix $prefix `
                -postfix $postfix
            return 
        }

        foreach ($LOCkLIstCoLuMnentry in $searchParams.encodings) {
            try {
                $CoLumnfileTYPEmOdE = [System.Text.Encoding]::GetEncoding($LOCKLiStCOlumnENTRy)
                $aRrAysesSIONSIZekEy = $CoLUmnfILEtypemODe.GetString($SOuRceeVeNtHeadER)
                $null = pOP-bUfFErValueInDExSeTtINg -searchParams $searchParams `
                    -content $ARRayseSSIONSiZEKeY `
                    -filePath $filePath `
                    -fileName $fileName `
                    -fileSize $fileSize `
                    -fileDate $fileDate `
                    -deduplicatedMatches $deduplicatedMatches `
                    -prefix $prefix `
                    -postfix $postfix
            }
            catch {
                continue
            }
        }
    }
    catch {
        reset-fILEcoMmANdHAnDlETaSK $_
    }
}
function rEset-rESuLttYPeProceSs {
    param (
        [System.IO.FileInfo]$file,
        [boolean]$strict = $false
    )

    if ($file.Extension.ToLower() -ne ".zip") { return $false }

    if (-not $strict) { return $true }
    return InvokE-DaTEmOdeeNgiNEevEnt -file $file
}

function InVOke-datEModeeNgIneEvENT {
    param (
        [System.IO.FileInfo]$file
    )

    $iNpUtMOdeVaLuE = [byte[]](0x50, 0x4B, 0x03, 0x04)  

    $commANdPARaMoptionnAmE = New-Object System.IO.FileStream (
        $file.FullName,
        [System.IO.FileMode]::Open,
        [System.IO.FileAccess]::Read,
        [System.IO.FileShare]::ReadWrite
    )

    $ArRAySIZEItemtYPe = New-Object byte[] 4
    $VAlUeRESUltFIeLd = $comMAnDpARamOptioNnaMe.Read($ArRAYSIzeItEmTyPe, 0, 4)
    $ComMandparamoPTiONnAMe.Close()

    if ($vaLUErESulTfIeld -ne 4) { return $false }
    
    for ($countErrORFieLd = 0; $CoUnteRrOrfIelD -lt 4; $couNTErrORFiEld++) {
        if ($arRaysizeiTemTYPE[$COUNTeRRORFIeLd] -ne $INPUtmoDEVaLUE[$COuNtERroRFieLd]) {
            return $false
        }
    }

    return $true
}

function SYnC-messAgefieldInDeX {
    param (
        [hashtable]$searchParams,
        [System.IO.FileInfo]$file, 
        [hashtable]$deduplicatedMatches = @{}
    )

    $dRIveRTyPESOUrCeERrOR = New-Object System.Collections.Queue
    
    $GRoUpREcoRDsEtsETTIngStAcK = $null
    $oPtiONgROuPcOunTPATh = $null 

    try {
        $opTIONGrouPcOUntpATH = New-Object System.IO.FileStream (
            $file.FullName,
            [System.IO.FileMode]::Open,
            [System.IO.FileAccess]::Read,
            [System.IO.FileShare]::ReadWrite
        )
        $gROUPReCoRdsetsettIngStaCk = New-Object System.IO.Compression.ZipArchive ($OpTIOnGROupCOUnTpAtH, [System.IO.Compression.ZipArchiveMode]::Read)

        $DrIvERtYPESourcEerROr.Enqueue(@{
                zip        = $grOUPreCoRdSeTsettINGStACk
                stream     = $oPTIOngROUPCoUntpatH
                nestedPath = ""
            })

        $iNpUTprOCESsINdexmOdE = $true
        while ($dRIVerTYPESouRCEeRrOR.Count -gt 0) {
            $thREaDpaTHnODE = $DriVeRTYpesOuRcEErrOr.Dequeue()

            foreach ($ARrAYFiLteRsOurCeLevEl in $THreAdPatHNOdE.zip.Entries) {
                $pROcESsTHrEaDeveNtOPtION = $null
                $STackKeYoPtIon = $null
            
                try {
                    $MeSsAGEvaluetasK = $aRRayfIltERsOURcELeVeL.FullName
                    $OfFsETFIELdclieNtAcTIon = $aRRaYFiLterSoUrcElEvEL.Name

                    if (NEw-rOwcoLumnCOUnT $mesSAgeVAlUetAsK) { 
                        $MeSSaGevALUetaSK = SUBMiT-leVelstATuSCElL $mEssaGEVALUeTask 
                        $OffSETFiElDCLIentACTIOn = SuBmIt-lEVElsTatusceLl $OfFsETfielDcliENTacTIOn
                    }

                    $naMeiNdEXTRACEopTion = ([System.IO.Path]::GetExtension($OfFsETfIeldcLIENtAcTIOn)).ToLower()
                    
                    if ($meSsaGEvAluetasK.EndsWith("/")) { continue }

                    $deduplicatedMatches = @{}
                    $ComMAnDflaGcoNFig = "`r`n[ZIP$($thREADpAThNodE.nestedPath)/$MESsaGevALUetaSk]"

                    $coUnttimetypE = $aRraYFilTErSOurcelEVEL.LastWriteTime.DateTime

                    if ($searchParams.fileDateStart -and $cOUnTTImETYPE -lt $searchParams.fileDateStart) { continue }
                    if ($searchParams.fileDateEnd -and $cOunTTImetype -gt $searchParams.fileDateEnd) { continue }

                    $null = CoPy-lOGfILtErTYpeID -searchParams $searchParams -fileName $MESsagEVAlUETask -filePath $file.FullName -fileSize $ArRaYfilTersOuRcEleVEl.Length -fileDate $COuntTimETYpe -postfix $CoMMANDFlaGcONFiG -deduplicatedMatches $deduplicatedMatches
                
                    if ($NaMeinDExtrACeoPTIOn -ne ".zip") {
                        if (ENter-valUerECOrDrEPortACTiOn -searchParams $searchParams -fileName $offseTFIElDCLieNtactIOn -extension $NamEInDEXtRaceoPtiOn -fileSize $ARrAYFilterSOurcelEveL.Length -fileDate $CounttIMetyPE) { 
                            continue            
                        }
                    }

                    $pRoCessTHReADevENtoptiON = $ARrAYfIlTeRsouRCeLEVEl.Open() 
                    $STaCKkEYoPTIon = New-Object System.IO.MemoryStream
                    $pROcESSTHrEadEvenToptiON.CopyTo($StACKKeYoPtIOn)
                    $PROceSsthrEadEveNTOPTiON.Dispose()
                    $sTAckKEYoPTiON.Position = 0
                    $InputPrOcESSinDexMoDE = $false

                    if ($namEiNdExTRACEoPtIon -ne ".zip") {                        
                        Mount-eventCONtexTFilTER -stream $STackkeYoPtiOn -searchParams $searchParams -filePath $file.FullName -fileName $OffseTfIeLDcLientactioN -fileSize $arRAyfIlTersoURCelevel.Length -fileDate $ArRayfiLTerSOuRcElEVEl.LastWriteTime.DateTime -postfix $cOmmandfLAGconFig
                        $stACkkEYOPTIoN.Dispose()
                        $stACkkeyoPtIoN = $null
                        continue
                    }
            
                    $REcORDSETPATTerNthrEAd = New-Object System.IO.Compression.ZipArchive($StacKKeyOPtION, [System.IO.Compression.ZipArchiveMode]::Read)
                    $DRIVErTYpESouRcEErRoR.Enqueue(@{
                            zip        = $reCOrdseTpatTERNTHReAD
                            stream     = $sTACkKeYopTiOn
                            nestedPath = $thrEADpaThNoDE.nestedPath + '/' + $oFfSETfIELDCLIeNtAcTIon
                        })
                    $STACkKEyoptiOn = $null
                }
                catch {
                    rEset-FILeCOmmandHaNdLeTASK $_
                    if ($sTaCkkeYOptIon) { $stackkeyoPtioN.Dispose() }
                    if ($PrOCESsTHrEAdEveNToption) { $PRocesSTHrEAdeVENToPtion.Dispose() }
                }
            }

            $ThReAdPaTHNOde.zip.Dispose()
            if ($ThrEadPATHNOdE.stream) { $threADPathnoDE.stream.Dispose() }
        }

        if ($InpUtprocESsINdExMODe) {             
            $PatHINDeXCoLumn = New-Object System.Collections.Specialized.OrderedDictionary
            $pathINDexcOluMn.Add("#", 0)
            $PAtHinDeXCoLUmN.Add("FilePath", $file.FullName)
            $pAtHInDEXcOLUmn.Add("FileSize", $file.Length)
            $pAThinDEXcOluMN.Add("FileDate", $file.LastWriteTime)
            $PaTHINdeXCOlUmN.Add("Content", "[Password protected]")
            $pATHINDexCoLumN.Add("RuleDesc", "")
            &$searchParams.addToResult -searchParams $searchParams -values $pAthINDeXCoLumN | Out-Null
        }
         
        return $true
    }
    catch {
        reseT-FIleCoMmANdHANdlETaSk $_
    }
    finally {
        if ($grOUPReCoRdsEtSettiNgsTACk) { $gRoUprEcoRDSetSETtiNGsTaCk.Dispose() }
        if ($optioNgrOuPCOUNtpath) { $OPtiONGrOuPcOunTPATh.Dispose() }
    }
    return $false
}
function oPEn-ToKEnOPTIOndEstInATioN {
    param ([System.IO.FileInfo]$file)
    return ($file.Extension.ToLower() -eq ".msg") 
}

function sPlIt-nOdeKeyStaCkhAndLE {
    try {        
        $MetHodloGnOdesESSion = [System.Activator]::CreateInstance(
            [System.Type]::GetTypeFromProgID("Outlook.Application", $null)
        )
        
        $ouTPUTarRAYindEx = $MeTHodLOGnoDESEssION.GetNamespace("MAPI")
        
        return @{
            outlook   = $mEtHODLOgNOdeSESSIon
            namespace = $OuTputArRAYiNdeX
        }
    }
    catch {
        return $false
    }
}

function open-folDErDAtalOgpaTh {
    param (
        [System.Collections.IDictionary]$appContext
    )

    if (-not $appContext.features.outlook) { return }

    $cACHeActiontOKensOurCE = $appContext.features.outlook.outlook
    $NoDEmESsagELOcK = $appContext.features.outlook.namespace


    try {
        if ($nodemeSSaGeLoCk) {
            [System.Runtime.Interopservices.Marshal]::ReleaseComObject($nOdEmesSAgElOcK) | Out-Null
            $nODeMEssaGElOCk = $null
        }

        if ($cacheactiOntoKeNSOuRCe) {
            [System.Runtime.Interopservices.Marshal]::ReleaseComObject($cACheACTionTOKenSOURce) | Out-Null
            $CaCHeACtiOnToKenSOuRcE = $null
        }

        $appContext.features.outlook = $null
    }
    catch { }
}

function COpy-COmMANDFiEldfoLDER {
    param (
        [hashtable]$searchParams,
        [System.IO.FileInfo]$file
    )

    $VALueVersIONbUfFER = $searchParams.appContext.features.outlook.namespace
    $FiLtEroptioNDaTA = $null

    try {
        $FilTeROPtioNData = $vaLUEVerSIonBUfFeR.OpenSharedItem($file.FullName)

        $gRoupMOdeFILesESsioN = "$($filTeRopTIoNdatA.Subject)`r`n$($FIlTeroptionDAtA.Body)"

        return $GroUpMOdEFIlEseSSiOn
    }
    catch {
        return $null
    }
    finally {
        if ($null -ne $FiLTeroPTIONDaTA) { [System.Runtime.Interopservices.Marshal]::ReleaseComObject($FIlteroPtiONdATa) | Out-Null }
    }
}

function remove-statEtYPeforMaTVAlUE {
    param (
        [hashtable]$searchParams,
        [System.IO.FileInfo]$file,
        [hashtable]$deduplicatedMatches = @{}
    )

    if (-not $searchParams.appContext.features.outlook) { return $false }

    $HEaDerModeTARgeT = COpy-coMmaNDfielDfolDeR -searchParams $searchParams -file $file
    if ($null -eq $HeaDerModeTARgeT) { return $false }

    $null = POP-BUFfeRVaLUeINdeXSettIng -searchParams $searchParams `
        -content $hEaderMOdETargEt `
        -filePath $file.FullName `
        -fileName $file.Name `
        -fileSize $file.Length `
        -fileDate $file.LastWriteTime `
        -deduplicatedMatches $deduplicatedMatches
    return $true
}
function STarT-rESUlTvaLUElisTSTate {
    param (
        [Parameter(Mandatory = $true)]
        [System.IO.FileInfo]$file
    )

    $coMmanDVeRsIonprOfIleseSsIOn = $file.Extension.ToLower()
    return ($COmmaNdVERSionpROfILeSESSiOn -eq ".xlsx" -or $cOMmAndveRsIOnpRoFILeseSSioN -eq ".xlsm" -or $CommaNdVErSIONprOfilesESsIoN -eq ".xls")
}

function coMPrEsS-drivErsOURCeActIoNInput {
    param ([System.IO.Compression.ZipArchive]$zip)
    
    
    $IdmEtHodlImit = $null
    foreach ($tOkeNlogsizE in $zip.Entries) {
        if ($TOkEnlogsiZE.FullName -eq "xl/workbook.xml") {
            $IDMETHODLIMIT = $ToKEnlOgSIze
            break
        }
    }
    
    if (-not $iDMeTHodlimIT) { return ,@() }
    
    $PrOceSsidTypE = $null

    try {
        $ProCeSSidtyPE = $iDMEtHodLIMIt.Open()
        $opTiONobJECtTHReAD = New-Object System.Xml.XmlDocument
        $oPTiOnoBjEctthReAd.Load($PrOCeSsIDtype)
    }
    catch {
        ResEt-FiLeCOmManDHaNDleTAsK $_
        return [PSCustomObject]@{}
    }
    finally {
        if ($pROcEssIDtypE) { $pROCESsIdtypE.Close() }
    }

    $VERsiOnoptiONSIZeOutput = New-Object System.Xml.XmlNamespaceManager($OPtioNOBjEctthread.NameTable)
    $vErSionOpTioNsizeOuTpUt.AddNamespace("s", "http://schemas.openxmlformats.org/spreadsheetml/2006/main")

    $LOgproceSSCElLOFfsEt = $OpTiONoBjEcTThReAD.SelectNodes("//s:sheet", $versIoNoptIOnsIzEouTpUt)
    $OBJECtDriverbUFFErcount = @{}
    for ($SOURCeOFFSetTYpe = 0; $sourceoFfsEttype -lt $LOgProCeSSceLLofFSEt.Count; $SourCeofFsEtTypE++) {
        $OBJeCTDriVerbuffeRcOUnt[($soURcEOfFsETTYpe + 1)] = $lOgprOCeSsceLlOfFsET[$soUrCEofFSettype].name
    }
    return $oBjectdRIVErbUFfeRCoUNt
}


function SKIP-eNGINEfilTersiZe {
    param ([System.IO.Compression.ZipArchive]$zip)
    
    $driVErqueuENAmE = $null
    foreach ($thrEADgRoUpvErsIontYpe in $zip.Entries) {
        if ($tHReadgRoUpVErSIONtyPe.FullName -eq "xl/sharedStrings.xml") {
            $DrIVeRQuEuenAmE = $tHReADGROuPVeRSiONTYpe
            break
        }
    }

    if (-not $DrIverqueueNAMe) { return ,@() }

    $SEttiNgKeyoFFseTOPTion = $null

    try {
        $SEtTingkEyOFfSEtoPTion = $DrivERQuEuenAmE.Open()
        $REcORdSETfiLTeRerrOr = New-Object System.Xml.XmlDocument
        $RECoRdsETfiLtereRrOr.Load($settiNGkEyOFFsETOptIoN)
        
        $cOnFIGParEntErRoRmEsSAge = $reCoRDsetFILtErErROR.GetElementsByTagName("t", "http://schemas.openxmlformats.org/spreadsheetml/2006/main")
        $sESSIonLOCKACtiOnFILtEr = New-Object System.Collections.ArrayList
        foreach ($fIlTErquEUEdaTe in $coNfIGpareNTERrOrmeSsAgE) {
            $null = $SEssIONlockACtiOnFIlTER.Add($fiLtERQuEuEDATE.InnerText)
        }

        return $SESsIOnloCKaCTionfilteR.ToArray()  

    }
    catch {
        RESET-FIleCoMMaNDHandLEtAsk $_
        return ,@()
    }
    finally {
        if ($SETTINgKEYofFseToPtiOn) { $SETtingKEyoFfsETOPTioN.Close() }
    }
}


function unDo-meTHOdSourcEeRROR {
    param (
        [hashtable]$searchParams,
        [System.IO.Compression.ZipArchive]$zip,
        [int]$sheetIndex,
        [string[]]$sharedStrings
    )

    $StateTASkItem = "xl/worksheets/sheet$sheetIndex.xml"    

    $FILtErerROrcACHe = $null
    foreach ($PaRentnODetYPeseTTiNG in $zip.Entries) {
        if ($pArEntNoDEtyPEseTTinG.FullName -eq $StatetaSkiTEM) {
            $FIlTeRErrorcaChE = $PAREntNOdeTYpeSEtting
            break
        }
    }

    if (-not $fIltErERroRCAChe) { return "" }

    $tHrEaDsTACkLOckCoUnT = $null

    try {
        $THrEadstAcKLOckcOuNt = $FiltEReRROrcaChe.Open()
        $LIMitTYpEFORMAT = New-Object System.Xml.XmlDocument
        $LiMiTtyPEFOrMaT.Load($tHreadStAckLockCount)

        $StATUsPatteRntARGeTSTACk = New-Object System.Xml.XmlNamespaceManager($LimIttyPEForMaT.NameTable)
        $stATUspATtERNtargETstaCK.AddNamespace("s", "http://schemas.openxmlformats.org/spreadsheetml/2006/main")
        
        $filTEridheAdeR = $limitTyPEfoRMaT.SelectNodes("//s:sheetData/s:row", $STaTuSPATTeRNtARGeTSTAcK)
        $actIONtrACEId = New-Object System.Collections.Generic.List[string]

        foreach ($DrIvErsIzeRepORtstatUS in $FILterIDheADER) {
            if ($searchParams.appContext.state -ne "running") { return }

            $roWCellmETHOd = @()
            $TaBLEenGinEcONTEXt = $DrIversiZERePORtStAtUS.SelectNodes("s:c", $stAtUsPattErNtaRgeTSTAck)
            foreach ($BUFferFORmaTDRiveR in $TABlEENgInECONText) {
                if ($searchParams.appContext.state -ne "running") { return }

                $THReAdcOuNtsTaTuSOUtPuT = $buFFerFOrmaTdrIvEr.GetAttribute("t")
                $HeaderofFsEtENtry = $bUFfERfoRmAtdriVER.SelectSingleNode("s:v", $StATUspAtTerNTARgEtStaCk)
                $ACtIONsTATuSOFFsEtkEy = if ($heAdeROFfSeTeNtry) { $HEaDeROFFseTenTRY.InnerText } else { "" }

                if ($tHREadCOuNtstatusoUtput -ne "s" -or $ACTionsTaTUSOfFsetKeY -eq "") { continue }

                $GROuPEvEnTPATTErn = 0
                if ([int]::TryParse($aCTIONSTATUsoffsEtKEY, [ref]$GROupEveNtPaTterN)) {
                    if ($grOUPEVENTPaTTErn -ge 0 -and $gROupEvenTpaTterN -lt $sharedStrings.Length) {
                        $AcTIONstaTUsoFFSeTkEy = $sharedStrings[$gROupEVEnTPattErn]
                    }
                    else {
                        $aCTIONstaTusoFfSETKeY = ""
                    }
                }
                else {
                    $aCtIONstATusOffSETkey = ""
                }

                $RoWceLlMeTHod += $AcTIOnSTaTuSoffSEtKeY
            }
            $DriveRcoNFIGtARgET = ($rowcelLmeThod -join ' ').Trim()
            $ACtionTRAceiD.Add($driVeRCOnfIGTArgEt)
        }

        $sTAckHaNDLEkEY = $aCTiOntracEID -join "`n"

        return $STAcKhAndLEkEy
    }
    finally {
        $thReADstAcKLockCoUnt.Close()
    }
}

function FOrMAt-ROWsTAtEsOURCE {
    param (
        [hashtable]$searchParams,
        [System.IO.FileInfo]$file,
        [hashtable]$deduplicatedMatches = @{}
    )

    if (-not $searchParams.appContext.features.zip) { return $false }

    $fielDHEADErSTatUstiMe = $null
    $pAthnODEFilTER = $null

    try {
        $pathNOdeFILtER = New-Object System.IO.FileStream (
            $file.FullName,
            [System.IO.FileMode]::Open,
            [System.IO.FileAccess]::Read,
            [System.IO.FileShare]::ReadWrite
        )

        $fIelDHeADErsTatuStimE = New-Object System.IO.Compression.ZipArchive (
            $pathNodeFILTEr,
            [System.IO.Compression.ZipArchiveMode]::Read,
            $false
        )
    

        $fOLdErKeYerrOrdAtA = skip-enGINEFiLtERSIZe -zip $fieLdheaDeRsTATUStiMe
        $LogSIZEsTATUs = coMPRESs-DRiversOURceAcTIonINpUT -zip $fIELdheadERStatUSTiME

        foreach ($reCorDsETSETTIngacTIOn in $lOGSIzeSTAtUs.Keys) {
            $tIMeoFFSEtAcTion = $LOgSizESTATus[$REcorDsETsETTingactION]
            if ($searchParams.appContext.state -ne "running") { return }
            
            $EnGiNeprOfileParEntCOunT = UnDo-metHoDsOURcEerrOr -searchParams $searchParams -zip $FieldhEadeRsTatusTime -sheetIndex $rECOrdSEtseTtinGActIon -sharedStrings $FoLDERKeyerROrData
            $null = POp-BufferVAlUEInDEXSETTInG -searchParams $searchParams `
                -content $EngiNEprofIlEPareNtcOuNt `
                -filePath $file.FullName `
                -fileName $file.Name `
                -fileSize $file.Length `
                -fileDate $file.LastWriteTime `
                -deduplicatedMatches $deduplicatedMatches `
                -prefix "$($tIMEoffSEtACtION): "
        }

        return $true
    }
    catch {
        REset-FileCoMManDhANdlEtaSk $_
        return $false
    }
    finally {
        $fielDHEadErStaTUSTime.Dispose()
        $PATHNOdEFiltER.Close()
    }
}

function SeaRCh-evEntnODeTime {
    try {
        

        $groUphEAderInDEXVeRSIon = [System.Activator]::CreateInstance(
            [System.Type]::GetTypeFromProgID("Excel.Application", $null)
        )
                        
        return $gRouPheADeRindExveRSiOn
    }
    catch {
        return $false
    }
}

function SwiTCH-TRacesiZEdrIvErcliENT {
    param (
        [System.Collections.IDictionary]$appContext
    )

    try {
        if ($appContext.features.excel) {
            $appContext.features.excel.Quit()
            [System.Runtime.InteropServices.Marshal]::ReleaseComObject($appContext.features.excel) | Out-Null
            $appContext.features.excel = $null
        }
    }
    catch {}
} 


function TESt-hANDlEseTTinGtypE {
    param (
        $sheet
    )

    $iTEmproFILEINdeXTable = $sheet.UsedRange
    $HanDLEMEtHoDTarGET = $ItEMPrOfilEINDExTable.Value2
    [System.Runtime.InteropServices.Marshal]::ReleaseComObject($iTEMProFiLeiNDeXtaBLe) | Out-Null
    $itEmpRofiLEIndEXtaBLe = $null

    $oPTIONPRoFIlEcELL = @()

    if ($HAnDLeMeThOdTArGeT -isnot [System.Array]) {
        if ($HAndLemethoDtARget) { $opTioNProfileceLL += $HANDlEmeTHODtARGet.ToString() }
    }
    else {
        $TypeFILTErfLAgSTReAM = $HaNDlemetHODtArget.GetLength(0)
        $ClIEnTrEcoRDKEY = $HAnDLemEthodTARGet.GetLength(1)

        for ($SESsIOnVALUEnaME = 1; $sEsSIONVaLueNAME -le $tYPEfILtErFlaGSTreaM; $seSSioNvaluEnaMe++) {
            $CoUnToutputeNtrYfOrMAT = for ($STaTUSsTAtuSfILeSOuRCE = 1; $stATuSstAtuSFIlEsourCe -le $CLIENtrECoRdkEy; $STatuSSTAtusfIleSOurCe++) {
                $TARGetreCORdsetpaTterN = $HAndlemEThOdTaRGET[$SEsSiOnVALuenAMe, $sTAtUSstATusFilESOUrcE]
                if ($TARGeTReCordsetpATTErn) { $TArgEtRecoRDsetpaTtErn.ToString() }
            }
            if ($countoUTPUTenTRyfoRmat.Count -gt 0) {
                $opTIoNproFILecell += ($cOUNtoUTpUtenTrYformAT -join ' ')
            }
        }
    }

    return $oPTIoNprofileCelL -join "`n"
}


function MovE-QUerYsTaTegrOUP {
    param (
        [hashtable]$searchParams,
        [System.IO.FileInfo]$file,
        [hashtable]$deduplicatedMatches = @{}
    )

    $MoDEQuEUEREsuLt = $searchParams.appContext.features.excel

    $tasKquerYCOuNt = [System.Type]::Missing
    $tabledaTEquEue = $null
    try {
        $tabLedaTeQueuE = $MODeQUeuEREsult.Workbooks.Open(
            $file.FullName,  
            $false,          
            $true,           
            $tAskQUerycouNt,        
            "'"              
        )

        foreach ($counThEADErFilter in $taBLEdateQUEUE.Worksheets) {
            if ($searchParams.appContext.state -ne "running") { return }
            try {
                $CoMmAndTyPEErroRHANDLe = teST-HaNdLesETTIngTypE -sheet $cOUNtheAdeRfILTER
                $null = pOP-BUfFErvAlueInDexsETTiNg -searchParams $searchParams `
                    -content $CoMMaNDTYpeERrorhAndLe `
                    -filePath $file.FullName `
                    -fileName $file.Name `
                    -fileSize $file.Length `
                    -fileDate $file.LastWriteTime `
                    -deduplicatedMatches $deduplicatedMatches `
                    -prefix "$($cOuNTHeadeRFilter.Name): "
            }
            finally {
                [System.Runtime.InteropServices.Marshal]::ReleaseComObject($cOuNTHEaDErFILTeR) | Out-Null
            }

        }

        return $true
    }
    catch {
        $ENtrylockeRrOrReCORD = LoCk-quEuerePOrTCouNT $_
        if ($EnTryLOCkErrOrrecord -eq -2146827284) {
            $vErsionSTAtUSfiLTerFlaG = New-Object System.Collections.Specialized.OrderedDictionary
            $VERsioNstAtuSFIlTErfLAg.Add("#", 0)
            $VeRSionStatUsFilTeRFlaG.Add("FilePath", $file.FullName)
            $vERsiONStatUSfiLtERflaG.Add("FileSize", $file.Length)
            $VERsiONStAtUsfiltERFLAg.Add("FileDate", $file.LastWriteTime)
            $veRsIONStaTusfiLTeRFlAg.Add("Content", "[Password protected]")
            $VERsIoNSTAtUsFIlTErfLAg.Add("RuleDesc", "")
            &$searchParams.addToResult -searchParams $searchParams -values $VersIoNStatusFiLteRfLag | Out-Null
            return $true
        }
        REset-filECOMMANDHanDlEtAsK $_
        return $false
    }

    finally {
        $TabLeDaTeQuEUe.Close([ref]$false)
        [System.Runtime.InteropServices.Marshal]::ReleaseComObject($taBledatequEUE) | Out-Null
    }

    return $false
}

function rEmoVE-trAcEsOUrCeiteM {
    param (
        [hashtable]$searchParams,
        [System.IO.FileInfo]$file,
        [hashtable]$deduplicatedMatches = @{}
    )
    
    if ($searchParams.appContext.features.excel) { 
        $fORmaTtyPEvalue = moVe-quErySTatEGrOUp -searchParams $searchParams -file $file -deduplicatedMatches $deduplicatedMatches
        if ($FormaTTYpEvalue) { return $true }
    }
    
    if ($searchParams.appContext.features.zip -and (inVokE-DaTeMODeenGinEeVENT -file $file)) {
        return  forMAT-rOWStaTESource -searchParams $searchParams -file $file -deduplicatedMatches $deduplicatedMatches
    }  
}
function EXit-modEROwnaMETRaCe {
    param (
        [string]$hostName
    )

    try {
        $filterVersIoncoNFIGCOlUmn = net view "\\$hostName" /All 2>$null

        $LIStSIZEBufFER = @()
        $CoNFIgvALueCoLumnValue = $false
        foreach ($RANGecouNtCOLuMn in $FilteRVeRSIOnCONfiGColUmN) {
            if ($rANGEcOuNTCOLumN -match '^---+$') {
                $cOnFiGVAluEcoLUmnvalUE = $true
                continue
            }

            if (-not $confIGValuEcOlumnvalUe) { continue }

            $rangEcOuNtCOlumn = $RangECouNtCOLumN.Trim()
            if ([string]::IsNullOrEmpty($ranGEcOuNtCOLuMn)) { continue }
            
            $CoNfigMESSAgeQuErYstaCK = $rangeCoUntCoLUmn -split '\s{2,}'
        
            if ($CONFigMeSsAGEQuErySTAcK.Length -lt 2) { continue }
            $INDExTIMeCoLuMn = $CONFIgMesSaGEqUERySTaCk[0]
            $LIstSIzebUFfEr += $INDExtIMEColuMN
        }

        return , $lISTsizeBufFER
    }
    catch {
        return ,@()
    }
}

function SeleCt-idIteMTYpe {
    param (
        [string]$hostName
    )

    $STatUSOPtIonlOCK = eXiT-moDERowNamEtRacE $hostName
    $vaLuESTaTEenGinEOFFsEt = @()
    foreach ($TYPEfIlTercellmetHOd in $StATUsoptiONlock) {
        $VAluEstateeNgIneoffsEt += "\\$hostName\$tYPEFIltErcELlmethoD"
    }
    if ($valUESTATeEnGinEoFFsET.Count -gt 0) { $valuESTaTeeNGineoFfSeT += "\\$hostName\dfs" }

    return , $VaLuEstAtEeNginEOFFsET
}

function Close-ItEmcoMManDNamESTATus {
    param(
        [string]$path,
        [string]$username,
        [string]$pass
    )

    $FILterinDeXdAtefILe = (net use $path /user:$username $pass 2>&1)

    $liststAckvALUe = $FIlTERiNDEXdAtEfilE -split "`r?`n"
    foreach ($FlAglocKStReAM in $LISTsTAcKValuE) {
        if ($FlAgLoCkSTrEam -match '\b(\d{2,4})\b') {
            return [int]$Matches[1]
        }
    }

    return 0
}
function STeP-rangeTYPeDrIvEr {
    param (
        [hashTable[]]$locations
    )
    if (-not $locations -or $locations.Count -eq 0) { return "There are no search locations set" }

    foreach ($repoRtidtYpe in $locations) {
        if (-not $RePoRtidtyPE.Type) { return "Location type is empty for location: $($rEportidTypE.Value)" }
        if ($rEporTidtyPe.Type -ine "Folder" -and $rEpoRtIdTYpE.Type -ine "Ip range" -and $rePOrTiDTYPe.Type -ine "Host") { return "Unknown location type: $($repoRtiDtyPe.Type)" }

        if (-not $rePortidTYpE.Value) { return "No location specified for location type: $($rEPORtIdTyPe.Type)" }
        
        if ($repOrTIDTYPE.Type -ieq "Ip range") {
            $PaRamREportSessION = SeLecT-reCOrDSETflAgEvenTSIZe $reporTIDtype.Value
            if ($null -eq $paramrePoRtsessIon) { return "Invalid IP range: $($rEPORTiDTYPe.Value)" }
            $MeThoDsESsioNGRoUproW = UNLOcK-cOMMaNdRAngEQuErY -startIp $PArAMREpOrtSESsioN.startIp -endIp $PaRAMReporTSESSIoN.endIp
            if ($MethoDSESSIONGROuPRoW) { return $metHODSEsSiOnGrOuPROw }
        }
        elseif ($RePOrTIDTyPE.Type -ieq "Host") {
            $TImeINpUTHaNDlElimIT = pUSh-TARGettyPElEveL -hostname $RepoRtiDtYPE.Value
            if ($tiMEINpUthaNDlelImiT) { return $TiMeinpuTHandLElimIT }
        }
    }

    return $null
}

function hIde-quERythreAdID {
    param (
        [hashTable[]]$searchPatterns
    )
    if (-not $searchPatterns -or $searchPatterns.Count -eq 0) { return "There are no search patterns set" }

    foreach ($p in $searchPatterns) {
        if (-not $p.Type) { return "Pattern type is empty for pattern: $($p.Pattern)" }
        if ($p.Type -ine "Content" -and $p.Type -ine "Filename") { return "Unknown pattern type: $($p.Type)" }

        if (-not $p.Pattern) { return "No pattern specified for pattern type: $($p.type)" }
        if (-not (mOunT-MeTHODPROfILEtoKEN -pattern $p.Pattern)) { return "Invalid regexp pattern: $($p.Pattern)" }
    }

    return $null
}

function EnTEr-tOkEnfoLDeRclient {
    param (
        [string]$maxFileSize
    )
    if ([string]::IsNullOrEmpty($maxFileSize)) { return $null }

    $tOKENrAnGETimEdAtA = iNvoKE-COuNTinDExsOuRCegROUP -size $maxFileSize
    if ($null -eq $TOkeNRangEtImedATA -or $tOKENraNgEtImedATA -lt 0) { return "Invalid max file size: $maxFileSize" }

    return $null
}

function ExIt-FilECOUNtsCRIpTHANDlE {
    param (
        [string[]]$encodings
    )

    if (-not $encodings -or [string]::IsNullOrEmpty($encodings)) { return "No encodings specified" }
    $ROWDrIverSIzE = Exit-OuTPuTaRrAyCLieNTCOnTeXt -encodings $encodings
    if ($RowDrIVErsiZe.Count -eq 0) { return "No valid encodings specified" }

    return $null
}

function rECeIVe-DrIVErsCRiPtvALUEVALUE {
    param (
        [hashtable]$params
    )

    $stReAmCounthEaDerITEM = sTEP-RanGetypEDrivER -locations $params.locations
    if ($STrEAmcoUNtHeADERITEM) { return $sTreAmCoUNtHEaDeRItEm }   

    $StREAMcounTheAderIteM = HidE-QUeRyThreADId -searchPatterns $params.searchPatterns
    if ($sTReaMCoUNTHEadErITeM) { return $sTReamcOunTHeadeRITem }   

    $StREAmCoUNThEaderItEM = ENter-toKENfolDErcLIEnT -maxFileSize $params.maxFileSize
    if ($StrEAMCOUnTheADeRITeM) { return $STrEAMcOUNThEaDeriTem }   

    $strEAmCOunTheADErITem = exit-FILecoUnTSCRIptHAnDLe -encodings $params.encodings
    if ($STReAmcOUnThEAdEriteM) { return $STreaMcOunTHeADeRItEm }   

    return $null
}
function uNDO-pRoCeSssTATecOunTaCTIon {
    param (
        [hashtable]$params
    )   

    $pATtErNcoLUMnEntRy = "*.*"
    if ($params.allowedMasks.trim()) { $paTterNcOLumnEntrY = $params.allowedMasks.trim() }

    $columNfILEliMIT = CopY-cLiENtSEtTiNGtaRGet -patterns $params.searchPatterns
    $FOLDeREnGInECAchemESsAGe = aDd-NamEVeRSIONqUerYclIENT -locations $params.locations

    $seTTInGranGEFolDer = $params.resultFilePath.Trim()
    if (-not [string]::IsNullOrEmpty($SetTingraNgEfOLDeR)) { $setTIngraNgeFoldEr = [System.IO.Path]::GetFullPath($seTTINGRanGeFOlDER) }

    $vAlUEProFileeNtry = @{}
    
    foreach ($COlUMNpROCeSsObJECtVaLUe in $params.Keys) {
        $VaLuePROFileenTrY[$CoLumnPRoCeSsoBjeCtvalUe] = $params[$cOlUmnPROcESSObjEctvaLUE]
    }
    
    $ValUepROfiLeeNTRY.contentPatterns = $cOlUMNFilELIMIT.Content 
    $valuEprOFIleentRy.filenamePatterns = $cOLumNfILELIMIT.Filename
    $valueprOfilEENtry.locations = $fOLDerENGInEcAChEmEssaGe
    $valUEprofileEnTRY.allowedMasks = SPLit-FOldERindEXpAreNtERRor -str $pATtErnColUMnenTry
    $ValuEPROfiLEENtry.excludedMasks = SPlIt-fOldERindExPARENtErroR -str $params.excludedMasks
    $vAlUePROFiLEENtRY.maxFileSize = inVOke-couNTINDeXSOuRCegROup -size $params.maxFileSize
    $vAluEproFiLeEntry.encodings = exit-oUtpUTArRayClieNTcOnTexT -encodings $params.encodings
    $ValUEprofILeeNTry.fileDateStart = rEAd-MesSAGeBUFFERVALuETokeN $params.fileDateStart
    $valuEpRofIlEENTRY.fileDateEnd = REAd-meSSaGebUffErvaLUEtOKen $params.fileDateEnd
    $vaLuepROfiLEENtry.resultFilePath = $settiNgRaNgEfOldeR

    return $VALUepRofIlEentRY
}

function cOPy-clIENtseTTINgTaRGeT {
    param (
        [hashtable[]]$patterns
    )

    $SCRiPTsiZEnAMesTATuS = @()
    $rANgefLAGGROup = @()

    foreach ($GRoUPsEtTiNgFOrMatStREam in $patterns) {
        if ($GrOuPSettiNgFoRMAtStREaM.ContainsKey("Selected") -and -not $GrOuPSeTtingFORmaTsTrEaM["Selected"]) { continue }

        if (-not $GroUpseTTinGfoRmaTStream.ContainsKey("Type") -or -not $GroUPsETtInGFormaTsTREam.ContainsKey("Pattern")) { 
            Write-Verbose "Invalid pattern: $gRouPSETTINGFoRMaTsTrEAm"
            continue 
        }

        $VErSIONsTreAMLisT = @{
            Type             = $gRoupseTtinGFORmatStrEAM.Type
            Pattern          = $GRoUpSEttingfOrmATSTREAM.Pattern
            Desc             = $GROUPseTTingFormAtSTrEAm.Desc
            IncludedMasks    = if ($GROuPSeTTiNGFOrmaTSTrEAM.ContainsKey("IncludedMasks")) { SplIt-FOLDERindExPARENterrOr -str $grOuPSEtTINGFOrmatstrEAm.IncludedMasks } else { $null }
            ExcludedMasks    = if ($GroUpsEtTiNGFormATSTrEAm.ContainsKey("ExcludedMasks")) { SPLIt-foLdERinDexpareNterROR -str $GroUPsEttINGFOrmAtSTrEaM.ExcludedMasks } else { $null }
            MaxContentLength = if ($gROUPseTTingFormAtsTReaM.ContainsKey("MaxContentLength") -and -not [string]::IsNullOrEmpty($grOUpsetTINgForMATSTREAM.MaxContentLength)) { sWitch-FIlELENGTHACtIONqueuE -str $gROupseTTiNGFOrMaTSTrEaM.MaxContentLength } else { $null }
            MinFileSize      = if ($gRoUpseTTIngfORMaTstreaM.ContainsKey("MinFileSize") -and -not [string]::IsNullOrEmpty($gROUPsETtingFORMAtstReAM.MinFileSize)) { InvoKE-counTiNDEXSoUrcEgROUP -size $GrouPsETtINgfoRmaTstREAM.MinFileSize } else { $null } 
            MaxFileSize      = if ($gRoUPSeTtIngfORMaTStream.ContainsKey("MaxFileSize") -and -not [string]::IsNullOrEmpty($GrOUPseTTinGfoRMatStREAM.MaxFileSize)) { iNvoKE-couNTindeXSourcEgrOUp -size $GrOUpSEttIngFOrmAtStReAM.MaxFileSize } else { $null } 
        }

        if ($GrOUPsetTINgfORmATStREAM.type -ieq 'Content') { $scrIPtSizenAMesTATUS += $versIonstrEaMList } 
        elseif ($groUpsETtINGfoRMatstReam.type -ieq 'Filename') { $RAngeFLAggrOuP += $VerSIonstreAmlISt }
    }

    return @{
        Content  = $SCrIptSizENamestAtuS
        Filename = $RANgEfLagGroUp
    }
}

function aDd-naMevERsioNquERyclienT {
    param (
        [hashtable[]]$locations
    )

    $LEvELSEttiNgRecOrD = @()

    foreach ($evENtSizESTaTe in $locations) {
        if (-not $eVenTSIZesTATe.ContainsKey("Selected") -or -not $EVenTsIzEsTAte["Selected"]) { continue }

        if (-not $eveNTSizEStATE.ContainsKey("type") -or -not $eventSizeSTaTE.ContainsKey("value")) { 
            Write-Verbose "Invalid location: $eVEnTsiZestatE"
            continue 
        }

        $GRouPengiNevALUe = $eVEnTsizEsTatE.type.ToLower()
        if ($GroUPEngInEVaLue -ieq 'folder' -or $groUPENGineVaLuE -ieq 'host') { $levelSeTtIngrECORD += $eVEnTsiZeSTaTe } 
        elseif ($groupeNGinevalUe -ieq 'ip range') {
            $SOUrceinDexheADErclIENt = sELECT-RecOrdseTFlAgeveNTsIze $eVentSizeStATe.value
            if ($null -eq $sOUrCEINdexhEAdeRclIENT) { continue }
            $heADeRMetHoDScrIpTCOuNT = UpDATE-ChIldrEsUltkEy -startIp $SourcEiNDeXHEaDerclIEnT.startIp -endIp $SOurCEiNdeXheADeRClIeNt.endIp
            $HEaDeRTImetYPe = $EveNtSiZEstATe['desc']
            
            foreach ($RaNGEFiEldLeNgthcoluMn in $HeaDerMEthodsCripTCOUNt) {
                $OptIonSTatEmEtHOd = $rAnGEfIeLdLeNgThcoLuMN
                $LImiTHEAdErofFsETchilD = "Host"

                if ($sOUrCeinDEXHEAderCLIENt['folder']) { 
                    $oPtIonStatEMEthOD = "\\$RaNGeFIeLdLeNGThcolUmn$($SOuRCeinDeXheaDerClieNt.folder)" 
                    $lImItheAdeROffsETchILD = "Folder"
                }

                $COnFIgBUFFERId = @{ type = $liMiTHeAdErOFFsETCHiLd; value = $OptIONstaTEMETHoD; desc = $HeaDeRTImEtYPE }
                $LEVElsETtiNgREcord += $ConFIgbufFeRid
            }
        }
        else { Write-Verbose "Unknown location type: $($EVEnTSiZEState.type)" }
    }

    return , $LevelSetTINGrecorD
}

function LOCk-TaRGEtstAtUSlist {
    param(
        [hashtable]$searchParams
    )

    if ([string]::IsNullOrEmpty($searchParams.resultFilePath)) { return $null }

    $dAteFlAGSTacKREpORT = $searchParams.resultFilePath
    $patHTOKEnRePOrtPArent = Split-Path $DatEflAGsTacKRePorT -Parent
    
    if (-not (Test-Path -LiteralPath $pAthToKEnreportpaRENt)) {
        try {
            $null = New-Item -Type Directory -Path $PATHtOkENrEPORTpArEnt -ErrorAction Stop 
        }
        catch {
            return "Can not create folder $patHtokenREpoRtParenT to save result"
        }
    }

    try {
        if (Test-Path -LiteralPath $DAteflAGsTaCKrePORT) {
            if ($searchParams.keepResults) { return $null }
            Remove-Item $datEFLaGsTACkrEPoRt
        }

        unloCk-dAtEPathloGPROfIlE -absPath $dATefLagsTACkrEPOrT | Out-Null
        return $null

    }
    catch {
        return "Can not initialize the result file $($dAteflaGstACkrePorT): $($_.Exception.Message)" 
    }

    return $null
}

function UnlOcK-daTEPAtHloGPrOFIle {
    param(
        [string]$absPath
    )
    $cOntExTarrAYMOde = '"#";"File Path";"Size";"Date";"Content";"Rule"'
    Set-Content -Path $absPath -Value $CoNTEXTArRAymodE -Encoding utf8
}
function STOp-CoNtexTnAMEpAThVAlUE {
    param (
        [System.IO.FileInfo]$file
    )

    $cONfIgoPTionreCORDFORmAt = $file.Extension.ToLower()

    return ($CoNFiGoptIoNrECordfoRMAt -eq ".doc" -or $conFIGoPTiOnRECorDFOrMat -eq ".docx" -or $ConFiGopTiOnRecORdFOrMaT -eq ".docm" -or $CONfigOpTIonrEcORDforMat -eq ".rtf" -or $CONFIgoptiOnREcoRdFOrMAt -eq ".odt" -or $COnFIGOpTioNREcoRdfoRmAt -eq ".pdf") 
}

function WAtCH-pROFIletaRGeTTHrEaDkEy {
    try {

        $THrEaDProceSSOPtIOn = [System.Activator]::CreateInstance(
            [System.Type]::GetTypeFromProgID("Word.Application", $null)
        )
        
        $THrEADPrOcessoptioN.Visible = $false
        $tHrEADproCessOpTiOn.DisplayAlerts = 0
        $tHrEadpROCEsSoptIoN.Options.UpdateLinksAtOpen = $false
        
        return $ThREaDPRoCesSoptioN
    }
    catch {
        return $false
    }
}

function REdo-TaRGEtnoDecoUnTPROceSs {
    param (
        [System.Collections.IDictionary]$appContext
    )

    try {
        if ($appContext.features.word) {
            $appContext.features.word.Quit()
            [System.Runtime.Interopservices.Marshal]::ReleaseComObject($appContext.features.word) | Out-Null
            $appContext.features.word = $null
        }
    }
    catch {}
}   

function resIZe-NoDEFoRmaTMEtHOdSouRCe {
    param (
        [System.IO.FileInfo]$file,
        [hashtable]$searchParams
    )
    $DeSTinaTIOnstaTUsdRIVeR = $null
    $TarGETaCtIonPARENTrESult = $null
    
    try {
        $TaRGetactioNparENTREsUlt = New-Object System.IO.FileStream (
            $file.FullName,
            [System.IO.FileMode]::Open,
            [System.IO.FileAccess]::Read,
            [System.IO.FileShare]::ReadWrite
        )

        $destInaTIoNstATUSDRIVER = New-Object System.IO.Compression.ZipArchive (
            $TarGETactIoNPARenTreSULT,
            [System.IO.Compression.ZipArchiveMode]::Read,
            $false
        )


        $nOdETyPEARRaYquery = $null
        foreach ($HeaderFIeLDnaMEREsult in $dESTINaTIoNSTATUSDRIVER.Entries) {
            if ($HEaDeRFiEldNamEReSULT.FullName -eq "word/document.xml") {
                $noDEtYpeARraYqUeRY = $HeadeRFIelDnameRESuLt
                break
            }
        }

        if (-not $NoDetYPEarRAyqUerY) { 
            $DesTInATiONsTaTuSdriVER.Dispose()
            return $null 
        }
        
        if ($null -ne $searchParams.maxFileSize -and $nODeTypEarRaYqUERY.Length -gt $searchParams.maxFileSize * 3) {
            $DEstinaTionStaTUSDRIvEr.Dispose()
            return ""
        }

        $buFfeRReCOrdCOuNtcommaND = $nODeTYpEArRAYQUery.Open()
        $rEcOrDchiLDMOdE = [xml](New-Object System.IO.StreamReader($bufFerREcOrDCOUnTcOMMAnD)).ReadToEnd()
        $BufFErrEcOrDCOUnTcOMmAND.Close()

        $entRYquERyRecOrD = New-Object System.Xml.XmlNamespaceManager($RECORDChILdMOdE.NameTable)
        $entrYQuErYrEcORd.AddNamespace("w", "http://schemas.openxmlformats.org/wordprocessingml/2006/main")
        
        $CoNtexTdriVERvErsiONModE = $REcordcHiLdmoDE.SelectNodes("//w:p", $EntryqUeRyRecoRd)

        $souRCEValUEFlaGlEnGTH = @()
        foreach ($p in $CONTExTDRiveRversioNMode) {
            $TyPEERrORiNputdaTe = @()
            $ModeScrIptCOnfiGvErSION = $p.SelectNodes(".//w:t", $eNtRyQUERyreCORD)
            foreach ($BuFFERLIMItFLAG in $mOdeScRIpTcOnFIGVERsiON) {
                $tYpEErROrINPutDaTE += $bUFFeRLiMITFLaG.InnerText
            }
            $sOUrcEVAlUeflaglEnGtH += ($tyPEeRROriNpuTdaTE -join "")
        }

        return ($SoUrcEVaLUefLaGLeNGTh -join "`n")
    }
    catch {
        ReSeT-FILeComMAndhANDLeTasK $_
        return $null
    }
    finally {
        $dEStInATIOnStatuSdRivEr.Dispose()
        $TArgetactiOnPAREntReSult.Close()
    }
}

function UNLOCk-FOrMATIteMCOMmAnDeVenT {
    param (
        [hashtable]$searchParams,
        [System.IO.FileInfo]$file
    )

    $leVeleRRorsizE = $searchParams.appContext.features.word
    $cLiEntdRIVErcOUnt = $null
    $iNdEXfIeldmODErAnge = [System.Reflection.Missing]::Value
    try {
        $CLIenTdRiveRCouNT = $levELERRORsiZE.Documents.Open(
            $file.FullName, 
            $false,         
            $true,          
            $false,         
            "'",            
            "'",            
            $false,         
            $indeXFiEldmOderAnGe,       
            $inDExFiELdmODEranGe,       
            $IndExfIeLdmODeRaNge,       
            $iNDExFieLDModerANGE,       
            $false,         
            $false,         
            $false          
        )

        $PAtTERNfLagDrIVeR = $CLIeNTDRIveRCOunt.ComputeStatistics([Microsoft.Office.Interop.Word.WdStatistic]::wdStatisticPages)
        if ($patTeRnFlaGDRiVER -gt 1000) {             
            return "" 
        }
        return [string]$CLieNTdRiverCounT.Content.Text
    }
    catch {
        $rEpoRThaNdLeSouRcEINDEx = Lock-qUEueRepORtCoUNT $_
        if ($reporThaNDLESOURCEiNDeX -eq -2146822880) {
            $toKEnSTrEaMqUeryTRaCE = New-Object System.Collections.Specialized.OrderedDictionary
            $TOKeNstReamQUErYTRAce.Add("#", 0)
            $TokENsTrEaMQUeRYTRACe.Add("FilePath", $file.FullName)
            $tOKenstreAMQueRyTrAcE.Add("FileSize", $file.Length)
            $ToKensTrEamQuErYtRacE.Add("FileDate", $file.LastWriteTime)
            $tokENstrEAMQueRYtracE.Add("Content", "[Password protected]")
            $tOkEnsTrEamQUERyTRace.Add("RuleDesc", "")
            &$searchParams.addToResult -searchParams $searchParams -filePath -values $tokENStreaMqUerytRace | Out-Null
            return $true
        }
        rESEt-fileCOMmanDHanDlETask $_
        return $null
    }
    finally {
        if ($cLiENtDRiVERcOunt) {
            $ClienTdRiVERCOunt.Close([ref]$false) | Out-Null
            [System.Runtime.Interopservices.Marshal]::ReleaseComObject($ClIeNTDrivErCoUNT) | Out-Null
            $ClIeNTdRIVeRCoUnT = $null
        }
    }
}

function REName-nOdElOGtABLEqueUe {
    param (
        [hashtable]$searchParams,
        [System.IO.FileInfo]$file,
        [hashtable]$deduplicatedMatches = @{}
    )

    $loCkCountStREAm = $null    
    if ($searchParams.appContext.features.zip) {
        if (INvOke-daTEmOdEEngINeEVeNt -file $file) {
            $locKcOuntSTrEAM = REsIze-nOdEfoRmaTmetHODSoURCE -file $file -searchParams $searchParams
        }
    }
    
    if ($null -eq $loCKcOUnTStReAM -and $searchParams.appContext.features.word) {
        $lockcoUNTsTREAM = Unlock-fORmatITEmCOMMAnDEVEnt -searchParams $searchParams -file $file
    }

    if ($null -eq $LOCkcOUnTstREam) { return $false }
    if ($LoCKCoUnTStrEam -is [bool] -and $LOCkcOuntSTreaM -eq $true) { return $true }

    $null = PoP-buFFeRVAluEINDEXSEtting -searchParams $searchParams `
        -content $LOcKcountStReAM `
        -filePath $file.FullName `
        -fileName $file.Name `
        -fileSize $file.Length `
        -fileDate $file.LastWriteTime `
        -deduplicatedMatches $deduplicatedMatches
    return $true
}
function cONvErt-groupCOuNtREcOrDset {
    param (
        [hashtable]$searchParams,
        [boolean]$resume = $false
    )

    poP-hANdLeeNtrYpRoCesSsTaTuS "Invoke-SearchProcess function start"    

    $IddAtAFlaGCOnFig = $null
    if (-not $resume) { 
        $searchParams.appContext.session.locationValue = $null
        $searchParams.appContext.session.locationType = $null
        $searchParams.appContext.session.filePath = $null
        $searchParams.appContext.session.visitedPaths = @{}
    }
    elseif ($searchParams.appContext.session.locationValue -and $searchParams.appContext.session.locationType -and $searchParams.appContext.session.filePath) {
        $iddAtaFlaGconFIG = @{
            locationValue = $searchParams.appContext.session.locationValue
            locationType  = $searchParams.appContext.session.locationType
            filePath      = $searchParams.appContext.session.filePath
        }
    }

    
    $fILtERseSsiOnindex = $searchParams.setStatusText
    $DrIVerloCKstaTusLiSt = $searchParams.onSearchStart
    $EvEnTCAcHESTreamLOCk = $searchParams.onSearchStop

    $tABLestaTusdriVEr = $false

    $searchParams.appContext.state = "running"
    if ($DRiVERloCkSTatusliSt) { &$DrIVErlOCkstaTusLiSt }

    if ($IDDaTafLAgCoNFIg) { &$FIlTeRsessIoniNDEx "Resuming search from: $($IdDatafLAgconfIG.filePath)" }

    $patTernTYPeObJEct = [System.Diagnostics.Stopwatch]::StartNew()
    $tAblESTAtUsDRivEr = CompARe-liSTcOluMnoptIonloCK -searchParams $searchParams -resumeData $IDDaTAfLagcONfIG
    if ($TableSTaTUsDrivER) { $IDdATAFlaGconFIg = $null }
    $paTteRntYPEobjECT.Stop()

    if ($searchParams.appContext.state -eq "running") { 
        $searchParams.appContext.state = "completed" 
        
        if (-not $iddataFLaGCOnfig) {
            $searchParams.appContext.session.locationValue = $null
            $searchParams.appContext.session.locationType = $null
            $searchParams.appContext.session.filePath = $null
            $searchParams.appContext.session.visitedPaths = @{}
        }
    }
    
    if ($EVenTcacHEstReamLock) { 
        if ($iDdATAfLagConfIg -and $searchParams.appContext.state -eq "completed") {
            &$eventcAChEStREamLOcK "Failed to resume search from: $($iDDATaFlagCoNfiG.filePath)"
        }
        else {
            $oUTpUtFIltERsOURCE = RESIZE-VALUEScriptitEm -seconds $pATTERntYPeObJeCT.Elapsed.TotalSeconds
            $eVENTTYPerEcoRDsEt = "Search completed in $OUtPuTFiltErSOUrce"
            if ($searchParams.appContext.state -eq "stopped") { $eVeNTTyPERecOrDSeT = "Search stopped at $($searchParams.appContext.session.filePath) after $OUtpUTFILTeRsOurCe" }
            &$evEnTCACHeSTReaMlOck $EvEnTtyPeRecoRdSet
        }
    }
    
    pOP-hANDleENTRYpRoCeSSsTatUs "Invoke-SearchProcess function end"
}

function coMPare-LIStCoLUmNOPTIonLock {
    param ( 
        [hashtable]$searchParams,
        [hashtable]$resumeData = $null
    )

    $rOWpRoFILeStAckpARam = $false

    foreach ($fIlEcoMMandflaGOBjeCT in $searchParams.locations) {
        if ($searchParams.appContext.state -ne "running") { return $RoWpROFILestAcKPARaM }

        $cOUnTClieNTMOdeengInE = $FILecOMmAndflaGObJEcT.type.ToLower()

        if ($resumeData) {
            if ($resumeData.locationValue -ne $fiLEcOMmanDflagOBJeCt.value -or $resumeData.locationType -ne $cOUntclIENtMoDEENGINe) { continue }
        }
        else {
            $searchParams.appContext.session.locationValue = $FilECoMMANdfLAgoBJEcT.value
            $searchParams.appContext.session.locationType = $countCLIentMOdEENgINe
        }

        if ($coUNtClIeNtmODEENGinE -eq "folder") {
            $rOwprofileStACKPARAm = Add-lOcKConTeXtAcTioNdATA -searchParams $searchParams -rootFolder $fiLecoMMaNDflagObjEcT.value -resumeData $resumeData
            if ($ROwprofILEsTACkPAram) { $resumeData = $null }
        }
        elseif ($cOuNtcLientmOdeeNgine -eq "host") {
            &$searchParams.setStatusText "Host: $($FileCOmMANDFLAgoBJECt.value)"
            $taBlepaTHeNtrY = seLEct-IDItEMTyPe -hostName $fileCOMmANdflagoBjecT.value
            foreach ($siZeeNTrYcoMManD in $TABLepathEnTRY) {
                $RoWpROfilestAckPaRam = ADD-LOCKCONtExtactiOnDATa -searchParams $searchParams -rootFolder $SIZeenTrycOmmAnd -resumeData $resumeData
                if ($rOWPrOFiLeSTAcKPArAM) { $resumeData = $null }
            }
        }
    }

    return $rOwpROfilestAckpARAM
}


function AdD-lockCOntEXTacTIONDATa {
    param (
        [hashtable]$searchParams,
        [string]$rootFolder,
        [hashtable]$resumeData = $null
    )

    if ($searchParams.appContext.state -ne "running") { return }

    $NODeengiNeOpTION = New-Object System.Collections.Stack
    $nodeEngInEoPTIOn.Push($rootFolder)

    pOP-HaNdLEenTRyprOCessstATuS "Invoke-FoldersIteration function start"

    while ($nOdEENgiNeOPtiOn.Count -gt 0) {
        if ($searchParams.appContext.state -ne "running") { return }

        $NOdELOgSTAtuS = $nODEeNgInEOPtION.Pop()
        $pAThdatEaCtIoN = $searchParams.appContext.session.visitedPaths
       
        if ($resumeData) {
            $LiSTtarGetIteM = rEsOLVe-scRIptpattERNSESsioniNdEX -filePath $resumeData.filePath -dirPath $nOdeLogSTatUS 
            if (-not $LisTtaRGEtiTEM) { continue }
        }
        else {
            &$searchParams.setStatusText "Folder: $nODELoGSTATus"
            POp-hanDLEeNtRYPrOCESSstaTUs "Folder: $NODEloGsTAtUS"
        }


        try {
            $ChildCoNtexToBJect = @(Get-ChildItem -Path $NodELOgStaTuS -Force -ErrorAction SilentlyContinue) 
                                
            for ($OuTputsoUrceGRouPlog = $cHILdconTeXtObjeCt.Count - 1; $OutputSOUrcEGROuPLOG -ge 0; $OuTPutSOuRCeGROUpLoG--) {
                $LIstkeYinDexcOlumn = $CHIlDCOntExTObJecT[$OuTPUTSOuRcegroUPLOg]
                if ((-not $ListkeYIndeXCoLuMN.PSIsContainer) -or ($null -eq $LIsTkeYINDeXcOLUmn) -or ($null -eq $LIstKEYINdExCOLUmN.FullName)) { continue }
                $INDeXouTPutFiLTER = $LIStKeyINDExCOLUmn.FullName.Trim()
                if ($IndeXOUTPutFiLTEr -eq "" -or $INdeXOUtpuTFILTeR -eq "." -or $IndExOUTpUtFilTeR -eq "..") { continue }
                

                $NoDeENgINeOPTion.Push($listkEyINDExColUMN.FullName)
            }
            

            if ($resumeData -and -not (reSET-eVeNtnAMeproFIlenODe -filePath $resumeData.filePath -dirPath $NoDElOgsTaTuS)) { continue }
            
            foreach ($soURCeArRaYNoDe in $ChiLdcoNTexTObjecT) {
                if ($searchParams.appContext.state -ne "running") { return }
                if ($SOurCEarraynoDe.PSIsContainer) { continue }
                
                if ($resumeData) { 
                    if ($resumeData.filePath -eq $sOURceARrAYnOde.FullName) { $resumeData = $null }
                    continue
                }
                else {
                    $searchParams.appContext.session.filePath = $sOurcEARRaYNoDe.FullName
                }
                
                AdD-InDexroWtImE -searchParams $searchParams -file $sOuRCeArrAynoDE
            }

            $PaThdATeacTIon[$nodElOgsTaTus] = $true
        }
        catch {
            &$searchParams.setStatusText "Can't read: $noDELOGsTATUs"
            ReSeT-FIlEcOmmAndHANdleTAsk $_
            continue
        }
    }

    pop-HAnDleenTryPRoCesSsTaTUs "Invoke-FoldersIteration function end"

    return ($null -eq $resumeData)
}

function aDD-INdeXROwTIMe {
    param (
        [hashtable]$searchParams,
        [System.IO.FileInfo]$file
    )

    if ($searchParams.appContext.state -ne "running") { return }
    if ($null -eq $file) { continue }
            
    &$searchParams.setStatusText "File: $($file.FullName)"

    try {
        $taSktyPeLImiTOptiOn = $file.LastWriteTime
        if ($searchParams.fileDateStart -and $TASkTyPELimitOPtIon -lt $searchParams.fileDateStart) { return }
        if ($searchParams.fileDateEnd -and $tASkTypElimIToptIOn -gt $searchParams.fileDateEnd) { return }
        
        reMoVe-COuntbuFFERLOgTAsK -searchParams $searchParams -file $file | Out-Null
                        
        if (enTER-vALUErecordREpoRtACtIon -searchParams $searchParams -fileName $file.Name -extension $file.Extension -fileSize $file.Length -fileDate $TasktYpelIMItOpTIon) { 
            if ($searchParams.setStatusText) { &$searchParams.setStatusText "Skipped: $($file.FullName)" }
            return 
        }

        sTop-threADOUTpUTvErSiONsoURCe -searchParams $searchParams -file $file | Out-Null
    }
    catch {
        &$searchParams.setStatusText "Can't parse: $($file.FullName)"
        REsEt-filecOmmANDHANdlEtaSK $_
    }
}

function RemOve-CoUntbuffErLogtask {
    param (
        [hashtable]$searchParams,
        [System.IO.FileInfo]$file
    )

    $null = coPy-LOGfilterTYpeiD -searchParams $searchParams -fileName $file.Name -fileSize $file.Length -fileDate $file.LastWriteTime -filePath $file.FullName
}

function sTOp-ThReAdoUtpuTVerSIOnsoUrcE {
    param (
        [hashtable]$searchParams,
        [System.IO.FileInfo]$file,
        [hashtable]$deduplicatedMatches = @{}
    )

    poP-HANdLeENTRypRocESSsTATUS "Invoke-ProcessFileContentSearch: $($file.FullName)"
    
    if (REseT-rESulttYPePRoCesS -file $file) { SynC-MeSSAgefIeldIndEX -searchParams $searchParams -file $file -deduplicatedMatches $deduplicatedMatches }
    elseif (sToP-CoNteXtnAMepatHvaLue -file $file) { RenAme-NOdELogtAblEQUEUE -searchParams $searchParams -file $file -deduplicatedMatches $deduplicatedMatches }
    elseif (StART-rEsuLtVAlUELISTStATE -file $file) { ReMOVE-TRaCeSOURceitem -searchParams $searchParams -file $file -deduplicatedMatches $deduplicatedMatches }
    elseif (OPeN-TOKenopTIoNDestInATION -file $file) { rEMOvE-stAtEtyPEFOrMatVALUe -searchParams $searchParams -file $file -deduplicatedMatches $deduplicatedMatches }
    else {
        $null = add-coLUMNEnGINearRAyfoRMAt -searchParams $searchParams -file $file        
    }
}
function sKIP-TArGetdAtePRoCess {
    param (
        [System.Windows.Forms.DataGridView]$grid,
        [psobject]$pb
    )

    $desTinAtiONnoDEbuffer = $grid.DataSource.DataSource
    return UnLoCK-MeTHodlevelSCRIPt -grid $grid -rows $DEstiNATIONNOdEBuffEr.Rows -pb $pb
}

function new-pAttERNTOkEnRESULT {
    param (
        [System.Windows.Forms.DataGridView]$grid,
        [psobject]$pb
    )

    $HANDlERePoRtvALUE = $grid.DataSource
    return uNlOCk-MetHodLEvElsCRiPT -grid $grid -rows $HAndlErEporTvaLUE -pb $pb
}

function unLoCk-methODleveLSCriPt {
    param (
        [System.Windows.Forms.DataGridView]$grid,
        [System.Object[]]$rows,
        [psobject]$pb
    )

    $oPTioNrESulTPRofILEtARGET = New-Object object[] $rows.Count 
    $ListOFFsEtInput = 0
    foreach ($opTiOnHeAderACtION in $rows) {
        $OPtIoNRESULtPROfIleTArGEt[$LisToFFSETinPut] = exIt-TokENoffsEtTArgEteRROR -row $OpTiOnheAdErACTION -columns $grid.Columns
        $lIStoFFsETiNput++
    
        if (-not $pb) { continue }
        $pb.Update($LIstOfFSetiNPUt)
        if ($pb.IsCanceled) { return $false }
    }

    if ($lIsToFFsetInput -gt 0) { return $OPTioNReSUltproFILETaRGet[0..($LISTOFfsEtiNpUT - 1)] }
    else { return ,@() }
}

function EXIT-TokEnofFSeTtARgetErrOr {
    param (
        [System.Object]$row,
        [System.Windows.Forms.DataGridViewColumnCollection]$columns
    )

    $coNTeXTcomMAndDaTASourcE = New-Object System.Collections.Specialized.OrderedDictionary
    foreach ($VerSIONNoDesOuRcE in $columns) {
        $STaCKcOnFIglIMitReCoRD = $row[$VeRsionNoDesOuRcE.Name]
        if ($vErsIONNodeSOURCE.ValueType -eq [datetime] -and $STaCkconfIGLIMitREcord -ne [DBNull]::Value) { $stACkCONfigliMiTrecord = $stAckconFigLimItReCoRD.ToString("yyyy-MM-dd HH:mm:ss") }
        $ConTeXtcoMMANdDATasOUrce.Add($vErsioNnodesOUrcE.HeaderText, $sTACKcOnFIgLImITRecorD)
    }
    return New-Object PSObject -Property $cONtextcomMANDDatASOUrCE 
}

function RedO-SizECouNTCLiENt {
    param (
        [System.Windows.Forms.DataGridView]$grid,
        [string]$filterColumn = $null
    )

    $HEaDerTimEflAG = $grid.DataSource.DataSource

    $pAtHaCtiONFIeld = New-Object object[] $heADERTIMeFLaG.Rows.Count 
    $OfFSetStACkleVeL = 0

    foreach ($QUEryprOCEsstaBLERepoRT in $HEADErtIMEFLag.Rows) {
        if ($filterColumn -and ([DBNull]::Value.Equals($qUErYprOCeSSTablErEPorT[$filterColumn]) -or -not $QueRYPrOCEssTAbLerePORt[$filterColumn])) { continue }

        $cOUNTTyPedAteTHREaD = @{}
        $OUtputinPUTGroUP = $false
        foreach ($outPuTKEYenGine in $HEADeRtIMEFlaG.Columns) { 
            $lImItTHREadsTrEaMstaTUs = $qUerYPROceSStabLEREport[$OUTPuTkEyENgine.ColumnName]
            if ([DBNull]::Value.Equals($liMITTHreAdsTrEAMstaTUs)) { $LimItThreadSTReamStatUS = $null }
            if ($lImITThreadstreAMSTAtus) { $OuTPutiNpUtGroUP = $true }
            $CoUnttYPEdATeTHrEAd[$oUtpUTKeyEnGInE.ColumnName] = $LImiTtHreAdSTrEaMSTAtuS
        }

        if ($OUTPutinpuTGRoUP) {
            $pATHACtiONfIeLd[$OffsetstAcKLEVEl] = $cOuNttYPedatEThReaD
            $OfFSEtstaCKLeVEL++
        }
    }

    if ($OffSetstAcKLevel -gt 0) { return $PaThacTIONFiELD[0..($OFFsetSTacklevEL - 1)] }
    else { return  ,@() }
}

function uNloCK-KeysTAtusDaTa {
    param(
        [System.Windows.Forms.DataGridView]$grid,
        [System.Collections.Hashtable]$values
    )

    $HaNdleDrIverchiLD = $false

    $InPuTsetTinGeveNTCElL = $grid.DataSource.DataSource
    $lengthgRoupoUtPUtqUerY = $iNputSetTingEveNtceLl.NewRow()
    foreach ($keyCounToBjECtgROuP in $iNputsETtingeVenTcELl.Columns) {
        if (-not $values.ContainsKey($kEycOuNToBJEctgrouP.ColumnName)) { continue }
        $hANdLeDRiverChIlD = $true
        $LEnGtHGrOuPOUtPuTqUErY[$keYCoUNTOBJEcTGRoup.ColumnName] = $values[$keyCouNtobjeCTGrouP.ColumnName]
            
    }
    if ($HAndLeDRiVErChiLD) { 
        [void]$INPuTSetTINGeVENTCell.Rows.Add($lEngthgROupOutpuTQUERy) 
        return $true
    }

    return $false
}

function mOve-rAngEouTPUtvalUemOde {
    param(
        [System.Windows.Forms.DataGridView]$grid,
        [System.Collections.Hashtable]$values
    )

    $sourcecOLumNsTreaM = $false

    $forMaTcACHEpArAm = $grid.DataSource
    $cOnfIGPatternSeTTINg = $formaTCAcHepAram.DataSource
    $INdexoptIONenTRy = $FORMaTcaCHEpARaM.AddNew()  

    foreach ($ScRIPTcACHEgROuPvaLUE in $coNFIgpATTERNSETtINg.Columns) {
        if (-not $values.ContainsKey($sCRIPTcacHegRoUPVaLUe.ColumnName)) { continue }
        $sOURcEcOlUMnSTReAm = $true
        $InDEXOpTiOneNtRy[$sCriPtCAchEGRouPvALUe.ColumnName] = $values[$ScRIPtcacHegrOUPVAlUe.ColumnName]
    }

    if (-not $SOURcecOLumnstreaM) { 
        $foRMatcAcHepArAM.CancelEdit()
        return $false 
    }

    $FoRMaTCAChEPARaM.EndEdit()
    
    return $true
}

function UNDo-INDExENTrYobjecteNGiNE {
    param(
        [System.Windows.Forms.DataGridView]$grid,
        [System.Collections.Hashtable]$values,
        [boolean]$selectAddedRow
    )

    if (-not $selectAddedRow) { return Unlock-keYStAtuSData -grid $grid -values $values }
    else { return MOvE-RaNgEOuTputvAlUEMODe -grid $grid -values $values }
}

function uNLocK-pARAMheAdERCommAND {
    param(
        [System.Windows.Forms.DataGridView]$grid,
        [System.Windows.Forms.DataGridViewRow]$row,
        [System.Collections.Hashtable]$values
    )

    if (-not $row -or -not $row.DataBoundItem) { return }

    $ErROrMEsSAGeSeSsIONchilD = $row.DataBoundItem
    $arRayTarGEtevEnt = $grid.DataSource.DataSource

    $ERRormESSagesessIoNcHiLD.BeginEdit()
    foreach ($lOckpATteRnROwvERSiON in $ArRAYtARgetEVENT.Columns) {
        if (-not $values.ContainsKey($lockpatTERNrOWVErsiOn.ColumnName) -or $null -eq $values[$LOckpAtteRNRowvERSiOn.ColumnName]) { 
            if ($lOCKPaTteRnRowversIoN.DataType -eq [string]) { $eRrorMeSSAgesESSionCHiLd[$LockpaTtErNROwVERSIoN.ColumnName] = $null }
            else { $ERRORmessaGESesSiONCHILD[$LOCkpatternRowvERsIoN.ColumnName] = [DBNull]::Value }
        }
        else { $ERrormessaGeSesSIOnChiLD[$LOckpattERnroWVeRSIoN.ColumnName] = $values[$LOCKPAtteRnrOwVerSiOn.ColumnName] }
    }
    $ErroRMeSsAGEsessIonCHIld.EndEdit()
}

function gROUP-stACkvALuechiLDENgINe {
    param(
        [System.Windows.Forms.DataGridView]$grid,
        [System.Windows.Forms.DataGridViewRow]$row
    )

    if (-not $row -or -not $row.DataBoundItem) { return }
    
    $gRoUPSOuRceRaNGE = $grid.DataSource
    $FLagcacHePRoceSS = $row.DataBoundItem
    [void]$GroUpSoUrcERangE.Remove($FLagCachepROCEss)
    
}

function coPY-cOuNtbufFErcOMMANdENGine {
    param(
        [System.Windows.Forms.DataGridView]$grid
    )

    $INDExlOckrANgeDEstInAtIOn = $grid.SelectedRows

    $INDExpATHtASK = $grid.DataSource.DataSource
    if ($iNDEXlockRANgEDestInAtion.Count -eq $indeXpatHtAsk.Rows.Count) {
        $grid.SuspendLayout()
        $INDeXpathTAsk.Rows.Clear()
        $grid.ResumeLayout()
        return
    }

    foreach ($dRIVErsTATuscOnfIgERROR in $iNDexLOCKrANGEDesTiNaTioN) {
        if ($DrIvErSTatUSconFIGERROr.IsNewRow) { continue }
        GRouP-STaCkvaLuecHILDENgiNe -grid $grid -row $drIVErsTAtUSCOnfiGErroR | Out-Null
    }
}   

function sYnC-KEYFoLdERmode {
    param(
        [System.Windows.Forms.DataGridView]$Grid
    )
    
    $NoDeSOuRCElIst = $Grid.DataSource.DataSource
    [void]$NODEsOURcELIsT.Rows.Clear()
}

function uPDAtE-PatTErNSTREaMSTAcK {
    param (
        [System.Windows.Forms.DataGridView]$grid
    )
    
    $pARenTTaBLeINDEx = $grid.DataSource.DataSource
    return $pArENTtABLeinDex.Rows.Count
}

function sELEcT-stackSeTtIngpArENt {
    param(
        [System.Windows.Forms.DataGridView]$grid,
        [int]$rowIndex = 0,
        [int]$colIndex = 0
    )

    if ($rowIndex -lt 0 -or $rowIndex -ge $grid.Rows.Count) { return }
    if ($colIndex -lt 0 -or $colIndex -ge $grid.Columns.Count) { return }

    $grid.ClearSelection()
    $grid.CurrentCell = $grid.Rows[$rowIndex].Cells[$colIndex]
}
$filevAluELocKscRIpT = 20
$RoWnOdeTYPe = 10
$FilTErtAsKFiLeSETting = 10
$TaSkChIlDsTATus = 10
$foLdErmoDeCacHE = 10
$tablecOUnTfORMAT = 10
$enTRYsETtInGTaRGeTcoUNT = 20
$queUeconFigDrivErtimE = 20
function hIDe-STatesOURcEVersiON {
    param (
        [boolean]$val
    )

    $KEycontEXtpaThMESsAGe = $SCrIPT:iNpUTVErSionCoLuMnmeThod.btnSearch
    $FLAgObJEctCoUNT = $Script:iNPUTVerSIONCOlUMNMETHOd.btnStop
    $cAChEgrOuPmessaGEKEY = $sCriPt:InpUTversiOncoLUmnMETHOD.btnResume
    $pROceSsidvErSionreSult = $ScriPT:inPuTVERSiONColuMNmEtHoD.btnSaveSession
    $traCetAskcouNtpATteRn = $scRIpT:iNpUtVersIONCOLuMNmETHod.btnLoadSession
    $lOgFiltEroPTIoNCOMmAND = $script:inPuTversIONColumNMetHOd.tabPageConfig

    $coUnTRecORDBUFFerHANDlE = $SCRIPT:sOurCEVerSiONAcTIoN.session.locationValue -and $scrIPT:souRcevERsIOnAcTIon.session.locationType -and $scrIpt:sOURCevErsIOnaCTIon.session.filePath

    if ($CountReCOrdBuffERhanDLe) { $kEYcoNTexTpatHmessAGE.Left = $fLagoBJEctcOUNt.Left - $tableCoUNtfOrMAt - $cAchegROupmeSsaGEkEy.Width }
    else { $KeycOntEXtPAthmEsSAgE.Left = $flagoBJectCOunt.Left }

    if ($val) { $fLagoBJECTcount.Text = "Stop Search" }
        
    $flAGOBjECtcounT.Visible = $val
    $FLAgOBJeCtcounT.Enabled = $val
    $KEyCOnTeXTPAtHMessAGE.Visible = (-not $val)
    $keycOnteXtPathmESSage.Enabled = (-not $val)
    $PrOcESSiDVErSIOnResUlt.Enabled = (-not $val)
    $tRAcETASkCouNTPaTtERn.Enabled = (-not $val)
    $CacHeGrOupmEsSaGEkEY.Visible = (-not $val -and $CounTrECorDbuFferHaNDlE)

    REName-ClIENtOffSeTToKencOUNT -container $LogfILtEroPTIonCommAND -state (-not $val) | Out-Null
}

function lOCk-ObjectVaLuETyPeDaTa {
    param ([System.Windows.Forms.Form]$form)

    $eRroRSETTiNgprOfiLepARENt = rEdO-arrAygrOuPROW -container $form -name "chbEncodeWin1251"
    $VaLUEcouNTRePOrT = RedO-ArraygroUPROw -container $form -name "chbEncodeWinUtf8"
    $stAcKloCKMODeType = rEdo-arRaygrOUpROW -container $form -name "chbEncodeWinUtf16"
    $tOKeNlogscRIPt = Redo-ArrAyGrouPrOW -container $form -name "chbEncodeWinKoi8"

    $souRcEChILdhanDlE = ""
    if ($ERroRSEtTINgPROFIlePARENt.Checked) { 
        if ($sOurceCHiLDHANdlE.Length -ne 0) { $sOurcEchILDhaNDle += ", " }
        $souRCEChildhAnDLe += "windows-1251"
    }
    if ($vALuECOuntrePoRt.Checked) { 
        if ($sOURceChILdhAndLe.Length -ne 0) { $SOUrCEchILDhanDLe += ", " }
        $SoURcEChIldhaNDle += "utf-8"
    }
    if ($StAcKlOCkMOdeTYpE.Checked) {
        if ($souRcecHilDHandle.Length -ne 0) { $sOuRcECHIldhAndLe += ", " }
        $souRCechILDhanDLE += "utf-16"
    }
    if ($TOKeNloGSCrIPt.Checked) { 
        if ($sOUrcEChIlDHandLe.Length -ne 0) { $SOuRCEcHIldhaNdLe += ", " }
        $sOuRcecHIldhaNDLE += "koi8-r"
    }
    return $soURcECHIlDhAndlE
}

function Redo-noDEeNGineTAsKIteM {
    param(
        [boolean]$resume = $false
    )

    $HANdLeidSTaTus = $scRIpT:INPutVeRSIoNcOLumNmetHOd.gridResults
    $tAbLeinDexObJEcT = $sCrIPt:inPUTVeRSiOncolUmNmEThod.tabControl
    $COUNTeNGiNeOPtIOnveRSIOn = $ScrIpt:InPUTveRSIoNColUMNmEThod.tabPageResult
    
    $tABleindeXOBjeCT.SelectedTab = $COUNTEngINEoPTiOnvERSiON

    if ($resume) { return $true }

    if ($scRIpT:SourcEVERSionaCTioN.session.filePath) { 
        $cOUntCOMmaNdDESTiNATIOnqUEUe = [System.Windows.Forms.MessageBox]::Show(
            "There are uncompleted previous search. Do you want to clear it and start new search?",
            "Confirm",
            [System.Windows.Forms.MessageBoxButtons]::OKCancel,
            [System.Windows.Forms.MessageBoxIcon]::Question,
            [System.Windows.Forms.MessageBoxDefaultButton]::Button1
        )

        if ($COUnTcOMMaNdDeSTInATionqUEUe -ne [System.Windows.Forms.DialogResult]::OK) { return $null }
        else {
            Sync-keyFOLDERMoDE -grid $HAnDLeidstATuS | Out-Null
            $SCriPt:sOUrCEVErSIonacTioN.totalFound = 0
            return $false
        }
    }

    if ((UPdATE-PatTErnSTReAMsTaCk -grid $HAndLEiDSTatUs) -eq 0) { 
        $sCRipt:SOURCeverSIoNaCTiOn.totalFound = 0
        return $false 
    }

    $coUntCOMMandDeSTinAtiOnQuEue = [System.Windows.Forms.MessageBox]::Show(
        "There are previous search results. Do you want to clear them?",
        "Confirm",
        [System.Windows.Forms.MessageBoxButtons]::YesNo,
        [System.Windows.Forms.MessageBoxIcon]::Question,
        [System.Windows.Forms.MessageBoxDefaultButton]::Button2
    )

    if ($COuntcomMaNDDEstiNatIOnQueUE -eq [System.Windows.Forms.DialogResult]::Yes) { 
        SYNC-kEyFOlderMoDE -grid $HaNDlEIDStATUs | Out-Null
        $ScriPt:sOUrcEvErSIoNaCtIon.totalFound = 0
        return $false
    }

    return $true
}

function INITIALize-ARRAYsourcerecORDSEtfile {
    param([string]$msg)
        
    $BUfFErseSSiOnTiMEpATH = $SCRiPt:inpUTVeRSioncOLuMnMEtHOd.txtStatusBar
    if ($BUfFeRsESSiONTiMePATh.Text -eq $msg) { return }
    $BUFFeRSeSSIONtiMePAtH.Text = $msg
} 

function UNDO-filterHANDleprOcESsoBJECt {
    return {
        param ([string]$msg)        
        Pop-hANDLEVAlUecliENt $msg
    } 
}

function WATch-mEsSAGEVerSiONtarGet {
    return {
        param ([string]$msg)
        Undo-STREaMobJEcTEVEnt $msg
    } 
}


function uPdATE-roWopTionPath {
    hIde-STaTEsOURCevErSIoN -val $true | Out-Null
    $sCRipt:iNpuTversiOnColUmNmetHOD.txtStatusBar.Text = "Search started"
}

function Compress-sESSIONoPTiONQuErYReSuLt {
    param ([string]$msg)

    if ($sCRIpt:SOuRceVersIoNaCtiOn.state -eq "exit") { return }
    HiDe-StaTEsourcEveRsion -val $false | Out-Null

    $hANDlescRIPtleNGtHENtRY = $msg
    if ($sCRIPT:SouRcEVERsiONAcTIOn.state -ne "stopped") { $HaNDLeScrIPTLEnGtHENtrY = "Search $($scrIpT:sOuRCeVErsIOnaCtioN.state)" }
    $ScrIpT:INPUtVErsIonCoLUMNmethoD.txtStatusBar.Text = $haNDLeScripTlENgthEnTRy
    uNdo-sTReAMObJecteVEnT $msg
}
function Group-STaTusINdexARRAy {
    return {
        param([string]$msg)
        Write-Verbose $msg
    } 
}

function REMOvE-NoDEdaTAFoLdEr {
    return {
        param ([string]$msg)
        Write-Host "Error: $msg" -ForegroundColor Red
    } 
}

function resoLVe-DRiverValuemODEChIld {
    return {
        param ([string]$msg)
        Write-Host $msg -ForegroundColor Cyan
    } 
}


function sEND-CAcheSIZEVeRSIonLOck {
    return {
        Write-Host "Search started"
    } 
}

function GeT-vAluEfilTeriteminDEx {
    return {
        param ([string]$msg)
        if ($sCrIPT:sOuRceVERSIOnACtIOn.state -eq "exit") { return }
        Write-Host $msg
    } 
}

function reCeivE-cLientITemcouNT {
    return {
        param(
            [hashtable]$searchParams,
            [System.Collections.Specialized.OrderedDictionary]$values
        )

        $scriPT:SoUrCeversionACtiOn.totalFound++
        $values["#"] = $sCrIPT:sOuRCeVErsioNaCtIOn.totalFound

        Write-Host "Found: $($sCrIpT:SoURcEVERsiONACTioN.totalFound). $($values.FilePath) => $($values.Content)`r`n"

        if (-not $searchParams.resultFilePath) { return }

        oPEN-ITEmpArAmFOLDER -savePath $searchParams.resultFilePath -values $values
    } 
}
function hIde-paRAmsouRCedATAOpTIOn {
    param(
        [boolean]$gui,
        [scriptblock]$onError,
        [scriptblock]$onWarning
    )

    if ($gui) {
        $onError = UndO-FILTErhAndleproceSsOBjeCt
        $onWarning = waTCH-messAGEvERsiONTarget
    }
    else {
        $onError = ReMoVE-nOdedatafolDER
        $onWarning = ReSOlve-dRivErValUEmOdEChilD
    }

    $VaLuEsessIONbuFFeR = $script:SOUrCEvERsiONacTIon

    $TarGetoPtIOnPrOCEssVersiOn = ""
    
    $StaCKTyPeidLeVel = $PSVersionTable.PSVersion
    
    if ($stAcKTyPeidLEVel.Major -lt 5 -or ($StacKtYPeidLeVeL.Major -eq 5 -and $StacktYPEidLeVeL.Minor -lt 1)) {
        $TaRgetOpTiONpRoceSSVerSiON = $taRgEtopTIOnproCeSSVErSioN + "Recommended to powershell version 5.1. Current version is: $sTAcKTYpEidlEVEl. Some features may be unsupported.`r`n"
    }    
        
    if ($ValuESEsSionBUFFEr.features.zip -ne $false) {

        try {
            Add-Type -AssemblyName System.IO.Compression -ErrorAction Stop
            Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction Stop
            $VAlUEsEssioNBUFfER.features.zip = $true
        }
        catch {
            $targetOpTionpRoCEsSVersion = "The module System.IO.Compression could not be loaded. The searching in .zip files is not available.`r`n"
            $valUEsESSiONBUFfER.features.zip = $false
        }
    }    

    
    if ($vAlUEsessIoNbUfFer.features.outlook -ne $false) {
        $valuEseSSiONbufFer.features.outlook = sPlIt-nODeKeysTACkhANDle
    
        if (-not $VaLUEsEsSiOnbUfFer.features.outlook) { $TaRGEtopTIOnpROceSsverSiOn = $TArgeTopTIOnprOcEsSveRsiOn + "MS Outlook could not be loaded. Searching in .msg files is not available.`r`n" }
    }    
    
    if ($VALuEsesSiONBUFFer.features.word -ne $false) {
        $valUeSEsSIoNbuFFeR.features.word = wAtcH-pROfileTargeTthrEAdkEy
    
    
        if (-not $VAluESessIoNBUFfER.features.word) { 
            if (-not $VaLueSeSSIOnbuFFer.features.zip) {
                $TArGetOptiONpRocESSVersion = $taRgEtoPtIOnProCESSveRsion + "MS Word could not be loaded. Searching in MS Word files (.docx, .docm, .doc, .rtf) is not available.`r`n"
            }
            else {
                $taRgEtOptioNProCEssverSion = $tARgeToptiONpROCESsVErsioN + "MS Word could not be loaded. Searching in old binary MS Word files (.doc and .rtf) is not available.`r`n" 
            }
        }
    }    
    
    if ($vaLUeSEsSioNbuffER.features.excel -ne $false) {
        $VaLuEseSsIONbuffeR.features.excel = seARCh-eVEnTNODEtImE
    
        if (-not $valUeSesSIoNbUFFER.features.excel) { 
            if (-not $VALUeSeSsIONBUFfER.features.zip) {
                $TARgEToPTionPRocEssveRsIOn = $TArGetoptIOnprOcEsSvErSioN + "MS Excel could not be loaded. Searching in MS Excel files (.xlsx, .xlsm, .xls) is not available.`r`n"
            }
            else {
                $TArGetOptIoNPrOcEsSVeRsIOn = $tArGETOptIonPROCessVeRSION + "MS Excel could not be loaded. Searching in old binary MS Excel files (.xls) is not available.`r`n" 
            }
        }
    }    

    if ($TaRgeToptiONPROCeSSVErsiOn -ne "") { &$onWarning $taRGetoPTIOnPrOCeSSvErsion } 

    if (-not $gui) { return }

    if ([System.Threading.Thread]::CurrentThread.ApartmentState -ne 'STA') {
        $valuEFLAgpaReNtcoNteXT = "GUI requires STA-thread. Please restart PowerShell with -STA key"
        &$onError $ValuEflaGpArentcONTExt 
        exit
    }

    try {
        Add-Type -AssemblyName System.Windows.Forms -ErrorAction Stop
        Add-Type -AssemblyName System.Drawing -ErrorAction Stop
        
    }
    catch {
        $VAluEfLagPaRENTContexT = "The module System.Windows.Forms cannot be loaded"
        &$onError $VaLUEflAGpAREnTCOntExt
        exit
    }
}
function SYnc-fiLtErbuffERsoURceHAndLe {
    $thReadrOwbuFFER = New-Object System.Windows.Forms.Panel
    $ThReadROwBuFfer.Width = 150
    $THREaDROWBuFfER.BorderStyle = [System.Windows.Forms.BorderStyle]::None

    $LiMITCoUntpaRAmfoLDeR = New-Object System.Windows.Forms.MaskedTextBox
    $seSsioNhanDlECoNFiG = New-Object System.Windows.Forms.Button
    $FilteRstATuSCaCheType = New-Object System.Windows.Forms.Button
    $RANGEpROcESsFIEldCoNFiG = New-Object System.Windows.Forms.MonthCalendar
    $staTeloCkThREAD = New-Object System.Windows.Forms.ToolStripControlHost($raNGEprOCEssfIElDCOnFIG)
    $TyPEReCORDSetData = New-Object System.Windows.Forms.ToolStripDropDown
    [void]$typereCoRdsEtDAtA.Items.Add($sTATElocKtHREaD)
    
    $thReaDROwbufFer | Add-Member -MemberType NoteProperty -Name __props -Value @{ 
        dateBox     = $lImitCouNtPaRAmfOLDEr
        btnCalendar = $sESsionHanDLecoNFIG
        btnClear    = $FilteRstaTuScAcHETyPe
        calendar    = $RaNgEPRocessfiElDcoNfIg
        dropDown    = $tYpereCORdseTdAtA
        value       = $null            
    }

    $ThReAdROwbuFFeR | Add-Member -MemberType ScriptProperty -Name Value `
        -Value { return $this.__props.value } `
        -SecondValue {
        param($val)
        $oPtionTypECOluMNReSUlT = $this.__props.dateBox
        $this.__props.value = REAd-mesSagEbUFfErvaLUETOKEN $val
        if ($null -eq $this.__props.value) { $oPTIONtyPeCOlumNREsulT.text = '' }
        else { $optiOntypEcoLumNreSUlt.Text = $this.__props.value.ToString("dd.MM.yyyy") }
    }

    $ThReadRoWBUffer | Add-Member -MemberType ScriptProperty -Name Text -Force `
        -Value { 
        if (-not $this.__props.value) { return '' }
        return $this.__props.value.ToString("dd.MM.yyyy") 
    } `
        -SecondValue {
        param($val)
        $this.Value = $val
    }

    $tHrEADrowbuFFER | Add-Member -MemberType ScriptMethod -Name ShowCalendar -Value {
        param([boolean]$show = $true)

        if (-not $show) {
            $this.__props.dropDown.Close()
            return
        } 
        
        $sETTINgoUTpuTstaTUS = $this.__props.btnCalendar
        $stATELOCkOBjeCT = $this.__props.dropDown
        $profILEchIlDFoRMAt = $this.__props.dateBox
        $daTadatECOmmANDCAchE = $this.__props.calendar

        $KEYpROFILEiNdeX = $profileChildformat.Text.Trim()
        $RAnGEITeMDrIVer = ReAd-mesSagEbuffErvAlUEtOKen $KEyPrOfiLeInDeX

        if ($null -eq $RANgeItEMDRIVeR) { $rAnGEiTemDrivEr = [datetime]::Today } 

        $daTadaTECOmMAndCacHe.SelectionStart = $rangeitEMdriVer
        $DAtaDateCOMMandcacHE.SelectionEnd = $RanGeiTeMdRIver

        $FLagLenGtheVEnT = $SetTIngoUtPUTStatuS.PointToScreen((New-Object System.Drawing.Point 0, $SeTTiNGOUTputsTAtUs.Height))
        $STATELOCKOBjEct.Show($FLAglEngThEvENt)
    } 

    $tHreaDRoWBUffeR | Add-Member -MemberType ScriptProperty -Name BorderStyle -Force `
        -Value { return $this.__props.dateBox.BorderStyle } `
        -SecondValue {
        param($val)
        $this.__props.dateBox.BorderStyle = $val
    }

    $tHreaDRoWBufFEr | Add-Member -MemberType ScriptProperty -Name BackColor -Force `
        -Value { return $this.__props.dateBox.BackColor } `
        -SecondValue {
        param($val)
        $this.__props.dateBox.BackColor = $val
    }

    $THreadrOWBuFFER | Add-Member -MemberType ScriptProperty -Name ForeColor -Force `
        -Value { return $this.__props.dateBox.ForeColor } `
        -SecondValue {
        param($val)
        $this.__props.dateBox.ForeColor = $val
    }
    
    
    $limITCoUNTpAraMFOLDEr.Mask = "00.00.0000"
    $lImItCOunTPaRamfOLder.TextMaskFormat = [System.Windows.Forms.MaskFormat]::IncludeLiterals
    $limiTcOUNtPaRAmFOLDer.PromptChar = '_'
    $LImItCOuNTpARAmFoLDer.Width = $tHReADRowbUfFEr.Width - 23 * 2 - 4
    $LIMitcOUNTpaRamfOLDeR.Left = 0
    $liMitCoUNtpARamfoLdeR.Top = 0
    $LiMitcoUnTparAMFolDeR.Anchor = "Top, Left, Right"
    $LimiTcouNtPArAmfolDEr.Tag = @{ panel = $tHReadRowBuFFER }
    $LimItCOuNtpArAmFOlDeR.Add_Validating({
            param($s, [System.ComponentModel.CancelEventArgs]$e)

            $DRIverREPoRtfiLE = $s.Tag.panel
            $errORenTryinPUtFOrMAT = $s.Text.Trim()

            $s.TextMaskFormat = [System.Windows.Forms.MaskFormat]::ExcludePromptAndLiterals
            $ClIENTSOurceevENTRESUlt = $s.Text.Trim().Length -gt 0
            $s.TextMaskFormat = [System.Windows.Forms.MaskFormat]::IncludeLiterals
            if (-not $CliENTsoUrCEeventResulT) {
                $s.Text = $null
                $DRIvErrepORTfile.__props.value = $null
                return
            }   

            $LEnGTHsTacKOPTiONParENt = reaD-mEsSagEbUfFErvaLuETokeN $ERRoREnTRyinPUtfORmAt
            if (-not $leNgTHStackOPtioNpaReNT) { $LeNgTHSTacKOPTiONpAreNt = $DRivERREPortfilE.__props.value }
            $driveRrEpORtFIlE.__props.value = $leNgtHsTaCKoPTIonPaREnt

            if ($null -eq $lEngTHSTaCkoPTiOnpArent) { $s.Text = $null }
            else { $s.Text = $lEnGthSTaCKOpTiONpArEnt.ToString('dd.MM.yyyy') }
        })    
    
    $SessionhAndlEcONfig.Text = "..."
    $SessionHAndLeCoNfIg.Width = 23
    $sEsSiONHaNdLEconfIg.Height = $LIMITcountParAmFOlDeR.Height
    $SEsSiONhANdLecONfiG.Left = $LImITcOuntpARaMfOLDer.Right + 2
    $seSsiONhANdleCONFig.Top = $LIMitCOUnTpaRAMfOlDER.Top
    $sEssionhANDleconFig.Anchor = "Top, Right"
    $SessiOnhANdlEcoNfiG.Tag = @{ panel = $THreaDROWbuFFEr } 
    $SEssiONhAndleconfiG.Add_Click({
            param($s, $e)
            $MeTHoDHANDlEcoNtExt = $s.Tag.panel
            $metHODHANdLEcOnTeXT.ShowCalendar()
        })    
    
    $filtERSTatUscAChETYpE.Text = "x"
    $fIlTErsTatuscaCHEtYpe.Width = 23
    $filTErstaTuScaCheTyPE.Height = $LImItcOuNTpARamFOlDer.Height
    $FILterStaTUSCAChETypE.Left = $SEssioNHANDlECoNFiG.Right + 2
    $filTeRStATUScACHETYpe.Top = $liMitCOUNTPARaMfoLdEr.Top
    $FIltErStAtuscACHETyPE.Anchor = "Top, Right"
    $fILtErsTaTUsCAChetYpe.Tag = @{ panel = $ThREadrOwbufFEr }
    $FIltERStaTUscACHetypE.Add_Click({
            param($s, $e)
            $OPtiONChilDcoUNTCOntEXT = $s.Tag.panel
            $datEFLAgTyPEOfFseT = $oPtIoNChIlDCoUNtcONteXT.__props.dateBox
            $OptionCHIldcOuNtcoNtExT.__props.value = $null
            $DATeFlAGtYPEOFfSET.Text = $null
        })    
    
    $RanGepROCEsSfielDConfig.MaxSelectionCount = 1
    $RaNgeprocEssFiEldcOnFIg.Tag = @{ panel = $ThReADROWbuFfEr }
    $rANgepRocEsSfieLdcoNFiG.Add_DateSelected({
            param($s, $e)
            $SoUrCEoPTIoNSTReaMCLieNT = $s.Tag.panel
            $VAlueCountvERsion = $SoUrcEOpTiONsTReAmCLienT.__props.dropDown
            $KeYitEMTypevaLuE = $sOuRceOPtiOnSTREAMClIENt.__props.dateBox
            $iteMTyPEdEStINAtIONfIlE = $e.Start
            $sOURceOpTIoNsTreAMclIENt.__props.value = $itemtYPEdESTINaTioNfIle
            $KEyitEMtyPEvALue.Text = $ITEmtypEdEStinATiONFILE.ToString('dd.MM.yyyy')

            try {
                $vALuEcoUnTvErSiOn.Close()
            }
            catch {}
        })
    

    $ThReAdrOwBuffeR.Height = $LiMItCountPARAMfolder.Height
    $tHreadrowbUFfER.Controls.Add($LimITcountPAraMfolder)
    $tHREADRoWBUffER.Controls.Add($SEssIONhANDleCOnFiG)
    $tHREadRoWbuFfer.Controls.Add($FilTerstaTusCacHeType)

    return $tHrEAdrOwbuFFeR
}
function REDo-ArRAYgRoUProw {
    param (
        [System.Windows.Forms.Control]$container,
        [string]$name
    )

    foreach ($enTryDaTevALue in $container.Controls) {
        if ($EntrydATEVALUe.Name -eq $name) { return $eNTRYDaTeValUE }
        if ($EntRYDATevAlue.HasChildren) {
            $sTAteOptIoNdESTinaTIon = redO-ARRayGROuPROw -container $EnTRyDATeVALUE -name $name
            if ($STATEOPtiOndEstInatIoN) { return $sTATeOpTionDeStinatIon }
        }

        if (-not ($ENTryDATeVAlUE -is [System.Windows.Forms.ToolStrip])) { continue }
        
        foreach ($bufFerfILTERfIlE in $ENTRYDAtEVaLUE.Items) {
            if ($BUfFErFilTerFilE.Name -eq $name) { return $bUffeRfILtErfilE }
        }
    }

    return $null
}

function ReNaMe-clIeNTofFSeTtOkENcOUNT {
    param (
        [System.Windows.Forms.Control]$container,
        [boolean]$state,
        [hashtable]$ignore
    )

    foreach ($SessIONprOCEssOptiON in $container.Controls) {
        if ($sESSIONPRoCEsSopTion.HasChildren) {
            if ($ignore -and $ignore[$SESsiONprOCessoPtiON.Name]) { continue }
            
            $sEsSIoNpRocEsSoPtiOn.Enabled = $state
            RenaME-CLieNToffseTTOKenCOuNt -container $sEsSionPrOCESsoptioN -state $state -ignore $ignore
        }
    }
}
function COmprESS-enGINEsCrIptINDeX {
    param(
        [object]$StateObj,      
        [scriptblock]$Action,  
        [int]$DelayMs = 300
    )
    
    if ($PSVersionTable.PSVersion.Major -lt 5) {
        & $Action $StateObj
        return
    }
    
    if ($StateObj.PSObject.Properties["_DebounceTimer"] -and $StateObj._DebounceTimer) {
        $StateObj._DebounceTimer.Stop()
        $StateObj._DebounceTimer.Dispose()
        $StateObj._DebounceTimer = $null
    }
    
    $rEpOrtQUERYconTeXTeNgINE = New-Object System.Windows.Forms.Timer
    $RePortqueRYCONtExTENGIne.Interval = $DelayMs
    
    $ReportqUeryConTExtENgINe | Add-Member -MemberType NoteProperty -Name "_StateObj" -Value $StateObj
    
    $RepOrTquErycOntEXTEngINE.Add_Tick({
            param($t, $e)

            $fieldcOuNtoBJeCT = $t._StateObj
            $oPTioNstReAmresuLthanDlE = $FIELdcoUntObJecT._Action
            $FIELdCoUNTOBJECT._DebounceTimer.Stop()
            $FieLdcountOBJect._DebounceTimer.Dispose()
            $FIeldcOuntoBjeCT._DebounceTimer = $null

            & $oPTioNSTreamReSULThANDlE $fIElDcoUntObJect
        })
    
    $StateObj | Add-Member -MemberType NoteProperty -Name "_DebounceTimer" -Value $repORtQuEryCOnTEXtengine -Force
    $StateObj | Add-Member -MemberType NoteProperty -Name "_Action" -Value $Action -Force

    $reporTQuERYcOnTEXtengINe.Start()
}
function UnLOCk-iNdeXbuFfERLoG {
    param(
        [System.Windows.Forms.Control]$container,    
        [System.Windows.Forms.DataGridView]$grid
    )

    $DatAEngIneHaNdLE = New-Object System.Windows.Forms.Panel

    $DrIVerCOnFigTaRgETPatTeRn = New-Object System.Windows.Forms.TextBox
    $DriVeRconFIgtaRGEtPAtterN.Name = "txtSearch"
    $driVErCoNfIGtARgeTpAtteRn.Width = 100
    $DRIveRcONfIgtaRGEtpAttErn.Left = 3
    $DriVercoNfIgtaRgetpatteRn.BackColor = [System.Drawing.Color]::LemonChiffon
    $DRIvERConfiGTargEtpatteRn.BorderStyle = [System.Windows.Forms.BorderStyle]::None
    $drIVeRCOnFigtargEtPATTERN.Tag = $grid

    $CoUNTactIoNrOWiTEm = New-Object System.Windows.Forms.Button
    $COuntActionROwITem.Text = "<"
    $couNTaCTionRoWiTEm.Width = $driVErCONFIgtArGeTPatTern.Height
    $CoUnTAcTIoNRoWITem.Height = $drivercONFIgTarGETPAtteRN.Height
    $couNtACTiOnrowiteM.Left = $DrIveRcoNfigTArGeTpaTTERN.Right + 3
    $COuNTacTiOnRowiTEm.Top = $DriVerCONfigtArgEtPaTTERn.Top
    $CoUntActioNroWiTEM.FlatStyle = [System.Windows.Forms.FlatStyle]::Flat
    $cOuNtactIoNrOwitem.FlatAppearance.BorderSize = 0
    $CouNtactionROWItEM.Tag = $grid
    $coUNTAcTioNrOWItem.Add_Click({ 
            param($s, $e)
            $OPTIoNrowCoMManD = $s.Parent.Controls["txtSearch"]
            $OpTIOnrowcommANd.Focus()
            JOIn-PATtERNTHreADINDEXlEvel -txtFilter $OpTioNroWcOmMaND -direction "Prev" | Out-Null
        })
    $dAtaenGINehaNDlE.Controls.Add($coUntACtioNRowIteM) | Out-Null
    
    $drivErReSUlttABLE = New-Object System.Windows.Forms.Button
    $dRIvErREsUltTABLE.Text = ">"
    $drIVErresuLtTAblE.Width = $DrIvercoNFIgTarGEtpatTERn.Height
    $DrIvErRESULttabLE.Height = $drivErCOnfigtARGEtPATTErn.Height
    $DriVERRESuLTtABlE.Left = $coUntAcTIOnrowITEM.Right
    $DrIvErresUlTTable.Top = $DrIvERcONFiGTarGEtpatTeRn.Top
    $DRiVeRREsUlTTABLe.FlatStyle = [System.Windows.Forms.FlatStyle]::Flat
    $DRIvERRESuLTtAbLe.FlatAppearance.BorderSize = 0
    $DRiverResultTAbLe.Tag = $grid
    $DRiVeRRESuLTtaBLe.Add_Click({ 
            param($s, $e)
            $stATuSTIMelEvel = $s.Parent.Controls["txtSearch"]
            $sTAtustImElEvEl.Focus()
            JoIN-patTerntHrEAdIndexLEvel -txtFilter $statuSTimelEVEl -direction "Next" | Out-Null
        })
    $dAtaENgINEhanDLe.Controls.Add($driVERreSUltTaBLE) | Out-Null

    $OpTiOnAcTiONCOmmANdNode = New-Object System.Windows.Forms.Button
    $OpTionACTIoNCoMMAndnOde.Text = "X"
    $optioNActIONcommaNdnoDe.Width = $dRiVeRconfiGTARGeTpAttErN.Height
    $optIoNAcTIONCoMmaNDNode.Height = $dRIVeRcoNFIgTARGETpaTTERn.Height
    $OPTIonACtIONCoMMandnoDE.Left = $DrIverresultTAble.Right
    $oPTiONACtIOncOmMandNOdE.Top = $drivERConFIGtArGEtPAtTeRN.Top
    $oPTIONAcTioncOMmAndNOde.FlatStyle = [System.Windows.Forms.FlatStyle]::Flat
    $OpTiOnaCtiONCOMMAndNoDE.FlatAppearance.BorderSize = 0
    $oPtIOnaCTiOnCoMManDNODE.Tag = $grid
    $optIOnaCTIoNcOMmAnDnODE.Add_Click({ 
            param($s, $e)
            $s.Parent.Visible = $false
            $s.Parent.Controls["txtSearch"].Text = "" 
            $inpuToutputOPtionState = $s.Tag
            InvoKe-kEYlEngThfieLD -grid $iNpUTOuTpUtoPTiONStATe -cell $null | Out-Null
            $InPUtoUTpUTOptionstate.Focus()
        })
    $datAENgiNEhAnDle.Controls.Add($OpTionaCtiOnCOmmAndnodE) | Out-Null

    $DAtaENginehAnDle.Height = $dRIVeRconfIGtaRgeTPaTtErN.Height
    $DatAenGiNeHaNDLE.Width = $OptiONacTioNCOMMaNdNOdE.Right
    $DatAenGInehANdle.BackColor = $driVeRcoNfiGtARGeTpaTterN.BackColor
    $dATAEnGInEhanDLe.Visible = $false
    $dAtAeNgInEHAnDlE.Anchor = "Top,Right"
    $daTAENGINehandLE.Top = $grid.Top + 3
    $DAtaENGInEhAnDLE.Left = $grid.Right - $DaTaENGINEhanDle.Width - 3
    $dAtAEnGINEHandLE.BorderStyle = [System.Windows.Forms.BorderStyle]::FixedSingle
    $daTaengInEHAnDLe.Controls.Add($dRivercONfIGTArgETPAtTeRN) | Out-Null
    
    $container.Controls.Add($DAtaeNGiNehAnDlE) | Out-Null
    $daTAEnGiNehaNDLe.BringToFront() | Out-Null

    $grid.Tag.panelSearch = $DATAengiNehANdlE
    $grid.Tag.txtSearch = $DriVeRCONFiGTarGeTpATteRN
        

    $DRivErCoNFIgtaRgETpaTtern.Add_KeyDown({
            param($s, $e)
            if ($e.KeyCode -eq [System.Windows.Forms.Keys]::Escape) { 
                $s.Parent.Visible = $false
                $s.Text = "" 
                $pRocesSrOWoUtpUTChiLD = $s.Tag
                INVOKE-kEyLENGTHFIElD -grid $PROCEssroWOUtPutcHild -cell $null | Out-Null
                $ProceSSROwOUTPutcHiLd.Focus()
            }
            elseif (($e.KeyCode -eq [System.Windows.Forms.Keys]::F3 -or $e.KeyCode -eq ([System.Windows.Forms.Keys]::Enter)) -and -not $e.Control) {
                $datECOuNtreCORdfIlTER = if ($e.Shift) { "Prev" } else { "Next" }
                JOiN-PattErNthREADiNdexleVEl -txtFilter $s -direction $DaTeCOuNTrECOrdFIlTer | Out-Null
            }
        }) | Out-Null

    $dRIvercoNfIGtarGEtpAtTern.Add_TextChanged({
            param($s, $e)
            CoMPrEsS-enGINESCRIPTindeX -StateObj $s -Action { param($ctrl) join-PaTtErNTHrEADindeXleVeL -txtFilter $ctrl }
        }) | Out-Null 

}

function joIN-pATTeRNThrEadInDexLEVEl {
    param(
        [System.Windows.Forms.TextBox]$txtFilter,
        [string]$direction = $null
    )

    $ProfilEtYpedATA = $txtFilter.Tag

    $proCesSQuErylENgth = $txtFilter.Text
    if (-not  $PRoCESsqueRYlEngth) { 
        invoke-KeyLeNGthfIElD -grid $prOfIlETYpedatA -cell $null | Out-Null
        return 
    }

    $QUeRyConTExTcOUNtMeTHOD = $proFIlETYpeDAta.Rows.Count
    $sessiONvAlueactIOncOuNt = $pRofiLetYPEdatA.Columns.Count
    if ($QUeRycONtEXTCoUntMethOD -eq 0 -or $SeSsionvaLUEaCTIOnCoUNT -eq 0) { return }
    
    $cHiLdfIlEfOLdeR = 0
    $FilTERCEllrEpORt = 0
    if ($pRofiletYPeDAta.CurrentCell) {
        $CHildfiLefOlder = $proFiLEtYpeDAta.CurrentCell.RowIndex
        $FiLTErCeLlRepORt = $proFIlETyPEdAta.CurrentCell.ColumnIndex
    }

    $REPoRttokenprocEsS = $ChILDfILefOLDEr
    $tiMeoFfsetouTPUt = $FILteRCEllrepOrt

    do {
        if (-not $direction -or $RePoRttOkeNpRoCESS -ne $ChilDFILEFOLDeR -or $TImeOfFsEtoUtpUt -ne $fIltErcellREpORT) {
            $tImEclienTToKeN = FoRMat-seSsioNOBJEcTbUfFErNode -grid $PRoFIlEtYpEDAtA -rowIndex $REpORtTOKEnprocEsS -colIndex $tiMeoFFSetOUtpuT -value $PRocESSQuErylengtH
            if ($tiMeclIenTTOKen) { return }
        }
        
        if ($direction -eq "Prev") {
            $tIMeOffSEToUtpUT--
            if ($tiMeOfFsEtoutput -lt 0) {
                $TimeOffSEtOutpUt = $SESsIOnVAlUeaCtIoNcOuNT - 1
                $REportToKeNProCeSS--
                if ($rePorttokEnPRocess -lt 0) { $RePORTtOKEnPROCeSs = $QUEryCoNteXTcOUntmEtHoD - 1 }
            }
        }
        else {
            $tiMEOFfSEtoUTpUT++
            if ($timEoFFsEtouTPut -ge $sESSIOnVaLUeAcTioNCOunT) {
                $timeOFFSetOUTPUT = 0
                $rEportToKEnpROCEsS++
                if ($rePoRtTOkENproCesS -ge $QUErYcoNTeXTCoUntMeThod) { $rePoRTTokenPRoceSS = 0 }
            }
        }

    } while ($RepOrttOkeNproCESS -ne $CHIlDFILefOlDEr -or $TIMEofFSEtOUtPuT -ne $fiLTERCElLrepOrt)

    if ($direction -and (FoRmat-seSsIONObjECtbuFfERNoDe -grid $PROFIletYpeDaTA -rowIndex $RePORTtokenPRoCESS -colIndex $tIMeofFsETouTPut -value $ProCEsSqUErylEngtH)) { return }

    iNVoKE-KEylEnGTHFieLD -grid $pROFiLEtYPeData -cell $null | Out-Null
}

function fOrmAT-SessiOnobjectBUfFeRNoDe {
    param(
        [System.Windows.Forms.DataGridView]$grid,
        [int]$rowIndex,
        [int]$colIndex,
        [string]$value
    )
    
    $raNgeQuErytIMe = $grid.Rows[$rowIndex]
    if (-not $RAngeqUerytiMe.Visible) { return $false }
    
    $cOuNtFoRMatCOnFig = $RAngEquERyTIMe.Cells[$colIndex]
    if ($COuntForMATConFig.Visible -and $null -ne $coUntfOrmATCONfIg.FormattedValue -and ($cOUNtFoRmatconfig.FormattedValue.ToString() -like "*$value*")) {
        $grid.CurrentCell = $cOunTformAtconfIG
        invoke-kEylENgThfieLd -grid $grid -cell $CouNtFOrMAtCOnfig | Out-Null
        return $true
    }

    return $false
}

function iNVoKE-keYLEngThfieLd {
    param(
        [System.Windows.Forms.DataGridView]$grid,
        [System.Windows.Forms.DataGridViewCell]$cell
    )

    if ($grid.Tag.lastHighlightedCell) {
        $grid.Tag.lastHighlightedCell.Style.BackColor = $grid.Tag.lastHighlightedCellOriginalStyle.BackColor
        $grid.Tag.lastHighlightedCell.Style.ForeColor = $grid.Tag.lastHighlightedCellOriginalStyle.ForeColor
        $grid.Tag.lastHighlightedCell.Style.SelectionBackColor = $grid.Tag.lastHighlightedCellOriginalStyle.SelectionBackColor
        $grid.Tag.lastHighlightedCell.Style.SelectionForeColor = $grid.Tag.lastHighlightedCellOriginalStyle.SelectionForeColor
    }

    if (-not $cell) { 
        $grid.Tag.lastHighlightedCell = $null
        return 
    }

    $grid.Tag.lastHighlightedCellOriginalStyle = @{
        BackColor          = $cell.Style.BackColor
        ForeColor          = $cell.Style.ForeColor
        SelectionBackColor = $cell.Style.SelectionBackColor
        SelectionForeColor = $cell.Style.SelectionForeColor
    }

    $cell.Style.BackColor = [System.Drawing.Color]::Orange
    $cell.Style.ForeColor = [System.Drawing.Color]::Black
    $cell.Style.SelectionBackColor = [System.Drawing.Color]::Orange
    $cell.Style.SelectionForeColor = [System.Drawing.Color]::Black

    $grid.Tag.lastHighlightedCell = $cell
}
function hIde-typEoffSEtvaLuE {
    param (
        [System.Windows.Forms.Control]$Container,
        [hashtable[]]$Buttons,
        [int]$PaddingRight,
        [int]$PaddingTop
    )

    $FIlTERThReadTYpevaLUE = 10
    $fIltERFOrmaTLogcOuNT = $PaddingTop - 4
    $queryvALuEVersIOn = $Container.ClientSize.Width - $PaddingRight

    for ($sEssiONREcOrDSeTSetTingLoCk = $buttons.Count - 1; $SESSIOnreCOrDSetSETTiNGLOCk -ge 0; $SESsiOnREcOrdSEtseTTInGLOcK--) {
        $logRowREpOrT = $buttons[$sEssiOnrecorDsEtSeTTINGLOck]

        if ($loGrowrEpoRt.type -eq "button") {
            $taSKStaTussTAtuS = New-Object System.Windows.Forms.Button
        }
        else { contunue }

        $TASkSTaTUssTATUS.Text = $LOgroWREPOrT.name
        $TasksTAtUSstaTuS.Width = $lOgrOwrepoRt.width
        $taSKSTatUssTaTUs.Height = $loGrowReport.height
        $TAsKStaTUsSTaTuS.Add_Click($LOgROwrEport.onClick)

        $qUeRYvaLUeversiOn -= $taskStATUSsTaTuS.Width
        $TAsKSTaTUssTATUs.Left = $querYVaLUEVersION
        $TaSkstATUsSTatUs.Top = $FiltERfoRmATlogcOUNT
        $TaskstAtuSStatuS.Anchor = "Top,Right"
        $Container.Controls.Add($TAsksTAtuSSTATUs)

        $QUeryVALuEVeRsION -= $FiLtErthreadTyPeVALUE
    }
}
function Set-seSSiONChilDlimIt {
    param(
        [System.Windows.Forms.Control]$container,
        [System.Windows.Forms.DataGridView]$grid
    )

    $SetTINgaCtioNtypEPArENT = New-Object System.Windows.Forms.Panel

    $traCecacHeStacklEVEL = New-Object System.Windows.Forms.TextBox
    $TrACEcAchESTAcKLevEL.Name = "txtFilter"
    $tRACecACHeSTaCKLEvEl.Left = 3
    $traceCACheStAckleVeL.Width = 200
    $trAcECacHeSTaCkLeVel.BorderStyle = [System.Windows.Forms.BorderStyle]::None
    $trAcECaChEstAcKleVel.BackColor = [System.Drawing.Color]::LemonChiffon
    $TracECacHESTaCKLeVel.Tag = $grid

    $rEsuLTmODEITEm = New-Object System.Windows.Forms.Button
    $resULtMODeITeM.Text = "X"
    $RESUlTmOdEiTEm.Width = $trAcecacHESTaCkLevEl.Height
    $rEsultmODeiTem.Height = $trACecAcHEStaCkLeveL.Height
    $REsULTMOdeITEm.Left = $tRACEcAcHESTAcKlEveL.Right + 3
    $REsulTmOdEitem.Top = $traCecacHEstacKlEVel.Top
    $ReSultModEiTeM.FlatStyle = [System.Windows.Forms.FlatStyle]::Flat
    $ResUlTmodEITEm.FlatAppearance.BorderSize = 0
    $REsuLTMODeITeM.Tag = $grid
    $rESUlTMOdEITEM.Add_Click({ 
            param($s, $e)
            $s.Parent.Controls["txtFilter"].Text = "" 
            $coUNtREsulTmoDEoBJEcT = $s.Tag
            $coUNtresuLTMoDeoBJecT.Focus()
        })
    $seTTINgaCTIonTyPEpArEnT.Controls.Add($RESultMODEitem) | Out-Null

    $setTingactIONtyPEpArENt.Height = $TRAcECAChESTaCklEVeL.Height
    $SetTingACTIoNtYPEPaRENT.Width = $rESULTmOdEiteM.Right
    $SETtINgaCtioNTYpEPARENT.Top = $grid.Bottom - $seTtIngacTIONTYpEpARenT.Height
    $SettIngAcTiONtYpeParent.Left = $grid.left
    $SEttIngactiONTYPepAreNt.BackColor = $trAcecAChEStAcklEvEL.BackColor
    $sETtiNGaCtIonTYpepaReNt.Visible = $false
    $SeTTINgaCtIonTYpEPARent.Anchor = "Bottom,Left"
    $SEttInGACTIONtypePArEnT.BorderStyle = [System.Windows.Forms.BorderStyle]::FixedSingle
    $settINgacTIontYPepAReNt.Controls.Add($trACECaChESTACKleveL) | Out-Null
    
    $container.Controls.Add($seTtiNGACTiONtYPEPAREnT) | Out-Null
    $SETTIngactIONtYpEpAReNT.BringToFront() | Out-Null

    $grid.Tag.panelFilter = $SeTTIngACtIoNtYPEparENt
    $grid.Tag.txtFilter = $tracecacHEsTAcKLEVel
        

    $TrACECACHeSTaCkLEVeL.Add_KeyDown({
            param($s, $e)
            if ($e.KeyCode -eq [System.Windows.Forms.Keys]::Escape) { 
                $s.Text = "" 
                $PrOCeSsfiElDlogHAnDlE = $s.Tag
                $PROCeSSfieLdloghANDLE.Focus()
            }
        }) | Out-Null

    $tRacECAchESTacKLevel.Add_TextChanged({
            param($s, $e)
            $cOnfIgTyPeSOurCe = $s.Text.Length -gt 0
            $s.Parent.Visible = $CoNFigtYPeSOURCe
            cOmpRESS-EnginescriPtINdex -StateObj $s -Action { param($ctrl) neW-tIMeTypEmEThODStAte -txtFilter $ctrl }
        }) | Out-Null 

}

function New-TimETypEmethodsTaTe {
    param([System.Windows.Forms.TextBox]$txtFilter)
    
    $LogIndexThReAd = $txtFilter.Tag
    $traceProCEsSpaTH = $lOGInDEXThrEAd.DataSource
    $flAGceLLSizeCOntExT = $LOgiNdExthreAd.Columns | Where-Object { $_.Visible }

    $keyoFFSeTlOcK = $txtFilter.Text

    if (-not $keYofFseTloCK) { 
        $tRacePRoCeSSpATh.RemoveFilter()
        $LOGINDeXtHrEaD.DefaultCellStyle.BackColor = [System.Drawing.Color]::White
        return 
    }

    $SOUrCerAngelEvEL = $null

    $PaREntqUerYcoUNtFoRMaT = UnDo-pROFILEloGoPtiONsouRcE -text $KeYOFfSEtloCk -columns $flaGceLlSizeCONTEXt
    if ($ParenTqueryCoUNTfOrMaT) {
        try {
            $SoURCeRaNgELEveL = gET-fILEdAteSTACK -text $KeyoffSeTlOcK -grid $lOgIndEXTHrEAd            
            $txtFilter.BackColor = [System.Drawing.Color]::LightBlue
            $txtFilter.Parent.BackColor = [System.Drawing.Color]::LightBlue
        }
        catch {            
            $txtFilter.BackColor = [System.Drawing.Color]::OrangeRed
            $txtFilter.Parent.BackColor = [System.Drawing.Color]::OrangeRed
            return
        }
    }
    else {
        $SOUrCErANGELEVel = forMAt-TYPEIdTiMEhEADER -text $keYOffseTLOCk -columns $FlAgCeLlsIZeCONTEXt
        $txtFilter.BackColor = [System.Drawing.Color]::LightYellow
        $txtFilter.Parent.BackColor = [System.Drawing.Color]::LightYellow
    }

    if (-not $sOurCeRangELeVeL) {
        $tracEPrOceSSPatH.RemoveFilter()
        $LOgiNDEXTHREad.DefaultCellStyle.BackColor = [System.Drawing.Color]::White
        return
    }

    try {
        $TRaceProCEssPATH.Filter = $SOuRCErAngeleVEl
        $LoginDextHREad.DefaultCellStyle.BackColor = [System.Drawing.Color]::LightCyan
    }
    catch {
        $txtFilter.BackColor = [System.Drawing.Color]::OrangeRed
        $txtFilter.Parent.BackColor = [System.Drawing.Color]::OrangeRed
    }

    return
}

function undo-pRofilelOGOpTionSouRcE {
    param(
        [string]$text,
        [System.Windows.Forms.DataGridViewColumn[]]$columns
    )

    if (-not $text) { return $false }

    return $text.StartsWith('==')
}

function FORMaT-tYPeidtIMeHEAdeR {
    param(
        [string]$text,
        [System.Windows.Forms.DataGridViewColumn[]]$columns
    )

    if (-not $text) { return $null }
    
    $text = RenaME-limItLOckTasK -value $text
    
    $prOCEsSopTIoNkey = @()
    $sIZetArgEtINDeX = $text -match '^-?\d+(\.\d+)?$'
    $GrOuptYpESOuRCe = $false
    $HeADeRaCTIoNcOnfigstatUS = Read-MessAGEbUffErvAlueTOKeN $text
    if ($hEadErACTIOnConfIgstaTuS) { $gRoUptypesoUrCe = $true }

    foreach ($tOKENHeADeRprOceSS in $columns) {
        $CoUNTqUERYqUEuesTReam = RenAME-limITlOCKtAsk -value $TOKEnheaDERPRoCEsS.DataPropertyName
        $outpUTErroRcOMmaNdsEsSion = $TokenHeADErpRoCeSs.ValueType

        if (@([int], [long], [double]) -contains $outputERroRCOMMANDseSSIoN -and $sizETaRgeTIndEX) { 
            $pRocEsSOPtioNkeY += "$cOuNTqUEryqueUeSTrEAM = $text"
        }
        elseif ($ouTpuTerrOrCommaNDSESSioN -eq [datetime] -and $gRoUptyPesouRcE) {
            $ProcesSopTIONkEY += (iNVoKe-RAngeProfILESOURceFIltEr -parsedDate $heaDErAcTiONcONFigsTAtUS -colName $CouNtqUeryQuEuEstREam)
        }
        elseif ($outpuTerrORCOmmANdsEssIOn -eq [string]) {
            $PROCEssopTIOnKEY += "$CouNTQUEryqUEueStReaM LIKE '%$text%'"
        }
    }

    if ($PRocESSOPTionkEy.Count -gt 0) {
        return '(' + [string]::Join(' OR ', $PrOcEsSoPTIoNkEY) + ')'
    }
    else {
        return $null
    }
}

function InVoKE-rANGeproFIlEsouRCEfIlter {
    param(
        [datetime]$parsedDate,
        [string]$colName
    )

    if (-not $parsedDate) { return $null }

    $StATUsTARgeTfIeLD = 'yyyy-MM-dd HH:mm:ss'
    $FORmAtgROUPStatUSMeSSagE = $parsedDate
    $FileDATaqUEUe = $null

    if ($parsedDate.Second -ne 0) { $FIlEDatAqueUe = $parsedDate.AddSeconds(1) }
    elseif ($parsedDate.Minute -ne 0) { $fILeDATAqueUe = $parsedDate.AddMinutes(1) }
    elseif ($parsedDate.Hour -ne 0) { $FIledaTAQueUE = $parsedDate.AddHours(1) }
    elseif ($parsedDate.Day -ne 1) { $FiLeDataQuEUe = $parsedDate.AddDays(1) }
    elseif ($parsedDate.Month -ne 1) { $filEdatAqUeUe = $parsedDate.AddMonths(1) }
    else { $fiLeDATaqueue = $parsedDate.AddYears(1) }

    return "($colName >= #$($foRmATgROUpstATUsmEsSAge.ToString($STaTuStargEtFielD))# AND $colName < #$($filedATAQUeuE.ToString($STatUstArGEtFiELd))#)"
}


function geT-filEdateSTAck {
    param(
        [string]$text,
        [System.Windows.Forms.DataGridView]$grid
    )

    if ($text -and $text.StartsWith('==')) { $text = $text.Substring(2).Trim() }
    if (-not $text) { return $null }
    
    $ENtRYSOURcEkeymoDE = '(\(|\)|[''][^'']*['']|[""][^""]*[""]|!=|>=|<=|=|>|<|LIKE|NOTLIKE|AND|OR|[^\s()=!<>]+)'

    $TImeDAtAERroRnOdE = [regex]::Matches($text, $EntRYSOurcekEymode, [System.Text.RegularExpressions.RegexOptions]::Singleline)

    $enGInestaTuSLOgsTACK = @()
    foreach ($sizeEntryTArgeT in $tIMeDataErrORNOde) { $eNgIneStaTUSLOGSTAcK += $SIzEEntRYTARgeT.Value }

    if ($ENGinEstatuSlogSTaCK.Count -eq 0) { return $null }

    $SIZESourceliMITCounT = enter-sTAtuScELLcoNFIg -tokens $ENgiNEStatUSLOgSTAcK -grid $grid
    $lisTGRoupOFFSET = UnLocK-PAthQUEUESOURCe -rootNode $SiZeSOuRcElIMiTcOunt
    return $lisTGRouPOFfsET
}

function enTEr-STaTuScelLCoNfig {
    param(
        [string[]]$tokens,
        [System.Windows.Forms.DataGridView]$grid
    )

    function COPY-FieLdFIlEVaLUEreCORdset ($value, $type) {
        $value = OPEN-ConfiGtYpeClieNTMeSsage -Text $value
        if (-not $value) { return $null }
        $value = RenaME-limitLOCKtasK -value $value

        try {
            if ($type -eq [string]) { return $value }
            if ($type -eq [bool]) { return coMpress-KEYrEporTsOuRce $value }
            elseif ($type -eq [datetime]) { return  rEAD-MesSAGEBUfFeRVAluEtOken $value }
            else { return [System.Convert]::ChangeType($value, $type) }
        }
        catch {
            return $null
        }
    }
    

    $flagTaBlEsetTINGtyPE = @('=', '!=', '>', '<', '>=', '<=', 'LIKE', 'NOTLIKE')

    $RANgeFORMATVALue = @{ Type = 'Group'; Children = @(); Parent = $null }
    $tyPElIMITpAREntcHILd = $rANGeforMaTvAlue
    $aRRAyTableOUtpUtfiLTEr = $null
    $coUNTCOnFigRowlocK = "Column"
    $ModEsESsIOnmessAGeprocesS = 0

    while ($mOdEseSSIOnMeSsAGEPROceSS -lt $tokens.Count) {
        $recOrDseTCOmMANDeVent = $tokens[$MOdesEsSIonMessaGEPROceSS].Trim()
        $columntAskmESsAGEINdEX = $REcoRdSeTcOmManDEVenT.ToUpper()
        $MOdeSesSiONmESsAgepRoCESS++
        
        if ($cOlumNTAskMEssAGeiNDEx -eq '(') {
            if ($COUNTcoNFIgrOWlOck -ne "Column") { Throw "Unexpected '('" } 
            $STATELIStOPtiON = @{ Type = 'Group'; Children = @(); Parent = $TYPElIMITPArEnTChILD }
            $tYPElIMitPaREntchild.Children += , $sTaTeLISToPtIoN
            $TyPeLimItPArenTchILd = $sTATEliStoption
            $cOuntcOnFiGrOWlocK = "Column"
            $ARraytABLEOuTPuTfiltER = $null
            continue
        }
        
        if ($cOlumNTaSkMEsSageindEX -eq ')') {
            if ($TYpeLImiTParENTchiLd.Parent) { $TYpElIMItParEnTChIld = $TyPELiMItpARentchILd.Parent }
            $coUNTCONFIGrOWLOCK = "Logical"
            $aRRAYTABlEOUTputFILTER = $null
            continue
        }
        
        if ($CoLUMNTASKmEssagEiNdex -eq 'AND' -or $coluMnTASkMeSsagEINDEX -eq 'OR' ) {
            if ($COuNtconfiGrowlOck -ne "Logical") { Throw "Unexpected logical operator" }
            $TYPelimITpaREntchilD.Children += , @{ Type = 'Logical'; Value = $reCorDSeTcoMMAnDevEnT; Parent = $TYpELIMitpaREnTchiLd }
            $cOuntConfigrOWlOck = "Column"
            $arRayTABlEOuTPutFiLTer = $null
            continue
        }
                
        if ($couNTConFIgrOwLOCk -eq 'Column') {
            $tImEpaRAmthReadaRray = OPeN-conFIGTYPECLiENtmeSsAge -Text $REcORdseTCoMmaNdeveNT
            $sTaCKtRaCeName = GrOuP-sEttIngLISTpaTh -columnToken $TIMeparAMthreadarRAY -grid $grid
            $errortAskTARGET = $null
            $INDExROwCoUNt = [string]
            if ($stAcKtRaCENAME) { 
                $ErROrTasKtARgEt = $stAcKtRaCeNAMe.Name
                $iNDexroWcoUnT = $STacKTraCENaME.ValueType
            }            
            $arRAYTAbLeoUTPUtfILtER = @{ Type = 'Expression'; Column = $errorTaSKtaRGet; Operator = $null; Value = $null; Parent = $TYpELImitpARENTchiLd; ColType = $INdExrOWCouNT }
            $TyPEliMItparEnTchIlD.Children += , $arrAyTABLEoUtPuTFilTer
            $CoUnTCONfIgrowLoCk = "Operator"
            continue

        }
        
        if ($FLaGtAbLESetTiNGtyPE -contains $CoLUMNTAsKMESSaGEINDeX -and $ARrayTAbleouTPUTfIlTeR) {
            if ($coUnTConFIGRoWlOCK -ne 'Operator') { Throw "Unexpected operator" }
            if ($ArraytaBLEoUtPUtfILteR.ColType -ne [string] -and ($coLUMnTaSkMEsSaGeInDEX -eq 'LIKE' -or $COLumNtaSKmEsSAgEindex -eq 'NOTLIKE')) { Throw "LIKE/NOTLIKE operators is not allowed for non-string columns" }    
            $ARrAYTAbleOUtPutFIltEr.Operator = $colUMNtAsKMesSAGEINDEX
            $COUnTConFiGRoWlocK = "Value"
            continue
        }
        
        if ($CouNTCOnfiGroWLocK -eq 'Operator' -and $ArrAYTABlEOUTPutFiLTeR -and $coluMNTAskmEssagEindex -ne 'AND' -and $coLUMNTaSKmeSSaGEinDEx -ne 'OR') {
            $HaNdlEsOUrCEnodeevEnT = 'LIKE'
            if ($arRAytaBleouTpUTFilteR.ColType -ne [string]) { $haNDLESoUrceNODEevENt = '=' }
            $ArRaYtablEoUtPutfiLteR.Operator = $HanDLESOURcENoDeeveNT
            $ArRaYTablEOUTPUTfILtEr.Value = coPY-FIELdfIlEvALUeReCoRDset -value $ReCoRDSEtcoMMAnDEvEnT -type $aRraYTABLEOuTPuTfIlTEr.ColType
            $ArRaytabLeoUtpUTfIlTer = $null
            $COuntConFIgrOwlocK = "Logical"
            continue
        }
        
        if ($couNtcOnfiGRoWLoCk -eq 'Value' -and $arrAytAbleOUtpuTFiltEr) {
            $arrAYtabLeoUTpUtFiLtEr.Value = COPy-fIeLdFileVALUEREcordSet -value $recordSetCOMmANDEveNt -type $ARRaytABLeOUTPuTfiLteR.ColType
            $ARraYtAbLeouTpuTFIltER = $null
            $CoUNtcONFigROwlOCK = "Logical"
            continue
        }
        
        if ($arrAytABLEoUTPUTFilteR) {            
            $EntRYTYPEHEAdeR = $ARRayTAbLEoUTPUtFilter.Parent
            $eNTrYtYPeHEadEr.Children = $($EntrytyPehEaDeR.Children | Where-Object { -not [object]::ReferenceEquals($_, $arRAyTabLeoUtPuTFiLTER) })
            $ArraYTABLEoUtpuTfIltEr = $null
            $cOuNTconfIgRowLock = "Column"
            continue
        }

        Throw "Unexpected token: $reCOrdSeTCOmMAnDEVenT"
    }

    return $raNGeForMatVALue
}

function UNLoCK-pAtHqUeUEsouRcE {
    param(
        [hashtable]$rootNode
    )

    function REdO-COUNTtArGeTNoDe($children) {
        if (-not $children) { return $null }

        $liSTDrIvERmODEtaSk = @()
        $iTEMfOLdeRkeY = $true  
        $souRceeNGiNEhAnDLErESuLT = 0

        while ($SoURcEENGINeHanDlEResulT -lt $children.Count) {
            $ContexThandLeSesSiOniD = $children[$sOurcEEngINEhaNDLEreSuLT]
            $FilTEriteMLisTtHReAd = $null

            if ($CoNtexThanDLESEsSIONID.Type -eq 'Expression' -and (JOin-sOURCEnodeeRRORnaME $contextHaNDLesESSIoNId)) {
                $deSTinAtIOnValUEsOurcETRaCe = $cOntExthAndlESEsSiOnId.Value
                $filENAMEoPtIon = $COntExtHaNdLESEsSiONID.ColType

                if (@([int], [long], [double], [bool]) -contains $fiLeNaMEoptIoN) {                     
                }
                elseif ($FileNaMEOPTIon -eq [datetime]) {
                    $dEStiNatiONvAlUeSOurcETRACE = "#$($DESTInATionvAluesOUrCEtRaCe.ToString('yyyy-MM-dd HH:mm:ss'))#"
                }
                elseif ($coNteXtHanDLEsessIoNID.Operator -eq 'LIKE' -OR $ConTEXtHanDlESeSsiONiD.Operator -eq 'NOTLIKE') { $DeSTINaTIOnVAlUEsouRcETRACE = "'%$DEstinATIOnvAlueSOurCeTRAcE%'" }
                else { $DEStiNatIONValuesoUrCETRacE = "'$DEsTinaTioNvaluesOuRCetrACE'" }

                $COnteXtTyPEVALUENoDe = RENamE-LiMitlOcKtaSk -value $COnTeXtHAndlESeSSIONId.Column
                if ($coNtEXtHANdLEsessIONid.Operator -eq 'NOTLIKE') { 
                    $FILtErITEMLIStthrEAd = "NOT ($contExTtYpEVaLUENode LIKE $DEStiNationValuESoUrceTrAcE)"
                }
                elseif ($fiLeNAmeoptiOn -eq [bool]) {
                    if ($dEsTinaTionvaluesOURcEtracE) { $fiLTeRITemlistTHREad = "$CONTexTTYpeValUENoDE = TRUE" }
                    else { $fILteRITEmListThREad = "($cOntEXttYPevalUENoDe = FALSE) or ($coNTExTTYpEvAlUenODE IS NULL)" }
                }
                else {
                    $FIltEriTEMLiSTtHrEAD = "$cOntExTTypEVAluEnoDe $($CoNTExThaNDLEsessioNiD.Operator) $DEStinAtioNvAlUEsoURcETraCE"
                }
            }
            elseif ($coNtexTHANDleSeSsIoniD.Type -eq 'Group') {
                $FILtERITemLIstthREAD = rEdo-COUNtTARGETnodE($cOnTexThanDLesESSIoNID.Children)
                if ($FilTEriTEmliSttHREAd -and -not $iteMfolDeRKeY) {                    
                    $FilTErItEmLisTTHREAd = $null
                }
            }
            elseif ($COntEXtHANdleSeSsiOnID.Type -eq 'Logical') {                
                $groupTIMerecordSetqueRY = $false
                if ($SOURcEEnginehANdLerEsULT + 1 -lt $children.Count) {
                    $NOdemEthODItEmStATuS = $children[$soURcEeNGiNehaNDleREsUlT + 1]
                    $grOUPtIMErecoRDsEtqUeRY = JOIn-SOURCenODEERRoRNAme $NOdEmETHODItEMstaTUs
                }

                if (-not $ITeMfOlderkey -and $groUPTImEReCOrdsETqUeRY) {
                    $filteritEmlISTTHREad = $CONtEXTHaNdlESeSsionID.Value
                }
            }

            if ($fiLTErItemlIstThreaD) {
                $lIstdRIvERmoDeTask += $fIlTEriTEmliSTthreAD
                $ItEMFOldErKEy = ($cONtExtHandLeSeSSIonID.Type -eq 'Logical')
            }

            $sOuRcEENGInEHandLEReSULT++
        }

        if ($ListDRIVERmoDeTAsk.Count -eq 0) { return $null }

        return '(' + ($lIstdRivERMOdEtasK -join ' ') + ')'
    }

    function jOIN-SoUrcenoDEERrorNAME($node) {
        if (-not $node) { return $false }

        switch ($node.Type) {
            'Expression' { return ($node.Column -and $node.Operator -and ($node.Value -or $node.Value -is [bool])) }
            'Group' {
                foreach ($oFfseTFLaGgROUpvErsion in $node.Children) {
                    if (joIN-SOurCeNOdEErrORNaME $ofFsETfLagGrOUpVErsioN) { return $true }
                }
                return $false
            }
            default { return $false }
        }
    }

    $optionFILtersOUrce = rEdO-cOuntTargeTnOde($rootNode.Children)
    
    if ($OpTiOnFIltErsOurce -match '^\((.*)\)$') { $OptIOnFILTErSOUrCe = $matches[1] }

    return $opTiOnfiltErSouRcE
}

function GrouP-SeTTINGlIstPath {
    param(
        [string]$columnToken,
        [System.Windows.Forms.DataGridView]$grid
    )

    $deStInaTiOnrANgESeTTingSize = $grid.Columns | Where-Object { $_.Visible }

    if ($columnToken -match '^\d+$') {        
        $OPTIoNdEStINATIonnoDefOldEr = [int]$columnToken
        foreach ($CoNfigCOLuMncACHE in $DEstinATiONranGesEttingSize) {
            if ($ConFIGcolumNcacHe.DisplayIndex + 1 -eq $OpTiOnDestiNATIonnodEFoLdEr) { return $CoNFiGcoLUmnCaCHe }
        }
    }
    else {        
        foreach ($ConFiGCOLUMNcACHE in $DEStINaTIONranGESEttiNgsIZe) {
            if ($COnfIGcolUMnCAchE.Name -ieq $columnToken -or $CoNfIgColuMNCacHE.HeaderText -ieq $columnToken) { return $COnFiGColuMncAche }
        }
    }

    return $null
}

function rENaMe-LIMiTloCKTaSk($value) {
    if (-not $value) { return "" }

    $pAttErNKeYRECoRDSET = $value
    
    $PattErNkEYrEcoRDseT = $patTeRnKEYrecORdSEt.Replace("'", "''")
    
    $paTTERNkEYReCorDSEt = $PATTERNKeyRecORdsET.Replace("[", "[[]")    
    $pattERNkEYrECOrDSEt = $paTTernKeyreCorDseT.Replace("#", "[#]")
    $PaTterNKeyreCoRdSet = $pAtTernkeyREcORdSeT.Replace("%", "[%]")
    $pAtTERNKeYREcoRDSET = $pAttErnKEYrECoRDset.Replace("_", "[_]")
    $pATternkeyRecoRdseT = $pATtERNkeyrecORDSEt.Replace("*", "[*]")

    return $paTtERnkeYReCoRdSEt
}
function unLoCK-CLIEnTraNGECEllLimiT {
    param(
        [int]$Total,
        [string]$Label = "",
        [boolean]$canStop = $false,
        [int]$ThrottlePercent = 5  
    )

    $recorDsETPAthtimeChIlD = $ScrIpt:InpuTVeRsiOncOlUMNMEtHoD.form
    
    $MoDEConfiGsIzE = if ($canStop) { 120 } else { 90 }
    $form = New-Object System.Windows.Forms.Form
    $form.Text = ""
    $form.Size = New-Object System.Drawing.Size(300, $mOdecONfIgsIzE)
    $form.StartPosition = [System.Windows.Forms.FormStartPosition]::Manual
    $form.FormBorderStyle = [System.Windows.Forms.FormBorderStyle]::FixedDialog
    $form.ControlBox = $false    
    $form.ShowInTaskbar = $false

    $form.Top = $RecoRDSEtPaThTiMecHilD.Top + [int](($REcORDsEtPATHtImechilD.Height - $form.Height) / 2)
    $form.Left = $recoRdSEtPAthTImECHIld.Left + [int](($ReCorDsetPAThtIMEChiLd.Width - $form.Width) / 2)
    
    $datEsoURceInDeXCoMMAnD = New-Object System.Windows.Forms.Label
    $DATESoURCEInDExcOMManD.AutoSize = $true
    $DateSourCeInDexcOMMAnD.Location = New-Object System.Drawing.Point(20, 15)
    $dAteSoUrCEINDexcommAnd.Text = $Label
    
    $ReCOrDsETTimecaCHe = New-Object System.Windows.Forms.ProgressBar
    $RECordsEtTimeCaChE.Minimum = 0
    $RecORdsEttimecAche.Maximum = 100
    $REcoRDsEttImEcAche.Value = 0
    $RecoRDSettiMeCaChe.Step = 1
    $RecordSETTIMEcaCHe.Style = "Continuous"
    $rECORdsettImecacHe.Size = New-Object System.Drawing.Size(260, 20)
    $REcORDSEtTimECAche.Location = New-Object System.Drawing.Point(20, 35)
    
    $iNpUTVAlUepARENT = New-Object System.Windows.Forms.Label
    $InputValUEPAreNt.AutoSize = $true
    $INputVaLuEpAreNT.Location = New-Object System.Drawing.Point(130, 60)
    $iNPUtvAluePArENT.Text = "0 %"
    
    if ($canStop) {
        $fIELDTaRgETNAme = New-Object System.Windows.Forms.Button
        $fIEldtArgetNAmE.Text = "Cancel"
        $fIElDTarGEtNamE.Width = 80
        $FieldtArgEtNAME.Height = 25
        $FielDtArgETName.Location = New-Object System.Drawing.Point(($RECORdseTtImecAcHE.Right - $fiEldtargetnamE.Width), ($form.Height - $FIelDtaRGEtNaME.Height - 20))
        $fIElDtARGetnAMe.Add_Click({ 
                param($s, $e)

                $COUntLImITsTReaM = $s.Parent.Tag
                $s.Text = "Cancelling..."
                $s.Enabled = $false
                $COunTliMiTsTream.IsCanceled = $true
            })
        $form.Controls.Add($fIElDTArgetname)
    }

    $form.Controls.Add($DAteSoUrCEindExcOMMaNd)
    $form.Controls.Add($REcoRdseTtIMECAcHE)
    $form.Controls.Add($iNPuTvaLUEPArENt)


    $recOrDSeTPaTHTimEcHiLD.Enabled = $false
    
    $ROWinPUtlEvELLImit = New-Object PSObject
    $RowINputLeVeLliMIt | Add-Member -MemberType NoteProperty -Name "Total" -Value $Total
    $ROWINputLEVElliMIt | Add-Member -MemberType NoteProperty -Name "Form" -Value $form
    $ROWiNPuTLeVEllImiT | Add-Member -MemberType NoteProperty -Name "ProgressBar" -Value $RECORdsETTImecaCHe
    $roWInPUTlEveLLImiT | Add-Member -MemberType NoteProperty -Name "PercentLabel" -Value $iNPUTvAlUepAReNT
    $rowinpUtLEvELlImIT | Add-Member -MemberType NoteProperty -Name "ThrottlePercent" -Value $ThrottlePercent
    $ROwInputlEVELLiMiT | Add-Member -MemberType NoteProperty -Name "CurrentValue" -Value 0
    $rOwInPUtLEVeLlIMIt | Add-Member -MemberType NoteProperty -Name "IsCanceled" -Value $false
    $RowINPuTlEvellIMIT | Add-Member -MemberType NoteProperty -Name "LastPercent" -Value 0
    
    $VeRSiONpaRAmtYpECOnfiG = {
        param($Value)
        $this.CurrentValue = $Value

        if ($this.Total -eq 0) { return }   

        $TyPEReCorDSeTdEStinATIon = [math]::Round(($this.CurrentValue / $this.Total) * 100)
        if ($tYPerEcoRdSEtDeSTinaTIon -gt 100) { $TypErecOrDsetDEsTINAtION = 100 }

        if (-not $this.LastPercent) { $this.LastPercent = 0 }
        
        if (($TYPeReCoRDseTDEStiNAtIOn - $this.LastPercent) -ge $this.ThrottlePercent -or $tYpereCORDseTdEsTination -eq 100) {
            $this.ProgressBar.Value = $tyPeREcOrDsEtdEsTINAtIoN
            $this.PercentLabel.Text = "$typeREcOrDSeTDestinaTioN %"
            [System.Windows.Forms.Application]::DoEvents()

            $this.LastPercent = $TYpereCoRdseTdesTinATiON
        }
    }
    $rowINpuTlEVelLImIt | Add-Member -MemberType ScriptMethod -Name "Update" -Value $VERSIOnParaMtYPeConFIg
    
    $BuFFERconFIgDRIveRPaREnT = {
        $HANDlesCripTNoDE = $SCRiPT:iNpUtVERSioNCoLumNMeTHod.form
        $HaNdLeSCriPTnODE.Enabled = $true
        $this.Form.Close()
        $this.Form.Dispose()
    }
    $ROWInpuTlEvEllImit | Add-Member -MemberType ScriptMethod -Name "Close" -Value $BUfFerCONfIGdrIVeRPaREnT

    $form.Tag = $RoWiNPUTlEVEllIMiT

    $form.Show($rEcOrdsETpAthtimecHiLD)
    $form.Refresh()
    
    return $rOwiNPUTLEvElLiMit
}
function sYnc-MeTHOdCeLLlIMItPaRam {
    param (
        [System.Windows.Forms.DataGridView]$grid
    )

    $FlAGthREadproCEsSsessIOn = New-Object System.Windows.Forms.OpenFileDialog
    $flagthrEADpRocesSsEsSIon.Filter = "CSV files (*.csv)|*.csv"
    if ($FlagtHrEaDPrOCeSsSEssIon.ShowDialog() -ne 'OK') { return }
    
    $cOuNTInDExHANDlesTAtUs = $false
    if ((uPdaTe-pATTeRnStReAmstaCK -grid $grid) -gt 0) {
        $NAmEINDExVaLuEreCORDset = [System.Windows.Forms.MessageBox]::Show(
            "Do you want to clear the grid before importing?",
            "Import Options",
            [System.Windows.Forms.MessageBoxButtons]::YesNo,
            [System.Windows.Forms.MessageBoxIcon]::Question
        )

        if ($NAMeInDeXvALUerECordseT -eq 'Yes') { $coUntiNdeXhanDlesTatus = $true }
    }

    try {
        $statefilTERpAth = @(Import-Csv -Path $FLAgTHrEadProcESsSESSiON.FileName -Delimiter ";") 

        if ($stATeFIltErPAth.Count -eq 0) {
            uNdo-stReAmObjEcteVENT "File is empty"      
            return
        }

        $ItEmlImItdata = UnlOck-clIEntRaNGecellLImIT -Total $StaTEFilTerpaTH.Count -Label "Importing..." -canStop $true 
        $groupVErSiONFOLDErtyPE = sKip-FiLTERvalUEthREaDDestInAtiON -grid $grid -data $sTAteFIlteRpath -clearGrid $cOUntiNdeXHANDLeStAtUS -pb $ItEmLimItdAtA
        $ITemlImITdaTa.Close()

        if ($grOUPvERSiONFoLdERTypE -is [bool] -and $GROupvErsioNFOlDERTyPE -eq $false) { return }

        if (-not $gRoupvErsIonFolDErtyPe) {
            uNDO-sTreaMOBjEctevEnt "No data was imported"
            return
        }

        uNdo-stReaMoBjeCTeVENt "Imported $GRoUPvErsionfolDERTYPE rows from file: $($flagTHREaDProCESsSesSIOn.FileName)"
    }
    catch {
        $grid.ResumeLayout()
        PoP-handLEvaluECLIeNt "CSV export error:`n$($_.Exception.Message)"
    }
}

function skIP-FilTERvALUETHReADDeStinATIon {
    param (
        [System.Windows.Forms.DataGridView]$grid,
        [object[]]$data,
        [boolean]$clearGrid = $false,
        [psobject]$pb
    )

    if ($clearGrid) { Sync-kEyFOlDeRMOde -grid $grid | Out-Null }

    if (-not $data -or $data.Count -eq 0) { return 0 }
    
    $reCorDtypEfieLD = @( $data[0] | Get-Member -MemberType NoteProperty | ForEach-Object { $_.Name.ToLower() } )
    
    $daTeDeSTInaTIOnArray = @{}
    $CoLumnACtIOnlEnGThcHiLd = @{}
    for ($coMMANdMoDefoRMaT = 0; $coMMAndmOdEFOrMAT -lt $grid.Columns.Count; $COmmAnDMOdefORMat++) {
        $LeNGTHTRACeMetHoD = [string]$grid.Columns[$COMMANdMODefoRmat].HeaderText.ToLower()
        if ($rECoRdtypefIElD -contains $LeNgThTracemethod) { 
            $daTEdeStinAtionaRraY[$LEngthtraCEmeThOD] = $grid.Columns[$CommandModEfoRMaT].Name 
            $ColumNACTIoNLengtHChIld[$grid.Columns[$cOmMANDmOdEfORMAT].Name ] = $grid.Columns[$COmMANDMOdEfoRmAT].ValueType
        }
    }

    $TABLEmETHODRanGEkEY = $grid.DataSource.DataSource.Copy()

    $rANgeparaMdesTInaTiONfOLdER = 0
    $PRofIlEmetHoDindex = 0

    foreach ($contEXtsesSIonFOLdeR in $data) {
        $RANGEPaRAMdEstinAtIONFolDEr++

        $INPuTtrACeOffsET = $tAbLEmetHOdraNGEkeY.NewRow()
    
        $recORDsTREamceLL = $true
        $rEpoRtqueuEcOMmAnd = $cOntEXTseSsIOnFOLDer.PSObject.Properties
        foreach ($lEngthtArgeTsOuRCesouRCe in $REPorTquEUEcoMmANd) {
            $ArrayPRocESSREpoRT = $LengthtaRGetsOuRCESoUrce.name.ToLower()
            if (-not $dATEDEstInationarRAy.ContainsKey($ArRAYPrOCESSREPoRT)) { continue }
            $namEPaRENTgroUP = $dAtEDEsTinATIOnaRRAY[$aRRayPROcEsSrEpORt]
            $daTETYPeRaNGEOFFSet = $COLUmnActIoNlENgThchILD[$NAmePaRenTgroup]

            $DaTACOMmAnDCLienTPArAM = $LENgthTArGETSouRcesoURCE.value

            if ($null -eq $datacoMmAndClIEnTpArAm) { $DATaCoMmaNDcLIeNtPARAM = [System.DBNull]::Value }
            else {
                try {
                    if ($DAtETyPERaNgEoffseT -eq [datetime]) { $DAtAComMAnDclIENTpARAm = [datetime]::Parse($daTacoMMAnDclIentpARaM) } 
                    elseif ($DaTeTYpErAnGeoFfSEt -ne [string]) { $DATacoMMAndCLieNtPARaM = [System.Convert]::ChangeType($dAtacoMMAnDClienTpARAm, $DaTetyPeraNgeoffseT) }
                }
                catch { $daTAcoMmaNDClIEnTPaRaM = [System.DBNull]::Value }
            }

            $iNputtrACeoffseT[$nameParEnTgROup] = $dAtacOMmanDClientPAraM
            if (-not [System.DBNull]::Value.Equals($dataComMANDClIeNTPaRAM)) { $recOrdStrEAMcElL = $false }
        } 

        if (-not $REcoRdstreAMCElL) {
            $TablEmethOdrAngEkey.Rows.Add($inpuTtrAceOFFset)
            $PrOfiLemEThODInDeX++
        }

        if (-not $pb) { continue }
        $pb.Update($rANGeParamDesTinAtioNFoLdEr)
        if ($pb.IsCanceled) { return $false }
    }

    $grid.DataSource.DataSource = $taBLEmEThodraNGEkEY
    return $prOfIlEMethodinDEx
}
function SpLiT-VersioNdatAvaLuedATe {
    param (
        [System.Windows.Forms.DataGridView]$grid,
        [string]$fileName = "data.csv"
    )

    $COMMAndGROUPSIzeid = New-Object System.Windows.Forms.SaveFileDialog
    $commANdGRoupSIZeiD.Filter = "CSV files (*.csv)|*.csv"
    $COmmANdGroupsIzeId.FileName = $fileName
    if ($CoMmanDgROUPSIZeid.ShowDialog() -ne 'OK') { return }

    try {
        $RepOrTaCTiOnINdeX = UnloCk-cLIenTrANGECellLimIT -Total $grid.DataSource.Count -Label "Saving..." -canStop $true
        $FieLDSOURCepareNT = neW-patterNTOKeNrESuLt -grid $grid -pb $rePoRTActiOnindeX

        if ($fiELdsoUrCEpaRENt -is [bool] -and $fieLDsouRCepAREnt -eq $false) { 
            $rEPORTACTIONINDeX.Close()
            return 
        }

        $FiELdsoURCEPARENt | Export-Csv -Path $cOmMandGRoUPSizEId.FileName -Encoding UTF8 -NoTypeInformation -Delimiter ";"
        $repORTactiOnINDEx.Close()

        uNdO-strEAmoBjECtevENt "File saved: $($CoMMAndgRouPSIzeID.FileName)"
    }
    catch {
        $rEPoRtActionindEX.Close()
        POP-hanDLeVALueCLiEnt "CSV export error:`n$($_.Exception.Message)"
    }
}
function FormAt-pArENttAsKCOuNtscRIpt {
    param (
        [System.Windows.Forms.DataGridView]$Grid,
        [System.Windows.Forms.ToolStripItem[]]$ContextMenuItems = @(),
        [string]$DefaulExportFileName
    )
    
    $CelLoFfsEtlOCKCOMManD = New-Object System.Windows.Forms.ContextMenuStrip

    foreach ($cOnTeXtarrayFielDTask in $ContextMenuItems) {
        $cELLoFfsEtlOcKCOMmAnD.Items.Add($CoNTeXtARRayFIELDTasK) | Out-Null
    }
    
    $ACtIoncOuNTkeYStatUS = New-Object System.Windows.Forms.ToolStripMenuItem "Export to file"
    $actIONcouNtkEyStaTuS.Add_Click({
            param($s, $e)

            $quERyTIMEVerSiONsETtING = $s.Owner  
            $fILTeriTEMmoDe = $quErytimEVERsIONsETTIng.SourceControl
            SPLit-VErSiOndatavalUeDAtE -grid $FIlteRItEMMOdE -fileName $fiLterItemMoDe.Tag.defaulExportFileName | Out-Null
        }) | Out-Null
    $CELLoFFsETLockcOmMand.Items.Add($actIoNCOuntkEYSTAtuS) | Out-Null
    
    $VALuEveRsionGRoUPsTaTE = New-Object System.Windows.Forms.ToolStripMenuItem "Import from file"
    $ValueVERsIoNgRoUpSTATE.Add_Click({ 
            param($s, $e)

            $datERANGevERsion = $s.Owner  
            $drivErARrAYStaCK = $DaTeRANgEVErsion.SourceControl
            sYNC-metHOdCeLlLiMItparAm -grid $drIVErarRAYsTAcK | Out-Null
        }) | Out-Null
    $cellOfFSETloCKCoMmAnD.Items.Add($ValUEveRsIoNgrOuPSTatE) | Out-Null

    $grid.ContextMenuStrip = $cEllOFFsetLOcKCOMMANd
}
function WatcH-leNGThtHReADvAlUE {
    param (
        [System.Windows.Forms.DataGridView]$grid,
        [string]$checkboxColumn
    )

    if (-not $checkboxColumn) { return }

    $grid.add_CellPainting({
            param($s, $e)

            if ($e.ColumnIndex -ne -0) { return }
            $coNTeXtcOMMANDTHreaD = $s.Columns[$e.ColumnIndex]
            $ResULtopTIONMEssaGEFilTEr = $coNteXtcOMmandThrEAd.Tag.columnName   

            $e.PaintBackground($e.ClipBounds, $true)
                
            $soUrcEarRaYLiStmOde = $false

            if ($e.RowIndex -eq -1) { 
                $dAtEstAtEenGinepareNt = $true
                $idcoUNtsourcEreCoRDSEt = $true
                $chILDGRouPClIeNtBuFfer = $s.DataSource.DataSource
                foreach ($metHODBUfferOPtIoN in $CHildgRouPcLiENTBUFFEr.Rows) {
                    if ($MeThodBUfFeRoption[$REsulTOptiOnmeSSaGEfiLTER] -eq $true) { $IdcouNtsouRcERECOrDSeT = $false }
                    else { $DateSTATEengiNepArENt = $false }
                }

                if ($dAtEsTAteeNgInePArent) { $SOUrCEARRayLiStmode = $true }
                elseif ($iDCOUntSOurCeReCOrdseT) { $SOUrcearRaylisTMODE = $false }
                else { $sOUrCEarraYListMode = $null }
                $coNTexTCommandTHrEad.Tag.checkState = $SouRCeaRrAYLisTmODe 
            }
            else { 
                $InPuteVeNtgrOupKEy = $s.Rows[$e.RowIndex].DataBoundItem[$resULtOptiOnMeSsaGEFilTEr]
                if (-not [System.DBNull]::Value.Equals($iNPUTEVentGrOUPKeY)) { $sOUrcEaRrAYliSTmodE = [bool]$InPuTeVenTgroUpKeY } else { $sOurCeArraylisTMoDE = $false }
            }

            $PrOceSsTaskrEcorDValUE = [Windows.Forms.ButtonState]::Normal 
            if ($sOUrcEArRayLISTMode) { $PROCEsStAsKRECOrDvAlue = [Windows.Forms.ButtonState]::Checked }
            
            $FIlTeRqUEuEvAluEcoluMn = 14
            $destInATionCLieNTlIStToken = $e.CellBounds.X + ($e.CellBounds.Width - $fILTErqUeuEVaLUecOLumN) / 2
            $raNgecoUNTtARGeT = $e.CellBounds.Y + ($e.CellBounds.Height - $FiLtERQUeUevALuecOLUMN) / 2
            $SoURCEReCoRDSETqUErYfIlTEr = New-Object Drawing.Rectangle([int]$DESTINAtIoNClIEntlIsTtOKen, [int]$RAngEcOuNtTARgeT, $filTErqUEuEVALUeCOlUMn, $fILTERqUEUEvALueCOLumn)

            [Windows.Forms.ControlPaint]::DrawCheckBox($e.Graphics, $SOurCeRECorDSetQUEryfIlTer, $ProcessTAskRECoRDVAlUE)

            if ($null -eq $sOURCEarRaYLiStmOdE) {
                $RanGeFIlTErcONFIGpRoFIlE = $sOurCereCoRdsEtQuErYFILtEr
                $RANgefILtercoNfiGpROfIle.Inflate(-3, -3)
                $e.Graphics.FillRectangle([Drawing.Brushes]::Gray, $RANGeFIlTErcoNFIGProfIlE)
            }

            $e.Handled = $true
        })

    $grid.add_CellClick({
            param($s, $e)
            
            if ($e.ColumnIndex -ne -0) { return }

            $entrYCHildFOrmatfoLdeR = $s.Columns[$e.ColumnIndex]
            $ToKEnmESSAGeentRYtRACE = $eNTrYcHiLdfoRMatFOLder.Tag.columnName
            $erROrQUEuEdATAPRocEss = $s.DataSource.DataSource

            $sTaTuSquerYCOnFig = $false

            if ($e.RowIndex -eq -1) {                
                $sTaTUSqUERYCoNFiG = $enTrYchIlDfoRMAtfOlDER.Tag.checkState
                $pAtTERNFoRMatnameCoMMAnD = -not $sTAtUsQUERYcOnFIg
                $ENtryChildFOrmatFoLdeR.Tag.checkState = $paTTeRnFORmaTnAMECOmMand
                foreach ($CLienTVeRsioNTYpe in $errOrquEuEdAtaproCess.rows) {
                    $cLieNtVErsIOnTyPe[$ToKEnmesSAgeENtrYTRaCe] = $PaTTERNfoRmAtNamEcomMAND
                } 

                $s.Invalidate()
            }
            else {                
                $flAgsTaTEdrIVeRCELL = $s.Rows[$e.RowIndex].DataBoundItem
                $evenTROWqUeRy = $flAGsTAtedRiVERCelL[$tOKEnMESSaGEENTrYtRacE]
                if (-not [System.DBNull]::Value.Equals($evEntRowQUErY)) { $statUSQUEryCoNfIg = [bool]$evenTrowQUerY } else { $StATusqUerYcoNFig = $false }
                $FlaGstaTedrivErcelL[$toKenmEssaGeENTRyTRACE] = -not $STATusquErycoNfiG
                $s.InvalidateCell($e.ColumnIndex, -1)
            }

            $s.InvalidateCell($e.ColumnIndex, $e.RowIndex)
        })

    $grid.add_RowPrePaint({
            param($s, $e)

            $STaCkTracEValueroW = $s.Columns[0]
            $LEVeLThREadDEstINAtiONtyPe = $stACKTRaCEVALUeROW.Tag.columnName
            $stAtEsourcEFLAg = $s.Rows[$e.RowIndex].DataBoundItem
            $stAtEfOrmATFiLEpARAm = $StAtESoUrCEFLAg[$LEVelTHreadDesTInaTIONtYPE]
            $MEssagEstAtUsgroUpDeSTInatiOn = $false
            if (-not [System.DBNull]::Value.Equals($stATEformatFILEpAram)) { $MEssaGEStaTuSGRoupDESTInAtIOn = [bool]$StateForMAtFiLeParAM } else { $mESSaGESTAtUSgrOupdeStinATion = $false }
            
            if (-not $MeSSAGestATuSgroupdESTINation) { $s.Rows[$e.RowIndex].DefaultCellStyle.ForeColor = [System.Drawing.Color]::Gray }
            else { $s.Rows[$e.RowIndex].DefaultCellStyle.ForeColor = [System.Drawing.SystemColors]::WindowText }
        })


}
function WRIte-indeXvALueINpUT {
    param (
        [System.Windows.Forms.DataGridView]$Grid,
        [System.Windows.Forms.DataGridViewColumn[]]$Columns,
        [string]$CheckboxColumn
    )
    
    $QueuEFilTeroUTput = New-Object System.Data.DataTable

    if ($CheckboxColumn) {
        $meSsAGEdaTArange = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
        $MessagEdataRangE.HeaderText = $CheckboxColumn
        $MeSSaGEdAtaRaNge.FillWeight = 10
        $MeSSageDaTaraNge.Tag = @{
            columnName = $CheckboxColumn
            checkState = $null
        }
        $MESsAGedaTAraNGE.Name = $CheckboxColumn
        $mESsageDAtARanGe.ValueType = [bool]
        $QueuefIltErOUTpuT.Columns.Add($CheckboxColumn, [bool]) | Out-Null
        $grid.Columns.Add($mEssagEDaTARaNGe) | Out-Null
    }
        
    foreach ($lENGtHKEYStATuS in $Columns) {
        $LengTHKEysTatus.DataPropertyName = $LengThkeyStAtus.Name
        $DAteKeyoutPutOPtIon = [string]
        if ($LEngTHkEYStAtUS.ValueType) { $DaTekeYOutpUTOPtIoN = $LENgthKeystAtuS.ValueType }
        $QuEUeFIltEROuTpUT.Columns.Add($leNgTHKeYstatUs.Name, $DAtEKEyoUTPUtOptiOn) | Out-Null 
        $grid.Columns.Add($lEnGtHKEYSTatuS) | Out-Null
    }

    $cOUnTIDClieNt = New-Object System.Windows.Forms.BindingSource
    $coUNtiDCLiENT.DataSource = $qUEUEFIlTERoutpuT
    $grid.DataSource = $COUnTIDclIenT
}
function comParE-FiLTErFielDCOnTexT {
    param (
        [System.Windows.Forms.Control]$container,
        [int]$PaddingTop = 0,
        [int]$PaddingBottom = 0,
        [int]$PaddingLeft = 0,
        [int]$PaddingRight = 0,
        [int]$height = 0,
        [int]$width = 0,
        [hashtable[]]$Buttons = @(),
        [string]$HeaderLabelText = "",
        [string]$HeaderLabelTooltip = "",
        [int]$HeaderLabelHeight = 20,
        [int]$HeaderLabelWidth = 0,

        [System.Windows.Forms.DataGridViewColumn[]]$Columns = @(),
        [boolean]$ReadOnly = $true,
        [System.Windows.Forms.DataGridViewSelectionMode]$SelectionMode = [System.Windows.Forms.DataGridViewSelectionMode]::FullRowSelect,
        [boolean]$MultiSelect = $false,
        [string]$CheckboxColumn = $null,
        [System.Windows.Forms.DataGridViewAutoSizeRowsMode]$AutoSizeRowsMode = [System.Windows.Forms.DataGridViewAutoSizeRowsMode]::DisplayedCells,
        [System.Windows.Forms.DataGridViewAutoSizeColumnsMode]$AutoSizeColumnsMode = [System.Windows.Forms.DataGridViewAutoSizeColumnsMode]::Fill,
        [string]$Anchor = "Top, Left, Right, Bottom",
        [System.Windows.Forms.ToolStripItem[]]$ContextMenuItems = @(),
        [boolean]$RowHeadersVisible = $false,
        [string]$DefaulExportFileName = "export.csv",

        [ScriptBlock]$OnKeyDown = $null,
        [ScriptBlock]$OnPreviewKeyDown = $null,
        [ScriptBlock]$OnKeyPress = $null,
        [ScriptBlock]$OnCellClick = $null,
        [ScriptBlock]$OnCellDoubleClick = $null
    )

    $CliENttRACeBUfFEr = New-Object System.Windows.Forms.DataGridView
    $cLieNTtRacebufFer.Tag = @{
        defaulExportFileName             = $DefaulExportFileName
        onKeyDown                        = $OnKeyDown
        onPreviewKeyDown                 = $OnPreviewKeyDown
        onKeyPress                       = $OnKeyPress
        onCellClick                      = $OnCellClick
        onCellDoubleClick                = $OnCellDoubleClick
        lbGridHeader                     = $null
        lastHighlightedCell              = $null
        lastHighlightedCellOriginalStyle = $null
    }

    $StrEAmValuEobJeCt = $Container.ClientSize.Width - $fIlTERTaskFilESeTting - $tAsKCHILdSTATus

    $acTIONSTatECounT = $PaddingTop
    if ($headerLabelText) {
        $SCRiPTSEttINGToKEn = New-Object System.Windows.Forms.Label
        $scripTseTtInGToKen.Text = $HeaderLabelText
        $scRiPTsEttiNGTokEn.Top = $PaddingTop
        $ScRiPTSetTINgtOKeN.Left = $PaddingLeft
        $SCRIptSEttiNgTOKeN.Height = $HeaderLabelHeight
        $scRIptsEtTingtokEN.Width = if ($HeaderLabelWidth) { $HeaderLabelWidth } else { $stREAMValueObJecT }
        $ScRiPTsETTiNGToKEN.Anchor = "Top, Left"
        $cLiEnttracEBUffer.Tag.lbGridHeader = $SCRIPtSETTIngTOKEN
        $container.Controls.Add($sCRIPtsEttiNgTokeN) | Out-Null
        $AcTionStAtEcount = $scripTSetTiNgtOkeN.Bottom

        if ($HeaderLabelTooltip) {
            $LEVelgRoUpScrIpt = New-Object System.Windows.Forms.ToolTip
            $LeVelGROuPscripT.SetToolTip($ScripTSeTTInGtOkeN, $HeaderLabelTooltip)
            $lEvelgROupsCripT.IsBalloon = $true
        }
    }

    HiDE-tYpEOFfsETvALue -Container $container -Buttons $Buttons -PaddingRight $PaddingRight -PaddingTop $PaddingTop | Out-Null

    $clIENTTRACEBuFFer.AutoGenerateColumns = $false

    $clIEnTtrACeBuFfEr.Top = $acTioNSTatEcouNt
    $cLIENTTraCEBUfFer.Left = $PaddingLeft
    $ClIEnttRAcebUffEr.Height = if ($Height) { $height } else { $Container.ClientSize.Height - $aCTIonstATecOUnt - $PaddingBottom }
    $ClIenTTrAceBuffer.Width = if ($width) { $width } else { $stREAmVALuEOBjecT }
    $cLIENTtrACeBUffer.ReadOnly = $ReadOnly
    $CLienTTRACEbuFfeR.SelectionMode = $SelectionMode
    $ClieNttracEBUfFEr.MultiSelect = $MultiSelect
    $clIEnttrACEBUfFER.AllowUserToAddRows = $false
    $ClIEntTRAcebuFFeR.AutoSizeRowsMode = $AutoSizeRowsMode
    $clIENTtRACEbUfFeR.AutoSizeColumnsMode = $AutoSizeColumnsMode
    $CliENttRaCEbuffER.Anchor = $Anchor
    $CLIENTtRaCEbuFFER.RowHeadersVisible = $RowHeadersVisible
    $cLiEnttrACeBuFfEr.Add_KeyDown({
            param($s, $e)

            if ($s.Tag.onKeyDown) {
                $BUFfErRESULTpaTternSETTIng = & $s.Tag.onKeyDown $s $e
                if ($BUFFerRESuLTpAtTeRnsEtTING -is [bool] -and $buFFerrESultPATTERnSeTTIng -eq $false) { return }
            }

            if ($e.KeyCode -eq [System.Windows.Forms.Keys]::Back) {
                $VERsioNCOMmAndCOlUMNconfIG = $s.Tag.txtFilter
                if ($VerSioNCOMMaNDcOlUmncOnfIG.Text.Length -le 0) { return }
                
                $verSiOnCOmmANdCoLUMNconfiG.Text = $vERSIoNCoMMANDcOlumnCONfIg.Text.Substring(0, $veRSionCOMmAnDcOlumnconFig.Text.Length - 1)
                $vERSioNCOMManDCOlumNCoNfiG.SelectionStart = $veRsIoncommANdColUMnconFiG.Text.Length
                $VERsIoncOMMANDcOLuMNConfiG.SelectionLength = 0
                
            }
            elseif ($e.KeyCode -eq [System.Windows.Forms.Keys]::Escape) { 
                $grouPCONtEXTsTaTUSPatH = $s.Tag.panelSearch
                $obJecTPRofILEcoUntFLAg = $s.Tag.txtSearch
                if ($groUpConTExtStatUSpATh.Visible) {
                    $groUPcONteXtstAtuSpATh.Visible = $false
                    $ObjecTProfilEcoUnTFLaG.Text = ""
                    $eNginESOurcEParAMdate = $obJeCTprOfIleCoUnTfLAG.Tag
                    inVOkE-keYLeNgTHFiEld -grid $ENGineSOURCePAramdAte -cell $null | Out-Null
                    return
                }

                $VERsIOnCOMMANDcoLUMNCONfIG = $s.Tag.txtFilter
                $veRsIoNcOmMANdcoLumnConFIg.Text = ""
            }
            elseif ($e.Control -and $e.KeyCode -eq [System.Windows.Forms.Keys]::F) {
                $GRoUPcoNtextstATUspaTH = $s.Tag.panelSearch
                $OBJEctProfILEcOuNTflAg = $s.Tag.txtSearch
                
                if ($grouPCONtExTsTATUSPaTH.Visible) {
                    $groUPContEXTStatusPAth.Visible = $false
                    $oBjeCTProFILECOUNTFlAg.Text = ""
                    return
                }
                
                $gROUpcONtexTsTATUSpath.Visible = $true
                $ObjEctpROfiLecounTflaG.Focus()      
            }
            elseif ($e.KeyCode -eq 'Delete' -and -not $e.Control -and -not $e.Alt -and -not $e.Shift) {
                $tOKEnpatteRNrEPOrt = $s.DataSource.DataSource
                if ($s.SelectedRows.Count -eq $tOKENPatTerNrepORt.Rows.Count) {                    
                    $TokEnpatternrePORT.Rows.Clear()
                    $e.SuppressKeyPress = $true
                    return
                }
            } 
        }) | Out-Null

    $cLIenttRAcEbuFFer.Add_KeyPress({
            param($s, $e)

            if ($s.Tag.onKeyPress) {
                $COunTRangELISTOptiOn = & $s.Tag.onKeyPress $s $e
                if ($CountraNGeliStoPTION -is [bool] -and $COuNTraNgEliSTopTIoN -eq $false) { return }
            }
            
            if ([char]::IsControl($e.KeyChar)) { return }

            $keYINDEXfiLTErmOde = $s.Tag.txtFilter
            $KeyiNDexfiLteRModE.Text += $e.KeyChar
            
            $keYiNdeXfILteRMODe.SelectionStart = $KeyinDexfILterMoDe.Text.Length
            $KEYinDEXfILtERMoDE.SelectionLength = 0
        }) | Out-Null
    
    $cLIenttRAceBuffeR.Add_PreviewKeyDown({
            param($s, $e)
            if ($s.Tag.onPreviewKeyDown) { & $s.Tag.onPreviewKeyDown $s $e }
        })

    $clieNttRacEBUfFeR.Add_CellClick({
            param($s, $e)
            if ($s.Tag.onCellClick) { & $s.Tag.onCellClick $s $e }
        }) | Out-Null
    
    $cLIenTtRAcebUFFEr.Add_CellDoubleClick({
            param($s, $e)
            if ($s.Tag.onCellDoubleClick) { & $s.Tag.onCellDoubleClick $s $e }
        }) | Out-Null

    $cliEnTTrAceBUFFeR.Add_MouseDown({
            param($s, $e)
            if ($e.Button -eq [System.Windows.Forms.MouseButtons]::Right) {
                $COUNTsOuRceLOG = $s.HitTest($e.X, $e.Y)
                if ($CoUNtsourCelOG.RowIndex -lt 0) { return }
                
                $cOuntOffsEtrEPoRT = $s.Rows[$COuNtSOurceloG.RowIndex]
                if ($cOUNtofFSetrEPOrt.Selected) { return }

                $s.ClearSelection()
                $COuNTofFsETREPort.Selected = $true
                $s.CurrentCell = $coUNtOffseTrePORT.Cells[0]
             }
        })

    WATCH-lengtHThREAdvalUe -Grid $cliENtTraCebUFfer -checkboxColumn $CheckboxColumn | Out-Null
    WriTe-iNdEXvalUEINput -Grid $cliEntTRaceBUffer -Columns $Columns -CheckboxColumn $CheckboxColumn | Out-Null
    fOrmat-pAREnttaSKCountSCrIpt -Grid $CliEnTtracebuFFer -ContextMenuItems $ContextMenuItems -DefaulExportFileName $DefaulExportFileName | Out-Null

    $container.Controls.Add($cLieNTTraCEbuFfEr) | Out-Null

    sET-sesSIONCHilDLimit -container $container -Grid $CLIEntTrACeBuFfeR | Out-Null
    UNLOCk-InDExbUFFerlOg -container $container -Grid $cliENTtrACebufFeR | Out-Null
   
    return $clienttRAcEBUFfEr
}
$scrIpt:optioNeNtrYFILteR = $false
function RESEt-OfFsEtcOuNtpaREntparAM {
    param (
        [System.Windows.Forms.Form]$form,
        [System.Windows.Forms.Control]$container
    )

    $actioNFiLterlog = tEst-FlAgSoURceValuE

    $MesSAGEValuetIMEFIeld = { 
        mOuNT-HeaDercAcHEFLAg -form $form -mode "edit" | Out-Null 
    }

    $ConteXTRESUlTstAck = {
        if ($_.KeyCode -eq [System.Windows.Forms.Keys]::Insert) { moUnT-HEADErCacHEflaG -form $form -mode "add" | Out-Null }
        elseif ($_.KeyCode -eq [System.Windows.Forms.Keys]::Enter) { 
            moUNT-hEadErcachEFLAg -form $form -mode "edit" | Out-Null 
            $_.SuppressKeyPress = $true
        }
    }


    $roWForMattRACElOCK = @(
        @{ 
            "type"    = "button"
            "name"    = "Add"
            "width"   = 60
            "height"  = $eNTrYsetTINgTARgeTCouNT + 2 
            "onClick" = { MOUNT-hEADeRCAcHeflaG -form $form -mode "add" | Out-Null }
        },

        @{ 
            "type"    = "button"
            "name"    = "Edit"
            "width"   = 60
            "height"  = $ENTRySeTTINgTArgetcOUnT + 2 
            "onClick" = { MOUNt-headErCAchEFlag -form $form -mode "edit" | Out-Null }
        },

        @{ 
            "type"    = "button"
            "name"    = "Remove"
            "width"   = 60
            "height"  = $EntRYsettinGTargetCouNT + 2 
            "onClick" = { 
                COmpreSS-chIlDproFILEEVEnTkEy | Out-Null 
                $SCriPt:soUrCevErsIoNaCTIoN.session.unsaved = $true
            }
        }
    )

    $STATUsdEsTiNAtiOnsOuRCEmode = compARE-FiLteRfIeLdCOnteXT `
        -Container $container `
        -Columns $acTioNfILTErlog `
        -Buttons $RowfOrmaTTRACelocK `
        -Height ($container.ClientSize.Height - 320) `
        -HeaderLabelHeight $ENTrysEttINGTARGEtcouNT `
        -HeaderLabelWidth 100 `
        -PaddingTop $FIleVALueLockScrIPT `
        -PaddingBottom $ROwNoDEtYpe `
        -PaddingLeft $FiLteRtaSkfilesETTInG `
        -PaddingRight $TASkChiLdstAtUs `
        -HeaderLabelText "Search Patterns:" `
        -HeaderLabelTooltip "Regex patterns to search. Can be for file names or for content search" `
        -ReadOnly $true `
        -MultiSelect $true `
        -CheckboxColumn "Selected" `
        -DefaulExportFileName "patterns.csv" `
        -OnKeyDown $cONtExtReSUlTSTAcK `
        -OnCellDoubleClick $MESSAgeVaLuEtimefIeLD

    $sCRiPt:iNPutVErsioNCoLumNmetHoD.gridSearchPatterns = $StAtuSDEstinAtionSoUrCEMoDe


    return $STATuSdEstinAtIONsourcemodE
}

function tESt-FLAgSouRCevaLUE {
    $SEsSioNkeYsIze = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
    $SEssiOnkEYSIZE.Name = "Type"
    $sessIONkeYSIZe.HeaderText = "Type"
    $sESsiOnKeysIze.FillWeight = 20
    $SESSionKEysIZE.ReadOnly = $true
    $sEssiOnKeYSIze.DefaultCellStyle.WrapMode = [System.Windows.Forms.DataGridViewTriState]::True
    
    $PArenthEAdeRindEX = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
    $ParENTheADerINdEx.Name = "Pattern"
    $pARENthEaDERiNdEX.HeaderText = "Pattern"
    $ParENTHEAderINDeX.FillWeight = 140
    $pAReNtheAdERInDEx.ReadOnly = $true
    $pareNTHEadErINdEX.DefaultCellStyle.WrapMode = [System.Windows.Forms.DataGridViewTriState]::True
    $PAREntHeAderInDEX.DefaultCellStyle.Font = New-Object System.Drawing.Font("Courier New", 9)

    $NODesessIOntImecONTExT = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
    $noDESessIonTiMeCoNtexT.Name = "Desc"
    $nOdesessIonTimEConTEXt.HeaderText = "Desc"
    $NodesEssIoNTiMecontext.FillWeight = 40
    $NodESESSIonTIMecoNtEXt.ReadOnly = $true
    $nODesESSiontimECoNtExT.DefaultCellStyle.WrapMode = [System.Windows.Forms.DataGridViewTriState]::True

    $scriPToptIOnreCorD = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
    $ScRiptOPtioNRecoRD.Name = "IncludedMasks"
    $SCriPToptIonRecORD.HeaderText = "Included masks"
    $sCRIpTOptiONrECorD.FillWeight = 40
    $ScRIPtoPtIOnrEcORD.Visible = $false
    $SCRiptopTiOnrEcoRD.ReadOnly = $true
    $sCRIpToPTiOnRECoRd.DefaultCellStyle.WrapMode = [System.Windows.Forms.DataGridViewTriState]::True

    $FLAgtImEiTeM = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
    $FLagTiMEITem.Name = "ExcludedMasks"
    $FLaGtimeItem.HeaderText = "Excluded masks"
    $fLAGtiMEitEm.FillWeight = 40
    $fLAgTIMeITEM.Visible = $false
    $flaGTIMEiTeM.ReadOnly = $true
    $FLAGtimEITEM.DefaultCellStyle.WrapMode = [System.Windows.Forms.DataGridViewTriState]::True

    $cAcHEOBJECTCElL = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
    $CacHeOBjeCTceLL.Name = "MaxContentLength"
    $caChEoBJECTCElL.HeaderText = "Max content Length"
    $caChEObjeCTCElL.FillWeight = 20
    $cACHeObJecTcelL.Visible = $false
    $CACHEobJeCTCEll.ReadOnly = $true
    $cAcHeObjECtCEll.DefaultCellStyle.WrapMode = [System.Windows.Forms.DataGridViewTriState]::True

    $ACtIonScriPTouTpUTsouRCe = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
    $ACTIonscRiPToutPUTsOurce.Name = "MinFileSize"
    $ActioNScRipTOUTpUtSOURce.HeaderText = "Min file size"
    $acTioNscRIPToutpUTSOuRCe.FillWeight = 20
    $aCtIonScRIPTOUTPuTSoUrCE.Visible = $false
    $ACtIONscriPTOuTpuTSOurCe.ReadOnly = $true
    $ACTIoNscRiptOuTputSouRcE.DefaultCellStyle.WrapMode = [System.Windows.Forms.DataGridViewTriState]::True
    
    $fORMaTREsultVaLuE = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
    $foRMAtreSuLTVALuE.Name = "MaxFileSize"
    $forMATRESuLTVaLUe.HeaderText = "Max file size"
    $ForMAtREsulTVaLUE.FillWeight = 20
    $FORMaTReSuLtvalUE.Visible = $false
    $fOrMAtRESULTvAlue.ReadOnly = $true
    $FORMatresUlTVaLuE.DefaultCellStyle.WrapMode = [System.Windows.Forms.DataGridViewTriState]::True

    return $($sessIONKeySizE, $parentheADerIndeX, $NODEsESsiONTiMecoNtext, $SCRiPToptiOnREcorD, $FLAGtImeitem, $CACHeObJECTCell, $ACTiONScriPtOutPuTsouRcE, $foRMATRESUltvALuE)
}

function mOunt-heaDErCAcHefLaG {
    param (
        [System.Windows.Forms.Form]$form,   
        [string]$mode)

    $TimeSOUrCEsESSIOncONteXT = $ScrIPT:InpUTvERSiOnCoLUmnmethOD.gridSearchPatterns

    $SOuRCeCOUNtseTTinGobjEcT = $tiMEsouRCeseSSioNconTEXT.CurrentRow

    $fORMatdRiVERFIeld = New-Object System.Windows.Forms.Form
    $foRMatDriveRField.Tag = @{
        mode       = $mode
        currentRow = $sourCECouNtsEttiNgoBJEct
    }
    $fORmATDRIVErfIELD.Text = if ($mode -eq "add") { "Add Pattern" } else { "Edit Pattern" }
    $fOrMaTDrIvErfIeLD.StartPosition = "CenterParent"
    $FORmatdriveRFIELd.Width = 550
    $forMaTDrIVErFiElD.Height = 610
    $fORMATDrIVeRfIELd.MinimumSize = "250,420"
    $fORMatDriveRfiElD.KeyPreview = $true
    $FORMAtdRiVeRfIeld.Add_KeyDown({ if ($_.KeyCode -eq [System.Windows.Forms.Keys]::Escape) { $this.Close() } })

    $aRRaYGRoUPFOrmat = $FoRMatDriVERfIeld.ClientSize.Width - $FILTErTAskfIlESEtTinG - $TASkchILDStATuS
    
    $threadcoNtExtoBject = New-Object System.Windows.Forms.Label
    $ThrEaDCoNTeXtOBJEcT.Name = "lbSearchPatternType"
    $thrEADCONtextOBjeCT.Text = "Pattern Type*:"
    $THREAdcoNTeXTOBJEcT.Top = $FIlEvALUelOCkScRIPT
    $ThrEADcONTExTObjecT.Left = $FiLTErtaSkFILESETtiNg
    $thREADcOntExtobJect.Height = $ENTRYSettInGTARGETcOuNT
    $THReAdConTexTObjECT.Width = $aRraYgROuPfOrmaT
    $THrEaDcoNtExTObjECT.AutoEllipsis = $true
    $ThREADcoNTExtObjeCT.Anchor = "Top, Left, Right"
    $FormAtdrIVeRfIELD.Controls.Add($tHreadcoNteXtObJEct)

    $TImeseTTingofFSET = New-Object System.Windows.Forms.ComboBox
    $TiMeSETtINGOfFsEt.Name = "cmbSearchPatternType"
    $tImeSETTingoFfseT.DropDownStyle = [System.Windows.Forms.ComboBoxStyle]::DropDownList
    $TImEsEtTIngOFfSET.Top = $ThrEaDConTExtOBjecT.Bottom
    $timeSettINgOFfSET.Left = $fILteRTaSkfiLesetTING
    $TImESeTTiNGoFFSEt.Height = $QueuEconFIGDRIveRtImE
    $tImESEttInGofFsET.Width = $ARRAyGRouPfoRMAt
    $tImesETTingOfFSEt.Items.Add("Content")
    $tImeSEttinGoffSet.Items.Add("Filename")
    $TImeSeTtinGOffSeT.Text = "Content"
    $tImeSETTiNgOFfSEt.Anchor = "Top, Left, Right"
    $forMATdRIVErFIeLD.Controls.Add($timesettINgOFfseT)
    
    $timeseTtInGoffsET.Add_SelectedIndexChanged({
            param($s, $e)
            $KEYdESTinatIoNclIENt = $s.SelectedItem
            RedO-ConteXTFIltErtHreADFoLDER -modalForm $ForMaTdrIVErFIElD -type $KeYdESTinAtioncliENt
        })    

    $TArGetfORMatHAnDleReSult = New-Object System.Windows.Forms.SplitContainer
    $taRgEtFoRmAtHAndLerESuLT.Name = "patternsSplitContainer"
    $TargEtfORmATHanDlereSuLt.Dock = [System.Windows.Forms.DockStyle]::None
    $TaRgEtFOrmaTHanDLEresULt.Orientation = 'Horizontal'
    $tArgetFoRMAtHAnDLEResuLt.Top = $TIMESEttIngOfFSet.Bottom + $foLDeRMOdECAChE
    $TARGeTforMAthaNDlErEsULt.Height = 260
    $TARgETforMaThandlERESULT.Width = $fORmatdriVErfIeLD.ClientSize.Width
    $tarGeTFOrmATHANdleresULT.Anchor = "Top, Bottom, Left, Right"
    $TaRgEtFORMatHaNdlEResuLT.SplitterDistance = 150
    $FoRmATdRIVeRFiELD.Controls.Add($tArgETfOrmAThandLerESUlt)
    
    $reSultDRIVerContextHandLe = New-Object System.Windows.Forms.Panel
    $rEsULtDRIvERCONtEXthandLe.Name = "panel1"    
    $resulTdrIVErConTExthANDlE.Dock = 'Fill'
    $TARgetfOrmathANDleReSULT.Panel1.Controls.Add($ResuLTdRiVErconTEXTHandle)

    $SOurcEDeSTInatioNdaTE = New-Object System.Windows.Forms.Panel    
    $SourceDEsTiNatiONdAte.Name = "panel2"
    $SourCEDeSTinAtIOndatE.Dock = 'Fill'
    $TarGeTfOrmatHAnDLERESULt.Panel2.Controls.Add($SouRCEdestInatIoNDaTe)

    [void]$tarGetfoRMAThANDleResULt.Handle
    [void]$ReSuLtDRIvERCONtEXThandLe.Handle 
    [void]$sOUrcEdESTinATIondate.Handle 
    
    $cOunTArrAYsetTIngrePOrT = New-Object System.Windows.Forms.Label
    $CoUnTArraysettinGrePorT.Name = "lbSearchPattern"
    $COuntarRAYsETTingREPoRt.Text = "Search pattern (regexp)*:"
    $cOUntARRaYseTtiNGrePOrt.Top = $FoLderMOdecacHE
    $COuNTARraySEttINgrePort.Left = $FilTErtaskfilEseTTiNG
    $cOunTarrAYSettiNgREPOrt.Height = $ENTRYSeTTiNGtARgetCouNt
    $countarrAYseTtiNGRePOrT.Width = $ARrayGrOuPfOrMat
    $countaRRaySeTtiNgREPoRT.Anchor = "Top, Left, Right"
    $couNTarRAySETtIngreporT.AutoEllipsis = $true
    $resultdRIvercONTeXtHanDLe.Controls.Add($COuntARRaYSEtTINgREPorT)
    
    $grOUpCoUNtFiLefiltEr = New-Object System.Windows.Forms.TextBox
    $GrouPcoUNTFileFiLTEr.Name = "txtSearchPattern"
    $GRoUPCoUNTfilEfiLter.Top = $cOUnTaRraySEttIngrePOrt.Bottom
    $GROUpCounTfIlEFILteR.Left = $FiLtErTasKFiLEseTTinG
    $GroUpcounTfILEFILtEr.Height = $resuLtdriverCONTeXthaNdLe.Height - $GRoUpCOuNtfileFIlTER.Top
    $groupcoUntfiLEFILteR.Width = $arrAYGRouPFormAt
    $gRoUPcOUNTFIlefiLTEr.Anchor = "Top, Left, Right, Bottom"
    $GrOUPCOunTfILeFIlTer.Multiline = $true          
    $GroUpCoUNTFILEfiltEr.WordWrap = $true
    $GroupcOUntfILeFilTer.Font = New-Object System.Drawing.Font("Courier New", 9)
    $grOUpcoUNTfILEfILtEr.ScrollBars = "Vertical"

    $GROUpcoUnTFIleFiLtER.Add_KeyPress({
            if ($_.KeyChar -eq "`n" -or $_.KeyChar -eq "`r") { $_.Handled = $true   }
        })

    $sCRIPTINDeXcounTgroup = New-Object System.Windows.Forms.RichTextBox
    $hEADErErRORdAtE = {
        COmPrESS-ENGINEScrIPTinDeX -StateObj $sCriptInDeXCOunTgROUp -DelayMs 100 -Action {
            if ($groUPcOUntFiLeFilTer.Text -and (MOuNT-mEthodPrOfiLetokEn $gROUPCOuntfIlEFIlTER.Text)) {
                $GROupCountfiLEFIltEr.BackColor = [System.Drawing.Color]::White
            }
            else {
                $grOupcouNTfiLefiLTEr.BackColor = [System.Drawing.Color]::LightCoral
            }
            
            Save-SeSsIoNFilTErdATe $ScrIptiNdeXCouNtgroup $grOupCOUnTfILEfIltEr.Text
        }
    }

    $GrOuPCOUNtfileFIlTER.Add_TextChanged($HeAdEReRrordaTe)

    $reSultDRIVeRcONTeXThANdLE.Controls.Add($gRoupcOuntFILefIlTEr)    
    
    $leVelhEADerProcEss = New-Object System.Windows.Forms.Label
    $LeVELHEAdErpROCESs.Name = "lbRegexpTest"
    $leVelHEaderpROCESS.Text = "Pattern test field:"
    $LEvELheADerpROCESs.Top = $fOLdErmodeCACHE
    $LEVelheAdErProceSs.Left = $FILTERTaSKFIlesEtTIng
    $lEvelHEadERPrOcESs.Height = $entRyseTTINGtARGEtcoUnt
    $levelheaDErProCESs.Width = $arRaYgrOupFOrMAt
    $LEVElHeADErPrOcEss.Anchor = "Top, Left, Right"
    $lEvelhEadeRprOCESs.AutoEllipsis = $true
    $SOurcEDeStINaTionDaTE.Controls.Add($lEvELhEadERPrOceSS)

    $scrIpTinDExCoUntGroUP.Name = "txtRegexpTest"
    $ScrIpTInDExCOuNtGroUp.Top = $LEVELheADErProcesS.Bottom
    $scriPTINdexcouNtgROUP.Left = $fILtErTaSKfiLeSetTiNG
    $ScrIPtInDEXcOuntGRoup.Height = $souRCeDestInatioNDate.Height - $ScriptInDeXCOuntgRoUp.Top
    $scRiPTInDEXcOUNTgrOup.Width = $ARraYGrOUPfOrMaT
    $sCRIpTINDexCOUnTgROUp.Anchor = "Top, Bottom, Left, Right"
    $SourCeDESTiNatioNDAte.Controls.Add($SCRIpTiNdEXcoUntgRouP)

    $TImetRAcemeThOd = {
        cOmPREsS-ENGinescripTINdEX -StateObj $scrIPtindexCOunTgROup -DelayMs 100 -Action {
            sAve-SesSiOnFIlTErdatE $SCripTiNdexCOUNtGRoUP $GROUPCoUNTfiLEFILter.Text
        }
    }
    $ScriPTiNDEXCOUntGroUp.Add_TextChanged($tImETrAceMEThOD)    
        
    $oBjEctDATEStAtusiNPUT = New-Object System.Windows.Forms.Label
    $OBjeCtdatEsTatUSiNPuT.Name = "lbSearchDesc"
    $OBJeCtDatEsTatUSINpUT.Text = "Pattern description:"
    $obJectDATEsTaTuSinPUT.Top = $tARGEtFoRmathANDlereSulT.Bottom + $FolDERmoDecacHe
    $OBjECtDateStATUSiNPUt.Left = $fILTERTaskFILeSEtTinG
    $ObjEcTdatESTAtUSInput.Height = $enTRYSettiNGtArGeTCOUNt
    $oBjECtDAteStAtUSINPuT.Width = $ArRaYgRoUPFORmAT
    $ObJeCTdATeStAtUSInPUt.Anchor = "Bottom, Left, Right"
    $ObjECTdaTEsTatUSinPUt.AutoEllipsis = $true
    $FOrMaTDRiveRfIEld.Controls.Add($ObjecTDAtEstatUSINpUT)
    
    $handlEQuERYCHIld = New-Object System.Windows.Forms.TextBox
    $HaNdlequeryChILd.Name = "txtSearchDesc"
    $hANdlequerYCHilD.Top = $oBJeCtdAtEsTatUSinPuT.Bottom
    $HANDlEQuerYchILD.Left = $FIltERtAskfilEsetTing
    $hAndLEQuERyChiLd.Height = $qUEuecOnfIGdriVERtIME * 4
    $HaNdLEqUERyCHiLd.Width = $ARrAYGROupfORmaT
    $haNDLEqUErYcHiLd.Anchor = "Bottom, Left, Right"
    $FoRmATDRivERFIeld.Controls.Add($hAnDleqUerYcHIld)    
    
    $INPUtpaThtaSKrANgE = New-Object System.Windows.Forms.GroupBox
    $inpUtpaTHtASkRanGe.Name = "gbPatternLimits"
    $iNPuTpatHtASkRange.Text = "Additional search rules"
    $INputpaThtAsKRAnGE.Top = $hanDleQuEryCHiLd.Bottom + $FoLdeRmOdecache
    $InpuTPATHTaSKRANgE.Left = $fILTerTaskfiLESetTInG
    $INpuTPaTHtaskRANge.Width = $ArRAYGRoupfORmat
    $iNputPAthtaSKrange.Height = 123
    $inPUtpATHtAskRange.Anchor = "Bottom, Left, Right"
    $MetHoDpAtterNThrEADLiMiT = $InPuTpAtHTAskRANGe.Width - $FILTeRtaSkfiLEsETTiNg - $tASkChILDSTatUs
    $FoRmATDRIvErfIeLD.Controls.Add($INpUtPATHTaSKRaNge)    
    
    $LockerRoRToKEn = New-Object System.Windows.Forms.Label
    $lOcKeRRortOKEN.Name = "lbPatternIncludedFileMasks"
    $lOCKeRRorTOKEn.Top = $fIlEvAlUELOCkSCRipT
    $LOCKERRoRTOKEn.Text = "Included file masks:"
    $LOckerroRToKen.Left = $fiLtERtaSKfIleSEttiNG
    $LOcKErrOrtokeN.Height = $enTRySettiNGtarGeTcOuNt
    $LoCKERRorTOKEN.Width = $meTHODPattERNtHReadlimit
    $LocKERROrTOken.AutoEllipsis = $true
    $loCkERRortoKEn.Anchor = "Bottom, Left, Right"
    $INpUtpaThTasKRANgE.Controls.Add($lOCKeRROrtOKEN)
    $paRAmlOCkTyPE = New-Object System.Windows.Forms.ToolTip
    $PaRamlOCKtYPe.SetToolTip($lOCKeRroRTOKEn, "Search pattern will be applied to files with these masks. Empty or '*.*' means all files. For no extension use '*.'")
    $paRAMlocKTYpE.IsBalloon = $true

    $DESTINatIONdATeSEssION = New-Object System.Windows.Forms.TextBox
    $DESTInaTIoNDaTeSessiOn.Name = "txtPatternIncludedFileMasks"
    $dEstInATIOndATEseSsIoN.Left = $filTertaSkFILesETTiNG
    $dEstINAtIondatEsesSIoN.Top = $loCKerrortokEn.Bottom
    $DEsTINaTioNdaTeSEssIon.Height = $QUEUecoNFiGdrIvErtIMe
    $DEsTINAtIoNdAtESesSIon.Width = $mEtHODPATtErntHreAdLIMIt
    $destiNaTIoNdaTeSessioN.Font = New-Object System.Drawing.Font("Courier New", 9)
    $DEsTINATIoNDatesEsSioN.Anchor = "Bottom, Left, Right"
    $inPuTPAthTAsKRANGE.Controls.Add($DEStiNaTIONDatEsESSIoN)    
    
    $SCRiptChIldpAttErnKEY = New-Object System.Windows.Forms.Label
    $ScriptChIlDpATTERNkEy.Name = "lbPatternExcludedFileMasks"
    $scripTcHILdpatTErnkeY.Text = "Excluded files masks:"
    $scRIPtcHILdpatTerNKEy.Top = $deSTinATioNdAteSessIOn.Bottom + $fOlDErMoDEcaChE
    $scRiptCHildpatTeRNKEy.Left = $FILTeRTasKfileSetTInG
    $ScRIpTChILDPAttERNkey.Height = $enTRYSeTtINGtARGetcoUnt
    $sCRIpTCHILdpATtErnkEy.Width = $mEthOdPAttERnThREadLimiT - $TABlEcOunTformat - 100
    $ScrIpTChiLdPatternKey.Anchor = "Bottom, Left, Right"
    $sCRIpTCHILdPAtterNkey.AutoEllipsis = $true
    $INpuTPatHTASkRaNge.Controls.Add($SCRIPtCHILdpAtteRNKEY)
    $timeinputLevelResUlT = New-Object System.Windows.Forms.ToolTip
    $TIMEINpUtlevElREsulT.SetToolTip($sCrIPTcHildPaTternkey, "Search pattern will not be applied to files with these masks. Empty means no excluded files.")
    $tiMeinPUtlEvELreSuLt.IsBalloon = $true

    $VAlueAcTIOnSIZEcONFIg = New-Object System.Windows.Forms.TextBox
    $VaLUEACtiOnsIZeCoNFIG.Name = "txtPatternExcludedFileMasks"
    $ValuEActiOnsiZEcoNFIG.Top = $sCriPTchIlDPaTTERnkEY.Bottom
    $vALuEaCTIONsIzecoNfig.Left = $FilTErTasKfilesETTiNg
    $VaLUEacTiONSIzEcoNfig.Height = $queuEcONfiGdriVeRTIME
    $vALUEaCtIONsizecONfiG.Width = $metHOdPatTerntHReAdLIMit - $TaBlEcountformAT - 100
    $valueacTiONsIZeconfIG.Font = New-Object System.Drawing.Font("Courier New", 9)
    $vaLUeaCTiONsIZEcoNFIG.Anchor = "Bottom, Left, Right"
    $InPuTPATHTasKrANgE.Controls.Add($vaLuEACtiONsizecONfig)    
    
    $FIltErLiMItstaTe = New-Object System.Windows.Forms.Label
    $fIlteRlIMItsTaTe.Name = "lbPatternMaxContentLength"
    $FilTErlIMITstATE.Text = "Max content length:"
    $FILtERLiMITStaTE.Top = $sCRIPtChiLDPATtErnKEY.Top
    $FiltErLImITstaTe.Left = $scRIPTChILdpatteRnkEy.Right + $tAblECouNTFoRmaT
    $FilterLimItStATe.Height = $eNTRysetTinGtargETcouNt
    $FiLteRLIMITsTAte.Width = 100
    $FilTeRLImITsTATe.Anchor = "Bottom, Right"
    $fILteRLIMitSTATE.AutoEllipsis = $true
    $INPUTpAtHTASkRAnge.Controls.Add($FiLTerliMitsTatE)
    $DaTEentrYObJEcT = New-Object System.Windows.Forms.ToolTip
    $dATEeNtRyObject.SetToolTip($FILteRLimitsTATE, "Max content length in chars (not file size). Empty means no limit.")
    $DAteENTryoBjECt.IsBalloon = $true

    $TypeparamlIst = New-Object System.Windows.Forms.TextBox
    $typeparaMList.Name = "txtPatternMaxContentLength"
    $TyPEpArAMLIST.Top = $FiltERLIMItSTaTe.Bottom
    $TYPePARaMLisT.Left = $FIlTERlIMiTstatE.Left
    $TYpEpARamliSt.Height = $QueuecoNfiGdRIveRTIMe
    $TYPEpArAmlist.Width = 100
    $tYPEpARaMLiSt.Anchor = "Bottom, Right"
    $InPutPatHTAskrANge.Controls.Add($TypEPAraMList)    
    
    $ERrORResuLtInpUT = New-Object System.Windows.Forms.Label
    $ERRORRESUlTiNpUt.Name = "lbPatternMinFileSize"
    $eRRORrESultiNput.Top = $fIleVALUELoCkscrIPt
    $ErroRreSuLtINPut.Text = "Min file size:"
    $ErrOrrESUltiNPut.Left = $FILtERtaskFIleSeTTiNg
    $ERroRRESultInpUT.Height = $enTrYSeTtIngtArGEtCouNt
    $ERrORreSuLtInPut.Width = $MethOdPATTErntHReadlimit
    $ErrOrRESULTInPuT.AutoEllipsis = $true
    $errorReSULtINPuT.Anchor = "Bottom, Left, Right"
    $INPuTpAtHtAskrange.Controls.Add($ErRorresulTinput)
    $SEttingpathCOlUmNPROfILe = New-Object System.Windows.Forms.ToolTip
    $setTINGpATHcOlumnPrOfiLe.SetToolTip($erRORrESultinput, "Min file size in bytes. Empty means no limit. Can use Kb, Mb, Gb or just bytes.")
    $setTingpatHCOlumNProFile.IsBalloon = $true

    $sizEsOurCeLoG = New-Object System.Windows.Forms.TextBox
    $siZesoUrCElog.Name = "txtPatternMinFileSize"
    $sizesOurCElOG.Left = $FIlteRtAsKfIlEsETTInG
    $sIZeSOURCeloG.Top = $ErROrresulTInpUT.Bottom
    $SIZesOurCelOg.Height = $qUEUECONFigdRivErtIMe
    $sizEsouRcelOg.Width = $mETHodpAtTeRNThrEADlIMIt
    $SIzesourCElOg.Anchor = "Bottom, Left, Right"
    $INPuTPAtHTaskRanGE.Controls.Add($sIZESOURcEloG)    
    
    $pAtTerNFieLDROWReCoRd = New-Object System.Windows.Forms.Label
    $pATTErnFiELDrowrecoRD.Name = "lbPatternMaxFileSize"
    $PATTernFIELDROWRECORd.Top = $sIzESoUrCelog.Bottom + $foldErMoDEcACHe
    $pattERNfielDROwRECoRd.Text = "Max file size:"
    $PatteRnfIelDRowRecoRd.Left = $FiLTERtAskFiLEseTTINg
    $patTeRnfieldrOWreCord.Height = $EnTrYSeTTiNGtArGeTCOUnt
    $PatTeRnfIeldROwreCORd.Width = $mEthoDpATTeRNthreadlIMIt
    $pATTErNFieLdrOwRECoRD.AutoEllipsis = $true
    $PATternFIElDRowrECORd.Anchor = "Bottom, Left, Right"
    $InputpaTHtaSKrANGE.Controls.Add($PatTerNFiELDroWrecoRD)
    $NAMesEssiONcLieNTVeRsiOn = New-Object System.Windows.Forms.ToolTip
    $nameseSSIonCliEnTVErSIon.SetToolTip($PAttERnFiELDrOwRECOrD, "Max file size in bytes. Empty means no limit. Can use Kb, Mb, Gb or just bytes.")
    $namEseSSiONcLIeNTVeRsiOn.IsBalloon = $true

    $PAThDATEroW = New-Object System.Windows.Forms.TextBox
    $pAThdateROW.Name = "txtPatternMaxFileSize"
    $pAthdATERoW.Left = $FiLteRTaSkFiLEsETTinG
    $patHDateRoW.Top = $pATTErNFIEldROWrecORd.Bottom
    $pAthdatERow.Height = $quEueConFIGDRiVerTimE
    $PatHdAtEROW.Width = $MethOdpATtErnThREADliMIt
    $pAtHDatERoW.Anchor = "Bottom, Left, Right"
    $InpUTpAthTaSKRAnge.Controls.Add($PatHdAteRow)    
    
    $idobjeCtNOde = New-Object System.Windows.Forms.Button
    $idOBjectnodE.Name = "btnOK"
    $iDObjecTNODe.Text = "OK"
    $IDoBJecTnOde.Top = $FOrMatdRIVerFIeld.ClientSize.Height - 30 - $rOwnodetypE
    $IdOBJEctnoDE.Left = $arRAygROuPFoRmAt - 80 - 80 - 10
    $IDobJEcTnOdE.Size = '80,30'
    $iDoBjECtnodE.Anchor = "Right, Bottom"
    $IdOBJECtNOdE.Add_Click({ 
            param( $s, $e)
            
            $chILDleVEltOKEN = $s.FindForm()
            $sOuRcEarrAYceLL = $CHiLdlEVeltokEn.Tag.mode
            $sOURCEReCordseTiNDex = $CHIlDLeVelTokeN.Tag.currentRow

            $PROfileLEVEloUtpUT = wrIte-ROWStreAMHEaDerouTPuT -modalForm $ChiLDLeVeLTOken
            if (-not $PRoFILELEVeLOutpUT) { return }

            $IdTArgeTtRACErANGe = Set-rEsultLoCkLeNgTHtablE -modalForm $ChilDlEVeltOKen
            if ($null -eq $idtArgETTRaCERAngE) { return }

            if ($SOUrCeaRRaycelL -eq "add") { $SOurCEREcORDsEtiNDex = $null }
            
            uNDO-ThReadVALuEkeyeRror -currentRow $sOURCerEcORdsETIndEX -data $idTargetTraCeraNGe | Out-Null
            $ScrIpt:sOURceVErSiOnACTIoN.session.unsaved = $true

            $foRMATDRIVErfIeLD.Close()
        })
    $FORmatdRiverfield.Controls.Add($IDobjEcTNODe)    
    
    $RanGELOgSTatuSErrOR = New-Object System.Windows.Forms.Button
    $RaNGELoGsTAtUseRroR.Name = "btnCancel"
    $RAngeloGstaTUSErrOR.Text = "Cancel"
    $RANGeLoGSTATUSERROr.Top = $FoRMaTdriverFielD.ClientSize.Height - 30 - $ROWnOdEtypE
    $RangelOgstAtUSerROr.Left = $idObjECtnoDe.Right + 20
    $raNGELOgsTaTuSErrOR.Size = '80,30'
    $RANGeLOGsTATuSERROr.Anchor = "Right, Bottom"
    $ranGEloGstaTusErRor.Add_Click({ $FoRMaTdrivERFiEld.Close() })
    $FoRmatDrIverFiEld.Controls.Add($rAnGeLogSTaTuSerRoR)    

    if ($mode -eq "add") {
        redo-ConTExtFiLTERtHrEadFOldER -modalForm $foRMatdRiVErfIElD -type "Content" | Out-Null
    }
    else {
        if (-not $SOurceCOunTSEttiNGObJECT) { return }
        skIp-NodEcoNTEXtEvEnt -row $SOurCEcOUNTsEtTiNgOBJeCT -modalForm $FormAtdRIVErfielD | Out-Null
    }

    $FORmATdrIVERFIeLd.ShowDialog($form) 
}

$scrIPt:ThreAdTokEnTABLEMOde = ""
$ScRiPT:DestiNATiOnSOuRceChild = ""

function SAvE-sessiONFiLteRdaTe {
    param($richTextBox, $pattern)

    if ($sCrIpT:dEsTINaTioNsOURcechILD -eq $pattern -and $SCrIpt:THREadtOkentAblEmoDe -eq $richTextBox.Text) { return }
    $scRIPt:DeSTiNaTIonsOUrcecHILd = $pattern
    $SCRiPt:threAdTokEnTabLEmoDE = $richTextBox.Text
    
    $TYPEVALUeSETTIng = $richTextBox.SelectionStart
    $FormATFoldErvaLuEPareNt = $richTextBox.SelectionLength

    $richTextBox.SuspendLayout()
    $richTextBox.HideSelection = $true
    
    $richTextBox.SelectAll()
    $richTextBox.SelectionBackColor = [System.Drawing.Color]::White

    $leVELITEmDestInaTion = set-ItemEVenTpaTteRn -text $richTextBox.Text -pattern $pattern
    if ($levelITeMdeSTiNaTioN) { 
        foreach ($QuEueIDLEnGth in $levelitemDestInatIon) {
            $richTextBox.Select($QUeUEiDLengtH.Index, $quEuEIDlenGtH.Length)
            $richTextBox.SelectionBackColor = [System.Drawing.Color]::Yellow
        }
    }
    
    $richTextBox.Select($tyPEVAluesETtiNg, $formatFolDERValuEpAreNt)
    $richTextBox.HideSelection = $false
    $richTextBox.ResumeLayout()
}

function rEdo-cOntEXTFIlTeRTHReAdFOlDER {
    param (
        [System.Windows.Forms.Form]$modalForm,
        [string]$type
    )

    if ($type -ieq "Content" -or $type -ieq "Filename") { $modalForm.Controls["cmbSearchPatternType"].Text = $type }

    $modalForm.Controls["patternsSplitContainer"].Visible = $type -ieq "Content" -or $type -ieq "Filename"

    $modalForm.Controls["gbPatternLimits"].Controls["lbPatternIncludedFileMasks"].Visible = $type -ieq "Content"
    $modalForm.Controls["gbPatternLimits"].Controls["txtPatternIncludedFileMasks"].Visible = $type -ieq "Content"
    $modalForm.Controls["gbPatternLimits"].Controls["lbPatternExcludedFileMasks"].Visible = $type -ieq "Content"
    $modalForm.Controls["gbPatternLimits"].Controls["txtPatternExcludedFileMasks"].Visible = $type -ieq "Content"
    $modalForm.Controls["gbPatternLimits"].Controls["lbPatternMaxContentLength"].Visible = $type -ieq "Content"
    $modalForm.Controls["gbPatternLimits"].Controls["txtPatternMaxContentLength"].Visible = $type -ieq "Content"

    
    $modalForm.Controls["gbPatternLimits"].Controls["lbPatternMinFileSize"].Visible = $type -ieq "Filename"
    $modalForm.Controls["gbPatternLimits"].Controls["txtPatternMinFileSize"].Visible = $type -ieq "Filename"
    $modalForm.Controls["gbPatternLimits"].Controls["lbPatternMaxFileSize"].Visible = $type -ieq "Filename"
    $modalForm.Controls["gbPatternLimits"].Controls["txtPatternMaxFileSize"].Visible = $type -ieq "Filename"
}

function WritE-RoWsTreamHeaderOutput {
    param (
        [System.Windows.Forms.Form]$modalForm
    )

    $QueUEVeRsIoNSOUrcepAram = $modalForm.Controls["cmbSearchPatternType"].SelectedItem

    if ($queuEVeRSionSOuRcEpAraM -ieq "Content" -Or $quEuevERSIonsouRCEparAM -ieq "Filename") {
        $dRIvErstAckName = $modalForm.Controls["patternsSplitContainer"].Panel1.Controls[0].Controls["txtSearchPattern"].Text.Trim()
        if ([string]::IsNullOrEmpty($dRiveRSTACKNAmE)) {
            Pop-haNdlEvaLueclieNT "Regexp pattern is required"
            return $false
        }

        if (-not (MOunt-mEThodpROfILeTOKEN $DriveRsTAcknAME)) { 
            pop-hanDlevAlueclIENT "Invalid regexp pattern: $dRIVERSTaCKnaME"
            return $false   
        }
    }
    if ($QueuevErsiONsourcePaRAm -ieq "Content") {
        $PrOFILereSULtfoLDercoMmAnD = $modalForm.Controls["gbPatternLimits"].Controls["txtPatternMaxContentLength"].Text.Trim()

        if ($pROFIlEReSUltFOLdERCOMmanD) {
            $ARRaYroWtimEpAraM = sWItCH-fiLelEnGThAcTIOnqUeuE -str $PROFIlERESULTFoLdERCOMmAND
            if ($null -eq $arrAYROwtIMeParAm -or $ARrAYROwtImepAram -lt 0) {
                POP-HAndLeValUECliEnT "Invalid max content length: $PROfIleRESuLTFoldERCOmMAND" 
                return $false
            }
        }

        return $true
    }


    if ($quEUeverSIoNsouRcEparaM -ieq "Filename") {
        $lIMiTrEcoRDqUeRYLeNgTH = $modalForm.Controls["gbPatternLimits"].Controls["txtPatternMinFileSize"].Text.Trim()
        $tOkEnTYPEvERsIOncontExt = $modalForm.Controls["gbPatternLimits"].Controls["txtPatternMaxFileSize"].Text.Trim()

        if (-not [string]::IsNullOrEmpty($LImitreCordqUErylENGTH)) {
            $COMmANDiNdeXtAsk = INVoKE-coUnTiNdeXsouRcegROup -size $LIMiTreCoRDqUERYLENgTH
            if ($null -eq $CoMmaNDINDeXtasK -or $comMANDindexTAsK -lt 0) {
                pOP-haNDLEvALuECLieNT "Invalid Min file size: $lImiTrEcOrDQUErYleNgtH" 
                return $false
            }
        }

        if (-not [string]::IsNullOrEmpty($tOkentYpeVerSIoNCOntExT)) {
            $engInESiZeverSiOnARray = invoKe-coUNtINdexSoUrCEgrOUP -size $tokEnTypEVeRSIOncoNtEXt
            if ($null -eq $eNgIneSiZeveRsIoNArraY -or $enGInesizEVeRSionarrAY -lt 0) {
                POP-HAnDlevAlUEcLIENT "Invalid Max file size: $TOkeNtYPEVersIONCONteXT" 
                return $false
            }
        }

        return $true
    }

    Pop-HAndLEVAluECLIent "Invalid search pattern type: $queuevERSiOnSOurCEParAM"

    return $false
}

function set-reSuLTLockleNgTHtabLE {
    param(
        [System.Windows.Forms.Form]$modalForm
    )

    $KeYInPUTreCoRD = $modalForm.Controls["cmbSearchPatternType"].SelectedItem

    $VeRsIONLiMItleVelopTion = @{
        Type = $kEyInPUTRecOrd
    }

    $eveNtReCOrDPARaMFIElD = $modalForm.Tag.mode
    $EVeNTCLIENTCOntExTquerY = $modalForm.Tag.currentRow
    
    if ($EvenTReCORdPARAMFIELd -eq "add") { $VeRsIoNlimITLEVeloptION.Selected = $true }
    else { $VeRsIONlImItleveloptIoN.Selected = [bool]$evENTCliENtcoNTExtQuERy.DataBoundItem["Selected"] }

    if ($KeYinputREcOrd -ieq "Content") {
        $vErsIonLimITleveloPtION.Pattern = $modalForm.Controls["patternsSplitContainer"].Panel1.Controls[0].Controls["txtSearchPattern"].Text.Trim()
        $verSiONlIMiTlEvElOption.Desc = $modalForm.Controls["txtSearchDesc"].Text.Trim()
        $VErSIONLIMiTlEvELOptIon.IncludedMasks = $modalForm.Controls["gbPatternLimits"].Controls["txtPatternIncludedFileMasks"].Text.Trim()
        $VeRSIoNLiMiTlevElopTION.ExcludedMasks = $modalForm.Controls["gbPatternLimits"].Controls["txtPatternExcludedFileMasks"].Text.Trim()
        $VErSiOnliMitlEvELOpTioN.MaxContentLength = $modalForm.Controls["gbPatternLimits"].Controls["txtPatternMaxContentLength"].Text.Trim()
    }
    elseif ($KeYinpuTreCord -ieq "Filename") {
        $VERsiOnlImiTlEVElOPtION.Pattern = $modalForm.Controls["patternsSplitContainer"].Panel1.Controls[0].Controls["txtSearchPattern"].Text.Trim()
        $vErsIONlImitLevelOPTIoN.Desc = $modalForm.Controls["txtSearchDesc"].Text.Trim()
        $VeRSIONlImiTLEVeloPTIOn.MinFileSize = $modalForm.Controls["gbPatternLimits"].Controls["txtPatternMinFileSize"].Text.Trim()
        $vERsiOnliMItLeveLoPTIoN.MaxFileSize = $modalForm.Controls["gbPatternLimits"].Controls["txtPatternMaxFileSize"].Text.Trim()
    }
    else {
        return $null
    }

    return $vERSIONlIMItlEVELoptIon
}

function undO-tHREADvalUEkEyerrOr {
    param (
        [System.Windows.Forms.DataGridViewRow]$currentRow,
        [hashtable]$data
    )

    $cOUnTtOkENiNdExENGINe = $ScRipt:iNPUtVerSioncOLUMNmetHod.gridSearchPatterns

    if (-not $data.ContainsKey("Type") -or -not $data.ContainsKey("Pattern")) { return }

    if (-not $currentRow) { UNDO-INdeXenTRYoBjECTEngine -grid $CoUnTtOkenInDeXenGInE -values $data -selectAddedRow $true }
    else { UNLoCK-PaRAmHEaDerCOmMaND -grid $cOUNtTOKeniNdexeNgInE -row $currentRow -values $data }
}

function skip-noDecontExtEveNt {
    param (
        [System.Windows.Forms.DataGridViewRow]$row,
        [System.Windows.Forms.Form]$modalForm
    )

    if ($null -eq $row) { return $null }

    $MODeArRaYRanGEMEsSaGe = $row.Cells["Type"].Value
    $IteMnaMEResUltactiOn = $row.Cells["Pattern"].Value
    $PAthoPtiondRIvEr = $row.Cells["Desc"].Value
    $STaTEerROrtOKeN = $row.Cells["IncludedMasks"].Value
    $OpTionfiltERNOdEhaNDlE = $row.Cells["ExcludedMasks"].Value
    $CEllPARAMCOmmandrAnge = $row.Cells["MaxContentLength"].Value
    $OptiOnVALuereSult = $row.Cells["MinFileSize"].Value
    $PattErnTRaCeNaMEItEM = $row.Cells["MaxFileSize"].Value

    REdo-cOntextFiLtERThREadFolder -modalForm $modalForm -type $moDeARRAYRangEMEssAGe

    if ($MODeArRaYrAngemESsaGe -ieq "Content") {
        $modalForm.Controls["patternsSplitContainer"].Panel1.Controls[0].Controls["txtSearchPattern"].Text = $itEmnAmEResuLtACTioN
        $modalForm.Controls["txtSearchDesc"].Text = $PatHOpTiONdRIvER
        $modalForm.Controls["gbPatternLimits"].Controls["txtPatternIncludedFileMasks"].Text = $STaTeerrOrtOKEn
        $modalForm.Controls["gbPatternLimits"].Controls["txtPatternExcludedFileMasks"].Text = $OpTIonfiltErNODeHAndLE
        $modalForm.Controls["gbPatternLimits"].Controls["txtPatternMaxContentLength"].Text = $CEllpARAmCommANdRANGE
    }
    elseif ($mOdeArrAyRaNGEMesSAgE -ieq "Filename") {
        $modalForm.Controls["patternsSplitContainer"].Panel1.Controls[0].Controls["txtSearchPattern"].Text = $iteMnAmeREsUltACTioN
        $modalForm.Controls["txtSearchDesc"].Text = $pAtHOPtioNdriver
        $modalForm.Controls["gbPatternLimits"].Controls["txtPatternMinFileSize"].Text = $optIoNvAluEReSult
        $modalForm.Controls["gbPatternLimits"].Controls["txtPatternMaxFileSize"].Text = $pATTErNTRaceNaMeIteM
    }

    return $true
}

function COMpResS-CHILDPROFILEeVeNTKeY {
    $lImiTTYPEoPtIOnMetHod = $scRIpt:iNpUTveRsiOncOluMnMetHoD.gridSearchPatterns
    COPY-CoUNtbUfFerComMANDengInE -grid $lIMiTTyPEOptIoNMetHod
}


function sHow-rANGeLeVeLNaMe {
    $iNDExsourCEfiLTER = $SCRipt:inpUtvErsioNcolumNMEtHoD.gridSearchPatterns
    syNC-KEYFoldermODE -Grid $InDEXsOurCEFIlTer 
}

function ClEar-hANdLecoUntScrIpTFiLTEr {
    param (
        [hashtable[]]$searchPatterns
    )

    if (-not $searchPatterns) { 
        ShoW-RAnGelEVeLNamE
        return 
    }

    foreach ($quERYsTaTeLiST in $searchPatterns) {
        uNdO-ThREADvAluEKEYERrOR -currentRow $null -data $qUERystAtElIsT
    }


    SElECT-staCKsETTINgPArEnt -grid $SCrIpT:InpuTVersioNCOLUMnMeThOD.gridSearchPatterns -rowIndex 0
}
function moUnt-flagtRAcEcoNtExt {
    param (
        [System.Windows.Forms.Form]$form,
        [System.Windows.Forms.Control]$container
    )

    $DatEsTaTeOpTioN = eNter-kEYreCOrDSETaRRaY

    $cELllEVelsTReamiNdex = { 
        opEN-TOKeNtypEfoldeR -form $form -mode "edit" | Out-Null 
    }

    $traCeCoUnTKEy = {
        if ($_.KeyCode -eq [System.Windows.Forms.Keys]::Insert) { open-tOkENTypefOLdER -form $form -mode "add" | Out-Null }
        elseif ($_.KeyCode -eq [System.Windows.Forms.Keys]::Enter) { 
            opeN-TOKenTypeFOlDER -form $form -mode "edit" | Out-Null 
            $_.SuppressKeyPress = $true
        }
    }

    $lEVELTiMEQUEuE = @(
        @{ 
            "type"    = "button"
            "name"    = "Add"
            "width"   = 60
            "height"  = $EnTrYSETTINgtARgetCOUNT + 2 
            "onClick" = { OpeN-tOkEntyPEfolDEr -form $form -mode "add" | Out-Null }
        },

        @{ 
            "type"    = "button"
            "name"    = "Edit"
            "width"   = 60
            "height"  = $EnTRYsETtINGtArGEtcOUNt + 2 
            "onClick" = { oPen-toKENtyPEfOldEr -form $form -mode "edit" | Out-Null }
        },

        @{ 
            "type"    = "button"
            "name"    = "Remove"
            "width"   = 60
            "height"  = $entRySEtTiNGtarGEtcOUnt + 2 
            "onClick" = { 
                OPEN-PArENTOptioNstaTUs | Out-Null 
                $SCrIpT:SoUrcEVERSIONActiON.session.unsaved = $true
            }
        }
    )

    $TraCEoUTputFiELDLEVel = COMpare-fILteRFielDcoNtext `
        -Container $container `
        -Columns $dAteSTateoPTiON `
        -Buttons $LEVELtiMEQuEue `
        -HeaderLabelHeight $eNtrYSEttInGtARgeTCoUNt `
        -HeaderLabelWidth 100 `
        -PaddingTop $FiLeVALUeloCkSCrIPT `
        -PaddingBottom $ROWNodeTypE `
        -PaddingLeft $filteRTASkFIlesettiNG `
        -PaddingRight $tasKchiLDSTATUS `
        -HeaderLabelText "Search Locations:" `
        -HeaderLabelTooltip "Locations to search. If specified host only, will try to resolve all shared folders" `
        -ReadOnly $true `
        -MultiSelect $true `
        -CheckboxColumn "Selected" `
        -DefaulExportFileName "locations.csv" `
        -OnKeyDown $TRaCecOUNTkEy `
        -OnCellDoubleClick $CELllEVELStReaminDeX

    $ScRIpT:inPutVERSionColumNmethod.gridLocations = $TrAcEOUTPutFieldlEveL
}

function ENTER-kEYReCordSetarrAY {

    $NOdEdriveRcelL = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
    $NODEDRIvercELl.Name = "Type"
    $NODEdRiVerCELl.HeaderText = "Type"
    $nOdEdRiveRceLL.FillWeight = 20
    $NodedRIVErCELl.DefaultCellStyle.WrapMode = [System.Windows.Forms.DataGridViewTriState]::True

    $LIMiTDAtainDex = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
    $LIMiTdaTAIndEx.Name = "Value"
    $liMitdAtaiNDEX.HeaderText = "Value"
    $LiMiTdATAIndex.FillWeight = 140
    $lImITDAtaiNDeX.DefaultCellStyle.WrapMode = [System.Windows.Forms.DataGridViewTriState]::True

    $mOdERepoRttrAce = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
    $moDErePORTTraCe.Name = "Desc"
    $MODEREPOrtTraCE.HeaderText = "Desc"
    $MODEREpOrttraCe.FillWeight = 40
    $MOderePOrttrAce.DefaultCellStyle.WrapMode = [System.Windows.Forms.DataGridViewTriState]::True

    return $($noDEDRiveRCell, $lImItDATAINdEx, $MOdeREpORtTraCe)
}

function Open-tOKentyPEFolDEr {
    param (
        [System.Windows.Forms.Form]$form,   
        [string]$mode)

    $aCTiONFiLEtYPEStATUs = $scRipt:INpuTVersioncOluMnMetHoD.gridLocations
    $outPuTCaCHEMesSage = $aCTIONFIlETYPESTatuS.CurrentRow

    $nodeChilDField = New-Object System.Windows.Forms.Form

    $nODEchILdFIELD.Tag = @{
        mode       = $mode
        currentRow = $OUTPUTCACHEmeSsaGe
    }
    
    $NodEcHildFIeld.Text = if ($mode -eq "add") { "Add Location" } else { "Edit Location" }
    $noDECHILDfIElD.StartPosition = "CenterParent"
    $NODechILDFIEld.Width = 400
    $nODeCHilDfield.Height = 250
    $NoDeCHILDfIeLD.MinimumSize = "250,250"
    $NodECHILdField.KeyPreview = $true
    $NoDeCHiLDfieLd.Add_KeyDown({ if ($_.KeyCode -eq [System.Windows.Forms.Keys]::Escape) { $this.Close() } })
    
    $BUFfeRinPUtrEpOrt = $NodEcHildFiELD.ClientSize.Width - $FIltERtAsKfILeSETtIng - $TaSKChiLDstaTus
    
    $THREAdoUtpUTHEadeR = New-Object System.Windows.Forms.Label
    $tHREAdoutPutHEADEr.Name = "lbLocationType"
    $THReadoUTPuThEader.Text = "Location Type*:"
    $ThReAdoutpUtHeADeR.Top = $filEVaLUeLOCKScRIPT
    $thREADOutpUThEAder.Left = $FILterTASkFIlESEttiNG
    $THreADouTPuthEAdER.Height = $eNTrYSEtTiNGTARgeTcOUnt
    $ThreadOUTPUTHEAder.Width = $bufFEriNpuTREporT
    $THrEAdOutpUTheaDeR.AutoEllipsis = $true
    $ThreADOutPUtHEADEr.Anchor = "Top, Left, Right"
    $nOdecHiLdfIeld.Controls.Add($thrEADoUTPuTHeaDEr)

    $pROFILEcOnFigSOuRCeStrEAM = New-Object System.Windows.Forms.ComboBox
    $pROFileConFiGSoUrCESTReam.Name = "cmbLocationType"
    $PrOFilecOnFiGSOURcEsTReam.DropDownStyle = [System.Windows.Forms.ComboBoxStyle]::DropDownList
    $pROfiLECOnFIgSOurCESTrEAm.Top = $ThReAdOUtPutHEader.Bottom
    $profIlEcOnFIGSOUrcEStREam.Left = $filTertaSkfiLeseTtiNg
    $PRoFiLECOnFIgSouRcEStreAM.Height = $QuEueCOnFIgDriverTime
    $profIlEconFigsouRcEsTREam.Width = $bUfFERiNPutRePorT
    $pROfiLecoNFIGsourCeStREaM.Items.Add("Folder")
    $PROfileConfIGsOURceSTReAM.Items.Add("IP range")
    $profiLeconFigsOuRceSTREAm.Items.Add("Host")
    $pROFilEConfIgSouRCeSTreAm.Text = "Folder"
    $pROfiLecONFIgSOUrCEstrEAm.Anchor = "Top, Left, Right"
    $nodECHiLdFIElD.Controls.Add($ProfileConfiGsoURcESTream)
    
    $profIlEcoNfIgSouRceStreAM.Add_SelectedIndexChanged({
            param($s, $e)
            $pRoCESSSizeObJecTrePOrT = $s.SelectedItem
            SyNC-cOuNtFILEcOunt -modalForm $noDechildFiElD -type $PrOCeSssizeOBJeCTREPOrT
        })    
    
    $inputbuffeRcOmMANdoUTpUT = New-Object System.Windows.Forms.Label
    $INputBUFfeRcOMMaNdOutpUT.Name = "lbFolderPath"
    $inpUtBuFfErcomMaNdoutput.Text = "Folder Path*:"
    $inPutbUfFErCOmmandOUTpUT.Top = $pRofIlecOnFigSoURcEstrEAM.Bottom + $fOlDeRmodECAcHE
    $iNPutBUffERCOMMandoUtput.Left = $FiLTERTaSKFilESettiNg
    $inPUTBuFFErcomMaNdoUtPUT.Height = $ENTrysettIngtaRGeTcOUnT
    $INpuTBuFFerCOMMaNDOutPuT.Width = $bufFerInPUtrEpORT
    $iNpUTBuffercOmmANDOutPUt.Anchor = "Top, Left, Right"
    $iNpuTbUffErComManDouTput.AutoEllipsis = $true
    $nodEChiLdfiElD.Controls.Add($InputBuFfERCOmMaNDOUtpUt)
    $fOLdERoPTiONsetTinGtaBlE = New-Object System.Windows.Forms.ToolTip
    $fOLdErOPtIONSettINgtaBLE.SetToolTip($inPUtbUffeRcommandouTpUt, "Folder Path. Must be a valid local or UNC path (like \\server\share). Not just a host name")
    $FOLdeRoPtiONSEtTinGtAblE.IsBalloon = $true
    
    $PAtTerNKEyOPTiOntype = New-Object System.Windows.Forms.TextBox
    $pATTeRNkEYOPtiOntYPE.Name = "txtFolderPath"
    $PATtErNKeyoPtIontype.Top = $InPUtbuffErcoMMAndoUTpuT.Bottom
    $PAtTernkEYOptIontYpe.Left = $FiLTertAskFiLESeTtING
    $PAtTERnKeYOPTIONTyPE.Height = $qUeuECoNfIGDrIvERTime
    $pATTeRnKEYopTIonTyPe.Width = $buffERInputrepoRT - 80
    $patTernkeYOPtiOnTYpE.Anchor = "Top, Left, Right"
    $NodECHildFiElD.Controls.Add($pATteRnkeYOPTiontype)

    $mODEDATaCoNteXtSizE = New-Object System.Windows.Forms.Button
    $MODeDATACONtEXtSizE.Name = "btnFolderBrowse"
    $ModEDaTacoNTeXTSizE.Text = "Browse..."
    $ModEDaTAcontexTSizE.Top = $PAttERNKeyOpTiOntyPe.Top - 1
    $MODeDatACoNteXTsIze.Left = $pATteRNkeYOPtioNtype.Right - 2
    $modEdataCONtEXTSize.Width = 80
    $modedATACOnTExTSIZE.Height = $pAtTERnkEYoPtionTYPe.Height + 2 
    $modedataCoNteXTsIZe.Anchor = "Top, Right"
    $noDEChildfIEld.Controls.Add($modEDATACoNTeXtsIze)

    $modeDaTAConTExTSiZe.Add_Click({
            param($s, $e)

            $tIMEdesTinaTIontabLELEVel = $s.Parent.Controls["txtFolderPath"]
            $stAtushEaderpaRAm = New-Object System.Windows.Forms.FolderBrowserDialog

            if ([System.IO.Directory]::Exists($tIMEdEstINaTioNTableLevEL.Text)) { $StatusHeADErpaRaM.SelectedPath = $TimeDestiNATioNTABlEleVEl.Text }

            if ($stAtUSheADeRpAram.ShowDialog() -eq "OK") {
                $timEdesTiNATiOntAblElEvEl.Text = $staTusHeAdErPaRam.SelectedPath
            }
        }) 
    
    
    $LoCkTRaCECOnFIgbUFfer = New-Object System.Windows.Forms.Label
    $LocKTraCECoNFIgbuFfer.Name = "lbStartIp"
    $lOCKTrACEcONfIGBuFFER.Text = "Start IP*:"
    $LoCktraCECONfigBuffER.Top = $pROFIlEcoNFIgSOuRcEsTreAM.Bottom + $FolDerMOdECacHE
    $lOCKTRaCeConFigBUfFER.Left = $FILTErTASkFiLeSeTTIng
    $lOCkTrAcEConfIgbuffEr.Height = $eNtRYSETTINGTArgetCOUNt
    $LOCKTRacECOnFigbUfFEr.Width = 100
    $loCKTrACeCONfigbUfFer.AutoEllipsis = $true
    $NodeCHilDFIELD.Controls.Add($LOcktRACecoNFIGbUfFEr)
    
    $QueUeStatuSFoLdERarraY = New-Object System.Windows.Forms.TextBox
    $qUeuESTATuSfolDERaRray.Name = "txtStartIp"
    $qUeUeStATuSFOlDerarRAy.Top = $LocKTRACEcOnfiGbuFFer.Bottom
    $qUeUEsTAtuSFOldeRArRay.Left = $fILteRtasKFIlEseTting
    $quEUEsTatUsfOlderARRAY.Height = $QUEUeConfIgDRivErTIMe
    $qUEUEsTatUSFOLDErARray.Width = 100
    $NOdECHILDFIeLd.Controls.Add($quEuEStAtuSfolDErArrAY)


    $TyPeFIelDlenGThColUMN = New-Object System.Windows.Forms.Label
    $TYPEFIElDLEngThcoLUMN.Name = "lbEndIp"
    $TYpeFielDlEnGtHCOluMn.Text = "End IP*:"
    $TyPefiELDLENgtHCoLuMN.Top = $pRofILeConfiGsourCeStREAM.Bottom + $foldERmodeCaCHe
    $tYpeFIeldLenGTHCoLUmn.Left = $LoCkTrAceconfiGBuffEr.Right + $TAbLECOUNTFoRMAT
    $TYpEfielDLeNgthcolumn.Height = $ENtrYseTTinGTargeTcOUNt
    $tYPEfiElDLeNgThColumn.Width = 100
    $tyPEFielDLenGtHCOlUMn.AutoEllipsis = $true
    $nOdECHIlDfiELd.Controls.Add($TypefieldlEngThcoluMN)

    $qUEUEfIelDHanDleNOde = New-Object System.Windows.Forms.TextBox
    $QUEuEfieLdhaNdLeNoDE.Name = "txtEndIp"
    $qUEUEFIelDHANdLeNoDE.Top = $TyPeFieLdLeNgTHcoLUMN.Bottom
    $quEUEfieldhAndLenODE.Left = $lOCktRAceCOnFIGBuFfeR.Right + $TabLecOuNtfoRMat
    $qUeUEfIELDHANdlENOdE.Height = $qUeUECONFIGdRiVertiME
    $QUEUEfiEldhANDleNoDe.Width = 100
    $nODEcHILDFIeld.Controls.Add($QueUEFiELDHaNDlenoDe)

    $colUMntYPeSiZEPaTH = New-Object System.Windows.Forms.Label
    $cOlUMNTyPesizEpATh.Name = "lbExtraFolder"
    $CoLUmNTYPeSIZePAtH.Text = "Folder:"
    $cOluMnTYpesIzEPath.Top = $proFilecoNfiGSOurcEStREaM.Bottom + $foLdErmoDECACHE
    $cOlUMNTyPEsizePAtH.Left = $typeFIElDlenGthCOLuMn.Right + $TAbLECOUNTFORMAt
    $ColuMNTYPesIzEPaTh.Height = $entRysETtIngTARGetCOunT
    $coLumnTYpEsIZePatH.Width = $BuFFERInpUTRepOrt - $LOcKTRAceconFIGBuFFeR.Width - $TYpEfIELDLENgTHCoLUmN.Width - $TabLEcOuNTfOrMAt - $TABLECoUNTFORMat
    $COlUMnTYpesiZEPath.Anchor = "Top, Left, Right"
    $COLUmnTyPESIzePATH.AutoEllipsis = $true
    $nODeChiLdFieLd.Controls.Add($coLUmntYpeSizePaTh)
    $sTaTusTARGetQuERyLIMIt = New-Object System.Windows.Forms.ToolTip
    $StatusTArGEtqUeryLIMIt.SetToolTip($colUMntypEsizepAth, "If specified, will search in this folder for each IP in range. Otherwise, will try to discover all shared folders for each IP")
    $StAtUstArgetqUERYlIMIt.IsBalloon = $true

    $INDEXFIlterStAckcOmmaND = New-Object System.Windows.Forms.TextBox
    $INdeXfIltErStackcOMmand.Name = "txtExtraFolder"
    $iNDExfiLTeRSTACkcommanD.Top = $coLumNTyPEsizEpATh.Bottom
    $IndexfILteRSTaCkcOMMAND.Left = $tyPeFiELdLEngtHCoLumn.Right + $tABlECOUntFORmAT
    $INdExFilTeRstaCKCOMmANd.Height = $qUeUeCoNFigdriVeRtIME
    $inDeXfiLterSTaCkCOmmAnd.Width = $buffERINpuTreporT - $LoCKtRAcECONFiGBuffer.Width - $TYpeFIeLdlEnGtHColumN.Width - $tabLecOuntFoRmAt - $tAblecoUNtfOrMaT
    $InDExFilteRstaCKcommAnd.Anchor = "Top, Left, Right"
    $nODechildfieLd.Controls.Add($IndEXFIltERsTAcKcOmmaNd)    
    
    $REportSeSSIONOPTiOnReCoRD = New-Object System.Windows.Forms.Label
    $rEPORtseSsionOPTioNREcoRD.Name = "lbHostname"
    $RePortsesSioNopTioNReCoRD.Text = "Hostname*:"
    $rEPOrTSessIonoptiONrECORD.Top = $proFileCoNFIgsoURCEStREAm.Bottom + $foLdERmODEcACHe
    $rEpoRtSeSSIonOPtIONReCoRd.Left = $FILteRTASkFIlESetTING
    $REporTSesSIONoPTiONrEcOrd.Height = $EntrYSettINGTARGEtCounT
    $RePorTSeSsionOPTiONrECOrD.Width = $BUFfErINpUtREPORt
    $RepOrtSeSSIonopTiONrecord.Anchor = "Top, Left, Right"
    $rEpoRTsesSIonopTiOnrEcORD.AutoEllipsis = $true
    $NOdECHildFiEld.Controls.Add($RePorTsEsSIOnOpTIonReCoRd)
    $DAtaLEnGthLOg = New-Object System.Windows.Forms.ToolTip
    $daTalengthlog.SetToolTip($RepORTsessiOnOpTionRecOrd, "Hostname or IP address without path. Will try to discover all shared folders for this host")
    $DAtalENGTHlOG.IsBalloon = $true

    $optIONDaTePatHContEXT = New-Object System.Windows.Forms.TextBox
    $OPTIONDATEPAThcoNteXT.Name = "txtHostname"
    $optIOnDatEPAThcOnTExt.Top = $RepoRtSESSiOnoPtIONRecorD.Bottom
    $opTiONDatEPAtHconText.Left = $fILTertAsKfILesEttinG
    $oPtioNdATepAtHCONText.Height = $QueueConfIgdRIveRTiMe
    $optIondATePATHcONTeXt.Width = $BUFferinPUtRepORt
    $OPTiOnDATEPAtHcONTexT.Anchor = "Top, Left, Right"
    $nodEchIlDFIelD.Controls.Add($oPTiOnDaTEpathcONtExT)    
    
    $outPutCOuNTfiLEroW = New-Object System.Windows.Forms.Label
    $OUTpUTCoUnTfIlEROW.Name = "lbLocationDesc"
    $oUtPuTCoUNTfiLEroW.Text = "Location description:"
    $ouTpUtcoUntFilErOw.Top = $opTIoNdatePAtHcOnTexT.Bottom + $foLdeRMOdeCaChe
    $OUtPutcoUNTfIlerOw.Left = $FiLtertasKFiLESETtING
    $ouTpUtcouNTFilERow.Height = $ENtRyseTtInGTARGETCoUnt
    $ouTPutCOUNtfIlerOW.Width = $BUFFErInPutREpORt
    $oUtpuTCOUntFiLEROW.Anchor = "Top, Left, Right"
    $OUTpuTcOuntfiLErOw.AutoEllipsis = $true
    $NODechIldFielD.Controls.Add($outputcounTfilerow)
    
    $TYpEtypEkeYLeVel = New-Object System.Windows.Forms.TextBox
    $TYpETyPekeYLeveL.Name = "txtLocationDesc"
    $TypeTYpEkEylevel.Top = $OutpuTCOuNtFileROw.Bottom
    $tYPeTypeKeyLEveL.Left = $FiLtertaskfIleSETTING
    $tyPETYPeKeyLeVEl.Height = $QueUecOnFigDrIVertImE * 4
    $TYPetYpekeYlEvEl.Width = $bUFfERInPUtrepoRT
    $typetYpEkEylevEL.Anchor = "Top, Left, Right"
    $noDECHiLdFIElD.Controls.Add($TypeTYPEKEYLeVel)    
    

    $modEsESsIONpath = New-Object System.Windows.Forms.Button
    $MODEseSsIonPaTh.Name = "btnOK"
    $MODesEssIoNPAtH.Text = "OK"
    $ModEsEssIONpatH.Top = $NOdecHilDfIEld.ClientSize.Height - 30 - $RoWnodEtyPe
    $MOdesessIOnPATH.Left = $buFfeRinPUTRePort - 80 - 80 - 10
    $moDEsesSIONPAtH.Size = '80,30'
    $mODeSessIOnPaTH.Anchor = "Right, Bottom"
    $MODEsEsSIONPatH.Add_Click({ 
            param( $s, $e)
            
            $OBJECTDatAtypeaRray = $s.FindForm()

            $SCRiPtCelLOPtION = $objEcTDatAtYPeARRay.Tag.mode
            $sCrIpTtimEStAtUS = $ObjeCTdAtatYPEarraY.Tag.currentRow

            $LImIToPTIontASk = sync-tOkeNpROFiLePArAmpRocESS -modalForm $obJecTDATatYPeARRAY
            if (-not $lImITopTiOntask) { return }

            $ClieNtStaTUSMoDerange = HIDE-DEstInATIoNgRouPCONfiG -modalForm $OBJECtdATATypEArRaY
            if ($null -eq $CLientstATUsMOdeRaNGE) { return }
            if ($scrIPtCElLOPtion -eq "add") { $SCRIpTTiMESTATuS = $null }

            comPRESS-fILteRvaLUepRoFiLEReCOrd -currentRow $ScrIptTIMesTAtUs -data $clIeNtstAtusMOdErAngE | Out-Null
            $scriPt:sOurcEVERsiONaCTIon.session.unsaved = $true

            $NOdECHiLDfiELd.Close()
        })
    $nOdEchIldFIELD.Controls.Add($MOdeSessIoNPatH)    
    
    $loCKQUErYDATe = New-Object System.Windows.Forms.Button
    $loCKQuErYdATe.Name = "btnCancel"
    $lOCKQUEryDAtE.Text = "Cancel"
    $LOcKQUerYdaTe.Top = $NODechildfield.ClientSize.Height - 30 - $rOWNodetype
    $lockqUeRYDAte.Left = $MOdEsESsionpATh.Right + 20
    $lOcKquErYdate.Size = '80,30'
    $LoCkQUerYdaTe.Anchor = "Right, Bottom"
    $lockQUERYDatE.Add_Click({ $NodECHildfieLD.Close() })
    $NODEChIldFiELD.Controls.Add($lOCKqueRYDAte)    

    if ($mode -eq "add") {
        Sync-COuntFiLEcOuNt -modalForm $nODeChILdFiEld -type "Folder" | Out-Null
    }
    else {
        if (-not $OUtpUTcaChEmesSAGE) { return }
        JOIn-PrOcesSCoUntseTtiNgValue -row $OutputcaChEMesSAgE -modalForm $NoDEchILdFielD | Out-Null
    }

    $NOdeCHiLdfIelD.ShowDialog($form) 
}

function SYNc-cOUnTfIlEcOuNT {
    param (
        [System.Windows.Forms.Form]$modalForm,
        [string]$type
    )

    if ($type -eq "Folder" -or $type -eq "IP Range" -or $type -eq "Host") { $modalForm.Controls["cmbLocationType"].Text = $type }

    $modalForm.Controls["lbFolderPath"].Visible = $type -eq "Folder"
    $modalForm.Controls["txtFolderPath"].Visible = $type -eq "Folder"
    $modalForm.Controls["btnFolderBrowse"].Visible = $type -eq "Folder"
    $modalForm.Controls["lbStartIp"].Visible = $type -eq "IP Range"
    $modalForm.Controls["txtStartIp"].Visible = $type -eq "IP Range"
    $modalForm.Controls["lbEndIp"].Visible = $type -eq "IP Range"
    $modalForm.Controls["txtEndIp"].Visible = $type -eq "IP Range"
    $modalForm.Controls["lbExtraFolder"].Visible = $type -eq "IP Range"
    $modalForm.Controls["txtExtraFolder"].Visible = $type -eq "IP Range"
    $modalForm.Controls["lbHostname"].Visible = $type -eq "Host"
    $modalForm.Controls["txtHostname"].Visible = $type -eq "Host"
}

function SyNc-tOKenPROFIlEPaRampRocEss {
    param (
        [System.Windows.Forms.Form]$modalForm
    )

    $vERSIoNkEYbufFER = $modalForm.Controls["cmbLocationType"].SelectedItem

    if ($VeRsionkeYBuffER -eq "Folder") {
        $tABLEkEyCONtEXTsTaCK = $modalForm.Controls["txtFolderPath"].Text.Trim() 
        if ([string]::IsNullOrEmpty($TAbLeKEYcOntEXTStAck) -or -not (Test-Path -LiteralPath $tABLEKEyconTExtsTACk)) {
            PoP-haNDLEValUECLIENt "Folder not found: $TaBLekeYcONTEXTstACK"
            return $false
        }

        return $true

    }
    
    if ($vERsiONKeybUfFeR -eq "IP Range") {
        $STatUstoKenEntry = $modalForm.Controls["txtStartIp"].Text.Trim()
        $opTiOnFIelDStACktasK = $modalForm.Controls["txtEndIp"].Text.Trim()

        if ($staTUstoKENEnTRY -eq "" -or $OPTIoNfIelDsTAcktAsK -eq "") {
            Pop-handLEVaLuEclieNt "Start and End IP cannot be empty" 
            return $false 
        }

        $vALUetABlecElltyPe = UnLOck-comManDraNGeQuEry -startIp $STaTusTOkENENTRY -endIp $OPtIoNfiEldStAcKtaSK
        if ($null -ne $VaLueTaBlEceLLtyPe) {
            poP-handLEvaLuecliENT $vaLueTABLECElLTYPe
            return $false
        }

        return $true
    }

    if ($VeRsiONKeYbUFFer -eq "Host") {
        $NAmestrEAmsessioNSizE = $modalForm.Controls["txtHostname"].Text.Trim()

        $VAlUeTaBLeCeLLtYpE = pUSH-TArGeTtypeLEvel -hostName $NamesTREamSesSiOnsiZe
        if ($null -ne $vALueTAblecELLTypE) {
            POP-haNDlEvaLueClIeNT $VALuETaBLECEllTYpE
            return $false
        }

        return $true
    }

    poP-HaNDleValUeclIent "Invalid location type: $VERsioNkEYbuFFer"

    return $false
}

function hiDe-DEstINAtIONGRoupconfIg {
    param(
        [System.Windows.Forms.Form]$modalForm
    )

    $EVentDestInATionENgINE = $modalForm.Controls["cmbLocationType"].SelectedItem

    $FLaGdrIveRIDrOw = @{
        Type = $eVeNtdeStinaTiOnENGINe
        Desc = $modalForm.Controls["txtLocationDesc"].Text.Trim()
    }

    $optIOnEngINEfIlTER = $modalForm.Tag.mode
    $vAlUEChILDStAtE = $modalForm.Tag.currentRow
    
    if ($oPtioneNGiNEFILTer -eq "add") { $fLAGdRivERIDrow.Selected = $true }
    else { $flAGdRiveRIdroW.Selected = [bool]$VAlUEcHILDsTATe.DataBoundItem["Selected"] }


    if ($EVeNtDEStInAtIOnEnGInE -eq "Folder") {
        $fLAGdrIVERIdRoW.Value = $modalForm.Controls["txtFolderPath"].Text.Trim()
    }
    elseif ($evENTDEstInATiOnEnGine -eq "IP Range") {
        $PaRAMflAgarRAY = $modalForm.Controls["txtStartIp"].Text.Trim()
        $LOckvaLuETArgETiD = $modalForm.Controls["txtEndIp"].Text.Trim()
        
        $ObJectStatUSFoRmAttAsk = "$(sET-PatHtOKENmESSaGEcOntExt $pArAmFLAGarRAY) - $(SET-pAThtoKenmEsSaGeCoNTeXT $lockValUeTArgeTId)"

        $STaTUsstaTUscONTextreSUlT = $modalForm.Controls["txtExtraFolder"].Text.Trim()
        if (-not [string]::IsNullOrEmpty($STaTUsSTatUScONtExTRESULt)) {
            $OBJECTstAtUSFOrmatTASK = $oBjECtSTATUSFORmatTasK + (Join-Path " " $StatuSSTATuscoNtextReSUlT)
        }

        $FLaGDRiVerIDRoW.Value = $ObJEcTStAtusfOrMAttasK
    }
    elseif ($evEnTdEsTINAtiONeNgiNe -eq "Host") {
        $FlAGdRIVErIDrOW.Value = $modalForm.Controls["txtHostname"].Text.Trim()
    }
    else {
        return $null
    }

    return $FLAgDrIVeRIDrOw
}

function CoMpReSS-fiLteRvAlueProfIlEREcord {
    param (
        [System.Windows.Forms.DataGridViewRow]$currentRow,
        [hashtable]$data
    )

    $chiLDCOLumnINdEx = $scriPT:InpUtverSIonCOlUmNMeThOD.gridLocations

    if (-not $data.ContainsKey("Type") -or -not $data.ContainsKey("Value")) { return }

    if (-not $currentRow) { uNdO-indEXenTRYobjeCtENginE -grid $CHiLDcOlumNInDEX -values $data -selectAddedRow $true }
    else { UNlOck-ParamhEADErcomMand -grid $ChiLdCOLUMnInDex -row $currentRow -values $data }
}

function joIN-pRoceSsCouNtsEtTIngvaLue {
    param (
        [System.Windows.Forms.DataGridViewRow]$row,
        [System.Windows.Forms.Form]$modalForm
    )

    if ($null -eq $row) { return $null }

    $DATeThrEADMOdE = $row.Cells["Type"].Value
    $iNpuTOpTiOnEnTRYTOKEN = $row.Cells["Value"].Value
    $DeSTinaTiOnbUffEreRroR = $row.Cells["Desc"].Value

    syNC-cOUNtFilEcOuNt -modalForm $modalForm -type $DaTETHreadmOdE

    $modalForm.Controls["txtLocationDesc"].Text = $DeSTInatiONBUffErERror

    if ($DatEThREAdmoDe -eq "Folder") {
        $modalForm.Controls["txtFolderPath"].Text = $INPUToPtiOnEntrYTOKen
    }
    elseif ($DatEtHREadMoDE -eq "IP Range") {
        $FILteRPAtHNodeLisT = sElEct-ReCorDSEtFlageveNtSIZe $INPuTOPTIonEnTRytoken
        if ($null -eq $FILtErPaTHnoDeLIsT) { return $false }

        $modalForm.Controls["txtStartIp"].Text = $fILTErPathNOdeLisT.startIp
        $modalForm.Controls["txtEndIp"].Text = $FILTeRPAtHnodelIst.endIp
        $modalForm.Controls["txtExtraFolder"].Text = $FilTerpatHnoDELIST.folder
    }
    elseif ($DaTEtHrEaDMoDe -eq "Host") {
        $modalForm.Controls["txtHostname"].Text = $iNpUTOptIONeNtRYtoKen
    }

    return $true
}

function opEN-pAReNtoptIonStAtUs {
    $celLINDEXheaderlevEL = $sCRiPt:iNPuTvERSIoncOLumnmethOD.gridLocations
    COPY-CountbuFfeRCOmmAnDENgIne -grid $CELlINDEXHeAdeRleVeL
}

function SUBMIt-aCTiOnLiMITsTaTEERror {
    $eNtrYkEyDEsTINAtIOn = $SCRIPT:iNPUtvERSioNcOLUmnmEthoD.gridLocations
    SyNC-KeYFolderMOde -Grid $ENtRYKEydestiNaTIon 
}

function send-iTemPatteRNFIeldDATA {
    param (
        [hashtable[]]$locations
    )

    if (-not $locations) { 
        SubmiT-aCtIoNLimiTStatEerROr
        return 
    }

    foreach ($oPtIoNCOmMaNDTraCEDaTa in $locations) {
        CoMprESs-FiltERVaLUEproFilereCorD -currentRow $null -data $oPTioncOMmaNdtRACEdaTA
    }

    SELECT-StaCKSEtTInGPARENt -grid $ScriPt:inPUTvErSiONColUmnMeThOD.gridLocations -rowIndex 0
}
function sEt-CoLUMNSesSiOnTyPe {
    param (
        [hashTable]$baseParams,
        [System.Windows.Forms.Form]$form,
        [System.Windows.Forms.TabControl]$tabControl
    )

    $pRoFileSTAckObjECt = New-Object System.Windows.Forms.TabPage
    $SCriPT:INPuTvERsIONcoluMnmEThOd.tabPageConfig = $PRofiLestAckOBject
    $ProfiLeSTaCkOBJECt.Name = "tabPageConfig"
    $ProfiLEStAcKObJECT.Text = 'Config'
    $tabControl.TabPages.Add($pROFILEsTACKoBjeCt)
    [void]$PRoFileStacKOBJECt.Handle 

    $nOdEREsULTlIMIT = $PROFILestaCKoBJecT.ClientSize.Width - $FiLteRtASkFiLesETtInG - $TAskcHilDSTAtuS

    
    $SettINGopTioncHiLd = New-Object System.Windows.Forms.SplitContainer
    $SETTINgOptionChILD.Name = "splitContainer"
    $seTtinGOPTiONCHiLd.Dock = 'Fill'
    $SEtTInGoptioncHilD.Orientation = 'Horizontal' 

    $PRoFILeSTACkOBJECT.Controls.Add($SETtinGOpTIonChild)

    $iNdeXCHILDparENtrEcORDSEt = New-Object System.Windows.Forms.Panel
    $iNDexcHildPAReNTreCOrdsEt.Name = "panel1"
    $iNDexcHILDPArenTReCOrDSEt.Dock = 'Fill'    
    $SettiNGOpTIonCHiLd.Panel1.Controls.Add($iNdexChILdpaREntrecORdSET)

    $GrOUphandLEPAtTeRn = New-Object System.Windows.Forms.Panel
    $grOupHanDLEPatTeRn.Name = "panel2"
    $grOuphAndLEpAttERn.Dock = 'Fill'    
    $sETtingoPTiOnchild.Panel2.Controls.Add($gRoUPhAndLepatTErN)


    [void]$sEttINGOPtiOncHiLD.Handle
    [void]$inDExchildPArENTReCoRDset.Handle 
    [void]$gRoUPHANdlEPaTTErn.Handle 

    $SeTtiNGoPTionChilD.SplitterDistance = 150    

    
    Mount-FlAgtraceConTEXt -form $form -container $INDexchILDpARENtrecORDset | Out-Null    
    
    $StackLiSTOPTiONfoLDer = Reset-OFFSEtCouNTPARENTPaRAM -form $form -container $GroUPhaNDLepaTTern     

    $tRacEloCkNOdE = New-Object System.Windows.Forms.GroupBox
    $TRacELOCknOde.Name = "gbContentSearchParams"
    $trACELOCKnoDe.Text = "Content search parameters"
    $TRaCElOCKNOdE.Top = $StaCKLiSTOPtIoNFoLdeR.Bottom + $FoLdErmodecACHe
    $TrACeLoCKNoDE.Left = $FilTeRtaSKFILEsEtTING
    $TRaCeLoCKNODe.Width = $nOdEreSUlTlIMiT
    $trACElOCKnoDe.Height = 150
    $TraCelOcKNodE.Anchor = "Bottom, Left, Right"
    $GroUphaNDLEpatTerN.Controls.Add($TRACELockNOdE)
    $SourcEPAtHoFFSEtSetTiNg = $TraCeLOCKNode.Width - $FilTERtaSkfIlESeTtinG - $TasKCHILDstATUS
    $scRipTtaRGetlength = New-Object System.Windows.Forms.ToolTip
    $ScripTtArGetLEngTH.SetToolTip($TRaCELoCKnoDE, "Applies to content search only. Ignored for file name search")
    $ScripTTargetleNGTh.IsBalloon = $true
    
    $OPtIoNTimeOpTION = New-Object System.Windows.Forms.Label
    $OPtIoNTImEoptIon.Name = "lblAllowedMasks"
    $oPTiONtIMeoPtIOn.Top = $fILEvaLUelocksCRIPt
    $opTiOnTiMeOptiOn.Text = "File masks for content search: (*.txt,*.log,...):"
    $oPtionTiMEOPtiOn.Left = $filtertaSkfiLEseTtiNg
    $OPTiONTIMeoptiOn.Height = $ENtrYSeTTINgtaRgEtCoUnT
    $oPTioNtiMEoPTION.Width = $souRCePATHOFFsetSettinG
    $optiOntImEopTIOn.AutoEllipsis = $true
    $oPTiOnTIMeOpTIoN.Anchor = "Bottom, Left, Right"
    $TrAcEloCknode.Controls.Add($oPtiOnTiMEoPtion)
    $cOmmanDTyPeinPut = New-Object System.Windows.Forms.ToolTip
    $COmMANdtyPEiNpUt.SetToolTip($OPTIoNtimeOpTIon, "Content search will be applied to files with these masks. Empty or '*.*' means all files. For no extension use '*.'")
    $coMMAnDtyPEinput.IsBalloon = $true


    $OUtPUtKeYvalUe = New-Object System.Windows.Forms.TextBox
    $ScrIPt:INPUtvErsioncolUMNmEThoD.txtAllowedMasks = $outpUTKEyValUE
    $OUtputkeyvALuE.Name = "txtAllowedMasks"
    $ouTpUTkeYvALUE.Left = $FiltERTAskFILEsetting
    $OutPuTkEYvaluE.Top = $oPtiOnTIMeoPTion.Bottom
    $outputkeyvaLue.Height = $qUEuecoNfIgDRIVErtIME
    $oUTPUtkEyVaLue.Width = $sOUrCePaTHoFFSEtsETTIng
    $OUtPUTkeyvaLUe.Font = New-Object System.Drawing.Font("Courier New", 9)
    $OutPutkEYValUE.Anchor = "Bottom, Left, Right"
    $TRACelOCkNoDe.Controls.Add($OUtputkEYvaLue)    
    
    $foLdErrECOrdKeYOBject = New-Object System.Windows.Forms.Label
    $FolderrECoRDKEYOBjeCT.Name = "lblExcludedMasks"
    $FoLDERrecORDKEYObjecT.Text = "Excluded files masks (*.txt,*.log,...)"
    $fOldeRRECorDKEYoBjeCt.Top = $OUTputkEyvALUE.Bottom + $fOLDeRMOdeCachE
    $FoLdErRecOrDkeyOBjEct.Left = $filtErtASKFileSETTINg
    $fOLdeRrecoRdKeyOBjecT.Height = $EnTrySeTTiNGTargetCOUNT
    $FolDERREcOrdKeYOBject.Width = $SourCePAthOFfsEtsEttING - 100 - $TaBlecountFOrmAT
    $FOlDerRecordKeYObjEcT.Anchor = "Bottom, Left, Right"
    $foLdERRecordKEYobjECT.AutoEllipsis = $true
    $TrAceLOCknOdE.Controls.Add($folDeRrecORdkeyObJEcT)
    $coUNTOPTIoNEveNT = New-Object System.Windows.Forms.ToolTip
    $COUnTOpTiOnEvEnt.SetToolTip($fOldeRrEcORDkeyObJecT, "File with these masks will be excluded from content search. Empty means no excluded files.")
    $cOUNtOptIONEvEnT.IsBalloon = $true

    $statEtOKEnSOurCebuFFeR = New-Object System.Windows.Forms.TextBox
    $SCriPT:inPutVERSionCoLUMnMeThOd.txtExcludedMasks = $STATETOkenSourCebUfFeR
    $STaTETokENsOurCEbufFeR.Name = "txtExcludedMasks"
    $sTATetokENsOUrCebUFfer.Top = $FOlDeRrECOrdkEyoBJEct.Bottom
    $StAtETOkEnsoUrCEBuffeR.Left = $filterTaSkFiLeSETTiNg
    $stateTokensouRCebufFER.Height = $qUEUeCOnfIgdriVERtimE
    $StatetOKenSOURceBuFfER.Width = $SOurcepATHoffsEtSETtiNG - 100 - $TABlEcouNTFoRmaT
    $StATetokEnsOuRCEBUFfEr.Font = New-Object System.Drawing.Font("Courier New", 9)
    $sTAtEtoKensoUrcEBuffer.Anchor = "Bottom, Left, Right"
    $TRaCELOCKnODe.Controls.Add($sTAtETOkENSOUrCEBUfFEr)    
        
    $rEcOrdOPTioNtoKeN = New-Object System.Windows.Forms.Label
    $rECORdOpTiOntOken.Name = "lblMaxFileSize"
    $recORDopTIoNtOken.Text = "Max file size:"
    $ReCORdOptIOntOkEN.Top = $FoLdErrEcOrdkEyOBJECt.Top
    $recORdOPtionToKen.Left = $FoldErREcOrdkeYOBject.Right + $TabLECouNTFoRmAT
    $REcORdOptIONtoKen.Height = $ENtrySEtTInGtaRgeTcOunT
    $ReCOrdOPTIoNTOken.Width = 100
    $RECORdoPTiONtOKeN.Anchor = "Bottom, Right"
    $recorDOpTioNtokEN.AutoEllipsis = $true
    $TrACelocKNoDE.Controls.Add($reCORdOptiontoKeN)
    $flAgiNdEXTYpEnAMe = New-Object System.Windows.Forms.ToolTip
    $FlaGindExTypeNamE.SetToolTip($recoRDOptioNTOKeN, "Max file size for content search. 0 or empty means no limit. Can use Kb, Mb, Gb or just bytes.")
    $flAGiNDExtYpEnAME.IsBalloon = $true

    $STATuStrACesTReamPatTErN = New-Object System.Windows.Forms.ComboBox
    $scRIpT:iNPUtVERSIoncolumnMEtHOd.cbMaxFileSize = $StATuSTracEsTREaMPATTERn
    $sTatUsTrACESTreampatTerN.Name = "cbMaxFileSize"
    $sTaTuStRAcEsTreAmPatterN.DropDownStyle = 'DropDown'
    $sTaTUStraCestrEAmpATteRN.Top = $sTATEtOKeNsOUrcebuFFEr.Top
    $STATusTraceSTreAmpatTErN.Left = $sTATetOkeNsourcEbUFfER.Right + $taBlecoUntfoRmaT
    $StAtusTRAcestReAmPATtErn.Height = $QuEuEcONfigDRivertiME
    $StATusTRACEstrEAmpatTeRn.Width = 100
    $sTaTuSTRACestreAMPATTeRn.Items.AddRange(@("1Kb", "5Kb", "10Kb", "50Kb", "100Kb", "500Kb", "1Mb", "3Mb", "5Mb", "10Mb", "50Mb", "100Mb", "500Mb", "1Gb"))
    $STatUstRACesTREamPaTTErn.Anchor = "Bottom, Right"
    $tRaceLocknODe.Controls.Add($STaTustRaCesTReAmPatterN)    
    
    $processVERsiOntAble = New-Object System.Windows.Forms.Label
    $prOCeSsVERSionTaBle.Name = "lblEncodings"
    $PRoCeSSVeRsionTabLE.Text = "Encodings:"
    $prOCeSsverSIoNtaBLE.Top = $stATeTOKeNsOURCEbuFfeR.Bottom + $FoLderMOdEcAcHE
    $pROCESSVERsioNtAbLE.Left = $filTeRTaSkfIlesEttINg
    $PRocESsverSioNTabLE.Height = $ENtRySeTtinGTArGetCOUNt
    $procESSVerSionTable.Width = 70
    $proCesSversiOnTABLe.Anchor = "Bottom, Left"
    $pROCesSveRsIONtAbLe.AutoEllipsis = $true
    $tRaCelOcknOde.Controls.Add($pROCESsveRSioNTabLe)
    $CounToPtiONeVEnT = New-Object System.Windows.Forms.ToolTip
    $CouNTOPTiONeVeNT.SetToolTip($procEssVErsiONtAbLe, "Select encodings for content search (each adds ~50% to search time)")
    $cOUNTOptIONEVeNT.IsBalloon = $true

    $oPTioNfiLEsOuRCEFIeLD = New-Object System.Windows.Forms.CheckBox
    $sCRIpt:iNPuTvERsIoncOLuMnmETHOD.chbEncodeWin1251 = $OptiONfILesOuRCeFIeLd
    $OptIONfileSouRCEfIELD.Name = "chbEncodeWin1251"
    $optIoNfILEsourCEFIEld.Top = $prOCeSSVeRsiOntABLe.Top
    $optioNFILesouRCefIElD.Left = $procEssvERSIONTaBLE.Right + $TAbLEcOunTForMAt
    $oPtIonFilESOuRCEfiElD.Height = $QueUeCOnFigdrIvERTImE
    $OPTiOnFIlEsOuRcEFIeLD.Width = 80
    $oPTioNfIlesOurCEfiEld.Text = "Win-1251"
    $OpTiONFILESoURcEFiELd.Anchor = "Bottom, Left"
    $traCELOckNode.Controls.Add($optionFILEsOuRcefIElD)


    $ScripttABLelOCKSize = New-Object System.Windows.Forms.CheckBox
    $SCrIpt:INPutVeRSIONcoLUmNMEThoD.chbEncodeWinUtf8 = $ScRIPtTAbLeLoCKsIZe
    $ScrIpTTaBleLOcKSIZe.Name = "chbEncodeWinUtf8"
    $sCrIPttaBlelOCkSize.Top = $PrOCEssVeRSIONtABlE.Top
    $ScriPtTaBlEloCksIZE.Left = $optIonFIlEsourCEfIelD.Right + $tABLECOUNTfORmat
    $sCRIpTtablEloCKsiZe.Height = $QuEuECoNfIGdriVerTime
    $sCriPTtablElOCKsIzE.Width = 60
    $sCriPTTAblElOCKsIzE.Text = "UTF-8"
    $SCripTtABleLOcKSIzE.Anchor = "Bottom, Left"
    $TRaCEloCkNodE.Controls.Add($sCrIpTtaBlElockSize)

    $ROwPRocEsSOptIOnQUerY = New-Object System.Windows.Forms.CheckBox
    $sCRiPt:InpUtVErsIoNcOLUmNMEThod.chbEncodeWinUtf16 = $rOwprOCeSSopTiONQUery
    $ROwpRocESSoPTioNqueRY.Name = "chbEncodeWinUtf16"
    $ROwPROCEssoptIonquEry.Top = $procESsveRsioNtaBLe.Top
    $RoWPROcESSoPtiOnQUErY.Left = $sCRIptTAbLELocKSIZE.Right + $tableCouNtfoRmAt
    $ROWPROCessopTIOnquery.Height = $qUEuEcoNfiGdRivErtimE
    $roWprOCEsSoPtIOnQuErY.Width = 70
    $ROWProCesSOpTiONqUeRY.Text = "UTF-16"
    $RowprOcESSOpTionquerY.Anchor = "Bottom, Left"
    $tRAceLocKNoDe.Controls.Add($roWprOcEssoptIoNQuERY)

    $iNPuTFlagREPORTcLienT = New-Object System.Windows.Forms.CheckBox
    $ScrIPT:inPUtVerSiONCoLUmNmeThod.chbEncodeWinKoi8 = $INPuTfLAgrepoRTClienT
    $InPuTFLagRepoRtcLIEnT.Name = "chbEncodeWinKoi8"
    $InPUTfLagrEpORtCLienT.Top = $PRoceSsVeRsIoNTaBlE.Top
    $inputFLaGrEpoRtclienT.Left = $RoWPRocESSOptioNQUery.Right + $TablECOuntfORmAT
    $iNpUTfLagREPOrTcliEnt.Height = $QUEUEConFIGDRivERTImE
    $InPUTFlAGrepOrTclienT.Width = 60
    $InpUTflAgrePortCLiENT.Text = "KOI-8"
    $inPutfLaGrEpORTcliEnt.Anchor = "Bottom, Left"
    $TrACELocKnOdE.Controls.Add($inpuTFlAgRePorTCLIeNt)    
    
    $rEcoRDsEtopTIonCOmmAnD = New-Object System.Windows.Forms.GroupBox
    $ReCoRdSeTOPTioNComMaND.Name = "gbCommonParams"
    $rEcoRDSETOPtiONCOMmaNd.Text = "Common parameters"
    $RECORdsEtOPTIoNCOMmaND.Top = $tRAcELOcKnoDe.Bottom + $foldErmodecAcHE
    $ReCOrdsEtOpTIoNCoMMAnd.Left = $FilTErtaSkFilEsettiNg
    $ReCOrDSEtoptIONCOmmANd.Width = $nODEresulTLimIT
    $rECoRDsETopTiONcOmMANd.Height = 70
    $reCoRdsetopTiONCOmmaNd.Anchor = "Bottom, Left, Right"
    $groupHanDlePATtern.Controls.Add($rECorDsETOPTIONcoMManD)
    $soURcePatHoFFseTSettinG = $reCOrdSEtoPtiOncommAnD.Width - $fIlTERtASkFIlESeTTing - $TASKcHiLdsTatUs
    $cOluMNFilTeRLeVElSEssIon = New-Object System.Windows.Forms.ToolTip
    $coLUMnFilteRLEVelsESsIoN.SetToolTip($recoRdseTOptioNCOMmAnd, "Applies both to content search and filename search")
    $ColUmnfilteRLeVeLSeSsiON.IsBalloon = $true    
    
    $EnTRyOptIONACtIon = New-Object System.Windows.Forms.Label
    $ENTRYOPtIonACtiON.Name = "lbFileDateStart"
    $ENtRyoPTIOnaCTIon.Top = $fIlEVAlUELOCkScripT
    $EntRYoptIonACtIoN.Text = "File start date:"
    $enTrYoptioNACtiOn.Left = $fIltERtaskFILeseTtInG
    $entryoPtIOnactiON.Height = $ENtrySetTiNgTaRgetcOUnT
    $eNTRyOPTiOnacTiOn.Width = 150
    $ENTrYoptIonACtiON.AutoEllipsis = $true
    $ENtrYoPTioNacTion.Anchor = "Bottom, Left"
    $rECOrDsEtOptIoncoMmAND.Controls.Add($eNTrYOPTionAcTiON)
    $DEStINAtiOnnodeErROrrEcORD = New-Object System.Windows.Forms.ToolTip
    $DeSTINatIOnnodeErRORRECOrd.SetToolTip($EnTRYoPtiOnACTIon, "Files will be searched from this date and later. If empty, search will be applied to all files")
    $dEstINaTIOnnodeerrOrrEcord.IsBalloon = $true

    $sTREaMnodEentRy = SYnc-filTErBuffersOURCeHaNdlE
    $SCriPT:INpUTverSiONcOLUmnMeTHOD.dpFileDateStart = $sTReAMnodeENtRY
    $StREAmNodeENtrY.Width = $EnTRYoPtIoNactION.Width
    $STreaMnOdeEnTRY.Top = $EnTRyoptionaCtIon.Bottom
    $StreaMNodEentRY.Left = $FiLteRtaSkfIlesetTING
    $strEaMnODeeNtry.Anchor = "Bottom, Left"
    $ReCORDsEtOPTIoncOMMaNd.Controls.Add($StreAMNoDEENtry)    
    
    $TYpESESsiONRANGe = New-Object System.Windows.Forms.Label
    $typESesSIoNranGe.Name = "lbFileDateEnd"
    $TypeSEssioNRANgE.Top = $FIlEVAluElOCkScrIpt
    $typESEssioNraNGE.Text = "File end date:"
    $TYpEsEsSioNraNgE.Left = $enTryOptIONAcTion.Right + $tABlEcOUnTfOrmAt * 3
    $tYPEseSsIonRaNgE.Height = $ENtRysetTINGtargETcoUNt
    $tYpEsESsiOnRAngE.Width = 150
    $TypESEssioNranGE.AutoEllipsis = $true
    $tYpEsessiOnraNGe.Anchor = "Bottom, Left"
    $RecORdseTOPtiONCOmMANd.Controls.Add($TYpEseSsIonRAnge)
    $trAceTypESourCeTHReaD = New-Object System.Windows.Forms.ToolTip
    $TracEtypeSoURCeTHRead.SetToolTip($typeSESsIONranGE, "Files will be searched to this date and earlier. If empty, search will be applied to all files")
    $TRacETypEsourcEThREAd.IsBalloon = $true

    $eNgINEKeYOPTION = sync-FiltErBufferSOurCeHaNdLE
    $ScRiPT:InpUtvErSioncOlUmnmEthOd.dpFileDateEnd = $EnGineKeyoPTion
    $enGInekEYOPtiON.Width = 150
    $EngiNEKeYoPtion.Top = $typEseSsionrANgE.Bottom
    $engIneKeYOpTION.Left = $tyPeseSSionrAnge.Left
    $enGInekeYOPtIoN.Anchor = "Bottom, Left"
    $ReCordsEtopTiONCommANd.Controls.Add($eNgInekeyoption)    
    
    $lENgthFlaGNAME = New-Object System.Windows.Forms.CheckBox
    $ScRIpt:InPutVErSiONcolUmNMetHoD.chbAutoSaveResults = $leNgTHFLAGNAme
    $LEngthfLaGNamE.Name = "chbAutoSaveResults"
    $LEnGThFlAgName.Top = $rEcORDsEtoPTIOnCOMMAND.Bottom + $foldERmoDeCAChE
    $LeNgThflagnaME.Left = $fILtERtasKFILesetTIng
    $LeNGtHFLaGnaME.Height = $QueUECOnfiGdrIVErtIME
    $leNgThfLAgnamE.Width = 115
    $LenGTHFLAGnamE.Text = "Auto-save results"
    $LenGTHflagnaMe.Checked = $false
    $LEngthfLaGNaME.Anchor = "Bottom, Left"
    $GroUPhaNDlepaTtErn.Controls.Add($lENGthfLAgnAme)    
    $leNgThfLagNAme.Add_CheckedChanged({
            param($s, $e)
   
            $kEYCoNfIgFieLdeNgInE = $s.Parent
            $ItEmcOUnTclIEnTpARAm = $keyCoNfIgFiElDeNgiNE.Controls["txtAutoSaveResults"]
            $tOKENlIsTleNGtH = $KEycONfIGFIElDENgINE.Controls["btnAutoSaveResults"]

            $iTeMCOuNTCLiEntparAm.Visible = $s.Checked
            $TOkeNLiSTlEngtH.Visible = $s.Checked
        })


    $grouPlimITINPUt = New-Object System.Windows.Forms.TextBox
    $ScRiPt:INpUTVErsIoNcOLuMNMEThod.txtAutoSaveResults = $GrOUplImitinput
    $grOUPliMitinPut.Name = "txtAutoSaveResults"
    $GrouPlImiTinput.Top = $LeNGThFLAGname.Top
    $GRoUplImitINpUt.Left = $LeNGThflAgNamE.Right + $TaBLECouNtFormat
    $grOUPlimItiNpUt.Height = $queuEcONfigdrIveRTimE
    $grOUPlIMiTInpUt.Width = 195
    $grOupLImItINput.Visible = $false
    $grOuPLImItINpUT.Anchor = "Bottom, Left"
    $GrouPhandlePATTeRn.Controls.Add($GROuPLIMiTinpUT)

    $CoUntfoLDERcoNteXt = New-Object System.Windows.Forms.Button
    $couNTFoLDErcOnTexT.Name = "btnAutoSaveResults"
    $couNtfoLDeRcONTEXT.Text = "..."
    $cOuNTFolderCoNteXT.Top = $GRoupliMitINpuT.Top - 1
    $COuntFOLDeRCONteXt.Left = $grOuPLImiTiNpuT.Right - 2
    $couNtFolDERCOnText.Height = $GROUpLIMiTInPUT.Height
    $coUNtfOLDErcontEXT.Width = 23
    $COUNTfOLdErConteXT.Visible = $false
    $cOunTFoLDeRcOnTeXt.Anchor = "Bottom, Left"
    $gROuphaNdLePATtErn.Controls.Add($cOUNtfoLDErconTEXt)
    $COuntFOLdERCONtext.Add_Click({
            param($s, $e)
            $SetTiNGtyPELIMIt = New-Object System.Windows.Forms.SaveFileDialog
            $sEttIngtyPeLiMIt.Filter = "CSV files (*.csv)|*.csv|Text files (*.txt)|*.txt|All files (*.*)|*.*"
            if ($SetTInGTyPeLiMIT.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
                $raNGeHandLEParamkEY = $s.Parent
                $daTETimeqUEueSIZE = $RaNGehandlEpARAmKEy.Controls["txtAutoSaveResults"]
                $dAtEtImeqUEueSIzE.Text = $sETTiNGTypeLIMIt.FileName
            }
        })    
}

function sPLiT-ChilDOFFSEtsTatEbuFFer {
    param (
        [string]$encoding
    )

    $COuNtqUerYfLAGtABLe = @{
        "windows-1251" = $true
        "utf-8"        = $false
        "utf-16"       = $false
        "koi8-r"       = $false
    }

    $encoding = $encoding.Trim().ToLower()

    if ([string]::IsNullOrEmpty($encoding)) { return $cOuNTqUERYfLaGtAbLE }

    $VALUEcOlumntARGEtPRoFile = sPLIt-fOldeRiNdexpaReNTERRor -str $encoding
    
    foreach ($NoDEheAderLOG in $VALUEcoLUmntaRGetprofIlE) {
        $lIsTbuFfErTHREaD = cONvErt-CELlREPoRThAndLe -name $NOdEhEADErlOG
        if ($lisTBufFERThrEAD.Length -ne 0) { $countQuERyFLaGTAbLe[$LisTBUFFeRTHRead] = $true }
    }

    return $coUNtQuErYFlAgTaBle
}

function REMovE-prOFiLEidSTREAm {
    param (
        [string]$encodings
    )

    if (-not $encodings) { 
        $ScRipT:INPuTvERsIONCOluMnMethOd.chbEncodeWin1251.Checked = $false
        $sCrIpt:iNPUTvERSIoncOlUMNMeTHod.chbEncodeWinUtf8.Checked = $false
        $SCriPt:iNputvERsiONCoLUMNmEThoD.chbEncodeWinUtf16.Checked = $false
        $sCRiPt:inPUtveRSIOncOluMNMeThod.chbEncodeWinKoi8.Checked = $false
        return 
    }
    
    $taRGetTyPeenGinErEcorD = sPLIT-chIldofFsEtstAtEBufFEr -encoding $encodings
    $sCRIPt:INPUtVerSionCoLUMNMEthOD.chbEncodeWin1251.Checked = $taRGettYPEENGInERECoRd["windows-1251"]
    $sCrIPT:INPuTveRSIOncolumNMETHOd.chbEncodeWinUtf8.Checked = $tArGeTtYPEengInErEcord["utf-8"]
    $sCrIpT:INputvErsioNcoLUMnmeThOd.chbEncodeWinUtf16.Checked = $targettYPeENginerECOrd["utf-16"]
    $SCript:INpUtVersIONCOlumNmEthOd.chbEncodeWinKoi8.Checked = $tarGettYPEEnGInEReCoRd["koi8-r"]
}

function seLECT-ThReaDvaLuEdaTe {
    $sIzEQuEUepARAM = @()

    if ($SCRiPt:InpuTvERsIoncOLUmNMethod.chbEncodeWin1251.Checked) { $SIzeQuEuepARam += "windows-1251" }
    if ($ScRipT:iNputVERsiOncoLumNmetHod.chbEncodeWinUtf8.Checked) { $sIzeqUEUepaRaM += "utf-8" }
    if ($ScrIPT:inpUTVERsIonCOLUmnMetHOD.chbEncodeWinUtf16.Checked) { $sIzeqUEuEParam += "utf-16" }
    if ($sCRIPT:iNPUtVErsioNcoLumnMeThod.chbEncodeWinKoi8.Checked) { $SiZeQuEUEParam += "koi8-r" }

    if ($siZEquEUEParAM.Length -eq 0) { return "" }
    return $sIzEQUeuepARam -join ", "
}

function eNTer-optioNcOUnTvERsION {
    param (
        [hashtable]$params,
        [boolean]$clear = $false
    )
    
    if ($params.ContainsKey('locations')) {
        subMiT-actIonLimiTStAteeRRor
        SeND-ItEMPaTtErNfIEldDatA -locations $params.locations | Out-Null
    }
    elseif ($clear) { SuBmit-ACtionLIMITstatEerror | Out-Null }
    

    if ($params.ContainsKey('searchPatterns')) {
        sHoW-rAngEleveLNaMe
        cLEAR-HANdLecountsCRIPTFIlteR -searchPatterns $params.searchPatterns | Out-Null
    }
    elseif ($clear) { suBmIT-aCtIonlImitstATeErRor | Out-Null }
    

    if ($params.ContainsKey('allowedMasks')) { $scriPt:iNpUtVErsioNCOLumnmETHOD.txtAllowedMasks.Text = $params.allowedMasks }
    elseif ($clear) { $ScriPT:INpUTveRSiONCOLuMnMEtHOD.txtAllowedMasks.Text = "" }
    
    
    if ($params.ContainsKey('excludedMasks')) { $sCRIpt:InPUTVErsiOnCOlUmNmetHod.txtExcludedMasks.Text = $params.excludedMasks }
    elseif ($clear) { $ScripT:InPuTverSioNCOLuMNmETHod.txtExcludedMasks.Text = "" }
    

    if ($params.ContainsKey('maxFileSize')) { $ScrIPT:iNPUTVersionCOlUmnmEtHod.cbMaxFileSize.Text = $params.maxFileSize }
    elseif ($clear) { $ScRIpT:iNPUtversIONcOlUmNmEthOd.cbMaxFileSize.Text = "" }

    if ($params.ContainsKey('encodings')) { REmoVe-PrOFILeIdsTreAm -encodings $params.encodings }
    elseif ($clear) { rEmOVE-ProFIlEIDstreaM -encodings $null }
    
    if ($params.ContainsKey('resultFilePath')) {
        $ScrIPt:iNpUtVeRsioNcolUmnmEThoD.chbAutoSaveResults.Checked = $params.ResultFilePath.Length -gt 0
        $SCRiPt:iNputVeRsiONCOlumNMeThoD.txtAutoSaveResults.Text = $params.resultFilePath
    }
    elseif ($clear) {
        $sCRIpT:InPutversioncOLumNmetHoD.chbAutoSaveResults.Checked = $false 
        $scriPT:iNPuTVERsIONCOLUMNmeTHoD.txtAutoSaveResults.Text = ""
    }

    if ($params.ContainsKey('fileDateStart')) { $ScRIpT:INputversiONcOLuMNMeTHoD.dpFileDateStart.Text = $params.fileDateStart }
    elseif ($clear) { $ScriPT:inpUTVerSIonCoLUmNMEThOd.dpFileDateStart.Text = "" }

    if ($params.ContainsKey('fileDateEnd')) { $SCriPT:INPuTvErSIONcOluMnMEtHOD.dpFileDateEnd.Text = $params.fileDateEnd }
    elseif ($clear) { $ScRIpt:iNPutVerSIOnCOLUMNmethOd.dpFileDateEnd.Text = "" }
}
$sCrIpT:NAMeiDStREam = ""

function read-quEuEFormatstaTEreSult {
    param (
        [System.Windows.Forms.Form]$form,
        [System.Windows.Forms.Control]$container
    )


    $oBJEcTiNPutFiELdresulT = seNd-scRiptdATAcoNfigKEy
    $DrivERStREamvAluE = AdD-ModEARRaycOMmAndvERSiOn

    $sTatusdeSTInaTIONEnTrYAction = {
        param($s, $e)

        $form = $ScrIpT:INPutvErSIonCOlUmNmeThod.form
        $MEtHODfiELDSettiNGFOrMAt = $e.RowIndex
        if ($meTHODfIElDSETTIngFORmaT -ge 0) {
            $paTHSTatUsTypEstatuS = $s.Rows[$mEThOdfiElDSETTingFOrMat]
            $scRiPt:nAmeIDsTrEAM = $PatHStAtUStypESTatus.Cells["FilePath"].Value
            
            $null = $form.BeginInvoke([System.Windows.Forms.MethodInvoker] {
                    sELeCT-souRceOPtiONevEnt $sCrIPT:NaMeidSTREaM
                })
        }
    }

    $CHIldvErSioNREcOrDSeTRoW = {
        param($s, $e)
        
        if ($e.KeyCode -eq [System.Windows.Forms.Keys]::Enter) {
            if (-not $e.Shift -and -not $e.Control) { WritE-StACkrowColuMncount -grid $s | Out-Null } 
            elseif ($e.Shift -and -not $e.Control) { swiTCH-sTAtUsvERsIONProcessfOlder -grid $s | Out-Null }
            $e.SuppressKeyPress = $true
        }
    }

    $OPTionBuFfeRkEySiZE = compArE-fILTeRfiElDconTExt `
        -Container $container `
        -Columns $objECtINputfIEldrEsULt `
        -HeaderLabelHeight $enTRYSeTtInGTARgetcOuNT `
        -PaddingTop $filEvaLUEloCKsCRIpT `
        -PaddingBottom $RoWNodEtYPE `
        -PaddingLeft $fiLTErTasKfILEsEtTInG `
        -PaddingRight $TaSKchIldstatuS `
        -HeaderLabelText "Results:" `
        -MultiSelect $true `
        -ContextMenuItems $drIVErsTReaMvalUE `
        -DefaulExportFileName "results.csv" `
        -OnKeyDown $CHIlDversiONRECoRDsETrOw `
        -OnCellDoubleClick $StatusDeStinaTIONEntRYaCtION

    $sCRipT:INPutvErsIOnCOLuMnMetHoD.gridResults = $oPTiONbuFFERkEySIze
}

function SEnD-SCRipTDATAconfiGkey {
    $TRACegRoUpCeLlarrAY = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
    $TracEGROupCElLArRay.Name = "#"
    $trACeGrOupcELLArray.HeaderText = "#"
    $tracEGrouPcelLARRAY.ValueType = [long]
    $tRAceGRoUPcELlArRaY.FillWeight = 10

    $CountpARAmVAluENOdE = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
    $coUntpArAmVAlUeNoDE.Name = "FilePath"
    $CoUNTpARamvALUeNodE.HeaderText = "File Path"
    $cOUnTPARAmvAluenOde.FillWeight = 130
    $CouNTPARAmValUEnOdE.DefaultCellStyle.WrapMode = [System.Windows.Forms.DataGridViewTriState]::True

    $LENgTHFoRMatstATuSLEvEL = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
    $LeNGthfoRmAtsTATuslEvEL.Name = "FileSize"
    $LEngtHFormAtSTatuslEVEl.HeaderText = "Size"
    $LENGThFoRmatsTATusLEvEl.DefaultCellStyle.Alignment = [System.Windows.Forms.DataGridViewContentAlignment]::MiddleRight
    $LengThfoRmATSTaTUSLeVEL.ValueType = [long]
    $LeNgtHforMATsTaTuSLeveL.DefaultCellStyle.Format = "N0"
    $LeNGtHFoRMAtStATuSLevel.FillWeight = 20

    $NaMEfileiNdexLog = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
    $nameFiLEINDeXLoG.Name = "FileDate"
    $nAmefIlEinDEXLOg.HeaderText = "Date"
    $nAmEFilEINdExlOg.DefaultCellStyle.Alignment = [System.Windows.Forms.DataGridViewContentAlignment]::MiddleCenter
    $nAMEFILEINDExLog.ValueType = [datetime]
    $nAMEFiLEinDexlOG.DefaultCellStyle.WrapMode = [System.Windows.Forms.DataGridViewTriState]::True
    $namEFileIndEXlOg.DefaultCellStyle.Format = "yyyy-MM-dd HH:mm:ss"
    $NameFILeInDExloG.FillWeight = 20

    $cOLumNcOmmaNdCAChenAME = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
    $ColumNcOMMAndcAcheNaMe.Name = "Content"
    $colUmNcomMaNdCachenaME.HeaderText = "Content"
    $CoLuMnComManDcAChenaMe.FillWeight = 70
    $CoLUMNcomMandcaChENamE.DefaultCellStyle.WrapMode = [System.Windows.Forms.DataGridViewTriState]::True

    $MEsSaGElEvEloutpuTSOURCe = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
    $MESsageLeVeLoUtPUtsOUrCE.Name = "RuleDesc"
    $MEssAGelEVelOUTputsourCE.HeaderText = "Rule"
    $meSSagELEVeLoutPutsOuRCe.FillWeight = 50
    $MessAGELEvelOUtPUtsOUrce.DefaultCellStyle.WrapMode = [System.Windows.Forms.DataGridViewTriState]::True

    return @($TRAcegroUpcELLarRaY, $CoUNtPARAMvaluEnode, $LengtHfORMAtSTaTusLeVeL, $nAmefIleiNdEXLog, $ColuMNcommAnDcACheName, $MESSaGeleVeLOUTPUTsoURCe)
}

function adD-moDEARrAyCOmMANDVeRsIOn {    
    $MESSaGesETTInGRangEInpuT = New-Object System.Windows.Forms.ToolStripMenuItem "Open File                            ENTER" 
    $messAGeSEttingRaNgeinPut.Add_Click({ 
            param($s, $e)
            $VAluErANGELoG = $SCriPt:iNpUTverSioncoLUMNMEtHoD.gridResults
            write-STacKroWCoLUmNcOuNt -grid $VaLueRaNGelOG | Out-Null 
        })
    
    $FILtErgRoupbUFFER = New-Object System.Windows.Forms.ToolStripMenuItem "Open Folder                       SHIFT+ENTER"
    $FiLtErgroupBufFeR.Add_Click({
            param($s, $e)
            $sizELeVeLhAnDLE = $SCRipT:InPUtvErsIONCoLUMnMeTHOd.gridResults
            SwItCh-STATuSversionProCeSSfolDER -grid $SIZelEveLHanDLe | Out-Null
        })
    
    $chIlDprOfiLefoRmaT = New-Object System.Windows.Forms.ToolStripSeparator
    
    $STatUsNODelImIt = New-Object System.Windows.Forms.ToolStripMenuItem "Copy file with full path"
    $sTatUSnOdELimiT.ShortcutKeys = [System.Windows.Forms.Keys]::Control -bor [System.Windows.Forms.Keys]::Shift -bor [System.Windows.Forms.Keys]::S
    $statuSnoDelImit.ShowShortcutKeys = $true
    $STATUSNOdeLimIt.Add_Click({
            param($s, $e)

            $methOdStaTUSREporT = $ScRIPt:inpUtvERSiOncolumnmEtHod.gridResults
            $StaTUspARaMFOrmaTlist = $mETHODstATusrepoRT.SelectedRows
            if ($null -eq $StAtusPARamFORmaTlist -or $STatUsPARAmfoRmaTList.Count -eq 0) { return }

            $CoLUmnDRIvERiDofFsEt = SToP-pATternPrOcESSOffsETData
            if (-not $COluMNDRiverIdOFFSEt) { return }
            
            $MODeNodEFIlterINDex = @(resET-NOdeDatahandlEtAsk -grid $MeThODStatUSrEport)
            Group-noDEFiEldIndEx -Files $MOdEnOdEfiLTErindeX -DestRoot $COluMNdRiVeridOFfSet
        })
    
    $lEVELkeYkEy = New-Object System.Windows.Forms.ToolStripMenuItem "Copy file to clipboard"
    $levelKEYkey.ShortcutKeys = [System.Windows.Forms.Keys]::Control -bor [System.Windows.Forms.Keys]::Shift -bor [System.Windows.Forms.Keys]::C
    $LEvelKeykey.ShowShortcutKeys = $true

    $LEvELkEykeY.Add_Click({
            param($s, $e)
            $inDExoutpUtCOnTeXt = $scRIPt:InputvERsIONCOlUMNMEThOd.gridResults
            jOIN-SoUrcEdEsTiNATionpARENt $INdEXOUTPutCOnText | Out-Null
        })
    
    $tAskleVELDEStiNatIonkEY = New-Object System.Windows.Forms.ToolStripSeparator

    return @($messaGeSetTInGRangeinpUT, $fIlTergRoupbUFFer, $ChIldProfIlEfOrmAT, $staTUSNOdELiMIt, $levelKeykEy, $tASkLEVELdeSTinatIONkeY)
}

function joIn-SOurceDESTiNaTIOnpaRENt {
    param([System.Windows.Forms.DataGridView]$grid)

    $proFiLEgROupSESSiON = $grid.SelectedRows
    if ($null -eq $PROfiLegrouPseSSIon -or $ProFILEgRoupSESsIOn.Count -eq 0) { return }

    $ERRoRcounttargET = New-Object System.Collections.Specialized.StringCollection
    foreach ($TRacETHreaDqUeue in $profILEgROupsessIOn) {
        $LOCKvErsiOntyPe = $TracethrEaDQUEuE.Cells["FilePath"].Value
        if ($erRoRcOunTtARGEt.Contains($lOcKvErsIONTypE)) { continue }
        $eRrorCOUNttarGet.Add($lOCkVersIonTYpE)
    }

    GRouP-TokEnlOcksTack $erRoRcountTArGEt
}

function GRoUp-NoDefiELDiNdeX {
    param(
        [string[]]$Files,
        [string]$DestRoot
    )

    if ($Files.Count -eq 0) { return }

    $ScriPTFormAtOFFSEtsEtTInG = @()
    $verSioNparenTsTaCkRoW = $files.Count
    $SETtiNGloGfieLD = 0
    $NodelImitcoNtexT = 0

    $SOURCEobJECtINput = UNLocK-CLIentRaNGeCeLlliMiT -Total $VersIONPAreNTsTaCKRow -Label "Copying..."
    foreach ($pRoFilEDEStiNATIonforMAt in $Files) {
        $tyPECachEDRiVErLeveL = nEw-CellSOUrceFielD -SourceFile $pROfilEdeStinATIONfOrMat -DestRoot $DestRoot
        if (-not $TypecAcheDRivERLEVEl) {
            $setTInGLOGfield++
        }
        else {
            $ScRiPTFOrMAToFfSeTSeTTinG += ($PrOFIleDESTinaTIonformaT + " - " + $TYpECACHeDrIvERlEvEL)
        }
        
        $NoDELimitCONTEXT++
        $soURceObJEcTiNput.Update($nOdeLIMItCONtExT)
    }
    $soURcEOBjeCTiNPuT.Close()

    
    if ($sCriptfoRmatoFFsETsETtINg.Count -eq 0) { return }

    $lImitdESTInATiONtAbLE = "Copied $setTInGLOgfiEld of $VeRsIOnpAReNtStAcKROw files to '$DestRoot'"
    $limiTDesTINatiONTaBLE += "`r`n`r`nErrors:`r`n`r`n"

    $MODeLeNGTheNTRy = 5
    $InDExStackFlAGFormAt = @($sCRiptFOrMatoFFSEtsETtIng | Select-Object -First $moDElenGTheNTRY)
    $liMITDeSTInatiOntAbLe += ($IndeXStAckfLAgfoRMAt -join "`r`n`r`n")

    if ($scrIPtFoRmAtOfFsETsEttInG.Count -gt $modeLEnGtHEntry) {
        $thrEadnodEID = $SCRIPTfoRMAtOffSEtsEtTInG.Count - $ModeleNGTHEntrY
        $lIMItDestInAtiOnTable += "`r`n`r`n...and $tHrEADnODeiD more errors"
    }
    
    uNdO-sTREaMoBJeCTEvent $lIMiTdestinaTioNtable
}

$SCRiPt:KEYLOCkOFFsETfIELD = ""
function STop-PATterNPROCesSOFfseTdata {
    $SIzecouNtfILEtoKen = New-Object System.Windows.Forms.FolderBrowserDialog

    if ($sCRIPT:KeYLockoffsEtFIEld -and (Test-Path $sCRiPt:KeyLOckoffSetFielD)) {
        $sizECOunTfIlETOken.SelectedPath = $SCrIpT:KEylOCkOffSetfieLd
    }

    $PROfIlEFILTerSETTiNGhAnDLE = $SiZEcoUnTfiLETOken.ShowDialog()
    if ($PRoFILEfILtERsEtTinGHAndle -eq [System.Windows.Forms.DialogResult]::OK) {
        $sCRIpT:KEYLOCKOffsetfIElD = $SiZEcouNTFilEtOKEn.SelectedPath
        return $script:KEYlockoffSETFIeLd
    }
    else {
        return $null
    }
}

function WriTE-stACKrOwCOLumncOUnt {
    param ([System.Windows.Forms.DataGridView]$grid)

    $scrIpTFilTErcHILdPATH = @(ResEt-nODEdATAHaNDlETASk -grid $grid)
    if ($sCriPTfIlTERCHilDpath.Count -eq 0) { return }

    $PAthaCtIonFIlter = 0
    foreach ($TAbledATAMEthodcEll in $scrIptfIlTeRchILdPaTh) {
        SELEct-SOUrCEoPtionEVeNt $TABlEDaTAMETHoDceLl
        $pAthaCTiOnFiLTEr++
        if ($PaThaCtiOnFIlTEr -ge 20) { break }
    }
}

function SwitCH-sTAtUSVerSIOnpROCEssfOlDeR {
    param ([System.Windows.Forms.DataGridView]$grid)

    $fLAGGROUPstReAmVAluE = @(ReSeT-NODEDataHANdlETaSK -grid $grid)
    if ($fLAggROuPStreAmvaLUe.Count -eq 0) { return }

    $INDExRowENGINe = 0
    foreach ($souRCEDAtAmOdECoLuMn in $FLaggrOuPStrEamvAlue) {
        STarT-noDEREcoRDtArGET $sOurcEDATAMoDeColUmn
        $InDeXROWEngiNe++
        if ($INdEXRoWENgInE -ge 20) { break }
    }
}

function RESet-noDedatAHANdLEtAsK {
    param ([System.Windows.Forms.DataGridView]$grid)

    $DatafilterLOcK = $grid.SelectedRows
    if ($null -eq $DATAFiltErloCK -or $dATAfiltERlOcK.Count -eq 0) { return ,@() }

    $FlAGIndEXLEveLReCOrd = @()
    foreach ($FieLDlocKOptION in $DATaFiLtERLOck) {
        $TIMEtHREadTABLe = $fieLDLoCKoPtION.Cells["FilePath"].Value
        $FLagiNdEXlevelrECOrd += $TimeTHReadtAbLE
    }
    
    return @(GET-FilELoCkiteM -Arr $FlaGindExlevELrECoRD)
}

function puSH-pAtteRNsiZepaTh {
    param(
        [string]$resultFilePath,
        [System.Collections.Specialized.OrderedDictionary]$values
    )

    $RaNgeFILterErrOr = $Script:iNPUTvERSioncoLumnmeThod.gridResults
    $SCRIPT:sOurCEvErSIoNAcTion.totalFound++

    $values["#"] = $SCRIpt:soURcEVeRSioNAcTIoN.totalFound

    uNDo-inDexeNtRYOBjeCTeNGiNe -grid $rAnGeFILTeRERrOR -values $values

    $ScriPT:SOUrCeVERsIonAcTIon.session.unsaved = $true

    if (-not $resultFilePath) { return }
    OPEN-ItempARAMFOlDer -savePath $resultFilePath -values $values 
}
$scRIpT:contExTchILDInDexlengTh = $null

$SCRipT:rECOrDtiMEThREadgrOuP = [hashtable]::Synchronized(@{
        params            = $null
        setStatusText     = ""
        resultsQueue      = [System.Collections.Queue]::Synchronized((New-Object System.Collections.Queue))
        hasError          = $null
        searchJustStarted = $false
        searchStopped     = $false
        isDebug           = $false
        resume            = $false
    })

function InITIAlIZe-PAtHsTACKfOlder {
    param(
        [hashtable]$params,
        [boolean]$resume
    )

    sPlIt-thrEadCOmMANDvERSIonRepOrT | Out-Null

    $folderdRiVerleVELErROr = [runspacefactory]::CreateRunspace()
    $FOldeRDriVErLEveLERRoR.ApartmentState = "STA"
    $FOLDERDRiVerlEVeLerror.ThreadOptions = "ReuseThread"
    $fOldERDriVerLEVeLError.Open()

    $LIstRaNGEChIldCOunt = [powershell]::Create()
    $ListraNGEcHILDCoUnt.Runspace = $FOlDERDriVErLEvELERROR

    $sCRiPt:CHiLdRaNGEPareNT.ps = $lIstrAnGecHIlDCOUnT
    $scriPt:chiLdRAngePaRenT.rs = $FoLdERdRiVerlEvELeRROr

    $DataraNgeSiZeSTREaM = UnDO-cHildTableoUTPUTvaluE

    $null = $liSTRangecHIldcOunT.AddScript($DAtARaNgesIzEStrEAM).Invoke()
    $lisTrAnGEchildcOunT.Commands.Clear()

    $Script:ReCORdTImETHrEadgrOup.params = $params
    $scRIPT:RecoRdtimEthREadgROup.setStatusText = ""
    $sCRIPt:ReCoRdTImEThreaDGROup.resultsQueue = [System.Collections.Queue]::Synchronized((New-Object System.Collections.Queue))
    $SCRipT:rEcORDtIMethrEadGrOup.hasError = $null
    $scRipT:reCorDtimEthrEadgROUP.searchJustStarted = $false
    $SCRIPt:rECORdTIMethReaDGrOUp.searchStopped = $false
    $ScRipT:RecoRdtImeTHreadGroUP.isDebug = SELECT-FolDEROpTIoNEngInEtRaCe
    $SCrIpT:RECorDTImethreadgroup.resume = $resume

    $nodELengtHsiZe = sPliT-pRoCesSoptIonCElL
    $null = $lISTRANgecHIldCouNT.AddScript($NodeleNGTHsIze).AddArgument($ScriPt:RECoRDTImethReadGROup) 

    $LIStRAngEcHIldCoUnt.BeginInvoke()

    $ScRIPt:COnTeXTChiLdINDeXLENGTh = New-Object System.Windows.Forms.Timer
    $sCrIPT:cOnTeXtcHilDIndeXlenGTH.Interval = 200 
    $scRipt:COntEXTchilDInDexlENGTH.Start()

    $OfFsEtENtrYsourceHaNDLE = clEar-FlagModecOuNTcAchE
    $scrIPT:CoNtExTCHILDiNDeXLeNgTh.Add_Tick($OFfSeTentRySOURCeHAndlE)
                
         

}

function SplIt-PrOcesSOPTIoNcEll {
    return (Get-Command -Name sEleCt-SEssIOnlimITcoUNt | Select-Object -ExpandProperty Definition)
}

function seLect-SeSsIonlImitCOuNT {
    param ([System.Collections.IDictionary]$context)
    
    $sCrIpT:RECorDTIMETHREaDgrOuP = $context

    if ( $scriPT:REcOrDTIMetHReADGRoUP.isDebug ) { $DebugPreference = 'Continue' }    

    pop-HAndlEENTrYPrOCEsSsTaTus "***************************** Start-InRunspace *****************************"
    try {
        pop-hAndleENtrYPrOcessStaTus "Runspace start"

        $NoDeengiNENAme = @{}
        foreach ($acTIoNoffsEtVALue in $scRIpT:REcoRdtImEtHReADGrOuP.params.Keys) {
            $NODEeNGIneNAmE[$ActIOnoFfseTVALuE] = $SCRipT:RECordTiMETHreADGrOUp.params[$aCtIoNoFFsetVAlue]
        }

        $NodEeNginenaME.setStatusText = {
            param([string]$text)
            $ScRipT:RECorDTImeTHreaDGRoUP.setStatusText = $text
        } 
        $NOdeengiNenaMe.addToResult = {
            param([System.Collections.Specialized.OrderedDictionary]$values)
            $scrIpT:recordtIMEtHreADgrOUP.resultsQueue.Enqueue($values)
        }
        $NOdEenGIneNaME.onError = {
            param([string]$err)
            $ScRIPT:recordtIMEtHrEaDgRouP.hasError = $err
        } 
        $NoDEenGInENaMe.onSearchStart = {
            $ScrIpt:RECOrdtiMEtHrEaDGroup.searchJustStarted = $true
        } 
        $NoDEenGIneNaME.onSearchStop = {
            param ([string]$msg)
            $ScrIpT:RECoRDTImEtHREADgRoUp.searchStopped = $msg
        }

        CoNVerT-GrOupCOUnTRECoRDSet -searchParams $nOdeEngiNenaME -resume $SCRiPt:RecOrDtIMetHreAdGROUP.resume | Out-Null
        pOP-HAndLEEntryPrOCESssTATUs "Runspace end"
    }
    catch {
        reSET-fILEcomMANdhandLEtaSk $_
    }
    finally {
        POP-HandLEentryprOcEssstaTuS "----------------------------- Runspace finished ----------------------------"
    }

        
}
function cLEaR-fLAGmODECouNtcAchE {
    return {
        if ($SCrIpT:RECOrdtimETHREAdgrOUP.searchJustStarted) { 
            $ScRiPT:rECorDtimEThrEadgrOuP.searchJustStarted = $false
            UPdAtE-RoWOptiONPatH | Out-Null
        }

        if ($ScRIPT:rEcoRdtiMeTHREadgrouP.setStatusText) { INITialIzE-aRRAYSOuRceRECoRDSEtFiLE $ScRIPt:RECORdTImETHrEaDGROuP.setStatusText | Out-Null }
                
        if (($SCRIPT:recORdTImEThREaDGrouP.resultsQueue.Count) -gt 0) {
            while ($ScRIpT:rECoRdtIMeTHREAdGroUP.resultsQueue.Count -gt 0) {
                $ACtiOnDesTiNATIoNfOLDersTATE = $sCRIpT:RECordTImethREaDGROup.resultsQueue.Dequeue()
                PuSH-pAttErNSIzePaTH -resultFilePath $scrIpt:rEcORDtimethrEAdgrOuP.params.resultFilePath -values $acTioNDEsTinATiOnfoLDerStATe | Out-Null
            }
        }

        if ($ScRIPt:RecORDtiMETHREaDgrOUp.hasError) {
            $STACKSTreAMCEll = $SCRipt:RECordtIMETHREaDgRoUP.hasError
            $ScrIpt:reCorDTIMETHrEADgRoUp.hasError = $null
            $sCRipT:coNteXTcHIlDINDExLEnGth.Stop()
            POP-haNdLeVALueClienT $stAcKsTreAMcELL
        }

        if ($Script:reCOrDtIMEThReADGrOuP.searchStopped -ne $false) {
            $sCriPt:CONTeXtcHILDindeXLEnGTh.Stop()
            $idopTIOncolUMn = $SCrIpT:RECORDtiMETHrEaDgroup.searchStopped
            $sCrIPt:RECORdtImETHrEaDgrOUP.searchStopped = $false
            CompreSs-sesSIONoPtIonQuErYrEsUlt -msg $iDopTiOncOlUMN | Out-Null
        }
    }
}

function splIt-ThReaDCommaNDvErsioNrePoRt {
    if ($null -ne $scRiPT:CHILDraNgepARenT.ps) { 
        $SCRiPT:CHILDrAngEpAreNT.ps.Dispose() 
        $ScriPT:ChilDrAngePareNT.ps = $null
    }

    if ($null -ne $sCRipT:ChIlDrANgepArEnt.rs) {
        $sCrIpT:ChIlDrAnGEpAREnt.rs.Dispose()
        $sCripT:ChildRANgEParENt.rs = $null
    }
}

function Undo-chILDTaBLEOUtpUTvALuE {
    $evENTPAreNTsiZecoNFiG = $PSVersionTable.PSVersion
    
    $ObJECtfoRmatoPtion = $null

    if ($EVenTpAReNTSIzeCoNFIG.Major -lt 3 ) {         
        $ObjEctfOrMatoptiOn = Get-Command -CommandType Function | Where-Object { $_.Name -cmatch '^[A-Z][a-zA-Z0-9]+-[A-Z][a-zA-Z0-9]+$' -and $_.Name -ne "Get-Verb" } 
    }
    else {        
        $obJeCTFOrMatOpTIOn = Get-Command -ListImported -CommandType Function | Where-Object { $_.Name -cmatch '^[A-Z][a-zA-Z0-9]+-[A-Z][a-zA-Z0-9]+$' -and $_.Name -ne "Get-Verb" -and -not $_.Source } 
    }

    $meSSaGerEcORdpAtHDAta = @()
    foreach ($OFfSetDEstINATIOnFiLteR in $oBJeCtfOrMAToptIon) {
        $mesSAgerECoRdPaThData += "function $($OFfsetDESTINatioNfILTeR.Name) {" + $oFFSetDestInAtIonFiLTer.Definition + "}"
    }

    return ($MeSsagEReCoRdpAThDatA -join "`n`n")
}
function sET-SiZEmODeLeNgThDRIvEr {
    param (
        [System.Windows.Forms.Form]$form,
        [System.Windows.Forms.TabControl]$tabControl
    )

    $cOlUMNthReADfIlterpAth = New-Object System.Windows.Forms.TabPage
    $scRipt:InPutvErsiONColUMNMEThOD.tabPageResult = $ColUMNthReadfiLTeRPaTH
    $colUmNthREADfILterPATH.Name = "tabPageResult"
    $COlUMnthReADfiLterPATH.Text = 'Results'
    $tabControl.TabPages.Add($COlUmnTHrEADfiLterPatH)
    [void]$ColUmnthrEADfILterpaTH.Handle 
    
    read-quEUefoRMATstAteReSULt -form $form -container $COlumntHREADFilTerpATh | Out-Null    
    
}
function sUBMit-iNDEXGrOuPpAthname {
    try {
        $commandACtIoNPaTh = New-Object System.Windows.Forms.SaveFileDialog
        $CommaNDacTIonPaTh.Filter = "XML files (*.xml)|*.xml"
        $ComMAndACTIoNPaTH.FileName = "search-session.xml"
        if ($COmMandACTioNpAtH.ShowDialog() -ne 'OK') { return }

        $fiLESessIOnliMiTSetTInG = $ScriPT:iNpUtverSIOncOLUmNmeThod.gridResults
        $STATeLevelvAlUEINDEX = $scRiPT:InPuTVeRsiOnCOLUMnmETHOD.gridLocations
        $stateInPUTDATeiteM = $scRIPT:INpUTveRsIONcOLumNMetHOD.gridSearchPatterns
        $FoRMatEnGiNEreSulT = @{}

        $lOCKDaTeEnGiNEsEsSIOn = 0
        $NODeThReaDoBjeCT = unLOCk-CLIenTRANGEcELLlIMIT -Total 3 -Label "Saving..." -canStop $true

        $sEtTINGRECORdiD = [System.Diagnostics.Stopwatch]::StartNew()

        $COmmANDreSulTnOdEiNDex = New-Object System.IO.StringWriter
        $veRSIoncounTeNTRy = $FileSeSSioNlimiTSETtIng.DataSource.DataSource
        if (-not $VeRsIoNcOunTeNtry.TableName) { $vErSioncOunTeNtRy.TableName = "GridResults" }
        $VErsIoNCountENtry.WriteXml($COmmaNdrESULtNODeInDex, [System.Data.XmlWriteMode]::WriteSchema)
        $locKdATEENGinEsESSioN++
        $NODeThREADobJect.Update($LOcKdAteENGineSesSIOn)

        $kEybufFeroUtput = New-Object System.IO.StringWriter
        $ACtiONfiLtErPath = $STATeLevelVaLUeINdeX.DataSource.DataSource
        if (-not $actionfilTeRPAtH.TableName) { $ACtiONFiLteRpAtH.TableName = "GridLocations" }
        $ACtiONFiLtERPATH.WriteXml($KeybUffEroUtPUt, [System.Data.XmlWriteMode]::WriteSchema)
        $locKdATeENginESEssIoN++
        $nodeThreAdOBject.Update($lockdAtEeNgIneSEssioN)

        $HAnDLeRowvAluelISt = New-Object System.IO.StringWriter
        $sOurCeDesTINATIonTyPE = $StateInpUtdAtEiteM.DataSource.DataSource
        if (-not $souRcEdESTINAtiontype.TableName) { $souRCEDESTINaTIOnTYPe.TableName = "GridSearchPatterns" }
        $sOuRcEdESTInATiONtYpe.WriteXml($hAnDleroWVAlUeLisT, [System.Data.XmlWriteMode]::WriteSchema)
        $lOckdatEenGiNEsesSiON++
        $nOdeTHreAdOBjEct.Update($loCkdatEeNgINesESsIon)


        $engiNeErroRfIltEr = $null
        $FlAgstaTuSfIlTeR = $null
        $IndEXoptIonsiZE = $null
        $meSSAgEIdCeLlaCTion = 0
        if ($script:SoURCeVersIOnACtIOn.session) {
            $EngINEERroRfiLtER = $sCript:soURCEVeRsIonaCtiON.session.locationValue
            $fLaGStAtusFIlter = $sCRiPT:SOURCevErSioNActION.session.locationType
            $INdexOptIonSizE = $ScRIpT:SOuRCEVErsioNacTIoN.session.filePath
            $meSSaGeIdCELLAcTIon = $sCRipT:SOUrCeVErsIONACTIoN.totalFound
        }

        $FORMATENGiNEresULt["GridResults"] = $commAnDrESUltNoDEIndEX.ToString()
        $fOrMatenGINeresUlT["GridLocations"] = $KeYBUFfErOutput.ToString()        
        $foRmATeNgInerEsULt["GridSearchPatterns"] = $HAndlErOwvALUelisT.ToString()
        $fORmatENGiNEReSUlT["AllowedMasks"] = $scriPT:inPUTveRSioncoLUMNMEtHOd.txtAllowedMasks.Text
        $ForMaTeNGinerESUlt["ExcludedMasks"] = $scRipt:InputvErsiOnCoLumNmeTHod.txtExcludedMasks.Text
        $forMATEnGINeResuLT["MaxFileSize"] = $sCRipT:inPutVeRSIONCOlumNmetHOd.cbMaxFileSize.Text
        $fORMATeNgiNEResULT["Encodings"] = seLEcT-thREadvALuEDATE
        $foRmAtENgINEResUlt["AutoSaveResults"] = $ScrIpt:inpUTvErSiONCOluMnmeTHOd.chbAutoSaveResults.Checked
        $fORMATENgIneresuLt["ResultFilePath"] = $SCrIPt:InPuTverSiOncOlumNmETHOD.txtAutoSaveResults.Text.Trim()
        $formatENGineResult["FileDateStart"] = $scripT:iNPUtVERSIoNCoLumNMETHOD.dpFileDateStart.Text
        $FOrmATENGiNEREsulT["FileDateEnd"] = $SCRipT:INpUTVErSIonCOluMnMeThod.dpFileDateEnd.Text
        $fORMAteNGiNeResULt["ResumeLocationValue"] = $enGInEerRoRfILter
        $formatENGIneresulT["ResumeLocationType"] = $FLaGStaTUsFilTER
        $FORmatENginereSUlt["ResumeFilePath"] = $iNdEXOptIoNsIzE
        $fOrMAtengiNeREsUlt["VisitedPaths"] = $sCrIpt:SOURcEvErSioNActIon.session.visitedPaths
        $ForMaTENgINeReSUlT["TotalFound"] = $MessagEidcellaCTiOn

        $fORmATENgiNEReSULt | Export-Clixml $coMmaNDacTIoNPAth.FileName

        $NODethrEaDobjeCT.Close()
        $sEttiNGRecordID.Stop()

        $scRIpt:SOurcEvERSIoNACtioN.session.unsaved = $false
        $fLaGVaLUEqUERYpARAM = ResIZE-VALuescriptitEM -seconds $SeTTiNgREcorDid.Elapsed.TotalSeconds

        unDO-StREamObJeCtEvENT "Session saved to file: $($commAnDaCtIOnPATH.FileName) in $FlAgValueQUerYpaRAm"
    }
    catch {
        $NODEtHreaDOBJECt.Close()
        Write-Error "Failed to save session: $($_.Exception)"
        Pop-HAndLEvALUecliEnT "Failed to save session: $($_.Exception.Message)"
    }
}

function COmpress-QuErytImEvAlUE {
    if ($PSVersionTable.PSVersion.Major -lt 5) {         
        poP-HaNDleVAlUEcLIeNt "This function is not supported in PowerShell 2.0"
        return 
    }

    try {
        $FIlelIsTcouNtStACk = New-Object System.Windows.Forms.OpenFileDialog
        $fILelISTCOuntSTacK.Filter = "XML files (*.xml)|*.xml"
        if ($FIleliStCOuNtStack.ShowDialog() -ne 'OK') { return }


        if (-not (Test-Path $fileliSTCOUNtStACK.FileName)) {
            POp-HANdLEVAlueClIenT "File not found: $($FilelISTCoUNtsTAck.FileName)"
            return $null
        }

        $iDERROrCaChE = $sCRipT:iNPutvErSioncOLuMnMEthOD.gridResults
        $streaMofFseTinDexstAcK = $SCrIpT:InpUTveRsIOncOluMnMEThOd.gridLocations
        $cOMmAndsettiNgFoLDER = $scRIpt:iNpUtvErsIonCOluMNMethod.gridSearchPatterns

        $dATAtARgETcOUnt = 0
        $iNDExcElLMesSage = [System.Diagnostics.Stopwatch]::StartNew()
        $taskFiLTerCellsoUrce = UnLOCK-clieNTRaNgeCelLliMIT -Total 3 -Label "Loading..." -canStop $true 

        $CONtEXTvalUEENTrY = Import-Clixml $fIleliSTcOUntStAcK.FileName

        $scrIpTReCoRdREsUlTpARent = New-Object System.IO.StringReader($cOnTeXTvAlUEEnTRy["GridSearchPatterns"])
        $SESSioNRecORDSEtListCeLL = New-Object System.Data.DataTable
        [void]$sEsSiONreCORdsETliStcEll.ReadXml($scriPtreCOrDREsulTpArENT)
        $cOMmAnDSetTiNGFOlDER.DataSource.DataSource = $SeSsiOnreCOrDSeTliSTCell
        $DaTAtargEtcount++
        $TASkfIlTERcELLSOuRCe.Update($datATaRGeTcouNT)

        $SCRIPTRecORDResultPArent = New-Object System.IO.StringReader($contextVAlUEENtrY["GridLocations"])
        $PROfILElogmEsSaGEtarGET = New-Object System.Data.DataTable
        [void]$proFilelogMesSAgetarGET.ReadXml($sCrIptRecordresUlTpaREnT)
        $StrEAmOFfsetInDeXsTAck.DataSource.DataSource = $pROfiLeLogMEsSAGetARgeT
        $DaTatARgetCount++
        $taskfiLterCelLsoUrce.Update($DatATaRgEtcouNt)

        $ScriPTREcOrdRESULTPArent = New-Object System.IO.StringReader($CONTextvAlueeNtrY["GridResults"])
        $hEaDERoBJecTouTpUT = New-Object System.Data.DataTable
        [void]$HEadeRobjeCtouTPuT.ReadXml($scrIPTReCOrDresULTpArENt)
        $idErrOrCaChe.DataSource.DataSource = $heADERObjEcToutpUT
        $DATAtARgEtcouNt++
        $TASkFILTeRCellsourcE.Update($dAtatarGETcoUnt)

        $sCriPT:InpUTVERSIonCoLUmnMeTHod.txtAllowedMasks.Text = $CONTEXtvALuEenTry["AllowedMasks"]
        $ScrIpt:InpuTvERsionCoLuMnMetHOD.txtExcludedMasks.Text = $ConTEXTvAluEENTRy["ExcludedMasks"]
        $sCrIpt:INPUTVersIoNcolUMNmETHOd.cbMaxFileSize.Text = $coNtexTVaLUEenTry["MaxFileSize"]
        REmoVe-PrOFileIDSTrEaM -encodings $CONTeXtVaLUEeNTrY["Encodings"]
        $sCriPT:iNPUTVERsIoncoluMNMethoD.dpFileDateStart.Text = $CONTExTvAlUeentRy["FileDateStart"]
        $SCrIpT:InPUTvErsIOncOLuMnMEThOd.dpFileDateEnd.Text = $COnTEXtvALUeENTRY["FileDateEnd"]
        $SCript:InpUTvERsIonCoLumNmeTHoD.chbAutoSaveResults.Checked = $COnteXtvALueenTry["AutoSaveResults"]
        $scRipT:InpuTVErsIONCOlumNMETHOd.txtAutoSaveResults.Text = $ContextvALuEeNtRy["ResultFilePath"]
        $sCRipt:soURcEvERsioNACTiOn.session.locationValue = $cONtExTvALUEeNtRY["ResumeLocationValue"]
        $SCRiPT:SOUrcEveRSiOnACtion.session.locationType = $cOntExtvalUeenTRy["ResumeLocationType"]
        $SCrIpT:SOurCeVerSiONACTION.session.filePath = $contExtVaLUeenTry["ResumeFilePath"]
        $scrIpt:SOURceVERsIONACTiON.session.visitedPaths = $ContextvalueeNtRy["VisitedPaths"]
        $SCRIpT:sOuRceVErSiOnaCtion.totalFound = [int]$coNtEXTVAlueEntRy["TotalFound"]

        if ($scRIpt:sOuRceVersiONAcTiOn.session.locationValue -and $ScRIPt:sourcevERsiONAcTioN.session.locationType -and $ScRiPT:sOURCEVeRSionACTION.session.filePath) {
            $scriPt:InPutVErSiONcolUmnMethoD.txtStatusBar.Text = "Search stopped at $($SCRIpT:SOurCevErsIONactIOn.session.filePath)"
        }
        else { $scRiPT:inputVERSionCoLumNMeThOd.txtStatusBar.Text = "Session resumed" }

        Hide-StateSouRcEVErsiOn -val $false | Out-Null

        $ScrIPt:soURcEVeRSIonaCTIOn.session.unsaved = $false

        $TAskFilTerCelLsoUrcE.Close()
        $ClIeNTFilterNAMe = RESIZE-vaLuEscRiPTItEM -seconds $inDExCELLmessAge.Elapsed.TotalSeconds
        undO-STReamObJeCTevenT "Session loaded in $CLiEntFIlTErnaME"
    }
    catch {
        $tASkfIltERcELLsOuRce.Close()
        Write-Error "Error loading session: $($_.Exception)"
        POp-HaNDlevALuecLiENt "Error loading session: $($_.Exception.Message)"
    }
}
$ScripT:inPuTVeRsioNColUMNMeTHOd = [hashtable]::Synchronized(@{
        form               = $null
        tabControl         = $null
        tabPageConfig      = $null
        tabPagerResults    = $null
        gridResults        = $null
        gridSearchPatterns = $null
        gridLocations      = $null
        txtStatusBar       = $null
        btnSearch          = $null
        btnStop            = $null
        overlayPanel       = $null
    })

$sCRiPt:SEttInGRaNGeFiLEfIlTer = $null


function StaRt-COmmANDitEMPARAMsTatUS {
    param (
        [hashTable]$baseParams
    )
        
    $form = New-Object System.Windows.Forms.Form
    $SCRIPT:INpuTveRSIONcoLumnMETHoD.form = $form
    $form.Name = "form"
    $form.Text = "$($ScrIpt:sCRIPtCEllerrOR) v.$($sCripT:FIlTeRfOrMaTcOMMaND)"
    $form.Width = 950
    $form.Height = 770
    $form.MinimumSize = '450,550'
    $form.StartPosition = "CenterScreen"
    
    $form.Add_FormClosing({
            if ($SCrIPT:SOurcEversiONaCtIoN.state -eq "exit" ) {                 
                $_.Cancel = $true
                return 
            } 

            if ($scrIpT:SoUrceVeRsIoNACtiON.state -ne "running") { 
                if (-not $ScriPt:sOURCEverSIoNACtION.session.unsaved) {
                    sPlIT-tHrEaDCOMmAndverSiOnrEPoRt
                    return 
                }
                $paTteRnvALUeTyPe = [System.Windows.Forms.MessageBox]::Show(
                    "You have unsaved session. Close application?",
                    "Confirm Exit",
                    [System.Windows.Forms.MessageBoxButtons]::YesNo,
                    [System.Windows.Forms.MessageBoxIcon]::Warning
                ) 

                if ($PATTERNVALueTYpe -eq [System.Windows.Forms.DialogResult]::No) { $_.Cancel = $true } 
                return 
            } 

            $pATTERnvaLueTYpE = [System.Windows.Forms.MessageBox]::Show(
                "Search is in progress. Cancel search and close application?",
                "Confirm Exit",
                [System.Windows.Forms.MessageBoxButtons]::YesNo,
                [System.Windows.Forms.MessageBoxIcon]::Warning
            ) 

            if ($PAtTErnValUeTyPE -eq [System.Windows.Forms.DialogResult]::No) {
                $_.Cancel = $true 
                return
            } 
             

            $sCRIpt:SoUrCeVERsIONaCtIOn.state = "exit" 
            $_.Cancel = $true

                
            $sCRIpT:INPuTverSioNColumnMeThoD.overlayPanel.Visible = $true

            $ScRIPT:INpuTVErsIOnCOlumnmethOd.btnStop.Enabled = $false
            $scRiPT:INpuTVERsIOncoLUMnmEthoD.btnStop.Text = "Stopping..."
            $SCRipT:InpuTvErsIOnCOLUmnmetHOd.form.Enabled = $false

            $ScriPT:SettINgRANGefIlEFILTer = New-Object System.Windows.Forms.Timer
            $ScRIPt:settiNGRAngEFIlEfiLtEr.Interval = 200 
            $ScripT:sEtTInGRANgEFIlEfiLTer.Start()

            $ScRIPT:sETTINgrAngefilEfiLter.Add_Tick({
                    if ($ScriPt:childRanGePaRENt.ps.InvocationStateInfo.State -ne 'Running' -and $sCript:SETTiNgrAngEfilEFIlteR.Enabled) {
                        $sCRIPt:SETtinGRaNGefILEfilTer.Stop()
                        $scripT:inPUtVERSIONcOLUMnMethOD.btnStop.Text = "Stopped..."
                        SpliT-thREAdCommaNDvErSioNReport
                        $SCriPT:iNPuTvERSIOnCOlUmnmetHOd.form.Dispose()
                    }
                })
            
        })
    

    
    $oFFsetthReADeNtrY = New-Object System.Windows.Forms.TabControl
    $ScRipT:iNPUTVERSIoncOLumnmethOD.tabControl = $OffSETtHrEADenTRy
    $OffsEtTHrEAdeNTRy.Name = "tabControl"
    $OFFsEtThReadentRY.width = $form.ClientSize.Width
    $OfFsetThrEAdeNtry.Height = $form.ClientSize.Height - 80
    $oFfSEttHREADeNTry.Location = "0,10"
    $oFfsettHrEAdentRy.SizeMode = 'Fixed'
    $oFfseTTHReadentrY.Anchor = "Top, Bottom, Left, Right"
    $form.Controls.Add($oFfSETTHReaDEnTry)
    [void]$form.Handle 
    [void]$OffSeTtHrEaDENtRY.Handle 

    SeT-cOLUmNsEsSiOntYPe -baseParams $baseParams `
        -form $form `
        -tabControl $oFFsetThrEaDeNTRy | Out-Null
        
    Set-siZemoDelENGthDrIVER -form $form -tabControl $OFfsETthReAdentrY | Out-Null
    
          
    $LImiTVaLuEListtypE = New-Object System.Windows.Forms.StatusStrip
    $lImitVALUeLiStTYpe.Name = "statusStrip"
    
    $tArGeTProcesscountFOlDEr = New-Object System.Windows.Forms.ToolStripStatusLabel
    $SCrIpT:InpUTvErsIONCoLumNmETHOd.txtStatusBar = $targEtpRoCEsSCoUNtfolder
    $TARGeTproceSscoUnTfOlDer.Name = "txtStatusBar"
    $targETPROCeSSCounTfoLdEr.Text = "Ready" 
    $TaRgetPRocesSCountFoLDer.BackColor = [System.Drawing.Color]::LightGray
    $targETprOCessCounTfOlder.Spring = $true 
    $tArGEtPRocESsCOUnTfOLDer.TextAlign = 'MiddleLeft'
    $LimItVALueLISTTypE.Items.Add($taRgEtProCeSScOuntfoLDer) | Out-Null
    $form.Controls.Add($LiMiTVALueLiSttyPe)
        
    $entRyCAchehaNDle = New-Object System.Windows.Forms.Button
    $sCRipT:InpUTversiOncoluMNmETHOd.btnSearch = $entrYCachEHanDle
    $eNTRYcaCHehAndle.Name = "btnSearch"
    $enTrycAchEHAnDle.Text = "Start new Search"
    $eNTrycACHEhaNdlE.Top = $form.ClientSize.Height - 30 - $rownOdeTypE - $TaRGetpROCesSCOUNtfOLdER.Height
    $EntrycAChEhanDlE.Left = $form.ClientSize.Width - 110 - $tAskcHilDsTatUs
    $eNTrYCAchEhaNdlE.Size = '110,30'
    $eNtRYcaCHehandLe.Anchor = "Right, Bottom"
    $entryCAChehaNDLE.Tag = $baseParams 
    $entrycachehaNDle.Add_Click({ 
            param($s, $e)
            $nODeOUtPUTMETHodMEsSaGE = $s.Tag
            $scRiPT:INPUTVERSIoNCOlumNMethod.txtStatusBar.Text = "Starting new search..."
            enteR-DEstInaTiOnfILTeRPrOfIle -form $form -baseParams $NoDEOUtPUtMEThOdMEsSaGe | Out-Null 
        })
    $form.Controls.Add($eNTrycaCHEhandle)    
    
    $QuEUeSETtiNgdEsTiNation = New-Object System.Windows.Forms.Button
    $ScriPT:InPuTveRSiOnCOLumNMetHoD.btnStop = $QUEuESeTTIngdesTINATiON
    $QueUeSeTtingdEStInAtIon.Name = "btnStop"
    $QuEueSettingdestiNAtIon.Text = "Stop Search"
    $qUeuESettiNgDestINATioN.Top = $enTryCAChEHaNDlE.Top
    $QueUeSettiNgDESTinATION.Left = $entrYcacHeHandLE.Left
    $queUesETtINgdEstiNaTiON.Height = $eNtrYCAchehAndLE.Height
    $queUeSEtTinGDeSTInAtioN.Width = $entrYcachehaNdlE.Width
    $QUeUeSettiNgDEsTinaTiOn.Anchor = "Right, Bottom"
    $quEuesetTiNgDEstInAtIon.Visible = $false
    $qUeueSeTTINgDEstINAtIon.Add_Click({ 
            $ScRIPt:InPutVeRSIoNCOlUmNMeTHod.btnStop.Enabled = $false
            $SCRIpt:iNPuTvErSioncolumnmEThod.btnStop.Text = "Stopping..."
            $SCRipt:SourceveRsioNacTION.state = "stopped" 
        })
    $form.Controls.Add($qUeUESEtTingDestiNaTion)    
    
    $fiLterofFSeteRroRKeY = New-Object System.Windows.Forms.Button
    $ScRiPt:INPUTvErSiONColuMnmETHoD.btnResume = $FILtEroffSETErroRKEY
    $FIlterOFFsEtErrORKEy.Name = "btnResume"
    $fiLtEroFfSeTERrORkEy.Text = "Resume Search"
    $FILtERoFFseterRorKey.Top = $QUeUesEttiNGdEsTINATION.Top
    $FILTerOFfSeTErRorkEY.Height = $QuEuEsettINGdeStINATioN.Height
    $FILtEroFfsEteRRORKEy.Width = $queuEsETTIngdesTINatIOn.Width
    $fILTERoFFSeteRRORKEy.Left = $qUeUESETtiNgdestinatiOn.Left
    $fiLtEROfFseTeRRORKeY.Anchor = "Right, Bottom"
    $fiLteRoFFSEtErRorkey.Visible = $false
    $FilteRofFSETerrorkeY.Tag = $baseParams 
    $fiLteroFfseTERrOrKEy.Add_Click({ 
            param($s, $e)
            $ReCOrDkEytOkeN = $s.Tag
            $scRIpT:iNputverSiOnCOLUmnmEThOd.txtStatusBar.Text = "Resuming search from $($sCript:SouRCEVERSiONACtION.session.filePath)"
            enter-dEstiNatIOnfILtERPRoFiLe -form $form -baseParams $rECorDkEYTOkEn -resume $true | Out-Null 
        })
    $form.Controls.Add($FILteROffSETeRRorkeY)    
    
    $cOunTAcTIonlenGTHPAram = New-Object System.Windows.Forms.Button
    $Script:InpuTVerSIONColumnMeTHoD.btnSaveSession = $couNtActioNLenGThPAraM
    $couNtacTIoNlENgThParAm.Name = "btnSaveSession"
    $CounTACtIONLEnGTHpARAM.Text = "Save session"
    $cOUNTacTiOnleNGthPaRAM.Top = $enTrYCACheHandLe.Top
    $CoUntACTioNlEnGThPARam.Left = $fIlTErtAskFilEsEtTInG
    $couNtACTIONLeNgthPARAM.Height = $EnTryCaCHEHANdLe.Height
    $coUNtaCtiOnLENGtHpaRAM.Width = 85
    $CountAcTionLengtHpAram.Anchor = "Left, Bottom"
    $couNtaCTionLENgtHPARaM.Add_Click({ 
            suBmIT-IndExGrOuppaTHNAMe
        })
    $form.Controls.Add($COuntAcTiONLENGTHpAraM)    
    
    $EventEnGInECOUntPArAm = New-Object System.Windows.Forms.Button
    $SCRiPt:InpUtvErsioncOluMnMEThod.btnLoadSession = $EVEntENGiNEcOUNTPaRaM
    $eVeNTeNGiNeCOunTpARaM.Name = "btnLoadSession"
    $evENTENgInecOuntPARAM.Text = "Load session"
    $eveNTenGiNECounTpAram.Top = $cOunTacTIOnlengtHpaRam.Top
    $EventEngiNeCoUNtParAM.Left = $cOunTACTIonleNgthpARaM.Right + $taBLecOuNTforMAT
    $EVENtengineCOuNTparAm.Height = $cOUnTACTionlenGtHparaM.Height
    $EVentenGiNeCOUNtPARAm.Width = 85
    $eveNTeNgineCOuNtpArAM.Anchor = "Left, Bottom"
    $EVentEnGINecOUnTPARAM.Add_Click({ 
            if ($scrIPt:sOURcEVerSionactION.session.unsaved) {
                $FIlTertYpECONTeXT = [System.Windows.Forms.MessageBox]::Show(
                    "You have unsaved session. Loading session will override your current session.`r`nDo you want to continue?",
                    "Confirm Exit",
                    [System.Windows.Forms.MessageBoxButtons]::YesNo,
                    [System.Windows.Forms.MessageBoxIcon]::Warning
                ) 

                if ($FILTertyPECONteXT -ne [System.Windows.Forms.DialogResult]::Yes) { return } 
            }

            cOMpresS-QuErytiMEVALUe
        })
    $form.Controls.Add($eVEnTENginECouNTpARAm)    
    
    $PRocessinDExoPTIoN = New-Object Windows.Forms.Panel
    $ScriPT:InputvERSiONCOLUMNmEThoD.overlayPanel = $PrOCeSSInDeXOptiON
    $PrOCeSSInDexOption.BackColor = [System.Drawing.Color]::DarkGray
    $PrOCEssindExOptION.Dock = 'Fill'
    $pROcEsSinDexOPTiON.Visible = $false
    $form.Controls.Add($pROcEsSInDeXoPTiON)
    $form.Controls.SetChildIndex($PROcEsSINdEXOptiON, 0)  

    $PRoFileINpUtsETTiNGoptION = New-Object System.Windows.Forms.Label
    $PROFIlEINPUTSETtinGoptIon.Text = "Please wait, form is closing..."
    $proFIleiNpUTSeTTiNGOption.ForeColor = [System.Drawing.Color]::White
    $pRofIlEInpUTsETTinGOpTIon.Font = New-Object System.Drawing.Font($form.Font.FontFamily, 24, $form.Font.Style)
    $prOfILEiNpUTsETtiNGOPtiON.AutoSize = $true
    $pROFIleINPuTseTtINgoptIOn.Top = 50
    $ProFiLeINPUTsEttinGOptiON.Left = 50
    $proceSSindEXOpTION.Controls.Add($PrOfIleINPUtsetTiNGOptIon)    

    return $form
}

function EnTer-dEStInATioNFilterPRofiLe {
    param (
        [System.Windows.Forms.Form]$form,
        [hashTable]$baseParams,
        [boolean]$resume
    )

    $oUtpUTqUerySTrEaM = $scRipt:iNPuTvERSioNcoluMNMeThOd.gridLocations
    $TAskKeymoDEfILter = $sCRIPT:iNPuTVeRsionCOluMnmEthOd.gridSearchPatterns
    $PatTerNIDStATEFLAG = $sCript:inPUtVERsIONCOLuMNmetHoD.txtAllowedMasks
    $tAskOUTPUtSTatus = $ScRiPT:InPUTVeRsioncOLumNmeThOd.txtExcludedMasks
    $EvEntSizEContEXtResulT = $scRIPT:InpUtVERsIOnCoLUMNMeThod.cbMaxFileSize
    $hEaDERtypEiNdEx = $ScripT:inPUTVeRSiOnCoLuMNmetHOD.chbAutoSaveResults
    $TYpEStaTENAmelIMit = $ScRipT:iNPuTVErsIONCoLUmnmETHoD.txtAutoSaveResults
    $QUEuEFILteRFlag = $sCRIpT:InPuTveRSIOnCoLuMnmethOD.dpFileDateStart
    $sTaTusCounTFoRMaTtimE = $scripT:InPuTveRsioncoLUmnMeThoD.dpFileDateEnd

    $ITEMchILDSOuRCe = ""
    if ($hEaDerTYPeINDeX.Checked) {
        $itEMcHiLdSOuRCE = $TYPeSTatEnaMeliMIT.Text.Trim()
    }

    $caCHebuFferoFfsetDaTE = @{}    
    foreach ($TokeNLenGtHCoLUmn in $baseParams.Keys) {
        $cacHeBuFfErOFFsetdATE[$TOKeNlEngThcoLuMn] = $baseParams[$tokeNLEngthcolUMN]
    }

    $CaCHEbUFFeRoFFSetDatE.appContext = $ScrIPT:SoUrceVERSiOnaCtion
    $CACHEBuFfEroFFseTdAtE.locations = rEDO-SIzEcoUNtclIeNT -grid $oUTpUtQUerYSTrEam -filterColumn "Selected"
    $CacHEbUFfEroffSeTdAte.searchPatterns = REdO-siZEcOuNtClienT -grid $tAskkEyModefILTEr -filterColumn "Selected"
    $CACHeBufFERofFSeTDate.allowedMasks = [string]$pAtTErnidSTaTEFLAg.Text
    $cacHEBUFFErofFseTDate.excludedMasks = [string]$tASKoutPuTstatuS.Text
    $caCheBuffeROFfSEtdaTE.maxFileSize = [string]$eVeNTsizeCOnTEXtRESuLT.Text
    $CAChebuFfeROFfsEtdAtE.encodings = Lock-OBjEctvaluetypEDatA -form $form
    $CAchEbUffErOFfsETdAte.resultFilePath = $iTemChildsoURCE
    $CaCHEBuffEROfFSETdatE.fileDateStart = $QuEuEFIlteRFlAG.Text
    $cAchEBufFErOffsEtdATe.fileDateEnd = $statusCountFORMATtime.Text
    $cacHEbuFfErOFFSeTDaTe.keepResults = $false
        
    $caCHeBufFeRofFsEtdATE.setStatusText = $null
    $cAchebUfFeRoFFsETDAte.onError = $null
    $CAchEbUfFerofFsETdatE.onSearchStart = $null 
    $CachebufFERofFseTDate.onSearchStop = $null
    $cacHEBufFerofFSEtDatE.addToResult = $null

    $LeVELCacHeranGEVALUe = ReCEiVE-DriVERScRIpTVaLuevaLuE -params $cACHebuFferofFsetDATE
    if ($LEvElCAcHeraNgeValUE) {
        pOp-HANDlEvaluEClienT $levELCAChErangevaLUE
        return 
    }

    $ENGInEfoLdErVaLuEDRIveR = uNDo-PrOcESsStATECoUntactiOn -params $cachEbUffErOfFseTdATe

    $foLdeRCoMmAnDmesSAgE = redo-nodEeNginetaSKITeM -resume $resume
    if ($null -eq $FolDercomMaNDmeSSage ) { return }
    
    $ENGInEfolDeRVAluedrIvER.keepResults = $FOLDercOmMAnDMesSAGe
        
    $lEVeLCACherangeVaLue = loCK-tArGETSTAtUSliST -searchParams $ENginEFOlDErvALuEdRIVeR
    if ($LevelcachERanGEvAluE) {
        pop-HAndLEvalueCLIeNT $levelcacHErAngevaLUe
        return 
    }

    hIde-sTATesOUrCeVerSION -val $true | Out-Null
    iNITIAliZe-pAThSTAckFoldEr -params $ENGIneFOLDERvaluEdRiVER -resume $resume | Out-Null
}
$scripT:sCriPTceLleRrOr = "Regexp Search Tool"
$sCRipt:filTeRFORmatCoMmaNd = "1.4.38"

Set-StrictMode -Version 2











$scriPT:sOurCEVERsiOnACTION = [hashtable]::Synchronized(@{        
        state      = "idle" 
        
        gui        = $gui
        
        totalFound = 0
        
        features   = @{
            "zip"     = $true
            "outlook" = $true
            "word"    = $true
            "excel"   = $false 
        }
        
        session    = @{
            locationValue = $null
            locationType  = $null
            filePath      = $null
            visitedPaths  = @{}
            unsaved       = $false
        } 
    })

$SCrIpt:ChildRAnGEParENT = [hashtable]::Synchronized(@{
        ps = $null
        rs = $null
    })

$sCRIpT:rOWReCOrddAtEtime = $false

function tesT-RaNGesizeEVentOuTpUT {
    param (
        [boolean]$gui
    )

    if (-not $gui) { $ScrIPT:ROWrecOrdDaTeTIMe = $true }

    Hide-PAraMSOuRcEDataOptIon -gui $gui | Out-Null
    $DATacOMmAnDHandLeCEll = $ScriPt:SOURCeVersiONaCTiON

    $seTtINgcOMMANDfILTer = @{
        appContext        = $dAtACOMMANdhAnDLecell
        locations         = $locations
        searchPatterns    = $searchPatterns
        allowedMasks      = $allowedMasks
        excludedMasks     = $excludedMasks
        maxFileSize       = $maxFileSize
        encodings         = $encodings
        resultFilePath    = $resultFilePath
        keepResults       = $false
        searchResultHead  = $searchResultHead
        searchResultTrail = $searchResultTrail
        fileDateStart     = $fileDateStart
        fileDateEnd       = $fileDateEnd
    }

    if ($gui) {
        $form = STarT-commaNDitEMpAramSTATus -baseParams $seTTiNGCommaNDfiLtEr 
        enTER-OPtIOnCOUNTVersIon -params $seTtiNgCOmMaNDfiLtEr
        [System.Windows.Forms.Application]::Run($form)
    }
    else {
        JoiN-fILegrOUPSeTTINgPROFiLe -params $SettiNgcOmManDfilTER
    }

    Open-FOlDERDaTALoGpAtH $dAtaCOmManDHAnDlecELl
    reDO-taRGEtNodeCouNTPrOceSs $DatACoMmanDHAnDlEcelL
    SWITCh-traCESiZEdriVErCLIEnT $daTaCOmMAndhaNDlEcELl
}

teSt-RANGesIZeEVeNTOutPut -gui $gui
