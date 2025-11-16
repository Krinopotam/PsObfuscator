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


function Get-ParentTypeSession {
    param (
        [hashtable]$params
    )

    Write-Host "$($script:QueueRecordSourceDate) v$($script:PathDataOutputGroup)"

    $params.onError = Add-NodeDriverPath
    $params.onSearchStart = Resolve-NodeColumnOffset
    $params.onSearchStop = Initialize-ContextDateOutput
    $params.addToResult = Convert-LimitSourceField 
    $params.setStatusText = Lock-ConfigTaskIdObject

    $TypeStatusSession = Move-EntryQueryIndex -params $params
    if ($TypeStatusSession) {
        &$params.onError $TypeStatusSession
        return
    }

    $DestinationFolderTokenStatus = Select-TypeValueInputCache -params $params

    $TypeStatusSession = Rename-ListOptionDestinationRecord -searchParams $DestinationFolderTokenStatus

    if ($TypeStatusSession) {
        &$params.onError $TypeStatusSession
        return
    }
    
    Search-OutputItemActionHandle -searchParams $DestinationFolderTokenStatus | Out-Null
}
function Switch-OffsetRecordsetItem {
    param (
        [string]$text,
        [string]$pattern
    )
    if ($pattern -eq "") { return $null }
    try {
        $StateLockCountSize = [regex]::Matches($text, $pattern, [System.Text.RegularExpressions.RegexOptions]::IgnoreCase -bor [System.Text.RegularExpressions.RegexOptions]::Multiline) 
        return $StateLockCountSize
    }
    catch {
        return $null
    }
}

function Submit-TaskOutputActionTime {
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

function Rename-ArrayFilterCount {
    param (
        [string]$str
    )
    
    [int]$ParentStatusRangeRecord = 0
    if ([int]::TryParse($str, [ref]$ParentStatusRangeRecord)) { return $ParentStatusRangeRecord }
    else { return $null }
}

function Save-ParentArrayKey {
    param (
        [string]$str
    )
    
    [long]$ScriptStackEvent = 0
    if ([long]::TryParse($str, [ref]$ScriptStackEvent)) { return $ScriptStackEvent }
    else { return $null }
}

function Stop-EntryStatusOptionSource {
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

function Mount-SessionTokenListRow {
    param (
        [object]$val
    )

    if (-not $val) { return $null }

    if ($val -is [datetime]) { return $val }

    try {
        if ($val -match '^\d{4}$') { $val = "$val-01-01" }
        
        $TaskArrayChildLimit = [datetime]::Parse($val)
        if ($TaskArrayChildLimit.Year -ge 1900 -and $TaskArrayChildLimit.Year -le 2999) { return $TaskArrayChildLimit }
        else { return $null }
    }
    catch {
        return $null
    }
}

function Skip-VersionValueType {
    param (
        [string]$size
    )

    $TokenArrayConfigSource = @{
        B  = 1
        KB = 1KB
        MB = 1MB
        GB = 1GB
        TB = 1TB
    }

    $size = $size.Trim().ToUpper()
    
    if ($size -match '^(\d+(?:[.,]\d+)?)\s*([KMGT]?B)$') {
        $ThreadLogPath = $matches[1] -replace ',', '.' 
        $HeaderErrorThreadMessage = $matches[2]
        if ($TokenArrayConfigSource.ContainsKey($HeaderErrorThreadMessage)) {
            return [math]::Round([double]$ThreadLogPath * $TokenArrayConfigSource[$HeaderErrorThreadMessage])
        }
        
        return $null
    }
    else {
        return Rename-ArrayFilterCount -str $size
    }
}

function Hide-LevelRecordsetReport {
    param (
        [string]$str
    )
    

    $ObjectRecordProcessFilter = Skip-GroupSessionFlagEvent $str
    if ($ObjectRecordProcessFilter) { return $true }
        
    try {
        $StreamObjectPatternCount = [uint32]$str
        if ($StreamObjectPatternCount -ge 0 -and $StreamObjectPatternCount -le 4294967295) { return $true }
    }
    catch {}

    return $false
}

function Skip-GroupSessionFlagEvent {
    param (
        [string]$str
    )

    if ( $str -match '^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$') { return $true }
    
    return $false
}

function Split-BufferFilterRecordsetSize {
    param (
        [string]$str
    )

    if ($str.Length -lt 1 -or $str.Length -gt 253) { return $false }
    
    if (-not ($str -match '^(?!\-)([a-zA-Z0-9_\-]{1,63})(\.([a-zA-Z0-9_\-]{1,63}))*$')) { return $false }

    return $true
}


function Rename-RecordRangeInput {
    param (
        [string]$startIp,
        [string]$endIp
    )
    
    if (-not (Hide-LevelRecordsetReport $startIp)) { return "Invalid start IP address: $startIp" }
    if (-not (Hide-LevelRecordsetReport $endIp)) { return "Invalid end IP address: $endIp" }
    
    $FilterFileFlagCount = Clear-TargetLockFilterCell $startIp
    $MethodFileId = Clear-TargetLockFilterCell $endIp

    if ($FilterFileFlagCount -gt $MethodFileId) { return "Start IP $startIp is greater than end IP $endIp" }

    if ($MethodFileId - $FilterFileFlagCount -gt 10000) { return "IP range is too large: $($MethodFileId - $FilterFileFlagCount) addresses" }

    return $null
}

function Save-IndexCommandTaskIndex {
    param (
        [string]$hostName
    )

    if (-not (Split-BufferFilterRecordsetSize $hostName) -and -not (Skip-GroupSessionFlagEvent $hostName)) { return "Invalid host name or IP: $hostName" }
    return $null
}

function Unlock-RecordBufferQueryCommand {
    param (
        [string]$str
    )
    
    if (Skip-GroupSessionFlagEvent $str) {
        $ResultEntryClientColumn = $str.Split('.') | ForEach-Object { [int]$_ }
        return ($ResultEntryClientColumn -join '.')
    }
    
    try {
        $RecordTypeSource = [uint32]$str
        if ($RecordTypeSource -lt 0 -or $RecordTypeSource -gt 4294967295) { throw "Out of range" }

        $KeyBufferHeader = [math]::Floor($RecordTypeSource / 16777216)
        $TimeLogTargetColumn = $RecordTypeSource % 16777216

        $ParamClientInputValue = [math]::Floor($TimeLogTargetColumn / 65536)
        $TimeLogTargetColumn = $TimeLogTargetColumn % 65536

        $ClientEventPattern = [math]::Floor($TimeLogTargetColumn / 256)
        $CountContextOption = $TimeLogTargetColumn % 256

        return "$KeyBufferHeader.$ParamClientInputValue.$ClientEventPattern.$CountContextOption"
    }
    catch {
        throw "Invalid IP address: $str"
    }
}


function Group-VersionOptionInputValue {
    param (
        [string]$startIp,
        [string]$endIp
    )
    
    $FolderInputOffset = Clear-TargetLockFilterCell $startIp
    $OffsetBufferMessageDate = Clear-TargetLockFilterCell $endIp

    $NodeStackFolderProfile = @()
    for ($InputPatternReport = $FolderInputOffset; $InputPatternReport -le $OffsetBufferMessageDate; $InputPatternReport++) {        
        $FolderCountTargetDriver = [math]::Floor($InputPatternReport / 16777216)       
        $ThreadMessageContextValue = [math]::Floor(($InputPatternReport % 16777216) / 65536)
        $CommandLockScript = [math]::Floor(($InputPatternReport % 65536) / 256)
        $VersionProfileTokenCache = $InputPatternReport % 256
        $NodeStackFolderProfile += "$FolderCountTargetDriver.$ThreadMessageContextValue.$CommandLockScript.$VersionProfileTokenCache"
    }

    return , $NodeStackFolderProfile
}

function Clear-TargetLockFilterCell {
    param (
        [string]$ipOrInt
    )
    
    try {
        $CommandKeyHeader = [uint32]$ipOrInt
        return $CommandKeyHeader
    }
    catch {}
    
    if (-not (Skip-GroupSessionFlagEvent $ipOrInt)) { throw "Invalid IP address format: $ipOrInt" }

    $SizeSourceFolder = $ipOrInt.Split('.')
    if ($SizeSourceFolder.Count -ne 4) { throw "Invalid IP: not 4 octets" }

    $LimitQueryTask = [uint32]$SizeSourceFolder[0]
    $ColumnNameType = [uint32]$SizeSourceFolder[1]
    $ChildCountPatternTime = [uint32]$SizeSourceFolder[2]
    $TaskLockPatternEntry = [uint32]$SizeSourceFolder[3]
    
    $ResultIndexActionType = ($LimitQueryTask * 16777216) + ($ColumnNameType * 65536) + ($ChildCountPatternTime * 256) + $TaskLockPatternEntry
    return $ResultIndexActionType
}

function Write-CacheStatusFilePattern {
    param (
        [string]$str
    )
    
    $MessageScriptTargetError = $str
    $TokenFilterLevelIndex = ""
    $SessionStreamResult = $str.IndexOf('\')

    if ($SessionStreamResult -ge 0) {
        $MessageScriptTargetError = $str.Substring(0, $SessionStreamResult)
        $TokenFilterLevelIndex = $str.Substring($SessionStreamResult)
    }

    $RecordStateSessionLevel = $MessageScriptTargetError
    $GroupHandleKeyDestination = ""
    $SessionStreamResult = $MessageScriptTargetError.IndexOf('-')
    
    if ($SessionStreamResult -lt 0) { return $null }
    
    $RecordStateSessionLevel = $MessageScriptTargetError.Substring(0, $SessionStreamResult).Trim()
    $GroupHandleKeyDestination = $MessageScriptTargetError.Substring($SessionStreamResult + 1).Trim()  

    return @{
        startIp = $RecordStateSessionLevel
        endIp   = $GroupHandleKeyDestination
        folder  = $TokenFilterLevelIndex
    }
}


function Pop-LogMessageIndex {
    param (
        [string]$str,
        [string]$separator = ","
    )

    $str = $str.Trim()
    if (-not $str) { return , @() }

    $TableDestinationSession = New-Object System.Collections.ArrayList

    $FlagParentRowValue = $str -split $separator

    foreach ($VersionFilterObjectType in $FlagParentRowValue) {
        $FlagTargetCountToken = $VersionFilterObjectType.Trim()
        if ([string]::IsNullOrEmpty($FlagTargetCountToken)) { continue }
        $null = $TableDestinationSession.Add($FlagTargetCountToken)
    }

    return , $TableDestinationSession.ToArray() 
}

function Test-SettingTypeFieldConfig {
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

function Mount-IndexOutputInput {
    param (
        [string]$encodings
    )
    
    $NodeHandleResultChild = Pop-LogMessageIndex -str $encodings -separator ","

    $DriverKeyStatus = @()
    foreach ($SourceCountDestinationFile in $NodeHandleResultChild) {
        $ValueStreamNodeCount = Test-SettingTypeFieldConfig -name $SourceCountDestinationFile.ToLower()
        if ($ValueStreamNodeCount.Length -eq 0) { 
            Write-Verbose "Unknown encoding: $SourceCountDestinationFile, skipping"
            continue 
        }
        $DriverKeyStatus += $ValueStreamNodeCount
    }

    return , $DriverKeyStatus
}

function Read-ResultInputTraceCache {
    param(
        [System.Management.Automation.ErrorRecord]$err,
        [string]$prefix = "Error:"
    )
    $OptionConfigLevel = "$prefix
    Message: $($err.Exception.Message)
    Category: $($err.CategoryInfo.Category)
    Target: $($err.InvocationInfo.MyCommand)
    Script: $($err.InvocationInfo.ScriptName)
    Line: $($err.InvocationInfo.ScriptLineNumber)
    Position: $($err.InvocationInfo.OffsetInLine)
    StackTrace:
    $($err.ScriptStackTrace)"

    return $OptionConfigLevel
}

function Close-OutputRangeLogDriver {
    param(
        [System.Management.Automation.ErrorRecord]$err
    )

    $FormatContextOffsetStatus = $err.Exception
    while ($FormatContextOffsetStatus) {
        if ($FormatContextOffsetStatus -is [System.Runtime.InteropServices.COMException]) {
            return $FormatContextOffsetStatus.ErrorCode
        }
        $FormatContextOffsetStatus = $FormatContextOffsetStatus.InnerException
    }

    return $null
}

function Reset-TypeLimitOptionLock {
    param (
        [string]$str
    )
        
    $ArrayIdReportOption = '[\u00A0-\u00FF]'

    return $str -match $ArrayIdReportOption
}

function Search-TableColumnFile {
    param([string]$wrongName)
    $ThreadStateValueRow = [System.Text.Encoding]::GetEncoding(1251).GetBytes($wrongName)
    return [System.Text.Encoding]::GetEncoding(866).GetString($ThreadStateValueRow)
}


function Receive-ItemFlagParent {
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

function Start-NameBufferId {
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

function Skip-LimitSourceEvent {
    param(
        [double]$seconds
    )

    $DateTaskOffset = [Math]::Round($seconds, 2)
    $ThreadLimitEntry = [System.TimeSpan]::FromSeconds($DateTaskOffset)

    $ScriptStreamEntry = @()

    if ($ThreadLimitEntry.Days -gt 0) { $ScriptStreamEntry += "$($ThreadLimitEntry.Days) $(Test-ContextCellBuffer $ThreadLimitEntry.Days 'day' 'days')" }
    if ($ThreadLimitEntry.Hours -gt 0) { $ScriptStreamEntry += "$($ThreadLimitEntry.Hours) $(Test-ContextCellBuffer $ThreadLimitEntry.Hours 'hour' 'hours')" }
    if ($ThreadLimitEntry.Minutes -gt 0) { $ScriptStreamEntry += "$($ThreadLimitEntry.Minutes) $(Test-ContextCellBuffer $ThreadLimitEntry.Minutes 'minute' 'minutes')" }

    $FormatDestinationTypeTask = $ThreadLimitEntry.Seconds + $ThreadLimitEntry.Milliseconds / 1000.0
    if ($ScriptStreamEntry.Count -eq 0 -or $FormatDestinationTypeTask -gt 0) { $ScriptStreamEntry += "$FormatDestinationTypeTask $(Test-ContextCellBuffer $FormatDestinationTypeTask 'second' 'seconds')" }    

    return ($ScriptStreamEntry -join " ")
}

function Test-ContextCellBuffer {
    param(
        [int]$value,
        [string]$singular,
        [string]$plural
    )
    if ($value -le 1) { return "$singular" }
    else { return "$plural" }
}

function Hide-KeyParentHeaderDriver {
    param(
        [string]$str
    )
    return [System.Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($str))
}

function Test-SettingTypeNodeBuffer {
    param(
        [string]$str
    )
    return [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String($str))
}
function Read-EntryDriverLimitContext {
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

    $ModeCacheSetting = $searchParams.filenamePatterns

    foreach ($p in $ModeCacheSetting) {
        if ($searchParams.appContext.state -ne "running") { return }
        if ($null -ne $p.MinFileSize -and $fileSize -lt $p.MinFileSize) { continue }
        if ($null -ne $p.MaxFileSize -and $fileSize -gt $p.MaxFileSize) { continue }

        $SessionEngineCountLog = [regex]::Matches($fileName, $p.Pattern, [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)

        if ($SessionEngineCountLog.Count -lt 1) { continue }

        $QueryRangeChild = "$prefix[Filename match]: $($SessionEngineCountLog[0].Value)$postfix"

        if ($deduplicatedMatches.ContainsKey($QueryRangeChild)) { continue }
        $deduplicatedMatches.Add($QueryRangeChild, $null)

        $ColumnHandleType = New-Object System.Collections.Specialized.OrderedDictionary
        $ColumnHandleType.Add("#", 0)
        $ColumnHandleType.Add("FilePath", $filePath)
        $ColumnHandleType.Add("FileSize", $fileSize)
        $ColumnHandleType.Add("FileDate", $fileDate)
        $ColumnHandleType.Add("Content", $QueryRangeChild)
        $ColumnHandleType.Add("RuleDesc", $p.desc)

        &$searchParams.addToResult -searchParams $searchParams -values $ColumnHandleType | Out-Null
        return 
    }
}

function Receive-FlagLogFolder {
    param (
        [hashtable]$searchParams,
        [string]$fileName,
        [string]$extension,
        [long]$fileSize,
        [datetime]$fileDate 
    )

    if (-not $fileSize) {return $true}
    if ($null -ne $searchParams.maxFileSize -and $fileSize -gt $searchParams.maxFileSize) {return $true}
    if (-not (Search-HeaderInputParam -fileName $fileName -extension $extension -masks $searchParams.allowedMasks)) {return $true}
    if (Search-HeaderInputParam -fileName $fileName -extension $extension -masks $searchParams.excludedMasks) {return $true}

    return $false
}

function Push-NameSourceProcess {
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

    $CountContextSessionData = [System.IO.Path]::GetExtension($fileName)

    $NameStateKeyInput = $searchParams.contentPatterns

    foreach ($p in $NameStateKeyInput) {
        if ($searchParams.appContext.state -ne "running") { return }

        if ($null -ne $p.MaxContentLength -and $content.Length -gt $p.MaxContentLength) { continue }
        if ($p.IncludedMasks -and -not (Search-HeaderInputParam -fileName $fileName -extension $CountContextSessionData -masks $p.IncludedMasks)) { continue }
        if ($p.ExcludedMasks -and (Search-HeaderInputParam -fileName $fileName -extension $CountContextSessionData -masks $p.ExcludedMasks)) { continue }

        $OptionErrorAction = Switch-OffsetRecordsetItem -text $content -pattern $p.Pattern
        if (-not $OptionErrorAction) { continue }

        $CountEntrySetting = 0
        foreach ($DriverPatternFolderClient in $OptionErrorAction) {
            $CountEntrySetting++
            if ($CountEntrySetting -ge 10) { break } 

            $VersionKeyStream = Enter-RowProfileRecord -searchParams $searchParams -content $content -match $DriverPatternFolderClient
            $ObjectParentParamStream = Redo-ValueFilterCountGroup -searchParams $searchParams -content $content -match $DriverPatternFolderClient

            $FileIndexList = $DriverPatternFolderClient.Value -replace '(\r?\n)+', "`r`n"
            $ValueInputStatus = "$prefix$VersionKeyStream$FileIndexList$ObjectParentParamStream$postfix"
            if ($ValueInputStatus.Length -gt 200) {
                $ValueInputStatus = $ValueInputStatus.Substring(0, 200)
            }

            if ($deduplicatedMatches.ContainsKey($ValueInputStatus)) { continue }
            $deduplicatedMatches.Add($ValueInputStatus, $null)

            $FormatGroupActionStatus = New-Object System.Collections.Specialized.OrderedDictionary
            $FormatGroupActionStatus.Add("#", 0)
            $FormatGroupActionStatus.Add("FilePath", $filePath)
            $FormatGroupActionStatus.Add("FileSize", $fileSize)
            $FormatGroupActionStatus.Add("FileDate", $fileDate)
            $FormatGroupActionStatus.Add("Content", $ValueInputStatus)
            $FormatGroupActionStatus.Add("RuleDesc", $p.desc)

            &$searchParams.addToResult -searchParams $searchParams -values $FormatGroupActionStatus | Out-Null
        }
    }
}

function Enter-RowProfileRecord {
    param (
        [hashtable]$searchParams,
        [string]$content,
        [System.Text.RegularExpressions.Match]$match
    )

    $FilterValueValue = ""
    $ProcessLimitColumn = $searchParams.searchResultHead
    if (-not $ProcessLimitColumn -or $match.Index -le 0) { return $FilterValueValue }

    $ModeStatusObject = $ProcessLimitColumn
    $ScriptLockBufferType = "..."
    if ($match.Index -le $ProcessLimitColumn) {
        $ModeStatusObject = $match.Index
        $ScriptLockBufferType = ""
    }
    $IndexSourceContext = $match.Index - $ModeStatusObject

    $FilterValueValue = $content.Substring($IndexSourceContext, $ModeStatusObject)
    return "$ScriptLockBufferType$FilterValueValue"
}

function Redo-ValueFilterCountGroup {
    param (
        [hashtable]$searchParams,
        [string]$content,
        [System.Text.RegularExpressions.Match]$match
    )

    $OptionSettingParentFile = ""
    $RangeParentMethod = $searchParams.searchResultTrail
    if (-not $RangeParentMethod) { return $OptionSettingParentFile }

    $BufferProcessToken = $match.Index + $match.Length
    if ($BufferProcessToken -ge $content.Length) { return $OptionSettingParentFile }

    $DateHeaderBufferSession = $RangeParentMethod
    $ContextHandleOption = "..."
    if (($content.Length - $BufferProcessToken) -le $RangeParentMethod) {
        $DateHeaderBufferSession = $content.Length - $BufferProcessToken
        $ContextHandleOption = ""
    }

    $OptionSettingParentFile = $content.Substring($BufferProcessToken, $DateHeaderBufferSession)
    return "$OptionSettingParentFile$ContextHandleOption"
}
function Hide-ObjectFormatBufferOption {
    param ([string] $msg)
    Add-Type -AssemblyName System.Windows.Forms
    [void][System.Windows.Forms.MessageBox]::Show($script:FolderCacheNodeRow.form, $msg, "Error", [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Error)
}

function Unlock-ObjectNodePattern {
    param ([string] $msg)
    Add-Type -AssemblyName System.Windows.Forms
    [void][System.Windows.Forms.MessageBox]::Show($script:FolderCacheNodeRow.form, $msg, "Info", [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Information)
}
function Select-ArrayVersionMethodIndex {
    param (
        [string[]]$Arr
    )   

    if (-not $Arr) { return ,@() }

    $CountLockField = New-Object System.Collections.Specialized.OrderedDictionary
    foreach ($SourceLimitLevel in $Arr) {
        if ($CountLockField.Contains($SourceLimitLevel)) { continue }        
        $CountLockField[$SourceLimitLevel] = $true
    }
    return $CountLockField.Keys
}

function Rename-ValueProcessOffsetEngine {
    param (
        $hash 
    )
    $EntryResultStateItem = New-Object PSObject
    foreach ($ValueTaskOption in $hash.Keys) {
        $EntryResultStateItem | Add-Member -MemberType NoteProperty -Name $ValueTaskOption -Value $hash[$ValueTaskOption]
    }
    return $EntryResultStateItem
}
function Search-HeaderInputParam {
    param (
        [string]$fileName,
        [string]$extension,
        [string[]]$masks
    )

    $fileName = $fileName.ToLower()

    if ($extension -eq "") { $fileName = $fileName + "." }

    foreach ($KeyRowType in $masks) {
        if ($fileName -like $KeyRowType) { return $true }
    }

    return $false
}


function Clear-PatternQueueValue {
    param (
        [string]$filePath
    )

    try {
        if ([string]::IsNullOrEmpty($filePath)) { return }

        if (-not (Test-Path -LiteralPath $filePath)) {
            Hide-ObjectFormatBufferOption "File no exists: $filePath"
            return
        }

        Start-Process explorer.exe -ArgumentList "/select,`"$filePath`""
    }
    catch {
        Hide-ObjectFormatBufferOption "Failed to open file folder: $filePath"
    }
}

function Format-ListCommandEngine {
    param (
        [string]$filePath
    )

    try {
        if ([string]::IsNullOrEmpty($filePath)) { return }

        if (-not (Test-Path -LiteralPath $filePath)) {
            Hide-ObjectFormatBufferOption "File no exists: $filePath"
            return
        }

        $IndexTimeSessionProcess = [System.IO.Path]::GetExtension($filePath).ToLower()

    
        $StackModeScriptEntry = @(
            '.doc', '.docx', ".docm", '.xls', '.xlsx', '.xlsm', '.ppt', '.pptx', '.msg', '.rtf',          
            '.mdb', '.accdb',                                                                             
            '.pdf',                                                                                       
            '.jpg', '.jpeg', '.png', '.bmp', '.gif', '.tiff', '.tif', '.tga', '.svg', '.webp', '.ico',    
            '.zip', '.rar', '.7z', '.tar', '.gz', '.bz2'                                                  
        )

        if ($StackModeScriptEntry -contains $IndexTimeSessionProcess) {
            Start-Process $filePath
        }
        else {
            Start-Process -FilePath "notepad.exe" -ArgumentList "`"$filePath`""
        }
    }
    catch {
        Hide-ObjectFormatBufferOption "Failed to open file: $filePath"
    }
}

function Group-ObjectCommandThread {
    param (
        [System.Collections.Specialized.StringCollection]$fileList
    )

    [System.Windows.Forms.Clipboard]::SetFileDropList($fileList)
}

function Select-PatternFormatArray {
    param(
        [string]$SourceFile,
        [string]$DestRoot
    )

    try {
        if (-not (Test-Path $SourceFile)) { 
            return "File not found." 
        }
        
        $LogTableRecord = $SourceFile -replace ":", ""
        
        if ($LogTableRecord -like "\\*") {
            $LogTableRecord = $LogTableRecord.TrimStart("\")
        }

        $IdTypeCell = Join-Path $DestRoot $LogTableRecord

        $TypeModeToken = Split-Path $IdTypeCell -Parent
        if (-not (Test-Path $TypeModeToken)) {
            New-Item -ItemType Directory -Path $TypeModeToken -Force | Out-Null
        }

        Copy-Item -Path $SourceFile -Destination $IdTypeCell -Force | Out-Null
        return $null
    }
    catch {
        return $_.Exception.Message
    }
}

function Test-EntryClientActionFormat {
    param(
        [string]$Path,
        [string]$Value,
        [string]$Encoding = "utf8",
        [int]$MaxRetries = 5,
        [int]$DelayMs = 100
    )

    for ($TableDestinationResultRecord = 0; $TableDestinationResultRecord -lt $MaxRetries; $TableDestinationResultRecord++) {
        try {
            Add-Content -Path $Path -Value $Value -Encoding $Encoding
            return 
        }
        catch {
            if ($TableDestinationResultRecord -eq $MaxRetries - 1) { throw }
            Start-Sleep -Milliseconds $DelayMs
        }
    }
}

function Initialize-ConfigRangeCell {
    param (
        [string]$savePath,
        $values 
    )

    if ([string]::IsNullOrEmpty($savePath)) { return }

    try {
        $VersionTypeLevel = Rename-ValueProcessOffsetEngine $values
        $SizeEntryFolder = @($VersionTypeLevel | ConvertTo-Csv -NoTypeInformation -Delimiter ";")

        if ($SizeEntryFolder.Length -gt 1) {            
            Test-EntryClientActionFormat -Path $savePath -Value $SizeEntryFolder[1] -Encoding utf8 | Out-Null
        }
    }
    catch {
        New-ChildRangeLimit $_
    }
}

function Open-StatusCountTask($filePath, $dirPath) {
    if (-not $dirPath.EndsWith('\')) { $dirPath += '\' }
    $BufferRangeEntryFile = $filePath.StartsWith($dirPath, [StringComparison]::OrdinalIgnoreCase)
    return $BufferRangeEntryFile
}

function Set-TokenParentCommandClient($filePath, $dirPath) {
    if ($dirPath.EndsWith('\') -and $dirPath.Length -gt 3) { $dirPath = $dirPath.TrimEnd('\') } 
    $ModeTypeCellEvent = Split-Path $filePath -Parent
    return $ModeTypeCellEvent.Equals($dirPath, [System.StringComparison]::OrdinalIgnoreCase)
}


function Update-IndexFilterContextProcess {
    param (
        [string]$msg,
        [string]$logFile = "log.txt",
        [string]$type = "Info"
    )

    $MethodMessageArray = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $EngineRecordsetProcess = "$MethodMessageArray" + ": " + "$msg"
    
    if ($script:OffsetRangeType) {
        $DateArrayPath = "White"
        if ($type -eq "Error") { $DateArrayPath = "Red" }
        elseif ($type -eq "Warning") { $DateArrayPath = "Yellow" }
        elseif ($type -eq "Info") { $DateArrayPath = "Cyan" }
        
        Write-Host $EngineRecordsetProcess -ForegroundColor $DateArrayPath
    }
    else {
        Add-Content -Path $logFile -Value $EngineRecordsetProcess
    }
}

function Remove-ThreadLockEntry {
    param (
        [string]$msg,
        [string]$logFile = "log.txt"
    )
    $PathChildOffset = Rename-NodeMessageTokenFile
    if (-not $PathChildOffset) { return }

    Update-IndexFilterContextProcess -msg $msg -logFile $logFile -type "Info"
}

function New-ChildRangeLimit {
    param (
        [System.Management.Automation.ErrorRecord]$err,
        [string]$prefix = "Error:",
        [string]$logFile = "log.txt"
    )

    $RecordsetDateStatus = Rename-NodeMessageTokenFile
    if (-not $RecordsetDateStatus) { return }

    $CacheFileLock = Read-ResultInputTraceCache -err $err -prefix $prefix
    Update-IndexFilterContextProcess -msg $CacheFileLock -logFile $logFile -type "Error"
    
}

function Rename-NodeMessageTokenFile {
    return ($DebugPreference -eq 'Continue' -or $DebugPreference -eq 'Inquire' -or $DebugPreference -eq 'Stop')
}
function Format-IndexDriverBufferParent {
    param (
        [hashtable]$searchParams,
        [System.IO.FileInfo]$file
    )

    if ($searchParams.appContext.state -ne "running") { return }

    try {
        $QueueEngineMethodLog = Get-Content $file.FullName -Raw -ErrorAction Stop
        $TypeHeaderDateLog = @{}
        $null = Push-NameSourceProcess -searchParams $searchParams `
            -content $QueueEngineMethodLog `
            -filePath $file.FullName `
            -fileName $file.Name `
            -fileSize $file.Length `
            -fileDate $file.LastWriteTime `
            -deduplicatedMatches $TypeHeaderDateLog
    }
    catch {
        New-ChildRangeLimit $_
    }
}

function Watch-KeyItemSetting {
    param (
        [hashtable]$searchParams,
        [System.IO.FileInfo]$file, 
        [hashtable]$deduplicatedMatches = @{}
    )
    
    $DateConfigLimit = $null
    
    try {
        $DateConfigLimit = New-Object System.IO.FileStream (
            $file.FullName,
            [System.IO.FileMode]::Open,
            [System.IO.FileAccess]::Read,
            [System.IO.FileShare]::ReadWrite
        )
    
        Invoke-FilterProcessItemDriver -stream $DateConfigLimit -searchParams $searchParams -filePath $file.FullName -fileName $file.Name -fileSize $file.Length -fileDate $file.LastWriteTime -deduplicatedMatches $deduplicatedMatches | Out-Null
    }
    catch {
        New-ChildRangeLimit $_
    }
    finally {
        if ($DateConfigLimit) { $DateConfigLimit.Dispose() }
    }
}

function Invoke-FilterProcessItemDriver {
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
        $ReportRecordsetErrorArray = New-Object byte[] $stream.Length
        $stream.Read($ReportRecordsetErrorArray, 0, $ReportRecordsetErrorArray.Length) | Out-Null
    
        $FieldOffsetTypeFilter = Start-NameBufferId -Buffer $ReportRecordsetErrorArray
        if ($FieldOffsetTypeFilter) {
            $PatternInputNode = $FieldOffsetTypeFilter.GetString($ReportRecordsetErrorArray)
            $null = Push-NameSourceProcess -searchParams $searchParams `
                -content $PatternInputNode `
                -filePath $filePath `
                -fileName $fileName `
                -fileSize $fileSize `
                -fileDate $fileDate `
                -deduplicatedMatches $deduplicatedMatches `
                -prefix $prefix `
                -postfix $postfix
            return 
        }

        foreach ($SourceMethodProcessDate in $searchParams.encodings) {
            try {
                $FieldOffsetTypeFilter = [System.Text.Encoding]::GetEncoding($SourceMethodProcessDate)
                $PatternInputNode = $FieldOffsetTypeFilter.GetString($ReportRecordsetErrorArray)
                $null = Push-NameSourceProcess -searchParams $searchParams `
                    -content $PatternInputNode `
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
        New-ChildRangeLimit $_
    }
}
function Enter-OptionCountFormatRecordset {
    param (
        [System.IO.FileInfo]$file,
        [boolean]$strict = $false
    )

    if ($file.Extension.ToLower() -ne ".zip") { return $false }

    if (-not $strict) { return $true }
    return Update-TargetValueStatus -file $file
}

function Update-TargetValueStatus {
    param (
        [System.IO.FileInfo]$file
    )

    $GroupSessionValueKey = [byte[]](0x50, 0x4B, 0x03, 0x04)  

    $EntryTimeStatusDate = New-Object System.IO.FileStream (
        $file.FullName,
        [System.IO.FileMode]::Open,
        [System.IO.FileAccess]::Read,
        [System.IO.FileShare]::ReadWrite
    )

    $OptionScriptFileHandle = New-Object byte[] 4
    $IndexModeErrorStatus = $EntryTimeStatusDate.Read($OptionScriptFileHandle, 0, 4)
    $EntryTimeStatusDate.Close()

    if ($IndexModeErrorStatus -ne 4) { return $false }
    
    for ($ConfigDriverChild = 0; $ConfigDriverChild -lt 4; $ConfigDriverChild++) {
        if ($OptionScriptFileHandle[$ConfigDriverChild] -ne $GroupSessionValueKey[$ConfigDriverChild]) {
            return $false
        }
    }

    return $true
}

function Find-FilterTraceKey {
    param (
        [hashtable]$searchParams,
        [System.IO.FileInfo]$file, 
        [hashtable]$deduplicatedMatches = @{}
    )

    $ParentContextFileResult = New-Object System.Collections.Queue
    
    $TaskLevelRecordsetError = $null
    $ResultListInputStatus = $null 

    try {
        $ResultListInputStatus = New-Object System.IO.FileStream (
            $file.FullName,
            [System.IO.FileMode]::Open,
            [System.IO.FileAccess]::Read,
            [System.IO.FileShare]::ReadWrite
        )
        $TaskLevelRecordsetError = New-Object System.IO.Compression.ZipArchive ($ResultListInputStatus, [System.IO.Compression.ZipArchiveMode]::Read)

        $ParentContextFileResult.Enqueue(@{
                zip        = $TaskLevelRecordsetError
                stream     = $ResultListInputStatus
                nestedPath = ""
            })

        $FileKeySource = $true
        while ($ParentContextFileResult.Count -gt 0) {
            $FolderLogNodeTrace = $ParentContextFileResult.Dequeue()

            foreach ($OptionThreadSourceVersion in $FolderLogNodeTrace.zip.Entries) {
                $ValueModeProfileGroup = $null
                $DateFormatProcess = $null
            
                try {
                    $KeyActionLimit = $OptionThreadSourceVersion.FullName
                    $ThreadResultTypeHeader = $OptionThreadSourceVersion.Name

                    if (Reset-TypeLimitOptionLock $KeyActionLimit) { 
                        $KeyActionLimit = Search-TableColumnFile $KeyActionLimit 
                        $ThreadResultTypeHeader = Search-TableColumnFile $ThreadResultTypeHeader
                    }

                    $RangeIdQueueType = ([System.IO.Path]::GetExtension($ThreadResultTypeHeader)).ToLower()
                    
                    if ($KeyActionLimit.EndsWith("/")) { continue }

                    $deduplicatedMatches = @{}
                    $ColumnTokenCell = "`r`n[ZIP$($FolderLogNodeTrace.nestedPath)/$KeyActionLimit]"

                    $EngineSourceResultValue = $OptionThreadSourceVersion.LastWriteTime.DateTime

                    if ($searchParams.fileDateStart -and $EngineSourceResultValue -lt $searchParams.fileDateStart) { continue }
                    if ($searchParams.fileDateEnd -and $EngineSourceResultValue -gt $searchParams.fileDateEnd) { continue }

                    $null = Read-EntryDriverLimitContext -searchParams $searchParams -fileName $KeyActionLimit -filePath $file.FullName -fileSize $OptionThreadSourceVersion.Length -fileDate $EngineSourceResultValue -postfix $ColumnTokenCell -deduplicatedMatches $deduplicatedMatches
                
                    if ($RangeIdQueueType -ne ".zip") {
                        if (Receive-FlagLogFolder -searchParams $searchParams -fileName $ThreadResultTypeHeader -extension $RangeIdQueueType -fileSize $OptionThreadSourceVersion.Length -fileDate $EngineSourceResultValue) { 
                            continue            
                        }
                    }

                    $ValueModeProfileGroup = $OptionThreadSourceVersion.Open() 
                    $DateFormatProcess = New-Object System.IO.MemoryStream
                    $ValueModeProfileGroup.CopyTo($DateFormatProcess)
                    $ValueModeProfileGroup.Dispose()
                    $DateFormatProcess.Position = 0
                    $FileKeySource = $false

                    if ($RangeIdQueueType -ne ".zip") {                        
                        Invoke-FilterProcessItemDriver -stream $DateFormatProcess -searchParams $searchParams -filePath $file.FullName -fileName $ThreadResultTypeHeader -fileSize $OptionThreadSourceVersion.Length -fileDate $OptionThreadSourceVersion.LastWriteTime.DateTime -postfix $ColumnTokenCell
                        $DateFormatProcess.Dispose()
                        $DateFormatProcess = $null
                        continue
                    }
            
                    $LimitStreamCount = New-Object System.IO.Compression.ZipArchive($DateFormatProcess, [System.IO.Compression.ZipArchiveMode]::Read)
                    $ParentContextFileResult.Enqueue(@{
                            zip        = $LimitStreamCount
                            stream     = $DateFormatProcess
                            nestedPath = $FolderLogNodeTrace.nestedPath + '/' + $ThreadResultTypeHeader
                        })
                    $DateFormatProcess = $null
                }
                catch {
                    New-ChildRangeLimit $_
                    if ($DateFormatProcess) { $DateFormatProcess.Dispose() }
                    if ($ValueModeProfileGroup) { $ValueModeProfileGroup.Dispose() }
                }
            }

            $FolderLogNodeTrace.zip.Dispose()
            if ($FolderLogNodeTrace.stream) { $FolderLogNodeTrace.stream.Dispose() }
        }

        if ($FileKeySource) {             
            $EngineErrorCell = New-Object System.Collections.Specialized.OrderedDictionary
            $EngineErrorCell.Add("#", 0)
            $EngineErrorCell.Add("FilePath", $file.FullName)
            $EngineErrorCell.Add("FileSize", $file.Length)
            $EngineErrorCell.Add("FileDate", $file.LastWriteTime)
            $EngineErrorCell.Add("Content", "[Password protected]")
            $EngineErrorCell.Add("RuleDesc", "")
            &$searchParams.addToResult -searchParams $searchParams -values $EngineErrorCell | Out-Null
        }
         
        return $true
    }
    catch {
        New-ChildRangeLimit $_
    }
    finally {
        if ($TaskLevelRecordsetError) { $TaskLevelRecordsetError.Dispose() }
        if ($ResultListInputStatus) { $ResultListInputStatus.Dispose() }
    }
    return $false
}
function Search-CacheTokenInput {
    param ([System.IO.FileInfo]$file)
    return ($file.Extension.ToLower() -eq ".msg") 
}

function Test-ValueQueryRangeFlag {
    try {        
        $FlagIndexConfig = [System.Activator]::CreateInstance(
            [System.Type]::GetTypeFromProgID("Outlook.Application", $null)
        )
        
        $VersionOutputActionQuery = $FlagIndexConfig.GetNamespace("MAPI")
        
        return @{
            outlook   = $FlagIndexConfig
            namespace = $VersionOutputActionQuery
        }
    }
    catch {
        return $false
    }
}

function Step-EventQueryTarget {
    param (
        [System.Collections.IDictionary]$appContext
    )

    if (-not $appContext.features.outlook) { return }

    $ErrorTypeStatus = $appContext.features.outlook.outlook
    $StreamCellLength = $appContext.features.outlook.namespace


    try {
        if ($StreamCellLength) {
            [System.Runtime.Interopservices.Marshal]::ReleaseComObject($StreamCellLength) | Out-Null
            $StreamCellLength = $null
        }

        if ($ErrorTypeStatus) {
            [System.Runtime.Interopservices.Marshal]::ReleaseComObject($ErrorTypeStatus) | Out-Null
            $ErrorTypeStatus = $null
        }

        $appContext.features.outlook = $null
    }
    catch { }
}

function Compare-SessionCountSourceFlag {
    param (
        [hashtable]$searchParams,
        [System.IO.FileInfo]$file
    )

    $ClientRowListVersion = $searchParams.appContext.features.outlook.namespace
    $NodeModeProcessCell = $null

    try {
        $NodeModeProcessCell = $ClientRowListVersion.OpenSharedItem($file.FullName)

        $ThreadArrayHandleList = "$($NodeModeProcessCell.Subject)`r`n$($NodeModeProcessCell.Body)"

        return $ThreadArrayHandleList
    }
    catch {
        return $null
    }
    finally {
        if ($null -ne $NodeModeProcessCell) { [System.Runtime.Interopservices.Marshal]::ReleaseComObject($NodeModeProcessCell) | Out-Null }
    }
}

function Push-ObjectColumnRecordset {
    param (
        [hashtable]$searchParams,
        [System.IO.FileInfo]$file,
        [hashtable]$deduplicatedMatches = @{}
    )

    if (-not $searchParams.appContext.features.outlook) { return $false }

    $DriverThreadError = Compare-SessionCountSourceFlag -searchParams $searchParams -file $file
    if ($null -eq $DriverThreadError) { return $false }

    $null = Push-NameSourceProcess -searchParams $searchParams `
        -content $DriverThreadError `
        -filePath $file.FullName `
        -fileName $file.Name `
        -fileSize $file.Length `
        -fileDate $file.LastWriteTime `
        -deduplicatedMatches $deduplicatedMatches
    return $true
}
function Undo-RowCellMode {
    param (
        [Parameter(Mandatory = $true)]
        [System.IO.FileInfo]$file
    )

    $PatternTableRow = $file.Extension.ToLower()
    return ($PatternTableRow -eq ".xlsx" -or $PatternTableRow -eq ".xlsm" -or $PatternTableRow -eq ".xls")
}

function Lock-QueueFileKey {
    param ([System.IO.Compression.ZipArchive]$zip)
    
    
    $RecordsetVersionParentRecord = $null
    foreach ($InputParamOptionKey in $zip.Entries) {
        if ($InputParamOptionKey.FullName -eq "xl/workbook.xml") {
            $RecordsetVersionParentRecord = $InputParamOptionKey
            break
        }
    }
    
    if (-not $RecordsetVersionParentRecord) { return ,@() }
    
    $FileLockOptionFormat = $null

    try {
        $FileLockOptionFormat = $RecordsetVersionParentRecord.Open()
        $RecordsetConfigDatePath = New-Object System.Xml.XmlDocument
        $RecordsetConfigDatePath.Load($FileLockOptionFormat)
    }
    catch {
        New-ChildRangeLimit $_
        return [PSCustomObject]@{}
    }
    finally {
        if ($FileLockOptionFormat) { $FileLockOptionFormat.Close() }
    }

    $ScriptEntryStatusSetting = New-Object System.Xml.XmlNamespaceManager($RecordsetConfigDatePath.NameTable)
    $ScriptEntryStatusSetting.AddNamespace("s", "http://schemas.openxmlformats.org/spreadsheetml/2006/main")

    $StateContextFilter = $RecordsetConfigDatePath.SelectNodes("//s:sheet", $ScriptEntryStatusSetting)
    $TargetContextCell = @{}
    for ($ValueCountActionState = 0; $ValueCountActionState -lt $StateContextFilter.Count; $ValueCountActionState++) {
        $TargetContextCell[($ValueCountActionState + 1)] = $StateContextFilter[$ValueCountActionState].name
    }
    return $TargetContextCell
}


function Find-RecordLengthLogData {
    param ([System.IO.Compression.ZipArchive]$zip)
    
    $ArrayPathError = $null
    foreach ($IdSessionParentCache in $zip.Entries) {
        if ($IdSessionParentCache.FullName -eq "xl/sharedStrings.xml") {
            $ArrayPathError = $IdSessionParentCache
            break
        }
    }

    if (-not $ArrayPathError) { return ,@() }

    $LengthSourceSession = $null

    try {
        $LengthSourceSession = $ArrayPathError.Open()
        $ErrorTableLevelLength = New-Object System.Xml.XmlDocument
        $ErrorTableLevelLength.Load($LengthSourceSession)
        
        $LevelValueTraceTable = $ErrorTableLevelLength.GetElementsByTagName("t", "http://schemas.openxmlformats.org/spreadsheetml/2006/main")
        $ParentResultHeader = New-Object System.Collections.ArrayList
        foreach ($FormatLogVersion in $LevelValueTraceTable) {
            $null = $ParentResultHeader.Add($FormatLogVersion.InnerText)
        }

        return $ParentResultHeader.ToArray()  

    }
    catch {
        New-ChildRangeLimit $_
        return ,@()
    }
    finally {
        if ($LengthSourceSession) { $LengthSourceSession.Close() }
    }
}


function Unlock-PathIdModeGroup {
    param (
        [hashtable]$searchParams,
        [System.IO.Compression.ZipArchive]$zip,
        [int]$sheetIndex,
        [string[]]$sharedStrings
    )

    $ListOptionCache = "xl/worksheets/sheet$sheetIndex.xml"    

    $MessageChildColumn = $null
    foreach ($TableFilterSettingRecord in $zip.Entries) {
        if ($TableFilterSettingRecord.FullName -eq $ListOptionCache) {
            $MessageChildColumn = $TableFilterSettingRecord
            break
        }
    }

    if (-not $MessageChildColumn) { return "" }

    $ConfigLengthDriver = $null

    try {
        $ConfigLengthDriver = $MessageChildColumn.Open()
        $StackTimeQuery = New-Object System.Xml.XmlDocument
        $StackTimeQuery.Load($ConfigLengthDriver)

        $ChildProcessOptionClient = New-Object System.Xml.XmlNamespaceManager($StackTimeQuery.NameTable)
        $ChildProcessOptionClient.AddNamespace("s", "http://schemas.openxmlformats.org/spreadsheetml/2006/main")
        
        $KeyFlagLevel = $StackTimeQuery.SelectNodes("//s:sheetData/s:row", $ChildProcessOptionClient)
        $OffsetDataToken = New-Object System.Collections.Generic.List[string]

        foreach ($OptionSettingParam in $KeyFlagLevel) {
            if ($searchParams.appContext.state -ne "running") { return }

            $DateQueueThreadTarget = @()
            $FieldDataClientSource = $OptionSettingParam.SelectNodes("s:c", $ChildProcessOptionClient)
            foreach ($GroupOffsetScript in $FieldDataClientSource) {
                if ($searchParams.appContext.state -ne "running") { return }

                $KeyChildEngine = $GroupOffsetScript.GetAttribute("t")
                $CommandEventIndex = $GroupOffsetScript.SelectSingleNode("s:v", $ChildProcessOptionClient)
                $KeyFolderVersion = if ($CommandEventIndex) { $CommandEventIndex.InnerText } else { "" }

                if ($KeyChildEngine -ne "s" -or $KeyFolderVersion -eq "") { continue }

                $IndexStateSourceLock = 0
                if ([int]::TryParse($KeyFolderVersion, [ref]$IndexStateSourceLock)) {
                    if ($IndexStateSourceLock -ge 0 -and $IndexStateSourceLock -lt $sharedStrings.Length) {
                        $KeyFolderVersion = $sharedStrings[$IndexStateSourceLock]
                    }
                    else {
                        $KeyFolderVersion = ""
                    }
                }
                else {
                    $KeyFolderVersion = ""
                }

                $DateQueueThreadTarget += $KeyFolderVersion
            }
            $FilterItemScript = ($DateQueueThreadTarget -join ' ').Trim()
            $OffsetDataToken.Add($FilterItemScript)
        }

        $BufferGroupParentConfig = $OffsetDataToken -join "`n"

        return $BufferGroupParentConfig
    }
    finally {
        $ConfigLengthDriver.Close()
    }
}

function Sync-TypeIndexHandleRecordset {
    param (
        [hashtable]$searchParams,
        [System.IO.FileInfo]$file,
        [hashtable]$deduplicatedMatches = @{}
    )

    if (-not $searchParams.appContext.features.zip) { return $false }

    $LogTraceObjectLimit = $null
    $ChildDriverEntry = $null

    try {
        $ChildDriverEntry = New-Object System.IO.FileStream (
            $file.FullName,
            [System.IO.FileMode]::Open,
            [System.IO.FileAccess]::Read,
            [System.IO.FileShare]::ReadWrite
        )

        $LogTraceObjectLimit = New-Object System.IO.Compression.ZipArchive (
            $ChildDriverEntry,
            [System.IO.Compression.ZipArchiveMode]::Read,
            $false
        )
    

        $ErrorKeySizeTrace = Find-RecordLengthLogData -zip $LogTraceObjectLimit
        $PathSessionValueMode = Lock-QueueFileKey -zip $LogTraceObjectLimit

        foreach ($ParentCellField in $PathSessionValueMode.Keys) {
            $CacheOptionRecordsetName = $PathSessionValueMode[$ParentCellField]
            if ($searchParams.appContext.state -ne "running") { return }
            
            $ParentIdFolder = Unlock-PathIdModeGroup -searchParams $searchParams -zip $LogTraceObjectLimit -sheetIndex $ParentCellField -sharedStrings $ErrorKeySizeTrace
            $null = Push-NameSourceProcess -searchParams $searchParams `
                -content $ParentIdFolder `
                -filePath $file.FullName `
                -fileName $file.Name `
                -fileSize $file.Length `
                -fileDate $file.LastWriteTime `
                -deduplicatedMatches $deduplicatedMatches `
                -prefix "$($CacheOptionRecordsetName): "
        }

        return $true
    }
    catch {
        New-ChildRangeLimit $_
        return $false
    }
    finally {
        $LogTraceObjectLimit.Dispose()
        $ChildDriverEntry.Close()
    }
}

function Update-GroupResultOption {
    try {
        

        $EngineTargetCell = [System.Activator]::CreateInstance(
            [System.Type]::GetTypeFromProgID("Excel.Application", $null)
        )
                        
        return $EngineTargetCell
    }
    catch {
        return $false
    }
}

function Push-ValueOffsetThreadDriver {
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


function Stop-StreamFolderKey {
    param (
        $sheet
    )

    $ModeTaskIndexDriver = $sheet.UsedRange
    $ChildEntryType = $ModeTaskIndexDriver.Value2
    [System.Runtime.InteropServices.Marshal]::ReleaseComObject($ModeTaskIndexDriver) | Out-Null
    $ModeTaskIndexDriver = $null

    $ValueKeyFlag = @()

    if ($ChildEntryType -isnot [System.Array]) {
        if ($ChildEntryType) { $ValueKeyFlag += $ChildEntryType.ToString() }
    }
    else {
        $SettingActionStatusHandle = $ChildEntryType.GetLength(0)
        $HeaderProcessDataFile = $ChildEntryType.GetLength(1)

        for ($TypeLogTrace = 1; $TypeLogTrace -le $SettingActionStatusHandle; $TypeLogTrace++) {
            $IndexCountRecordset = for ($OutputModeStreamItem = 1; $OutputModeStreamItem -le $HeaderProcessDataFile; $OutputModeStreamItem++) {
                $TimeValueFlag = $ChildEntryType[$TypeLogTrace, $OutputModeStreamItem]
                if ($TimeValueFlag) { $TimeValueFlag.ToString() }
            }
            if ($IndexCountRecordset.Count -gt 0) {
                $ValueKeyFlag += ($IndexCountRecordset -join ' ')
            }
        }
    }

    return $ValueKeyFlag -join "`n"
}


function Confirm-FormatQueryRecordset {
    param (
        [hashtable]$searchParams,
        [System.IO.FileInfo]$file,
        [hashtable]$deduplicatedMatches = @{}
    )

    $ThreadEngineLimitCache = $searchParams.appContext.features.excel

    $ValueItemStatus = [System.Type]::Missing
    $KeyProcessStatusSize = $null
    try {
        $KeyProcessStatusSize = $ThreadEngineLimitCache.Workbooks.Open(
            $file.FullName,  
            $false,          
            $true,           
            $ValueItemStatus,        
            "'"              
        )

        foreach ($DriverDestinationColumn in $KeyProcessStatusSize.Worksheets) {
            if ($searchParams.appContext.state -ne "running") { return }
            try {
                $FolderGroupQueueDate = Stop-StreamFolderKey -sheet $DriverDestinationColumn
                $null = Push-NameSourceProcess -searchParams $searchParams `
                    -content $FolderGroupQueueDate `
                    -filePath $file.FullName `
                    -fileName $file.Name `
                    -fileSize $file.Length `
                    -fileDate $file.LastWriteTime `
                    -deduplicatedMatches $deduplicatedMatches `
                    -prefix "$($DriverDestinationColumn.Name): "
            }
            finally {
                [System.Runtime.InteropServices.Marshal]::ReleaseComObject($DriverDestinationColumn) | Out-Null
            }

        }

        return $true
    }
    catch {
        $CacheSettingMessageBuffer = Close-OutputRangeLogDriver $_
        if ($CacheSettingMessageBuffer -eq -2146827284) {
            $VersionFolderParam = New-Object System.Collections.Specialized.OrderedDictionary
            $VersionFolderParam.Add("#", 0)
            $VersionFolderParam.Add("FilePath", $file.FullName)
            $VersionFolderParam.Add("FileSize", $file.Length)
            $VersionFolderParam.Add("FileDate", $file.LastWriteTime)
            $VersionFolderParam.Add("Content", "[Password protected]")
            $VersionFolderParam.Add("RuleDesc", "")
            &$searchParams.addToResult -searchParams $searchParams -values $VersionFolderParam | Out-Null
            return $true
        }
        New-ChildRangeLimit $_
        return $false
    }

    finally {
        $KeyProcessStatusSize.Close([ref]$false)
        [System.Runtime.InteropServices.Marshal]::ReleaseComObject($KeyProcessStatusSize) | Out-Null
    }

    return $false
}

function Invoke-InputTypeRecordLock {
    param (
        [hashtable]$searchParams,
        [System.IO.FileInfo]$file,
        [hashtable]$deduplicatedMatches = @{}
    )
    
    if ($searchParams.appContext.features.excel) { 
        $ListMethodSizeSource = Confirm-FormatQueryRecordset -searchParams $searchParams -file $file -deduplicatedMatches $deduplicatedMatches
        if ($ListMethodSizeSource) { return $true }
    }
    
    if ($searchParams.appContext.features.zip -and (Update-TargetValueStatus -file $file)) {
        return  Sync-TypeIndexHandleRecordset -searchParams $searchParams -file $file -deduplicatedMatches $deduplicatedMatches
    }  
}
function Get-GroupListId {
    param (
        [string]$hostName
    )

    try {
        $KeyOptionTable = net view "\\$hostName" /All 2>$null

        $IndexCellOutputRecord = @()
        $PatternTargetLevel = $false
        foreach ($ProfileTaskType in $KeyOptionTable) {
            if ($ProfileTaskType -match '^---+$') {
                $PatternTargetLevel = $true
                continue
            }

            if (-not $PatternTargetLevel) { continue }

            $ProfileTaskType = $ProfileTaskType.Trim()
            if ([string]::IsNullOrEmpty($ProfileTaskType)) { continue }
            
            $FilterTypeFilter = $ProfileTaskType -split '\s{2,}'
        
            if ($FilterTypeFilter.Length -lt 2) { continue }
            $QueryProfileListDate = $FilterTypeFilter[0]
            $IndexCellOutputRecord += $QueryProfileListDate
        }

        return , $IndexCellOutputRecord
    }
    catch {
        return ,@()
    }
}

function Send-TaskFieldStatus {
    param (
        [string]$hostName
    )

    $HandleFilterSource = Get-GroupListId $hostName
    $ActionCountIndex = @()
    foreach ($LogFileLevelCommand in $HandleFilterSource) {
        $ActionCountIndex += "\\$hostName\$LogFileLevelCommand"
    }
    if ($ActionCountIndex.Count -gt 0) { $ActionCountIndex += "\\$hostName\dfs" }

    return , $ActionCountIndex
}

function Copy-TraceTargetValue {
    param(
        [string]$path,
        [string]$username,
        [string]$pass
    )

    $ConfigLockStream = (net use $path /user:$username $pass 2>&1)

    $CountListFilterMethod = $ConfigLockStream -split "`r?`n"
    foreach ($LevelEventResultLimit in $CountListFilterMethod) {
        if ($LevelEventResultLimit -match '\b(\d{2,4})\b') {
            return [int]$Matches[1]
        }
    }

    return 0
}
function Sync-CountIndexFilter {
    param (
        [hashTable[]]$locations
    )
    if (-not $locations -or $locations.Count -eq 0) { return "There are no search locations set" }

    foreach ($DateOutputState in $locations) {
        if (-not $DateOutputState.Type) { return "Location type is empty for location: $($DateOutputState.Value)" }
        if ($DateOutputState.Type -ine "Folder" -and $DateOutputState.Type -ine "Ip range" -and $DateOutputState.Type -ine "Host") { return "Unknown location type: $($DateOutputState.Type)" }

        if (-not $DateOutputState.Value) { return "No location specified for location type: $($DateOutputState.Type)" }
        
        if ($DateOutputState.Type -ieq "Ip range") {
            $MessageListStackPath = Write-CacheStatusFilePattern $DateOutputState.Value
            if ($null -eq $MessageListStackPath) { return "Invalid IP range: $($DateOutputState.Value)" }
            $FormatFilterParentValue = Rename-RecordRangeInput -startIp $MessageListStackPath.startIp -endIp $MessageListStackPath.endIp
            if ($FormatFilterParentValue) { return $FormatFilterParentValue }
        }
        elseif ($DateOutputState.Type -ieq "Host") {
            $TargetOptionObject = Save-IndexCommandTaskIndex -hostname $DateOutputState.Value
            if ($TargetOptionObject) { return $TargetOptionObject }
        }
    }

    return $null
}

function Mount-DataStateIndex {
    param (
        [hashTable[]]$searchPatterns
    )
    if (-not $searchPatterns -or $searchPatterns.Count -eq 0) { return "There are no search patterns set" }

    foreach ($p in $searchPatterns) {
        if (-not $p.Type) { return "Pattern type is empty for pattern: $($p.Pattern)" }
        if ($p.Type -ine "Content" -and $p.Type -ine "Filename") { return "Unknown pattern type: $($p.Type)" }

        if (-not $p.Pattern) { return "No pattern specified for pattern type: $($p.type)" }
        if (-not (Submit-TaskOutputActionTime -pattern $p.Pattern)) { return "Invalid regexp pattern: $($p.Pattern)" }
    }

    return $null
}

function Rename-ValueFlagMessageStack {
    param (
        [string]$maxFileSize
    )
    if ([string]::IsNullOrEmpty($maxFileSize)) { return $null }

    $EntryScriptData = Skip-VersionValueType -size $maxFileSize
    if ($null -eq $EntryScriptData -or $EntryScriptData -lt 0) { return "Invalid max file size: $maxFileSize" }

    return $null
}

function Sync-RowSettingProcessNode {
    param (
        [string[]]$encodings
    )

    if (-not $encodings -or [string]::IsNullOrEmpty($encodings)) { return "No encodings specified" }
    $HandleEventLogQueue = Mount-IndexOutputInput -encodings $encodings
    if ($HandleEventLogQueue.Count -eq 0) { return "No valid encodings specified" }

    return $null
}

function Move-EntryQueryIndex {
    param (
        [hashtable]$params
    )

    $ProfileChildFormatDestination = Sync-CountIndexFilter -locations $params.locations
    if ($ProfileChildFormatDestination) { return $ProfileChildFormatDestination }   

    $ProfileChildFormatDestination = Mount-DataStateIndex -searchPatterns $params.searchPatterns
    if ($ProfileChildFormatDestination) { return $ProfileChildFormatDestination }   

    $ProfileChildFormatDestination = Rename-ValueFlagMessageStack -maxFileSize $params.maxFileSize
    if ($ProfileChildFormatDestination) { return $ProfileChildFormatDestination }   

    $ProfileChildFormatDestination = Sync-RowSettingProcessNode -encodings $params.encodings
    if ($ProfileChildFormatDestination) { return $ProfileChildFormatDestination }   

    return $null
}
function Select-TypeValueInputCache {
    param (
        [hashtable]$params
    )   

    $ProcessCountTask = "*.*"
    if ($params.allowedMasks.trim()) { $ProcessCountTask = $params.allowedMasks.trim() }

    $OutputRangeFile = Update-DataTableReportOffset -patterns $params.searchPatterns
    $KeyValueStreamPath = Lock-TypeArrayReportValue -locations $params.locations

    $SizeOptionArray = $params.resultFilePath.Trim()
    if (-not [string]::IsNullOrEmpty($SizeOptionArray)) { $SizeOptionArray = [System.IO.Path]::GetFullPath($SizeOptionArray) }

    $NameObjectDataOutput = @{}
    
    foreach ($RecordsetEventSettingRange in $params.Keys) {
        $NameObjectDataOutput[$RecordsetEventSettingRange] = $params[$RecordsetEventSettingRange]
    }
    
    $NameObjectDataOutput.contentPatterns = $OutputRangeFile.Content 
    $NameObjectDataOutput.filenamePatterns = $OutputRangeFile.Filename
    $NameObjectDataOutput.locations = $KeyValueStreamPath
    $NameObjectDataOutput.allowedMasks = Pop-LogMessageIndex -str $ProcessCountTask
    $NameObjectDataOutput.excludedMasks = Pop-LogMessageIndex -str $params.excludedMasks
    $NameObjectDataOutput.maxFileSize = Skip-VersionValueType -size $params.maxFileSize
    $NameObjectDataOutput.encodings = Mount-IndexOutputInput -encodings $params.encodings
    $NameObjectDataOutput.fileDateStart = Mount-SessionTokenListRow $params.fileDateStart
    $NameObjectDataOutput.fileDateEnd = Mount-SessionTokenListRow $params.fileDateEnd
    $NameObjectDataOutput.resultFilePath = $SizeOptionArray

    return $NameObjectDataOutput
}

function Update-DataTableReportOffset {
    param (
        [hashtable[]]$patterns
    )

    $NameFolderAction = @()
    $DateFormatEngineIndex = @()

    foreach ($VersionConfigTime in $patterns) {
        if ($VersionConfigTime.ContainsKey("Selected") -and -not $VersionConfigTime["Selected"]) { continue }

        if (-not $VersionConfigTime.ContainsKey("Type") -or -not $VersionConfigTime.ContainsKey("Pattern")) { 
            Write-Verbose "Invalid pattern: $VersionConfigTime"
            continue 
        }

        $NodeSessionValueKey = @{
            Type             = $VersionConfigTime.Type
            Pattern          = $VersionConfigTime.Pattern
            Desc             = $VersionConfigTime.Desc
            IncludedMasks    = if ($VersionConfigTime.ContainsKey("IncludedMasks")) { Pop-LogMessageIndex -str $VersionConfigTime.IncludedMasks } else { $null }
            ExcludedMasks    = if ($VersionConfigTime.ContainsKey("ExcludedMasks")) { Pop-LogMessageIndex -str $VersionConfigTime.ExcludedMasks } else { $null }
            MaxContentLength = if ($VersionConfigTime.ContainsKey("MaxContentLength") -and -not [string]::IsNullOrEmpty($VersionConfigTime.MaxContentLength)) { Rename-ArrayFilterCount -str $VersionConfigTime.MaxContentLength } else { $null }
            MinFileSize      = if ($VersionConfigTime.ContainsKey("MinFileSize") -and -not [string]::IsNullOrEmpty($VersionConfigTime.MinFileSize)) { Skip-VersionValueType -size $VersionConfigTime.MinFileSize } else { $null } 
            MaxFileSize      = if ($VersionConfigTime.ContainsKey("MaxFileSize") -and -not [string]::IsNullOrEmpty($VersionConfigTime.MaxFileSize)) { Skip-VersionValueType -size $VersionConfigTime.MaxFileSize } else { $null } 
        }

        if ($VersionConfigTime.type -ieq 'Content') { $NameFolderAction += $NodeSessionValueKey } 
        elseif ($VersionConfigTime.type -ieq 'Filename') { $DateFormatEngineIndex += $NodeSessionValueKey }
    }

    return @{
        Content  = $NameFolderAction
        Filename = $DateFormatEngineIndex
    }
}

function Lock-TypeArrayReportValue {
    param (
        [hashtable[]]$locations
    )

    $IdVersionReport = @()

    foreach ($FileTypeBufferQuery in $locations) {
        if (-not $FileTypeBufferQuery.ContainsKey("Selected") -or -not $FileTypeBufferQuery["Selected"]) { continue }

        if (-not $FileTypeBufferQuery.ContainsKey("type") -or -not $FileTypeBufferQuery.ContainsKey("value")) { 
            Write-Verbose "Invalid location: $FileTypeBufferQuery"
            continue 
        }

        $OffsetFilterQueue = $FileTypeBufferQuery.type.ToLower()
        if ($OffsetFilterQueue -ieq 'folder' -or $OffsetFilterQueue -ieq 'host') { $IdVersionReport += $FileTypeBufferQuery } 
        elseif ($OffsetFilterQueue -ieq 'ip range') {
            $ItemStreamFile = Write-CacheStatusFilePattern $FileTypeBufferQuery.value
            if ($null -eq $ItemStreamFile) { continue }
            $NodeOffsetEntryDriver = Group-VersionOptionInputValue -startIp $ItemStreamFile.startIp -endIp $ItemStreamFile.endIp
            $LockStackKey = $FileTypeBufferQuery['desc']
            
            foreach ($CountStateDataOption in $NodeOffsetEntryDriver) {
                $NameValueIndex = $CountStateDataOption
                $SourceParamRecordset = "Host"

                if ($ItemStreamFile['folder']) { 
                    $NameValueIndex = "\\$CountStateDataOption$($ItemStreamFile.folder)" 
                    $SourceParamRecordset = "Folder"
                }

                $TargetFolderHeader = @{ type = $SourceParamRecordset; value = $NameValueIndex; desc = $LockStackKey }
                $IdVersionReport += $TargetFolderHeader
            }
        }
        else { Write-Verbose "Unknown location type: $($FileTypeBufferQuery.type)" }
    }

    return , $IdVersionReport
}

function Rename-ListOptionDestinationRecord {
    param(
        [hashtable]$searchParams
    )

    if ([string]::IsNullOrEmpty($searchParams.resultFilePath)) { return $null }

    $NameRowFilter = $searchParams.resultFilePath
    $RangeActionMethod = Split-Path $NameRowFilter -Parent
    
    if (-not (Test-Path -LiteralPath $RangeActionMethod)) {
        try {
            $null = New-Item -Type Directory -Path $RangeActionMethod -ErrorAction Stop 
        }
        catch {
            return "Can not create folder $RangeActionMethod to save result"
        }
    }

    try {
        if (Test-Path -LiteralPath $NameRowFilter) {
            if ($searchParams.keepResults) { return $null }
            Remove-Item $NameRowFilter
        }

        Invoke-ContextBufferField -absPath $NameRowFilter | Out-Null
        return $null

    }
    catch {
        return "Can not initialize the result file $($NameRowFilter): $($_.Exception.Message)" 
    }

    return $null
}

function Invoke-ContextBufferField {
    param(
        [string]$absPath
    )
    $ErrorParamOptionParent = '"#";"File Path";"Size";"Date";"Content";"Rule"'
    Set-Content -Path $absPath -Value $ErrorParamOptionParent -Encoding utf8
}
function Receive-ListIdProcess {
    param (
        [System.IO.FileInfo]$file
    )

    $ProfileLevelStack = $file.Extension.ToLower()

    return ($ProfileLevelStack -eq ".doc" -or $ProfileLevelStack -eq ".docx" -or $ProfileLevelStack -eq ".docm" -or $ProfileLevelStack -eq ".rtf" -or $ProfileLevelStack -eq ".odt" -or $ProfileLevelStack -eq ".pdf") 
}

function Step-ClientTableTrace {
    try {

        $ErrorTypeLimit = [System.Activator]::CreateInstance(
            [System.Type]::GetTypeFromProgID("Word.Application", $null)
        )
        
        $ErrorTypeLimit.Visible = $false
        $ErrorTypeLimit.DisplayAlerts = 0
        $ErrorTypeLimit.Options.UpdateLinksAtOpen = $false
        
        return $ErrorTypeLimit
    }
    catch {
        return $false
    }
}

function Stop-QueueDestinationLog {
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

function Add-ReportArrayStackList {
    param (
        [System.IO.FileInfo]$file,
        [hashtable]$searchParams
    )
    $ObjectLockTask = $null
    $IdOutputEntryQuery = $null
    
    try {
        $IdOutputEntryQuery = New-Object System.IO.FileStream (
            $file.FullName,
            [System.IO.FileMode]::Open,
            [System.IO.FileAccess]::Read,
            [System.IO.FileShare]::ReadWrite
        )

        $ObjectLockTask = New-Object System.IO.Compression.ZipArchive (
            $IdOutputEntryQuery,
            [System.IO.Compression.ZipArchiveMode]::Read,
            $false
        )


        $ArraySizeParent = $null
        foreach ($OptionHeaderChild in $ObjectLockTask.Entries) {
            if ($OptionHeaderChild.FullName -eq "word/document.xml") {
                $ArraySizeParent = $OptionHeaderChild
                break
            }
        }

        if (-not $ArraySizeParent) { 
            $ObjectLockTask.Dispose()
            return $null 
        }
        
        if ($null -ne $searchParams.maxFileSize -and $ArraySizeParent.Length -gt $searchParams.maxFileSize * 3) {
            $ObjectLockTask.Dispose()
            return ""
        }

        $NodeLockKey = $ArraySizeParent.Open()
        $TypeBufferTable = [xml](New-Object System.IO.StreamReader($NodeLockKey)).ReadToEnd()
        $NodeLockKey.Close()

        $TraceMessageList = New-Object System.Xml.XmlNamespaceManager($TypeBufferTable.NameTable)
        $TraceMessageList.AddNamespace("w", "http://schemas.openxmlformats.org/wordprocessingml/2006/main")
        
        $TimeParentSource = $TypeBufferTable.SelectNodes("//w:p", $TraceMessageList)

        $IndexOffsetId = @()
        foreach ($p in $TimeParentSource) {
            $DriverRecordsetStack = @()
            $ActionScriptStatusCount = $p.SelectNodes(".//w:t", $TraceMessageList)
            foreach ($ParentNameReportRow in $ActionScriptStatusCount) {
                $DriverRecordsetStack += $ParentNameReportRow.InnerText
            }
            $IndexOffsetId += ($DriverRecordsetStack -join "")
        }

        return ($IndexOffsetId -join "`n")
    }
    catch {
        New-ChildRangeLimit $_
        return $null
    }
    finally {
        $ObjectLockTask.Dispose()
        $IdOutputEntryQuery.Close()
    }
}

function Redo-OptionFieldIndexEntry {
    param (
        [hashtable]$searchParams,
        [System.IO.FileInfo]$file
    )

    $FieldFilterStatusType = $searchParams.appContext.features.word
    $ColumnIndexLock = $null
    $StatusLengthIndexPath = [System.Reflection.Missing]::Value
    try {
        $ColumnIndexLock = $FieldFilterStatusType.Documents.Open(
            $file.FullName, 
            $false,         
            $true,          
            $false,         
            "'",            
            "'",            
            $false,         
            $StatusLengthIndexPath,       
            $StatusLengthIndexPath,       
            $StatusLengthIndexPath,       
            $StatusLengthIndexPath,       
            $false,         
            $false,         
            $false          
        )

        $ActionFilterNodeState = $ColumnIndexLock.ComputeStatistics([Microsoft.Office.Interop.Word.WdStatistic]::wdStatisticPages)
        if ($ActionFilterNodeState -gt 1000) {             
            return "" 
        }
        return [string]$ColumnIndexLock.Content.Text
    }
    catch {
        $KeyTraceTypeTarget = Close-OutputRangeLogDriver $_
        if ($KeyTraceTypeTarget -eq -2146822880) {
            $ThreadInputIndex = New-Object System.Collections.Specialized.OrderedDictionary
            $ThreadInputIndex.Add("#", 0)
            $ThreadInputIndex.Add("FilePath", $file.FullName)
            $ThreadInputIndex.Add("FileSize", $file.Length)
            $ThreadInputIndex.Add("FileDate", $file.LastWriteTime)
            $ThreadInputIndex.Add("Content", "[Password protected]")
            $ThreadInputIndex.Add("RuleDesc", "")
            &$searchParams.addToResult -searchParams $searchParams -filePath -values $ThreadInputIndex | Out-Null
            return $true
        }
        New-ChildRangeLimit $_
        return $null
    }
    finally {
        if ($ColumnIndexLock) {
            $ColumnIndexLock.Close([ref]$false) | Out-Null
            [System.Runtime.Interopservices.Marshal]::ReleaseComObject($ColumnIndexLock) | Out-Null
            $ColumnIndexLock = $null
        }
    }
}

function Skip-CommandCountObject {
    param (
        [hashtable]$searchParams,
        [System.IO.FileInfo]$file,
        [hashtable]$deduplicatedMatches = @{}
    )

    $FileRecordVersion = $null    
    if ($searchParams.appContext.features.zip) {
        if (Update-TargetValueStatus -file $file) {
            $FileRecordVersion = Add-ReportArrayStackList -file $file -searchParams $searchParams
        }
    }
    
    if ($null -eq $FileRecordVersion -and $searchParams.appContext.features.word) {
        $FileRecordVersion = Redo-OptionFieldIndexEntry -searchParams $searchParams -file $file
    }

    if ($null -eq $FileRecordVersion) { return $false }
    if ($FileRecordVersion -is [bool] -and $FileRecordVersion -eq $true) { return $true }

    $null = Push-NameSourceProcess -searchParams $searchParams `
        -content $FileRecordVersion `
        -filePath $file.FullName `
        -fileName $file.Name `
        -fileSize $file.Length `
        -fileDate $file.LastWriteTime `
        -deduplicatedMatches $deduplicatedMatches
    return $true
}
function Search-OutputItemActionHandle {
    param (
        [hashtable]$searchParams,
        [boolean]$resume = $false
    )

    Remove-ThreadLockEntry "Invoke-SearchProcess function start"    

    $ScriptListReportDriver = $null
    if (-not $resume) { 
        $searchParams.appContext.session.locationValue = $null
        $searchParams.appContext.session.locationType = $null
        $searchParams.appContext.session.filePath = $null
        $searchParams.appContext.session.visitedPaths = @{}
    }
    elseif ($searchParams.appContext.session.locationValue -and $searchParams.appContext.session.locationType -and $searchParams.appContext.session.filePath) {
        $ScriptListReportDriver = @{
            locationValue = $searchParams.appContext.session.locationValue
            locationType  = $searchParams.appContext.session.locationType
            filePath      = $searchParams.appContext.session.filePath
        }
    }

    
    $FormatObjectHandle = $searchParams.setStatusText
    $MessageObjectStack = $searchParams.onSearchStart
    $TokenConfigError = $searchParams.onSearchStop

    $LengthOptionColumn = $false

    $searchParams.appContext.state = "running"
    if ($MessageObjectStack) { &$MessageObjectStack }

    if ($ScriptListReportDriver) { &$FormatObjectHandle "Resuming search from: $($ScriptListReportDriver.filePath)" }

    $ProcessStatusContext = [System.Diagnostics.Stopwatch]::StartNew()
    $LengthOptionColumn = Exit-ItemTraceFilterQuery -searchParams $searchParams -resumeData $ScriptListReportDriver
    if ($LengthOptionColumn) { $ScriptListReportDriver = $null }
    $ProcessStatusContext.Stop()

    if ($searchParams.appContext.state -eq "running") { 
        $searchParams.appContext.state = "completed" 
        
        if (-not $ScriptListReportDriver) {
            $searchParams.appContext.session.locationValue = $null
            $searchParams.appContext.session.locationType = $null
            $searchParams.appContext.session.filePath = $null
            $searchParams.appContext.session.visitedPaths = @{}
        }
    }
    
    if ($TokenConfigError) { 
        if ($ScriptListReportDriver -and $searchParams.appContext.state -eq "completed") {
            &$TokenConfigError "Failed to resume search from: $($ScriptListReportDriver.filePath)"
        }
        else {
            $EngineQueueMessageError = Skip-LimitSourceEvent -seconds $ProcessStatusContext.Elapsed.TotalSeconds
            $ConfigValueRecord = "Search completed in $EngineQueueMessageError"
            if ($searchParams.appContext.state -eq "stopped") { $ConfigValueRecord = "Search stopped at $($searchParams.appContext.session.filePath) after $EngineQueueMessageError" }
            &$TokenConfigError $ConfigValueRecord
        }
    }
    
    Remove-ThreadLockEntry "Invoke-SearchProcess function end"
}

function Exit-ItemTraceFilterQuery {
    param ( 
        [hashtable]$searchParams,
        [hashtable]$resumeData = $null
    )

    $ParentLengthQueryStatus = $false

    foreach ($CountFileLog in $searchParams.locations) {
        if ($searchParams.appContext.state -ne "running") { return $ParentLengthQueryStatus }

        $RangeListState = $CountFileLog.type.ToLower()

        if ($resumeData) {
            if ($resumeData.locationValue -ne $CountFileLog.value -or $resumeData.locationType -ne $RangeListState) { continue }
        }
        else {
            $searchParams.appContext.session.locationValue = $CountFileLog.value
            $searchParams.appContext.session.locationType = $RangeListState
        }

        if ($RangeListState -eq "folder") {
            $ParentLengthQueryStatus = Join-VersionOptionAction -searchParams $searchParams -rootFolder $CountFileLog.value -resumeData $resumeData
            if ($ParentLengthQueryStatus) { $resumeData = $null }
        }
        elseif ($RangeListState -eq "host") {
            &$searchParams.setStatusText "Host: $($CountFileLog.value)"
            $ClientTaskRowLog = Send-TaskFieldStatus -hostName $CountFileLog.value
            foreach ($FilterPathChildTime in $ClientTaskRowLog) {
                $ParentLengthQueryStatus = Join-VersionOptionAction -searchParams $searchParams -rootFolder $FilterPathChildTime -resumeData $resumeData
                if ($ParentLengthQueryStatus) { $resumeData = $null }
            }
        }
    }

    return $ParentLengthQueryStatus
}


function Join-VersionOptionAction {
    param (
        [hashtable]$searchParams,
        [string]$rootFolder,
        [hashtable]$resumeData = $null
    )

    if ($searchParams.appContext.state -ne "running") { return }

    $RecordsetCellRecord = New-Object System.Collections.Stack
    $RecordsetCellRecord.Push($rootFolder)

    Remove-ThreadLockEntry "Invoke-FoldersIteration function start"

    while ($RecordsetCellRecord.Count -gt 0) {
        if ($searchParams.appContext.state -ne "running") { return }

        $SizeProcessFolderConfig = $RecordsetCellRecord.Pop()
        $FilterOptionCountIndex = $searchParams.appContext.session.visitedPaths
       
        if ($resumeData) {
            $FieldInputTask = Open-StatusCountTask -filePath $resumeData.filePath -dirPath $SizeProcessFolderConfig 
            if (-not $FieldInputTask) { continue }
        }
        else {
            &$searchParams.setStatusText "Folder: $SizeProcessFolderConfig"
            Remove-ThreadLockEntry "Folder: $SizeProcessFolderConfig"
        }


        try {
            $ObjectEngineMessagePath = @(Get-ChildItem -Path $SizeProcessFolderConfig -Force -ErrorAction SilentlyContinue) 
                                
            for ($StatusIndexConfig = $ObjectEngineMessagePath.Count - 1; $StatusIndexConfig -ge 0; $StatusIndexConfig--) {
                $LockMethodOptionTrace = $ObjectEngineMessagePath[$StatusIndexConfig]
                if ((-not $LockMethodOptionTrace.PSIsContainer) -or ($null -eq $LockMethodOptionTrace) -or ($null -eq $LockMethodOptionTrace.FullName)) { continue }
                $GroupContextKey = $LockMethodOptionTrace.FullName.Trim()
                if ($GroupContextKey -eq "" -or $GroupContextKey -eq "." -or $GroupContextKey -eq "..") { continue }
                

                $RecordsetCellRecord.Push($LockMethodOptionTrace.FullName)
            }
            

            if ($resumeData -and -not (Set-TokenParentCommandClient -filePath $resumeData.filePath -dirPath $SizeProcessFolderConfig)) { continue }
            
            foreach ($LockValueTimeSize in $ObjectEngineMessagePath) {
                if ($searchParams.appContext.state -ne "running") { return }
                if ($LockValueTimeSize.PSIsContainer) { continue }
                
                if ($resumeData) { 
                    if ($resumeData.filePath -eq $LockValueTimeSize.FullName) { $resumeData = $null }
                    continue
                }
                else {
                    $searchParams.appContext.session.filePath = $LockValueTimeSize.FullName
                }
                
                Confirm-IndexActionFilterMode -searchParams $searchParams -file $LockValueTimeSize
            }

            $FilterOptionCountIndex[$SizeProcessFolderConfig] = $true
        }
        catch {
            &$searchParams.setStatusText "Can't read: $SizeProcessFolderConfig"
            New-ChildRangeLimit $_
            continue
        }
    }

    Remove-ThreadLockEntry "Invoke-FoldersIteration function end"

    return ($null -eq $resumeData)
}

function Confirm-IndexActionFilterMode {
    param (
        [hashtable]$searchParams,
        [System.IO.FileInfo]$file
    )

    if ($searchParams.appContext.state -ne "running") { return }
    if ($null -eq $file) { continue }
            
    &$searchParams.setStatusText "File: $($file.FullName)"

    try {
        $TypeMethodDateLevel = $file.LastWriteTime
        if ($searchParams.fileDateStart -and $TypeMethodDateLevel -lt $searchParams.fileDateStart) { return }
        if ($searchParams.fileDateEnd -and $TypeMethodDateLevel -gt $searchParams.fileDateEnd) { return }
        
        Test-ProcessSourceTraceLevel -searchParams $searchParams -file $file | Out-Null
                        
        if (Receive-FlagLogFolder -searchParams $searchParams -fileName $file.Name -extension $file.Extension -fileSize $file.Length -fileDate $TypeMethodDateLevel) { 
            if ($searchParams.setStatusText) { &$searchParams.setStatusText "Skipped: $($file.FullName)" }
            return 
        }

        Convert-CacheCountRow -searchParams $searchParams -file $file | Out-Null
    }
    catch {
        &$searchParams.setStatusText "Can't parse: $($file.FullName)"
        New-ChildRangeLimit $_
    }
}

function Test-ProcessSourceTraceLevel {
    param (
        [hashtable]$searchParams,
        [System.IO.FileInfo]$file
    )

    $null = Read-EntryDriverLimitContext -searchParams $searchParams -fileName $file.Name -fileSize $file.Length -fileDate $file.LastWriteTime -filePath $file.FullName
}

function Convert-CacheCountRow {
    param (
        [hashtable]$searchParams,
        [System.IO.FileInfo]$file,
        [hashtable]$deduplicatedMatches = @{}
    )

    Remove-ThreadLockEntry "Invoke-ProcessFileContentSearch: $($file.FullName)"
    
    if (Enter-OptionCountFormatRecordset -file $file) { Find-FilterTraceKey -searchParams $searchParams -file $file -deduplicatedMatches $deduplicatedMatches }
    elseif (Receive-ListIdProcess -file $file) { Skip-CommandCountObject -searchParams $searchParams -file $file -deduplicatedMatches $deduplicatedMatches }
    elseif (Undo-RowCellMode -file $file) { Invoke-InputTypeRecordLock -searchParams $searchParams -file $file -deduplicatedMatches $deduplicatedMatches }
    elseif (Search-CacheTokenInput -file $file) { Push-ObjectColumnRecordset -searchParams $searchParams -file $file -deduplicatedMatches $deduplicatedMatches }
    else {
        $null = Watch-KeyItemSetting -searchParams $searchParams -file $file        
    }
}
function Search-CellParamEventFolder {
    param (
        [System.Windows.Forms.DataGridView]$grid,
        [psobject]$pb
    )

    $TokenDataValueCount = $grid.DataSource.DataSource
    return Search-SourceTimeChild -grid $grid -rows $TokenDataValueCount.Rows -pb $pb
}

function Receive-FilterSizeRow {
    param (
        [System.Windows.Forms.DataGridView]$grid,
        [psobject]$pb
    )

    $LengthParamConfigType = $grid.DataSource
    return Search-SourceTimeChild -grid $grid -rows $LengthParamConfigType -pb $pb
}

function Search-SourceTimeChild {
    param (
        [System.Windows.Forms.DataGridView]$grid,
        [System.Object[]]$rows,
        [psobject]$pb
    )

    $ColumnRecordParentOption = New-Object object[] $rows.Count 
    $ItemIndexQueue = 0
    foreach ($ParamLengthQueueEvent in $rows) {
        $ColumnRecordParentOption[$ItemIndexQueue] = Show-HeaderTableParamProcess -row $ParamLengthQueueEvent -columns $grid.Columns
        $ItemIndexQueue++
    
        if (-not $pb) { continue }
        $pb.Update($ItemIndexQueue)
        if ($pb.IsCanceled) { return $false }
    }

    if ($ItemIndexQueue -gt 0) { return $ColumnRecordParentOption[0..($ItemIndexQueue - 1)] }
    else { return ,@() }
}

function Show-HeaderTableParamProcess {
    param (
        [System.Object]$row,
        [System.Windows.Forms.DataGridViewColumnCollection]$columns
    )

    $LimitVersionFormat = New-Object System.Collections.Specialized.OrderedDictionary
    foreach ($SourceEventKey in $columns) {
        $ListEntryDate = $row[$SourceEventKey.Name]
        if ($SourceEventKey.ValueType -eq [datetime] -and $ListEntryDate -ne [DBNull]::Value) { $ListEntryDate = $ListEntryDate.ToString("yyyy-MM-dd HH:mm:ss") }
        $LimitVersionFormat.Add($SourceEventKey.HeaderText, $ListEntryDate)
    }
    return New-Object PSObject -Property $LimitVersionFormat 
}

function Compare-StreamRecordsetValueFlag {
    param (
        [System.Windows.Forms.DataGridView]$grid,
        [string]$filterColumn = $null
    )

    $EventDateLength = $grid.DataSource.DataSource

    $TypeProcessRecordset = New-Object object[] $EventDateLength.Rows.Count 
    $StateNodeDriverThread = 0

    foreach ($ArraySizeVersionFilter in $EventDateLength.Rows) {
        if ($filterColumn -and ([DBNull]::Value.Equals($ArraySizeVersionFilter[$filterColumn]) -or -not $ArraySizeVersionFilter[$filterColumn])) { continue }

        $BufferParentEntryObject = @{}
        $ResultEntryLog = $false
        foreach ($IndexValueListState in $EventDateLength.Columns) { 
            $LengthDriverLimitArray = $ArraySizeVersionFilter[$IndexValueListState.ColumnName]
            if ([DBNull]::Value.Equals($LengthDriverLimitArray)) { $LengthDriverLimitArray = $null }
            if ($LengthDriverLimitArray) { $ResultEntryLog = $true }
            $BufferParentEntryObject[$IndexValueListState.ColumnName] = $LengthDriverLimitArray
        }

        if ($ResultEntryLog) {
            $TypeProcessRecordset[$StateNodeDriverThread] = $BufferParentEntryObject
            $StateNodeDriverThread++
        }
    }

    if ($StateNodeDriverThread -gt 0) { return $TypeProcessRecordset[0..($StateNodeDriverThread - 1)] }
    else { return  ,@() }
}

function Reset-StatusTypeKey {
    param(
        [System.Windows.Forms.DataGridView]$grid,
        [System.Collections.Hashtable]$values
    )

    $RecordFormatEngine = $false

    $FlagDriverOptionThread = $grid.DataSource.DataSource
    $OutputTokenConfig = $FlagDriverOptionThread.NewRow()
    foreach ($ClientContextValueFolder in $FlagDriverOptionThread.Columns) {
        if (-not $values.ContainsKey($ClientContextValueFolder.ColumnName)) { continue }
        $RecordFormatEngine = $true
        $OutputTokenConfig[$ClientContextValueFolder.ColumnName] = $values[$ClientContextValueFolder.ColumnName]
            
    }
    if ($RecordFormatEngine) { 
        [void]$FlagDriverOptionThread.Rows.Add($OutputTokenConfig) 
        return $true
    }

    return $false
}

function Enter-StatusValueFile {
    param(
        [System.Windows.Forms.DataGridView]$grid,
        [System.Collections.Hashtable]$values
    )

    $NodeTaskTime = $false

    $DataHandlePatternSource = $grid.DataSource
    $IndexParentTypeColumn = $DataHandlePatternSource.DataSource
    $LengthSessionGroupTask = $DataHandlePatternSource.AddNew()  

    foreach ($LengthLevelStack in $IndexParentTypeColumn.Columns) {
        if (-not $values.ContainsKey($LengthLevelStack.ColumnName)) { continue }
        $NodeTaskTime = $true
        $LengthSessionGroupTask[$LengthLevelStack.ColumnName] = $values[$LengthLevelStack.ColumnName]
    }

    if (-not $NodeTaskTime) { 
        $DataHandlePatternSource.CancelEdit()
        return $false 
    }

    $DataHandlePatternSource.EndEdit()
    
    return $true
}

function Close-ReportObjectEngine {
    param(
        [System.Windows.Forms.DataGridView]$grid,
        [System.Collections.Hashtable]$values,
        [boolean]$selectAddedRow
    )

    if (-not $selectAddedRow) { return Reset-StatusTypeKey -grid $grid -values $values }
    else { return Enter-StatusValueFile -grid $grid -values $values }
}

function Receive-VersionFilterOption {
    param(
        [System.Windows.Forms.DataGridView]$grid,
        [System.Windows.Forms.DataGridViewRow]$row,
        [System.Collections.Hashtable]$values
    )

    if (-not $row -or -not $row.DataBoundItem) { return }

    $VersionIdPath = $row.DataBoundItem
    $ValueGroupName = $grid.DataSource.DataSource

    $VersionIdPath.BeginEdit()
    foreach ($FormatThreadRowType in $ValueGroupName.Columns) {
        if (-not $values.ContainsKey($FormatThreadRowType.ColumnName) -or $null -eq $values[$FormatThreadRowType.ColumnName]) { 
            if ($FormatThreadRowType.DataType -eq [string]) { $VersionIdPath[$FormatThreadRowType.ColumnName] = $null }
            else { $VersionIdPath[$FormatThreadRowType.ColumnName] = [DBNull]::Value }
        }
        else { $VersionIdPath[$FormatThreadRowType.ColumnName] = $values[$FormatThreadRowType.ColumnName] }
    }
    $VersionIdPath.EndEdit()
}

function Compress-CountIndexSource {
    param(
        [System.Windows.Forms.DataGridView]$grid,
        [System.Windows.Forms.DataGridViewRow]$row
    )

    if (-not $row -or -not $row.DataBoundItem) { return }
    
    $ResultPathEntry = $grid.DataSource
    $MethodTableLog = $row.DataBoundItem
    [void]$ResultPathEntry.Remove($MethodTableLog)
    
}

function Compress-OptionThreadParam {
    param(
        [System.Windows.Forms.DataGridView]$grid
    )

    $SettingIndexVersion = $grid.SelectedRows

    $EngineSessionOffset = $grid.DataSource.DataSource
    if ($SettingIndexVersion.Count -eq $EngineSessionOffset.Rows.Count) {
        $grid.SuspendLayout()
        $EngineSessionOffset.Rows.Clear()
        $grid.ResumeLayout()
        return
    }

    foreach ($ArrayFormatMethodDriver in $SettingIndexVersion) {
        if ($ArrayFormatMethodDriver.IsNewRow) { continue }
        Compress-CountIndexSource -grid $grid -row $ArrayFormatMethodDriver | Out-Null
    }
}   

function Copy-EntryRecordFolder {
    param(
        [System.Windows.Forms.DataGridView]$Grid
    )
    
    $ValueSizeStatusCommand = $Grid.DataSource.DataSource
    [void]$ValueSizeStatusCommand.Rows.Clear()
}

function Unlock-EventValueQueue {
    param (
        [System.Windows.Forms.DataGridView]$grid
    )
    
    $OptionModeTrace = $grid.DataSource.DataSource
    return $OptionModeTrace.Rows.Count
}

function Send-DateContextMethod {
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
$LogGroupValue = 20
$TargetFolderEngine = 10
$ModeProcessLimitDriver = 10
$SourceStateStack = 10
$ArrayLimitListSource = 10
$ChildPatternThreadArray = 10
$MethodTargetStatus = 20
$TableDriverTraceData = 20
function Select-SizeTableFileChild {
    param (
        [boolean]$val
    )

    $ParamSizeFilterToken = $script:FolderCacheNodeRow.btnSearch
    $TaskChildSettingTrace = $script:FolderCacheNodeRow.btnStop
    $KeyEntryRow = $script:FolderCacheNodeRow.btnResume
    $ParentEventIndex = $script:FolderCacheNodeRow.btnSaveSession
    $IndexItemSize = $script:FolderCacheNodeRow.btnLoadSession
    $ChildRecordsetMethod = $script:FolderCacheNodeRow.tabPageConfig

    $LogGroupKeyRow = $script:ArrayValueDriver.session.locationValue -and $script:ArrayValueDriver.session.locationType -and $script:ArrayValueDriver.session.filePath

    if ($LogGroupKeyRow) { $ParamSizeFilterToken.Left = $TaskChildSettingTrace.Left - $ChildPatternThreadArray - $KeyEntryRow.Width }
    else { $ParamSizeFilterToken.Left = $TaskChildSettingTrace.Left }

    if ($val) { $TaskChildSettingTrace.Text = "Stop Search" }
        
    $TaskChildSettingTrace.Visible = $val
    $TaskChildSettingTrace.Enabled = $val
    $ParamSizeFilterToken.Visible = (-not $val)
    $ParamSizeFilterToken.Enabled = (-not $val)
    $ParentEventIndex.Enabled = (-not $val)
    $IndexItemSize.Enabled = (-not $val)
    $KeyEntryRow.Visible = (-not $val -and $LogGroupKeyRow)

    Enter-IndexFolderDate -container $ChildRecordsetMethod -state (-not $val) | Out-Null
}

function Watch-ColumnFilterFilterGroup {
    param ([System.Windows.Forms.Form]$form)

    $FieldEventFile = Confirm-TargetRowParamSize -container $form -name "chbEncodeWin1251"
    $DateInputTypeQuery = Confirm-TargetRowParamSize -container $form -name "chbEncodeWinUtf8"
    $ChildFieldTargetVersion = Confirm-TargetRowParamSize -container $form -name "chbEncodeWinUtf16"
    $DestinationStatusMessageValue = Confirm-TargetRowParamSize -container $form -name "chbEncodeWinKoi8"

    $LogVersionContextRecordset = ""
    if ($FieldEventFile.Checked) { 
        if ($LogVersionContextRecordset.Length -ne 0) { $LogVersionContextRecordset += ", " }
        $LogVersionContextRecordset += "windows-1251"
    }
    if ($DateInputTypeQuery.Checked) { 
        if ($LogVersionContextRecordset.Length -ne 0) { $LogVersionContextRecordset += ", " }
        $LogVersionContextRecordset += "utf-8"
    }
    if ($ChildFieldTargetVersion.Checked) {
        if ($LogVersionContextRecordset.Length -ne 0) { $LogVersionContextRecordset += ", " }
        $LogVersionContextRecordset += "utf-16"
    }
    if ($DestinationStatusMessageValue.Checked) { 
        if ($LogVersionContextRecordset.Length -ne 0) { $LogVersionContextRecordset += ", " }
        $LogVersionContextRecordset += "koi8-r"
    }
    return $LogVersionContextRecordset
}

function Skip-TypeDriverStatusRecordset {
    param(
        [boolean]$resume = $false
    )

    $FlagFilterRange = $script:FolderCacheNodeRow.gridResults
    $ItemInputCount = $script:FolderCacheNodeRow.tabControl
    $PathSizeType = $script:FolderCacheNodeRow.tabPageResult
    
    $ItemInputCount.SelectedTab = $PathSizeType

    if ($resume) { return $true }

    if ($script:ArrayValueDriver.session.filePath) { 
        $NameInputThread = [System.Windows.Forms.MessageBox]::Show(
            "There are uncompleted previous search. Do you want to clear it and start new search?",
            "Confirm",
            [System.Windows.Forms.MessageBoxButtons]::OKCancel,
            [System.Windows.Forms.MessageBoxIcon]::Question,
            [System.Windows.Forms.MessageBoxDefaultButton]::Button1
        )

        if ($NameInputThread -ne [System.Windows.Forms.DialogResult]::OK) { return $null }
        else {
            Copy-EntryRecordFolder -grid $FlagFilterRange | Out-Null
            $script:ArrayValueDriver.totalFound = 0
            return $false
        }
    }

    if ((Unlock-EventValueQueue -grid $FlagFilterRange) -eq 0) { 
        $script:ArrayValueDriver.totalFound = 0
        return $false 
    }

    $NameInputThread = [System.Windows.Forms.MessageBox]::Show(
        "There are previous search results. Do you want to clear them?",
        "Confirm",
        [System.Windows.Forms.MessageBoxButtons]::YesNo,
        [System.Windows.Forms.MessageBoxIcon]::Question,
        [System.Windows.Forms.MessageBoxDefaultButton]::Button2
    )

    if ($NameInputThread -eq [System.Windows.Forms.DialogResult]::Yes) { 
        Copy-EntryRecordFolder -grid $FlagFilterRange | Out-Null
        $script:ArrayValueDriver.totalFound = 0
        return $false
    }

    return $true
}

function Find-MethodEngineHeaderLock {
    param([string]$msg)
        
    $ResultTableNameDate = $script:FolderCacheNodeRow.txtStatusBar
    if ($ResultTableNameDate.Text -eq $msg) { return }
    $ResultTableNameDate.Text = $msg
} 

function Initialize-ValueOffsetCount {
    return {
        param ([string]$msg)        
        Hide-ObjectFormatBufferOption $msg
    } 
}

function Rename-TableCountTarget {
    return {
        param ([string]$msg)
        Unlock-ObjectNodePattern $msg
    } 
}


function Exit-TargetPatternNode {
    Select-SizeTableFileChild -val $true | Out-Null
    $script:FolderCacheNodeRow.txtStatusBar.Text = "Search started"
}

function Save-RecordsetSessionTask {
    param ([string]$msg)

    if ($script:ArrayValueDriver.state -eq "exit") { return }
    Select-SizeTableFileChild -val $false | Out-Null

    $ValueThreadLimitRange = $msg
    if ($script:ArrayValueDriver.state -ne "stopped") { $ValueThreadLimitRange = "Search $($script:ArrayValueDriver.state)" }
    $script:FolderCacheNodeRow.txtStatusBar.Text = $ValueThreadLimitRange
    Unlock-ObjectNodePattern $msg
}
function Lock-ConfigTaskIdObject {
    return {
        param([string]$msg)
        Write-Verbose $msg
    } 
}

function Add-NodeDriverPath {
    return {
        param ([string]$msg)
        Write-Host "Error: $msg" -ForegroundColor Red
    } 
}

function Write-NameFolderLengthList {
    return {
        param ([string]$msg)
        Write-Host $msg -ForegroundColor Cyan
    } 
}


function Resolve-NodeColumnOffset {
    return {
        Write-Host "Search started"
    } 
}

function Initialize-ContextDateOutput {
    return {
        param ([string]$msg)
        if ($script:ArrayValueDriver.state -eq "exit") { return }
        Write-Host $msg
    } 
}

function Convert-LimitSourceField {
    return {
        param(
            [hashtable]$searchParams,
            [System.Collections.Specialized.OrderedDictionary]$values
        )

        $script:ArrayValueDriver.totalFound++
        $values["#"] = $script:ArrayValueDriver.totalFound

        Write-Host "Found: $($script:ArrayValueDriver.totalFound). $($values.FilePath) => $($values.Content)`r`n"

        if (-not $searchParams.resultFilePath) { return }

        Initialize-ConfigRangeCell -savePath $searchParams.resultFilePath -values $values
    } 
}
function Initialize-CountOffsetToken {
    param(
        [boolean]$gui,
        [scriptblock]$onError,
        [scriptblock]$onWarning
    )

    if ($gui) {
        $onError = Initialize-ValueOffsetCount
        $onWarning = Rename-TableCountTarget
    }
    else {
        $onError = Add-NodeDriverPath
        $onWarning = Write-NameFolderLengthList
    }

    $FieldStateTime = $script:ArrayValueDriver

    $GroupMessageStateLog = ""
    
    $StatusCountOutput = $PSVersionTable.PSVersion
    
    if ($StatusCountOutput.Major -lt 5 -or ($StatusCountOutput.Major -eq 5 -and $StatusCountOutput.Minor -lt 1)) {
        $GroupMessageStateLog = $GroupMessageStateLog + "Recommended to powershell version 5.1. Current version is: $StatusCountOutput. Some features may be unsupported.`r`n"
    }    
        
    if ($FieldStateTime.features.zip -ne $false) {

        try {
            Add-Type -AssemblyName System.IO.Compression -ErrorAction Stop
            Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction Stop
            $FieldStateTime.features.zip = $true
        }
        catch {
            $GroupMessageStateLog = "The module System.IO.Compression could not be loaded. The searching in .zip files is not available.`r`n"
            $FieldStateTime.features.zip = $false
        }
    }    

    
    if ($FieldStateTime.features.outlook -ne $false) {
        $FieldStateTime.features.outlook = Test-ValueQueryRangeFlag
    
        if (-not $FieldStateTime.features.outlook) { $GroupMessageStateLog = $GroupMessageStateLog + "MS Outlook could not be loaded. Searching in .msg files is not available.`r`n" }
    }    
    
    if ($FieldStateTime.features.word -ne $false) {
        $FieldStateTime.features.word = Step-ClientTableTrace
    
    
        if (-not $FieldStateTime.features.word) { 
            if (-not $FieldStateTime.features.zip) {
                $GroupMessageStateLog = $GroupMessageStateLog + "MS Word could not be loaded. Searching in MS Word files (.docx, .docm, .doc, .rtf) is not available.`r`n"
            }
            else {
                $GroupMessageStateLog = $GroupMessageStateLog + "MS Word could not be loaded. Searching in old binary MS Word files (.doc and .rtf) is not available.`r`n" 
            }
        }
    }    
    
    if ($FieldStateTime.features.excel -ne $false) {
        $FieldStateTime.features.excel = Update-GroupResultOption
    
        if (-not $FieldStateTime.features.excel) { 
            if (-not $FieldStateTime.features.zip) {
                $GroupMessageStateLog = $GroupMessageStateLog + "MS Excel could not be loaded. Searching in MS Excel files (.xlsx, .xlsm, .xls) is not available.`r`n"
            }
            else {
                $GroupMessageStateLog = $GroupMessageStateLog + "MS Excel could not be loaded. Searching in old binary MS Excel files (.xls) is not available.`r`n" 
            }
        }
    }    

    if ($GroupMessageStateLog -ne "") { &$onWarning $GroupMessageStateLog } 

    if (-not $gui) { return }

    if ([System.Threading.Thread]::CurrentThread.ApartmentState -ne 'STA') {
        $HandleClientFolderCommand = "GUI requires STA-thread. Please restart PowerShell with -STA key"
        &$onError $HandleClientFolderCommand 
        exit
    }

    try {
        Add-Type -AssemblyName System.Windows.Forms -ErrorAction Stop
        Add-Type -AssemblyName System.Drawing -ErrorAction Stop
        
    }
    catch {
        $HandleClientFolderCommand = "The module System.Windows.Forms cannot be loaded"
        &$onError $HandleClientFolderCommand
        exit
    }
}
function Save-FilterLevelItem {
    $EventTableOptionClient = New-Object System.Windows.Forms.Panel
    $EventTableOptionClient.Width = 150
    $EventTableOptionClient.BorderStyle = [System.Windows.Forms.BorderStyle]::None

    $ErrorCellClient = New-Object System.Windows.Forms.MaskedTextBox
    $SettingRecordEngine = New-Object System.Windows.Forms.Button
    $HeaderNodeEntry = New-Object System.Windows.Forms.Button
    $ConfigResultStateFolder = New-Object System.Windows.Forms.MonthCalendar
    $SessionClientListEngine = New-Object System.Windows.Forms.ToolStripControlHost($ConfigResultStateFolder)
    $DestinationReportThreadLength = New-Object System.Windows.Forms.ToolStripDropDown
    [void]$DestinationReportThreadLength.Items.Add($SessionClientListEngine)
    
    $EventTableOptionClient | Add-Member -MemberType NoteProperty -Name __props -Value @{ 
        dateBox     = $ErrorCellClient
        btnCalendar = $SettingRecordEngine
        btnClear    = $HeaderNodeEntry
        calendar    = $ConfigResultStateFolder
        dropDown    = $DestinationReportThreadLength
        value       = $null            
    }

    $EventTableOptionClient | Add-Member -MemberType ScriptProperty -Name Value `
        -Value { return $this.__props.value } `
        -SecondValue {
        param($val)
        $OutputListReport = $this.__props.dateBox
        $this.__props.value = Mount-SessionTokenListRow $val
        if ($null -eq $this.__props.value) { $OutputListReport.text = '' }
        else { $OutputListReport.Text = $this.__props.value.ToString("dd.MM.yyyy") }
    }

    $EventTableOptionClient | Add-Member -MemberType ScriptProperty -Name Text -Force `
        -Value { 
        if (-not $this.__props.value) { return '' }
        return $this.__props.value.ToString("dd.MM.yyyy") 
    } `
        -SecondValue {
        param($val)
        $this.Value = $val
    }

    $EventTableOptionClient | Add-Member -MemberType ScriptMethod -Name ShowCalendar -Value {
        param([boolean]$show = $true)

        if (-not $show) {
            $this.__props.dropDown.Close()
            return
        } 
        
        $FilterScriptFormatCount = $this.__props.btnCalendar
        $TimeOptionGroupLock = $this.__props.dropDown
        $ThreadTypeToken = $this.__props.dateBox
        $TableCacheHeader = $this.__props.calendar

        $CellScriptType = $ThreadTypeToken.Text.Trim()
        $EntrySourceCellCount = Mount-SessionTokenListRow $CellScriptType

        if ($null -eq $EntrySourceCellCount) { $EntrySourceCellCount = [datetime]::Today } 

        $TableCacheHeader.SelectionStart = $EntrySourceCellCount
        $TableCacheHeader.SelectionEnd = $EntrySourceCellCount

        $MethodModeFile = $FilterScriptFormatCount.PointToScreen((New-Object System.Drawing.Point 0, $FilterScriptFormatCount.Height))
        $TimeOptionGroupLock.Show($MethodModeFile)
    } 

    $EventTableOptionClient | Add-Member -MemberType ScriptProperty -Name BorderStyle -Force `
        -Value { return $this.__props.dateBox.BorderStyle } `
        -SecondValue {
        param($val)
        $this.__props.dateBox.BorderStyle = $val
    }

    $EventTableOptionClient | Add-Member -MemberType ScriptProperty -Name BackColor -Force `
        -Value { return $this.__props.dateBox.BackColor } `
        -SecondValue {
        param($val)
        $this.__props.dateBox.BackColor = $val
    }

    $EventTableOptionClient | Add-Member -MemberType ScriptProperty -Name ForeColor -Force `
        -Value { return $this.__props.dateBox.ForeColor } `
        -SecondValue {
        param($val)
        $this.__props.dateBox.ForeColor = $val
    }
    
    
    $ErrorCellClient.Mask = "00.00.0000"
    $ErrorCellClient.TextMaskFormat = [System.Windows.Forms.MaskFormat]::IncludeLiterals
    $ErrorCellClient.PromptChar = '_'
    $ErrorCellClient.Width = $EventTableOptionClient.Width - 23 * 2 - 4
    $ErrorCellClient.Left = 0
    $ErrorCellClient.Top = 0
    $ErrorCellClient.Anchor = "Top, Left, Right"
    $ErrorCellClient.Tag = @{ panel = $EventTableOptionClient }
    $ErrorCellClient.Add_Validating({
            param($s, [System.ComponentModel.CancelEventArgs]$e)

            $RecordsetTypeSessionLevel = $s.Tag.panel
            $EngineFolderCellQuery = $s.Text.Trim()

            $s.TextMaskFormat = [System.Windows.Forms.MaskFormat]::ExcludePromptAndLiterals
            $LengthRowArraySession = $s.Text.Trim().Length -gt 0
            $s.TextMaskFormat = [System.Windows.Forms.MaskFormat]::IncludeLiterals
            if (-not $LengthRowArraySession) {
                $s.Text = $null
                $RecordsetTypeSessionLevel.__props.value = $null
                return
            }   

            $StatusTaskSessionFormat = Mount-SessionTokenListRow $EngineFolderCellQuery
            if (-not $StatusTaskSessionFormat) { $StatusTaskSessionFormat = $RecordsetTypeSessionLevel.__props.value }
            $RecordsetTypeSessionLevel.__props.value = $StatusTaskSessionFormat

            if ($null -eq $StatusTaskSessionFormat) { $s.Text = $null }
            else { $s.Text = $StatusTaskSessionFormat.ToString('dd.MM.yyyy') }
        })    
    
    $SettingRecordEngine.Text = "..."
    $SettingRecordEngine.Width = 23
    $SettingRecordEngine.Height = $ErrorCellClient.Height
    $SettingRecordEngine.Left = $ErrorCellClient.Right + 2
    $SettingRecordEngine.Top = $ErrorCellClient.Top
    $SettingRecordEngine.Anchor = "Top, Right"
    $SettingRecordEngine.Tag = @{ panel = $EventTableOptionClient } 
    $SettingRecordEngine.Add_Click({
            param($s, $e)
            $KeyRowFlagLevel = $s.Tag.panel
            $KeyRowFlagLevel.ShowCalendar()
        })    
    
    $HeaderNodeEntry.Text = "x"
    $HeaderNodeEntry.Width = 23
    $HeaderNodeEntry.Height = $ErrorCellClient.Height
    $HeaderNodeEntry.Left = $SettingRecordEngine.Right + 2
    $HeaderNodeEntry.Top = $ErrorCellClient.Top
    $HeaderNodeEntry.Anchor = "Top, Right"
    $HeaderNodeEntry.Tag = @{ panel = $EventTableOptionClient }
    $HeaderNodeEntry.Add_Click({
            param($s, $e)
            $DriverEngineReport = $s.Tag.panel
            $KeyCachePatternDestination = $DriverEngineReport.__props.dateBox
            $DriverEngineReport.__props.value = $null
            $KeyCachePatternDestination.Text = $null
        })    
    
    $ConfigResultStateFolder.MaxSelectionCount = 1
    $ConfigResultStateFolder.Tag = @{ panel = $EventTableOptionClient }
    $ConfigResultStateFolder.Add_DateSelected({
            param($s, $e)
            $ParamValueIndex = $s.Tag.panel
            $OffsetDataDestinationChild = $ParamValueIndex.__props.dropDown
            $SessionFlagNameToken = $ParamValueIndex.__props.dateBox
            $HeaderTokenTableFilter = $e.Start
            $ParamValueIndex.__props.value = $HeaderTokenTableFilter
            $SessionFlagNameToken.Text = $HeaderTokenTableFilter.ToString('dd.MM.yyyy')

            try {
                $OffsetDataDestinationChild.Close()
            }
            catch {}
        })
    

    $EventTableOptionClient.Height = $ErrorCellClient.Height
    $EventTableOptionClient.Controls.Add($ErrorCellClient)
    $EventTableOptionClient.Controls.Add($SettingRecordEngine)
    $EventTableOptionClient.Controls.Add($HeaderNodeEntry)

    return $EventTableOptionClient
}
function Confirm-TargetRowParamSize {
    param (
        [System.Windows.Forms.Control]$container,
        [string]$name
    )

    foreach ($ChildStackErrorColumn in $container.Controls) {
        if ($ChildStackErrorColumn.Name -eq $name) { return $ChildStackErrorColumn }
        if ($ChildStackErrorColumn.HasChildren) {
            $IdMessageLogClient = Confirm-TargetRowParamSize -container $ChildStackErrorColumn -name $name
            if ($IdMessageLogClient) { return $IdMessageLogClient }
        }

        if (-not ($ChildStackErrorColumn -is [System.Windows.Forms.ToolStrip])) { continue }
        
        foreach ($RecordQueueProfile in $ChildStackErrorColumn.Items) {
            if ($RecordQueueProfile.Name -eq $name) { return $RecordQueueProfile }
        }
    }

    return $null
}

function Enter-IndexFolderDate {
    param (
        [System.Windows.Forms.Control]$container,
        [boolean]$state,
        [hashtable]$ignore
    )

    foreach ($LockCacheSetting in $container.Controls) {
        if ($LockCacheSetting.HasChildren) {
            if ($ignore -and $ignore[$LockCacheSetting.Name]) { continue }
            
            $LockCacheSetting.Enabled = $state
            Enter-IndexFolderDate -container $LockCacheSetting -state $state -ignore $ignore
        }
    }
}
function Compress-PathLimitChild {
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
    
    $HandleMethodParent = New-Object System.Windows.Forms.Timer
    $HandleMethodParent.Interval = $DelayMs
    
    $HandleMethodParent | Add-Member -MemberType NoteProperty -Name "_StateObj" -Value $StateObj
    
    $HandleMethodParent.Add_Tick({
            param($t, $e)

            $LimitInputThreadFormat = $t._StateObj
            $QueueRangeRecordsetParam = $LimitInputThreadFormat._Action
            $LimitInputThreadFormat._DebounceTimer.Stop()
            $LimitInputThreadFormat._DebounceTimer.Dispose()
            $LimitInputThreadFormat._DebounceTimer = $null

            & $QueueRangeRecordsetParam $LimitInputThreadFormat
        })
    
    $StateObj | Add-Member -MemberType NoteProperty -Name "_DebounceTimer" -Value $HandleMethodParent -Force
    $StateObj | Add-Member -MemberType NoteProperty -Name "_Action" -Value $Action -Force

    $HandleMethodParent.Start()
}
function Start-OffsetRecordsetOption {
    param(
        [System.Windows.Forms.Control]$container,    
        [System.Windows.Forms.DataGridView]$grid
    )

    $DataSessionTokenResult = New-Object System.Windows.Forms.Panel

    $VersionQueueOption = New-Object System.Windows.Forms.TextBox
    $VersionQueueOption.Name = "txtSearch"
    $VersionQueueOption.Width = 100
    $VersionQueueOption.Left = 3
    $VersionQueueOption.BackColor = [System.Drawing.Color]::LemonChiffon
    $VersionQueueOption.BorderStyle = [System.Windows.Forms.BorderStyle]::None
    $VersionQueueOption.Tag = $grid

    $PatternTypeVersionCache = New-Object System.Windows.Forms.Button
    $PatternTypeVersionCache.Text = "<"
    $PatternTypeVersionCache.Width = $VersionQueueOption.Height
    $PatternTypeVersionCache.Height = $VersionQueueOption.Height
    $PatternTypeVersionCache.Left = $VersionQueueOption.Right + 3
    $PatternTypeVersionCache.Top = $VersionQueueOption.Top
    $PatternTypeVersionCache.FlatStyle = [System.Windows.Forms.FlatStyle]::Flat
    $PatternTypeVersionCache.FlatAppearance.BorderSize = 0
    $PatternTypeVersionCache.Tag = $grid
    $PatternTypeVersionCache.Add_Click({ 
            param($s, $e)
            $MethodDriverOutputFlag = $s.Parent.Controls["txtSearch"]
            $MethodDriverOutputFlag.Focus()
            Mount-EventLimitSizeThread -txtFilter $MethodDriverOutputFlag -direction "Prev" | Out-Null
        })
    $DataSessionTokenResult.Controls.Add($PatternTypeVersionCache) | Out-Null
    
    $CellRecordArrayQueue = New-Object System.Windows.Forms.Button
    $CellRecordArrayQueue.Text = ">"
    $CellRecordArrayQueue.Width = $VersionQueueOption.Height
    $CellRecordArrayQueue.Height = $VersionQueueOption.Height
    $CellRecordArrayQueue.Left = $PatternTypeVersionCache.Right
    $CellRecordArrayQueue.Top = $VersionQueueOption.Top
    $CellRecordArrayQueue.FlatStyle = [System.Windows.Forms.FlatStyle]::Flat
    $CellRecordArrayQueue.FlatAppearance.BorderSize = 0
    $CellRecordArrayQueue.Tag = $grid
    $CellRecordArrayQueue.Add_Click({ 
            param($s, $e)
            $OptionTargetSourceEvent = $s.Parent.Controls["txtSearch"]
            $OptionTargetSourceEvent.Focus()
            Mount-EventLimitSizeThread -txtFilter $OptionTargetSourceEvent -direction "Next" | Out-Null
        })
    $DataSessionTokenResult.Controls.Add($CellRecordArrayQueue) | Out-Null

    $ResultLimitOptionContext = New-Object System.Windows.Forms.Button
    $ResultLimitOptionContext.Text = "X"
    $ResultLimitOptionContext.Width = $VersionQueueOption.Height
    $ResultLimitOptionContext.Height = $VersionQueueOption.Height
    $ResultLimitOptionContext.Left = $CellRecordArrayQueue.Right
    $ResultLimitOptionContext.Top = $VersionQueueOption.Top
    $ResultLimitOptionContext.FlatStyle = [System.Windows.Forms.FlatStyle]::Flat
    $ResultLimitOptionContext.FlatAppearance.BorderSize = 0
    $ResultLimitOptionContext.Tag = $grid
    $ResultLimitOptionContext.Add_Click({ 
            param($s, $e)
            $s.Parent.Visible = $false
            $s.Parent.Controls["txtSearch"].Text = "" 
            $ColumnCommandPatternBuffer = $s.Tag
            Remove-TaskStackQueueHandle -grid $ColumnCommandPatternBuffer -cell $null | Out-Null
            $ColumnCommandPatternBuffer.Focus()
        })
    $DataSessionTokenResult.Controls.Add($ResultLimitOptionContext) | Out-Null

    $DataSessionTokenResult.Height = $VersionQueueOption.Height
    $DataSessionTokenResult.Width = $ResultLimitOptionContext.Right
    $DataSessionTokenResult.BackColor = $VersionQueueOption.BackColor
    $DataSessionTokenResult.Visible = $false
    $DataSessionTokenResult.Anchor = "Top,Right"
    $DataSessionTokenResult.Top = $grid.Top + 3
    $DataSessionTokenResult.Left = $grid.Right - $DataSessionTokenResult.Width - 3
    $DataSessionTokenResult.BorderStyle = [System.Windows.Forms.BorderStyle]::FixedSingle
    $DataSessionTokenResult.Controls.Add($VersionQueueOption) | Out-Null
    
    $container.Controls.Add($DataSessionTokenResult) | Out-Null
    $DataSessionTokenResult.BringToFront() | Out-Null

    $grid.Tag.panelSearch = $DataSessionTokenResult
    $grid.Tag.txtSearch = $VersionQueueOption
        

    $VersionQueueOption.Add_KeyDown({
            param($s, $e)
            if ($e.KeyCode -eq [System.Windows.Forms.Keys]::Escape) { 
                $s.Parent.Visible = $false
                $s.Text = "" 
                $ObjectLogRecord = $s.Tag
                Remove-TaskStackQueueHandle -grid $ObjectLogRecord -cell $null | Out-Null
                $ObjectLogRecord.Focus()
            }
            elseif (($e.KeyCode -eq [System.Windows.Forms.Keys]::F3 -or $e.KeyCode -eq ([System.Windows.Forms.Keys]::Enter)) -and -not $e.Control) {
                $OutputObjectPathSession = if ($e.Shift) { "Prev" } else { "Next" }
                Mount-EventLimitSizeThread -txtFilter $s -direction $OutputObjectPathSession | Out-Null
            }
        }) | Out-Null

    $VersionQueueOption.Add_TextChanged({
            param($s, $e)
            Compress-PathLimitChild -StateObj $s -Action { param($ctrl) Mount-EventLimitSizeThread -txtFilter $ctrl }
        }) | Out-Null 

}

function Mount-EventLimitSizeThread {
    param(
        [System.Windows.Forms.TextBox]$txtFilter,
        [string]$direction = $null
    )

    $StreamLengthMethod = $txtFilter.Tag

    $ValueTargetEngineMessage = $txtFilter.Text
    if (-not  $ValueTargetEngineMessage) { 
        Remove-TaskStackQueueHandle -grid $StreamLengthMethod -cell $null | Out-Null
        return 
    }

    $TargetPatternScriptDriver = $StreamLengthMethod.Rows.Count
    $ActionThreadName = $StreamLengthMethod.Columns.Count
    if ($TargetPatternScriptDriver -eq 0 -or $ActionThreadName -eq 0) { return }
    
    $ModeLockDriverOutput = 0
    $KeyParamIndexClient = 0
    if ($StreamLengthMethod.CurrentCell) {
        $ModeLockDriverOutput = $StreamLengthMethod.CurrentCell.RowIndex
        $KeyParamIndexClient = $StreamLengthMethod.CurrentCell.ColumnIndex
    }

    $ErrorFolderKeyHeader = $ModeLockDriverOutput
    $ClientProfileFilterNode = $KeyParamIndexClient

    do {
        if (-not $direction -or $ErrorFolderKeyHeader -ne $ModeLockDriverOutput -or $ClientProfileFilterNode -ne $KeyParamIndexClient) {
            $KeyOptionSetting = Undo-GroupTypeEventConfig -grid $StreamLengthMethod -rowIndex $ErrorFolderKeyHeader -colIndex $ClientProfileFilterNode -value $ValueTargetEngineMessage
            if ($KeyOptionSetting) { return }
        }
        
        if ($direction -eq "Prev") {
            $ClientProfileFilterNode--
            if ($ClientProfileFilterNode -lt 0) {
                $ClientProfileFilterNode = $ActionThreadName - 1
                $ErrorFolderKeyHeader--
                if ($ErrorFolderKeyHeader -lt 0) { $ErrorFolderKeyHeader = $TargetPatternScriptDriver - 1 }
            }
        }
        else {
            $ClientProfileFilterNode++
            if ($ClientProfileFilterNode -ge $ActionThreadName) {
                $ClientProfileFilterNode = 0
                $ErrorFolderKeyHeader++
                if ($ErrorFolderKeyHeader -ge $TargetPatternScriptDriver) { $ErrorFolderKeyHeader = 0 }
            }
        }

    } while ($ErrorFolderKeyHeader -ne $ModeLockDriverOutput -or $ClientProfileFilterNode -ne $KeyParamIndexClient)

    if ($direction -and (Undo-GroupTypeEventConfig -grid $StreamLengthMethod -rowIndex $ErrorFolderKeyHeader -colIndex $ClientProfileFilterNode -value $ValueTargetEngineMessage)) { return }

    Remove-TaskStackQueueHandle -grid $StreamLengthMethod -cell $null | Out-Null
}

function Undo-GroupTypeEventConfig {
    param(
        [System.Windows.Forms.DataGridView]$grid,
        [int]$rowIndex,
        [int]$colIndex,
        [string]$value
    )
    
    $LockTypeSettingSource = $grid.Rows[$rowIndex]
    if (-not $LockTypeSettingSource.Visible) { return $false }
    
    $TableLogTime = $LockTypeSettingSource.Cells[$colIndex]
    if ($TableLogTime.Visible -and $null -ne $TableLogTime.FormattedValue -and ($TableLogTime.FormattedValue.ToString() -like "*$value*")) {
        $grid.CurrentCell = $TableLogTime
        Remove-TaskStackQueueHandle -grid $grid -cell $TableLogTime | Out-Null
        return $true
    }

    return $false
}

function Remove-TaskStackQueueHandle {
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
function Show-KeyGroupEvent {
    param (
        [System.Windows.Forms.Control]$Container,
        [hashtable[]]$Buttons,
        [int]$PaddingRight,
        [int]$PaddingTop
    )

    $DateMessageRecordsetFilter = 10
    $LevelDriverHeaderFolder = $PaddingTop - 4
    $FormatProcessBuffer = $Container.ClientSize.Width - $PaddingRight

    for ($CountMethodLock = $buttons.Count - 1; $CountMethodLock -ge 0; $CountMethodLock--) {
        $RecordContextType = $buttons[$CountMethodLock]

        if ($RecordContextType.type -eq "button") {
            $VersionRecordsetIndexTask = New-Object System.Windows.Forms.Button
        }
        else { contunue }

        $VersionRecordsetIndexTask.Text = $RecordContextType.name
        $VersionRecordsetIndexTask.Width = $RecordContextType.width
        $VersionRecordsetIndexTask.Height = $RecordContextType.height
        $VersionRecordsetIndexTask.Add_Click($RecordContextType.onClick)

        $FormatProcessBuffer -= $VersionRecordsetIndexTask.Width
        $VersionRecordsetIndexTask.Left = $FormatProcessBuffer
        $VersionRecordsetIndexTask.Top = $LevelDriverHeaderFolder
        $VersionRecordsetIndexTask.Anchor = "Top,Right"
        $Container.Controls.Add($VersionRecordsetIndexTask)

        $FormatProcessBuffer -= $DateMessageRecordsetFilter
    }
}
function Format-ScriptReportSession {
    param(
        [System.Windows.Forms.Control]$container,
        [System.Windows.Forms.DataGridView]$grid
    )

    $SettingErrorCellStatus = New-Object System.Windows.Forms.Panel

    $ChildMethodNameFlag = New-Object System.Windows.Forms.TextBox
    $ChildMethodNameFlag.Name = "txtFilter"
    $ChildMethodNameFlag.Left = 3
    $ChildMethodNameFlag.Width = 200
    $ChildMethodNameFlag.BorderStyle = [System.Windows.Forms.BorderStyle]::None
    $ChildMethodNameFlag.BackColor = [System.Drawing.Color]::LemonChiffon
    $ChildMethodNameFlag.Tag = $grid

    $LogDataFilter = New-Object System.Windows.Forms.Button
    $LogDataFilter.Text = "X"
    $LogDataFilter.Width = $ChildMethodNameFlag.Height
    $LogDataFilter.Height = $ChildMethodNameFlag.Height
    $LogDataFilter.Left = $ChildMethodNameFlag.Right + 3
    $LogDataFilter.Top = $ChildMethodNameFlag.Top
    $LogDataFilter.FlatStyle = [System.Windows.Forms.FlatStyle]::Flat
    $LogDataFilter.FlatAppearance.BorderSize = 0
    $LogDataFilter.Tag = $grid
    $LogDataFilter.Add_Click({ 
            param($s, $e)
            $s.Parent.Controls["txtFilter"].Text = "" 
            $SourceLevelFlagError = $s.Tag
            $SourceLevelFlagError.Focus()
        })
    $SettingErrorCellStatus.Controls.Add($LogDataFilter) | Out-Null

    $SettingErrorCellStatus.Height = $ChildMethodNameFlag.Height
    $SettingErrorCellStatus.Width = $LogDataFilter.Right
    $SettingErrorCellStatus.Top = $grid.Bottom - $SettingErrorCellStatus.Height
    $SettingErrorCellStatus.Left = $grid.left
    $SettingErrorCellStatus.BackColor = $ChildMethodNameFlag.BackColor
    $SettingErrorCellStatus.Visible = $false
    $SettingErrorCellStatus.Anchor = "Bottom,Left"
    $SettingErrorCellStatus.BorderStyle = [System.Windows.Forms.BorderStyle]::FixedSingle
    $SettingErrorCellStatus.Controls.Add($ChildMethodNameFlag) | Out-Null
    
    $container.Controls.Add($SettingErrorCellStatus) | Out-Null
    $SettingErrorCellStatus.BringToFront() | Out-Null

    $grid.Tag.panelFilter = $SettingErrorCellStatus
    $grid.Tag.txtFilter = $ChildMethodNameFlag
        

    $ChildMethodNameFlag.Add_KeyDown({
            param($s, $e)
            if ($e.KeyCode -eq [System.Windows.Forms.Keys]::Escape) { 
                $s.Text = "" 
                $SourceObjectTask = $s.Tag
                $SourceObjectTask.Focus()
            }
        }) | Out-Null

    $ChildMethodNameFlag.Add_TextChanged({
            param($s, $e)
            $TraceParamSession = $s.Text.Length -gt 0
            $s.Parent.Visible = $TraceParamSession
            Compress-PathLimitChild -StateObj $s -Action { param($ctrl) Compress-OptionFilterColumn -txtFilter $ctrl }
        }) | Out-Null 

}

function Compress-OptionFilterColumn {
    param([System.Windows.Forms.TextBox]$txtFilter)
    
    $RangeStatusBuffer = $txtFilter.Tag
    $ChildSizeRowName = $RangeStatusBuffer.DataSource
    $ProcessResultDate = $RangeStatusBuffer.Columns | Where-Object { $_.Visible }

    $ParamTokenResult = $txtFilter.Text

    if (-not $ParamTokenResult) { 
        $ChildSizeRowName.RemoveFilter()
        $RangeStatusBuffer.DefaultCellStyle.BackColor = [System.Drawing.Color]::White
        return 
    }

    $IndexGroupOptionClient = $null

    $ParentTypeProcess = Clear-TaskParamRecord -text $ParamTokenResult -columns $ProcessResultDate
    if ($ParentTypeProcess) {
        try {
            $IndexGroupOptionClient = Receive-IndexCommandColumn -text $ParamTokenResult -grid $RangeStatusBuffer            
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
        $IndexGroupOptionClient = New-HandlePathLimit -text $ParamTokenResult -columns $ProcessResultDate
        $txtFilter.BackColor = [System.Drawing.Color]::LightYellow
        $txtFilter.Parent.BackColor = [System.Drawing.Color]::LightYellow
    }

    if (-not $IndexGroupOptionClient) {
        $ChildSizeRowName.RemoveFilter()
        $RangeStatusBuffer.DefaultCellStyle.BackColor = [System.Drawing.Color]::White
        return
    }

    try {
        $ChildSizeRowName.Filter = $IndexGroupOptionClient
        $RangeStatusBuffer.DefaultCellStyle.BackColor = [System.Drawing.Color]::LightCyan
    }
    catch {
        $txtFilter.BackColor = [System.Drawing.Color]::OrangeRed
        $txtFilter.Parent.BackColor = [System.Drawing.Color]::OrangeRed
    }

    return
}

function Clear-TaskParamRecord {
    param(
        [string]$text,
        [System.Windows.Forms.DataGridViewColumn[]]$columns
    )

    if (-not $text) { return $false }

    return $text.StartsWith('==')
}

function New-HandlePathLimit {
    param(
        [string]$text,
        [System.Windows.Forms.DataGridViewColumn[]]$columns
    )

    if (-not $text) { return $null }
    
    $text = Unlock-ProfileBufferSourceFilter -value $text
    
    $ProfilePatternGroup = @()
    $StateRangeHeaderSetting = $text -match '^-?\d+(\.\d+)?$'
    $FilterLimitTypeId = $false
    $FlagLengthContext = Mount-SessionTokenListRow $text
    if ($FlagLengthContext) { $FilterLimitTypeId = $true }

    foreach ($FormatActionCountChild in $columns) {
        $ThreadFormatRecordset = Unlock-ProfileBufferSourceFilter -value $FormatActionCountChild.DataPropertyName
        $DestinationSourceVersionCount = $FormatActionCountChild.ValueType

        if (@([int], [long], [double]) -contains $DestinationSourceVersionCount -and $StateRangeHeaderSetting) { 
            $ProfilePatternGroup += "$ThreadFormatRecordset = $text"
        }
        elseif ($DestinationSourceVersionCount -eq [datetime] -and $FilterLimitTypeId) {
            $ProfilePatternGroup += (Resize-EventCountTypeLevel -parsedDate $FlagLengthContext -colName $ThreadFormatRecordset)
        }
        elseif ($DestinationSourceVersionCount -eq [string]) {
            $ProfilePatternGroup += "$ThreadFormatRecordset LIKE '%$text%'"
        }
    }

    if ($ProfilePatternGroup.Count -gt 0) {
        return '(' + [string]::Join(' OR ', $ProfilePatternGroup) + ')'
    }
    else {
        return $null
    }
}

function Resize-EventCountTypeLevel {
    param(
        [datetime]$parsedDate,
        [string]$colName
    )

    if (-not $parsedDate) { return $null }

    $KeyArrayStack = 'yyyy-MM-dd HH:mm:ss'
    $RangeDriverFilter = $parsedDate
    $ColumnKeyCountThread = $null

    if ($parsedDate.Second -ne 0) { $ColumnKeyCountThread = $parsedDate.AddSeconds(1) }
    elseif ($parsedDate.Minute -ne 0) { $ColumnKeyCountThread = $parsedDate.AddMinutes(1) }
    elseif ($parsedDate.Hour -ne 0) { $ColumnKeyCountThread = $parsedDate.AddHours(1) }
    elseif ($parsedDate.Day -ne 1) { $ColumnKeyCountThread = $parsedDate.AddDays(1) }
    elseif ($parsedDate.Month -ne 1) { $ColumnKeyCountThread = $parsedDate.AddMonths(1) }
    else { $ColumnKeyCountThread = $parsedDate.AddYears(1) }

    return "($colName >= #$($RangeDriverFilter.ToString($KeyArrayStack))# AND $colName < #$($ColumnKeyCountThread.ToString($KeyArrayStack))#)"
}


function Receive-IndexCommandColumn {
    param(
        [string]$text,
        [System.Windows.Forms.DataGridView]$grid
    )

    if ($text -and $text.StartsWith('==')) { $text = $text.Substring(2).Trim() }
    if (-not $text) { return $null }
    
    $TimeIdCommand = '(\(|\)|[''][^'']*['']|[""][^""]*[""]|!=|>=|<=|=|>|<|LIKE|NOTLIKE|AND|OR|[^\s()=!<>]+)'

    $FileClientTraceStatus = [regex]::Matches($text, $TimeIdCommand, [System.Text.RegularExpressions.RegexOptions]::Singleline)

    $CachePatternBufferVersion = @()
    foreach ($LimitIndexFlag in $FileClientTraceStatus) { $CachePatternBufferVersion += $LimitIndexFlag.Value }

    if ($CachePatternBufferVersion.Count -eq 0) { return $null }

    $StatusActionFormatType = Read-VersionStateStackFolder -tokens $CachePatternBufferVersion -grid $grid
    $TableValueGroup = Save-ValueResultNameProcess -rootNode $StatusActionFormatType
    return $TableValueGroup
}

function Read-VersionStateStackFolder {
    param(
        [string[]]$tokens,
        [System.Windows.Forms.DataGridView]$grid
    )

    function Resolve-StateSizeVersion ($value, $type) {
        $value = Receive-ItemFlagParent -Text $value
        if (-not $value) { return $null }
        $value = Unlock-ProfileBufferSourceFilter -value $value

        try {
            if ($type -eq [string]) { return $value }
            if ($type -eq [bool]) { return Stop-EntryStatusOptionSource $value }
            elseif ($type -eq [datetime]) { return  Mount-SessionTokenListRow $value }
            else { return [System.Convert]::ChangeType($value, $type) }
        }
        catch {
            return $null
        }
    }
    

    $NameProcessStatusMethod = @('=', '!=', '>', '<', '>=', '<=', 'LIKE', 'NOTLIKE')

    $ArrayCommandCache = @{ Type = 'Group'; Children = @(); Parent = $null }
    $FilterTraceTargetKey = $ArrayCommandCache
    $SourceVersionEventLength = $null
    $CellFolderArray = "Column"
    $DateTableProcess = 0

    while ($DateTableProcess -lt $tokens.Count) {
        $FilterCountKeyFilter = $tokens[$DateTableProcess].Trim()
        $ResultListCountField = $FilterCountKeyFilter.ToUpper()
        $DateTableProcess++
        
        if ($ResultListCountField -eq '(') {
            if ($CellFolderArray -ne "Column") { Throw "Unexpected '('" } 
            $LogCellRange = @{ Type = 'Group'; Children = @(); Parent = $FilterTraceTargetKey }
            $FilterTraceTargetKey.Children += , $LogCellRange
            $FilterTraceTargetKey = $LogCellRange
            $CellFolderArray = "Column"
            $SourceVersionEventLength = $null
            continue
        }
        
        if ($ResultListCountField -eq ')') {
            if ($FilterTraceTargetKey.Parent) { $FilterTraceTargetKey = $FilterTraceTargetKey.Parent }
            $CellFolderArray = "Logical"
            $SourceVersionEventLength = $null
            continue
        }
        
        if ($ResultListCountField -eq 'AND' -or $ResultListCountField -eq 'OR' ) {
            if ($CellFolderArray -ne "Logical") { Throw "Unexpected logical operator" }
            $FilterTraceTargetKey.Children += , @{ Type = 'Logical'; Value = $FilterCountKeyFilter; Parent = $FilterTraceTargetKey }
            $CellFolderArray = "Column"
            $SourceVersionEventLength = $null
            continue
        }
                
        if ($CellFolderArray -eq 'Column') {
            $StackClientMessage = Receive-ItemFlagParent -Text $FilterCountKeyFilter
            $ContextFormatRecordsetSetting = Open-PatternStateCellKey -columnToken $StackClientMessage -grid $grid
            $StatusSizeDataIndex = $null
            $EntryModeTaskVersion = [string]
            if ($ContextFormatRecordsetSetting) { 
                $StatusSizeDataIndex = $ContextFormatRecordsetSetting.Name
                $EntryModeTaskVersion = $ContextFormatRecordsetSetting.ValueType
            }            
            $SourceVersionEventLength = @{ Type = 'Expression'; Column = $StatusSizeDataIndex; Operator = $null; Value = $null; Parent = $FilterTraceTargetKey; ColType = $EntryModeTaskVersion }
            $FilterTraceTargetKey.Children += , $SourceVersionEventLength
            $CellFolderArray = "Operator"
            continue

        }
        
        if ($NameProcessStatusMethod -contains $ResultListCountField -and $SourceVersionEventLength) {
            if ($CellFolderArray -ne 'Operator') { Throw "Unexpected operator" }
            if ($SourceVersionEventLength.ColType -ne [string] -and ($ResultListCountField -eq 'LIKE' -or $ResultListCountField -eq 'NOTLIKE')) { Throw "LIKE/NOTLIKE operators is not allowed for non-string columns" }    
            $SourceVersionEventLength.Operator = $ResultListCountField
            $CellFolderArray = "Value"
            continue
        }
        
        if ($CellFolderArray -eq 'Operator' -and $SourceVersionEventLength -and $ResultListCountField -ne 'AND' -and $ResultListCountField -ne 'OR') {
            $SourceOptionFile = 'LIKE'
            if ($SourceVersionEventLength.ColType -ne [string]) { $SourceOptionFile = '=' }
            $SourceVersionEventLength.Operator = $SourceOptionFile
            $SourceVersionEventLength.Value = Resolve-StateSizeVersion -value $FilterCountKeyFilter -type $SourceVersionEventLength.ColType
            $SourceVersionEventLength = $null
            $CellFolderArray = "Logical"
            continue
        }
        
        if ($CellFolderArray -eq 'Value' -and $SourceVersionEventLength) {
            $SourceVersionEventLength.Value = Resolve-StateSizeVersion -value $FilterCountKeyFilter -type $SourceVersionEventLength.ColType
            $SourceVersionEventLength = $null
            $CellFolderArray = "Logical"
            continue
        }
        
        if ($SourceVersionEventLength) {            
            $NodeRowMethodKey = $SourceVersionEventLength.Parent
            $NodeRowMethodKey.Children = $($NodeRowMethodKey.Children | Where-Object { -not [object]::ReferenceEquals($_, $SourceVersionEventLength) })
            $SourceVersionEventLength = $null
            $CellFolderArray = "Column"
            continue
        }

        Throw "Unexpected token: $FilterCountKeyFilter"
    }

    return $ArrayCommandCache
}

function Save-ValueResultNameProcess {
    param(
        [hashtable]$rootNode
    )

    function Unlock-InputStackPatternTime($children) {
        if (-not $children) { return $null }

        $LockResultIndex = @()
        $OffsetHandleLock = $true  
        $ListFormatIndex = 0

        while ($ListFormatIndex -lt $children.Count) {
            $CellCommandColumn = $children[$ListFormatIndex]
            $ProfileRowCount = $null

            if ($CellCommandColumn.Type -eq 'Expression' -and (Format-LevelKeyName $CellCommandColumn)) {
                $TimeChildSetting = $CellCommandColumn.Value
                $FileLevelQueuePath = $CellCommandColumn.ColType

                if (@([int], [long], [double], [bool]) -contains $FileLevelQueuePath) {                     
                }
                elseif ($FileLevelQueuePath -eq [datetime]) {
                    $TimeChildSetting = "#$($TimeChildSetting.ToString('yyyy-MM-dd HH:mm:ss'))#"
                }
                elseif ($CellCommandColumn.Operator -eq 'LIKE' -OR $CellCommandColumn.Operator -eq 'NOTLIKE') { $TimeChildSetting = "'%$TimeChildSetting%'" }
                else { $TimeChildSetting = "'$TimeChildSetting'" }

                $InputOptionEntry = Unlock-ProfileBufferSourceFilter -value $CellCommandColumn.Column
                if ($CellCommandColumn.Operator -eq 'NOTLIKE') { 
                    $ProfileRowCount = "NOT ($InputOptionEntry LIKE $TimeChildSetting)"
                }
                elseif ($FileLevelQueuePath -eq [bool]) {
                    if ($TimeChildSetting) { $ProfileRowCount = "$InputOptionEntry = TRUE" }
                    else { $ProfileRowCount = "($InputOptionEntry = FALSE) or ($InputOptionEntry IS NULL)" }
                }
                else {
                    $ProfileRowCount = "$InputOptionEntry $($CellCommandColumn.Operator) $TimeChildSetting"
                }
            }
            elseif ($CellCommandColumn.Type -eq 'Group') {
                $ProfileRowCount = Unlock-InputStackPatternTime($CellCommandColumn.Children)
                if ($ProfileRowCount -and -not $OffsetHandleLock) {                    
                    $ProfileRowCount = $null
                }
            }
            elseif ($CellCommandColumn.Type -eq 'Logical') {                
                $KeyBufferClient = $false
                if ($ListFormatIndex + 1 -lt $children.Count) {
                    $OptionParentRecordsetEvent = $children[$ListFormatIndex + 1]
                    $KeyBufferClient = Format-LevelKeyName $OptionParentRecordsetEvent
                }

                if (-not $OffsetHandleLock -and $KeyBufferClient) {
                    $ProfileRowCount = $CellCommandColumn.Value
                }
            }

            if ($ProfileRowCount) {
                $LockResultIndex += $ProfileRowCount
                $OffsetHandleLock = ($CellCommandColumn.Type -eq 'Logical')
            }

            $ListFormatIndex++
        }

        if ($LockResultIndex.Count -eq 0) { return $null }

        return '(' + ($LockResultIndex -join ' ') + ')'
    }

    function Format-LevelKeyName($node) {
        if (-not $node) { return $false }

        switch ($node.Type) {
            'Expression' { return ($node.Column -and $node.Operator -and ($node.Value -or $node.Value -is [bool])) }
            'Group' {
                foreach ($ValueHandleFilter in $node.Children) {
                    if (Format-LevelKeyName $ValueHandleFilter) { return $true }
                }
                return $false
            }
            default { return $false }
        }
    }

    $FolderQueryDateSize = Unlock-InputStackPatternTime($rootNode.Children)
    
    if ($FolderQueryDateSize -match '^\((.*)\)$') { $FolderQueryDateSize = $matches[1] }

    return $FolderQueryDateSize
}

function Open-PatternStateCellKey {
    param(
        [string]$columnToken,
        [System.Windows.Forms.DataGridView]$grid
    )

    $CacheLogTargetFile = $grid.Columns | Where-Object { $_.Visible }

    if ($columnToken -match '^\d+$') {        
        $FileSourceOutput = [int]$columnToken
        foreach ($OptionThreadOffset in $CacheLogTargetFile) {
            if ($OptionThreadOffset.DisplayIndex + 1 -eq $FileSourceOutput) { return $OptionThreadOffset }
        }
    }
    else {        
        foreach ($OptionThreadOffset in $CacheLogTargetFile) {
            if ($OptionThreadOffset.Name -ieq $columnToken -or $OptionThreadOffset.HeaderText -ieq $columnToken) { return $OptionThreadOffset }
        }
    }

    return $null
}

function Unlock-ProfileBufferSourceFilter($value) {
    if (-not $value) { return "" }

    $TokenCellReport = $value
    
    $TokenCellReport = $TokenCellReport.Replace("'", "''")
    
    $TokenCellReport = $TokenCellReport.Replace("[", "[[]")    
    $TokenCellReport = $TokenCellReport.Replace("#", "[#]")
    $TokenCellReport = $TokenCellReport.Replace("%", "[%]")
    $TokenCellReport = $TokenCellReport.Replace("_", "[_]")
    $TokenCellReport = $TokenCellReport.Replace("*", "[*]")

    return $TokenCellReport
}
function Save-FileBufferRangeRecordset {
    param(
        [int]$Total,
        [string]$Label = "",
        [boolean]$canStop = $false,
        [int]$ThrottlePercent = 5  
    )

    $RowSourceCommandIndex = $script:FolderCacheNodeRow.form
    
    $PathStateDate = if ($canStop) { 120 } else { 90 }
    $form = New-Object System.Windows.Forms.Form
    $form.Text = ""
    $form.Size = New-Object System.Drawing.Size(300, $PathStateDate)
    $form.StartPosition = [System.Windows.Forms.FormStartPosition]::Manual
    $form.FormBorderStyle = [System.Windows.Forms.FormBorderStyle]::FixedDialog
    $form.ControlBox = $false    
    $form.ShowInTaskbar = $false

    $form.Top = $RowSourceCommandIndex.Top + [int](($RowSourceCommandIndex.Height - $form.Height) / 2)
    $form.Left = $RowSourceCommandIndex.Left + [int](($RowSourceCommandIndex.Width - $form.Width) / 2)
    
    $TraceModeData = New-Object System.Windows.Forms.Label
    $TraceModeData.AutoSize = $true
    $TraceModeData.Location = New-Object System.Drawing.Point(20, 15)
    $TraceModeData.Text = $Label
    
    $InputCellDataVersion = New-Object System.Windows.Forms.ProgressBar
    $InputCellDataVersion.Minimum = 0
    $InputCellDataVersion.Maximum = 100
    $InputCellDataVersion.Value = 0
    $InputCellDataVersion.Step = 1
    $InputCellDataVersion.Style = "Continuous"
    $InputCellDataVersion.Size = New-Object System.Drawing.Size(260, 20)
    $InputCellDataVersion.Location = New-Object System.Drawing.Point(20, 35)
    
    $LevelHandleSizeDestination = New-Object System.Windows.Forms.Label
    $LevelHandleSizeDestination.AutoSize = $true
    $LevelHandleSizeDestination.Location = New-Object System.Drawing.Point(130, 60)
    $LevelHandleSizeDestination.Text = "0 %"
    
    if ($canStop) {
        $ParamConfigTable = New-Object System.Windows.Forms.Button
        $ParamConfigTable.Text = "Cancel"
        $ParamConfigTable.Width = 80
        $ParamConfigTable.Height = 25
        $ParamConfigTable.Location = New-Object System.Drawing.Point(($InputCellDataVersion.Right - $ParamConfigTable.Width), ($form.Height - $ParamConfigTable.Height - 20))
        $ParamConfigTable.Add_Click({ 
                param($s, $e)

                $RecordDestinationColumn = $s.Parent.Tag
                $s.Text = "Cancelling..."
                $s.Enabled = $false
                $RecordDestinationColumn.IsCanceled = $true
            })
        $form.Controls.Add($ParamConfigTable)
    }

    $form.Controls.Add($TraceModeData)
    $form.Controls.Add($InputCellDataVersion)
    $form.Controls.Add($LevelHandleSizeDestination)


    $RowSourceCommandIndex.Enabled = $false
    
    $GroupNodeDestination = New-Object PSObject
    $GroupNodeDestination | Add-Member -MemberType NoteProperty -Name "Total" -Value $Total
    $GroupNodeDestination | Add-Member -MemberType NoteProperty -Name "Form" -Value $form
    $GroupNodeDestination | Add-Member -MemberType NoteProperty -Name "ProgressBar" -Value $InputCellDataVersion
    $GroupNodeDestination | Add-Member -MemberType NoteProperty -Name "PercentLabel" -Value $LevelHandleSizeDestination
    $GroupNodeDestination | Add-Member -MemberType NoteProperty -Name "ThrottlePercent" -Value $ThrottlePercent
    $GroupNodeDestination | Add-Member -MemberType NoteProperty -Name "CurrentValue" -Value 0
    $GroupNodeDestination | Add-Member -MemberType NoteProperty -Name "IsCanceled" -Value $false
    $GroupNodeDestination | Add-Member -MemberType NoteProperty -Name "LastPercent" -Value 0
    
    $EventCommandLevel = {
        param($Value)
        $this.CurrentValue = $Value

        if ($this.Total -eq 0) { return }   

        $ValueFolderLimitArray = [math]::Round(($this.CurrentValue / $this.Total) * 100)
        if ($ValueFolderLimitArray -gt 100) { $ValueFolderLimitArray = 100 }

        if (-not $this.LastPercent) { $this.LastPercent = 0 }
        
        if (($ValueFolderLimitArray - $this.LastPercent) -ge $this.ThrottlePercent -or $ValueFolderLimitArray -eq 100) {
            $this.ProgressBar.Value = $ValueFolderLimitArray
            $this.PercentLabel.Text = "$ValueFolderLimitArray %"
            [System.Windows.Forms.Application]::DoEvents()

            $this.LastPercent = $ValueFolderLimitArray
        }
    }
    $GroupNodeDestination | Add-Member -MemberType ScriptMethod -Name "Update" -Value $EventCommandLevel
    
    $FieldColumnNode = {
        $RecordsetOptionClient = $script:FolderCacheNodeRow.form
        $RecordsetOptionClient.Enabled = $true
        $this.Form.Close()
        $this.Form.Dispose()
    }
    $GroupNodeDestination | Add-Member -MemberType ScriptMethod -Name "Close" -Value $FieldColumnNode

    $form.Tag = $GroupNodeDestination

    $form.Show($RowSourceCommandIndex)
    $form.Refresh()
    
    return $GroupNodeDestination
}
function Resize-MethodCacheValueTarget {
    param (
        [System.Windows.Forms.DataGridView]$grid
    )

    $StatusFormatOutputEntry = New-Object System.Windows.Forms.OpenFileDialog
    $StatusFormatOutputEntry.Filter = "CSV files (*.csv)|*.csv"
    if ($StatusFormatOutputEntry.ShowDialog() -ne 'OK') { return }
    
    $SessionLimitSetting = $false
    if ((Unlock-EventValueQueue -grid $grid) -gt 0) {
        $ActionTypeTrace = [System.Windows.Forms.MessageBox]::Show(
            "Do you want to clear the grid before importing?",
            "Import Options",
            [System.Windows.Forms.MessageBoxButtons]::YesNo,
            [System.Windows.Forms.MessageBoxIcon]::Question
        )

        if ($ActionTypeTrace -eq 'Yes') { $SessionLimitSetting = $true }
    }

    try {
        $PathDriverRecordType = @(Import-Csv -Path $StatusFormatOutputEntry.FileName -Delimiter ";") 

        if ($PathDriverRecordType.Count -eq 0) {
            Unlock-ObjectNodePattern "File is empty"      
            return
        }

        $EngineFilterType = Save-FileBufferRangeRecordset -Total $PathDriverRecordType.Count -Label "Importing..." -canStop $true 
        $ParentRowDateOption = Compress-TokenInputHandleIndex -grid $grid -data $PathDriverRecordType -clearGrid $SessionLimitSetting -pb $EngineFilterType
        $EngineFilterType.Close()

        if ($ParentRowDateOption -is [bool] -and $ParentRowDateOption -eq $false) { return }

        if (-not $ParentRowDateOption) {
            Unlock-ObjectNodePattern "No data was imported"
            return
        }

        Unlock-ObjectNodePattern "Imported $ParentRowDateOption rows from file: $($StatusFormatOutputEntry.FileName)"
    }
    catch {
        $grid.ResumeLayout()
        Hide-ObjectFormatBufferOption "CSV export error:`n$($_.Exception.Message)"
    }
}

function Compress-TokenInputHandleIndex {
    param (
        [System.Windows.Forms.DataGridView]$grid,
        [object[]]$data,
        [boolean]$clearGrid = $false,
        [psobject]$pb
    )

    if ($clearGrid) { Copy-EntryRecordFolder -grid $grid | Out-Null }

    if (-not $data -or $data.Count -eq 0) { return 0 }
    
    $FileThreadListLock = @( $data[0] | Get-Member -MemberType NoteProperty | ForEach-Object { $_.Name.ToLower() } )
    
    $StackDriverVersionSource = @{}
    $QueueFilterValue = @{}
    for ($ActionIndexHeader = 0; $ActionIndexHeader -lt $grid.Columns.Count; $ActionIndexHeader++) {
        $KeyDataMethodSetting = [string]$grid.Columns[$ActionIndexHeader].HeaderText.ToLower()
        if ($FileThreadListLock -contains $KeyDataMethodSetting) { 
            $StackDriverVersionSource[$KeyDataMethodSetting] = $grid.Columns[$ActionIndexHeader].Name 
            $QueueFilterValue[$grid.Columns[$ActionIndexHeader].Name ] = $grid.Columns[$ActionIndexHeader].ValueType
        }
    }

    $IndexStreamClientTrace = $grid.DataSource.DataSource.Copy()

    $ValueTraceDataId = 0
    $GroupParentSource = 0

    foreach ($TraceActionDriverHeader in $data) {
        $ValueTraceDataId++

        $FormatOffsetRow = $IndexStreamClientTrace.NewRow()
    
        $GroupArrayIndexFolder = $true
        $SessionReportCountToken = $TraceActionDriverHeader.PSObject.Properties
        foreach ($StateHandleDateParam in $SessionReportCountToken) {
            $TimeDestinationTaskPath = $StateHandleDateParam.name.ToLower()
            if (-not $StackDriverVersionSource.ContainsKey($TimeDestinationTaskPath)) { continue }
            $ParamObjectType = $StackDriverVersionSource[$TimeDestinationTaskPath]
            $LengthOptionResultFormat = $QueueFilterValue[$ParamObjectType]

            $CellValuePath = $StateHandleDateParam.value

            if ($null -eq $CellValuePath) { $CellValuePath = [System.DBNull]::Value }
            else {
                try {
                    if ($LengthOptionResultFormat -eq [datetime]) { $CellValuePath = [datetime]::Parse($CellValuePath) } 
                    elseif ($LengthOptionResultFormat -ne [string]) { $CellValuePath = [System.Convert]::ChangeType($CellValuePath, $LengthOptionResultFormat) }
                }
                catch { $CellValuePath = [System.DBNull]::Value }
            }

            $FormatOffsetRow[$ParamObjectType] = $CellValuePath
            if (-not [System.DBNull]::Value.Equals($CellValuePath)) { $GroupArrayIndexFolder = $false }
        } 

        if (-not $GroupArrayIndexFolder) {
            $IndexStreamClientTrace.Rows.Add($FormatOffsetRow)
            $GroupParentSource++
        }

        if (-not $pb) { continue }
        $pb.Update($ValueTraceDataId)
        if ($pb.IsCanceled) { return $false }
    }

    $grid.DataSource.DataSource = $IndexStreamClientTrace
    return $GroupParentSource
}
function Step-FilterValueKeyArray {
    param (
        [System.Windows.Forms.DataGridView]$grid,
        [string]$fileName = "data.csv"
    )

    $BufferTargetFolder = New-Object System.Windows.Forms.SaveFileDialog
    $BufferTargetFolder.Filter = "CSV files (*.csv)|*.csv"
    $BufferTargetFolder.FileName = $fileName
    if ($BufferTargetFolder.ShowDialog() -ne 'OK') { return }

    try {
        $OutputDriverRow = Save-FileBufferRangeRecordset -Total $grid.DataSource.Count -Label "Saving..." -canStop $true
        $ValueStateName = Receive-FilterSizeRow -grid $grid -pb $OutputDriverRow

        if ($ValueStateName -is [bool] -and $ValueStateName -eq $false) { 
            $OutputDriverRow.Close()
            return 
        }

        $ValueStateName | Export-Csv -Path $BufferTargetFolder.FileName -Encoding UTF8 -NoTypeInformation -Delimiter ";"
        $OutputDriverRow.Close()

        Unlock-ObjectNodePattern "File saved: $($BufferTargetFolder.FileName)"
    }
    catch {
        $OutputDriverRow.Close()
        Hide-ObjectFormatBufferOption "CSV export error:`n$($_.Exception.Message)"
    }
}
function Mount-EntryTypeMethod {
    param (
        [System.Windows.Forms.DataGridView]$Grid,
        [System.Windows.Forms.ToolStripItem[]]$ContextMenuItems = @(),
        [string]$DefaulExportFileName
    )
    
    $NameConfigErrorRecordset = New-Object System.Windows.Forms.ContextMenuStrip

    foreach ($CountDestinationName in $ContextMenuItems) {
        $NameConfigErrorRecordset.Items.Add($CountDestinationName) | Out-Null
    }
    
    $StatusTypeFolder = New-Object System.Windows.Forms.ToolStripMenuItem "Export to file"
    $StatusTypeFolder.Add_Click({
            param($s, $e)

            $TypeTokenVersionMethod = $s.Owner  
            $StateObjectClient = $TypeTokenVersionMethod.SourceControl
            Step-FilterValueKeyArray -grid $StateObjectClient -fileName $StateObjectClient.Tag.defaulExportFileName | Out-Null
        }) | Out-Null
    $NameConfigErrorRecordset.Items.Add($StatusTypeFolder) | Out-Null
    
    $DateClientId = New-Object System.Windows.Forms.ToolStripMenuItem "Import from file"
    $DateClientId.Add_Click({ 
            param($s, $e)

            $DataThreadResult = $s.Owner  
            $StreamOptionFilter = $DataThreadResult.SourceControl
            Resize-MethodCacheValueTarget -grid $StreamOptionFilter | Out-Null
        }) | Out-Null
    $NameConfigErrorRecordset.Items.Add($DateClientId) | Out-Null

    $grid.ContextMenuStrip = $NameConfigErrorRecordset
}
function Pop-TimeLevelContextFilter {
    param (
        [System.Windows.Forms.DataGridView]$grid,
        [string]$checkboxColumn
    )

    if (-not $checkboxColumn) { return }

    $grid.add_CellPainting({
            param($s, $e)

            if ($e.ColumnIndex -ne -0) { return }
            $ProfileHandleChildPath = $s.Columns[$e.ColumnIndex]
            $SourceLimitHeaderVersion = $ProfileHandleChildPath.Tag.columnName   

            $e.PaintBackground($e.ClipBounds, $true)
                
            $FilterBufferIdIndex = $false

            if ($e.RowIndex -eq -1) { 
                $BufferSettingCount = $true
                $CellTaskResult = $true
                $ValuePatternTrace = $s.DataSource.DataSource
                foreach ($CountFieldLock in $ValuePatternTrace.Rows) {
                    if ($CountFieldLock[$SourceLimitHeaderVersion] -eq $true) { $CellTaskResult = $false }
                    else { $BufferSettingCount = $false }
                }

                if ($BufferSettingCount) { $FilterBufferIdIndex = $true }
                elseif ($CellTaskResult) { $FilterBufferIdIndex = $false }
                else { $FilterBufferIdIndex = $null }
                $ProfileHandleChildPath.Tag.checkState = $FilterBufferIdIndex 
            }
            else { 
                $InputFormatNodeParam = $s.Rows[$e.RowIndex].DataBoundItem[$SourceLimitHeaderVersion]
                if (-not [System.DBNull]::Value.Equals($InputFormatNodeParam)) { $FilterBufferIdIndex = [bool]$InputFormatNodeParam } else { $FilterBufferIdIndex = $false }
            }

            $StackTypeFieldBuffer = [Windows.Forms.ButtonState]::Normal 
            if ($FilterBufferIdIndex) { $StackTypeFieldBuffer = [Windows.Forms.ButtonState]::Checked }
            
            $DateTimeDriver = 14
            $KeyArrayLock = $e.CellBounds.X + ($e.CellBounds.Width - $DateTimeDriver) / 2
            $SizeCellSession = $e.CellBounds.Y + ($e.CellBounds.Height - $DateTimeDriver) / 2
            $MethodQueryKeyChild = New-Object Drawing.Rectangle([int]$KeyArrayLock, [int]$SizeCellSession, $DateTimeDriver, $DateTimeDriver)

            [Windows.Forms.ControlPaint]::DrawCheckBox($e.Graphics, $MethodQueryKeyChild, $StackTypeFieldBuffer)

            if ($null -eq $FilterBufferIdIndex) {
                $ObjectScriptDestination = $MethodQueryKeyChild
                $ObjectScriptDestination.Inflate(-3, -3)
                $e.Graphics.FillRectangle([Drawing.Brushes]::Gray, $ObjectScriptDestination)
            }

            $e.Handled = $true
        })

    $grid.add_CellClick({
            param($s, $e)
            
            if ($e.ColumnIndex -ne -0) { return }

            $BufferCacheColumnChild = $s.Columns[$e.ColumnIndex]
            $StateColumnRange = $BufferCacheColumnChild.Tag.columnName
            $ActionCountSizeScript = $s.DataSource.DataSource

            $IndexFilterCacheDate = $false

            if ($e.RowIndex -eq -1) {                
                $IndexFilterCacheDate = $BufferCacheColumnChild.Tag.checkState
                $LogIndexProfile = -not $IndexFilterCacheDate
                $BufferCacheColumnChild.Tag.checkState = $LogIndexProfile
                foreach ($ListProfileFieldDate in $ActionCountSizeScript.rows) {
                    $ListProfileFieldDate[$StateColumnRange] = $LogIndexProfile
                } 

                $s.Invalidate()
            }
            else {                
                $TypeFormatStreamDate = $s.Rows[$e.RowIndex].DataBoundItem
                $SizeDestinationOptionThread = $TypeFormatStreamDate[$StateColumnRange]
                if (-not [System.DBNull]::Value.Equals($SizeDestinationOptionThread)) { $IndexFilterCacheDate = [bool]$SizeDestinationOptionThread } else { $IndexFilterCacheDate = $false }
                $TypeFormatStreamDate[$StateColumnRange] = -not $IndexFilterCacheDate
                $s.InvalidateCell($e.ColumnIndex, -1)
            }

            $s.InvalidateCell($e.ColumnIndex, $e.RowIndex)
        })

    $grid.add_RowPrePaint({
            param($s, $e)

            $RowHandleContext = $s.Columns[0]
            $EventListTaskProcess = $RowHandleContext.Tag.columnName
            $QueryStatusFilter = $s.Rows[$e.RowIndex].DataBoundItem
            $DataEntryRangeSession = $QueryStatusFilter[$EventListTaskProcess]
            $RowTokenStatusList = $false
            if (-not [System.DBNull]::Value.Equals($DataEntryRangeSession)) { $RowTokenStatusList = [bool]$DataEntryRangeSession } else { $RowTokenStatusList = $false }
            
            if (-not $RowTokenStatusList) { $s.Rows[$e.RowIndex].DefaultCellStyle.ForeColor = [System.Drawing.Color]::Gray }
            else { $s.Rows[$e.RowIndex].DefaultCellStyle.ForeColor = [System.Drawing.SystemColors]::WindowText }
        })


}
function Join-BufferHeaderChild {
    param (
        [System.Windows.Forms.DataGridView]$Grid,
        [System.Windows.Forms.DataGridViewColumn[]]$Columns,
        [string]$CheckboxColumn
    )
    
    $EnginePathData = New-Object System.Data.DataTable

    if ($CheckboxColumn) {
        $OutputOffsetProfileFormat = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
        $OutputOffsetProfileFormat.HeaderText = $CheckboxColumn
        $OutputOffsetProfileFormat.FillWeight = 10
        $OutputOffsetProfileFormat.Tag = @{
            columnName = $CheckboxColumn
            checkState = $null
        }
        $OutputOffsetProfileFormat.Name = $CheckboxColumn
        $OutputOffsetProfileFormat.ValueType = [bool]
        $EnginePathData.Columns.Add($CheckboxColumn, [bool]) | Out-Null
        $grid.Columns.Add($OutputOffsetProfileFormat) | Out-Null
    }
        
    foreach ($StatusPatternErrorObject in $Columns) {
        $StatusPatternErrorObject.DataPropertyName = $StatusPatternErrorObject.Name
        $SourceListKeyCommand = [string]
        if ($StatusPatternErrorObject.ValueType) { $SourceListKeyCommand = $StatusPatternErrorObject.ValueType }
        $EnginePathData.Columns.Add($StatusPatternErrorObject.Name, $SourceListKeyCommand) | Out-Null 
        $grid.Columns.Add($StatusPatternErrorObject) | Out-Null
    }

    $NameEntryRecordset = New-Object System.Windows.Forms.BindingSource
    $NameEntryRecordset.DataSource = $EnginePathData
    $grid.DataSource = $NameEntryRecordset
}
function Stop-BufferTypeSource {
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

    $CacheFileStack = New-Object System.Windows.Forms.DataGridView
    $CacheFileStack.Tag = @{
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

    $NameThreadModeState = $Container.ClientSize.Width - $ModeProcessLimitDriver - $SourceStateStack

    $SettingValueDestination = $PaddingTop
    if ($headerLabelText) {
        $StatusValueFormatTime = New-Object System.Windows.Forms.Label
        $StatusValueFormatTime.Text = $HeaderLabelText
        $StatusValueFormatTime.Top = $PaddingTop
        $StatusValueFormatTime.Left = $PaddingLeft
        $StatusValueFormatTime.Height = $HeaderLabelHeight
        $StatusValueFormatTime.Width = if ($HeaderLabelWidth) { $HeaderLabelWidth } else { $NameThreadModeState }
        $StatusValueFormatTime.Anchor = "Top, Left"
        $CacheFileStack.Tag.lbGridHeader = $StatusValueFormatTime
        $container.Controls.Add($StatusValueFormatTime) | Out-Null
        $SettingValueDestination = $StatusValueFormatTime.Bottom

        if ($HeaderLabelTooltip) {
            $QueryPathItem = New-Object System.Windows.Forms.ToolTip
            $QueryPathItem.SetToolTip($StatusValueFormatTime, $HeaderLabelTooltip)
            $QueryPathItem.IsBalloon = $true
        }
    }

    Show-KeyGroupEvent -Container $container -Buttons $Buttons -PaddingRight $PaddingRight -PaddingTop $PaddingTop | Out-Null

    $CacheFileStack.AutoGenerateColumns = $false

    $CacheFileStack.Top = $SettingValueDestination
    $CacheFileStack.Left = $PaddingLeft
    $CacheFileStack.Height = if ($Height) { $height } else { $Container.ClientSize.Height - $SettingValueDestination - $PaddingBottom }
    $CacheFileStack.Width = if ($width) { $width } else { $NameThreadModeState }
    $CacheFileStack.ReadOnly = $ReadOnly
    $CacheFileStack.SelectionMode = $SelectionMode
    $CacheFileStack.MultiSelect = $MultiSelect
    $CacheFileStack.AllowUserToAddRows = $false
    $CacheFileStack.AutoSizeRowsMode = $AutoSizeRowsMode
    $CacheFileStack.AutoSizeColumnsMode = $AutoSizeColumnsMode
    $CacheFileStack.Anchor = $Anchor
    $CacheFileStack.RowHeadersVisible = $RowHeadersVisible
    $CacheFileStack.Add_KeyDown({
            param($s, $e)

            if ($s.Tag.onKeyDown) {
                $ReportEntryContextParam = & $s.Tag.onKeyDown $s $e
                if ($ReportEntryContextParam -is [bool] -and $ReportEntryContextParam -eq $false) { return }
            }

            if ($e.KeyCode -eq [System.Windows.Forms.Keys]::Back) {
                $CellFolderMethod = $s.Tag.txtFilter
                if ($CellFolderMethod.Text.Length -le 0) { return }
                
                $CellFolderMethod.Text = $CellFolderMethod.Text.Substring(0, $CellFolderMethod.Text.Length - 1)
                $CellFolderMethod.SelectionStart = $CellFolderMethod.Text.Length
                $CellFolderMethod.SelectionLength = 0
                
            }
            elseif ($e.KeyCode -eq [System.Windows.Forms.Keys]::Escape) { 
                $CommandNodeItem = $s.Tag.panelSearch
                $SizeReportOption = $s.Tag.txtSearch
                if ($CommandNodeItem.Visible) {
                    $CommandNodeItem.Visible = $false
                    $SizeReportOption.Text = ""
                    $NameOutputKeyVersion = $SizeReportOption.Tag
                    Remove-TaskStackQueueHandle -grid $NameOutputKeyVersion -cell $null | Out-Null
                    return
                }

                $CellFolderMethod = $s.Tag.txtFilter
                $CellFolderMethod.Text = ""
            }
            elseif ($e.Control -and $e.KeyCode -eq [System.Windows.Forms.Keys]::F) {
                $CommandNodeItem = $s.Tag.panelSearch
                $SizeReportOption = $s.Tag.txtSearch
                
                if ($CommandNodeItem.Visible) {
                    $CommandNodeItem.Visible = $false
                    $SizeReportOption.Text = ""
                    return
                }
                
                $CommandNodeItem.Visible = $true
                $SizeReportOption.Focus()      
            }
            elseif ($e.KeyCode -eq 'Delete' -and -not $e.Control -and -not $e.Alt -and -not $e.Shift) {
                $HandleItemGroupDestination = $s.DataSource.DataSource
                if ($s.SelectedRows.Count -eq $HandleItemGroupDestination.Rows.Count) {                    
                    $HandleItemGroupDestination.Rows.Clear()
                    $e.SuppressKeyPress = $true
                    return
                }
            } 
        }) | Out-Null

    $CacheFileStack.Add_KeyPress({
            param($s, $e)

            if ($s.Tag.onKeyPress) {
                $KeyPatternTarget = & $s.Tag.onKeyPress $s $e
                if ($KeyPatternTarget -is [bool] -and $KeyPatternTarget -eq $false) { return }
            }
            
            if ([char]::IsControl($e.KeyChar)) { return }

            $VersionRangeFlagOutput = $s.Tag.txtFilter
            $VersionRangeFlagOutput.Text += $e.KeyChar
            
            $VersionRangeFlagOutput.SelectionStart = $VersionRangeFlagOutput.Text.Length
            $VersionRangeFlagOutput.SelectionLength = 0
        }) | Out-Null
    
    $CacheFileStack.Add_PreviewKeyDown({
            param($s, $e)
            if ($s.Tag.onPreviewKeyDown) { & $s.Tag.onPreviewKeyDown $s $e }
        })

    $CacheFileStack.Add_CellClick({
            param($s, $e)
            if ($s.Tag.onCellClick) { & $s.Tag.onCellClick $s $e }
        }) | Out-Null
    
    $CacheFileStack.Add_CellDoubleClick({
            param($s, $e)
            if ($s.Tag.onCellDoubleClick) { & $s.Tag.onCellDoubleClick $s $e }
        }) | Out-Null

    $CacheFileStack.Add_MouseDown({
            param($s, $e)
            if ($e.Button -eq [System.Windows.Forms.MouseButtons]::Right) {
                $FolderValueInput = $s.HitTest($e.X, $e.Y)
                if ($FolderValueInput.RowIndex -lt 0) { return }
                
                $FilterSourceType = $s.Rows[$FolderValueInput.RowIndex]
                if ($FilterSourceType.Selected) { return }

                $s.ClearSelection()
                $FilterSourceType.Selected = $true
                $s.CurrentCell = $FilterSourceType.Cells[0]
             }
        })

    Pop-TimeLevelContextFilter -Grid $CacheFileStack -checkboxColumn $CheckboxColumn | Out-Null
    Join-BufferHeaderChild -Grid $CacheFileStack -Columns $Columns -CheckboxColumn $CheckboxColumn | Out-Null
    Mount-EntryTypeMethod -Grid $CacheFileStack -ContextMenuItems $ContextMenuItems -DefaulExportFileName $DefaulExportFileName | Out-Null

    $container.Controls.Add($CacheFileStack) | Out-Null

    Format-ScriptReportSession -container $container -Grid $CacheFileStack | Out-Null
    Start-OffsetRecordsetOption -container $container -Grid $CacheFileStack | Out-Null
   
    return $CacheFileStack
}
$script:TaskDataResultId = $false
function Split-FileFilterCommand {
    param (
        [System.Windows.Forms.Form]$form,
        [System.Windows.Forms.Control]$container
    )

    $DataRecordsetListCount = Update-LevelBufferValuePattern

    $HeaderStreamValueId = { 
        Test-TokenChildOffsetTable -form $form -mode "edit" | Out-Null 
    }

    $SizeProcessTypeRow = {
        if ($_.KeyCode -eq [System.Windows.Forms.Keys]::Insert) { Test-TokenChildOffsetTable -form $form -mode "add" | Out-Null }
        elseif ($_.KeyCode -eq [System.Windows.Forms.Keys]::Enter) { 
            Test-TokenChildOffsetTable -form $form -mode "edit" | Out-Null 
            $_.SuppressKeyPress = $true
        }
    }


    $FieldSourceMethodName = @(
        @{ 
            "type"    = "button"
            "name"    = "Add"
            "width"   = 60
            "height"  = $MethodTargetStatus + 2 
            "onClick" = { Test-TokenChildOffsetTable -form $form -mode "add" | Out-Null }
        },

        @{ 
            "type"    = "button"
            "name"    = "Edit"
            "width"   = 60
            "height"  = $MethodTargetStatus + 2 
            "onClick" = { Test-TokenChildOffsetTable -form $form -mode "edit" | Out-Null }
        },

        @{ 
            "type"    = "button"
            "name"    = "Remove"
            "width"   = 60
            "height"  = $MethodTargetStatus + 2 
            "onClick" = { 
                Group-HeaderSizeDate | Out-Null 
                $script:ArrayValueDriver.session.unsaved = $true
            }
        }
    )

    $QueueArraySize = Stop-BufferTypeSource `
        -Container $container `
        -Columns $DataRecordsetListCount `
        -Buttons $FieldSourceMethodName `
        -Height ($container.ClientSize.Height - 320) `
        -HeaderLabelHeight $MethodTargetStatus `
        -HeaderLabelWidth 100 `
        -PaddingTop $LogGroupValue `
        -PaddingBottom $TargetFolderEngine `
        -PaddingLeft $ModeProcessLimitDriver `
        -PaddingRight $SourceStateStack `
        -HeaderLabelText "Search Patterns:" `
        -HeaderLabelTooltip "Regex patterns to search. Can be for file names or for content search" `
        -ReadOnly $true `
        -MultiSelect $true `
        -CheckboxColumn "Selected" `
        -DefaulExportFileName "patterns.csv" `
        -OnKeyDown $SizeProcessTypeRow `
        -OnCellDoubleClick $HeaderStreamValueId

    $script:FolderCacheNodeRow.gridSearchPatterns = $QueueArraySize


    return $QueueArraySize
}

function Update-LevelBufferValuePattern {
    $CellFlagKeyThread = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
    $CellFlagKeyThread.Name = "Type"
    $CellFlagKeyThread.HeaderText = "Type"
    $CellFlagKeyThread.FillWeight = 20
    $CellFlagKeyThread.ReadOnly = $true
    $CellFlagKeyThread.DefaultCellStyle.WrapMode = [System.Windows.Forms.DataGridViewTriState]::True
    
    $LevelSessionType = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
    $LevelSessionType.Name = "Pattern"
    $LevelSessionType.HeaderText = "Pattern"
    $LevelSessionType.FillWeight = 140
    $LevelSessionType.ReadOnly = $true
    $LevelSessionType.DefaultCellStyle.WrapMode = [System.Windows.Forms.DataGridViewTriState]::True
    $LevelSessionType.DefaultCellStyle.Font = New-Object System.Drawing.Font("Courier New", 9)

    $ScriptVersionTraceArray = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
    $ScriptVersionTraceArray.Name = "Desc"
    $ScriptVersionTraceArray.HeaderText = "Desc"
    $ScriptVersionTraceArray.FillWeight = 40
    $ScriptVersionTraceArray.ReadOnly = $true
    $ScriptVersionTraceArray.DefaultCellStyle.WrapMode = [System.Windows.Forms.DataGridViewTriState]::True

    $OptionGroupColumn = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
    $OptionGroupColumn.Name = "IncludedMasks"
    $OptionGroupColumn.HeaderText = "Included masks"
    $OptionGroupColumn.FillWeight = 40
    $OptionGroupColumn.Visible = $false
    $OptionGroupColumn.ReadOnly = $true
    $OptionGroupColumn.DefaultCellStyle.WrapMode = [System.Windows.Forms.DataGridViewTriState]::True

    $ProcessProfileOption = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
    $ProcessProfileOption.Name = "ExcludedMasks"
    $ProcessProfileOption.HeaderText = "Excluded masks"
    $ProcessProfileOption.FillWeight = 40
    $ProcessProfileOption.Visible = $false
    $ProcessProfileOption.ReadOnly = $true
    $ProcessProfileOption.DefaultCellStyle.WrapMode = [System.Windows.Forms.DataGridViewTriState]::True

    $IndexProcessLength = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
    $IndexProcessLength.Name = "MaxContentLength"
    $IndexProcessLength.HeaderText = "Max content Length"
    $IndexProcessLength.FillWeight = 20
    $IndexProcessLength.Visible = $false
    $IndexProcessLength.ReadOnly = $true
    $IndexProcessLength.DefaultCellStyle.WrapMode = [System.Windows.Forms.DataGridViewTriState]::True

    $FieldTargetKeyRow = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
    $FieldTargetKeyRow.Name = "MinFileSize"
    $FieldTargetKeyRow.HeaderText = "Min file size"
    $FieldTargetKeyRow.FillWeight = 20
    $FieldTargetKeyRow.Visible = $false
    $FieldTargetKeyRow.ReadOnly = $true
    $FieldTargetKeyRow.DefaultCellStyle.WrapMode = [System.Windows.Forms.DataGridViewTriState]::True
    
    $SizeErrorStatus = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
    $SizeErrorStatus.Name = "MaxFileSize"
    $SizeErrorStatus.HeaderText = "Max file size"
    $SizeErrorStatus.FillWeight = 20
    $SizeErrorStatus.Visible = $false
    $SizeErrorStatus.ReadOnly = $true
    $SizeErrorStatus.DefaultCellStyle.WrapMode = [System.Windows.Forms.DataGridViewTriState]::True

    return $($CellFlagKeyThread, $LevelSessionType, $ScriptVersionTraceArray, $OptionGroupColumn, $ProcessProfileOption, $IndexProcessLength, $FieldTargetKeyRow, $SizeErrorStatus)
}

function Test-TokenChildOffsetTable {
    param (
        [System.Windows.Forms.Form]$form,   
        [string]$mode)

    $DataIndexStream = $script:FolderCacheNodeRow.gridSearchPatterns

    $OutputLimitProfileSource = $DataIndexStream.CurrentRow

    $ActionChildEngineProfile = New-Object System.Windows.Forms.Form
    $ActionChildEngineProfile.Tag = @{
        mode       = $mode
        currentRow = $OutputLimitProfileSource
    }
    $ActionChildEngineProfile.Text = if ($mode -eq "add") { "Add Pattern" } else { "Edit Pattern" }
    $ActionChildEngineProfile.StartPosition = "CenterParent"
    $ActionChildEngineProfile.Width = 550
    $ActionChildEngineProfile.Height = 610
    $ActionChildEngineProfile.MinimumSize = "250,420"
    $ActionChildEngineProfile.KeyPreview = $true
    $ActionChildEngineProfile.Add_KeyDown({ if ($_.KeyCode -eq [System.Windows.Forms.Keys]::Escape) { $this.Close() } })

    $LockDriverSizeLimit = $ActionChildEngineProfile.ClientSize.Width - $ModeProcessLimitDriver - $SourceStateStack
    
    $ParamTraceQuery = New-Object System.Windows.Forms.Label
    $ParamTraceQuery.Name = "lbSearchPatternType"
    $ParamTraceQuery.Text = "Pattern Type*:"
    $ParamTraceQuery.Top = $LogGroupValue
    $ParamTraceQuery.Left = $ModeProcessLimitDriver
    $ParamTraceQuery.Height = $MethodTargetStatus
    $ParamTraceQuery.Width = $LockDriverSizeLimit
    $ParamTraceQuery.AutoEllipsis = $true
    $ParamTraceQuery.Anchor = "Top, Left, Right"
    $ActionChildEngineProfile.Controls.Add($ParamTraceQuery)

    $ColumnSessionDestinationResult = New-Object System.Windows.Forms.ComboBox
    $ColumnSessionDestinationResult.Name = "cmbSearchPatternType"
    $ColumnSessionDestinationResult.DropDownStyle = [System.Windows.Forms.ComboBoxStyle]::DropDownList
    $ColumnSessionDestinationResult.Top = $ParamTraceQuery.Bottom
    $ColumnSessionDestinationResult.Left = $ModeProcessLimitDriver
    $ColumnSessionDestinationResult.Height = $TableDriverTraceData
    $ColumnSessionDestinationResult.Width = $LockDriverSizeLimit
    $ColumnSessionDestinationResult.Items.Add("Content")
    $ColumnSessionDestinationResult.Items.Add("Filename")
    $ColumnSessionDestinationResult.Text = "Content"
    $ColumnSessionDestinationResult.Anchor = "Top, Left, Right"
    $ActionChildEngineProfile.Controls.Add($ColumnSessionDestinationResult)
    
    $ColumnSessionDestinationResult.Add_SelectedIndexChanged({
            param($s, $e)
            $StackKeyParent = $s.SelectedItem
            Enter-DataProcessFormatCount -modalForm $ActionChildEngineProfile -type $StackKeyParent
        })    

    $ListFormatTimeChild = New-Object System.Windows.Forms.SplitContainer
    $ListFormatTimeChild.Name = "patternsSplitContainer"
    $ListFormatTimeChild.Dock = [System.Windows.Forms.DockStyle]::None
    $ListFormatTimeChild.Orientation = 'Horizontal'
    $ListFormatTimeChild.Top = $ColumnSessionDestinationResult.Bottom + $ArrayLimitListSource
    $ListFormatTimeChild.Height = 260
    $ListFormatTimeChild.Width = $ActionChildEngineProfile.ClientSize.Width
    $ListFormatTimeChild.Anchor = "Top, Bottom, Left, Right"
    $ListFormatTimeChild.SplitterDistance = 150
    $ActionChildEngineProfile.Controls.Add($ListFormatTimeChild)
    
    $PathHeaderLog = New-Object System.Windows.Forms.Panel
    $PathHeaderLog.Name = "panel1"    
    $PathHeaderLog.Dock = 'Fill'
    $ListFormatTimeChild.Panel1.Controls.Add($PathHeaderLog)

    $ReportOffsetModeProfile = New-Object System.Windows.Forms.Panel    
    $ReportOffsetModeProfile.Name = "panel2"
    $ReportOffsetModeProfile.Dock = 'Fill'
    $ListFormatTimeChild.Panel2.Controls.Add($ReportOffsetModeProfile)

    [void]$ListFormatTimeChild.Handle
    [void]$PathHeaderLog.Handle 
    [void]$ReportOffsetModeProfile.Handle 
    
    $ParamCountLength = New-Object System.Windows.Forms.Label
    $ParamCountLength.Name = "lbSearchPattern"
    $ParamCountLength.Text = "Search pattern (regexp)*:"
    $ParamCountLength.Top = $ArrayLimitListSource
    $ParamCountLength.Left = $ModeProcessLimitDriver
    $ParamCountLength.Height = $MethodTargetStatus
    $ParamCountLength.Width = $LockDriverSizeLimit
    $ParamCountLength.Anchor = "Top, Left, Right"
    $ParamCountLength.AutoEllipsis = $true
    $PathHeaderLog.Controls.Add($ParamCountLength)
    
    $TypeTableValueObject = New-Object System.Windows.Forms.TextBox
    $TypeTableValueObject.Name = "txtSearchPattern"
    $TypeTableValueObject.Top = $ParamCountLength.Bottom
    $TypeTableValueObject.Left = $ModeProcessLimitDriver
    $TypeTableValueObject.Height = $PathHeaderLog.Height - $TypeTableValueObject.Top
    $TypeTableValueObject.Width = $LockDriverSizeLimit
    $TypeTableValueObject.Anchor = "Top, Left, Right, Bottom"
    $TypeTableValueObject.Multiline = $true          
    $TypeTableValueObject.WordWrap = $true
    $TypeTableValueObject.Font = New-Object System.Drawing.Font("Courier New", 9)
    $TypeTableValueObject.ScrollBars = "Vertical"

    $TypeTableValueObject.Add_KeyPress({
            if ($_.KeyChar -eq "`n" -or $_.KeyChar -eq "`r") { $_.Handled = $true   }
        })

    $ClientFilterRowQuery = New-Object System.Windows.Forms.RichTextBox
    $ArrayKeyDriverOffset = {
        Compress-PathLimitChild -StateObj $ClientFilterRowQuery -DelayMs 100 -Action {
            if ($TypeTableValueObject.Text -and (Submit-TaskOutputActionTime $TypeTableValueObject.Text)) {
                $TypeTableValueObject.BackColor = [System.Drawing.Color]::White
            }
            else {
                $TypeTableValueObject.BackColor = [System.Drawing.Color]::LightCoral
            }
            
            Watch-VersionFlagTypeTrace $ClientFilterRowQuery $TypeTableValueObject.Text
        }
    }

    $TypeTableValueObject.Add_TextChanged($ArrayKeyDriverOffset)

    $PathHeaderLog.Controls.Add($TypeTableValueObject)    
    
    $ClientQuerySource = New-Object System.Windows.Forms.Label
    $ClientQuerySource.Name = "lbRegexpTest"
    $ClientQuerySource.Text = "Pattern test field:"
    $ClientQuerySource.Top = $ArrayLimitListSource
    $ClientQuerySource.Left = $ModeProcessLimitDriver
    $ClientQuerySource.Height = $MethodTargetStatus
    $ClientQuerySource.Width = $LockDriverSizeLimit
    $ClientQuerySource.Anchor = "Top, Left, Right"
    $ClientQuerySource.AutoEllipsis = $true
    $ReportOffsetModeProfile.Controls.Add($ClientQuerySource)

    $ClientFilterRowQuery.Name = "txtRegexpTest"
    $ClientFilterRowQuery.Top = $ClientQuerySource.Bottom
    $ClientFilterRowQuery.Left = $ModeProcessLimitDriver
    $ClientFilterRowQuery.Height = $ReportOffsetModeProfile.Height - $ClientFilterRowQuery.Top
    $ClientFilterRowQuery.Width = $LockDriverSizeLimit
    $ClientFilterRowQuery.Anchor = "Top, Bottom, Left, Right"
    $ReportOffsetModeProfile.Controls.Add($ClientFilterRowQuery)

    $EntryFlagList = {
        Compress-PathLimitChild -StateObj $ClientFilterRowQuery -DelayMs 100 -Action {
            Watch-VersionFlagTypeTrace $ClientFilterRowQuery $TypeTableValueObject.Text
        }
    }
    $ClientFilterRowQuery.Add_TextChanged($EntryFlagList)    
        
    $CountTypeScriptMethod = New-Object System.Windows.Forms.Label
    $CountTypeScriptMethod.Name = "lbSearchDesc"
    $CountTypeScriptMethod.Text = "Pattern description:"
    $CountTypeScriptMethod.Top = $ListFormatTimeChild.Bottom + $ArrayLimitListSource
    $CountTypeScriptMethod.Left = $ModeProcessLimitDriver
    $CountTypeScriptMethod.Height = $MethodTargetStatus
    $CountTypeScriptMethod.Width = $LockDriverSizeLimit
    $CountTypeScriptMethod.Anchor = "Bottom, Left, Right"
    $CountTypeScriptMethod.AutoEllipsis = $true
    $ActionChildEngineProfile.Controls.Add($CountTypeScriptMethod)
    
    $ArrayFilterChildIndex = New-Object System.Windows.Forms.TextBox
    $ArrayFilterChildIndex.Name = "txtSearchDesc"
    $ArrayFilterChildIndex.Top = $CountTypeScriptMethod.Bottom
    $ArrayFilterChildIndex.Left = $ModeProcessLimitDriver
    $ArrayFilterChildIndex.Height = $TableDriverTraceData * 4
    $ArrayFilterChildIndex.Width = $LockDriverSizeLimit
    $ArrayFilterChildIndex.Anchor = "Bottom, Left, Right"
    $ActionChildEngineProfile.Controls.Add($ArrayFilterChildIndex)    
    
    $EntryFieldStream = New-Object System.Windows.Forms.GroupBox
    $EntryFieldStream.Name = "gbPatternLimits"
    $EntryFieldStream.Text = "Additional search rules"
    $EntryFieldStream.Top = $ArrayFilterChildIndex.Bottom + $ArrayLimitListSource
    $EntryFieldStream.Left = $ModeProcessLimitDriver
    $EntryFieldStream.Width = $LockDriverSizeLimit
    $EntryFieldStream.Height = 123
    $EntryFieldStream.Anchor = "Bottom, Left, Right"
    $ConfigModeRecordCount = $EntryFieldStream.Width - $ModeProcessLimitDriver - $SourceStateStack
    $ActionChildEngineProfile.Controls.Add($EntryFieldStream)    
    
    $QueueIndexOption = New-Object System.Windows.Forms.Label
    $QueueIndexOption.Name = "lbPatternIncludedFileMasks"
    $QueueIndexOption.Top = $LogGroupValue
    $QueueIndexOption.Text = "Included file masks:"
    $QueueIndexOption.Left = $ModeProcessLimitDriver
    $QueueIndexOption.Height = $MethodTargetStatus
    $QueueIndexOption.Width = $ConfigModeRecordCount
    $QueueIndexOption.AutoEllipsis = $true
    $QueueIndexOption.Anchor = "Bottom, Left, Right"
    $EntryFieldStream.Controls.Add($QueueIndexOption)
    $SourceTraceArrayFile = New-Object System.Windows.Forms.ToolTip
    $SourceTraceArrayFile.SetToolTip($QueueIndexOption, "Search pattern will be applied to files with these masks. Empty or '*.*' means all files. For no extension use '*.'")
    $SourceTraceArrayFile.IsBalloon = $true

    $HeaderBufferAction = New-Object System.Windows.Forms.TextBox
    $HeaderBufferAction.Name = "txtPatternIncludedFileMasks"
    $HeaderBufferAction.Left = $ModeProcessLimitDriver
    $HeaderBufferAction.Top = $QueueIndexOption.Bottom
    $HeaderBufferAction.Height = $TableDriverTraceData
    $HeaderBufferAction.Width = $ConfigModeRecordCount
    $HeaderBufferAction.Font = New-Object System.Drawing.Font("Courier New", 9)
    $HeaderBufferAction.Anchor = "Bottom, Left, Right"
    $EntryFieldStream.Controls.Add($HeaderBufferAction)    
    
    $ValueTargetSourceRecordset = New-Object System.Windows.Forms.Label
    $ValueTargetSourceRecordset.Name = "lbPatternExcludedFileMasks"
    $ValueTargetSourceRecordset.Text = "Excluded files masks:"
    $ValueTargetSourceRecordset.Top = $HeaderBufferAction.Bottom + $ArrayLimitListSource
    $ValueTargetSourceRecordset.Left = $ModeProcessLimitDriver
    $ValueTargetSourceRecordset.Height = $MethodTargetStatus
    $ValueTargetSourceRecordset.Width = $ConfigModeRecordCount - $ChildPatternThreadArray - 100
    $ValueTargetSourceRecordset.Anchor = "Bottom, Left, Right"
    $ValueTargetSourceRecordset.AutoEllipsis = $true
    $EntryFieldStream.Controls.Add($ValueTargetSourceRecordset)
    $SizeTokenFileVersion = New-Object System.Windows.Forms.ToolTip
    $SizeTokenFileVersion.SetToolTip($ValueTargetSourceRecordset, "Search pattern will not be applied to files with these masks. Empty means no excluded files.")
    $SizeTokenFileVersion.IsBalloon = $true

    $ClientKeyDateColumn = New-Object System.Windows.Forms.TextBox
    $ClientKeyDateColumn.Name = "txtPatternExcludedFileMasks"
    $ClientKeyDateColumn.Top = $ValueTargetSourceRecordset.Bottom
    $ClientKeyDateColumn.Left = $ModeProcessLimitDriver
    $ClientKeyDateColumn.Height = $TableDriverTraceData
    $ClientKeyDateColumn.Width = $ConfigModeRecordCount - $ChildPatternThreadArray - 100
    $ClientKeyDateColumn.Font = New-Object System.Drawing.Font("Courier New", 9)
    $ClientKeyDateColumn.Anchor = "Bottom, Left, Right"
    $EntryFieldStream.Controls.Add($ClientKeyDateColumn)    
    
    $BufferStackTaskResult = New-Object System.Windows.Forms.Label
    $BufferStackTaskResult.Name = "lbPatternMaxContentLength"
    $BufferStackTaskResult.Text = "Max content length:"
    $BufferStackTaskResult.Top = $ValueTargetSourceRecordset.Top
    $BufferStackTaskResult.Left = $ValueTargetSourceRecordset.Right + $ChildPatternThreadArray
    $BufferStackTaskResult.Height = $MethodTargetStatus
    $BufferStackTaskResult.Width = 100
    $BufferStackTaskResult.Anchor = "Bottom, Right"
    $BufferStackTaskResult.AutoEllipsis = $true
    $EntryFieldStream.Controls.Add($BufferStackTaskResult)
    $CountCommandBuffer = New-Object System.Windows.Forms.ToolTip
    $CountCommandBuffer.SetToolTip($BufferStackTaskResult, "Max content length in chars (not file size). Empty means no limit.")
    $CountCommandBuffer.IsBalloon = $true

    $ValueLevelDateFlag = New-Object System.Windows.Forms.TextBox
    $ValueLevelDateFlag.Name = "txtPatternMaxContentLength"
    $ValueLevelDateFlag.Top = $BufferStackTaskResult.Bottom
    $ValueLevelDateFlag.Left = $BufferStackTaskResult.Left
    $ValueLevelDateFlag.Height = $TableDriverTraceData
    $ValueLevelDateFlag.Width = 100
    $ValueLevelDateFlag.Anchor = "Bottom, Right"
    $EntryFieldStream.Controls.Add($ValueLevelDateFlag)    
    
    $CountValueArraySession = New-Object System.Windows.Forms.Label
    $CountValueArraySession.Name = "lbPatternMinFileSize"
    $CountValueArraySession.Top = $LogGroupValue
    $CountValueArraySession.Text = "Min file size:"
    $CountValueArraySession.Left = $ModeProcessLimitDriver
    $CountValueArraySession.Height = $MethodTargetStatus
    $CountValueArraySession.Width = $ConfigModeRecordCount
    $CountValueArraySession.AutoEllipsis = $true
    $CountValueArraySession.Anchor = "Bottom, Left, Right"
    $EntryFieldStream.Controls.Add($CountValueArraySession)
    $DateEngineStatePattern = New-Object System.Windows.Forms.ToolTip
    $DateEngineStatePattern.SetToolTip($CountValueArraySession, "Min file size in bytes. Empty means no limit. Can use Kb, Mb, Gb or just bytes.")
    $DateEngineStatePattern.IsBalloon = $true

    $TableFileParentSource = New-Object System.Windows.Forms.TextBox
    $TableFileParentSource.Name = "txtPatternMinFileSize"
    $TableFileParentSource.Left = $ModeProcessLimitDriver
    $TableFileParentSource.Top = $CountValueArraySession.Bottom
    $TableFileParentSource.Height = $TableDriverTraceData
    $TableFileParentSource.Width = $ConfigModeRecordCount
    $TableFileParentSource.Anchor = "Bottom, Left, Right"
    $EntryFieldStream.Controls.Add($TableFileParentSource)    
    
    $PatternOutputQueueId = New-Object System.Windows.Forms.Label
    $PatternOutputQueueId.Name = "lbPatternMaxFileSize"
    $PatternOutputQueueId.Top = $TableFileParentSource.Bottom + $ArrayLimitListSource
    $PatternOutputQueueId.Text = "Max file size:"
    $PatternOutputQueueId.Left = $ModeProcessLimitDriver
    $PatternOutputQueueId.Height = $MethodTargetStatus
    $PatternOutputQueueId.Width = $ConfigModeRecordCount
    $PatternOutputQueueId.AutoEllipsis = $true
    $PatternOutputQueueId.Anchor = "Bottom, Left, Right"
    $EntryFieldStream.Controls.Add($PatternOutputQueueId)
    $IndexParamFolderColumn = New-Object System.Windows.Forms.ToolTip
    $IndexParamFolderColumn.SetToolTip($PatternOutputQueueId, "Max file size in bytes. Empty means no limit. Can use Kb, Mb, Gb or just bytes.")
    $IndexParamFolderColumn.IsBalloon = $true

    $ClientSizeGroup = New-Object System.Windows.Forms.TextBox
    $ClientSizeGroup.Name = "txtPatternMaxFileSize"
    $ClientSizeGroup.Left = $ModeProcessLimitDriver
    $ClientSizeGroup.Top = $PatternOutputQueueId.Bottom
    $ClientSizeGroup.Height = $TableDriverTraceData
    $ClientSizeGroup.Width = $ConfigModeRecordCount
    $ClientSizeGroup.Anchor = "Bottom, Left, Right"
    $EntryFieldStream.Controls.Add($ClientSizeGroup)    
    
    $TaskBufferGroupStream = New-Object System.Windows.Forms.Button
    $TaskBufferGroupStream.Name = "btnOK"
    $TaskBufferGroupStream.Text = "OK"
    $TaskBufferGroupStream.Top = $ActionChildEngineProfile.ClientSize.Height - 30 - $TargetFolderEngine
    $TaskBufferGroupStream.Left = $LockDriverSizeLimit - 80 - 80 - 10
    $TaskBufferGroupStream.Size = '80,30'
    $TaskBufferGroupStream.Anchor = "Right, Bottom"
    $TaskBufferGroupStream.Add_Click({ 
            param( $s, $e)
            
            $ColumnHeaderFormat = $s.FindForm()
            $InputSizeLimitNode = $ColumnHeaderFormat.Tag.mode
            $ScriptIndexQueueSession = $ColumnHeaderFormat.Tag.currentRow

            $VersionStreamAction = Lock-TimeClientFilter -modalForm $ColumnHeaderFormat
            if (-not $VersionStreamAction) { return }

            $RowCountMethodTable = Test-ItemReportVersion -modalForm $ColumnHeaderFormat
            if ($null -eq $RowCountMethodTable) { return }

            if ($InputSizeLimitNode -eq "add") { $ScriptIndexQueueSession = $null }
            
            Resize-TimeLockSession -currentRow $ScriptIndexQueueSession -data $RowCountMethodTable | Out-Null
            $script:ArrayValueDriver.session.unsaved = $true

            $ActionChildEngineProfile.Close()
        })
    $ActionChildEngineProfile.Controls.Add($TaskBufferGroupStream)    
    
    $FileStatusConfigSource = New-Object System.Windows.Forms.Button
    $FileStatusConfigSource.Name = "btnCancel"
    $FileStatusConfigSource.Text = "Cancel"
    $FileStatusConfigSource.Top = $ActionChildEngineProfile.ClientSize.Height - 30 - $TargetFolderEngine
    $FileStatusConfigSource.Left = $TaskBufferGroupStream.Right + 20
    $FileStatusConfigSource.Size = '80,30'
    $FileStatusConfigSource.Anchor = "Right, Bottom"
    $FileStatusConfigSource.Add_Click({ $ActionChildEngineProfile.Close() })
    $ActionChildEngineProfile.Controls.Add($FileStatusConfigSource)    

    if ($mode -eq "add") {
        Enter-DataProcessFormatCount -modalForm $ActionChildEngineProfile -type "Content" | Out-Null
    }
    else {
        if (-not $OutputLimitProfileSource) { return }
        Open-MethodThreadType -row $OutputLimitProfileSource -modalForm $ActionChildEngineProfile | Out-Null
    }

    $ActionChildEngineProfile.ShowDialog($form) 
}

$script:ObjectPatternOffset = ""
$script:QueueStackClientReport = ""

function Watch-VersionFlagTypeTrace {
    param($richTextBox, $pattern)

    if ($script:QueueStackClientReport -eq $pattern -and $script:ObjectPatternOffset -eq $richTextBox.Text) { return }
    $script:QueueStackClientReport = $pattern
    $script:ObjectPatternOffset = $richTextBox.Text
    
    $ObjectTraceRecord = $richTextBox.SelectionStart
    $NodeFlagTaskStatus = $richTextBox.SelectionLength

    $richTextBox.SuspendLayout()
    $richTextBox.HideSelection = $true
    
    $richTextBox.SelectAll()
    $richTextBox.SelectionBackColor = [System.Drawing.Color]::White

    $VersionPathEngineValue = Switch-OffsetRecordsetItem -text $richTextBox.Text -pattern $pattern
    if ($VersionPathEngineValue) { 
        foreach ($GroupReportEngine in $VersionPathEngineValue) {
            $richTextBox.Select($GroupReportEngine.Index, $GroupReportEngine.Length)
            $richTextBox.SelectionBackColor = [System.Drawing.Color]::Yellow
        }
    }
    
    $richTextBox.Select($ObjectTraceRecord, $NodeFlagTaskStatus)
    $richTextBox.HideSelection = $false
    $richTextBox.ResumeLayout()
}

function Enter-DataProcessFormatCount {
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

function Lock-TimeClientFilter {
    param (
        [System.Windows.Forms.Form]$modalForm
    )

    $SourceProcessCacheStack = $modalForm.Controls["cmbSearchPatternType"].SelectedItem

    if ($SourceProcessCacheStack -ieq "Content" -Or $SourceProcessCacheStack -ieq "Filename") {
        $TraceFlagKey = $modalForm.Controls["patternsSplitContainer"].Panel1.Controls[0].Controls["txtSearchPattern"].Text.Trim()
        if ([string]::IsNullOrEmpty($TraceFlagKey)) {
            Hide-ObjectFormatBufferOption "Regexp pattern is required"
            return $false
        }

        if (-not (Submit-TaskOutputActionTime $TraceFlagKey)) { 
            Hide-ObjectFormatBufferOption "Invalid regexp pattern: $TraceFlagKey"
            return $false   
        }
    }
    if ($SourceProcessCacheStack -ieq "Content") {
        $StackMessageMethodHandle = $modalForm.Controls["gbPatternLimits"].Controls["txtPatternMaxContentLength"].Text.Trim()

        if ($StackMessageMethodHandle) {
            $ParentItemKey = Rename-ArrayFilterCount -str $StackMessageMethodHandle
            if ($null -eq $ParentItemKey -or $ParentItemKey -lt 0) {
                Hide-ObjectFormatBufferOption "Invalid max content length: $StackMessageMethodHandle" 
                return $false
            }
        }

        return $true
    }


    if ($SourceProcessCacheStack -ieq "Filename") {
        $QueryTableDriverLength = $modalForm.Controls["gbPatternLimits"].Controls["txtPatternMinFileSize"].Text.Trim()
        $TraceBufferRecord = $modalForm.Controls["gbPatternLimits"].Controls["txtPatternMaxFileSize"].Text.Trim()

        if (-not [string]::IsNullOrEmpty($QueryTableDriverLength)) {
            $SourceGroupNameObject = Skip-VersionValueType -size $QueryTableDriverLength
            if ($null -eq $SourceGroupNameObject -or $SourceGroupNameObject -lt 0) {
                Hide-ObjectFormatBufferOption "Invalid Min file size: $QueryTableDriverLength" 
                return $false
            }
        }

        if (-not [string]::IsNullOrEmpty($TraceBufferRecord)) {
            $KeyFieldCacheReport = Skip-VersionValueType -size $TraceBufferRecord
            if ($null -eq $KeyFieldCacheReport -or $KeyFieldCacheReport -lt 0) {
                Hide-ObjectFormatBufferOption "Invalid Max file size: $TraceBufferRecord" 
                return $false
            }
        }

        return $true
    }

    Hide-ObjectFormatBufferOption "Invalid search pattern type: $SourceProcessCacheStack"

    return $false
}

function Test-ItemReportVersion {
    param(
        [System.Windows.Forms.Form]$modalForm
    )

    $LockErrorRecordStream = $modalForm.Controls["cmbSearchPatternType"].SelectedItem

    $StatusKeyItemDriver = @{
        Type = $LockErrorRecordStream
    }

    $LimitErrorDateData = $modalForm.Tag.mode
    $OutputIdStatusEngine = $modalForm.Tag.currentRow
    
    if ($LimitErrorDateData -eq "add") { $StatusKeyItemDriver.Selected = $true }
    else { $StatusKeyItemDriver.Selected = [bool]$OutputIdStatusEngine.DataBoundItem["Selected"] }

    if ($LockErrorRecordStream -ieq "Content") {
        $StatusKeyItemDriver.Pattern = $modalForm.Controls["patternsSplitContainer"].Panel1.Controls[0].Controls["txtSearchPattern"].Text.Trim()
        $StatusKeyItemDriver.Desc = $modalForm.Controls["txtSearchDesc"].Text.Trim()
        $StatusKeyItemDriver.IncludedMasks = $modalForm.Controls["gbPatternLimits"].Controls["txtPatternIncludedFileMasks"].Text.Trim()
        $StatusKeyItemDriver.ExcludedMasks = $modalForm.Controls["gbPatternLimits"].Controls["txtPatternExcludedFileMasks"].Text.Trim()
        $StatusKeyItemDriver.MaxContentLength = $modalForm.Controls["gbPatternLimits"].Controls["txtPatternMaxContentLength"].Text.Trim()
    }
    elseif ($LockErrorRecordStream -ieq "Filename") {
        $StatusKeyItemDriver.Pattern = $modalForm.Controls["patternsSplitContainer"].Panel1.Controls[0].Controls["txtSearchPattern"].Text.Trim()
        $StatusKeyItemDriver.Desc = $modalForm.Controls["txtSearchDesc"].Text.Trim()
        $StatusKeyItemDriver.MinFileSize = $modalForm.Controls["gbPatternLimits"].Controls["txtPatternMinFileSize"].Text.Trim()
        $StatusKeyItemDriver.MaxFileSize = $modalForm.Controls["gbPatternLimits"].Controls["txtPatternMaxFileSize"].Text.Trim()
    }
    else {
        return $null
    }

    return $StatusKeyItemDriver
}

function Resize-TimeLockSession {
    param (
        [System.Windows.Forms.DataGridViewRow]$currentRow,
        [hashtable]$data
    )

    $GroupSessionResult = $script:FolderCacheNodeRow.gridSearchPatterns

    if (-not $data.ContainsKey("Type") -or -not $data.ContainsKey("Pattern")) { return }

    if (-not $currentRow) { Close-ReportObjectEngine -grid $GroupSessionResult -values $data -selectAddedRow $true }
    else { Receive-VersionFilterOption -grid $GroupSessionResult -row $currentRow -values $data }
}

function Open-MethodThreadType {
    param (
        [System.Windows.Forms.DataGridViewRow]$row,
        [System.Windows.Forms.Form]$modalForm
    )

    if ($null -eq $row) { return $null }

    $ConfigDriverEvent = $row.Cells["Type"].Value
    $ScriptValueRecordset = $row.Cells["Pattern"].Value
    $CountOptionCache = $row.Cells["Desc"].Value
    $DestinationSettingFlagTarget = $row.Cells["IncludedMasks"].Value
    $CacheCountLogPath = $row.Cells["ExcludedMasks"].Value
    $CellFilterGroupContext = $row.Cells["MaxContentLength"].Value
    $RangeTypeRecordset = $row.Cells["MinFileSize"].Value
    $RecordsetDestinationCell = $row.Cells["MaxFileSize"].Value

    Enter-DataProcessFormatCount -modalForm $modalForm -type $ConfigDriverEvent

    if ($ConfigDriverEvent -ieq "Content") {
        $modalForm.Controls["patternsSplitContainer"].Panel1.Controls[0].Controls["txtSearchPattern"].Text = $ScriptValueRecordset
        $modalForm.Controls["txtSearchDesc"].Text = $CountOptionCache
        $modalForm.Controls["gbPatternLimits"].Controls["txtPatternIncludedFileMasks"].Text = $DestinationSettingFlagTarget
        $modalForm.Controls["gbPatternLimits"].Controls["txtPatternExcludedFileMasks"].Text = $CacheCountLogPath
        $modalForm.Controls["gbPatternLimits"].Controls["txtPatternMaxContentLength"].Text = $CellFilterGroupContext
    }
    elseif ($ConfigDriverEvent -ieq "Filename") {
        $modalForm.Controls["patternsSplitContainer"].Panel1.Controls[0].Controls["txtSearchPattern"].Text = $ScriptValueRecordset
        $modalForm.Controls["txtSearchDesc"].Text = $CountOptionCache
        $modalForm.Controls["gbPatternLimits"].Controls["txtPatternMinFileSize"].Text = $RangeTypeRecordset
        $modalForm.Controls["gbPatternLimits"].Controls["txtPatternMaxFileSize"].Text = $RecordsetDestinationCell
    }

    return $true
}

function Group-HeaderSizeDate {
    $CountLockError = $script:FolderCacheNodeRow.gridSearchPatterns
    Compress-OptionThreadParam -grid $CountLockError
}


function Lock-RecordsetFormatLog {
    $ModeDateTarget = $script:FolderCacheNodeRow.gridSearchPatterns
    Copy-EntryRecordFolder -Grid $ModeDateTarget 
}

function New-FolderIndexSettingTime {
    param (
        [hashtable[]]$searchPatterns
    )

    if (-not $searchPatterns) { 
        Lock-RecordsetFormatLog
        return 
    }

    foreach ($CountQueryFolderPath in $searchPatterns) {
        Resize-TimeLockSession -currentRow $null -data $CountQueryFolderPath
    }


    Send-DateContextMethod -grid $script:FolderCacheNodeRow.gridSearchPatterns -rowIndex 0
}
function Hide-HeaderParentLevelIndex {
    param (
        [System.Windows.Forms.Form]$form,
        [System.Windows.Forms.Control]$container
    )

    $HandleDateArray = Redo-StackChildCountAction

    $ScriptStatusThread = { 
        Invoke-DataRecordsetArrayTask -form $form -mode "edit" | Out-Null 
    }

    $IndexNameValueParent = {
        if ($_.KeyCode -eq [System.Windows.Forms.Keys]::Insert) { Invoke-DataRecordsetArrayTask -form $form -mode "add" | Out-Null }
        elseif ($_.KeyCode -eq [System.Windows.Forms.Keys]::Enter) { 
            Invoke-DataRecordsetArrayTask -form $form -mode "edit" | Out-Null 
            $_.SuppressKeyPress = $true
        }
    }

    $ParamInputTraceMode = @(
        @{ 
            "type"    = "button"
            "name"    = "Add"
            "width"   = 60
            "height"  = $MethodTargetStatus + 2 
            "onClick" = { Invoke-DataRecordsetArrayTask -form $form -mode "add" | Out-Null }
        },

        @{ 
            "type"    = "button"
            "name"    = "Edit"
            "width"   = 60
            "height"  = $MethodTargetStatus + 2 
            "onClick" = { Invoke-DataRecordsetArrayTask -form $form -mode "edit" | Out-Null }
        },

        @{ 
            "type"    = "button"
            "name"    = "Remove"
            "width"   = 60
            "height"  = $MethodTargetStatus + 2 
            "onClick" = { 
                Add-FilterCellPattern | Out-Null 
                $script:ArrayValueDriver.session.unsaved = $true
            }
        }
    )

    $VersionSettingType = Stop-BufferTypeSource `
        -Container $container `
        -Columns $HandleDateArray `
        -Buttons $ParamInputTraceMode `
        -HeaderLabelHeight $MethodTargetStatus `
        -HeaderLabelWidth 100 `
        -PaddingTop $LogGroupValue `
        -PaddingBottom $TargetFolderEngine `
        -PaddingLeft $ModeProcessLimitDriver `
        -PaddingRight $SourceStateStack `
        -HeaderLabelText "Search Locations:" `
        -HeaderLabelTooltip "Locations to search. If specified host only, will try to resolve all shared folders" `
        -ReadOnly $true `
        -MultiSelect $true `
        -CheckboxColumn "Selected" `
        -DefaulExportFileName "locations.csv" `
        -OnKeyDown $IndexNameValueParent `
        -OnCellDoubleClick $ScriptStatusThread

    $script:FolderCacheNodeRow.gridLocations = $VersionSettingType
}

function Redo-StackChildCountAction {

    $InputCountCellRange = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
    $InputCountCellRange.Name = "Type"
    $InputCountCellRange.HeaderText = "Type"
    $InputCountCellRange.FillWeight = 20
    $InputCountCellRange.DefaultCellStyle.WrapMode = [System.Windows.Forms.DataGridViewTriState]::True

    $FormatStreamIndexItem = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
    $FormatStreamIndexItem.Name = "Value"
    $FormatStreamIndexItem.HeaderText = "Value"
    $FormatStreamIndexItem.FillWeight = 140
    $FormatStreamIndexItem.DefaultCellStyle.WrapMode = [System.Windows.Forms.DataGridViewTriState]::True

    $CacheOptionParent = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
    $CacheOptionParent.Name = "Desc"
    $CacheOptionParent.HeaderText = "Desc"
    $CacheOptionParent.FillWeight = 40
    $CacheOptionParent.DefaultCellStyle.WrapMode = [System.Windows.Forms.DataGridViewTriState]::True

    return $($InputCountCellRange, $FormatStreamIndexItem, $CacheOptionParent)
}

function Invoke-DataRecordsetArrayTask {
    param (
        [System.Windows.Forms.Form]$form,   
        [string]$mode)

    $TableRangeKeyAction = $script:FolderCacheNodeRow.gridLocations
    $CacheNameMethodParent = $TableRangeKeyAction.CurrentRow

    $ErrorArrayState = New-Object System.Windows.Forms.Form

    $ErrorArrayState.Tag = @{
        mode       = $mode
        currentRow = $CacheNameMethodParent
    }
    
    $ErrorArrayState.Text = if ($mode -eq "add") { "Add Location" } else { "Edit Location" }
    $ErrorArrayState.StartPosition = "CenterParent"
    $ErrorArrayState.Width = 400
    $ErrorArrayState.Height = 250
    $ErrorArrayState.MinimumSize = "250,250"
    $ErrorArrayState.KeyPreview = $true
    $ErrorArrayState.Add_KeyDown({ if ($_.KeyCode -eq [System.Windows.Forms.Keys]::Escape) { $this.Close() } })
    
    $HeaderProcessNameRange = $ErrorArrayState.ClientSize.Width - $ModeProcessLimitDriver - $SourceStateStack
    
    $OutputDestinationIndex = New-Object System.Windows.Forms.Label
    $OutputDestinationIndex.Name = "lbLocationType"
    $OutputDestinationIndex.Text = "Location Type*:"
    $OutputDestinationIndex.Top = $LogGroupValue
    $OutputDestinationIndex.Left = $ModeProcessLimitDriver
    $OutputDestinationIndex.Height = $MethodTargetStatus
    $OutputDestinationIndex.Width = $HeaderProcessNameRange
    $OutputDestinationIndex.AutoEllipsis = $true
    $OutputDestinationIndex.Anchor = "Top, Left, Right"
    $ErrorArrayState.Controls.Add($OutputDestinationIndex)

    $OptionChildParam = New-Object System.Windows.Forms.ComboBox
    $OptionChildParam.Name = "cmbLocationType"
    $OptionChildParam.DropDownStyle = [System.Windows.Forms.ComboBoxStyle]::DropDownList
    $OptionChildParam.Top = $OutputDestinationIndex.Bottom
    $OptionChildParam.Left = $ModeProcessLimitDriver
    $OptionChildParam.Height = $TableDriverTraceData
    $OptionChildParam.Width = $HeaderProcessNameRange
    $OptionChildParam.Items.Add("Folder")
    $OptionChildParam.Items.Add("IP range")
    $OptionChildParam.Items.Add("Host")
    $OptionChildParam.Text = "Folder"
    $OptionChildParam.Anchor = "Top, Left, Right"
    $ErrorArrayState.Controls.Add($OptionChildParam)
    
    $OptionChildParam.Add_SelectedIndexChanged({
            param($s, $e)
            $ProfileArrayCommandError = $s.SelectedItem
            Close-NodeParentIndexEvent -modalForm $ErrorArrayState -type $ProfileArrayCommandError
        })    
    
    $SourceStreamList = New-Object System.Windows.Forms.Label
    $SourceStreamList.Name = "lbFolderPath"
    $SourceStreamList.Text = "Folder Path*:"
    $SourceStreamList.Top = $OptionChildParam.Bottom + $ArrayLimitListSource
    $SourceStreamList.Left = $ModeProcessLimitDriver
    $SourceStreamList.Height = $MethodTargetStatus
    $SourceStreamList.Width = $HeaderProcessNameRange
    $SourceStreamList.Anchor = "Top, Left, Right"
    $SourceStreamList.AutoEllipsis = $true
    $ErrorArrayState.Controls.Add($SourceStreamList)
    $CellListValueThread = New-Object System.Windows.Forms.ToolTip
    $CellListValueThread.SetToolTip($SourceStreamList, "Folder Path. Must be a valid local or UNC path (like \\server\share). Not just a host name")
    $CellListValueThread.IsBalloon = $true
    
    $FilterEventRecordsetCache = New-Object System.Windows.Forms.TextBox
    $FilterEventRecordsetCache.Name = "txtFolderPath"
    $FilterEventRecordsetCache.Top = $SourceStreamList.Bottom
    $FilterEventRecordsetCache.Left = $ModeProcessLimitDriver
    $FilterEventRecordsetCache.Height = $TableDriverTraceData
    $FilterEventRecordsetCache.Width = $HeaderProcessNameRange - 80
    $FilterEventRecordsetCache.Anchor = "Top, Left, Right"
    $ErrorArrayState.Controls.Add($FilterEventRecordsetCache)

    $ProcessContextCacheClient = New-Object System.Windows.Forms.Button
    $ProcessContextCacheClient.Name = "btnFolderBrowse"
    $ProcessContextCacheClient.Text = "Browse..."
    $ProcessContextCacheClient.Top = $FilterEventRecordsetCache.Top - 1
    $ProcessContextCacheClient.Left = $FilterEventRecordsetCache.Right - 2
    $ProcessContextCacheClient.Width = 80
    $ProcessContextCacheClient.Height = $FilterEventRecordsetCache.Height + 2 
    $ProcessContextCacheClient.Anchor = "Top, Right"
    $ErrorArrayState.Controls.Add($ProcessContextCacheClient)

    $ProcessContextCacheClient.Add_Click({
            param($s, $e)

            $BufferFormatVersion = $s.Parent.Controls["txtFolderPath"]
            $FileContextSource = New-Object System.Windows.Forms.FolderBrowserDialog

            if ([System.IO.Directory]::Exists($BufferFormatVersion.Text)) { $FileContextSource.SelectedPath = $BufferFormatVersion.Text }

            if ($FileContextSource.ShowDialog() -eq "OK") {
                $BufferFormatVersion.Text = $FileContextSource.SelectedPath
            }
        }) 
    
    
    $ValueThreadReportKey = New-Object System.Windows.Forms.Label
    $ValueThreadReportKey.Name = "lbStartIp"
    $ValueThreadReportKey.Text = "Start IP*:"
    $ValueThreadReportKey.Top = $OptionChildParam.Bottom + $ArrayLimitListSource
    $ValueThreadReportKey.Left = $ModeProcessLimitDriver
    $ValueThreadReportKey.Height = $MethodTargetStatus
    $ValueThreadReportKey.Width = 100
    $ValueThreadReportKey.AutoEllipsis = $true
    $ErrorArrayState.Controls.Add($ValueThreadReportKey)
    
    $RecordsetNameTokenStatus = New-Object System.Windows.Forms.TextBox
    $RecordsetNameTokenStatus.Name = "txtStartIp"
    $RecordsetNameTokenStatus.Top = $ValueThreadReportKey.Bottom
    $RecordsetNameTokenStatus.Left = $ModeProcessLimitDriver
    $RecordsetNameTokenStatus.Height = $TableDriverTraceData
    $RecordsetNameTokenStatus.Width = 100
    $ErrorArrayState.Controls.Add($RecordsetNameTokenStatus)


    $LockBufferKey = New-Object System.Windows.Forms.Label
    $LockBufferKey.Name = "lbEndIp"
    $LockBufferKey.Text = "End IP*:"
    $LockBufferKey.Top = $OptionChildParam.Bottom + $ArrayLimitListSource
    $LockBufferKey.Left = $ValueThreadReportKey.Right + $ChildPatternThreadArray
    $LockBufferKey.Height = $MethodTargetStatus
    $LockBufferKey.Width = 100
    $LockBufferKey.AutoEllipsis = $true
    $ErrorArrayState.Controls.Add($LockBufferKey)

    $CountSettingSizeSource = New-Object System.Windows.Forms.TextBox
    $CountSettingSizeSource.Name = "txtEndIp"
    $CountSettingSizeSource.Top = $LockBufferKey.Bottom
    $CountSettingSizeSource.Left = $ValueThreadReportKey.Right + $ChildPatternThreadArray
    $CountSettingSizeSource.Height = $TableDriverTraceData
    $CountSettingSizeSource.Width = 100
    $ErrorArrayState.Controls.Add($CountSettingSizeSource)

    $ClientKeyDriverId = New-Object System.Windows.Forms.Label
    $ClientKeyDriverId.Name = "lbExtraFolder"
    $ClientKeyDriverId.Text = "Folder:"
    $ClientKeyDriverId.Top = $OptionChildParam.Bottom + $ArrayLimitListSource
    $ClientKeyDriverId.Left = $LockBufferKey.Right + $ChildPatternThreadArray
    $ClientKeyDriverId.Height = $MethodTargetStatus
    $ClientKeyDriverId.Width = $HeaderProcessNameRange - $ValueThreadReportKey.Width - $LockBufferKey.Width - $ChildPatternThreadArray - $ChildPatternThreadArray
    $ClientKeyDriverId.Anchor = "Top, Left, Right"
    $ClientKeyDriverId.AutoEllipsis = $true
    $ErrorArrayState.Controls.Add($ClientKeyDriverId)
    $StatusColumnTime = New-Object System.Windows.Forms.ToolTip
    $StatusColumnTime.SetToolTip($ClientKeyDriverId, "If specified, will search in this folder for each IP in range. Otherwise, will try to discover all shared folders for each IP")
    $StatusColumnTime.IsBalloon = $true

    $KeyColumnCountEngine = New-Object System.Windows.Forms.TextBox
    $KeyColumnCountEngine.Name = "txtExtraFolder"
    $KeyColumnCountEngine.Top = $ClientKeyDriverId.Bottom
    $KeyColumnCountEngine.Left = $LockBufferKey.Right + $ChildPatternThreadArray
    $KeyColumnCountEngine.Height = $TableDriverTraceData
    $KeyColumnCountEngine.Width = $HeaderProcessNameRange - $ValueThreadReportKey.Width - $LockBufferKey.Width - $ChildPatternThreadArray - $ChildPatternThreadArray
    $KeyColumnCountEngine.Anchor = "Top, Left, Right"
    $ErrorArrayState.Controls.Add($KeyColumnCountEngine)    
    
    $FlagSessionLockChild = New-Object System.Windows.Forms.Label
    $FlagSessionLockChild.Name = "lbHostname"
    $FlagSessionLockChild.Text = "Hostname*:"
    $FlagSessionLockChild.Top = $OptionChildParam.Bottom + $ArrayLimitListSource
    $FlagSessionLockChild.Left = $ModeProcessLimitDriver
    $FlagSessionLockChild.Height = $MethodTargetStatus
    $FlagSessionLockChild.Width = $HeaderProcessNameRange
    $FlagSessionLockChild.Anchor = "Top, Left, Right"
    $FlagSessionLockChild.AutoEllipsis = $true
    $ErrorArrayState.Controls.Add($FlagSessionLockChild)
    $DriverInputDateValue = New-Object System.Windows.Forms.ToolTip
    $DriverInputDateValue.SetToolTip($FlagSessionLockChild, "Hostname or IP address without path. Will try to discover all shared folders for this host")
    $DriverInputDateValue.IsBalloon = $true

    $TimeKeyListStatus = New-Object System.Windows.Forms.TextBox
    $TimeKeyListStatus.Name = "txtHostname"
    $TimeKeyListStatus.Top = $FlagSessionLockChild.Bottom
    $TimeKeyListStatus.Left = $ModeProcessLimitDriver
    $TimeKeyListStatus.Height = $TableDriverTraceData
    $TimeKeyListStatus.Width = $HeaderProcessNameRange
    $TimeKeyListStatus.Anchor = "Top, Left, Right"
    $ErrorArrayState.Controls.Add($TimeKeyListStatus)    
    
    $ResultProfileLevel = New-Object System.Windows.Forms.Label
    $ResultProfileLevel.Name = "lbLocationDesc"
    $ResultProfileLevel.Text = "Location description:"
    $ResultProfileLevel.Top = $TimeKeyListStatus.Bottom + $ArrayLimitListSource
    $ResultProfileLevel.Left = $ModeProcessLimitDriver
    $ResultProfileLevel.Height = $MethodTargetStatus
    $ResultProfileLevel.Width = $HeaderProcessNameRange
    $ResultProfileLevel.Anchor = "Top, Left, Right"
    $ResultProfileLevel.AutoEllipsis = $true
    $ErrorArrayState.Controls.Add($ResultProfileLevel)
    
    $ValueFilterTarget = New-Object System.Windows.Forms.TextBox
    $ValueFilterTarget.Name = "txtLocationDesc"
    $ValueFilterTarget.Top = $ResultProfileLevel.Bottom
    $ValueFilterTarget.Left = $ModeProcessLimitDriver
    $ValueFilterTarget.Height = $TableDriverTraceData * 4
    $ValueFilterTarget.Width = $HeaderProcessNameRange
    $ValueFilterTarget.Anchor = "Top, Left, Right"
    $ErrorArrayState.Controls.Add($ValueFilterTarget)    
    

    $CellStackProfileId = New-Object System.Windows.Forms.Button
    $CellStackProfileId.Name = "btnOK"
    $CellStackProfileId.Text = "OK"
    $CellStackProfileId.Top = $ErrorArrayState.ClientSize.Height - 30 - $TargetFolderEngine
    $CellStackProfileId.Left = $HeaderProcessNameRange - 80 - 80 - 10
    $CellStackProfileId.Size = '80,30'
    $CellStackProfileId.Anchor = "Right, Bottom"
    $CellStackProfileId.Add_Click({ 
            param( $s, $e)
            
            $TaskEngineStatusMode = $s.FindForm()

            $CountSessionParamData = $TaskEngineStatusMode.Tag.mode
            $ErrorEventVersionOutput = $TaskEngineStatusMode.Tag.currentRow

            $TableStackRecordset = Rename-FlagEngineName -modalForm $TaskEngineStatusMode
            if (-not $TableStackRecordset) { return }

            $OffsetStackRecordset = Search-StreamFolderFormat -modalForm $TaskEngineStatusMode
            if ($null -eq $OffsetStackRecordset) { return }
            if ($CountSessionParamData -eq "add") { $ErrorEventVersionOutput = $null }

            Mount-ParamCommandGroupVersion -currentRow $ErrorEventVersionOutput -data $OffsetStackRecordset | Out-Null
            $script:ArrayValueDriver.session.unsaved = $true

            $ErrorArrayState.Close()
        })
    $ErrorArrayState.Controls.Add($CellStackProfileId)    
    
    $KeyTypeArray = New-Object System.Windows.Forms.Button
    $KeyTypeArray.Name = "btnCancel"
    $KeyTypeArray.Text = "Cancel"
    $KeyTypeArray.Top = $ErrorArrayState.ClientSize.Height - 30 - $TargetFolderEngine
    $KeyTypeArray.Left = $CellStackProfileId.Right + 20
    $KeyTypeArray.Size = '80,30'
    $KeyTypeArray.Anchor = "Right, Bottom"
    $KeyTypeArray.Add_Click({ $ErrorArrayState.Close() })
    $ErrorArrayState.Controls.Add($KeyTypeArray)    

    if ($mode -eq "add") {
        Close-NodeParentIndexEvent -modalForm $ErrorArrayState -type "Folder" | Out-Null
    }
    else {
        if (-not $CacheNameMethodParent) { return }
        Watch-LevelDriverNodeKey -row $CacheNameMethodParent -modalForm $ErrorArrayState | Out-Null
    }

    $ErrorArrayState.ShowDialog($form) 
}

function Close-NodeParentIndexEvent {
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

function Rename-FlagEngineName {
    param (
        [System.Windows.Forms.Form]$modalForm
    )

    $LengthDriverScriptColumn = $modalForm.Controls["cmbLocationType"].SelectedItem

    if ($LengthDriverScriptColumn -eq "Folder") {
        $HandleRecordSize = $modalForm.Controls["txtFolderPath"].Text.Trim() 
        if ([string]::IsNullOrEmpty($HandleRecordSize) -or -not (Test-Path -LiteralPath $HandleRecordSize)) {
            Hide-ObjectFormatBufferOption "Folder not found: $HandleRecordSize"
            return $false
        }

        return $true

    }
    
    if ($LengthDriverScriptColumn -eq "IP Range") {
        $CellLockColumnConfig = $modalForm.Controls["txtStartIp"].Text.Trim()
        $ValueOptionPatternGroup = $modalForm.Controls["txtEndIp"].Text.Trim()

        if ($CellLockColumnConfig -eq "" -or $ValueOptionPatternGroup -eq "") {
            Hide-ObjectFormatBufferOption "Start and End IP cannot be empty" 
            return $false 
        }

        $BufferQueryDriverVersion = Rename-RecordRangeInput -startIp $CellLockColumnConfig -endIp $ValueOptionPatternGroup
        if ($null -ne $BufferQueryDriverVersion) {
            Hide-ObjectFormatBufferOption $BufferQueryDriverVersion
            return $false
        }

        return $true
    }

    if ($LengthDriverScriptColumn -eq "Host") {
        $TraceRecordsetClientRecord = $modalForm.Controls["txtHostname"].Text.Trim()

        $BufferQueryDriverVersion = Save-IndexCommandTaskIndex -hostName $TraceRecordsetClientRecord
        if ($null -ne $BufferQueryDriverVersion) {
            Hide-ObjectFormatBufferOption $BufferQueryDriverVersion
            return $false
        }

        return $true
    }

    Hide-ObjectFormatBufferOption "Invalid location type: $LengthDriverScriptColumn"

    return $false
}

function Search-StreamFolderFormat {
    param(
        [System.Windows.Forms.Form]$modalForm
    )

    $CommandThreadLevelToken = $modalForm.Controls["cmbLocationType"].SelectedItem

    $ColumnSourceEngineOption = @{
        Type = $CommandThreadLevelToken
        Desc = $modalForm.Controls["txtLocationDesc"].Text.Trim()
    }

    $TraceEngineFlagResult = $modalForm.Tag.mode
    $DateSizeFormatOption = $modalForm.Tag.currentRow
    
    if ($TraceEngineFlagResult -eq "add") { $ColumnSourceEngineOption.Selected = $true }
    else { $ColumnSourceEngineOption.Selected = [bool]$DateSizeFormatOption.DataBoundItem["Selected"] }


    if ($CommandThreadLevelToken -eq "Folder") {
        $ColumnSourceEngineOption.Value = $modalForm.Controls["txtFolderPath"].Text.Trim()
    }
    elseif ($CommandThreadLevelToken -eq "IP Range") {
        $ProcessIndexSize = $modalForm.Controls["txtStartIp"].Text.Trim()
        $RangeInputSetting = $modalForm.Controls["txtEndIp"].Text.Trim()
        
        $VersionStatusEntry = "$(Unlock-RecordBufferQueryCommand $ProcessIndexSize) - $(Unlock-RecordBufferQueryCommand $RangeInputSetting)"

        $RecordsetOptionNameCache = $modalForm.Controls["txtExtraFolder"].Text.Trim()
        if (-not [string]::IsNullOrEmpty($RecordsetOptionNameCache)) {
            $VersionStatusEntry = $VersionStatusEntry + (Join-Path " " $RecordsetOptionNameCache)
        }

        $ColumnSourceEngineOption.Value = $VersionStatusEntry
    }
    elseif ($CommandThreadLevelToken -eq "Host") {
        $ColumnSourceEngineOption.Value = $modalForm.Controls["txtHostname"].Text.Trim()
    }
    else {
        return $null
    }

    return $ColumnSourceEngineOption
}

function Mount-ParamCommandGroupVersion {
    param (
        [System.Windows.Forms.DataGridViewRow]$currentRow,
        [hashtable]$data
    )

    $LogRecordOutput = $script:FolderCacheNodeRow.gridLocations

    if (-not $data.ContainsKey("Type") -or -not $data.ContainsKey("Value")) { return }

    if (-not $currentRow) { Close-ReportObjectEngine -grid $LogRecordOutput -values $data -selectAddedRow $true }
    else { Receive-VersionFilterOption -grid $LogRecordOutput -row $currentRow -values $data }
}

function Watch-LevelDriverNodeKey {
    param (
        [System.Windows.Forms.DataGridViewRow]$row,
        [System.Windows.Forms.Form]$modalForm
    )

    if ($null -eq $row) { return $null }

    $IndexGroupListTable = $row.Cells["Type"].Value
    $StatusKeyError = $row.Cells["Value"].Value
    $ArrayRowSourceConfig = $row.Cells["Desc"].Value

    Close-NodeParentIndexEvent -modalForm $modalForm -type $IndexGroupListTable

    $modalForm.Controls["txtLocationDesc"].Text = $ArrayRowSourceConfig

    if ($IndexGroupListTable -eq "Folder") {
        $modalForm.Controls["txtFolderPath"].Text = $StatusKeyError
    }
    elseif ($IndexGroupListTable -eq "IP Range") {
        $ErrorFilterHandleSize = Write-CacheStatusFilePattern $StatusKeyError
        if ($null -eq $ErrorFilterHandleSize) { return $false }

        $modalForm.Controls["txtStartIp"].Text = $ErrorFilterHandleSize.startIp
        $modalForm.Controls["txtEndIp"].Text = $ErrorFilterHandleSize.endIp
        $modalForm.Controls["txtExtraFolder"].Text = $ErrorFilterHandleSize.folder
    }
    elseif ($IndexGroupListTable -eq "Host") {
        $modalForm.Controls["txtHostname"].Text = $StatusKeyError
    }

    return $true
}

function Add-FilterCellPattern {
    $IdParamScriptValue = $script:FolderCacheNodeRow.gridLocations
    Compress-OptionThreadParam -grid $IdParamScriptValue
}

function New-CellProcessVersion {
    $TraceScriptAction = $script:FolderCacheNodeRow.gridLocations
    Copy-EntryRecordFolder -Grid $TraceScriptAction 
}

function Sync-IdCacheParentTrace {
    param (
        [hashtable[]]$locations
    )

    if (-not $locations) { 
        New-CellProcessVersion
        return 
    }

    foreach ($ValueFileIndexScript in $locations) {
        Mount-ParamCommandGroupVersion -currentRow $null -data $ValueFileIndexScript
    }

    Send-DateContextMethod -grid $script:FolderCacheNodeRow.gridLocations -rowIndex 0
}
function Receive-SourcePatternQueryConfig {
    param (
        [hashTable]$baseParams,
        [System.Windows.Forms.Form]$form,
        [System.Windows.Forms.TabControl]$tabControl
    )

    $HeaderInputFilterLog = New-Object System.Windows.Forms.TabPage
    $script:FolderCacheNodeRow.tabPageConfig = $HeaderInputFilterLog
    $HeaderInputFilterLog.Name = "tabPageConfig"
    $HeaderInputFilterLog.Text = 'Config'
    $tabControl.TabPages.Add($HeaderInputFilterLog)
    [void]$HeaderInputFilterLog.Handle 

    $StateFileFilter = $HeaderInputFilterLog.ClientSize.Width - $ModeProcessLimitDriver - $SourceStateStack

    
    $ParamHeaderTokenStatus = New-Object System.Windows.Forms.SplitContainer
    $ParamHeaderTokenStatus.Name = "splitContainer"
    $ParamHeaderTokenStatus.Dock = 'Fill'
    $ParamHeaderTokenStatus.Orientation = 'Horizontal' 

    $HeaderInputFilterLog.Controls.Add($ParamHeaderTokenStatus)

    $CacheListTokenInput = New-Object System.Windows.Forms.Panel
    $CacheListTokenInput.Name = "panel1"
    $CacheListTokenInput.Dock = 'Fill'    
    $ParamHeaderTokenStatus.Panel1.Controls.Add($CacheListTokenInput)

    $IdSettingCell = New-Object System.Windows.Forms.Panel
    $IdSettingCell.Name = "panel2"
    $IdSettingCell.Dock = 'Fill'    
    $ParamHeaderTokenStatus.Panel2.Controls.Add($IdSettingCell)


    [void]$ParamHeaderTokenStatus.Handle
    [void]$CacheListTokenInput.Handle 
    [void]$IdSettingCell.Handle 

    $ParamHeaderTokenStatus.SplitterDistance = 150    

    
    Hide-HeaderParentLevelIndex -form $form -container $CacheListTokenInput | Out-Null    
    
    $PatternMethodStatusData = Split-FileFilterCommand -form $form -container $IdSettingCell     

    $ContextStatusDate = New-Object System.Windows.Forms.GroupBox
    $ContextStatusDate.Name = "gbContentSearchParams"
    $ContextStatusDate.Text = "Content search parameters"
    $ContextStatusDate.Top = $PatternMethodStatusData.Bottom + $ArrayLimitListSource
    $ContextStatusDate.Left = $ModeProcessLimitDriver
    $ContextStatusDate.Width = $StateFileFilter
    $ContextStatusDate.Height = 150
    $ContextStatusDate.Anchor = "Bottom, Left, Right"
    $IdSettingCell.Controls.Add($ContextStatusDate)
    $FileConfigLimit = $ContextStatusDate.Width - $ModeProcessLimitDriver - $SourceStateStack
    $LimitStateDriverSetting = New-Object System.Windows.Forms.ToolTip
    $LimitStateDriverSetting.SetToolTip($ContextStatusDate, "Applies to content search only. Ignored for file name search")
    $LimitStateDriverSetting.IsBalloon = $true
    
    $StateOutputFlagStatus = New-Object System.Windows.Forms.Label
    $StateOutputFlagStatus.Name = "lblAllowedMasks"
    $StateOutputFlagStatus.Top = $LogGroupValue
    $StateOutputFlagStatus.Text = "File masks for content search: (*.txt,*.log,...):"
    $StateOutputFlagStatus.Left = $ModeProcessLimitDriver
    $StateOutputFlagStatus.Height = $MethodTargetStatus
    $StateOutputFlagStatus.Width = $FileConfigLimit
    $StateOutputFlagStatus.AutoEllipsis = $true
    $StateOutputFlagStatus.Anchor = "Bottom, Left, Right"
    $ContextStatusDate.Controls.Add($StateOutputFlagStatus)
    $ResultHandleOption = New-Object System.Windows.Forms.ToolTip
    $ResultHandleOption.SetToolTip($StateOutputFlagStatus, "Content search will be applied to files with these masks. Empty or '*.*' means all files. For no extension use '*.'")
    $ResultHandleOption.IsBalloon = $true


    $FlagScriptProfile = New-Object System.Windows.Forms.TextBox
    $script:FolderCacheNodeRow.txtAllowedMasks = $FlagScriptProfile
    $FlagScriptProfile.Name = "txtAllowedMasks"
    $FlagScriptProfile.Left = $ModeProcessLimitDriver
    $FlagScriptProfile.Top = $StateOutputFlagStatus.Bottom
    $FlagScriptProfile.Height = $TableDriverTraceData
    $FlagScriptProfile.Width = $FileConfigLimit
    $FlagScriptProfile.Font = New-Object System.Drawing.Font("Courier New", 9)
    $FlagScriptProfile.Anchor = "Bottom, Left, Right"
    $ContextStatusDate.Controls.Add($FlagScriptProfile)    
    
    $TableKeyStatus = New-Object System.Windows.Forms.Label
    $TableKeyStatus.Name = "lblExcludedMasks"
    $TableKeyStatus.Text = "Excluded files masks (*.txt,*.log,...)"
    $TableKeyStatus.Top = $FlagScriptProfile.Bottom + $ArrayLimitListSource
    $TableKeyStatus.Left = $ModeProcessLimitDriver
    $TableKeyStatus.Height = $MethodTargetStatus
    $TableKeyStatus.Width = $FileConfigLimit - 100 - $ChildPatternThreadArray
    $TableKeyStatus.Anchor = "Bottom, Left, Right"
    $TableKeyStatus.AutoEllipsis = $true
    $ContextStatusDate.Controls.Add($TableKeyStatus)
    $ErrorKeyTargetOffset = New-Object System.Windows.Forms.ToolTip
    $ErrorKeyTargetOffset.SetToolTip($TableKeyStatus, "File with these masks will be excluded from content search. Empty means no excluded files.")
    $ErrorKeyTargetOffset.IsBalloon = $true

    $MessageKeyResultLog = New-Object System.Windows.Forms.TextBox
    $script:FolderCacheNodeRow.txtExcludedMasks = $MessageKeyResultLog
    $MessageKeyResultLog.Name = "txtExcludedMasks"
    $MessageKeyResultLog.Top = $TableKeyStatus.Bottom
    $MessageKeyResultLog.Left = $ModeProcessLimitDriver
    $MessageKeyResultLog.Height = $TableDriverTraceData
    $MessageKeyResultLog.Width = $FileConfigLimit - 100 - $ChildPatternThreadArray
    $MessageKeyResultLog.Font = New-Object System.Drawing.Font("Courier New", 9)
    $MessageKeyResultLog.Anchor = "Bottom, Left, Right"
    $ContextStatusDate.Controls.Add($MessageKeyResultLog)    
        
    $SizeBufferHandleList = New-Object System.Windows.Forms.Label
    $SizeBufferHandleList.Name = "lblMaxFileSize"
    $SizeBufferHandleList.Text = "Max file size:"
    $SizeBufferHandleList.Top = $TableKeyStatus.Top
    $SizeBufferHandleList.Left = $TableKeyStatus.Right + $ChildPatternThreadArray
    $SizeBufferHandleList.Height = $MethodTargetStatus
    $SizeBufferHandleList.Width = 100
    $SizeBufferHandleList.Anchor = "Bottom, Right"
    $SizeBufferHandleList.AutoEllipsis = $true
    $ContextStatusDate.Controls.Add($SizeBufferHandleList)
    $EntrySourceCountReport = New-Object System.Windows.Forms.ToolTip
    $EntrySourceCountReport.SetToolTip($SizeBufferHandleList, "Max file size for content search. 0 or empty means no limit. Can use Kb, Mb, Gb or just bytes.")
    $EntrySourceCountReport.IsBalloon = $true

    $EngineOptionDestination = New-Object System.Windows.Forms.ComboBox
    $script:FolderCacheNodeRow.cbMaxFileSize = $EngineOptionDestination
    $EngineOptionDestination.Name = "cbMaxFileSize"
    $EngineOptionDestination.DropDownStyle = 'DropDown'
    $EngineOptionDestination.Top = $MessageKeyResultLog.Top
    $EngineOptionDestination.Left = $MessageKeyResultLog.Right + $ChildPatternThreadArray
    $EngineOptionDestination.Height = $TableDriverTraceData
    $EngineOptionDestination.Width = 100
    $EngineOptionDestination.Items.AddRange(@("1Kb", "5Kb", "10Kb", "50Kb", "100Kb", "500Kb", "1Mb", "3Mb", "5Mb", "10Mb", "50Mb", "100Mb", "500Mb", "1Gb"))
    $EngineOptionDestination.Anchor = "Bottom, Right"
    $ContextStatusDate.Controls.Add($EngineOptionDestination)    
    
    $OffsetPathEventCache = New-Object System.Windows.Forms.Label
    $OffsetPathEventCache.Name = "lblEncodings"
    $OffsetPathEventCache.Text = "Encodings:"
    $OffsetPathEventCache.Top = $MessageKeyResultLog.Bottom + $ArrayLimitListSource
    $OffsetPathEventCache.Left = $ModeProcessLimitDriver
    $OffsetPathEventCache.Height = $MethodTargetStatus
    $OffsetPathEventCache.Width = 70
    $OffsetPathEventCache.Anchor = "Bottom, Left"
    $OffsetPathEventCache.AutoEllipsis = $true
    $ContextStatusDate.Controls.Add($OffsetPathEventCache)
    $ErrorKeyTargetOffset = New-Object System.Windows.Forms.ToolTip
    $ErrorKeyTargetOffset.SetToolTip($OffsetPathEventCache, "Select encodings for content search (each adds ~50% to search time)")
    $ErrorKeyTargetOffset.IsBalloon = $true

    $SettingCommandNode = New-Object System.Windows.Forms.CheckBox
    $script:FolderCacheNodeRow.chbEncodeWin1251 = $SettingCommandNode
    $SettingCommandNode.Name = "chbEncodeWin1251"
    $SettingCommandNode.Top = $OffsetPathEventCache.Top
    $SettingCommandNode.Left = $OffsetPathEventCache.Right + $ChildPatternThreadArray
    $SettingCommandNode.Height = $TableDriverTraceData
    $SettingCommandNode.Width = 80
    $SettingCommandNode.Text = "Win-1251"
    $SettingCommandNode.Anchor = "Bottom, Left"
    $ContextStatusDate.Controls.Add($SettingCommandNode)


    $ObjectClientKey = New-Object System.Windows.Forms.CheckBox
    $script:FolderCacheNodeRow.chbEncodeWinUtf8 = $ObjectClientKey
    $ObjectClientKey.Name = "chbEncodeWinUtf8"
    $ObjectClientKey.Top = $OffsetPathEventCache.Top
    $ObjectClientKey.Left = $SettingCommandNode.Right + $ChildPatternThreadArray
    $ObjectClientKey.Height = $TableDriverTraceData
    $ObjectClientKey.Width = 60
    $ObjectClientKey.Text = "UTF-8"
    $ObjectClientKey.Anchor = "Bottom, Left"
    $ContextStatusDate.Controls.Add($ObjectClientKey)

    $LengthFilterList = New-Object System.Windows.Forms.CheckBox
    $script:FolderCacheNodeRow.chbEncodeWinUtf16 = $LengthFilterList
    $LengthFilterList.Name = "chbEncodeWinUtf16"
    $LengthFilterList.Top = $OffsetPathEventCache.Top
    $LengthFilterList.Left = $ObjectClientKey.Right + $ChildPatternThreadArray
    $LengthFilterList.Height = $TableDriverTraceData
    $LengthFilterList.Width = 70
    $LengthFilterList.Text = "UTF-16"
    $LengthFilterList.Anchor = "Bottom, Left"
    $ContextStatusDate.Controls.Add($LengthFilterList)

    $QueueIdStackFlag = New-Object System.Windows.Forms.CheckBox
    $script:FolderCacheNodeRow.chbEncodeWinKoi8 = $QueueIdStackFlag
    $QueueIdStackFlag.Name = "chbEncodeWinKoi8"
    $QueueIdStackFlag.Top = $OffsetPathEventCache.Top
    $QueueIdStackFlag.Left = $LengthFilterList.Right + $ChildPatternThreadArray
    $QueueIdStackFlag.Height = $TableDriverTraceData
    $QueueIdStackFlag.Width = 60
    $QueueIdStackFlag.Text = "KOI-8"
    $QueueIdStackFlag.Anchor = "Bottom, Left"
    $ContextStatusDate.Controls.Add($QueueIdStackFlag)    
    
    $StatusMethodFile = New-Object System.Windows.Forms.GroupBox
    $StatusMethodFile.Name = "gbCommonParams"
    $StatusMethodFile.Text = "Common parameters"
    $StatusMethodFile.Top = $ContextStatusDate.Bottom + $ArrayLimitListSource
    $StatusMethodFile.Left = $ModeProcessLimitDriver
    $StatusMethodFile.Width = $StateFileFilter
    $StatusMethodFile.Height = 70
    $StatusMethodFile.Anchor = "Bottom, Left, Right"
    $IdSettingCell.Controls.Add($StatusMethodFile)
    $FileConfigLimit = $StatusMethodFile.Width - $ModeProcessLimitDriver - $SourceStateStack
    $GroupCacheIndex = New-Object System.Windows.Forms.ToolTip
    $GroupCacheIndex.SetToolTip($StatusMethodFile, "Applies both to content search and filename search")
    $GroupCacheIndex.IsBalloon = $true    
    
    $ActionProcessStream = New-Object System.Windows.Forms.Label
    $ActionProcessStream.Name = "lbFileDateStart"
    $ActionProcessStream.Top = $LogGroupValue
    $ActionProcessStream.Text = "File start date:"
    $ActionProcessStream.Left = $ModeProcessLimitDriver
    $ActionProcessStream.Height = $MethodTargetStatus
    $ActionProcessStream.Width = 150
    $ActionProcessStream.AutoEllipsis = $true
    $ActionProcessStream.Anchor = "Bottom, Left"
    $StatusMethodFile.Controls.Add($ActionProcessStream)
    $CacheOutputArrayEngine = New-Object System.Windows.Forms.ToolTip
    $CacheOutputArrayEngine.SetToolTip($ActionProcessStream, "Files will be searched from this date and later. If empty, search will be applied to all files")
    $CacheOutputArrayEngine.IsBalloon = $true

    $IndexConfigProcess = Save-FilterLevelItem
    $script:FolderCacheNodeRow.dpFileDateStart = $IndexConfigProcess
    $IndexConfigProcess.Width = $ActionProcessStream.Width
    $IndexConfigProcess.Top = $ActionProcessStream.Bottom
    $IndexConfigProcess.Left = $ModeProcessLimitDriver
    $IndexConfigProcess.Anchor = "Bottom, Left"
    $StatusMethodFile.Controls.Add($IndexConfigProcess)    
    
    $ArrayOffsetCell = New-Object System.Windows.Forms.Label
    $ArrayOffsetCell.Name = "lbFileDateEnd"
    $ArrayOffsetCell.Top = $LogGroupValue
    $ArrayOffsetCell.Text = "File end date:"
    $ArrayOffsetCell.Left = $ActionProcessStream.Right + $ChildPatternThreadArray * 3
    $ArrayOffsetCell.Height = $MethodTargetStatus
    $ArrayOffsetCell.Width = 150
    $ArrayOffsetCell.AutoEllipsis = $true
    $ArrayOffsetCell.Anchor = "Bottom, Left"
    $StatusMethodFile.Controls.Add($ArrayOffsetCell)
    $DestinationResultParam = New-Object System.Windows.Forms.ToolTip
    $DestinationResultParam.SetToolTip($ArrayOffsetCell, "Files will be searched to this date and earlier. If empty, search will be applied to all files")
    $DestinationResultParam.IsBalloon = $true

    $StatusRangeDate = Save-FilterLevelItem
    $script:FolderCacheNodeRow.dpFileDateEnd = $StatusRangeDate
    $StatusRangeDate.Width = 150
    $StatusRangeDate.Top = $ArrayOffsetCell.Bottom
    $StatusRangeDate.Left = $ArrayOffsetCell.Left
    $StatusRangeDate.Anchor = "Bottom, Left"
    $StatusMethodFile.Controls.Add($StatusRangeDate)    
    
    $RecordsetValueIndex = New-Object System.Windows.Forms.CheckBox
    $script:FolderCacheNodeRow.chbAutoSaveResults = $RecordsetValueIndex
    $RecordsetValueIndex.Name = "chbAutoSaveResults"
    $RecordsetValueIndex.Top = $StatusMethodFile.Bottom + $ArrayLimitListSource
    $RecordsetValueIndex.Left = $ModeProcessLimitDriver
    $RecordsetValueIndex.Height = $TableDriverTraceData
    $RecordsetValueIndex.Width = 115
    $RecordsetValueIndex.Text = "Auto-save results"
    $RecordsetValueIndex.Checked = $false
    $RecordsetValueIndex.Anchor = "Bottom, Left"
    $IdSettingCell.Controls.Add($RecordsetValueIndex)    
    $RecordsetValueIndex.Add_CheckedChanged({
            param($s, $e)
   
            $TimeSourceItemProcess = $s.Parent
            $ProfileFilterBuffer = $TimeSourceItemProcess.Controls["txtAutoSaveResults"]
            $CellTimeCommandKey = $TimeSourceItemProcess.Controls["btnAutoSaveResults"]

            $ProfileFilterBuffer.Visible = $s.Checked
            $CellTimeCommandKey.Visible = $s.Checked
        })


    $FlagSourceProfile = New-Object System.Windows.Forms.TextBox
    $script:FolderCacheNodeRow.txtAutoSaveResults = $FlagSourceProfile
    $FlagSourceProfile.Name = "txtAutoSaveResults"
    $FlagSourceProfile.Top = $RecordsetValueIndex.Top
    $FlagSourceProfile.Left = $RecordsetValueIndex.Right + $ChildPatternThreadArray
    $FlagSourceProfile.Height = $TableDriverTraceData
    $FlagSourceProfile.Width = 195
    $FlagSourceProfile.Visible = $false
    $FlagSourceProfile.Anchor = "Bottom, Left"
    $IdSettingCell.Controls.Add($FlagSourceProfile)

    $EngineRecordToken = New-Object System.Windows.Forms.Button
    $EngineRecordToken.Name = "btnAutoSaveResults"
    $EngineRecordToken.Text = "..."
    $EngineRecordToken.Top = $FlagSourceProfile.Top - 1
    $EngineRecordToken.Left = $FlagSourceProfile.Right - 2
    $EngineRecordToken.Height = $FlagSourceProfile.Height
    $EngineRecordToken.Width = 23
    $EngineRecordToken.Visible = $false
    $EngineRecordToken.Anchor = "Bottom, Left"
    $IdSettingCell.Controls.Add($EngineRecordToken)
    $EngineRecordToken.Add_Click({
            param($s, $e)
            $FilterLimitArrayDate = New-Object System.Windows.Forms.SaveFileDialog
            $FilterLimitArrayDate.Filter = "CSV files (*.csv)|*.csv|Text files (*.txt)|*.txt|All files (*.*)|*.*"
            if ($FilterLimitArrayDate.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
                $TypeEngineRecord = $s.Parent
                $SizeKeyResultSource = $TypeEngineRecord.Controls["txtAutoSaveResults"]
                $SizeKeyResultSource.Text = $FilterLimitArrayDate.FileName
            }
        })    
}

function Copy-ProcessTimeFilter {
    param (
        [string]$encoding
    )

    $ArrayTargetFolder = @{
        "windows-1251" = $true
        "utf-8"        = $false
        "utf-16"       = $false
        "koi8-r"       = $false
    }

    $encoding = $encoding.Trim().ToLower()

    if ([string]::IsNullOrEmpty($encoding)) { return $ArrayTargetFolder }

    $TimeScriptTypeCell = Pop-LogMessageIndex -str $encoding
    
    foreach ($OffsetRowPattern in $TimeScriptTypeCell) {
        $KeyCellObject = Test-SettingTypeFieldConfig -name $OffsetRowPattern
        if ($KeyCellObject.Length -ne 0) { $ArrayTargetFolder[$KeyCellObject] = $true }
    }

    return $ArrayTargetFolder
}

function Initialize-FileKeyLevel {
    param (
        [string]$encodings
    )

    if (-not $encodings) { 
        $script:FolderCacheNodeRow.chbEncodeWin1251.Checked = $false
        $script:FolderCacheNodeRow.chbEncodeWinUtf8.Checked = $false
        $script:FolderCacheNodeRow.chbEncodeWinUtf16.Checked = $false
        $script:FolderCacheNodeRow.chbEncodeWinKoi8.Checked = $false
        return 
    }
    
    $NameOptionTaskThread = Copy-ProcessTimeFilter -encoding $encodings
    $script:FolderCacheNodeRow.chbEncodeWin1251.Checked = $NameOptionTaskThread["windows-1251"]
    $script:FolderCacheNodeRow.chbEncodeWinUtf8.Checked = $NameOptionTaskThread["utf-8"]
    $script:FolderCacheNodeRow.chbEncodeWinUtf16.Checked = $NameOptionTaskThread["utf-16"]
    $script:FolderCacheNodeRow.chbEncodeWinKoi8.Checked = $NameOptionTaskThread["koi8-r"]
}

function Set-LevelMethodSetting {
    $EventValueTable = @()

    if ($script:FolderCacheNodeRow.chbEncodeWin1251.Checked) { $EventValueTable += "windows-1251" }
    if ($script:FolderCacheNodeRow.chbEncodeWinUtf8.Checked) { $EventValueTable += "utf-8" }
    if ($script:FolderCacheNodeRow.chbEncodeWinUtf16.Checked) { $EventValueTable += "utf-16" }
    if ($script:FolderCacheNodeRow.chbEncodeWinKoi8.Checked) { $EventValueTable += "koi8-r" }

    if ($EventValueTable.Length -eq 0) { return "" }
    return $EventValueTable -join ", "
}

function Group-ClientSessionProfileContext {
    param (
        [hashtable]$params,
        [boolean]$clear = $false
    )
    
    if ($params.ContainsKey('locations')) {
        New-CellProcessVersion
        Sync-IdCacheParentTrace -locations $params.locations | Out-Null
    }
    elseif ($clear) { New-CellProcessVersion | Out-Null }
    

    if ($params.ContainsKey('searchPatterns')) {
        Lock-RecordsetFormatLog
        New-FolderIndexSettingTime -searchPatterns $params.searchPatterns | Out-Null
    }
    elseif ($clear) { New-CellProcessVersion | Out-Null }
    

    if ($params.ContainsKey('allowedMasks')) { $script:FolderCacheNodeRow.txtAllowedMasks.Text = $params.allowedMasks }
    elseif ($clear) { $script:FolderCacheNodeRow.txtAllowedMasks.Text = "" }
    
    
    if ($params.ContainsKey('excludedMasks')) { $script:FolderCacheNodeRow.txtExcludedMasks.Text = $params.excludedMasks }
    elseif ($clear) { $script:FolderCacheNodeRow.txtExcludedMasks.Text = "" }
    

    if ($params.ContainsKey('maxFileSize')) { $script:FolderCacheNodeRow.cbMaxFileSize.Text = $params.maxFileSize }
    elseif ($clear) { $script:FolderCacheNodeRow.cbMaxFileSize.Text = "" }

    if ($params.ContainsKey('encodings')) { Initialize-FileKeyLevel -encodings $params.encodings }
    elseif ($clear) { Initialize-FileKeyLevel -encodings $null }
    
    if ($params.ContainsKey('resultFilePath')) {
        $script:FolderCacheNodeRow.chbAutoSaveResults.Checked = $params.ResultFilePath.Length -gt 0
        $script:FolderCacheNodeRow.txtAutoSaveResults.Text = $params.resultFilePath
    }
    elseif ($clear) {
        $script:FolderCacheNodeRow.chbAutoSaveResults.Checked = $false 
        $script:FolderCacheNodeRow.txtAutoSaveResults.Text = ""
    }

    if ($params.ContainsKey('fileDateStart')) { $script:FolderCacheNodeRow.dpFileDateStart.Text = $params.fileDateStart }
    elseif ($clear) { $script:FolderCacheNodeRow.dpFileDateStart.Text = "" }

    if ($params.ContainsKey('fileDateEnd')) { $script:FolderCacheNodeRow.dpFileDateEnd.Text = $params.fileDateEnd }
    elseif ($clear) { $script:FolderCacheNodeRow.dpFileDateEnd.Text = "" }
}
$script:LengthLockTokenRecord = ""

function Skip-PathTaskRow {
    param (
        [System.Windows.Forms.Form]$form,
        [System.Windows.Forms.Control]$container
    )


    $KeyTypeTableRecord = Receive-IndexArrayThread
    $HeaderLogSettingDriver = Push-OptionFilterFlag

    $ConfigStateItem = {
        param($s, $e)

        $form = $script:FolderCacheNodeRow.form
        $CacheVersionState = $e.RowIndex
        if ($CacheVersionState -ge 0) {
            $ProfileOffsetFlag = $s.Rows[$CacheVersionState]
            $script:LengthLockTokenRecord = $ProfileOffsetFlag.Cells["FilePath"].Value
            
            $null = $form.BeginInvoke([System.Windows.Forms.MethodInvoker] {
                    Format-ListCommandEngine $script:LengthLockTokenRecord
                })
        }
    }

    $ItemCachePatternIndex = {
        param($s, $e)
        
        if ($e.KeyCode -eq [System.Windows.Forms.Keys]::Enter) {
            if (-not $e.Shift -and -not $e.Control) { Start-TaskFileTableDestination -grid $s | Out-Null } 
            elseif ($e.Shift -and -not $e.Control) { Send-FieldClientOffsetDate -grid $s | Out-Null }
            $e.SuppressKeyPress = $true
        }
    }

    $TypeParamSource = Stop-BufferTypeSource `
        -Container $container `
        -Columns $KeyTypeTableRecord `
        -HeaderLabelHeight $MethodTargetStatus `
        -PaddingTop $LogGroupValue `
        -PaddingBottom $TargetFolderEngine `
        -PaddingLeft $ModeProcessLimitDriver `
        -PaddingRight $SourceStateStack `
        -HeaderLabelText "Results:" `
        -MultiSelect $true `
        -ContextMenuItems $HeaderLogSettingDriver `
        -DefaulExportFileName "results.csv" `
        -OnKeyDown $ItemCachePatternIndex `
        -OnCellDoubleClick $ConfigStateItem

    $script:FolderCacheNodeRow.gridResults = $TypeParamSource
}

function Receive-IndexArrayThread {
    $FolderObjectDateState = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
    $FolderObjectDateState.Name = "#"
    $FolderObjectDateState.HeaderText = "#"
    $FolderObjectDateState.ValueType = [long]
    $FolderObjectDateState.FillWeight = 10

    $DestinationTypeFlagStatus = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
    $DestinationTypeFlagStatus.Name = "FilePath"
    $DestinationTypeFlagStatus.HeaderText = "File Path"
    $DestinationTypeFlagStatus.FillWeight = 130
    $DestinationTypeFlagStatus.DefaultCellStyle.WrapMode = [System.Windows.Forms.DataGridViewTriState]::True

    $RowCacheSourceContext = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
    $RowCacheSourceContext.Name = "FileSize"
    $RowCacheSourceContext.HeaderText = "Size"
    $RowCacheSourceContext.DefaultCellStyle.Alignment = [System.Windows.Forms.DataGridViewContentAlignment]::MiddleRight
    $RowCacheSourceContext.ValueType = [long]
    $RowCacheSourceContext.DefaultCellStyle.Format = "N0"
    $RowCacheSourceContext.FillWeight = 20

    $VersionQueueColumn = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
    $VersionQueueColumn.Name = "FileDate"
    $VersionQueueColumn.HeaderText = "Date"
    $VersionQueueColumn.DefaultCellStyle.Alignment = [System.Windows.Forms.DataGridViewContentAlignment]::MiddleCenter
    $VersionQueueColumn.ValueType = [datetime]
    $VersionQueueColumn.DefaultCellStyle.WrapMode = [System.Windows.Forms.DataGridViewTriState]::True
    $VersionQueueColumn.DefaultCellStyle.Format = "yyyy-MM-dd HH:mm:ss"
    $VersionQueueColumn.FillWeight = 20

    $ReportDateClientList = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
    $ReportDateClientList.Name = "Content"
    $ReportDateClientList.HeaderText = "Content"
    $ReportDateClientList.FillWeight = 70
    $ReportDateClientList.DefaultCellStyle.WrapMode = [System.Windows.Forms.DataGridViewTriState]::True

    $OutputTokenSourceGroup = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
    $OutputTokenSourceGroup.Name = "RuleDesc"
    $OutputTokenSourceGroup.HeaderText = "Rule"
    $OutputTokenSourceGroup.FillWeight = 50
    $OutputTokenSourceGroup.DefaultCellStyle.WrapMode = [System.Windows.Forms.DataGridViewTriState]::True

    return @($FolderObjectDateState, $DestinationTypeFlagStatus, $RowCacheSourceContext, $VersionQueueColumn, $ReportDateClientList, $OutputTokenSourceGroup)
}

function Push-OptionFilterFlag {    
    $RecordsetTraceEvent = New-Object System.Windows.Forms.ToolStripMenuItem "Open File                            ENTER" 
    $RecordsetTraceEvent.Add_Click({ 
            param($s, $e)
            $FolderProcessKeyConfig = $script:FolderCacheNodeRow.gridResults
            Start-TaskFileTableDestination -grid $FolderProcessKeyConfig | Out-Null 
        })
    
    $EntryInputStatusTrace = New-Object System.Windows.Forms.ToolStripMenuItem "Open Folder                       SHIFT+ENTER"
    $EntryInputStatusTrace.Add_Click({
            param($s, $e)
            $BufferEngineProcessState = $script:FolderCacheNodeRow.gridResults
            Send-FieldClientOffsetDate -grid $BufferEngineProcessState | Out-Null
        })
    
    $VersionDriverPath = New-Object System.Windows.Forms.ToolStripSeparator
    
    $CommandFilterCountRecord = New-Object System.Windows.Forms.ToolStripMenuItem "Copy file with full path"
    $CommandFilterCountRecord.ShortcutKeys = [System.Windows.Forms.Keys]::Control -bor [System.Windows.Forms.Keys]::Shift -bor [System.Windows.Forms.Keys]::S
    $CommandFilterCountRecord.ShowShortcutKeys = $true
    $CommandFilterCountRecord.Add_Click({
            param($s, $e)

            $ArrayIndexStreamRecordset = $script:FolderCacheNodeRow.gridResults
            $LockTypeIdStream = $ArrayIndexStreamRecordset.SelectedRows
            if ($null -eq $LockTypeIdStream -or $LockTypeIdStream.Count -eq 0) { return }

            $QueryKeyChild = Mount-SizeValueRecord
            if (-not $QueryKeyChild) { return }
            
            $OutputTypeDateIndex = @(Read-GroupFileStreamValue -grid $ArrayIndexStreamRecordset)
            Find-ValueTargetToken -Files $OutputTypeDateIndex -DestRoot $QueryKeyChild
        })
    
    $HeaderObjectStatus = New-Object System.Windows.Forms.ToolStripMenuItem "Copy file to clipboard"
    $HeaderObjectStatus.ShortcutKeys = [System.Windows.Forms.Keys]::Control -bor [System.Windows.Forms.Keys]::Shift -bor [System.Windows.Forms.Keys]::C
    $HeaderObjectStatus.ShowShortcutKeys = $true

    $HeaderObjectStatus.Add_Click({
            param($s, $e)
            $CacheOutputRecordsetOffset = $script:FolderCacheNodeRow.gridResults
            Join-ClientThreadDestinationId $CacheOutputRecordsetOffset | Out-Null
        })
    
    $CellGroupPath = New-Object System.Windows.Forms.ToolStripSeparator

    return @($RecordsetTraceEvent, $EntryInputStatusTrace, $VersionDriverPath, $CommandFilterCountRecord, $HeaderObjectStatus, $CellGroupPath)
}

function Join-ClientThreadDestinationId {
    param([System.Windows.Forms.DataGridView]$grid)

    $LimitReportPath = $grid.SelectedRows
    if ($null -eq $LimitReportPath -or $LimitReportPath.Count -eq 0) { return }

    $ParamColumnLimitGroup = New-Object System.Collections.Specialized.StringCollection
    foreach ($HandleSizeSource in $LimitReportPath) {
        $SizeFlagOption = $HandleSizeSource.Cells["FilePath"].Value
        if ($ParamColumnLimitGroup.Contains($SizeFlagOption)) { continue }
        $ParamColumnLimitGroup.Add($SizeFlagOption)
    }

    Group-ObjectCommandThread $ParamColumnLimitGroup
}

function Find-ValueTargetToken {
    param(
        [string[]]$Files,
        [string]$DestRoot
    )

    if ($Files.Count -eq 0) { return }

    $LevelClientListSize = @()
    $RowFormatInput = $files.Count
    $QueryRangeChildOffset = 0
    $StreamDestinationFilter = 0

    $QueryFieldThread = Save-FileBufferRangeRecordset -Total $RowFormatInput -Label "Copying..."
    foreach ($RangeIdFlag in $Files) {
        $FilterChildClient = Select-PatternFormatArray -SourceFile $RangeIdFlag -DestRoot $DestRoot
        if (-not $FilterChildClient) {
            $QueryRangeChildOffset++
        }
        else {
            $LevelClientListSize += ($RangeIdFlag + " - " + $FilterChildClient)
        }
        
        $StreamDestinationFilter++
        $QueryFieldThread.Update($StreamDestinationFilter)
    }
    $QueryFieldThread.Close()

    
    if ($LevelClientListSize.Count -eq 0) { return }

    $LimitCacheParent = "Copied $QueryRangeChildOffset of $RowFormatInput files to '$DestRoot'"
    $LimitCacheParent += "`r`n`r`nErrors:`r`n`r`n"

    $LevelTypeSession = 5
    $RecordsetSizeMessage = @($LevelClientListSize | Select-Object -First $LevelTypeSession)
    $LimitCacheParent += ($RecordsetSizeMessage -join "`r`n`r`n")

    if ($LevelClientListSize.Count -gt $LevelTypeSession) {
        $LengthScriptData = $LevelClientListSize.Count - $LevelTypeSession
        $LimitCacheParent += "`r`n`r`n...and $LengthScriptData more errors"
    }
    
    Unlock-ObjectNodePattern $LimitCacheParent
}

$script:ContextOutputBufferRecord = ""
function Mount-SizeValueRecord {
    $TargetTokenFlag = New-Object System.Windows.Forms.FolderBrowserDialog

    if ($script:ContextOutputBufferRecord -and (Test-Path $script:ContextOutputBufferRecord)) {
        $TargetTokenFlag.SelectedPath = $script:ContextOutputBufferRecord
    }

    $StateParentFormat = $TargetTokenFlag.ShowDialog()
    if ($StateParentFormat -eq [System.Windows.Forms.DialogResult]::OK) {
        $script:ContextOutputBufferRecord = $TargetTokenFlag.SelectedPath
        return $script:ContextOutputBufferRecord
    }
    else {
        return $null
    }
}

function Start-TaskFileTableDestination {
    param ([System.Windows.Forms.DataGridView]$grid)

    $DateSettingDestination = @(Read-GroupFileStreamValue -grid $grid)
    if ($DateSettingDestination.Count -eq 0) { return }

    $CommandRecordsetSourceList = 0
    foreach ($LengthTraceStackQuery in $DateSettingDestination) {
        Format-ListCommandEngine $LengthTraceStackQuery
        $CommandRecordsetSourceList++
        if ($CommandRecordsetSourceList -ge 20) { break }
    }
}

function Send-FieldClientOffsetDate {
    param ([System.Windows.Forms.DataGridView]$grid)

    $TimeNodeLockMessage = @(Read-GroupFileStreamValue -grid $grid)
    if ($TimeNodeLockMessage.Count -eq 0) { return }

    $IndexMessageOutput = 0
    foreach ($ResultActionSourceOption in $TimeNodeLockMessage) {
        Clear-PatternQueueValue $ResultActionSourceOption
        $IndexMessageOutput++
        if ($IndexMessageOutput -ge 20) { break }
    }
}

function Read-GroupFileStreamValue {
    param ([System.Windows.Forms.DataGridView]$grid)

    $ErrorFormatArrayCommand = $grid.SelectedRows
    if ($null -eq $ErrorFormatArrayCommand -or $ErrorFormatArrayCommand.Count -eq 0) { return ,@() }

    $ValueGroupRecordsetIndex = @()
    foreach ($StatusSourceParam in $ErrorFormatArrayCommand) {
        $OffsetEventFolderCell = $StatusSourceParam.Cells["FilePath"].Value
        $ValueGroupRecordsetIndex += $OffsetEventFolderCell
    }
    
    return @(Select-ArrayVersionMethodIndex -Arr $ValueGroupRecordsetIndex)
}

function Copy-FilterConfigOption {
    param(
        [string]$resultFilePath,
        [System.Collections.Specialized.OrderedDictionary]$values
    )

    $ArrayTimeParentTask = $script:FolderCacheNodeRow.gridResults
    $script:ArrayValueDriver.totalFound++

    $values["#"] = $script:ArrayValueDriver.totalFound

    Close-ReportObjectEngine -grid $ArrayTimeParentTask -values $values

    $script:ArrayValueDriver.session.unsaved = $true

    if (-not $resultFilePath) { return }
    Initialize-ConfigRangeCell -savePath $resultFilePath -values $values 
}
$script:RowProfileStream = $null

$script:ReportResultArray = [hashtable]::Synchronized(@{
        params            = $null
        setStatusText     = ""
        resultsQueue      = [System.Collections.Queue]::Synchronized((New-Object System.Collections.Queue))
        hasError          = $null
        searchJustStarted = $false
        searchStopped     = $false
        isDebug           = $false
        resume            = $false
    })

function Join-FlagTimeItemSession {
    param(
        [hashtable]$params,
        [boolean]$resume
    )

    Resize-ListPathEvent | Out-Null

    $ParentFieldQuery = [runspacefactory]::CreateRunspace()
    $ParentFieldQuery.ApartmentState = "STA"
    $ParentFieldQuery.ThreadOptions = "ReuseThread"
    $ParentFieldQuery.Open()

    $CellArrayLimit = [powershell]::Create()
    $CellArrayLimit.Runspace = $ParentFieldQuery

    $script:HandleCacheDataEvent.ps = $CellArrayLimit
    $script:HandleCacheDataEvent.rs = $ParentFieldQuery

    $TypeEventQueueHeader = Move-ScriptArrayMode

    $null = $CellArrayLimit.AddScript($TypeEventQueueHeader).Invoke()
    $CellArrayLimit.Commands.Clear()

    $script:ReportResultArray.params = $params
    $script:ReportResultArray.setStatusText = ""
    $script:ReportResultArray.resultsQueue = [System.Collections.Queue]::Synchronized((New-Object System.Collections.Queue))
    $script:ReportResultArray.hasError = $null
    $script:ReportResultArray.searchJustStarted = $false
    $script:ReportResultArray.searchStopped = $false
    $script:ReportResultArray.isDebug = Rename-NodeMessageTokenFile
    $script:ReportResultArray.resume = $resume

    $FolderProcessNode = Format-ContextLengthConfig
    $null = $CellArrayLimit.AddScript($FolderProcessNode).AddArgument($script:ReportResultArray) 

    $CellArrayLimit.BeginInvoke()

    $script:RowProfileStream = New-Object System.Windows.Forms.Timer
    $script:RowProfileStream.Interval = 200 
    $script:RowProfileStream.Start()

    $IndexQueueClientChild = Initialize-IndexStatusChildProfile
    $script:RowProfileStream.Add_Tick($IndexQueueClientChild)
                
         

}

function Format-ContextLengthConfig {
    return (Get-Command -Name Find-StackDataFilter | Select-Object -ExpandProperty Definition)
}

function Find-StackDataFilter {
    param ([System.Collections.IDictionary]$context)
    
    $script:ReportResultArray = $context

    if ( $script:ReportResultArray.isDebug ) { $DebugPreference = 'Continue' }    

    Remove-ThreadLockEntry "***************************** Start-InRunspace *****************************"
    try {
        Remove-ThreadLockEntry "Runspace start"

        $NodeFlagArray = @{}
        foreach ($EntrySizeRecordName in $script:ReportResultArray.params.Keys) {
            $NodeFlagArray[$EntrySizeRecordName] = $script:ReportResultArray.params[$EntrySizeRecordName]
        }

        $NodeFlagArray.setStatusText = {
            param([string]$text)
            $script:ReportResultArray.setStatusText = $text
        } 
        $NodeFlagArray.addToResult = {
            param([System.Collections.Specialized.OrderedDictionary]$values)
            $script:ReportResultArray.resultsQueue.Enqueue($values)
        }
        $NodeFlagArray.onError = {
            param([string]$err)
            $script:ReportResultArray.hasError = $err
        } 
        $NodeFlagArray.onSearchStart = {
            $script:ReportResultArray.searchJustStarted = $true
        } 
        $NodeFlagArray.onSearchStop = {
            param ([string]$msg)
            $script:ReportResultArray.searchStopped = $msg
        }

        Search-OutputItemActionHandle -searchParams $NodeFlagArray -resume $script:ReportResultArray.resume | Out-Null
        Remove-ThreadLockEntry "Runspace end"
    }
    catch {
        New-ChildRangeLimit $_
    }
    finally {
        Remove-ThreadLockEntry "----------------------------- Runspace finished ----------------------------"
    }

        
}
function Initialize-IndexStatusChildProfile {
    return {
        if ($script:ReportResultArray.searchJustStarted) { 
            $script:ReportResultArray.searchJustStarted = $false
            Exit-TargetPatternNode | Out-Null
        }

        if ($script:ReportResultArray.setStatusText) { Find-MethodEngineHeaderLock $script:ReportResultArray.setStatusText | Out-Null }
                
        if (($script:ReportResultArray.resultsQueue.Count) -gt 0) {
            while ($script:ReportResultArray.resultsQueue.Count -gt 0) {
                $QueryClientReport = $script:ReportResultArray.resultsQueue.Dequeue()
                Copy-FilterConfigOption -resultFilePath $script:ReportResultArray.params.resultFilePath -values $QueryClientReport | Out-Null
            }
        }

        if ($script:ReportResultArray.hasError) {
            $QueryVersionLogPath = $script:ReportResultArray.hasError
            $script:ReportResultArray.hasError = $null
            $script:RowProfileStream.Stop()
            Hide-ObjectFormatBufferOption $QueryVersionLogPath
        }

        if ($script:ReportResultArray.searchStopped -ne $false) {
            $script:RowProfileStream.Stop()
            $LogColumnTarget = $script:ReportResultArray.searchStopped
            $script:ReportResultArray.searchStopped = $false
            Save-RecordsetSessionTask -msg $LogColumnTarget | Out-Null
        }
    }
}

function Resize-ListPathEvent {
    if ($null -ne $script:HandleCacheDataEvent.ps) { 
        $script:HandleCacheDataEvent.ps.Dispose() 
        $script:HandleCacheDataEvent.ps = $null
    }

    if ($null -ne $script:HandleCacheDataEvent.rs) {
        $script:HandleCacheDataEvent.rs.Dispose()
        $script:HandleCacheDataEvent.rs = $null
    }
}

function Move-ScriptArrayMode {
    $ResultGroupMethodLimit = $PSVersionTable.PSVersion
    
    $RowTokenError = $null

    if ($ResultGroupMethodLimit.Major -lt 3 ) {         
        $RowTokenError = Get-Command -CommandType Function | Where-Object { $_.Name -cmatch '^[A-Z][a-zA-Z0-9]+-[A-Z][a-zA-Z0-9]+$' -and $_.Name -ne "Get-Verb" } 
    }
    else {        
        $RowTokenError = Get-Command -ListImported -CommandType Function | Where-Object { $_.Name -cmatch '^[A-Z][a-zA-Z0-9]+-[A-Z][a-zA-Z0-9]+$' -and $_.Name -ne "Get-Verb" -and -not $_.Source } 
    }

    $ReportTypeColumn = @()
    foreach ($LengthKeyRowColumn in $RowTokenError) {
        $ReportTypeColumn += "function $($LengthKeyRowColumn.Name) {" + $LengthKeyRowColumn.Definition + "}"
    }

    return ($ReportTypeColumn -join "`n`n")
}
function Save-OffsetContextIndex {
    param (
        [System.Windows.Forms.Form]$form,
        [System.Windows.Forms.TabControl]$tabControl
    )

    $MessageNodeMethodTime = New-Object System.Windows.Forms.TabPage
    $script:FolderCacheNodeRow.tabPageResult = $MessageNodeMethodTime
    $MessageNodeMethodTime.Name = "tabPageResult"
    $MessageNodeMethodTime.Text = 'Results'
    $tabControl.TabPages.Add($MessageNodeMethodTime)
    [void]$MessageNodeMethodTime.Handle 
    
    Skip-PathTaskRow -form $form -container $MessageNodeMethodTime | Out-Null    
    
}
function Initialize-StateCommandTime {
    try {
        $DateObjectRecordPath = New-Object System.Windows.Forms.SaveFileDialog
        $DateObjectRecordPath.Filter = "XML files (*.xml)|*.xml"
        $DateObjectRecordPath.FileName = "search-session.xml"
        if ($DateObjectRecordPath.ShowDialog() -ne 'OK') { return }

        $CommandIndexTable = $script:FolderCacheNodeRow.gridResults
        $GroupErrorStackKey = $script:FolderCacheNodeRow.gridLocations
        $CacheRangeClientType = $script:FolderCacheNodeRow.gridSearchPatterns
        $TraceFilterMethodFile = @{}

        $ConfigFlagFieldSource = 0
        $CountKeyCountMode = Save-FileBufferRangeRecordset -Total 3 -Label "Saving..." -canStop $true

        $TaskTargetSource = [System.Diagnostics.Stopwatch]::StartNew()

        $MessageQueryValueCount = New-Object System.IO.StringWriter
        $ChildResultValueFilter = $CommandIndexTable.DataSource.DataSource
        if (-not $ChildResultValueFilter.TableName) { $ChildResultValueFilter.TableName = "GridResults" }
        $ChildResultValueFilter.WriteXml($MessageQueryValueCount, [System.Data.XmlWriteMode]::WriteSchema)
        $ConfigFlagFieldSource++
        $CountKeyCountMode.Update($ConfigFlagFieldSource)

        $KeyHeaderTaskConfig = New-Object System.IO.StringWriter
        $DataThreadOptionSetting = $GroupErrorStackKey.DataSource.DataSource
        if (-not $DataThreadOptionSetting.TableName) { $DataThreadOptionSetting.TableName = "GridLocations" }
        $DataThreadOptionSetting.WriteXml($KeyHeaderTaskConfig, [System.Data.XmlWriteMode]::WriteSchema)
        $ConfigFlagFieldSource++
        $CountKeyCountMode.Update($ConfigFlagFieldSource)

        $ArrayMessageStream = New-Object System.IO.StringWriter
        $ErrorClientParam = $CacheRangeClientType.DataSource.DataSource
        if (-not $ErrorClientParam.TableName) { $ErrorClientParam.TableName = "GridSearchPatterns" }
        $ErrorClientParam.WriteXml($ArrayMessageStream, [System.Data.XmlWriteMode]::WriteSchema)
        $ConfigFlagFieldSource++
        $CountKeyCountMode.Update($ConfigFlagFieldSource)


        $QueueValueDate = $null
        $TokenOptionLengthRecord = $null
        $StreamIdClientColumn = $null
        $EventInputLogIndex = 0
        if ($script:ArrayValueDriver.session) {
            $QueueValueDate = $script:ArrayValueDriver.session.locationValue
            $TokenOptionLengthRecord = $script:ArrayValueDriver.session.locationType
            $StreamIdClientColumn = $script:ArrayValueDriver.session.filePath
            $EventInputLogIndex = $script:ArrayValueDriver.totalFound
        }

        $TraceFilterMethodFile["GridResults"] = $MessageQueryValueCount.ToString()
        $TraceFilterMethodFile["GridLocations"] = $KeyHeaderTaskConfig.ToString()        
        $TraceFilterMethodFile["GridSearchPatterns"] = $ArrayMessageStream.ToString()
        $TraceFilterMethodFile["AllowedMasks"] = $script:FolderCacheNodeRow.txtAllowedMasks.Text
        $TraceFilterMethodFile["ExcludedMasks"] = $script:FolderCacheNodeRow.txtExcludedMasks.Text
        $TraceFilterMethodFile["MaxFileSize"] = $script:FolderCacheNodeRow.cbMaxFileSize.Text
        $TraceFilterMethodFile["Encodings"] = Set-LevelMethodSetting
        $TraceFilterMethodFile["AutoSaveResults"] = $script:FolderCacheNodeRow.chbAutoSaveResults.Checked
        $TraceFilterMethodFile["ResultFilePath"] = $script:FolderCacheNodeRow.txtAutoSaveResults.Text.Trim()
        $TraceFilterMethodFile["FileDateStart"] = $script:FolderCacheNodeRow.dpFileDateStart.Text
        $TraceFilterMethodFile["FileDateEnd"] = $script:FolderCacheNodeRow.dpFileDateEnd.Text
        $TraceFilterMethodFile["ResumeLocationValue"] = $QueueValueDate
        $TraceFilterMethodFile["ResumeLocationType"] = $TokenOptionLengthRecord
        $TraceFilterMethodFile["ResumeFilePath"] = $StreamIdClientColumn
        $TraceFilterMethodFile["VisitedPaths"] = $script:ArrayValueDriver.session.visitedPaths
        $TraceFilterMethodFile["TotalFound"] = $EventInputLogIndex

        $TraceFilterMethodFile | Export-Clixml $DateObjectRecordPath.FileName

        $CountKeyCountMode.Close()
        $TaskTargetSource.Stop()

        $script:ArrayValueDriver.session.unsaved = $false
        $ValueFolderSourceId = Skip-LimitSourceEvent -seconds $TaskTargetSource.Elapsed.TotalSeconds

        Unlock-ObjectNodePattern "Session saved to file: $($DateObjectRecordPath.FileName) in $ValueFolderSourceId"
    }
    catch {
        $CountKeyCountMode.Close()
        Write-Error "Failed to save session: $($_.Exception)"
        Hide-ObjectFormatBufferOption "Failed to save session: $($_.Exception.Message)"
    }
}

function Pop-CellSettingActionProfile {
    if ($PSVersionTable.PSVersion.Major -lt 5) {         
        Hide-ObjectFormatBufferOption "This function is not supported in PowerShell 2.0"
        return 
    }

    try {
        $RowHandleCacheId = New-Object System.Windows.Forms.OpenFileDialog
        $RowHandleCacheId.Filter = "XML files (*.xml)|*.xml"
        if ($RowHandleCacheId.ShowDialog() -ne 'OK') { return }


        if (-not (Test-Path $RowHandleCacheId.FileName)) {
            Hide-ObjectFormatBufferOption "File not found: $($RowHandleCacheId.FileName)"
            return $null
        }

        $RangeReportFilter = $script:FolderCacheNodeRow.gridResults
        $ProcessSourceVersionEvent = $script:FolderCacheNodeRow.gridLocations
        $LimitKeyTokenClient = $script:FolderCacheNodeRow.gridSearchPatterns

        $QueryRangeThreadArray = 0
        $StatusPathFormatEntry = [System.Diagnostics.Stopwatch]::StartNew()
        $RecordOutputClientValue = Save-FileBufferRangeRecordset -Total 3 -Label "Loading..." -canStop $true 

        $LengthPatternStatusEvent = Import-Clixml $RowHandleCacheId.FileName

        $LevelFlagScript = New-Object System.IO.StringReader($LengthPatternStatusEvent["GridSearchPatterns"])
        $ResultFlagVersionStack = New-Object System.Data.DataTable
        [void]$ResultFlagVersionStack.ReadXml($LevelFlagScript)
        $LimitKeyTokenClient.DataSource.DataSource = $ResultFlagVersionStack
        $QueryRangeThreadArray++
        $RecordOutputClientValue.Update($QueryRangeThreadArray)

        $LevelFlagScript = New-Object System.IO.StringReader($LengthPatternStatusEvent["GridLocations"])
        $OptionFolderLogValue = New-Object System.Data.DataTable
        [void]$OptionFolderLogValue.ReadXml($LevelFlagScript)
        $ProcessSourceVersionEvent.DataSource.DataSource = $OptionFolderLogValue
        $QueryRangeThreadArray++
        $RecordOutputClientValue.Update($QueryRangeThreadArray)

        $LevelFlagScript = New-Object System.IO.StringReader($LengthPatternStatusEvent["GridResults"])
        $OutputValueVersionHeader = New-Object System.Data.DataTable
        [void]$OutputValueVersionHeader.ReadXml($LevelFlagScript)
        $RangeReportFilter.DataSource.DataSource = $OutputValueVersionHeader
        $QueryRangeThreadArray++
        $RecordOutputClientValue.Update($QueryRangeThreadArray)

        $script:FolderCacheNodeRow.txtAllowedMasks.Text = $LengthPatternStatusEvent["AllowedMasks"]
        $script:FolderCacheNodeRow.txtExcludedMasks.Text = $LengthPatternStatusEvent["ExcludedMasks"]
        $script:FolderCacheNodeRow.cbMaxFileSize.Text = $LengthPatternStatusEvent["MaxFileSize"]
        Initialize-FileKeyLevel -encodings $LengthPatternStatusEvent["Encodings"]
        $script:FolderCacheNodeRow.dpFileDateStart.Text = $LengthPatternStatusEvent["FileDateStart"]
        $script:FolderCacheNodeRow.dpFileDateEnd.Text = $LengthPatternStatusEvent["FileDateEnd"]
        $script:FolderCacheNodeRow.chbAutoSaveResults.Checked = $LengthPatternStatusEvent["AutoSaveResults"]
        $script:FolderCacheNodeRow.txtAutoSaveResults.Text = $LengthPatternStatusEvent["ResultFilePath"]
        $script:ArrayValueDriver.session.locationValue = $LengthPatternStatusEvent["ResumeLocationValue"]
        $script:ArrayValueDriver.session.locationType = $LengthPatternStatusEvent["ResumeLocationType"]
        $script:ArrayValueDriver.session.filePath = $LengthPatternStatusEvent["ResumeFilePath"]
        $script:ArrayValueDriver.session.visitedPaths = $LengthPatternStatusEvent["VisitedPaths"]
        $script:ArrayValueDriver.totalFound = [int]$LengthPatternStatusEvent["TotalFound"]

        if ($script:ArrayValueDriver.session.locationValue -and $script:ArrayValueDriver.session.locationType -and $script:ArrayValueDriver.session.filePath) {
            $script:FolderCacheNodeRow.txtStatusBar.Text = "Search stopped at $($script:ArrayValueDriver.session.filePath)"
        }
        else { $script:FolderCacheNodeRow.txtStatusBar.Text = "Session resumed" }

        Select-SizeTableFileChild -val $false | Out-Null

        $script:ArrayValueDriver.session.unsaved = $false

        $RecordOutputClientValue.Close()
        $ColumnListArrayContext = Skip-LimitSourceEvent -seconds $StatusPathFormatEntry.Elapsed.TotalSeconds
        Unlock-ObjectNodePattern "Session loaded in $ColumnListArrayContext"
    }
    catch {
        $RecordOutputClientValue.Close()
        Write-Error "Error loading session: $($_.Exception)"
        Hide-ObjectFormatBufferOption "Error loading session: $($_.Exception.Message)"
    }
}
$script:FolderCacheNodeRow = [hashtable]::Synchronized(@{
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

$script:ThreadArrayParent = $null


function Join-KeyNameObject {
    param (
        [hashTable]$baseParams
    )
        
    $form = New-Object System.Windows.Forms.Form
    $script:FolderCacheNodeRow.form = $form
    $form.Name = "form"
    $form.Text = "$($script:QueueRecordSourceDate) v.$($script:PathDataOutputGroup)"
    $form.Width = 950
    $form.Height = 770
    $form.MinimumSize = '450,550'
    $form.StartPosition = "CenterScreen"
    
    $form.Add_FormClosing({
            if ($script:ArrayValueDriver.state -eq "exit" ) {                 
                $_.Cancel = $true
                return 
            } 

            if ($script:ArrayValueDriver.state -ne "running") { 
                if (-not $script:ArrayValueDriver.session.unsaved) {
                    Resize-ListPathEvent
                    return 
                }
                $ProcessQueueMethodType = [System.Windows.Forms.MessageBox]::Show(
                    "You have unsaved session. Close application?",
                    "Confirm Exit",
                    [System.Windows.Forms.MessageBoxButtons]::YesNo,
                    [System.Windows.Forms.MessageBoxIcon]::Warning
                ) 

                if ($ProcessQueueMethodType -eq [System.Windows.Forms.DialogResult]::No) { $_.Cancel = $true } 
                return 
            } 

            $ProcessQueueMethodType = [System.Windows.Forms.MessageBox]::Show(
                "Search is in progress. Cancel search and close application?",
                "Confirm Exit",
                [System.Windows.Forms.MessageBoxButtons]::YesNo,
                [System.Windows.Forms.MessageBoxIcon]::Warning
            ) 

            if ($ProcessQueueMethodType -eq [System.Windows.Forms.DialogResult]::No) {
                $_.Cancel = $true 
                return
            } 
             

            $script:ArrayValueDriver.state = "exit" 
            $_.Cancel = $true

                
            $script:FolderCacheNodeRow.overlayPanel.Visible = $true

            $script:FolderCacheNodeRow.btnStop.Enabled = $false
            $script:FolderCacheNodeRow.btnStop.Text = "Stopping..."
            $script:FolderCacheNodeRow.form.Enabled = $false

            $script:ThreadArrayParent = New-Object System.Windows.Forms.Timer
            $script:ThreadArrayParent.Interval = 200 
            $script:ThreadArrayParent.Start()

            $script:ThreadArrayParent.Add_Tick({
                    if ($script:HandleCacheDataEvent.ps.InvocationStateInfo.State -ne 'Running' -and $script:ThreadArrayParent.Enabled) {
                        $script:ThreadArrayParent.Stop()
                        $script:FolderCacheNodeRow.btnStop.Text = "Stopped..."
                        Resize-ListPathEvent
                        $script:FolderCacheNodeRow.form.Dispose()
                    }
                })
            
        })
    

    
    $ChildModeSource = New-Object System.Windows.Forms.TabControl
    $script:FolderCacheNodeRow.tabControl = $ChildModeSource
    $ChildModeSource.Name = "tabControl"
    $ChildModeSource.width = $form.ClientSize.Width
    $ChildModeSource.Height = $form.ClientSize.Height - 80
    $ChildModeSource.Location = "0,10"
    $ChildModeSource.SizeMode = 'Fixed'
    $ChildModeSource.Anchor = "Top, Bottom, Left, Right"
    $form.Controls.Add($ChildModeSource)
    [void]$form.Handle 
    [void]$ChildModeSource.Handle 

    Receive-SourcePatternQueryConfig -baseParams $baseParams `
        -form $form `
        -tabControl $ChildModeSource | Out-Null
        
    Save-OffsetContextIndex -form $form -tabControl $ChildModeSource | Out-Null
    
          
    $BufferGroupFormatStack = New-Object System.Windows.Forms.StatusStrip
    $BufferGroupFormatStack.Name = "statusStrip"
    
    $NodeLevelBuffer = New-Object System.Windows.Forms.ToolStripStatusLabel
    $script:FolderCacheNodeRow.txtStatusBar = $NodeLevelBuffer
    $NodeLevelBuffer.Name = "txtStatusBar"
    $NodeLevelBuffer.Text = "Ready" 
    $NodeLevelBuffer.BackColor = [System.Drawing.Color]::LightGray
    $NodeLevelBuffer.Spring = $true 
    $NodeLevelBuffer.TextAlign = 'MiddleLeft'
    $BufferGroupFormatStack.Items.Add($NodeLevelBuffer) | Out-Null
    $form.Controls.Add($BufferGroupFormatStack)
        
    $PatternClientStatus = New-Object System.Windows.Forms.Button
    $script:FolderCacheNodeRow.btnSearch = $PatternClientStatus
    $PatternClientStatus.Name = "btnSearch"
    $PatternClientStatus.Text = "Start new Search"
    $PatternClientStatus.Top = $form.ClientSize.Height - 30 - $TargetFolderEngine - $NodeLevelBuffer.Height
    $PatternClientStatus.Left = $form.ClientSize.Width - 110 - $SourceStateStack
    $PatternClientStatus.Size = '110,30'
    $PatternClientStatus.Anchor = "Right, Bottom"
    $PatternClientStatus.Tag = $baseParams 
    $PatternClientStatus.Add_Click({ 
            param($s, $e)
            $MethodActionDriver = $s.Tag
            $script:FolderCacheNodeRow.txtStatusBar.Text = "Starting new search..."
            Search-PatternReportGroupLog -form $form -baseParams $MethodActionDriver | Out-Null 
        })
    $form.Controls.Add($PatternClientStatus)    
    
    $ReportKeySizeSetting = New-Object System.Windows.Forms.Button
    $script:FolderCacheNodeRow.btnStop = $ReportKeySizeSetting
    $ReportKeySizeSetting.Name = "btnStop"
    $ReportKeySizeSetting.Text = "Stop Search"
    $ReportKeySizeSetting.Top = $PatternClientStatus.Top
    $ReportKeySizeSetting.Left = $PatternClientStatus.Left
    $ReportKeySizeSetting.Height = $PatternClientStatus.Height
    $ReportKeySizeSetting.Width = $PatternClientStatus.Width
    $ReportKeySizeSetting.Anchor = "Right, Bottom"
    $ReportKeySizeSetting.Visible = $false
    $ReportKeySizeSetting.Add_Click({ 
            $script:FolderCacheNodeRow.btnStop.Enabled = $false
            $script:FolderCacheNodeRow.btnStop.Text = "Stopping..."
            $script:ArrayValueDriver.state = "stopped" 
        })
    $form.Controls.Add($ReportKeySizeSetting)    
    
    $LengthFlagValue = New-Object System.Windows.Forms.Button
    $script:FolderCacheNodeRow.btnResume = $LengthFlagValue
    $LengthFlagValue.Name = "btnResume"
    $LengthFlagValue.Text = "Resume Search"
    $LengthFlagValue.Top = $ReportKeySizeSetting.Top
    $LengthFlagValue.Height = $ReportKeySizeSetting.Height
    $LengthFlagValue.Width = $ReportKeySizeSetting.Width
    $LengthFlagValue.Left = $ReportKeySizeSetting.Left
    $LengthFlagValue.Anchor = "Right, Bottom"
    $LengthFlagValue.Visible = $false
    $LengthFlagValue.Tag = $baseParams 
    $LengthFlagValue.Add_Click({ 
            param($s, $e)
            $OutputTraceTypeData = $s.Tag
            $script:FolderCacheNodeRow.txtStatusBar.Text = "Resuming search from $($script:ArrayValueDriver.session.filePath)"
            Search-PatternReportGroupLog -form $form -baseParams $OutputTraceTypeData -resume $true | Out-Null 
        })
    $form.Controls.Add($LengthFlagValue)    
    
    $ThreadParamMessage = New-Object System.Windows.Forms.Button
    $script:FolderCacheNodeRow.btnSaveSession = $ThreadParamMessage
    $ThreadParamMessage.Name = "btnSaveSession"
    $ThreadParamMessage.Text = "Save session"
    $ThreadParamMessage.Top = $PatternClientStatus.Top
    $ThreadParamMessage.Left = $ModeProcessLimitDriver
    $ThreadParamMessage.Height = $PatternClientStatus.Height
    $ThreadParamMessage.Width = 85
    $ThreadParamMessage.Anchor = "Left, Bottom"
    $ThreadParamMessage.Add_Click({ 
            Initialize-StateCommandTime
        })
    $form.Controls.Add($ThreadParamMessage)    
    
    $KeyTraceStateName = New-Object System.Windows.Forms.Button
    $script:FolderCacheNodeRow.btnLoadSession = $KeyTraceStateName
    $KeyTraceStateName.Name = "btnLoadSession"
    $KeyTraceStateName.Text = "Load session"
    $KeyTraceStateName.Top = $ThreadParamMessage.Top
    $KeyTraceStateName.Left = $ThreadParamMessage.Right + $ChildPatternThreadArray
    $KeyTraceStateName.Height = $ThreadParamMessage.Height
    $KeyTraceStateName.Width = 85
    $KeyTraceStateName.Anchor = "Left, Bottom"
    $KeyTraceStateName.Add_Click({ 
            if ($script:ArrayValueDriver.session.unsaved) {
                $GroupValueThread = [System.Windows.Forms.MessageBox]::Show(
                    "You have unsaved session. Loading session will override your current session.`r`nDo you want to continue?",
                    "Confirm Exit",
                    [System.Windows.Forms.MessageBoxButtons]::YesNo,
                    [System.Windows.Forms.MessageBoxIcon]::Warning
                ) 

                if ($GroupValueThread -ne [System.Windows.Forms.DialogResult]::Yes) { return } 
            }

            Pop-CellSettingActionProfile
        })
    $form.Controls.Add($KeyTraceStateName)    
    
    $ProfilePathCommandDate = New-Object Windows.Forms.Panel
    $script:FolderCacheNodeRow.overlayPanel = $ProfilePathCommandDate
    $ProfilePathCommandDate.BackColor = [System.Drawing.Color]::DarkGray
    $ProfilePathCommandDate.Dock = 'Fill'
    $ProfilePathCommandDate.Visible = $false
    $form.Controls.Add($ProfilePathCommandDate)
    $form.Controls.SetChildIndex($ProfilePathCommandDate, 0)  

    $FormatKeyStatus = New-Object System.Windows.Forms.Label
    $FormatKeyStatus.Text = "Please wait, form is closing..."
    $FormatKeyStatus.ForeColor = [System.Drawing.Color]::White
    $FormatKeyStatus.Font = New-Object System.Drawing.Font($form.Font.FontFamily, 24, $form.Font.Style)
    $FormatKeyStatus.AutoSize = $true
    $FormatKeyStatus.Top = 50
    $FormatKeyStatus.Left = 50
    $ProfilePathCommandDate.Controls.Add($FormatKeyStatus)    

    return $form
}

function Search-PatternReportGroupLog {
    param (
        [System.Windows.Forms.Form]$form,
        [hashTable]$baseParams,
        [boolean]$resume
    )

    $SizeSourceTimeTask = $script:FolderCacheNodeRow.gridLocations
    $StateEventRecord = $script:FolderCacheNodeRow.gridSearchPatterns
    $ColumnQueryReport = $script:FolderCacheNodeRow.txtAllowedMasks
    $VersionKeyDestinationType = $script:FolderCacheNodeRow.txtExcludedMasks
    $TraceRangeEvent = $script:FolderCacheNodeRow.cbMaxFileSize
    $QueueClientQueryFilter = $script:FolderCacheNodeRow.chbAutoSaveResults
    $ScriptFlagNodeName = $script:FolderCacheNodeRow.txtAutoSaveResults
    $TypeSessionSource = $script:FolderCacheNodeRow.dpFileDateStart
    $OutputReportStateObject = $script:FolderCacheNodeRow.dpFileDateEnd

    $EntryFilterOutput = ""
    if ($QueueClientQueryFilter.Checked) {
        $EntryFilterOutput = $ScriptFlagNodeName.Text.Trim()
    }

    $TaskReportFormat = @{}    
    foreach ($ObjectValueCommandEngine in $baseParams.Keys) {
        $TaskReportFormat[$ObjectValueCommandEngine] = $baseParams[$ObjectValueCommandEngine]
    }

    $TaskReportFormat.appContext = $script:ArrayValueDriver
    $TaskReportFormat.locations = Compare-StreamRecordsetValueFlag -grid $SizeSourceTimeTask -filterColumn "Selected"
    $TaskReportFormat.searchPatterns = Compare-StreamRecordsetValueFlag -grid $StateEventRecord -filterColumn "Selected"
    $TaskReportFormat.allowedMasks = [string]$ColumnQueryReport.Text
    $TaskReportFormat.excludedMasks = [string]$VersionKeyDestinationType.Text
    $TaskReportFormat.maxFileSize = [string]$TraceRangeEvent.Text
    $TaskReportFormat.encodings = Watch-ColumnFilterFilterGroup -form $form
    $TaskReportFormat.resultFilePath = $EntryFilterOutput
    $TaskReportFormat.fileDateStart = $TypeSessionSource.Text
    $TaskReportFormat.fileDateEnd = $OutputReportStateObject.Text
    $TaskReportFormat.keepResults = $false
        
    $TaskReportFormat.setStatusText = $null
    $TaskReportFormat.onError = $null
    $TaskReportFormat.onSearchStart = $null 
    $TaskReportFormat.onSearchStop = $null
    $TaskReportFormat.addToResult = $null

    $TraceClientEvent = Move-EntryQueryIndex -params $TaskReportFormat
    if ($TraceClientEvent) {
        Hide-ObjectFormatBufferOption $TraceClientEvent
        return 
    }

    $MessageRangeFormat = Select-TypeValueInputCache -params $TaskReportFormat

    $RecordsetGroupFieldState = Skip-TypeDriverStatusRecordset -resume $resume
    if ($null -eq $RecordsetGroupFieldState ) { return }
    
    $MessageRangeFormat.keepResults = $RecordsetGroupFieldState
        
    $TraceClientEvent = Rename-ListOptionDestinationRecord -searchParams $MessageRangeFormat
    if ($TraceClientEvent) {
        Hide-ObjectFormatBufferOption $TraceClientEvent
        return 
    }

    Select-SizeTableFileChild -val $true | Out-Null
    Join-FlagTimeItemSession -params $MessageRangeFormat -resume $resume | Out-Null
}
$script:QueueRecordSourceDate = "Regexp Search Tool"
$script:PathDataOutputGroup = "1.4.38"

Set-StrictMode -Version 2











$script:ArrayValueDriver = [hashtable]::Synchronized(@{        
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

$script:HandleCacheDataEvent = [hashtable]::Synchronized(@{
        ps = $null
        rs = $null
    })

$script:OffsetRangeType = $false

function Save-ParentFormatDestination {
    param (
        [boolean]$gui
    )

    if (-not $gui) { $script:OffsetRangeType = $true }

    Initialize-CountOffsetToken -gui $gui | Out-Null
    $ProfileSourceStateType = $script:ArrayValueDriver

    $DataOptionDestination = @{
        appContext        = $ProfileSourceStateType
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
        $form = Join-KeyNameObject -baseParams $DataOptionDestination 
        Group-ClientSessionProfileContext -params $DataOptionDestination
        [System.Windows.Forms.Application]::Run($form)
    }
    else {
        Get-ParentTypeSession -params $DataOptionDestination
    }

    Step-EventQueryTarget $ProfileSourceStateType
    Stop-QueueDestinationLog $ProfileSourceStateType
    Push-ValueOffsetThreadDriver $ProfileSourceStateType
}

Save-ParentFormatDestination -gui $gui
