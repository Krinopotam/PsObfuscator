##########################################################################################
#Author: Zaytsev Maksim
#Version: 1.4.39
#requires -Version 2.0
#recommended -Version 5.1
##########################################################################################

[CmdletBinding()]
param(
    [boolean]$gui = $true,

    [hashTable[]]$locations = @(
        @{ Type = 'Folder'; Value = 'd:\downloads'; Selected = $true }                        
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
    
    [string]$encodings = 'windows-1251, utf-8',

    [string]$resultFilePath = 'autosaved-results.csv',
    
    [int]$searchResultHead = 10, 
    
    [int]$searchResultTrail = 15,

    [string]$fileDateStart = "",
    
    [string]$fileDateEnd = ""
)


$script:SettingFormatDate = @{}


$script:SettingFormatDate["0a3febec-bbee-489b-9618-f1463899439e"] = {
    
    function Read-OffsetTaskKey {
        param (
            [string]$hostName
        )
    
        try {
            $IdSourceRangeToken = net view "\\$hostName" /All 2>$null
    
            $ItemKeyStream = @()
            $ThreadOptionTask = $false
            foreach ($ValueActionEngineTrace in $IdSourceRangeToken) {
                if ($ValueActionEngineTrace -match '^---+$') {
                    $ThreadOptionTask = $true
                    continue
                }
    
                if (-not $ThreadOptionTask) { continue }
    
                $ValueActionEngineTrace = $ValueActionEngineTrace.Trim()
                if ([string]::IsNullOrEmpty($ValueActionEngineTrace)) { continue }
                
                $StatusFilterCountKey = $ValueActionEngineTrace -split '\s{2,}'
            
                if ($StatusFilterCountKey.Length -lt 2) { continue }
                $TimeListEntryMode = $StatusFilterCountKey[0]
                $ItemKeyStream += $TimeListEntryMode
            }
    
            return , $ItemKeyStream
        }
        catch {
            return ,@()
        }
    }
    
    function Unlock-ClientReportToken {
        param (
            [string]$hostName
        )
    
        $ErrorChildTypeFormat = Read-OffsetTaskKey $hostName
        $StateProcessTokenType = @()
        foreach ($ReportEntryRecord in $ErrorChildTypeFormat) {
            $StateProcessTokenType += "\\$hostName\$ReportEntryRecord"
        }
        if ($StateProcessTokenType.Count -gt 0) { $StateProcessTokenType += "\\$hostName\dfs" }
    
        return , $StateProcessTokenType
    }
    
    function Clear-ItemOptionCountColumn {
        param(
            [string]$path,
            [string]$username,
            [string]$pass
        )
    
        $TypeDriverCell = (net use $path /user:$username $pass 2>&1)
    
        $OutputIndexFilterOption = $TypeDriverCell -split "`r?`n"
        foreach ($CommandInputTable in $OutputIndexFilterOption) {
            if ($CommandInputTable -match '\b(\d{2,4})\b') {
                return [int]$Matches[1]
            }
        }
    
        return 0
    }
}

$script:SettingFormatDate["070770c6-32ea-419d-9a04-23052da2d74c"] = {
    
    
    function Stop-FilterThreadColumn {
        param (
            [string[]]$Arr
        )   
    
        if (-not $Arr) { return ,@() }
    
        $ContextSessionDataMessage = New-Object System.Collections.Specialized.OrderedDictionary
        foreach ($InputNodeTargetConfig in $Arr) {
            if ($ContextSessionDataMessage.Contains($InputNodeTargetConfig)) { continue }        
            $ContextSessionDataMessage[$InputNodeTargetConfig] = $true
        }
        return $ContextSessionDataMessage.Keys
    }
    
    function Start-ItemCellValue {
        param (
            $hash 
        )
        $ModeStreamChild = New-Object PSObject
        foreach ($StackDataSize in $hash.Keys) {
            $ModeStreamChild | Add-Member -MemberType NoteProperty -Name $StackDataSize -Value $hash[$StackDataSize]
        }
        return $ModeStreamChild
    }
}

$script:SettingFormatDate["195f7b49-a5d1-4eea-a36a-5d5c4ea777f7"] = {
    
    function Read-IndexLevelLog {
        param ([string] $msg)
        Add-Type -AssemblyName System.Windows.Forms
        [void][System.Windows.Forms.MessageBox]::Show($script:ThreadFileParam.form, $msg, "Error", [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Error)
    }
    
    function Exit-PathTimeSession {
        param ([string] $msg)
        Add-Type -AssemblyName System.Windows.Forms
        [void][System.Windows.Forms.MessageBox]::Show($script:ThreadFileParam.form, $msg, "Info", [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Information)
    }
}

$script:SettingFormatDate["c07e4384-6f66-440c-b7ed-54b7a5edfcbf"] = {
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["070770c6-32ea-419d-9a04-23052da2d74c"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["195f7b49-a5d1-4eea-a36a-5d5c4ea777f7"]
    
    function Test-ParentFieldPatternTrace {
        param (
            [string]$fileName,
            [string]$extension,
            [string[]]$masks
        )
    
        $fileName = $fileName.ToLower()
    
        if ($extension -eq "") { $fileName = $fileName + "." }
    
        foreach ($TargetMessageNodeProfile in $masks) {
            if ($fileName -like $TargetMessageNodeProfile) { return $true }
        }
    
        return $false
    }
    
    
    function Join-MethodValueListLength {
        param (
            [string]$filePath
        )
    
        try {
            if ([string]::IsNullOrEmpty($filePath)) { return }
    
            if (-not (Test-Path -LiteralPath $filePath)) {
                Read-IndexLevelLog "File no exists: $filePath"
                return
            }
    
            Start-Process explorer.exe -ArgumentList "/select,`"$filePath`""
        }
        catch {
            Read-IndexLevelLog "Failed to open file folder: $filePath"
        }
    }
    
    function Watch-InputRangeSize {
        param (
            [string]$filePath
        )
    
        try {
            if ([string]::IsNullOrEmpty($filePath)) { return }
    
            if (-not (Test-Path -LiteralPath $filePath)) {
                Read-IndexLevelLog "File no exists: $filePath"
                return
            }
    
            $LevelColumnThreadMode = [System.IO.Path]::GetExtension($filePath).ToLower()
    
        
            $KeyStreamRow = @(
                '.doc', '.docx', ".docm", '.xls', '.xlsx', '.xlsm', '.ppt', '.pptx', '.msg', '.rtf',          
                '.mdb', '.accdb',                                                                             
                '.pdf',                                                                                       
                '.jpg', '.jpeg', '.png', '.bmp', '.gif', '.tiff', '.tif', '.tga', '.svg', '.webp', '.ico',    
                '.zip', '.rar', '.7z', '.tar', '.gz', '.bz2'                                                  
            )
    
            if ($KeyStreamRow -contains $LevelColumnThreadMode) {
                Start-Process $filePath
            }
            else {
                Start-Process -FilePath "notepad.exe" -ArgumentList "`"$filePath`""
            }
        }
        catch {
            Read-IndexLevelLog "Failed to open file: $filePath"
        }
    }
    
    function Stop-ConfigFileTaskField {
        param (
            [System.Collections.Specialized.StringCollection]$fileList
        )
    
        [System.Windows.Forms.Clipboard]::SetFileDropList($fileList)
    }
    
    function Stop-ProcessListCacheOption {
        param(
            [string]$SourceFile,
            [string]$DestRoot
        )
    
        try {
            if (-not (Test-Path $SourceFile)) { 
                return "File not found." 
            }
            
            $TypeOffsetArray = $SourceFile -replace ":", ""
            
            if ($TypeOffsetArray -like "\\*") {
                $TypeOffsetArray = $TypeOffsetArray.TrimStart("\")
            }
    
            $CountPathColumnDriver = Join-Path $DestRoot $TypeOffsetArray
    
            $StatusOptionCommand = Split-Path $CountPathColumnDriver -Parent
            if (-not (Test-Path $StatusOptionCommand)) {
                New-Item -ItemType Directory -Path $StatusOptionCommand -Force | Out-Null
            }
    
            Copy-Item -Path $SourceFile -Destination $CountPathColumnDriver -Force | Out-Null
            return $null
        }
        catch {
            return $_.Exception.Message
        }
    }
    
    function Test-DriverFieldFlag {
        param(
            [string]$Path,
            [string]$Value,
            [string]$Encoding = "utf8",
            [int]$MaxRetries = 5,
            [int]$DelayMs = 100
        )
    
        for ($StreamLogValueArray = 0; $StreamLogValueArray -lt $MaxRetries; $StreamLogValueArray++) {
            try {
                Add-Content -Path $Path -Value $Value -Encoding $Encoding
                return 
            }
            catch {
                if ($StreamLogValueArray -eq $MaxRetries - 1) { throw }
                Start-Sleep -Milliseconds $DelayMs
            }
        }
    }
    
    function Open-TokenInputEntry {
        param (
            [string]$savePath,
            $values 
        )
    
        if ([string]::IsNullOrEmpty($savePath)) { return }
    
        try {
            $StatusGroupValue = Start-ItemCellValue $values
            $IndexListEventId = @($StatusGroupValue | ConvertTo-Csv -NoTypeInformation -Delimiter ";")
    
            if ($IndexListEventId.Length -gt 1) {            
                Test-DriverFieldFlag -Path $savePath -Value $IndexListEventId[1] -Encoding utf8 | Out-Null
            }
        }
        catch {
            Hide-ScriptLevelDestination $_
        }
    }
    
    function Close-StateCommandCountTime($filePath, $dirPath) {
        if (-not $dirPath.EndsWith('\')) { $dirPath += '\' }
        $ActionStatusStateSize = $filePath.StartsWith($dirPath, [StringComparison]::OrdinalIgnoreCase)
        return $ActionStatusStateSize
    }
    
    function Get-TraceScriptProcess($filePath, $dirPath) {
        if ($dirPath.EndsWith('\') -and $dirPath.Length -gt 3) { $dirPath = $dirPath.TrimEnd('\') } 
        $ObjectColumnModeIndex = Split-Path $filePath -Parent
        return $ObjectColumnModeIndex.Equals($dirPath, [System.StringComparison]::OrdinalIgnoreCase)
    }
    
    
    function Undo-ProcessStackOptionMode {
        param (
            [string]$msg,
            [string]$logFile = "log.txt",
            [string]$type = "Info"
        )
    
        $ChildRecordsetCommandKey = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
        $QueryIdHandle = "$ChildRecordsetCommandKey" + ": " + "$msg"
        
        if ($script:DestinationPatternItemHandle) {
            $HandleProfileLock = "White"
            if ($type -eq "Error") { $HandleProfileLock = "Red" }
            elseif ($type -eq "Warning") { $HandleProfileLock = "Yellow" }
            elseif ($type -eq "Info") { $HandleProfileLock = "Cyan" }
            
            Write-Host $QueryIdHandle -ForegroundColor $HandleProfileLock
        }
        else {
            Add-Content -Path $logFile -Value $QueryIdHandle
        }
    }
    
    function Invoke-ConfigIndexGroupDestination {
        param (
            [string]$msg,
            [string]$logFile = "log.txt"
        )
        $ChildTraceValue = Lock-ValueSettingPath
        if (-not $ChildTraceValue) { return }
    
        Undo-ProcessStackOptionMode -msg $msg -logFile $logFile -type "Info"
    }
    
    function Hide-ScriptLevelDestination {
        param (
            [System.Management.Automation.ErrorRecord]$err,
            [string]$prefix = "Error:",
            [string]$logFile = "log.txt"
        )
    
        $IndexContextVersionLock = Lock-ValueSettingPath
        if (-not $IndexContextVersionLock) { return }
    
        $ItemNodeHeaderColumn = Sync-FieldGroupPathTarget -err $err -prefix $prefix
        Undo-ProcessStackOptionMode -msg $ItemNodeHeaderColumn -logFile $logFile -type "Error"
        
    }
    
    function Lock-ValueSettingPath {
        return ($DebugPreference -eq 'Continue' -or $DebugPreference -eq 'Inquire' -or $DebugPreference -eq 'Stop')
    }
    
    
}

$script:SettingFormatDate["cd18ce6c-4171-49a3-bff5-1c569ef5615c"] = {
    function Search-DestinationSourceOffsetValue {
        param (
            [string]$text,
            [string]$pattern
        )
        if ($pattern -eq "") { return $null }
        try {
            $CacheTimeCell = [regex]::Matches($text, $pattern, [System.Text.RegularExpressions.RegexOptions]::IgnoreCase -bor [System.Text.RegularExpressions.RegexOptions]::Multiline) 
            return $CacheTimeCell
        }
        catch {
            return $null
        }
    }
    
    function Test-ObjectFolderCache {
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
    
    function Switch-StreamMethodHandle {
        param (
            [string]$str
        )
        
        [int]$ActionStatusSourceCommand = 0
        if ([int]::TryParse($str, [ref]$ActionStatusSourceCommand)) { return $ActionStatusSourceCommand }
        else { return $null }
    }
    
    function Read-DriverDateCount {
        param (
            [string]$str
        )
        
        [long]$PathIdLockResult = 0
        if ([long]::TryParse($str, [ref]$PathIdLockResult)) { return $PathIdLockResult }
        else { return $null }
    }
    
    function Resize-LogParamEngineSource {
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
    
    function Update-ParamLengthKey {
        param (
            [object]$val
        )
    
        if (-not $val) { return $null }
    
        if ($val -is [datetime]) { return $val }
    
        try {
            if ($val -match '^\d{4}$') { $val = "$val-01-01" }
            
            $InputReportTargetGroup = [datetime]::Parse($val)
            if ($InputReportTargetGroup.Year -ge 1900 -and $InputReportTargetGroup.Year -le 2999) { return $InputReportTargetGroup }
            else { return $null }
        }
        catch {
            return $null
        }
    }
    
    function Convert-DataPathEngine {
        param (
            [string]$size
        )
    
        $BufferEntryDestination = @{
            B  = 1
            KB = 1KB
            MB = 1MB
            GB = 1GB
            TB = 1TB
        }
    
        $size = $size.Trim().ToUpper()
        
        if ($size -match '^(\d+(?:[.,]\d+)?)\s*([KMGT]?B)$') {
            $EntryTypeArray = $matches[1] -replace ',', '.' 
            $StackDestinationItemToken = $matches[2]
            if ($BufferEntryDestination.ContainsKey($StackDestinationItemToken)) {
                return [math]::Round([double]$EntryTypeArray * $BufferEntryDestination[$StackDestinationItemToken])
            }
            
            return $null
        }
        else {
            return Switch-StreamMethodHandle -str $size
        }
    }
    
    function Enter-OptionHandleThread {
        param (
            [string]$str
        )
        
    
        $QueueErrorMethodEngine = Clear-ListLengthCount $str
        if ($QueueErrorMethodEngine) { return $true }
            
        try {
            $DataRangeItem = [uint32]$str
            if ($DataRangeItem -ge 0 -and $DataRangeItem -le 4294967295) { return $true }
        }
        catch {}
    
        return $false
    }
    
    function Clear-ListLengthCount {
        param (
            [string]$str
        )
    
        if ( $str -match '^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$') { return $true }
        
        return $false
    }
    
    function Write-KeyPathDestination {
        param (
            [string]$str
        )
    
        if ($str.Length -lt 1 -or $str.Length -gt 253) { return $false }
        
        if (-not ($str -match '^(?!\-)([a-zA-Z0-9_\-]{1,63})(\.([a-zA-Z0-9_\-]{1,63}))*$')) { return $false }
    
        return $true
    }
    
    
    function Search-FieldLimitLevelBuffer {
        param (
            [string]$startIp,
            [string]$endIp
        )
        
        if (-not (Enter-OptionHandleThread $startIp)) { return "Invalid start IP address: $startIp" }
        if (-not (Enter-OptionHandleThread $endIp)) { return "Invalid end IP address: $endIp" }
        
        $ModeLogErrorItem = Read-CountFormatLevelFilter $startIp
        $LimitSourceInputColumn = Read-CountFormatLevelFilter $endIp
    
        if ($ModeLogErrorItem -gt $LimitSourceInputColumn) { return "Start IP $startIp is greater than end IP $endIp" }
    
        if ($LimitSourceInputColumn - $ModeLogErrorItem -gt 10000) { return "IP range is too large: $($LimitSourceInputColumn - $ModeLogErrorItem) addresses" }
    
        return $null
    }
    
    function Redo-HandleIndexColumnLevel {
        param (
            [string]$hostName
        )
    
        if (-not (Write-KeyPathDestination $hostName) -and -not (Clear-ListLengthCount $hostName)) { return "Invalid host name or IP: $hostName" }
        return $null
    }
    
    function Rename-IdParentValue {
        param (
            [string]$str
        )
        
        if (Clear-ListLengthCount $str) {
            $FileMessageError = $str.Split('.') | ForEach-Object { [int]$_ }
            return ($FileMessageError -join '.')
        }
        
        try {
            $NodeOutputCountTrace = [uint32]$str
            if ($NodeOutputCountTrace -lt 0 -or $NodeOutputCountTrace -gt 4294967295) { throw "Out of range" }
    
            $ProfileStateList = [math]::Floor($NodeOutputCountTrace / 16777216)
            $EngineListTypeStatus = $NodeOutputCountTrace % 16777216
    
            $ProcessIndexConfigToken = [math]::Floor($EngineListTypeStatus / 65536)
            $EngineListTypeStatus = $EngineListTypeStatus % 65536
    
            $LevelCountCacheMode = [math]::Floor($EngineListTypeStatus / 256)
            $DateNameStatusRecordset = $EngineListTypeStatus % 256
    
            return "$ProfileStateList.$ProcessIndexConfigToken.$LevelCountCacheMode.$DateNameStatusRecordset"
        }
        catch {
            throw "Invalid IP address: $str"
        }
    }
    
    
    function Initialize-DataTypePath {
        param (
            [string]$startIp,
            [string]$endIp
        )
        
        $OutputEventReportResult = Read-CountFormatLevelFilter $startIp
        $ScriptItemIndexField = Read-CountFormatLevelFilter $endIp
    
        $CommandConfigSize = @()
        for ($OutputTableLog = $OutputEventReportResult; $OutputTableLog -le $ScriptItemIndexField; $OutputTableLog++) {        
            $NameParamValue = [math]::Floor($OutputTableLog / 16777216)       
            $CacheSessionOptionRange = [math]::Floor(($OutputTableLog % 16777216) / 65536)
            $CountFilterRowMessage = [math]::Floor(($OutputTableLog % 65536) / 256)
            $OffsetCommandFlag = $OutputTableLog % 256
            $CommandConfigSize += "$NameParamValue.$CacheSessionOptionRange.$CountFilterRowMessage.$OffsetCommandFlag"
        }
    
        return , $CommandConfigSize
    }
    
    function Read-CountFormatLevelFilter {
        param (
            [string]$ipOrInt
        )
        
        try {
            $ProfileInputValue = [uint32]$ipOrInt
            return $ProfileInputValue
        }
        catch {}
        
        if (-not (Clear-ListLengthCount $ipOrInt)) { throw "Invalid IP address format: $ipOrInt" }
    
        $NameHandleEngine = $ipOrInt.Split('.')
        if ($NameHandleEngine.Count -ne 4) { throw "Invalid IP: not 4 octets" }
    
        $CommandTypeValueSession = [uint32]$NameHandleEngine[0]
        $ValueCellEngineEntry = [uint32]$NameHandleEngine[1]
        $LimitColumnTargetCache = [uint32]$NameHandleEngine[2]
        $TraceChildField = [uint32]$NameHandleEngine[3]
        
        $CountDataModeField = ($CommandTypeValueSession * 16777216) + ($ValueCellEngineEntry * 65536) + ($LimitColumnTargetCache * 256) + $TraceChildField
        return $CountDataModeField
    }
    
    function Format-FilterNodeLimit {
        param (
            [string]$str
        )
        
        $SourceChildQuery = $str
        $FilterKeySetting = ""
        $BufferMethodSource = $str.IndexOf('\')
    
        if ($BufferMethodSource -ge 0) {
            $SourceChildQuery = $str.Substring(0, $BufferMethodSource)
            $FilterKeySetting = $str.Substring($BufferMethodSource)
        }
    
        $TraceSettingIndexDate = $SourceChildQuery
        $OffsetFlagObject = ""
        $BufferMethodSource = $SourceChildQuery.IndexOf('-')
        
        if ($BufferMethodSource -lt 0) { return $null }
        
        $TraceSettingIndexDate = $SourceChildQuery.Substring(0, $BufferMethodSource).Trim()
        $OffsetFlagObject = $SourceChildQuery.Substring($BufferMethodSource + 1).Trim()  
    
        return @{
            startIp = $TraceSettingIndexDate
            endIp   = $OffsetFlagObject
            folder  = $FilterKeySetting
        }
    }
    
    
    function Resize-TypeRecordTraceTime {
        param (
            [string]$str,
            [string]$separator = ","
        )
    
        $str = $str.Trim()
        if (-not $str) { return , @() }
    
        $SizeCellSourceSession = New-Object System.Collections.ArrayList
    
        $ValueFileKey = $str -split $separator
    
        foreach ($FileIndexCellDestination in $ValueFileKey) {
            $FormatHeaderStream = $FileIndexCellDestination.Trim()
            if ([string]::IsNullOrEmpty($FormatHeaderStream)) { continue }
            $null = $SizeCellSourceSession.Add($FormatHeaderStream)
        }
    
        return , $SizeCellSourceSession.ToArray() 
    }
    
    function Find-CacheValueItemRow {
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
    
    function Start-SettingMessagePath {
        param (
            [string]$encodings
        )
        
        $ObjectBufferRecord = Resize-TypeRecordTraceTime -str $encodings -separator ","
    
        $FolderOptionFormat = @()
        foreach ($QueueLengthEntryToken in $ObjectBufferRecord) {
            $TargetSourceLimit = Find-CacheValueItemRow -name $QueueLengthEntryToken.ToLower()
            if ($TargetSourceLimit.Length -eq 0) { 
                Write-Verbose "Unknown encoding: $QueueLengthEntryToken, skipping"
                continue 
            }
            $FolderOptionFormat += $TargetSourceLimit
        }
    
        return , $FolderOptionFormat
    }
    
    function Sync-FieldGroupPathTarget {
        param(
            [System.Management.Automation.ErrorRecord]$err,
            [string]$prefix = "Error:"
        )
        $NodeOffsetInputCount = "$prefix
        Message: $($err.Exception.Message)
        Category: $($err.CategoryInfo.Category)
        Target: $($err.InvocationInfo.MyCommand)
        Script: $($err.InvocationInfo.ScriptName)
        Line: $($err.InvocationInfo.ScriptLineNumber)
        Position: $($err.InvocationInfo.OffsetInLine)
        StackTrace:
        $($err.ScriptStackTrace)"
    
        return $NodeOffsetInputCount
    }
    
    function Compare-FlagNodeHeader {
        param(
            [System.Management.Automation.ErrorRecord]$err
        )
    
        $DateErrorQueue = $err.Exception
        while ($DateErrorQueue) {
            if ($DateErrorQueue -is [System.Runtime.InteropServices.COMException]) {
                return $DateErrorQueue.ErrorCode
            }
            $DateErrorQueue = $DateErrorQueue.InnerException
        }
    
        return $null
    }
    
    function Submit-HeaderEngineLength {
        param (
            [string]$str
        )
            
        $QueueIdIndexList = '[\u00A0-\u00FF]'
    
        return $str -match $QueueIdIndexList
    }
    
    function Redo-DestinationParamGroupTarget {
        param([string]$wrongName)
        $ScriptDateSessionClient = [System.Text.Encoding]::GetEncoding(1251).GetBytes($wrongName)
        return [System.Text.Encoding]::GetEncoding(866).GetString($ScriptDateSessionClient)
    }
    
    
    function Watch-QueueFilterCommand {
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
    
    function Send-RecordsetMessageObject {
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
    
    function Read-CountOffsetTypeOutput {
        param(
            [double]$seconds
        )
    
        $MethodDataResult = [Math]::Round($seconds, 2)
        $SizeTimeMethod = [System.TimeSpan]::FromSeconds($MethodDataResult)
    
        $KeyNameGroup = @()
    
        if ($SizeTimeMethod.Days -gt 0) { $KeyNameGroup += "$($SizeTimeMethod.Days) $(Show-SettingIndexParamOutput $SizeTimeMethod.Days 'day' 'days')" }
        if ($SizeTimeMethod.Hours -gt 0) { $KeyNameGroup += "$($SizeTimeMethod.Hours) $(Show-SettingIndexParamOutput $SizeTimeMethod.Hours 'hour' 'hours')" }
        if ($SizeTimeMethod.Minutes -gt 0) { $KeyNameGroup += "$($SizeTimeMethod.Minutes) $(Show-SettingIndexParamOutput $SizeTimeMethod.Minutes 'minute' 'minutes')" }
    
        $NameCountObjectCell = $SizeTimeMethod.Seconds + $SizeTimeMethod.Milliseconds / 1000.0
        if ($KeyNameGroup.Count -eq 0 -or $NameCountObjectCell -gt 0) { $KeyNameGroup += "$NameCountObjectCell $(Show-SettingIndexParamOutput $NameCountObjectCell 'second' 'seconds')" }    
    
        return ($KeyNameGroup -join " ")
    }
    
    function Show-SettingIndexParamOutput {
        param(
            [int]$value,
            [string]$singular,
            [string]$plural
        )
        if ($value -le 1) { return "$singular" }
        else { return "$plural" }
    }
    
    function Lock-IndexLevelFlagCache {
        param(
            [string]$str
        )
        return [System.Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($str))
    }
    
    function Watch-HeaderParamFilterLog {
        param(
            [string]$str
        )
        return [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String($str))
    }
}

$script:SettingFormatDate["6245d8c1-c387-4851-a2df-8a81c9d6a081"] = {
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["cd18ce6c-4171-49a3-bff5-1c569ef5615c"]
    
    function Redo-ChildInputContext {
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
    
        $NameIndexCacheColumn = $searchParams.filenamePatterns
    
        foreach ($p in $NameIndexCacheColumn) {
            if ($searchParams.appContext.state -ne "running") { return }
            if ($null -ne $p.MinFileSize -and $fileSize -lt $p.MinFileSize) { continue }
            if ($null -ne $p.MaxFileSize -and $fileSize -gt $p.MaxFileSize) { continue }
    
            $QueryTaskLengthFile = [regex]::Matches($fileName, $p.Pattern, [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
    
            if ($QueryTaskLengthFile.Count -lt 1) { continue }
    
            $StreamFlagIndexSize = "$prefix[Filename match]: $($QueryTaskLengthFile[0].Value)$postfix"
    
            if ($deduplicatedMatches.ContainsKey($StreamFlagIndexSize)) { continue }
            $deduplicatedMatches.Add($StreamFlagIndexSize, $null)
    
            $LimitTargetProfile = New-Object System.Collections.Specialized.OrderedDictionary
            $LimitTargetProfile.Add("#", 0)
            $LimitTargetProfile.Add("FilePath", $filePath)
            $LimitTargetProfile.Add("FileSize", $fileSize)
            $LimitTargetProfile.Add("FileDate", $fileDate)
            $LimitTargetProfile.Add("Content", $StreamFlagIndexSize)
            $LimitTargetProfile.Add("RuleDesc", $p.desc)
    
            &$searchParams.addToResult -searchParams $searchParams -values $LimitTargetProfile | Out-Null
            return 
        }
    }
    
    function Mount-ArrayDestinationRange {
        param (
            [hashtable]$searchParams,
            [string]$fileName,
            [string]$extension,
            [long]$fileSize,
            [datetime]$fileDate 
        )
    
        if (-not $fileSize) {return $true}
        if ($null -ne $searchParams.maxFileSize -and $fileSize -gt $searchParams.maxFileSize) {return $true}
        if (-not (Test-ParentFieldPatternTrace -fileName $fileName -extension $extension -masks $searchParams.allowedMasks)) {return $true}
        if (Test-ParentFieldPatternTrace -fileName $fileName -extension $extension -masks $searchParams.excludedMasks) {return $true}
    
        return $false
    }
    
    function New-RowDateBufferCache {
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
    
        $TimeInputFilter = [System.IO.Path]::GetExtension($fileName)
    
        $LengthTypeFilterLog = $searchParams.contentPatterns
    
        foreach ($p in $LengthTypeFilterLog) {
            if ($searchParams.appContext.state -ne "running") { return }
    
            if ($null -ne $p.MaxContentLength -and $content.Length -gt $p.MaxContentLength) { continue }
            if ($p.IncludedMasks -and -not (Test-ParentFieldPatternTrace -fileName $fileName -extension $TimeInputFilter -masks $p.IncludedMasks)) { continue }
            if ($p.ExcludedMasks -and (Test-ParentFieldPatternTrace -fileName $fileName -extension $TimeInputFilter -masks $p.ExcludedMasks)) { continue }
    
            $StackFolderEngineReport = Search-DestinationSourceOffsetValue -text $content -pattern $p.Pattern
            if (-not $StackFolderEngineReport) { continue }
    
            $BufferEntryRecordset = 0
            foreach ($RecordsetCountStackChild in $StackFolderEngineReport) {
                $BufferEntryRecordset++
                if ($BufferEntryRecordset -ge 10) { break } 
    
                $DateInputFilter = Unlock-StatusChildSetting -searchParams $searchParams -content $content -match $RecordsetCountStackChild
                $QueryHandleBufferList = Group-GroupValueKeyMode -searchParams $searchParams -content $content -match $RecordsetCountStackChild
    
                $TypeInputStream = $RecordsetCountStackChild.Value -replace '(\r?\n)+', "`r`n"
                $StateDateData = "$prefix$DateInputFilter$TypeInputStream$QueryHandleBufferList$postfix"
                if ($StateDateData.Length -gt 200) {
                    $StateDateData = $StateDateData.Substring(0, 200)
                }
    
                if ($deduplicatedMatches.ContainsKey($StateDateData)) { continue }
                $deduplicatedMatches.Add($StateDateData, $null)
    
                $MessageNodeOutput = New-Object System.Collections.Specialized.OrderedDictionary
                $MessageNodeOutput.Add("#", 0)
                $MessageNodeOutput.Add("FilePath", $filePath)
                $MessageNodeOutput.Add("FileSize", $fileSize)
                $MessageNodeOutput.Add("FileDate", $fileDate)
                $MessageNodeOutput.Add("Content", $StateDateData)
                $MessageNodeOutput.Add("RuleDesc", $p.desc)
    
                &$searchParams.addToResult -searchParams $searchParams -values $MessageNodeOutput | Out-Null
            }
        }
    }
    
    function Unlock-StatusChildSetting {
        param (
            [hashtable]$searchParams,
            [string]$content,
            [System.Text.RegularExpressions.Match]$match
        )
    
        $KeyHandleTargetSetting = ""
        $OffsetRangeKey = $searchParams.searchResultHead
        if (-not $OffsetRangeKey -or $match.Index -le 0) { return $KeyHandleTargetSetting }
    
        $ProfileHeaderTypeCount = $OffsetRangeKey
        $MessageParentOption = "..."
        if ($match.Index -le $OffsetRangeKey) {
            $ProfileHeaderTypeCount = $match.Index
            $MessageParentOption = ""
        }
        $DestinationErrorClientKey = $match.Index - $ProfileHeaderTypeCount
    
        $KeyHandleTargetSetting = $content.Substring($DestinationErrorClientKey, $ProfileHeaderTypeCount)
        return "$MessageParentOption$KeyHandleTargetSetting"
    }
    
    function Group-GroupValueKeyMode {
        param (
            [hashtable]$searchParams,
            [string]$content,
            [System.Text.RegularExpressions.Match]$match
        )
    
        $TokenIdCountGroup = ""
        $VersionProcessRange = $searchParams.searchResultTrail
        if (-not $VersionProcessRange) { return $TokenIdCountGroup }
    
        $MessageCountValueFlag = $match.Index + $match.Length
        if ($MessageCountValueFlag -ge $content.Length) { return $TokenIdCountGroup }
    
        $ValueTaskActionTrace = $VersionProcessRange
        $StatusHeaderEvent = "..."
        if (($content.Length - $MessageCountValueFlag) -le $VersionProcessRange) {
            $ValueTaskActionTrace = $content.Length - $MessageCountValueFlag
            $StatusHeaderEvent = ""
        }
    
        $TokenIdCountGroup = $content.Substring($MessageCountValueFlag, $ValueTaskActionTrace)
        return "$TokenIdCountGroup$StatusHeaderEvent"
    }
}

$script:SettingFormatDate["29598531-fe1a-4f4d-91ec-23bcb541ac67"] = {
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["6245d8c1-c387-4851-a2df-8a81c9d6a081"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["c07e4384-6f66-440c-b7ed-54b7a5edfcbf"]
    
    function Show-MessageDestinationParent {
        param (
            [hashtable]$searchParams,
            [System.IO.FileInfo]$file
        )
    
        if ($searchParams.appContext.state -ne "running") { return }
    
        try {
            $ParentRangeNodeRow = Get-Content $file.FullName -Raw -ErrorAction Stop
            $ProfileStatusEntry = @{}
            $null = New-RowDateBufferCache -searchParams $searchParams `
                -content $ParentRangeNodeRow `
                -filePath $file.FullName `
                -fileName $file.Name `
                -fileSize $file.Length `
                -fileDate $file.LastWriteTime `
                -deduplicatedMatches $ProfileStatusEntry
        }
        catch {
            Hide-ScriptLevelDestination $_
        }
    }
    
    function New-TargetCommandActionArray {
        param (
            [hashtable]$searchParams,
            [System.IO.FileInfo]$file, 
            [hashtable]$deduplicatedMatches = @{}
        )
        
        $HandleSettingLogLimit = $null
        
        try {
            $HandleSettingLogLimit = New-Object System.IO.FileStream (
                $file.FullName,
                [System.IO.FileMode]::Open,
                [System.IO.FileAccess]::Read,
                [System.IO.FileShare]::ReadWrite
            )
        
            Open-OptionFieldStream -stream $HandleSettingLogLimit -searchParams $searchParams -filePath $file.FullName -fileName $file.Name -fileSize $file.Length -fileDate $file.LastWriteTime -deduplicatedMatches $deduplicatedMatches | Out-Null
        }
        catch {
            Hide-ScriptLevelDestination $_
        }
        finally {
            if ($HandleSettingLogLimit) { $HandleSettingLogLimit.Dispose() }
        }
    }
    
    function Open-OptionFieldStream {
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
            $TypeCountTask = New-Object byte[] $stream.Length
            $stream.Read($TypeCountTask, 0, $TypeCountTask.Length) | Out-Null
        
            $KeyThreadTimeType = Send-RecordsetMessageObject -Buffer $TypeCountTask
            if ($KeyThreadTimeType) {
                $CountContextOptionToken = $KeyThreadTimeType.GetString($TypeCountTask)
                $null = New-RowDateBufferCache -searchParams $searchParams `
                    -content $CountContextOptionToken `
                    -filePath $filePath `
                    -fileName $fileName `
                    -fileSize $fileSize `
                    -fileDate $fileDate `
                    -deduplicatedMatches $deduplicatedMatches `
                    -prefix $prefix `
                    -postfix $postfix
                return 
            }
    
            foreach ($MessageRowFieldBuffer in $searchParams.encodings) {
                try {
                    $KeyThreadTimeType = [System.Text.Encoding]::GetEncoding($MessageRowFieldBuffer)
                    $CountContextOptionToken = $KeyThreadTimeType.GetString($TypeCountTask)
                    $null = New-RowDateBufferCache -searchParams $searchParams `
                        -content $CountContextOptionToken `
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
            Hide-ScriptLevelDestination $_
        }
    }
    
    
}

$script:SettingFormatDate["aed65dde-3162-40ad-b88f-3dedb785dce7"] = {
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["6245d8c1-c387-4851-a2df-8a81c9d6a081"]
    
    function Compare-ContextTargetCount {
        param ([System.IO.FileInfo]$file)
        return ($file.Extension.ToLower() -eq ".msg") 
    }
    
    function Close-SourceLengthQueueEngine {
        try {        
            $SourceFieldFormat = [System.Activator]::CreateInstance(
                [System.Type]::GetTypeFromProgID("Outlook.Application", $null)
            )
            
            $ObjectRowItem = $SourceFieldFormat.GetNamespace("MAPI")
            
            return @{
                outlook   = $SourceFieldFormat
                namespace = $ObjectRowItem
            }
        }
        catch {
            return $false
        }
    }
    
    function Redo-MethodStatusChild {
        param (
            [System.Collections.IDictionary]$appContext
        )
    
        if (-not $appContext.features.outlook) { return }
    
        $OptionPatternParamMode = $appContext.features.outlook.outlook
        $OffsetModeEngineTarget = $appContext.features.outlook.namespace
    
    
        try {
            if ($OffsetModeEngineTarget) {
                [System.Runtime.Interopservices.Marshal]::ReleaseComObject($OffsetModeEngineTarget) | Out-Null
                $OffsetModeEngineTarget = $null
            }
    
            if ($OptionPatternParamMode) {
                [System.Runtime.Interopservices.Marshal]::ReleaseComObject($OptionPatternParamMode) | Out-Null
                $OptionPatternParamMode = $null
            }
    
            $appContext.features.outlook = $null
        }
        catch { }
    }
    
    function Read-StreamThreadTaskClient {
        param (
            [hashtable]$searchParams,
            [System.IO.FileInfo]$file
        )
    
        $ItemCacheStatusOffset = $searchParams.appContext.features.outlook.namespace
        $IndexNodeCommandScript = $null
    
        try {
            $IndexNodeCommandScript = $ItemCacheStatusOffset.OpenSharedItem($file.FullName)
    
            $FolderArrayStatusEngine = "$($IndexNodeCommandScript.Subject)`r`n$($IndexNodeCommandScript.Body)"
    
            return $FolderArrayStatusEngine
        }
        catch {
            return $null
        }
        finally {
            if ($null -ne $IndexNodeCommandScript) { [System.Runtime.Interopservices.Marshal]::ReleaseComObject($IndexNodeCommandScript) | Out-Null }
        }
    }
    
    function Send-MessageGroupDate {
        param (
            [hashtable]$searchParams,
            [System.IO.FileInfo]$file,
            [hashtable]$deduplicatedMatches = @{}
        )
    
        if (-not $searchParams.appContext.features.outlook) { return $false }
    
        $SourceLengthNode = Read-StreamThreadTaskClient -searchParams $searchParams -file $file
        if ($null -eq $SourceLengthNode) { return $false }
    
        $null = New-RowDateBufferCache -searchParams $searchParams `
            -content $SourceLengthNode `
            -filePath $file.FullName `
            -fileName $file.Name `
            -fileSize $file.Length `
            -fileDate $file.LastWriteTime `
            -deduplicatedMatches $deduplicatedMatches
        return $true
    }
}

$script:SettingFormatDate["2ba47e26-885e-432d-b63f-e6ee44e56524"] = {
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["29598531-fe1a-4f4d-91ec-23bcb541ac67"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["6245d8c1-c387-4851-a2df-8a81c9d6a081"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["c07e4384-6f66-440c-b7ed-54b7a5edfcbf"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["cd18ce6c-4171-49a3-bff5-1c569ef5615c"]
    
    function Show-FilterMessageLevelTrace {
        param (
            [System.IO.FileInfo]$file,
            [boolean]$strict = $false
        )
    
        if ($file.Extension.ToLower() -ne ".zip") { return $false }
    
        if (-not $strict) { return $true }
        return Convert-FilterDateOption -file $file
    }
    
    function Convert-FilterDateOption {
        param (
            [System.IO.FileInfo]$file
        )
    
        $ProcessKeyOptionVersion = [byte[]](0x50, 0x4B, 0x03, 0x04)  
    
        $TargetDestinationRecordInput = New-Object System.IO.FileStream (
            $file.FullName,
            [System.IO.FileMode]::Open,
            [System.IO.FileAccess]::Read,
            [System.IO.FileShare]::ReadWrite
        )
    
        $CommandBufferSourceKey = New-Object byte[] 4
        $RecordQueueTimeItem = $TargetDestinationRecordInput.Read($CommandBufferSourceKey, 0, 4)
        $TargetDestinationRecordInput.Close()
    
        if ($RecordQueueTimeItem -ne 4) { return $false }
        
        for ($ProcessIdTargetList = 0; $ProcessIdTargetList -lt 4; $ProcessIdTargetList++) {
            if ($CommandBufferSourceKey[$ProcessIdTargetList] -ne $ProcessKeyOptionVersion[$ProcessIdTargetList]) {
                return $false
            }
        }
    
        return $true
    }
    
    function Close-ValueEntryContextList {
        param (
            [hashtable]$searchParams,
            [System.IO.FileInfo]$file, 
            [hashtable]$deduplicatedMatches = @{}
        )
    
        $ValueIdOutputHandle = New-Object System.Collections.Queue
        
        $ErrorRangeFieldTable = $null
        $ClientRowVersion = $null 
    
        try {
            $ClientRowVersion = New-Object System.IO.FileStream (
                $file.FullName,
                [System.IO.FileMode]::Open,
                [System.IO.FileAccess]::Read,
                [System.IO.FileShare]::ReadWrite
            )
            $ErrorRangeFieldTable = New-Object System.IO.Compression.ZipArchive ($ClientRowVersion, [System.IO.Compression.ZipArchiveMode]::Read)
    
            $ValueIdOutputHandle.Enqueue(@{
                    zip        = $ErrorRangeFieldTable
                    stream     = $ClientRowVersion
                    nestedPath = ""
                })
    
            $CountFilterValueConfig = $true
            while ($ValueIdOutputHandle.Count -gt 0) {
                $CommandParamType = $ValueIdOutputHandle.Dequeue()
    
                foreach ($OptionConfigTimeRange in $CommandParamType.zip.Entries) {
                    $ParentStatusOffsetTrace = $null
                    $OptionReportValue = $null
                
                    try {
                        $HeaderQueryReport = $OptionConfigTimeRange.FullName
                        $SettingFileLockValue = $OptionConfigTimeRange.Name
    
                        if (Submit-HeaderEngineLength $HeaderQueryReport) { 
                            $HeaderQueryReport = Redo-DestinationParamGroupTarget $HeaderQueryReport 
                            $SettingFileLockValue = Redo-DestinationParamGroupTarget $SettingFileLockValue
                        }
    
                        $FolderArrayValue = ([System.IO.Path]::GetExtension($SettingFileLockValue)).ToLower()
                        
                        if ($HeaderQueryReport.EndsWith("/")) { continue }
    
                        $deduplicatedMatches = @{}
                        $NodeFormatDate = "`r`n[ZIP$($CommandParamType.nestedPath)/$HeaderQueryReport]"
    
                        $ContextStreamDestination = $OptionConfigTimeRange.LastWriteTime.DateTime
    
                        if ($searchParams.fileDateStart -and $ContextStreamDestination -lt $searchParams.fileDateStart) { continue }
                        if ($searchParams.fileDateEnd -and $ContextStreamDestination -gt $searchParams.fileDateEnd) { continue }
    
                        $null = Redo-ChildInputContext -searchParams $searchParams -fileName $HeaderQueryReport -filePath $file.FullName -fileSize $OptionConfigTimeRange.Length -fileDate $ContextStreamDestination -postfix $NodeFormatDate -deduplicatedMatches $deduplicatedMatches
                    
                        if ($FolderArrayValue -ne ".zip") {
                            if (Mount-ArrayDestinationRange -searchParams $searchParams -fileName $SettingFileLockValue -extension $FolderArrayValue -fileSize $OptionConfigTimeRange.Length -fileDate $ContextStreamDestination) { 
                                continue            
                            }
                        }
    
                        $ParentStatusOffsetTrace = $OptionConfigTimeRange.Open() 
                        $OptionReportValue = New-Object System.IO.MemoryStream
                        $ParentStatusOffsetTrace.CopyTo($OptionReportValue)
                        $ParentStatusOffsetTrace.Dispose()
                        $OptionReportValue.Position = 0
                        $CountFilterValueConfig = $false
    
                        if ($FolderArrayValue -ne ".zip") {                        
                            Open-OptionFieldStream -stream $OptionReportValue -searchParams $searchParams -filePath $file.FullName -fileName $SettingFileLockValue -fileSize $OptionConfigTimeRange.Length -fileDate $OptionConfigTimeRange.LastWriteTime.DateTime -postfix $NodeFormatDate
                            $OptionReportValue.Dispose()
                            $OptionReportValue = $null
                            continue
                        }
                
                        $MethodDataOptionSession = New-Object System.IO.Compression.ZipArchive($OptionReportValue, [System.IO.Compression.ZipArchiveMode]::Read)
                        $ValueIdOutputHandle.Enqueue(@{
                                zip        = $MethodDataOptionSession
                                stream     = $OptionReportValue
                                nestedPath = $CommandParamType.nestedPath + '/' + $SettingFileLockValue
                            })
                        $OptionReportValue = $null
                    }
                    catch {
                        Hide-ScriptLevelDestination $_
                        if ($OptionReportValue) { $OptionReportValue.Dispose() }
                        if ($ParentStatusOffsetTrace) { $ParentStatusOffsetTrace.Dispose() }
                    }
                }
    
                $CommandParamType.zip.Dispose()
                if ($CommandParamType.stream) { $CommandParamType.stream.Dispose() }
            }
    
            if ($CountFilterValueConfig) {             
                $ThreadDestinationDriverStream = New-Object System.Collections.Specialized.OrderedDictionary
                $ThreadDestinationDriverStream.Add("#", 0)
                $ThreadDestinationDriverStream.Add("FilePath", $file.FullName)
                $ThreadDestinationDriverStream.Add("FileSize", $file.Length)
                $ThreadDestinationDriverStream.Add("FileDate", $file.LastWriteTime)
                $ThreadDestinationDriverStream.Add("Content", "[Password protected]")
                $ThreadDestinationDriverStream.Add("RuleDesc", "")
                &$searchParams.addToResult -searchParams $searchParams -values $ThreadDestinationDriverStream | Out-Null
            }
             
            return $true
        }
        catch {
            Hide-ScriptLevelDestination $_
        }
        finally {
            if ($ErrorRangeFieldTable) { $ErrorRangeFieldTable.Dispose() }
            if ($ClientRowVersion) { $ClientRowVersion.Dispose() }
        }
        return $false
    }
}

$script:SettingFormatDate["cb273069-3de3-4e40-abbc-fd99a7e4a8f9"] = {
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["2ba47e26-885e-432d-b63f-e6ee44e56524"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["6245d8c1-c387-4851-a2df-8a81c9d6a081"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["cd18ce6c-4171-49a3-bff5-1c569ef5615c"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["c07e4384-6f66-440c-b7ed-54b7a5edfcbf"]
    
    function Clear-CacheHandleMethod {
        param (
            [System.IO.FileInfo]$file
        )
    
        $SourceConfigInput = $file.Extension.ToLower()
    
        return ($SourceConfigInput -eq ".doc" -or $SourceConfigInput -eq ".docx" -or $SourceConfigInput -eq ".docm" -or $SourceConfigInput -eq ".rtf" -or $SourceConfigInput -eq ".odt" -or $SourceConfigInput -eq ".pdf") 
    }
    
    function Test-TableIdFlagFile {
        try {
    
            $EngineSettingFlag = [System.Activator]::CreateInstance(
                [System.Type]::GetTypeFromProgID("Word.Application", $null)
            )
            
            $EngineSettingFlag.Visible = $false
            $EngineSettingFlag.DisplayAlerts = 0
            $EngineSettingFlag.Options.UpdateLinksAtOpen = $false
            
            return $EngineSettingFlag
        }
        catch {
            return $false
        }
    }
    
    function Step-StatusOptionEngineArray {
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
    
    function Update-ArrayLevelFolderCommand {
        param (
            [System.IO.FileInfo]$file,
            [hashtable]$searchParams
        )
        $GroupTimeListValue = $null
        $LockFlagFileRange = $null
        
        try {
            $LockFlagFileRange = New-Object System.IO.FileStream (
                $file.FullName,
                [System.IO.FileMode]::Open,
                [System.IO.FileAccess]::Read,
                [System.IO.FileShare]::ReadWrite
            )
    
            $GroupTimeListValue = New-Object System.IO.Compression.ZipArchive (
                $LockFlagFileRange,
                [System.IO.Compression.ZipArchiveMode]::Read,
                $false
            )
    
    
            $ClientSettingPattern = $null
            foreach ($ColumnKeyFormat in $GroupTimeListValue.Entries) {
                if ($ColumnKeyFormat.FullName -eq "word/document.xml") {
                    $ClientSettingPattern = $ColumnKeyFormat
                    break
                }
            }
    
            if (-not $ClientSettingPattern) { 
                $GroupTimeListValue.Dispose()
                return $null 
            }
            
            if ($null -ne $searchParams.maxFileSize -and $ClientSettingPattern.Length -gt $searchParams.maxFileSize * 3) {
                $GroupTimeListValue.Dispose()
                return ""
            }
    
            $MessageStreamIdMode = $ClientSettingPattern.Open()
            $EngineLockId = [xml](New-Object System.IO.StreamReader($MessageStreamIdMode)).ReadToEnd()
            $MessageStreamIdMode.Close()
    
            $RowQueryFilter = New-Object System.Xml.XmlNamespaceManager($EngineLockId.NameTable)
            $RowQueryFilter.AddNamespace("w", "http://schemas.openxmlformats.org/wordprocessingml/2006/main")
            
            $OffsetKeyFormat = $EngineLockId.SelectNodes("//w:p", $RowQueryFilter)
    
            $OutputLimitStateOffset = @()
            foreach ($p in $OffsetKeyFormat) {
                $StackOptionConfig = @()
                $EntryIndexFlagFolder = $p.SelectNodes(".//w:t", $RowQueryFilter)
                foreach ($SourceStateCell in $EntryIndexFlagFolder) {
                    $StackOptionConfig += $SourceStateCell.InnerText
                }
                $OutputLimitStateOffset += ($StackOptionConfig -join "")
            }
    
            return ($OutputLimitStateOffset -join "`n")
        }
        catch {
            Hide-ScriptLevelDestination $_
            return $null
        }
        finally {
            $GroupTimeListValue.Dispose()
            $LockFlagFileRange.Close()
        }
    }
    
    function Redo-VersionLogHeaderGroup {
        param (
            [hashtable]$searchParams,
            [System.IO.FileInfo]$file
        )
    
        $ValueKeyOffset = $searchParams.appContext.features.word
        $ValueSessionStack = $null
        $TableTimeRecordLimit = [System.Reflection.Missing]::Value
        try {
            $ValueSessionStack = $ValueKeyOffset.Documents.Open(
                $file.FullName, 
                $false,         
                $true,          
                $false,         
                "'",            
                "'",            
                $false,         
                $TableTimeRecordLimit,       
                $TableTimeRecordLimit,       
                $TableTimeRecordLimit,       
                $TableTimeRecordLimit,       
                $false,         
                $false,         
                $false          
            )
    
            $RecordsetIndexLength = $ValueSessionStack.ComputeStatistics([Microsoft.Office.Interop.Word.WdStatistic]::wdStatisticPages)
            if ($RecordsetIndexLength -gt 1000) {             
                return "" 
            }
            return [string]$ValueSessionStack.Content.Text
        }
        catch {
            $QueueFormatLogThread = Compare-FlagNodeHeader $_
            if ($QueueFormatLogThread -eq -2146822880) {
                $TypeHeaderSession = New-Object System.Collections.Specialized.OrderedDictionary
                $TypeHeaderSession.Add("#", 0)
                $TypeHeaderSession.Add("FilePath", $file.FullName)
                $TypeHeaderSession.Add("FileSize", $file.Length)
                $TypeHeaderSession.Add("FileDate", $file.LastWriteTime)
                $TypeHeaderSession.Add("Content", "[Password protected]")
                $TypeHeaderSession.Add("RuleDesc", "")
                &$searchParams.addToResult -searchParams $searchParams -filePath -values $TypeHeaderSession | Out-Null
                return $true
            }
            Hide-ScriptLevelDestination $_
            return $null
        }
        finally {
            if ($ValueSessionStack) {
                $ValueSessionStack.Close([ref]$false) | Out-Null
                [System.Runtime.Interopservices.Marshal]::ReleaseComObject($ValueSessionStack) | Out-Null
                $ValueSessionStack = $null
            }
        }
    }
    
    function Invoke-ProcessOutputEngineGroup {
        param (
            [hashtable]$searchParams,
            [System.IO.FileInfo]$file,
            [hashtable]$deduplicatedMatches = @{}
        )
    
        $SettingSizeItem = $null    
        if ($searchParams.appContext.features.zip) {
            if (Convert-FilterDateOption -file $file) {
                $SettingSizeItem = Update-ArrayLevelFolderCommand -file $file -searchParams $searchParams
            }
        }
        
        if ($null -eq $SettingSizeItem -and $searchParams.appContext.features.word) {
            $SettingSizeItem = Redo-VersionLogHeaderGroup -searchParams $searchParams -file $file
        }
    
        if ($null -eq $SettingSizeItem) { return $false }
        if ($SettingSizeItem -is [bool] -and $SettingSizeItem -eq $true) { return $true }
    
        $null = New-RowDateBufferCache -searchParams $searchParams `
            -content $SettingSizeItem `
            -filePath $file.FullName `
            -fileName $file.Name `
            -fileSize $file.Length `
            -fileDate $file.LastWriteTime `
            -deduplicatedMatches $deduplicatedMatches
        return $true
    }
}

$script:SettingFormatDate["a8fb6907-354a-45c2-b1ce-d0ba6ba39ad4"] = {
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["2ba47e26-885e-432d-b63f-e6ee44e56524"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["cd18ce6c-4171-49a3-bff5-1c569ef5615c"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["c07e4384-6f66-440c-b7ed-54b7a5edfcbf"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["6245d8c1-c387-4851-a2df-8a81c9d6a081"]
    
    function Pop-StreamOffsetContextName {
        param (
            [Parameter(Mandatory = $true)]
            [System.IO.FileInfo]$file
        )
    
        $TypeTargetModeFormat = $file.Extension.ToLower()
        return ($TypeTargetModeFormat -eq ".xlsx" -or $TypeTargetModeFormat -eq ".xlsm" -or $TypeTargetModeFormat -eq ".xls")
    }
    
    function Exit-IdMethodSourceParent {
        param ([System.IO.Compression.ZipArchive]$zip)
        
        
        $CountCountFilterPath = $null
        foreach ($NameContextParamEntry in $zip.Entries) {
            if ($NameContextParamEntry.FullName -eq "xl/workbook.xml") {
                $CountCountFilterPath = $NameContextParamEntry
                break
            }
        }
        
        if (-not $CountCountFilterPath) { return ,@() }
        
        $TypeClientRecordset = $null
    
        try {
            $TypeClientRecordset = $CountCountFilterPath.Open()
            $SessionSourceListIndex = New-Object System.Xml.XmlDocument
            $SessionSourceListIndex.Load($TypeClientRecordset)
        }
        catch {
            Hide-ScriptLevelDestination $_
            return [PSCustomObject]@{}
        }
        finally {
            if ($TypeClientRecordset) { $TypeClientRecordset.Close() }
        }
    
        $OutputContextParamPattern = New-Object System.Xml.XmlNamespaceManager($SessionSourceListIndex.NameTable)
        $OutputContextParamPattern.AddNamespace("s", "http://schemas.openxmlformats.org/spreadsheetml/2006/main")
    
        $CellLockSize = $SessionSourceListIndex.SelectNodes("//s:sheet", $OutputContextParamPattern)
        $EntryKeyClientOffset = @{}
        for ($SettingReportLimit = 0; $SettingReportLimit -lt $CellLockSize.Count; $SettingReportLimit++) {
            $EntryKeyClientOffset[($SettingReportLimit + 1)] = $CellLockSize[$SettingReportLimit].name
        }
        return $EntryKeyClientOffset
    }
    
    
    function Update-RowTraceFlag {
        param ([System.IO.Compression.ZipArchive]$zip)
        
        $BufferFieldSetting = $null
        foreach ($ParentPathTable in $zip.Entries) {
            if ($ParentPathTable.FullName -eq "xl/sharedStrings.xml") {
                $BufferFieldSetting = $ParentPathTable
                break
            }
        }
    
        if (-not $BufferFieldSetting) { return ,@() }
    
        $ArrayEntryRecordset = $null
    
        try {
            $ArrayEntryRecordset = $BufferFieldSetting.Open()
            $ProcessTypeSizeChild = New-Object System.Xml.XmlDocument
            $ProcessTypeSizeChild.Load($ArrayEntryRecordset)
            
            $DestinationErrorCountEvent = $ProcessTypeSizeChild.GetElementsByTagName("t", "http://schemas.openxmlformats.org/spreadsheetml/2006/main")
            $FilterTypeFilter = New-Object System.Collections.ArrayList
            foreach ($ActionCellSourceType in $DestinationErrorCountEvent) {
                $null = $FilterTypeFilter.Add($ActionCellSourceType.InnerText)
            }
    
            return $FilterTypeFilter.ToArray()  
    
        }
        catch {
            Hide-ScriptLevelDestination $_
            return ,@()
        }
        finally {
            if ($ArrayEntryRecordset) { $ArrayEntryRecordset.Close() }
        }
    }
    
    
    function Confirm-FolderTaskChildDestination {
        param (
            [hashtable]$searchParams,
            [System.IO.Compression.ZipArchive]$zip,
            [int]$sheetIndex,
            [string[]]$sharedStrings
        )
    
        $ModeContextSession = "xl/worksheets/sheet$sheetIndex.xml"    
    
        $StreamRowProcessRange = $null
        foreach ($SourceRecordStreamField in $zip.Entries) {
            if ($SourceRecordStreamField.FullName -eq $ModeContextSession) {
                $StreamRowProcessRange = $SourceRecordStreamField
                break
            }
        }
    
        if (-not $StreamRowProcessRange) { return "" }
    
        $CommandSizeFilterObject = $null
    
        try {
            $CommandSizeFilterObject = $StreamRowProcessRange.Open()
            $ReportHeaderTaskStatus = New-Object System.Xml.XmlDocument
            $ReportHeaderTaskStatus.Load($CommandSizeFilterObject)
    
            $StatusLimitContext = New-Object System.Xml.XmlNamespaceManager($ReportHeaderTaskStatus.NameTable)
            $StatusLimitContext.AddNamespace("s", "http://schemas.openxmlformats.org/spreadsheetml/2006/main")
            
            $RecordsetCellThread = $ReportHeaderTaskStatus.SelectNodes("//s:sheetData/s:row", $StatusLimitContext)
            $DriverSessionSetting = New-Object System.Collections.Generic.List[string]
    
            foreach ($ResultRecordsetType in $RecordsetCellThread) {
                if ($searchParams.appContext.state -ne "running") { return }
    
                $LengthParentFolder = @()
                $StateStatusCountDate = $ResultRecordsetType.SelectNodes("s:c", $StatusLimitContext)
                foreach ($SettingTimeColumnEngine in $StateStatusCountDate) {
                    if ($searchParams.appContext.state -ne "running") { return }
    
                    $CacheRecordsetTaskFilter = $SettingTimeColumnEngine.GetAttribute("t")
                    $StreamSessionEntry = $SettingTimeColumnEngine.SelectSingleNode("s:v", $StatusLimitContext)
                    $TraceSourceCountBuffer = if ($StreamSessionEntry) { $StreamSessionEntry.InnerText } else { "" }
    
                    if ($CacheRecordsetTaskFilter -ne "s" -or $TraceSourceCountBuffer -eq "") { continue }
    
                    $KeyTypeSourceCache = 0
                    if ([int]::TryParse($TraceSourceCountBuffer, [ref]$KeyTypeSourceCache)) {
                        if ($KeyTypeSourceCache -ge 0 -and $KeyTypeSourceCache -lt $sharedStrings.Length) {
                            $TraceSourceCountBuffer = $sharedStrings[$KeyTypeSourceCache]
                        }
                        else {
                            $TraceSourceCountBuffer = ""
                        }
                    }
                    else {
                        $TraceSourceCountBuffer = ""
                    }
    
                    $LengthParentFolder += $TraceSourceCountBuffer
                }
                $StackMessageValueHandle = ($LengthParentFolder -join ' ').Trim()
                $DriverSessionSetting.Add($StackMessageValueHandle)
            }
    
            $NameLevelSource = $DriverSessionSetting -join "`n"
    
            return $NameLevelSource
        }
        finally {
            $CommandSizeFilterObject.Close()
        }
    }
    
    function Resize-TargetColumnMessageOutput {
        param (
            [hashtable]$searchParams,
            [System.IO.FileInfo]$file,
            [hashtable]$deduplicatedMatches = @{}
        )
    
        if (-not $searchParams.appContext.features.zip) { return $false }
    
        $CacheTableRecord = $null
        $CacheTypeSetting = $null
    
        try {
            $CacheTypeSetting = New-Object System.IO.FileStream (
                $file.FullName,
                [System.IO.FileMode]::Open,
                [System.IO.FileAccess]::Read,
                [System.IO.FileShare]::ReadWrite
            )
    
            $CacheTableRecord = New-Object System.IO.Compression.ZipArchive (
                $CacheTypeSetting,
                [System.IO.Compression.ZipArchiveMode]::Read,
                $false
            )
        
    
            $TableTraceEngine = Update-RowTraceFlag -zip $CacheTableRecord
            $CountNodeToken = Exit-IdMethodSourceParent -zip $CacheTableRecord
    
            foreach ($DatePatternOffsetStack in $CountNodeToken.Keys) {
                $NameClientKey = $CountNodeToken[$DatePatternOffsetStack]
                if ($searchParams.appContext.state -ne "running") { return }
                
                $VersionConfigHeader = Confirm-FolderTaskChildDestination -searchParams $searchParams -zip $CacheTableRecord -sheetIndex $DatePatternOffsetStack -sharedStrings $TableTraceEngine
                $null = New-RowDateBufferCache -searchParams $searchParams `
                    -content $VersionConfigHeader `
                    -filePath $file.FullName `
                    -fileName $file.Name `
                    -fileSize $file.Length `
                    -fileDate $file.LastWriteTime `
                    -deduplicatedMatches $deduplicatedMatches `
                    -prefix "$($NameClientKey): "
            }
    
            return $true
        }
        catch {
            Hide-ScriptLevelDestination $_
            return $false
        }
        finally {
            $CacheTableRecord.Dispose()
            $CacheTypeSetting.Close()
        }
    }
    
    function Compress-NodeParamStatusLock {
        try {
            
    
            $CountCommandError = [System.Activator]::CreateInstance(
                [System.Type]::GetTypeFromProgID("Excel.Application", $null)
            )
                            
            return $CountCommandError
        }
        catch {
            return $false
        }
    }
    
    function Clear-ObjectTracePath {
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
    
    
    function Confirm-TableDestinationRecord {
        param (
            $sheet
        )
    
        $GroupKeyFlagEngine = $sheet.UsedRange
        $ModeHeaderSizeFilter = $GroupKeyFlagEngine.Value2
        [System.Runtime.InteropServices.Marshal]::ReleaseComObject($GroupKeyFlagEngine) | Out-Null
        $GroupKeyFlagEngine = $null
    
        $ClientEventNodeIndex = @()
    
        if ($ModeHeaderSizeFilter -isnot [System.Array]) {
            if ($ModeHeaderSizeFilter) { $ClientEventNodeIndex += $ModeHeaderSizeFilter.ToString() }
        }
        else {
            $KeyOptionQueue = $ModeHeaderSizeFilter.GetLength(0)
            $BufferStreamSize = $ModeHeaderSizeFilter.GetLength(1)
    
            for ($KeyLevelItem = 1; $KeyLevelItem -le $KeyOptionQueue; $KeyLevelItem++) {
                $RowListSourceSize = for ($KeyCountStateResult = 1; $KeyCountStateResult -le $BufferStreamSize; $KeyCountStateResult++) {
                    $LogReportDestinationEngine = $ModeHeaderSizeFilter[$KeyLevelItem, $KeyCountStateResult]
                    if ($LogReportDestinationEngine) { $LogReportDestinationEngine.ToString() }
                }
                if ($RowListSourceSize.Count -gt 0) {
                    $ClientEventNodeIndex += ($RowListSourceSize -join ' ')
                }
            }
        }
    
        return $ClientEventNodeIndex -join "`n"
    }
    
    
    function New-DateFormatConfig {
        param (
            [hashtable]$searchParams,
            [System.IO.FileInfo]$file,
            [hashtable]$deduplicatedMatches = @{}
        )
    
        $EntryTimeQuery = $searchParams.appContext.features.excel
    
        $RecordsetNodeMode = [System.Type]::Missing
        $StatusConfigError = $null
        try {
            $StatusConfigError = $EntryTimeQuery.Workbooks.Open(
                $file.FullName,  
                $false,          
                $true,           
                $RecordsetNodeMode,        
                "'"              
            )
    
            foreach ($KeyBufferTokenLength in $StatusConfigError.Worksheets) {
                if ($searchParams.appContext.state -ne "running") { return }
                try {
                    $StackLimitMessageSetting = Confirm-TableDestinationRecord -sheet $KeyBufferTokenLength
                    $null = New-RowDateBufferCache -searchParams $searchParams `
                        -content $StackLimitMessageSetting `
                        -filePath $file.FullName `
                        -fileName $file.Name `
                        -fileSize $file.Length `
                        -fileDate $file.LastWriteTime `
                        -deduplicatedMatches $deduplicatedMatches `
                        -prefix "$($KeyBufferTokenLength.Name): "
                }
                finally {
                    [System.Runtime.InteropServices.Marshal]::ReleaseComObject($KeyBufferTokenLength) | Out-Null
                }
    
            }
    
            return $true
        }
        catch {
            $NameArrayQuery = Compare-FlagNodeHeader $_
            if ($NameArrayQuery -eq -2146827284) {
                $TaskValueInputConfig = New-Object System.Collections.Specialized.OrderedDictionary
                $TaskValueInputConfig.Add("#", 0)
                $TaskValueInputConfig.Add("FilePath", $file.FullName)
                $TaskValueInputConfig.Add("FileSize", $file.Length)
                $TaskValueInputConfig.Add("FileDate", $file.LastWriteTime)
                $TaskValueInputConfig.Add("Content", "[Password protected]")
                $TaskValueInputConfig.Add("RuleDesc", "")
                &$searchParams.addToResult -searchParams $searchParams -values $TaskValueInputConfig | Out-Null
                return $true
            }
            Hide-ScriptLevelDestination $_
            return $false
        }
    
        finally {
            $StatusConfigError.Close([ref]$false)
            [System.Runtime.InteropServices.Marshal]::ReleaseComObject($StatusConfigError) | Out-Null
        }
    
        return $false
    }
    
    function Show-NamePathTrace {
        param (
            [hashtable]$searchParams,
            [System.IO.FileInfo]$file,
            [hashtable]$deduplicatedMatches = @{}
        )
        
        if ($searchParams.appContext.features.excel) { 
            $ClientEntryMethodNode = New-DateFormatConfig -searchParams $searchParams -file $file -deduplicatedMatches $deduplicatedMatches
            if ($ClientEntryMethodNode) { return $true }
        }
        
        if ($searchParams.appContext.features.zip -and (Convert-FilterDateOption -file $file)) {
            return  Resize-TargetColumnMessageOutput -searchParams $searchParams -file $file -deduplicatedMatches $deduplicatedMatches
        }  
    }
}

$script:SettingFormatDate["988f3d39-a928-4d74-9f8a-a91f5c6873ef"] = {
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["cd18ce6c-4171-49a3-bff5-1c569ef5615c"]
    
    function Get-SourceQueryStreamType {
        param (
            [hashTable[]]$locations
        )
        if (-not $locations -or $locations.Count -eq 0) { return "There are no search locations set" }
    
        foreach ($FieldSizeErrorParent in $locations) {
            if (-not $FieldSizeErrorParent.Type) { return "Location type is empty for location: $($FieldSizeErrorParent.Value)" }
            if ($FieldSizeErrorParent.Type -ine "Folder" -and $FieldSizeErrorParent.Type -ine "Ip range" -and $FieldSizeErrorParent.Type -ine "Host") { return "Unknown location type: $($FieldSizeErrorParent.Type)" }
    
            if (-not $FieldSizeErrorParent.Value) { return "No location specified for location type: $($FieldSizeErrorParent.Type)" }
            
            if ($FieldSizeErrorParent.Type -ieq "Ip range") {
                $ArrayActionDataProcess = Format-FilterNodeLimit $FieldSizeErrorParent.Value
                if ($null -eq $ArrayActionDataProcess) { return "Invalid IP range: $($FieldSizeErrorParent.Value)" }
                $DestinationResultLevelFlag = Search-FieldLimitLevelBuffer -startIp $ArrayActionDataProcess.startIp -endIp $ArrayActionDataProcess.endIp
                if ($DestinationResultLevelFlag) { return $DestinationResultLevelFlag }
            }
            elseif ($FieldSizeErrorParent.Type -ieq "Host") {
                $TargetOffsetHeader = Redo-HandleIndexColumnLevel -hostname $FieldSizeErrorParent.Value
                if ($TargetOffsetHeader) { return $TargetOffsetHeader }
            }
        }
    
        return $null
    }
    
    function Convert-SourceModeReport {
        param (
            [hashTable[]]$searchPatterns
        )
        if (-not $searchPatterns -or $searchPatterns.Count -eq 0) { return "There are no search patterns set" }
    
        foreach ($p in $searchPatterns) {
            if (-not $p.Type) { return "Pattern type is empty for pattern: $($p.Pattern)" }
            if ($p.Type -ine "Content" -and $p.Type -ine "Filename") { return "Unknown pattern type: $($p.Type)" }
    
            if (-not $p.Pattern) { return "No pattern specified for pattern type: $($p.type)" }
            if (-not (Test-ObjectFolderCache -pattern $p.Pattern)) { return "Invalid regexp pattern: $($p.Pattern)" }
        }
    
        return $null
    }
    
    function Set-LimitListMethod {
        param (
            [string]$maxFileSize
        )
        if ([string]::IsNullOrEmpty($maxFileSize)) { return $null }
    
        $QueryEventList = Convert-DataPathEngine -size $maxFileSize
        if ($null -eq $QueryEventList -or $QueryEventList -lt 0) { return "Invalid max file size: $maxFileSize" }
    
        return $null
    }
    
    function Watch-StatusNodeFolderClient {
        param (
            [string[]]$encodings
        )
    
        if (-not $encodings -or [string]::IsNullOrEmpty($encodings)) { return "No encodings specified" }
        $ProcessMethodFilterField = Start-SettingMessagePath -encodings $encodings
        if ($ProcessMethodFilterField.Count -eq 0) { return "No valid encodings specified" }
    
        return $null
    }
    
    function Mount-FlagCommandStatus {
        param (
            [hashtable]$params
        )
    
        $OptionQueueLengthContext = Get-SourceQueryStreamType -locations $params.locations
        if ($OptionQueueLengthContext) { return $OptionQueueLengthContext }   
    
        $OptionQueueLengthContext = Convert-SourceModeReport -searchPatterns $params.searchPatterns
        if ($OptionQueueLengthContext) { return $OptionQueueLengthContext }   
    
        $OptionQueueLengthContext = Set-LimitListMethod -maxFileSize $params.maxFileSize
        if ($OptionQueueLengthContext) { return $OptionQueueLengthContext }   
    
        $OptionQueueLengthContext = Watch-StatusNodeFolderClient -encodings $params.encodings
        if ($OptionQueueLengthContext) { return $OptionQueueLengthContext }   
    
        return $null
    }
    
}

$script:SettingFormatDate["15bf762b-e394-48d9-8da8-0906f87e584c"] = {
    
    function Sync-DestinationStatusType {
        param (
            [hashtable]$params
        )   
    
        $IdSourceSettingEngine = "*.*"
        if ($params.allowedMasks.trim()) { $IdSourceSettingEngine = $params.allowedMasks.trim() }
    
        $KeyFilterDriverCell = Compare-DriverClientRow -patterns $params.searchPatterns
        $LockStatusStackList = Select-LevelOutputModeSource -locations $params.locations
    
        $TableLockToken = $params.resultFilePath.Trim()
        if (-not [string]::IsNullOrEmpty($TableLockToken)) { $TableLockToken = [System.IO.Path]::GetFullPath($TableLockToken) }
    
        $DriverCommandError = @{}
        
        foreach ($SourceSessionOption in $params.Keys) {
            $DriverCommandError[$SourceSessionOption] = $params[$SourceSessionOption]
        }
        
        $DriverCommandError.contentPatterns = $KeyFilterDriverCell.Content 
        $DriverCommandError.filenamePatterns = $KeyFilterDriverCell.Filename
        $DriverCommandError.locations = $LockStatusStackList
        $DriverCommandError.allowedMasks = Resize-TypeRecordTraceTime -str $IdSourceSettingEngine
        $DriverCommandError.excludedMasks = Resize-TypeRecordTraceTime -str $params.excludedMasks
        $DriverCommandError.maxFileSize = Convert-DataPathEngine -size $params.maxFileSize
        $DriverCommandError.encodings = Start-SettingMessagePath -encodings $params.encodings
        $DriverCommandError.fileDateStart = Update-ParamLengthKey $params.fileDateStart
        $DriverCommandError.fileDateEnd = Update-ParamLengthKey $params.fileDateEnd
        $DriverCommandError.resultFilePath = $TableLockToken
    
        return $DriverCommandError
    }
    
    function Compare-DriverClientRow {
        param (
            [hashtable[]]$patterns
        )
    
        $MethodCommandQueueState = @()
        $KeyParentErrorSource = @()
    
        foreach ($LengthFilterDriverFilter in $patterns) {
            if ($LengthFilterDriverFilter.ContainsKey("Selected") -and -not $LengthFilterDriverFilter["Selected"]) { continue }
    
            if (-not $LengthFilterDriverFilter.ContainsKey("Type") -or -not $LengthFilterDriverFilter.ContainsKey("Pattern")) { 
                Write-Verbose "Invalid pattern: $LengthFilterDriverFilter"
                continue 
            }
    
            $OptionObjectEngineId = @{
                Type             = $LengthFilterDriverFilter.Type
                Pattern          = $LengthFilterDriverFilter.Pattern
                Desc             = $LengthFilterDriverFilter.Desc
                IncludedMasks    = if ($LengthFilterDriverFilter.ContainsKey("IncludedMasks")) { Resize-TypeRecordTraceTime -str $LengthFilterDriverFilter.IncludedMasks } else { $null }
                ExcludedMasks    = if ($LengthFilterDriverFilter.ContainsKey("ExcludedMasks")) { Resize-TypeRecordTraceTime -str $LengthFilterDriverFilter.ExcludedMasks } else { $null }
                MaxContentLength = if ($LengthFilterDriverFilter.ContainsKey("MaxContentLength") -and -not [string]::IsNullOrEmpty($LengthFilterDriverFilter.MaxContentLength)) { Switch-StreamMethodHandle -str $LengthFilterDriverFilter.MaxContentLength } else { $null }
                MinFileSize      = if ($LengthFilterDriverFilter.ContainsKey("MinFileSize") -and -not [string]::IsNullOrEmpty($LengthFilterDriverFilter.MinFileSize)) { Convert-DataPathEngine -size $LengthFilterDriverFilter.MinFileSize } else { $null } 
                MaxFileSize      = if ($LengthFilterDriverFilter.ContainsKey("MaxFileSize") -and -not [string]::IsNullOrEmpty($LengthFilterDriverFilter.MaxFileSize)) { Convert-DataPathEngine -size $LengthFilterDriverFilter.MaxFileSize } else { $null } 
            }
    
            if ($LengthFilterDriverFilter.type -ieq 'Content') { $MethodCommandQueueState += $OptionObjectEngineId } 
            elseif ($LengthFilterDriverFilter.type -ieq 'Filename') { $KeyParentErrorSource += $OptionObjectEngineId }
        }
    
        return @{
            Content  = $MethodCommandQueueState
            Filename = $KeyParentErrorSource
        }
    }
    
    function Select-LevelOutputModeSource {
        param (
            [hashtable[]]$locations
        )
    
        $OutputMethodLengthEvent = @()
    
        foreach ($ValueMessageFolderBuffer in $locations) {
            if (-not $ValueMessageFolderBuffer.ContainsKey("Selected") -or -not $ValueMessageFolderBuffer["Selected"]) { continue }
    
            if (-not $ValueMessageFolderBuffer.ContainsKey("type") -or -not $ValueMessageFolderBuffer.ContainsKey("value")) { 
                Write-Verbose "Invalid location: $ValueMessageFolderBuffer"
                continue 
            }
    
            $ProfileMethodActionSource = $ValueMessageFolderBuffer.type.ToLower()
            if ($ProfileMethodActionSource -ieq 'folder' -or $ProfileMethodActionSource -ieq 'host') { $OutputMethodLengthEvent += $ValueMessageFolderBuffer } 
            elseif ($ProfileMethodActionSource -ieq 'ip range') {
                $StreamClientRow = Format-FilterNodeLimit $ValueMessageFolderBuffer.value
                if ($null -eq $StreamClientRow) { continue }
                $SourceFilterTypePattern = Initialize-DataTypePath -startIp $StreamClientRow.startIp -endIp $StreamClientRow.endIp
                $ConfigFolderThreadTime = $ValueMessageFolderBuffer['desc']
                
                foreach ($QueryPatternFlag in $SourceFilterTypePattern) {
                    $ScriptRecordsetStackHeader = $QueryPatternFlag
                    $ClientItemGroupName = "Host"
    
                    if ($StreamClientRow['folder']) { 
                        $ScriptRecordsetStackHeader = "\\$QueryPatternFlag$($StreamClientRow.folder)" 
                        $ClientItemGroupName = "Folder"
                    }
    
                    $LevelStackResultDate = @{ type = $ClientItemGroupName; value = $ScriptRecordsetStackHeader; desc = $ConfigFolderThreadTime }
                    $OutputMethodLengthEvent += $LevelStackResultDate
                }
            }
            else { Write-Verbose "Unknown location type: $($ValueMessageFolderBuffer.type)" }
        }
    
        return , $OutputMethodLengthEvent
    }
    
    function Open-DataContextProfile {
        param(
            [hashtable]$searchParams
        )
    
        if ([string]::IsNullOrEmpty($searchParams.resultFilePath)) { return $null }
    
        $OptionRecordCache = $searchParams.resultFilePath
        $StackGroupStatusStatus = Split-Path $OptionRecordCache -Parent
        
        if (-not (Test-Path -LiteralPath $StackGroupStatusStatus)) {
            try {
                $null = New-Item -Type Directory -Path $StackGroupStatusStatus -ErrorAction Stop 
            }
            catch {
                return "Can not create folder $StackGroupStatusStatus to save result"
            }
        }
    
        try {
            if (Test-Path -LiteralPath $OptionRecordCache) {
                if ($searchParams.keepResults) { return $null }
                Remove-Item $OptionRecordCache
            }
    
            Skip-TokenNameFilterTask -absPath $OptionRecordCache | Out-Null
            return $null
    
        }
        catch {
            return "Can not initialize the result file $($OptionRecordCache): $($_.Exception.Message)" 
        }
    
        return $null
    }
    
    function Skip-TokenNameFilterTask {
        param(
            [string]$absPath
        )
        $MethodValueEventReport = '"#";"File Path";"Size";"Date";"Content";"Rule"'
        Set-Content -Path $absPath -Value $MethodValueEventReport -Encoding utf8
    }
    
}

$script:SettingFormatDate["c2ad8ad7-2cc3-42ad-81ca-31cf06349265"] = {
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["29598531-fe1a-4f4d-91ec-23bcb541ac67"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["15bf762b-e394-48d9-8da8-0906f87e584c"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["6245d8c1-c387-4851-a2df-8a81c9d6a081"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["988f3d39-a928-4d74-9f8a-a91f5c6873ef"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["cb273069-3de3-4e40-abbc-fd99a7e4a8f9"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["a8fb6907-354a-45c2-b1ce-d0ba6ba39ad4"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["2ba47e26-885e-432d-b63f-e6ee44e56524"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["aed65dde-3162-40ad-b88f-3dedb785dce7"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["c07e4384-6f66-440c-b7ed-54b7a5edfcbf"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["0a3febec-bbee-489b-9618-f1463899439e"]
    
    
    function Copy-FolderTraceDestinationFile {
        param (
            [hashtable]$searchParams,
            [boolean]$resume = $false
        )
    
        Invoke-ConfigIndexGroupDestination "Invoke-SearchProcess function start"    
    
        $SettingCountChildRow = $null
        if (-not $resume) { 
            $searchParams.appContext.session.locationValue = $null
            $searchParams.appContext.session.locationType = $null
            $searchParams.appContext.session.filePath = $null
            $searchParams.appContext.session.visitedPaths = @{}
        }
        elseif ($searchParams.appContext.session.locationValue -and $searchParams.appContext.session.locationType -and $searchParams.appContext.session.filePath) {
            $SettingCountChildRow = @{
                locationValue = $searchParams.appContext.session.locationValue
                locationType  = $searchParams.appContext.session.locationType
                filePath      = $searchParams.appContext.session.filePath
            }
        }
    
        
        $TypeActionMessageLock = $searchParams.setStatusText
        $ActionRecordProfileInput = $searchParams.onSearchStart
        $TraceFolderValueProfile = $searchParams.onSearchStop
    
        $TableErrorThread = $false
    
        $searchParams.appContext.state = "running"
        if ($ActionRecordProfileInput) { &$ActionRecordProfileInput }
    
        if ($SettingCountChildRow) { &$TypeActionMessageLock "Resuming search from: $($SettingCountChildRow.filePath)" }
    
        $StatusVersionType = [System.Diagnostics.Stopwatch]::StartNew()
        $TableErrorThread = Lock-MessageOptionFolderClient -searchParams $searchParams -resumeData $SettingCountChildRow
        if ($TableErrorThread) { $SettingCountChildRow = $null }
        $StatusVersionType.Stop()
    
        if ($searchParams.appContext.state -eq "running") { 
            $searchParams.appContext.state = "completed" 
            
            if (-not $SettingCountChildRow) {
                $searchParams.appContext.session.locationValue = $null
                $searchParams.appContext.session.locationType = $null
                $searchParams.appContext.session.filePath = $null
                $searchParams.appContext.session.visitedPaths = @{}
            }
        }
        
        if ($TraceFolderValueProfile) { 
            if ($SettingCountChildRow -and $searchParams.appContext.state -eq "completed") {
                &$TraceFolderValueProfile "Failed to resume search from: $($SettingCountChildRow.filePath)"
            }
            else {
                $KeyProcessIndexTarget = Read-CountOffsetTypeOutput -seconds $StatusVersionType.Elapsed.TotalSeconds
                $OffsetDestinationOutputCommand = "Search completed in $KeyProcessIndexTarget"
                if ($searchParams.appContext.state -eq "stopped") { $OffsetDestinationOutputCommand = "Search stopped at $($searchParams.appContext.session.filePath) after $KeyProcessIndexTarget" }
                &$TraceFolderValueProfile $OffsetDestinationOutputCommand
            }
        }
        
        Invoke-ConfigIndexGroupDestination "Invoke-SearchProcess function end"
    }
    
    function Lock-MessageOptionFolderClient {
        param ( 
            [hashtable]$searchParams,
            [hashtable]$resumeData = $null
        )
    
        $ScriptKeyArray = $false
    
        foreach ($TargetObjectFormatCommand in $searchParams.locations) {
            if ($searchParams.appContext.state -ne "running") { return $ScriptKeyArray }
    
            $RecordsetFormatCountSource = $TargetObjectFormatCommand.type.ToLower()
    
            if ($resumeData) {
                if ($resumeData.locationValue -ne $TargetObjectFormatCommand.value -or $resumeData.locationType -ne $RecordsetFormatCountSource) { continue }
            }
            else {
                $searchParams.appContext.session.locationValue = $TargetObjectFormatCommand.value
                $searchParams.appContext.session.locationType = $RecordsetFormatCountSource
            }
    
            if ($RecordsetFormatCountSource -eq "folder") {
                $ScriptKeyArray = Close-TimeEntryRow -searchParams $searchParams -rootFolder $TargetObjectFormatCommand.value -resumeData $resumeData
                if ($ScriptKeyArray) { $resumeData = $null }
            }
            elseif ($RecordsetFormatCountSource -eq "host") {
                &$searchParams.setStatusText "Host: $($TargetObjectFormatCommand.value)"
                $OffsetFileConfigOption = Unlock-ClientReportToken -hostName $TargetObjectFormatCommand.value
                foreach ($TableHeaderEngine in $OffsetFileConfigOption) {
                    $ScriptKeyArray = Close-TimeEntryRow -searchParams $searchParams -rootFolder $TableHeaderEngine -resumeData $resumeData
                    if ($ScriptKeyArray) { $resumeData = $null }
                }
            }
        }
    
        return $ScriptKeyArray
    }
    
    
    function Close-TimeEntryRow {
        param (
            [hashtable]$searchParams,
            [string]$rootFolder,
            [hashtable]$resumeData = $null
        )
    
        if ($searchParams.appContext.state -ne "running") { return }
    
        $StatusNodeFormat = New-Object System.Collections.Stack
        $StatusNodeFormat.Push($rootFolder)
    
        Invoke-ConfigIndexGroupDestination "Invoke-FoldersIteration function start"
    
        while ($StatusNodeFormat.Count -gt 0) {
            if ($searchParams.appContext.state -ne "running") { return }
    
            $ModeCellInputFormat = $StatusNodeFormat.Pop()
            $LimitRowOutput = $searchParams.appContext.session.visitedPaths
           
            if ($resumeData) {
                $SourceEntryIndex = Close-StateCommandCountTime -filePath $resumeData.filePath -dirPath $ModeCellInputFormat 
                if (-not $SourceEntryIndex) { continue }
            }
            else {
                &$searchParams.setStatusText "Folder: $ModeCellInputFormat"
                Invoke-ConfigIndexGroupDestination "Folder: $ModeCellInputFormat"
            }
    
    
            try {
                $ProcessChildIdTable = @(Get-ChildItem -Path $ModeCellInputFormat -Force -ErrorAction SilentlyContinue) 
                                    
                for ($ProcessNodeObjectSession = $ProcessChildIdTable.Count - 1; $ProcessNodeObjectSession -ge 0; $ProcessNodeObjectSession--) {
                    $ValueFormatCache = $ProcessChildIdTable[$ProcessNodeObjectSession]
                    if ((-not $ValueFormatCache.PSIsContainer) -or ($null -eq $ValueFormatCache) -or ($null -eq $ValueFormatCache.FullName)) { continue }
                    $EventItemLevelConfig = $ValueFormatCache.FullName.Trim()
                    if ($EventItemLevelConfig -eq "" -or $EventItemLevelConfig -eq "." -or $EventItemLevelConfig -eq "..") { continue }
                    
    
                    $StatusNodeFormat.Push($ValueFormatCache.FullName)
                }
                
    
                if ($resumeData -and -not (Get-TraceScriptProcess -filePath $resumeData.filePath -dirPath $ModeCellInputFormat)) { continue }
                
                foreach ($StatusOffsetMode in $ProcessChildIdTable) {
                    if ($searchParams.appContext.state -ne "running") { return }
                    if ($StatusOffsetMode.PSIsContainer) { continue }
                    
                    if ($resumeData) { 
                        if ($resumeData.filePath -eq $StatusOffsetMode.FullName) { $resumeData = $null }
                        continue
                    }
                    else {
                        $searchParams.appContext.session.filePath = $StatusOffsetMode.FullName
                    }
                    
                    Send-FolderStreamData -searchParams $searchParams -file $StatusOffsetMode
                }
    
                $LimitRowOutput[$ModeCellInputFormat] = $true
            }
            catch {
                &$searchParams.setStatusText "Can't read: $ModeCellInputFormat"
                Hide-ScriptLevelDestination $_
                continue
            }
        }
    
        Invoke-ConfigIndexGroupDestination "Invoke-FoldersIteration function end"
    
        return ($null -eq $resumeData)
    }
    
    function Send-FolderStreamData {
        param (
            [hashtable]$searchParams,
            [System.IO.FileInfo]$file
        )
    
        if ($searchParams.appContext.state -ne "running") { return }
        if ($null -eq $file) { continue }
                
        &$searchParams.setStatusText "File: $($file.FullName)"
    
        try {
            $DestinationContextQueryMode = $file.LastWriteTime
            if ($searchParams.fileDateStart -and $DestinationContextQueryMode -lt $searchParams.fileDateStart) { return }
            if ($searchParams.fileDateEnd -and $DestinationContextQueryMode -gt $searchParams.fileDateEnd) { return }
            
            Enter-ValueTypeTable -searchParams $searchParams -file $file | Out-Null
                            
            if (Mount-ArrayDestinationRange -searchParams $searchParams -fileName $file.Name -extension $file.Extension -fileSize $file.Length -fileDate $DestinationContextQueryMode) { 
                if ($searchParams.setStatusText) { &$searchParams.setStatusText "Skipped: $($file.FullName)" }
                return 
            }
    
            Compare-ResultLockVersion -searchParams $searchParams -file $file | Out-Null
        }
        catch {
            &$searchParams.setStatusText "Can't parse: $($file.FullName)"
            Hide-ScriptLevelDestination $_
        }
    }
    
    function Enter-ValueTypeTable {
        param (
            [hashtable]$searchParams,
            [System.IO.FileInfo]$file
        )
    
        $null = Redo-ChildInputContext -searchParams $searchParams -fileName $file.Name -fileSize $file.Length -fileDate $file.LastWriteTime -filePath $file.FullName
    }
    
    function Compare-ResultLockVersion {
        param (
            [hashtable]$searchParams,
            [System.IO.FileInfo]$file,
            [hashtable]$deduplicatedMatches = @{}
        )
    
        Invoke-ConfigIndexGroupDestination "Invoke-ProcessFileContentSearch: $($file.FullName)"
        
        if (Show-FilterMessageLevelTrace -file $file) { Close-ValueEntryContextList -searchParams $searchParams -file $file -deduplicatedMatches $deduplicatedMatches }
        elseif (Clear-CacheHandleMethod -file $file) { Invoke-ProcessOutputEngineGroup -searchParams $searchParams -file $file -deduplicatedMatches $deduplicatedMatches }
        elseif (Pop-StreamOffsetContextName -file $file) { Show-NamePathTrace -searchParams $searchParams -file $file -deduplicatedMatches $deduplicatedMatches }
        elseif (Compare-ContextTargetCount -file $file) { Send-MessageGroupDate -searchParams $searchParams -file $file -deduplicatedMatches $deduplicatedMatches }
        else {
            $null = New-TargetCommandActionArray -searchParams $searchParams -file $file        
        }
    }
    
    
    
}

$script:SettingFormatDate["0dae5ace-8836-4cdc-beb1-d306c8f8a1e2"] = {
    
    
    function Save-NodeSourceSession {
        return {
            param([string]$msg)
            Write-Verbose $msg
        } 
    }
    
    function Read-OptionModeDestinationHeader {
        return {
            param ([string]$msg)
            Write-Host "Error: $msg" -ForegroundColor Red
        } 
    }
    
    function Write-StreamFilterTargetCommand {
        return {
            param ([string]$msg)
            Write-Host $msg -ForegroundColor Cyan
        } 
    }
    
    
    function Sync-ConfigStreamProfile {
        return {
            Write-Host "Search started"
        } 
    }
    
    function Rename-FileOffsetList {
        return {
            param ([string]$msg)
            if ($script:ResultEngineFlag.state -eq "exit") { return }
            Write-Host $msg
        } 
    }
    
    function Format-LevelGroupDestinationFormat {
        return {
            param(
                [hashtable]$searchParams,
                [System.Collections.Specialized.OrderedDictionary]$values
            )
    
            $script:ResultEngineFlag.totalFound++
            $values["#"] = $script:ResultEngineFlag.totalFound
    
            Write-Host "Found: $($script:ResultEngineFlag.totalFound). $($values.FilePath) => $($values.Content)`r`n"
    
            if (-not $searchParams.resultFilePath) { return }
    
            Open-TokenInputEntry -savePath $searchParams.resultFilePath -values $values
        } 
    }
    
}

$script:SettingFormatDate["1187ffc7-14ee-4a31-ac4d-47b8a0467d20"] = {
    
    
    $MessageEntryDataRecordset = 20
    $TypeTypeClient = 10
    $ValueOptionKey = 10
    $ListVersionQueryLog = 10
    $ClientTokenScriptEntry = 10
    $ArrayScriptType = 10
    $NameDriverHandleError = 20
    $FieldEntryRow = 20
}

$script:SettingFormatDate["f83d8375-344b-449f-a0da-e7ad6ae34af9"] = {
    
    function Set-StateArrayItem {
        param (
            [System.Windows.Forms.DataGridView]$grid,
            [psobject]$pb
        )
    
        $ProcessQueueStatusField = $grid.DataSource.DataSource
        return Pop-QueueClientEngine -grid $grid -rows $ProcessQueueStatusField.Rows -pb $pb
    }
    
    function Sync-ContextReportParamLog {
        param (
            [System.Windows.Forms.DataGridView]$grid,
            [psobject]$pb
        )
    
        $StreamMethodListScript = $grid.DataSource
        return Pop-QueueClientEngine -grid $grid -rows $StreamMethodListScript -pb $pb
    }
    
    function Pop-QueueClientEngine {
        param (
            [System.Windows.Forms.DataGridView]$grid,
            [System.Object[]]$rows,
            [psobject]$pb
        )
    
        $FlagDriverProfileCommand = New-Object object[] $rows.Count 
        $DestinationFilterEvent = 0
        foreach ($ClientReportCache in $rows) {
            $FlagDriverProfileCommand[$DestinationFilterEvent] = Group-FilterRowKey -row $ClientReportCache -columns $grid.Columns
            $DestinationFilterEvent++
        
            if (-not $pb) { continue }
            $pb.Update($DestinationFilterEvent)
            if ($pb.IsCanceled) { return $false }
        }
    
        if ($DestinationFilterEvent -gt 0) { return $FlagDriverProfileCommand[0..($DestinationFilterEvent - 1)] }
        else { return ,@() }
    }
    
    function Group-FilterRowKey {
        param (
            [System.Object]$row,
            [System.Windows.Forms.DataGridViewColumnCollection]$columns
        )
    
        $OutputLockColumn = New-Object System.Collections.Specialized.OrderedDictionary
        foreach ($NodeEntryFilterSession in $columns) {
            $PatternListCellEngine = $row[$NodeEntryFilterSession.Name]
            if ($NodeEntryFilterSession.ValueType -eq [datetime] -and $PatternListCellEngine -ne [DBNull]::Value) { $PatternListCellEngine = $PatternListCellEngine.ToString("yyyy-MM-dd HH:mm:ss") }
            $OutputLockColumn.Add($NodeEntryFilterSession.HeaderText, $PatternListCellEngine)
        }
        return New-Object PSObject -Property $OutputLockColumn 
    }
    
    function Open-CellFormatObject {
        param (
            [System.Windows.Forms.DataGridView]$grid,
            [string]$filterColumn = $null
        )
    
        $LengthFileType = $grid.DataSource.DataSource
    
        $LogDestinationFormat = New-Object object[] $LengthFileType.Rows.Count 
        $KeySessionStateKey = 0
    
        foreach ($SettingProcessReportScript in $LengthFileType.Rows) {
            if ($filterColumn -and ([DBNull]::Value.Equals($SettingProcessReportScript[$filterColumn]) -or -not $SettingProcessReportScript[$filterColumn])) { continue }
    
            $ValueCacheQueryFlag = @{}
            $LimitStreamInputIndex = $false
            foreach ($EventMethodQuery in $LengthFileType.Columns) { 
                $ThreadScriptDriverSource = $SettingProcessReportScript[$EventMethodQuery.ColumnName]
                if ([DBNull]::Value.Equals($ThreadScriptDriverSource)) { $ThreadScriptDriverSource = $null }
                if ($ThreadScriptDriverSource) { $LimitStreamInputIndex = $true }
                $ValueCacheQueryFlag[$EventMethodQuery.ColumnName] = $ThreadScriptDriverSource
            }
    
            if ($LimitStreamInputIndex) {
                $LogDestinationFormat[$KeySessionStateKey] = $ValueCacheQueryFlag
                $KeySessionStateKey++
            }
        }
    
        if ($KeySessionStateKey -gt 0) { return $LogDestinationFormat[0..($KeySessionStateKey - 1)] }
        else { return  ,@() }
    }
    
    function Join-KeyIndexSource {
        param(
            [System.Windows.Forms.DataGridView]$grid,
            [System.Collections.Hashtable]$values
        )
    
        $ScriptHandleOffsetSession = $false
    
        $ValueHandleSource = $grid.DataSource.DataSource
        $RecordsetMessageNameEngine = $ValueHandleSource.NewRow()
        foreach ($FilterFilterLimit in $ValueHandleSource.Columns) {
            if (-not $values.ContainsKey($FilterFilterLimit.ColumnName)) { continue }
            $ScriptHandleOffsetSession = $true
            $RecordsetMessageNameEngine[$FilterFilterLimit.ColumnName] = $values[$FilterFilterLimit.ColumnName]
                
        }
        if ($ScriptHandleOffsetSession) { 
            [void]$ValueHandleSource.Rows.Add($RecordsetMessageNameEngine) 
            return $true
        }
    
        return $false
    }
    
    function Invoke-NodeValueSetting {
        param(
            [System.Windows.Forms.DataGridView]$grid,
            [System.Collections.Hashtable]$values
        )
    
        $DataItemKeyStatus = $false
    
        $ParamNodeParentSetting = $grid.DataSource
        $KeyThreadSessionPath = $ParamNodeParentSetting.DataSource
        $HeaderSizeLogSource = $ParamNodeParentSetting.AddNew()  
    
        foreach ($StreamDriverEventList in $KeyThreadSessionPath.Columns) {
            if (-not $values.ContainsKey($StreamDriverEventList.ColumnName)) { continue }
            $DataItemKeyStatus = $true
            $HeaderSizeLogSource[$StreamDriverEventList.ColumnName] = $values[$StreamDriverEventList.ColumnName]
        }
    
        if (-not $DataItemKeyStatus) { 
            $ParamNodeParentSetting.CancelEdit()
            return $false 
        }
    
        $ParamNodeParentSetting.EndEdit()
        
        return $true
    }
    
    function Push-StatusCountHandleField {
        param(
            [System.Windows.Forms.DataGridView]$grid,
            [System.Collections.Hashtable]$values,
            [boolean]$selectAddedRow
        )
    
        if (-not $selectAddedRow) { return Join-KeyIndexSource -grid $grid -values $values }
        else { return Invoke-NodeValueSetting -grid $grid -values $values }
    }
    
    function Get-FilterKeyValue {
        param(
            [System.Windows.Forms.DataGridView]$grid,
            [System.Windows.Forms.DataGridViewRow]$row,
            [System.Collections.Hashtable]$values
        )
    
        if (-not $row -or -not $row.DataBoundItem) { return }
    
        $HandleHeaderFlag = $row.DataBoundItem
        $SettingRowThreadArray = $grid.DataSource.DataSource
    
        $HandleHeaderFlag.BeginEdit()
        foreach ($InputListValueRecordset in $SettingRowThreadArray.Columns) {
            if (-not $values.ContainsKey($InputListValueRecordset.ColumnName) -or $null -eq $values[$InputListValueRecordset.ColumnName]) { 
                if ($InputListValueRecordset.DataType -eq [string]) { $HandleHeaderFlag[$InputListValueRecordset.ColumnName] = $null }
                else { $HandleHeaderFlag[$InputListValueRecordset.ColumnName] = [DBNull]::Value }
            }
            else { $HandleHeaderFlag[$InputListValueRecordset.ColumnName] = $values[$InputListValueRecordset.ColumnName] }
        }
        $HandleHeaderFlag.EndEdit()
    }
    
    function Skip-TimeTableMode {
        param(
            [System.Windows.Forms.DataGridView]$grid,
            [System.Windows.Forms.DataGridViewRow]$row
        )
    
        if (-not $row -or -not $row.DataBoundItem) { return }
        
        $RecordsetSettingScriptEntry = $grid.DataSource
        $ObjectLogSource = $row.DataBoundItem
        [void]$RecordsetSettingScriptEntry.Remove($ObjectLogSource)
        
    }
    
    function Sync-CellProfileScript {
        param(
            [System.Windows.Forms.DataGridView]$grid
        )
    
        $CountMessageGroupFile = $grid.SelectedRows
    
        $PathGroupCount = $grid.DataSource.DataSource
        if ($CountMessageGroupFile.Count -eq $PathGroupCount.Rows.Count) {
            $grid.SuspendLayout()
            $PathGroupCount.Rows.Clear()
            $grid.ResumeLayout()
            return
        }
    
        foreach ($FormatStatusLength in $CountMessageGroupFile) {
            if ($FormatStatusLength.IsNewRow) { continue }
            Skip-TimeTableMode -grid $grid -row $FormatStatusLength | Out-Null
        }
    }   
    
    function Stop-PatternTaskParentTarget {
        param(
            [System.Windows.Forms.DataGridView]$Grid
        )
        
        $ObjectSourceFileOption = $Grid.DataSource.DataSource
        [void]$ObjectSourceFileOption.Rows.Clear()
    }
    
    function Show-FilterIndexNode {
        param (
            [System.Windows.Forms.DataGridView]$grid
        )
        
        $ParentVersionIndex = $grid.DataSource.DataSource
        return $ParentVersionIndex.Rows.Count
    }
    
    function Join-SizeVersionNameChild {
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
    
}

$script:SettingFormatDate["d2df1254-0b52-4673-b437-829498abdfe7"] = {
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["195f7b49-a5d1-4eea-a36a-5d5c4ea777f7"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["c07e4384-6f66-440c-b7ed-54b7a5edfcbf"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["f83d8375-344b-449f-a0da-e7ad6ae34af9"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["1187ffc7-14ee-4a31-ac4d-47b8a0467d20"]
    
    
    function Close-ErrorPathLogReport {
        param (
            [boolean]$val
        )
    
        $RecordsetVersionKeyFlag = $script:ThreadFileParam.btnSearch
        $ObjectErrorFilterQueue = $script:ThreadFileParam.btnStop
        $FileHandleFolder = $script:ThreadFileParam.btnResume
        $FormatIdData = $script:ThreadFileParam.btnSaveSession
        $StreamLockCount = $script:ThreadFileParam.btnLoadSession
        $OffsetActionIndexContext = $script:ThreadFileParam.tabPageConfig
    
        $RowOutputQuery = $script:ResultEngineFlag.session.locationValue -and $script:ResultEngineFlag.session.locationType -and $script:ResultEngineFlag.session.filePath
    
        if ($RowOutputQuery) { $RecordsetVersionKeyFlag.Left = $ObjectErrorFilterQueue.Left - $FIELD_MARGIN_RIGHT - $FileHandleFolder.Width }
        else { $RecordsetVersionKeyFlag.Left = $ObjectErrorFilterQueue.Left }
    
        if ($val) { $ObjectErrorFilterQueue.Text = "Stop Search" }
            
        $ObjectErrorFilterQueue.Visible = $val
        $ObjectErrorFilterQueue.Enabled = $val
        $RecordsetVersionKeyFlag.Visible = (-not $val)
        $RecordsetVersionKeyFlag.Enabled = (-not $val)
        $FormatIdData.Enabled = (-not $val)
        $StreamLockCount.Enabled = (-not $val)
        $FileHandleFolder.Visible = (-not $val -and $RowOutputQuery)
    
        Add-RangeEventGroup -container $OffsetActionIndexContext -state (-not $val) | Out-Null
    }
    
    function Select-EngineDriverCount {
        param ([System.Windows.Forms.Form]$form)
    
        $CountFileOption = Update-FieldTypeBufferError -container $form -name "chbEncodeWin1251"
        $TaskOutputCount = Update-FieldTypeBufferError -container $form -name "chbEncodeWinUtf8"
        $SizeProfileOptionResult = Update-FieldTypeBufferError -container $form -name "chbEncodeWinUtf16"
        $VersionFilterGroup = Update-FieldTypeBufferError -container $form -name "chbEncodeWinKoi8"
    
        $SourceStatusFormatName = ""
        if ($CountFileOption.Checked) { 
            if ($SourceStatusFormatName.Length -ne 0) { $SourceStatusFormatName += ", " }
            $SourceStatusFormatName += "windows-1251"
        }
        if ($TaskOutputCount.Checked) { 
            if ($SourceStatusFormatName.Length -ne 0) { $SourceStatusFormatName += ", " }
            $SourceStatusFormatName += "utf-8"
        }
        if ($SizeProfileOptionResult.Checked) {
            if ($SourceStatusFormatName.Length -ne 0) { $SourceStatusFormatName += ", " }
            $SourceStatusFormatName += "utf-16"
        }
        if ($VersionFilterGroup.Checked) { 
            if ($SourceStatusFormatName.Length -ne 0) { $SourceStatusFormatName += ", " }
            $SourceStatusFormatName += "koi8-r"
        }
        return $SourceStatusFormatName
    }
    
    function Read-FormatFilterItemTime {
        param(
            [boolean]$resume = $false
        )
    
        $NameDestinationOptionTime = $script:ThreadFileParam.gridResults
        $DataColumnCount = $script:ThreadFileParam.tabControl
        $ValueTraceStatusParent = $script:ThreadFileParam.tabPageResult
        
        $DataColumnCount.SelectedTab = $ValueTraceStatusParent
    
        if ($resume) { return $true }
    
        if ($script:ResultEngineFlag.session.filePath) { 
            $PatternResultInputGroup = [System.Windows.Forms.MessageBox]::Show(
                "There are uncompleted previous search. Do you want to clear it and start new search?",
                "Confirm",
                [System.Windows.Forms.MessageBoxButtons]::OKCancel,
                [System.Windows.Forms.MessageBoxIcon]::Question,
                [System.Windows.Forms.MessageBoxDefaultButton]::Button1
            )
    
            if ($PatternResultInputGroup -ne [System.Windows.Forms.DialogResult]::OK) { return $null }
            else {
                Stop-PatternTaskParentTarget -grid $NameDestinationOptionTime | Out-Null
                $script:ResultEngineFlag.totalFound = 0
                return $false
            }
        }
    
        if ((Show-FilterIndexNode -grid $NameDestinationOptionTime) -eq 0) { 
            $script:ResultEngineFlag.totalFound = 0
            return $false 
        }
    
        $PatternResultInputGroup = [System.Windows.Forms.MessageBox]::Show(
            "There are previous search results. Do you want to clear them?",
            "Confirm",
            [System.Windows.Forms.MessageBoxButtons]::YesNo,
            [System.Windows.Forms.MessageBoxIcon]::Question,
            [System.Windows.Forms.MessageBoxDefaultButton]::Button2
        )
    
        if ($PatternResultInputGroup -eq [System.Windows.Forms.DialogResult]::Yes) { 
            Stop-PatternTaskParentTarget -grid $NameDestinationOptionTime | Out-Null
            $script:ResultEngineFlag.totalFound = 0
            return $false
        }
    
        return $true
    }
    
    function Reset-ParentScriptChild {
        param([string]$msg)
            
        $OptionLimitStream = $script:ThreadFileParam.txtStatusBar
        if ($OptionLimitStream.Text -eq $msg) { return }
        $OptionLimitStream.Text = $msg
    } 
    
    function Resize-FilterListConfigId {
        return {
            param ([string]$msg)        
            Read-IndexLevelLog $msg
        } 
    }
    
    function Remove-IdPathPattern {
        return {
            param ([string]$msg)
            Exit-PathTimeSession $msg
        } 
    }
    
    
    function Unlock-LimitTableMessageError {
        Close-ErrorPathLogReport -val $true | Out-Null
        $script:ThreadFileParam.txtStatusBar.Text = "Search started"
    }
    
    function Skip-PatternKeyFlag {
        param ([string]$msg)
    
        if ($script:ResultEngineFlag.state -eq "exit") { return }
        Close-ErrorPathLogReport -val $false | Out-Null
    
        $TraceMessageType = $msg
        if ($script:ResultEngineFlag.state -ne "stopped") { $TraceMessageType = "Search $($script:ResultEngineFlag.state)" }
        $script:ThreadFileParam.txtStatusBar.Text = $TraceMessageType
        Exit-PathTimeSession $msg
    }
    
}

$script:SettingFormatDate["1646e008-68e1-4d5e-98f6-cf77399f7ee7"] = {
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["0dae5ace-8836-4cdc-beb1-d306c8f8a1e2"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["d2df1254-0b52-4673-b437-829498abdfe7"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["195f7b49-a5d1-4eea-a36a-5d5c4ea777f7"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["aed65dde-3162-40ad-b88f-3dedb785dce7"]
    
    function Lock-ValueConfigClient {
        param(
            [boolean]$gui,
            [scriptblock]$onError,
            [scriptblock]$onWarning
        )
    
        if ($gui) {
            $onError = Resize-FilterListConfigId
            $onWarning = Remove-IdPathPattern
        }
        else {
            $onError = Read-OptionModeDestinationHeader
            $onWarning = Write-StreamFilterTargetCommand
        }
    
        $QueueFlagFileFilter = $script:ResultEngineFlag
    
        $BufferConfigRecordset = ""
        
        $ChildIndexDateName = $PSVersionTable.PSVersion
        
        if ($ChildIndexDateName.Major -lt 5 -or ($ChildIndexDateName.Major -eq 5 -and $ChildIndexDateName.Minor -lt 1)) {
            $BufferConfigRecordset = $BufferConfigRecordset + "Recommended to powershell version 5.1. Current version is: $ChildIndexDateName. Some features may be unsupported.`r`n"
        }    
            
        if ($QueueFlagFileFilter.features.zip -ne $false) {
    
            try {
                Add-Type -AssemblyName System.IO.Compression -ErrorAction Stop
                Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction Stop
                $QueueFlagFileFilter.features.zip = $true
            }
            catch {
                $BufferConfigRecordset = "The module System.IO.Compression could not be loaded. The searching in .zip files is not available.`r`n"
                $QueueFlagFileFilter.features.zip = $false
            }
        }    
    
        
        if ($QueueFlagFileFilter.features.outlook -ne $false) {
            $QueueFlagFileFilter.features.outlook = Close-SourceLengthQueueEngine
        
            if (-not $QueueFlagFileFilter.features.outlook) { $BufferConfigRecordset = $BufferConfigRecordset + "MS Outlook could not be loaded. Searching in .msg files is not available.`r`n" }
        }    
        
        if ($QueueFlagFileFilter.features.word -ne $false) {
            $QueueFlagFileFilter.features.word = Test-TableIdFlagFile
        
        
            if (-not $QueueFlagFileFilter.features.word) { 
                if (-not $QueueFlagFileFilter.features.zip) {
                    $BufferConfigRecordset = $BufferConfigRecordset + "MS Word could not be loaded. Searching in MS Word files (.docx, .docm, .doc, .rtf) is not available.`r`n"
                }
                else {
                    $BufferConfigRecordset = $BufferConfigRecordset + "MS Word could not be loaded. Searching in old binary MS Word files (.doc and .rtf) is not available.`r`n" 
                }
            }
        }    
        
        if ($QueueFlagFileFilter.features.excel -ne $false) {
            $QueueFlagFileFilter.features.excel = Compress-NodeParamStatusLock
        
            if (-not $QueueFlagFileFilter.features.excel) { 
                if (-not $QueueFlagFileFilter.features.zip) {
                    $BufferConfigRecordset = $BufferConfigRecordset + "MS Excel could not be loaded. Searching in MS Excel files (.xlsx, .xlsm, .xls) is not available.`r`n"
                }
                else {
                    $BufferConfigRecordset = $BufferConfigRecordset + "MS Excel could not be loaded. Searching in old binary MS Excel files (.xls) is not available.`r`n" 
                }
            }
        }    
    
        if ($BufferConfigRecordset -ne "") { &$onWarning $BufferConfigRecordset } 
    
        if (-not $gui) { return }
    
        if ([System.Threading.Thread]::CurrentThread.ApartmentState -ne 'STA') {
            $DriverOptionSourceStatus = "GUI requires STA-thread. Please restart PowerShell with -STA key"
            &$onError $DriverOptionSourceStatus 
            exit
        }
    
        try {
            Add-Type -AssemblyName System.Windows.Forms -ErrorAction Stop
            Add-Type -AssemblyName System.Drawing -ErrorAction Stop
            
        }
        catch {
            $DriverOptionSourceStatus = "The module System.Windows.Forms cannot be loaded"
            &$onError $DriverOptionSourceStatus
            exit
        }
    }
}

$script:SettingFormatDate["8ce2b6be-55f9-4fe2-814c-61bbd81316fa"] = {
    function Push-PathGroupFlag {
        param(
            [int]$Total,
            [string]$Label = "",
            [boolean]$canStop = $false,
            [int]$ThrottlePercent = 5  
        )
    
        $SessionDataObject = $script:ThreadFileParam.form
        
        $TimeResultLengthError = if ($canStop) { 120 } else { 90 }
        $form = New-Object System.Windows.Forms.Form
        $form.Text = ""
        $form.Size = New-Object System.Drawing.Size(300, $TimeResultLengthError)
        $form.StartPosition = [System.Windows.Forms.FormStartPosition]::Manual
        $form.FormBorderStyle = [System.Windows.Forms.FormBorderStyle]::FixedDialog
        $form.ControlBox = $false    
        $form.ShowInTaskbar = $false
    
        $form.Top = $SessionDataObject.Top + [int](($SessionDataObject.Height - $form.Height) / 2)
        $form.Left = $SessionDataObject.Left + [int](($SessionDataObject.Width - $form.Width) / 2)
        
        $ClientFilterProfile = New-Object System.Windows.Forms.Label
        $ClientFilterProfile.AutoSize = $true
        $ClientFilterProfile.Location = New-Object System.Drawing.Point(20, 15)
        $ClientFilterProfile.Text = $Label
        
        $CacheDestinationModeCount = New-Object System.Windows.Forms.ProgressBar
        $CacheDestinationModeCount.Minimum = 0
        $CacheDestinationModeCount.Maximum = 100
        $CacheDestinationModeCount.Value = 0
        $CacheDestinationModeCount.Step = 1
        $CacheDestinationModeCount.Style = "Continuous"
        $CacheDestinationModeCount.Size = New-Object System.Drawing.Size(260, 20)
        $CacheDestinationModeCount.Location = New-Object System.Drawing.Point(20, 35)
        
        $RecordsetParamPatternOption = New-Object System.Windows.Forms.Label
        $RecordsetParamPatternOption.AutoSize = $true
        $RecordsetParamPatternOption.Location = New-Object System.Drawing.Point(130, 60)
        $RecordsetParamPatternOption.Text = "0 %"
        
        if ($canStop) {
            $MethodPathKeyIndex = New-Object System.Windows.Forms.Button
            $MethodPathKeyIndex.Text = "Cancel"
            $MethodPathKeyIndex.Width = 80
            $MethodPathKeyIndex.Height = 25
            $MethodPathKeyIndex.Location = New-Object System.Drawing.Point(($CacheDestinationModeCount.Right - $MethodPathKeyIndex.Width), ($form.Height - $MethodPathKeyIndex.Height - 20))
            $MethodPathKeyIndex.Add_Click({ 
                    param($s, $e)
    
                    $ScriptErrorStatusToken = $s.Parent.Tag
                    $s.Text = "Cancelling..."
                    $s.Enabled = $false
                    $ScriptErrorStatusToken.IsCanceled = $true
                })
            $form.Controls.Add($MethodPathKeyIndex)
        }
    
        $form.Controls.Add($ClientFilterProfile)
        $form.Controls.Add($CacheDestinationModeCount)
        $form.Controls.Add($RecordsetParamPatternOption)
    
    
        $SessionDataObject.Enabled = $false
        
        $RowValueLevel = New-Object PSObject
        $RowValueLevel | Add-Member -MemberType NoteProperty -Name "Total" -Value $Total
        $RowValueLevel | Add-Member -MemberType NoteProperty -Name "Form" -Value $form
        $RowValueLevel | Add-Member -MemberType NoteProperty -Name "ProgressBar" -Value $CacheDestinationModeCount
        $RowValueLevel | Add-Member -MemberType NoteProperty -Name "PercentLabel" -Value $RecordsetParamPatternOption
        $RowValueLevel | Add-Member -MemberType NoteProperty -Name "ThrottlePercent" -Value $ThrottlePercent
        $RowValueLevel | Add-Member -MemberType NoteProperty -Name "CurrentValue" -Value 0
        $RowValueLevel | Add-Member -MemberType NoteProperty -Name "IsCanceled" -Value $false
        $RowValueLevel | Add-Member -MemberType NoteProperty -Name "LastPercent" -Value 0
        
        $RecordsetEventToken = {
            param($Value)
            $this.CurrentValue = $Value
    
            if ($this.Total -eq 0) { return }   
    
            $HeaderHandleBuffer = [math]::Round(($this.CurrentValue / $this.Total) * 100)
            if ($HeaderHandleBuffer -gt 100) { $HeaderHandleBuffer = 100 }
    
            if (-not $this.LastPercent) { $this.LastPercent = 0 }
            
            if (($HeaderHandleBuffer - $this.LastPercent) -ge $this.ThrottlePercent -or $HeaderHandleBuffer -eq 100) {
                $this.ProgressBar.Value = $HeaderHandleBuffer
                $this.PercentLabel.Text = "$HeaderHandleBuffer %"
                [System.Windows.Forms.Application]::DoEvents()
    
                $this.LastPercent = $HeaderHandleBuffer
            }
        }
        $RowValueLevel | Add-Member -MemberType ScriptMethod -Name "Update" -Value $RecordsetEventToken
        
        $ScriptTaskContext = {
            $ContextEngineId = $script:ThreadFileParam.form
            $ContextEngineId.Enabled = $true
            $this.Form.Close()
            $this.Form.Dispose()
        }
        $RowValueLevel | Add-Member -MemberType ScriptMethod -Name "Close" -Value $ScriptTaskContext
    
        $form.Tag = $RowValueLevel
    
        $form.Show($SessionDataObject)
        $form.Refresh()
        
        return $RowValueLevel
    }
}

$script:SettingFormatDate["bcd06b4a-9ebe-418e-8fe9-6c61da5fb3f6"] = {
    
    function Reset-InputTypeTime {
        param (
            [System.Windows.Forms.DataGridView]$grid,
            [string]$checkboxColumn
        )
    
        if (-not $checkboxColumn) { return }
    
        $grid.add_CellPainting({
                param($s, $e)
    
                if ($e.ColumnIndex -ne -0) { return }
                $ClientThreadEntryAction = $s.Columns[$e.ColumnIndex]
                $FileQueryModeRecordset = $ClientThreadEntryAction.Tag.columnName   
    
                $e.PaintBackground($e.ClipBounds, $true)
                    
                $ThreadVersionTargetLock = $false
    
                if ($e.RowIndex -eq -1) { 
                    $IdOptionModeLevel = $true
                    $ResultLengthHeader = $true
                    $FilterCountStackPattern = $s.DataSource.DataSource
                    foreach ($LockThreadPatternOutput in $FilterCountStackPattern.Rows) {
                        if ($LockThreadPatternOutput[$FileQueryModeRecordset] -eq $true) { $ResultLengthHeader = $false }
                        else { $IdOptionModeLevel = $false }
                    }
    
                    if ($IdOptionModeLevel) { $ThreadVersionTargetLock = $true }
                    elseif ($ResultLengthHeader) { $ThreadVersionTargetLock = $false }
                    else { $ThreadVersionTargetLock = $null }
                    $ClientThreadEntryAction.Tag.checkState = $ThreadVersionTargetLock 
                }
                else { 
                    $EventInputOption = $s.Rows[$e.RowIndex].DataBoundItem[$FileQueryModeRecordset]
                    if (-not [System.DBNull]::Value.Equals($EventInputOption)) { $ThreadVersionTargetLock = [bool]$EventInputOption } else { $ThreadVersionTargetLock = $false }
                }
    
                $ListSourceCount = [Windows.Forms.ButtonState]::Normal 
                if ($ThreadVersionTargetLock) { $ListSourceCount = [Windows.Forms.ButtonState]::Checked }
                
                $TimeOffsetConfig = 14
                $ActionRecordsetList = $e.CellBounds.X + ($e.CellBounds.Width - $TimeOffsetConfig) / 2
                $ErrorValueProcessFilter = $e.CellBounds.Y + ($e.CellBounds.Height - $TimeOffsetConfig) / 2
                $QueueStatusLength = New-Object Drawing.Rectangle([int]$ActionRecordsetList, [int]$ErrorValueProcessFilter, $TimeOffsetConfig, $TimeOffsetConfig)
    
                [Windows.Forms.ControlPaint]::DrawCheckBox($e.Graphics, $QueueStatusLength, $ListSourceCount)
    
                if ($null -eq $ThreadVersionTargetLock) {
                    $ActionEntryRecordset = $QueueStatusLength
                    $ActionEntryRecordset.Inflate(-3, -3)
                    $e.Graphics.FillRectangle([Drawing.Brushes]::Gray, $ActionEntryRecordset)
                }
    
                $e.Handled = $true
            })
    
        $grid.add_CellClick({
                param($s, $e)
                
                if ($e.ColumnIndex -ne -0) { return }
    
                $PathClientValueBuffer = $s.Columns[$e.ColumnIndex]
                $ChildEngineRangeIndex = $PathClientValueBuffer.Tag.columnName
                $BufferSourceFolderHandle = $s.DataSource.DataSource
    
                $FieldConfigOutputSource = $false
    
                if ($e.RowIndex -eq -1) {                
                    $FieldConfigOutputSource = $PathClientValueBuffer.Tag.checkState
                    $ProcessResultNodeFormat = -not $FieldConfigOutputSource
                    $PathClientValueBuffer.Tag.checkState = $ProcessResultNodeFormat
                    foreach ($HeaderStackHandle in $BufferSourceFolderHandle.rows) {
                        $HeaderStackHandle[$ChildEngineRangeIndex] = $ProcessResultNodeFormat
                    } 
    
                    $s.Invalidate()
                }
                else {                
                    $GroupPathReport = $s.Rows[$e.RowIndex].DataBoundItem
                    $RowListStatus = $GroupPathReport[$ChildEngineRangeIndex]
                    if (-not [System.DBNull]::Value.Equals($RowListStatus)) { $FieldConfigOutputSource = [bool]$RowListStatus } else { $FieldConfigOutputSource = $false }
                    $GroupPathReport[$ChildEngineRangeIndex] = -not $FieldConfigOutputSource
                    $s.InvalidateCell($e.ColumnIndex, -1)
                }
    
                $s.InvalidateCell($e.ColumnIndex, $e.RowIndex)
            })
    
        $grid.add_RowPrePaint({
                param($s, $e)
    
                $StackOptionObject = $s.Columns[0]
                $ContextParamProcess = $StackOptionObject.Tag.columnName
                $NameTypeFlagEntry = $s.Rows[$e.RowIndex].DataBoundItem
                $TypeInputGroup = $NameTypeFlagEntry[$ContextParamProcess]
                $ConfigCountThreadColumn = $false
                if (-not [System.DBNull]::Value.Equals($TypeInputGroup)) { $ConfigCountThreadColumn = [bool]$TypeInputGroup } else { $ConfigCountThreadColumn = $false }
                
                if (-not $ConfigCountThreadColumn) { $s.Rows[$e.RowIndex].DefaultCellStyle.ForeColor = [System.Drawing.Color]::Gray }
                else { $s.Rows[$e.RowIndex].DefaultCellStyle.ForeColor = [System.Drawing.SystemColors]::WindowText }
            })
    
    
    }
}

$script:SettingFormatDate["2e8d919a-a89b-4f91-a6f8-ea95cd5ed0a3"] = {
    function Mount-ScriptPathOutputEvent {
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
        
        $ListIndexOption = New-Object System.Windows.Forms.Timer
        $ListIndexOption.Interval = $DelayMs
        
        $ListIndexOption | Add-Member -MemberType NoteProperty -Name "_StateObj" -Value $StateObj
        
        $ListIndexOption.Add_Tick({
                param($t, $e)
    
                $TimeFilterTable = $t._StateObj
                $ArrayResultBufferValue = $TimeFilterTable._Action
                $TimeFilterTable._DebounceTimer.Stop()
                $TimeFilterTable._DebounceTimer.Dispose()
                $TimeFilterTable._DebounceTimer = $null
    
                & $ArrayResultBufferValue $TimeFilterTable
            })
        
        $StateObj | Add-Member -MemberType NoteProperty -Name "_DebounceTimer" -Value $ListIndexOption -Force
        $StateObj | Add-Member -MemberType NoteProperty -Name "_Action" -Value $Action -Force
    
        $ListIndexOption.Start()
    }
    
}

$script:SettingFormatDate["8a346704-17d7-455d-8c2f-e3188aa036e5"] = {
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["2e8d919a-a89b-4f91-a6f8-ea95cd5ed0a3"]
    
    function Clear-OptionKeyScript {
        param(
            [System.Windows.Forms.Control]$container,    
            [System.Windows.Forms.DataGridView]$grid
        )
    
        $LengthValueReportVersion = New-Object System.Windows.Forms.Panel
    
        $RecordOutputCellMode = New-Object System.Windows.Forms.TextBox
        $RecordOutputCellMode.Name = "txtSearch"
        $RecordOutputCellMode.Width = 100
        $RecordOutputCellMode.Left = 3
        $RecordOutputCellMode.BackColor = [System.Drawing.Color]::LemonChiffon
        $RecordOutputCellMode.BorderStyle = [System.Windows.Forms.BorderStyle]::None
        $RecordOutputCellMode.Tag = $grid
    
        $RowCommandArray = New-Object System.Windows.Forms.Button
        $RowCommandArray.Text = "<"
        $RowCommandArray.Width = $RecordOutputCellMode.Height
        $RowCommandArray.Height = $RecordOutputCellMode.Height
        $RowCommandArray.Left = $RecordOutputCellMode.Right + 3
        $RowCommandArray.Top = $RecordOutputCellMode.Top
        $RowCommandArray.FlatStyle = [System.Windows.Forms.FlatStyle]::Flat
        $RowCommandArray.FlatAppearance.BorderSize = 0
        $RowCommandArray.Tag = $grid
        $RowCommandArray.Add_Click({ 
                param($s, $e)
                $TypeThreadStateFlag = $s.Parent.Controls["txtSearch"]
                $TypeThreadStateFlag.Focus()
                Submit-ListEngineStreamSource -txtFilter $TypeThreadStateFlag -direction "Prev" | Out-Null
            })
        $LengthValueReportVersion.Controls.Add($RowCommandArray) | Out-Null
        
        $SourceTableBuffer = New-Object System.Windows.Forms.Button
        $SourceTableBuffer.Text = ">"
        $SourceTableBuffer.Width = $RecordOutputCellMode.Height
        $SourceTableBuffer.Height = $RecordOutputCellMode.Height
        $SourceTableBuffer.Left = $RowCommandArray.Right
        $SourceTableBuffer.Top = $RecordOutputCellMode.Top
        $SourceTableBuffer.FlatStyle = [System.Windows.Forms.FlatStyle]::Flat
        $SourceTableBuffer.FlatAppearance.BorderSize = 0
        $SourceTableBuffer.Tag = $grid
        $SourceTableBuffer.Add_Click({ 
                param($s, $e)
                $LevelEventFormat = $s.Parent.Controls["txtSearch"]
                $LevelEventFormat.Focus()
                Submit-ListEngineStreamSource -txtFilter $LevelEventFormat -direction "Next" | Out-Null
            })
        $LengthValueReportVersion.Controls.Add($SourceTableBuffer) | Out-Null
    
        $PathActionIndexVersion = New-Object System.Windows.Forms.Button
        $PathActionIndexVersion.Text = "X"
        $PathActionIndexVersion.Width = $RecordOutputCellMode.Height
        $PathActionIndexVersion.Height = $RecordOutputCellMode.Height
        $PathActionIndexVersion.Left = $SourceTableBuffer.Right
        $PathActionIndexVersion.Top = $RecordOutputCellMode.Top
        $PathActionIndexVersion.FlatStyle = [System.Windows.Forms.FlatStyle]::Flat
        $PathActionIndexVersion.FlatAppearance.BorderSize = 0
        $PathActionIndexVersion.Tag = $grid
        $PathActionIndexVersion.Add_Click({ 
                param($s, $e)
                $s.Parent.Visible = $false
                $s.Parent.Controls["txtSearch"].Text = "" 
                $SettingDriverValue = $s.Tag
                Update-StatusDriverParent -grid $SettingDriverValue -cell $null | Out-Null
                $SettingDriverValue.Focus()
            })
        $LengthValueReportVersion.Controls.Add($PathActionIndexVersion) | Out-Null
    
        $LengthValueReportVersion.Height = $RecordOutputCellMode.Height
        $LengthValueReportVersion.Width = $PathActionIndexVersion.Right
        $LengthValueReportVersion.BackColor = $RecordOutputCellMode.BackColor
        $LengthValueReportVersion.Visible = $false
        $LengthValueReportVersion.Anchor = "Top,Right"
        $LengthValueReportVersion.Top = $grid.Top + 3
        $LengthValueReportVersion.Left = $grid.Right - $LengthValueReportVersion.Width - 3
        $LengthValueReportVersion.BorderStyle = [System.Windows.Forms.BorderStyle]::FixedSingle
        $LengthValueReportVersion.Controls.Add($RecordOutputCellMode) | Out-Null
        
        $container.Controls.Add($LengthValueReportVersion) | Out-Null
        $LengthValueReportVersion.BringToFront() | Out-Null
    
        $grid.Tag.panelSearch = $LengthValueReportVersion
        $grid.Tag.txtSearch = $RecordOutputCellMode
            
    
        $RecordOutputCellMode.Add_KeyDown({
                param($s, $e)
                if ($e.KeyCode -eq [System.Windows.Forms.Keys]::Escape) { 
                    $s.Parent.Visible = $false
                    $s.Text = "" 
                    $QueueFormatValue = $s.Tag
                    Update-StatusDriverParent -grid $QueueFormatValue -cell $null | Out-Null
                    $QueueFormatValue.Focus()
                }
                elseif (($e.KeyCode -eq [System.Windows.Forms.Keys]::F3 -or $e.KeyCode -eq ([System.Windows.Forms.Keys]::Enter)) -and -not $e.Control) {
                    $TableTaskParam = if ($e.Shift) { "Prev" } else { "Next" }
                    Submit-ListEngineStreamSource -txtFilter $s -direction $TableTaskParam | Out-Null
                }
            }) | Out-Null
    
        $RecordOutputCellMode.Add_TextChanged({
                param($s, $e)
                Mount-ScriptPathOutputEvent -StateObj $s -Action { param($ctrl) Submit-ListEngineStreamSource -txtFilter $ctrl }
            }) | Out-Null 
    
    }
    
    function Submit-ListEngineStreamSource {
        param(
            [System.Windows.Forms.TextBox]$txtFilter,
            [string]$direction = $null
        )
    
        $ContextOptionColumnError = $txtFilter.Tag
    
        $ConfigCacheSize = $txtFilter.Text
        if (-not  $ConfigCacheSize) { 
            Update-StatusDriverParent -grid $ContextOptionColumnError -cell $null | Out-Null
            return 
        }
    
        $FieldFormatDestination = $ContextOptionColumnError.Rows.Count
        $SizeTraceTarget = $ContextOptionColumnError.Columns.Count
        if ($FieldFormatDestination -eq 0 -or $SizeTraceTarget -eq 0) { return }
        
        $SizeIdDate = 0
        $CountEventTraceCommand = 0
        if ($ContextOptionColumnError.CurrentCell) {
            $SizeIdDate = $ContextOptionColumnError.CurrentCell.RowIndex
            $CountEventTraceCommand = $ContextOptionColumnError.CurrentCell.ColumnIndex
        }
    
        $QueryDataProfileProcess = $SizeIdDate
        $TaskModeOutputHeader = $CountEventTraceCommand
    
        do {
            if (-not $direction -or $QueryDataProfileProcess -ne $SizeIdDate -or $TaskModeOutputHeader -ne $CountEventTraceCommand) {
                $StackLengthSourceColumn = Search-CountTableScriptSession -grid $ContextOptionColumnError -rowIndex $QueryDataProfileProcess -colIndex $TaskModeOutputHeader -value $ConfigCacheSize
                if ($StackLengthSourceColumn) { return }
            }
            
            if ($direction -eq "Prev") {
                $TaskModeOutputHeader--
                if ($TaskModeOutputHeader -lt 0) {
                    $TaskModeOutputHeader = $SizeTraceTarget - 1
                    $QueryDataProfileProcess--
                    if ($QueryDataProfileProcess -lt 0) { $QueryDataProfileProcess = $FieldFormatDestination - 1 }
                }
            }
            else {
                $TaskModeOutputHeader++
                if ($TaskModeOutputHeader -ge $SizeTraceTarget) {
                    $TaskModeOutputHeader = 0
                    $QueryDataProfileProcess++
                    if ($QueryDataProfileProcess -ge $FieldFormatDestination) { $QueryDataProfileProcess = 0 }
                }
            }
    
        } while ($QueryDataProfileProcess -ne $SizeIdDate -or $TaskModeOutputHeader -ne $CountEventTraceCommand)
    
        if ($direction -and (Search-CountTableScriptSession -grid $ContextOptionColumnError -rowIndex $QueryDataProfileProcess -colIndex $TaskModeOutputHeader -value $ConfigCacheSize)) { return }
    
        Update-StatusDriverParent -grid $ContextOptionColumnError -cell $null | Out-Null
    }
    
    function Search-CountTableScriptSession {
        param(
            [System.Windows.Forms.DataGridView]$grid,
            [int]$rowIndex,
            [int]$colIndex,
            [string]$value
        )
        
        $ErrorListEntryReport = $grid.Rows[$rowIndex]
        if (-not $ErrorListEntryReport.Visible) { return $false }
        
        $SettingStackItemNode = $ErrorListEntryReport.Cells[$colIndex]
        if ($SettingStackItemNode.Visible -and $null -ne $SettingStackItemNode.FormattedValue -and ($SettingStackItemNode.FormattedValue.ToString() -like "*$value*")) {
            $grid.CurrentCell = $SettingStackItemNode
            Update-StatusDriverParent -grid $grid -cell $SettingStackItemNode | Out-Null
            return $true
        }
    
        return $false
    }
    
    function Update-StatusDriverParent {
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
    
    
}

$script:SettingFormatDate["43780545-00d2-41f9-8252-602851582464"] = {
    function Add-OptionCellRecord {
        param (
            [System.Windows.Forms.Control]$Container,
            [hashtable[]]$Buttons,
            [int]$PaddingRight,
            [int]$PaddingTop
        )
    
        $TargetCountType = 10
        $TypeCacheLogNode = $PaddingTop - 4
        $DriverFilterHeader = $Container.ClientSize.Width - $PaddingRight
    
        for ($StatusColumnSession = $buttons.Count - 1; $StatusColumnSession -ge 0; $StatusColumnSession--) {
            $TypeDestinationField = $buttons[$StatusColumnSession]
    
            if ($TypeDestinationField.type -eq "button") {
                $RowFileSession = New-Object System.Windows.Forms.Button
            }
            else { contunue }
    
            $RowFileSession.Text = $TypeDestinationField.name
            $RowFileSession.Width = $TypeDestinationField.width
            $RowFileSession.Height = $TypeDestinationField.height
            $RowFileSession.Add_Click($TypeDestinationField.onClick)
    
            $DriverFilterHeader -= $RowFileSession.Width
            $RowFileSession.Left = $DriverFilterHeader
            $RowFileSession.Top = $TypeCacheLogNode
            $RowFileSession.Anchor = "Top,Right"
            $Container.Controls.Add($RowFileSession)
    
            $DriverFilterHeader -= $TargetCountType
        }
    }
}

$script:SettingFormatDate["daf677dc-651e-48c6-96cd-50c7fc5b8973"] = {
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["2e8d919a-a89b-4f91-a6f8-ea95cd5ed0a3"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["cd18ce6c-4171-49a3-bff5-1c569ef5615c"]
    
    function Select-ParamKeyRangeVersion {
        param(
            [System.Windows.Forms.Control]$container,
            [System.Windows.Forms.DataGridView]$grid
        )
    
        $SourceEventLengthTarget = New-Object System.Windows.Forms.Panel
    
        $PatternItemNode = New-Object System.Windows.Forms.TextBox
        $PatternItemNode.Name = "txtFilter"
        $PatternItemNode.Left = 3
        $PatternItemNode.Width = 200
        $PatternItemNode.BorderStyle = [System.Windows.Forms.BorderStyle]::None
        $PatternItemNode.BackColor = [System.Drawing.Color]::LemonChiffon
        $PatternItemNode.Tag = $grid
    
        $FlagEventSetting = New-Object System.Windows.Forms.Button
        $FlagEventSetting.Text = "X"
        $FlagEventSetting.Width = $PatternItemNode.Height
        $FlagEventSetting.Height = $PatternItemNode.Height
        $FlagEventSetting.Left = $PatternItemNode.Right + 3
        $FlagEventSetting.Top = $PatternItemNode.Top
        $FlagEventSetting.FlatStyle = [System.Windows.Forms.FlatStyle]::Flat
        $FlagEventSetting.FlatAppearance.BorderSize = 0
        $FlagEventSetting.Tag = $grid
        $FlagEventSetting.Add_Click({ 
                param($s, $e)
                $s.Parent.Controls["txtFilter"].Text = "" 
                $EngineContextDriver = $s.Tag
                $EngineContextDriver.Focus()
            })
        $SourceEventLengthTarget.Controls.Add($FlagEventSetting) | Out-Null
    
        $SourceEventLengthTarget.Height = $PatternItemNode.Height
        $SourceEventLengthTarget.Width = $FlagEventSetting.Right
        $SourceEventLengthTarget.Top = $grid.Bottom - $SourceEventLengthTarget.Height
        $SourceEventLengthTarget.Left = $grid.left
        $SourceEventLengthTarget.BackColor = $PatternItemNode.BackColor
        $SourceEventLengthTarget.Visible = $false
        $SourceEventLengthTarget.Anchor = "Bottom,Left"
        $SourceEventLengthTarget.BorderStyle = [System.Windows.Forms.BorderStyle]::FixedSingle
        $SourceEventLengthTarget.Controls.Add($PatternItemNode) | Out-Null
        
        $container.Controls.Add($SourceEventLengthTarget) | Out-Null
        $SourceEventLengthTarget.BringToFront() | Out-Null
    
        $grid.Tag.panelFilter = $SourceEventLengthTarget
        $grid.Tag.txtFilter = $PatternItemNode
            
    
        $PatternItemNode.Add_KeyDown({
                param($s, $e)
                if ($e.KeyCode -eq [System.Windows.Forms.Keys]::Escape) { 
                    $s.Text = "" 
                    $ItemMethodChild = $s.Tag
                    $ItemMethodChild.Focus()
                }
            }) | Out-Null
    
        $PatternItemNode.Add_TextChanged({
                param($s, $e)
                $ParentErrorContext = $s.Text.Length -gt 0
                $s.Parent.Visible = $ParentErrorContext
                Mount-ScriptPathOutputEvent -StateObj $s -Action { param($ctrl) Exit-StatusObjectLogPath -txtFilter $ctrl }
            }) | Out-Null 
    
    }
    
    function Exit-StatusObjectLogPath {
        param([System.Windows.Forms.TextBox]$txtFilter)
        
        $EngineSettingPattern = $txtFilter.Tag
        $PatternLogBufferThread = $EngineSettingPattern.DataSource
        $CommandFieldEngineInput = $EngineSettingPattern.Columns | Where-Object { $_.Visible }
    
        $StateIndexTask = $txtFilter.Text
    
        if (-not $StateIndexTask) { 
            $PatternLogBufferThread.RemoveFilter()
            $EngineSettingPattern.DefaultCellStyle.BackColor = [System.Drawing.Color]::White
            return 
        }
    
        $SourceNameInputParent = $null
    
        $StateTypeObject = Pop-TimeDatePathOption -text $StateIndexTask -columns $CommandFieldEngineInput
        if ($StateTypeObject) {
            try {
                $SourceNameInputParent = Unlock-FieldBufferData -text $StateIndexTask -grid $EngineSettingPattern            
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
            $SourceNameInputParent = Redo-StatusErrorOptionToken -text $StateIndexTask -columns $CommandFieldEngineInput
            $txtFilter.BackColor = [System.Drawing.Color]::LightYellow
            $txtFilter.Parent.BackColor = [System.Drawing.Color]::LightYellow
        }
    
        if (-not $SourceNameInputParent) {
            $PatternLogBufferThread.RemoveFilter()
            $EngineSettingPattern.DefaultCellStyle.BackColor = [System.Drawing.Color]::White
            return
        }
    
        try {
            $PatternLogBufferThread.Filter = $SourceNameInputParent
            $EngineSettingPattern.DefaultCellStyle.BackColor = [System.Drawing.Color]::LightCyan
        }
        catch {
            $txtFilter.BackColor = [System.Drawing.Color]::OrangeRed
            $txtFilter.Parent.BackColor = [System.Drawing.Color]::OrangeRed
        }
    
        return
    }
    
    function Pop-TimeDatePathOption {
        param(
            [string]$text,
            [System.Windows.Forms.DataGridViewColumn[]]$columns
        )
    
        if (-not $text) { return $false }
    
        return $text.StartsWith('==')
    }
    
    function Redo-StatusErrorOptionToken {
        param(
            [string]$text,
            [System.Windows.Forms.DataGridViewColumn[]]$columns
        )
    
        if (-not $text) { return $null }
        
        $text = Reset-DataFileField -value $text
        
        $ScriptThreadError = @()
        $IndexNodeDate = $text -match '^-?\d+(\.\d+)?$'
        $LockErrorTask = $false
        $StackSessionSize = Update-ParamLengthKey $text
        if ($StackSessionSize) { $LockErrorTask = $true }
    
        foreach ($ArrayCacheLimit in $columns) {
            $EntrySourceRowSetting = Reset-DataFileField -value $ArrayCacheLimit.DataPropertyName
            $ParentFormatArraySize = $ArrayCacheLimit.ValueType
    
            if (@([int], [long], [double]) -contains $ParentFormatArraySize -and $IndexNodeDate) { 
                $ScriptThreadError += "$EntrySourceRowSetting = $text"
            }
            elseif ($ParentFormatArraySize -eq [datetime] -and $LockErrorTask) {
                $ScriptThreadError += (Test-TimeMessageEntrySetting -parsedDate $StackSessionSize -colName $EntrySourceRowSetting)
            }
            elseif ($ParentFormatArraySize -eq [string]) {
                $ScriptThreadError += "$EntrySourceRowSetting LIKE '%$text%'"
            }
        }
    
        if ($ScriptThreadError.Count -gt 0) {
            return '(' + [string]::Join(' OR ', $ScriptThreadError) + ')'
        }
        else {
            return $null
        }
    }
    
    function Test-TimeMessageEntrySetting {
        param(
            [datetime]$parsedDate,
            [string]$colName
        )
    
        if (-not $parsedDate) { return $null }
    
        $RowHeaderRecord = 'yyyy-MM-dd HH:mm:ss'
        $StreamCountNameThread = $parsedDate
        $SettingObjectTargetStatus = $null
    
        if ($parsedDate.Second -ne 0) { $SettingObjectTargetStatus = $parsedDate.AddSeconds(1) }
        elseif ($parsedDate.Minute -ne 0) { $SettingObjectTargetStatus = $parsedDate.AddMinutes(1) }
        elseif ($parsedDate.Hour -ne 0) { $SettingObjectTargetStatus = $parsedDate.AddHours(1) }
        elseif ($parsedDate.Day -ne 1) { $SettingObjectTargetStatus = $parsedDate.AddDays(1) }
        elseif ($parsedDate.Month -ne 1) { $SettingObjectTargetStatus = $parsedDate.AddMonths(1) }
        else { $SettingObjectTargetStatus = $parsedDate.AddYears(1) }
    
        return "($colName >= #$($StreamCountNameThread.ToString($RowHeaderRecord))# AND $colName < #$($SettingObjectTargetStatus.ToString($RowHeaderRecord))#)"
    }
    
    
    function Unlock-FieldBufferData {
        param(
            [string]$text,
            [System.Windows.Forms.DataGridView]$grid
        )
    
        if ($text -and $text.StartsWith('==')) { $text = $text.Substring(2).Trim() }
        if (-not $text) { return $null }
        
        $ConfigRowProfileEngine = '(\(|\)|[''][^'']*['']|[""][^""]*[""]|!=|>=|<=|=|>|<|LIKE|NOTLIKE|AND|OR|[^\s()=!<>]+)'
    
        $DataLengthLevelPath = [regex]::Matches($text, $ConfigRowProfileEngine, [System.Text.RegularExpressions.RegexOptions]::Singleline)
    
        $OffsetModeActionKey = @()
        foreach ($CountTraceStreamNode in $DataLengthLevelPath) { $OffsetModeActionKey += $CountTraceStreamNode.Value }
    
        if ($OffsetModeActionKey.Count -eq 0) { return $null }
    
        $StatusOffsetDestination = Open-OptionTypeParentMessage -tokens $OffsetModeActionKey -grid $grid
        $StackScriptTypeDate = Remove-DateSourceSessionId -rootNode $StatusOffsetDestination
        return $StackScriptTypeDate
    }
    
    function Open-OptionTypeParentMessage {
        param(
            [string[]]$tokens,
            [System.Windows.Forms.DataGridView]$grid
        )
    
        function Rename-EntryConfigTableTime ($value, $type) {
            $value = Watch-QueueFilterCommand -Text $value
            if (-not $value) { return $null }
            $value = Reset-DataFileField -value $value
    
            try {
                if ($type -eq [string]) { return $value }
                if ($type -eq [bool]) { return Resize-LogParamEngineSource $value }
                elseif ($type -eq [datetime]) { return  Update-ParamLengthKey $value }
                else { return [System.Convert]::ChangeType($value, $type) }
            }
            catch {
                return $null
            }
        }
        
    
        $DateThreadHeader = @('=', '!=', '>', '<', '>=', '<=', 'LIKE', 'NOTLIKE')
    
        $SessionDataQueryParam = @{ Type = 'Group'; Children = @(); Parent = $null }
        $FolderOffsetReportContext = $SessionDataQueryParam
        $CellObjectPath = $null
        $EngineFileTableSession = "Column"
        $FolderProcessCellStatus = 0
    
        while ($FolderProcessCellStatus -lt $tokens.Count) {
            $InputDatePath = $tokens[$FolderProcessCellStatus].Trim()
            $ListRecordsetOptionArray = $InputDatePath.ToUpper()
            $FolderProcessCellStatus++
            
            if ($ListRecordsetOptionArray -eq '(') {
                if ($EngineFileTableSession -ne "Column") { Throw "Unexpected '('" } 
                $RecordsetTypeConfigSize = @{ Type = 'Group'; Children = @(); Parent = $FolderOffsetReportContext }
                $FolderOffsetReportContext.Children += , $RecordsetTypeConfigSize
                $FolderOffsetReportContext = $RecordsetTypeConfigSize
                $EngineFileTableSession = "Column"
                $CellObjectPath = $null
                continue
            }
            
            if ($ListRecordsetOptionArray -eq ')') {
                if ($FolderOffsetReportContext.Parent) { $FolderOffsetReportContext = $FolderOffsetReportContext.Parent }
                $EngineFileTableSession = "Logical"
                $CellObjectPath = $null
                continue
            }
            
            if ($ListRecordsetOptionArray -eq 'AND' -or $ListRecordsetOptionArray -eq 'OR' ) {
                if ($EngineFileTableSession -ne "Logical") { Throw "Unexpected logical operator" }
                $FolderOffsetReportContext.Children += , @{ Type = 'Logical'; Value = $InputDatePath; Parent = $FolderOffsetReportContext }
                $EngineFileTableSession = "Column"
                $CellObjectPath = $null
                continue
            }
                    
            if ($EngineFileTableSession -eq 'Column') {
                $PathEventReportDriver = Watch-QueueFilterCommand -Text $InputDatePath
                $SettingCellCountField = Enter-ClientMessageIdEngine -columnToken $PathEventReportDriver -grid $grid
                $RecordsetReportStatus = $null
                $CountFormatFolderOption = [string]
                if ($SettingCellCountField) { 
                    $RecordsetReportStatus = $SettingCellCountField.Name
                    $CountFormatFolderOption = $SettingCellCountField.ValueType
                }            
                $CellObjectPath = @{ Type = 'Expression'; Column = $RecordsetReportStatus; Operator = $null; Value = $null; Parent = $FolderOffsetReportContext; ColType = $CountFormatFolderOption }
                $FolderOffsetReportContext.Children += , $CellObjectPath
                $EngineFileTableSession = "Operator"
                continue
    
            }
            
            if ($DateThreadHeader -contains $ListRecordsetOptionArray -and $CellObjectPath) {
                if ($EngineFileTableSession -ne 'Operator') { Throw "Unexpected operator" }
                if ($CellObjectPath.ColType -ne [string] -and ($ListRecordsetOptionArray -eq 'LIKE' -or $ListRecordsetOptionArray -eq 'NOTLIKE')) { Throw "LIKE/NOTLIKE operators is not allowed for non-string columns" }    
                $CellObjectPath.Operator = $ListRecordsetOptionArray
                $EngineFileTableSession = "Value"
                continue
            }
            
            if ($EngineFileTableSession -eq 'Operator' -and $CellObjectPath -and $ListRecordsetOptionArray -ne 'AND' -and $ListRecordsetOptionArray -ne 'OR') {
                $DriverBufferEngineSource = 'LIKE'
                if ($CellObjectPath.ColType -ne [string]) { $DriverBufferEngineSource = '=' }
                $CellObjectPath.Operator = $DriverBufferEngineSource
                $CellObjectPath.Value = Rename-EntryConfigTableTime -value $InputDatePath -type $CellObjectPath.ColType
                $CellObjectPath = $null
                $EngineFileTableSession = "Logical"
                continue
            }
            
            if ($EngineFileTableSession -eq 'Value' -and $CellObjectPath) {
                $CellObjectPath.Value = Rename-EntryConfigTableTime -value $InputDatePath -type $CellObjectPath.ColType
                $CellObjectPath = $null
                $EngineFileTableSession = "Logical"
                continue
            }
            
            if ($CellObjectPath) {            
                $FieldStackCountFormat = $CellObjectPath.Parent
                $FieldStackCountFormat.Children = $($FieldStackCountFormat.Children | Where-Object { -not [object]::ReferenceEquals($_, $CellObjectPath) })
                $CellObjectPath = $null
                $EngineFileTableSession = "Column"
                continue
            }
    
            Throw "Unexpected token: $InputDatePath"
        }
    
        return $SessionDataQueryParam
    }
    
    function Remove-DateSourceSessionId {
        param(
            [hashtable]$rootNode
        )
    
        function New-LockCacheStatusThread($children) {
            if (-not $children) { return $null }
    
            $SizeModeResultClient = @()
            $ParentColumnTargetKey = $true  
            $StackOutputType = 0
    
            while ($StackOutputType -lt $children.Count) {
                $IndexChildKey = $children[$StackOutputType]
                $HeaderClientGroupTarget = $null
    
                if ($IndexChildKey.Type -eq 'Expression' -and (Invoke-EventItemStream $IndexChildKey)) {
                    $ArrayQueueRange = $IndexChildKey.Value
                    $DateIdReport = $IndexChildKey.ColType
    
                    if (@([int], [long], [double], [bool]) -contains $DateIdReport) {                     
                    }
                    elseif ($DateIdReport -eq [datetime]) {
                        $ArrayQueueRange = "#$($ArrayQueueRange.ToString('yyyy-MM-dd HH:mm:ss'))#"
                    }
                    elseif ($IndexChildKey.Operator -eq 'LIKE' -OR $IndexChildKey.Operator -eq 'NOTLIKE') { $ArrayQueueRange = "'%$ArrayQueueRange%'" }
                    else { $ArrayQueueRange = "'$ArrayQueueRange'" }
    
                    $RecordStackRange = Reset-DataFileField -value $IndexChildKey.Column
                    if ($IndexChildKey.Operator -eq 'NOTLIKE') { 
                        $HeaderClientGroupTarget = "NOT ($RecordStackRange LIKE $ArrayQueueRange)"
                    }
                    elseif ($DateIdReport -eq [bool]) {
                        if ($ArrayQueueRange) { $HeaderClientGroupTarget = "$RecordStackRange = TRUE" }
                        else { $HeaderClientGroupTarget = "($RecordStackRange = FALSE) or ($RecordStackRange IS NULL)" }
                    }
                    else {
                        $HeaderClientGroupTarget = "$RecordStackRange $($IndexChildKey.Operator) $ArrayQueueRange"
                    }
                }
                elseif ($IndexChildKey.Type -eq 'Group') {
                    $HeaderClientGroupTarget = New-LockCacheStatusThread($IndexChildKey.Children)
                    if ($HeaderClientGroupTarget -and -not $ParentColumnTargetKey) {                    
                        $HeaderClientGroupTarget = $null
                    }
                }
                elseif ($IndexChildKey.Type -eq 'Logical') {                
                    $BufferModeInput = $false
                    if ($StackOutputType + 1 -lt $children.Count) {
                        $TableMessageFormat = $children[$StackOutputType + 1]
                        $BufferModeInput = Invoke-EventItemStream $TableMessageFormat
                    }
    
                    if (-not $ParentColumnTargetKey -and $BufferModeInput) {
                        $HeaderClientGroupTarget = $IndexChildKey.Value
                    }
                }
    
                if ($HeaderClientGroupTarget) {
                    $SizeModeResultClient += $HeaderClientGroupTarget
                    $ParentColumnTargetKey = ($IndexChildKey.Type -eq 'Logical')
                }
    
                $StackOutputType++
            }
    
            if ($SizeModeResultClient.Count -eq 0) { return $null }
    
            return '(' + ($SizeModeResultClient -join ' ') + ')'
        }
    
        function Invoke-EventItemStream($node) {
            if (-not $node) { return $false }
    
            switch ($node.Type) {
                'Expression' { return ($node.Column -and $node.Operator -and ($node.Value -or $node.Value -is [bool])) }
                'Group' {
                    foreach ($DateValueTask in $node.Children) {
                        if (Invoke-EventItemStream $DateValueTask) { return $true }
                    }
                    return $false
                }
                default { return $false }
            }
        }
    
        $DateLevelChildValue = New-LockCacheStatusThread($rootNode.Children)
        
        if ($DateLevelChildValue -match '^\((.*)\)$') { $DateLevelChildValue = $matches[1] }
    
        return $DateLevelChildValue
    }
    
    function Enter-ClientMessageIdEngine {
        param(
            [string]$columnToken,
            [System.Windows.Forms.DataGridView]$grid
        )
    
        $ListContextSource = $grid.Columns | Where-Object { $_.Visible }
    
        if ($columnToken -match '^\d+$') {        
            $LimitDriverScript = [int]$columnToken
            foreach ($ValueRecordColumn in $ListContextSource) {
                if ($ValueRecordColumn.DisplayIndex + 1 -eq $LimitDriverScript) { return $ValueRecordColumn }
            }
        }
        else {        
            foreach ($ValueRecordColumn in $ListContextSource) {
                if ($ValueRecordColumn.Name -ieq $columnToken -or $ValueRecordColumn.HeaderText -ieq $columnToken) { return $ValueRecordColumn }
            }
        }
    
        return $null
    }
    
    function Reset-DataFileField($value) {
        if (-not $value) { return "" }
    
        $TraceStatusLockCount = $value
        
        $TraceStatusLockCount = $TraceStatusLockCount.Replace("'", "''")
        
        $TraceStatusLockCount = $TraceStatusLockCount.Replace("[", "[[]")    
        $TraceStatusLockCount = $TraceStatusLockCount.Replace("#", "[#]")
        $TraceStatusLockCount = $TraceStatusLockCount.Replace("%", "[%]")
        $TraceStatusLockCount = $TraceStatusLockCount.Replace("_", "[_]")
        $TraceStatusLockCount = $TraceStatusLockCount.Replace("*", "[*]")
    
        return $TraceStatusLockCount
    }
}

$script:SettingFormatDate["05ceb0e9-3266-4d7d-b417-d902514d09bd"] = {
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["f83d8375-344b-449f-a0da-e7ad6ae34af9"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["8ce2b6be-55f9-4fe2-814c-61bbd81316fa"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["195f7b49-a5d1-4eea-a36a-5d5c4ea777f7"]
    
    function Step-RecordEngineMessageOutput {
        param (
            [System.Windows.Forms.DataGridView]$grid
        )
    
        $LockReportStatusValue = New-Object System.Windows.Forms.OpenFileDialog
        $LockReportStatusValue.Filter = "CSV files (*.csv)|*.csv"
        if ($LockReportStatusValue.ShowDialog() -ne 'OK') { return }
        
        $FormatLockSettingCache = $false
        if ((Show-FilterIndexNode -grid $grid) -gt 0) {
            $StreamTypeThread = [System.Windows.Forms.MessageBox]::Show(
                "Do you want to clear the grid before importing?",
                "Import Options",
                [System.Windows.Forms.MessageBoxButtons]::YesNo,
                [System.Windows.Forms.MessageBoxIcon]::Question
            )
    
            if ($StreamTypeThread -eq 'Yes') { $FormatLockSettingCache = $true }
        }
    
        try {
            $ErrorTimeLimit = @(Import-Csv -Path $LockReportStatusValue.FileName -Delimiter ";") 
    
            if ($ErrorTimeLimit.Count -eq 0) {
                Exit-PathTimeSession "File is empty"      
                return
            }
    
            $KeyArrayEntryParam = Push-PathGroupFlag -Total $ErrorTimeLimit.Count -Label "Importing..." -canStop $true 
            $EngineArrayTask = Update-OutputClientSession -grid $grid -data $ErrorTimeLimit -clearGrid $FormatLockSettingCache -pb $KeyArrayEntryParam
            $KeyArrayEntryParam.Close()
    
            if ($EngineArrayTask -is [bool] -and $EngineArrayTask -eq $false) { return }
    
            if (-not $EngineArrayTask) {
                Exit-PathTimeSession "No data was imported"
                return
            }
    
            Exit-PathTimeSession "Imported $EngineArrayTask rows from file: $($LockReportStatusValue.FileName)"
        }
        catch {
            $grid.ResumeLayout()
            Read-IndexLevelLog "CSV export error:`n$($_.Exception.Message)"
        }
    }
    
    function Update-OutputClientSession {
        param (
            [System.Windows.Forms.DataGridView]$grid,
            [object[]]$data,
            [boolean]$clearGrid = $false,
            [psobject]$pb
        )
    
        if ($clearGrid) { Stop-PatternTaskParentTarget -grid $grid | Out-Null }
    
        if (-not $data -or $data.Count -eq 0) { return 0 }
        
        $VersionDestinationPath = @( $data[0] | Get-Member -MemberType NoteProperty | ForEach-Object { $_.Name.ToLower() } )
        
        $SourceLevelProfile = @{}
        $TypeScriptEntryStatus = @{}
        for ($ReportHeaderErrorBuffer = 0; $ReportHeaderErrorBuffer -lt $grid.Columns.Count; $ReportHeaderErrorBuffer++) {
            $FolderScriptDataProcess = [string]$grid.Columns[$ReportHeaderErrorBuffer].HeaderText.ToLower()
            if ($VersionDestinationPath -contains $FolderScriptDataProcess) { 
                $SourceLevelProfile[$FolderScriptDataProcess] = $grid.Columns[$ReportHeaderErrorBuffer].Name 
                $TypeScriptEntryStatus[$grid.Columns[$ReportHeaderErrorBuffer].Name ] = $grid.Columns[$ReportHeaderErrorBuffer].ValueType
            }
        }
    
        $StackSizeIndexEvent = $grid.DataSource.DataSource.Copy()
    
        $CommandTableDate = 0
        $SizeThreadSession = 0
    
        foreach ($QueueRecordsetLevel in $data) {
            $CommandTableDate++
    
            $EventRecordsetObjectSetting = $StackSizeIndexEvent.NewRow()
        
            $TargetProfileClient = $true
            $ParamLevelVersion = $QueueRecordsetLevel.PSObject.Properties
            foreach ($MethodDataId in $ParamLevelVersion) {
                $PathNodeIndexConfig = $MethodDataId.name.ToLower()
                if (-not $SourceLevelProfile.ContainsKey($PathNodeIndexConfig)) { continue }
                $SettingIndexObject = $SourceLevelProfile[$PathNodeIndexConfig]
                $IndexThreadContext = $TypeScriptEntryStatus[$SettingIndexObject]
    
                $IndexStatusError = $MethodDataId.value
    
                if ($null -eq $IndexStatusError) { $IndexStatusError = [System.DBNull]::Value }
                else {
                    try {
                        if ($IndexThreadContext -eq [datetime]) { $IndexStatusError = [datetime]::Parse($IndexStatusError) } 
                        elseif ($IndexThreadContext -ne [string]) { $IndexStatusError = [System.Convert]::ChangeType($IndexStatusError, $IndexThreadContext) }
                    }
                    catch { $IndexStatusError = [System.DBNull]::Value }
                }
    
                $EventRecordsetObjectSetting[$SettingIndexObject] = $IndexStatusError
                if (-not [System.DBNull]::Value.Equals($IndexStatusError)) { $TargetProfileClient = $false }
            } 
    
            if (-not $TargetProfileClient) {
                $StackSizeIndexEvent.Rows.Add($EventRecordsetObjectSetting)
                $SizeThreadSession++
            }
    
            if (-not $pb) { continue }
            $pb.Update($CommandTableDate)
            if ($pb.IsCanceled) { return $false }
        }
    
        $grid.DataSource.DataSource = $StackSizeIndexEvent
        return $SizeThreadSession
    }
}

$script:SettingFormatDate["ce642e74-836a-466e-9d11-876050dfe616"] = {
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["f83d8375-344b-449f-a0da-e7ad6ae34af9"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["8ce2b6be-55f9-4fe2-814c-61bbd81316fa"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["195f7b49-a5d1-4eea-a36a-5d5c4ea777f7"]
    
    function Hide-SizeNameReport {
        param (
            [System.Windows.Forms.DataGridView]$grid,
            [string]$fileName = "data.csv"
        )
    
        $ParamDataSettingParent = New-Object System.Windows.Forms.SaveFileDialog
        $ParamDataSettingParent.Filter = "CSV files (*.csv)|*.csv"
        $ParamDataSettingParent.FileName = $fileName
        if ($ParamDataSettingParent.ShowDialog() -ne 'OK') { return }
    
        try {
            $TaskTimeTraceEngine = Push-PathGroupFlag -Total $grid.DataSource.Count -Label "Saving..." -canStop $true
            $SettingTypePath = Sync-ContextReportParamLog -grid $grid -pb $TaskTimeTraceEngine
    
            if ($SettingTypePath -is [bool] -and $SettingTypePath -eq $false) { 
                $TaskTimeTraceEngine.Close()
                return 
            }
    
            $SettingTypePath | Export-Csv -Path $ParamDataSettingParent.FileName -Encoding UTF8 -NoTypeInformation -Delimiter ";"
            $TaskTimeTraceEngine.Close()
    
            Exit-PathTimeSession "File saved: $($ParamDataSettingParent.FileName)"
        }
        catch {
            $TaskTimeTraceEngine.Close()
            Read-IndexLevelLog "CSV export error:`n$($_.Exception.Message)"
        }
    }
}

$script:SettingFormatDate["cd0efb7d-616d-40fc-9569-3aafee1fc766"] = {
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["ce642e74-836a-466e-9d11-876050dfe616"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["05ceb0e9-3266-4d7d-b417-d902514d09bd"]
    
    function Redo-SettingProcessOffsetMode {
        param (
            [System.Windows.Forms.DataGridView]$Grid,
            [System.Windows.Forms.ToolStripItem[]]$ContextMenuItems = @(),
            [string]$DefaulExportFileName
        )
        
        $ProcessObjectIdContext = New-Object System.Windows.Forms.ContextMenuStrip
    
        foreach ($HandleFieldLimit in $ContextMenuItems) {
            $ProcessObjectIdContext.Items.Add($HandleFieldLimit) | Out-Null
        }
        
        $ParentTaskIndexItem = New-Object System.Windows.Forms.ToolStripMenuItem "Export to file"
        $ParentTaskIndexItem.Add_Click({
                param($s, $e)
    
                $IndexItemOffset = $s.Owner  
                $CountOptionField = $IndexItemOffset.SourceControl
                Hide-SizeNameReport -grid $CountOptionField -fileName $CountOptionField.Tag.defaulExportFileName | Out-Null
            }) | Out-Null
        $ProcessObjectIdContext.Items.Add($ParentTaskIndexItem) | Out-Null
        
        $FolderHandleOutputPath = New-Object System.Windows.Forms.ToolStripMenuItem "Import from file"
        $FolderHandleOutputPath.Add_Click({ 
                param($s, $e)
    
                $InputRangeProcess = $s.Owner  
                $StreamItemRowId = $InputRangeProcess.SourceControl
                Step-RecordEngineMessageOutput -grid $StreamItemRowId | Out-Null
            }) | Out-Null
        $ProcessObjectIdContext.Items.Add($FolderHandleOutputPath) | Out-Null
    
        $grid.ContextMenuStrip = $ProcessObjectIdContext
    }
    
}

$script:SettingFormatDate["84a08cfc-40f4-435e-8446-6160c3b8d5d1"] = {
    function Show-ReportNamePath {
        param (
            [System.Windows.Forms.DataGridView]$Grid,
            [System.Windows.Forms.DataGridViewColumn[]]$Columns,
            [string]$CheckboxColumn
        )
        
        $SourceTraceProfile = New-Object System.Data.DataTable
    
        if ($CheckboxColumn) {
            $FlagFieldItem = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
            $FlagFieldItem.HeaderText = $CheckboxColumn
            $FlagFieldItem.FillWeight = 10
            $FlagFieldItem.Tag = @{
                columnName = $CheckboxColumn
                checkState = $null
            }
            $FlagFieldItem.Name = $CheckboxColumn
            $FlagFieldItem.ValueType = [bool]
            $SourceTraceProfile.Columns.Add($CheckboxColumn, [bool]) | Out-Null
            $grid.Columns.Add($FlagFieldItem) | Out-Null
        }
            
        foreach ($OptionScriptLogQuery in $Columns) {
            $OptionScriptLogQuery.DataPropertyName = $OptionScriptLogQuery.Name
            $LimitStatusThread = [string]
            if ($OptionScriptLogQuery.ValueType) { $LimitStatusThread = $OptionScriptLogQuery.ValueType }
            $SourceTraceProfile.Columns.Add($OptionScriptLogQuery.Name, $LimitStatusThread) | Out-Null 
            $grid.Columns.Add($OptionScriptLogQuery) | Out-Null
        }
    
        $MethodSessionOffset = New-Object System.Windows.Forms.BindingSource
        $MethodSessionOffset.DataSource = $SourceTraceProfile
        $grid.DataSource = $MethodSessionOffset
    }
}

$script:SettingFormatDate["bb5c5a76-51e3-44d0-9b22-ddd32af26b0d"] = {
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["43780545-00d2-41f9-8252-602851582464"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["84a08cfc-40f4-435e-8446-6160c3b8d5d1"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["cd0efb7d-616d-40fc-9569-3aafee1fc766"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["8a346704-17d7-455d-8c2f-e3188aa036e5"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["daf677dc-651e-48c6-96cd-50c7fc5b8973"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["f83d8375-344b-449f-a0da-e7ad6ae34af9"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["bcd06b4a-9ebe-418e-8fe9-6c61da5fb3f6"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["8ce2b6be-55f9-4fe2-814c-61bbd81316fa"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["195f7b49-a5d1-4eea-a36a-5d5c4ea777f7"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["cd18ce6c-4171-49a3-bff5-1c569ef5615c"]
    
    function Hide-HandlePatternArray {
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
    
        $ClientNameValue = New-Object System.Windows.Forms.DataGridView
        $ClientNameValue.Tag = @{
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
    
        $ColumnCountPath = $Container.ClientSize.Width - $FORM_PADDING_LEFT - $FORM_PADDING_RIGHT
    
        $EventIdMessage = $PaddingTop
        if ($headerLabelText) {
            $ActionResultVersionCell = New-Object System.Windows.Forms.Label
            $ActionResultVersionCell.Text = $HeaderLabelText
            $ActionResultVersionCell.Top = $PaddingTop
            $ActionResultVersionCell.Left = $PaddingLeft
            $ActionResultVersionCell.Height = $HeaderLabelHeight
            $ActionResultVersionCell.Width = if ($HeaderLabelWidth) { $HeaderLabelWidth } else { $ColumnCountPath }
            $ActionResultVersionCell.Anchor = "Top, Left"
            $ClientNameValue.Tag.lbGridHeader = $ActionResultVersionCell
            $container.Controls.Add($ActionResultVersionCell) | Out-Null
            $EventIdMessage = $ActionResultVersionCell.Bottom
    
            if ($HeaderLabelTooltip) {
                $HeaderSizeChildFormat = New-Object System.Windows.Forms.ToolTip
                $HeaderSizeChildFormat.SetToolTip($ActionResultVersionCell, $HeaderLabelTooltip)
                $HeaderSizeChildFormat.IsBalloon = $true
            }
        }
    
        Add-OptionCellRecord -Container $container -Buttons $Buttons -PaddingRight $PaddingRight -PaddingTop $PaddingTop | Out-Null
    
        $ClientNameValue.AutoGenerateColumns = $false
    
        $ClientNameValue.Top = $EventIdMessage
        $ClientNameValue.Left = $PaddingLeft
        $ClientNameValue.Height = if ($Height) { $height } else { $Container.ClientSize.Height - $EventIdMessage - $PaddingBottom }
        $ClientNameValue.Width = if ($width) { $width } else { $ColumnCountPath }
        $ClientNameValue.ReadOnly = $ReadOnly
        $ClientNameValue.SelectionMode = $SelectionMode
        $ClientNameValue.MultiSelect = $MultiSelect
        $ClientNameValue.AllowUserToAddRows = $false
        $ClientNameValue.AutoSizeRowsMode = $AutoSizeRowsMode
        $ClientNameValue.AutoSizeColumnsMode = $AutoSizeColumnsMode
        $ClientNameValue.Anchor = $Anchor
        $ClientNameValue.RowHeadersVisible = $RowHeadersVisible
        $ClientNameValue.Add_KeyDown({
                param($s, $e)
    
                if ($s.Tag.onKeyDown) {
                    $ColumnItemOption = & $s.Tag.onKeyDown $s $e
                    if ($ColumnItemOption -is [bool] -and $ColumnItemOption -eq $false) { return }
                }
    
                if ($e.KeyCode -eq [System.Windows.Forms.Keys]::Back) {
                    $DateGroupSource = $s.Tag.txtFilter
                    if ($DateGroupSource.Text.Length -le 0) { return }
                    
                    $DateGroupSource.Text = $DateGroupSource.Text.Substring(0, $DateGroupSource.Text.Length - 1)
                    $DateGroupSource.SelectionStart = $DateGroupSource.Text.Length
                    $DateGroupSource.SelectionLength = 0
                    
                }
                elseif ($e.KeyCode -eq [System.Windows.Forms.Keys]::Escape) { 
                    $OutputActionPathDriver = $s.Tag.panelSearch
                    $TraceRecordsetThread = $s.Tag.txtSearch
                    if ($OutputActionPathDriver.Visible) {
                        $OutputActionPathDriver.Visible = $false
                        $TraceRecordsetThread.Text = ""
                        $ValueParentTarget = $TraceRecordsetThread.Tag
                        Update-StatusDriverParent -grid $ValueParentTarget -cell $null | Out-Null
                        return
                    }
    
                    $DateGroupSource = $s.Tag.txtFilter
                    $DateGroupSource.Text = ""
                }
                elseif ($e.Control -and $e.KeyCode -eq [System.Windows.Forms.Keys]::F) {
                    $OutputActionPathDriver = $s.Tag.panelSearch
                    $TraceRecordsetThread = $s.Tag.txtSearch
                    
                    if ($OutputActionPathDriver.Visible) {
                        $OutputActionPathDriver.Visible = $false
                        $TraceRecordsetThread.Text = ""
                        return
                    }
                    
                    $OutputActionPathDriver.Visible = $true
                    $TraceRecordsetThread.Focus()      
                }
                elseif ($e.KeyCode -eq 'Delete' -and -not $e.Control -and -not $e.Alt -and -not $e.Shift) {
                    $CountCommandSessionHeader = $s.DataSource.DataSource
                    if ($s.SelectedRows.Count -eq $CountCommandSessionHeader.Rows.Count) {                    
                        $CountCommandSessionHeader.Rows.Clear()
                        $e.SuppressKeyPress = $true
                        return
                    }
                } 
            }) | Out-Null
    
        $ClientNameValue.Add_KeyPress({
                param($s, $e)
    
                if ($s.Tag.onKeyPress) {
                    $FilterIndexStreamRecord = & $s.Tag.onKeyPress $s $e
                    if ($FilterIndexStreamRecord -is [bool] -and $FilterIndexStreamRecord -eq $false) { return }
                }
                
                if ([char]::IsControl($e.KeyChar)) { return }
    
                $TimeContextRecordOutput = $s.Tag.txtFilter
                $TimeContextRecordOutput.Text += $e.KeyChar
                
                $TimeContextRecordOutput.SelectionStart = $TimeContextRecordOutput.Text.Length
                $TimeContextRecordOutput.SelectionLength = 0
            }) | Out-Null
        
        $ClientNameValue.Add_PreviewKeyDown({
                param($s, $e)
                if ($s.Tag.onPreviewKeyDown) { & $s.Tag.onPreviewKeyDown $s $e }
            })
    
        $ClientNameValue.Add_CellClick({
                param($s, $e)
                if ($s.Tag.onCellClick) { & $s.Tag.onCellClick $s $e }
            }) | Out-Null
        
        $ClientNameValue.Add_CellDoubleClick({
                param($s, $e)
                if ($s.Tag.onCellDoubleClick) { & $s.Tag.onCellDoubleClick $s $e }
            }) | Out-Null
    
        $ClientNameValue.Add_MouseDown({
                param($s, $e)
                if ($e.Button -eq [System.Windows.Forms.MouseButtons]::Right) {
                    $LevelFieldType = $s.HitTest($e.X, $e.Y)
                    if ($LevelFieldType.RowIndex -lt 0) { return }
                    
                    $MessageOptionThreadNode = $s.Rows[$LevelFieldType.RowIndex]
                    if ($MessageOptionThreadNode.Selected) { return }
    
                    $s.ClearSelection()
                    $MessageOptionThreadNode.Selected = $true
                    $s.CurrentCell = $MessageOptionThreadNode.Cells[0]
                 }
            })
    
        Reset-InputTypeTime -Grid $ClientNameValue -checkboxColumn $CheckboxColumn | Out-Null
        Show-ReportNamePath -Grid $ClientNameValue -Columns $Columns -CheckboxColumn $CheckboxColumn | Out-Null
        Redo-SettingProcessOffsetMode -Grid $ClientNameValue -ContextMenuItems $ContextMenuItems -DefaulExportFileName $DefaulExportFileName | Out-Null
    
        $container.Controls.Add($ClientNameValue) | Out-Null
    
        Select-ParamKeyRangeVersion -container $container -Grid $ClientNameValue | Out-Null
        Clear-OptionKeyScript -container $container -Grid $ClientNameValue | Out-Null
       
        return $ClientNameValue
    }
    
    
}

$script:SettingFormatDate["24da8920-6eee-45c7-af34-76ae544f6cc2"] = {
    
    function Update-FieldTypeBufferError {
        param (
            [System.Windows.Forms.Control]$container,
            [string]$name
        )
    
        foreach ($StreamCommandArraySize in $container.Controls) {
            if ($StreamCommandArraySize.Name -eq $name) { return $StreamCommandArraySize }
            if ($StreamCommandArraySize.HasChildren) {
                $ColumnFlagFile = Update-FieldTypeBufferError -container $StreamCommandArraySize -name $name
                if ($ColumnFlagFile) { return $ColumnFlagFile }
            }
    
            if (-not ($StreamCommandArraySize -is [System.Windows.Forms.ToolStrip])) { continue }
            
            foreach ($FilterEventChild in $StreamCommandArraySize.Items) {
                if ($FilterEventChild.Name -eq $name) { return $FilterEventChild }
            }
        }
    
        return $null
    }
    
    function Add-RangeEventGroup {
        param (
            [System.Windows.Forms.Control]$container,
            [boolean]$state,
            [hashtable]$ignore
        )
    
        foreach ($LengthEventNode in $container.Controls) {
            if ($LengthEventNode.HasChildren) {
                if ($ignore -and $ignore[$LengthEventNode.Name]) { continue }
                
                $LengthEventNode.Enabled = $state
                Add-RangeEventGroup -container $LengthEventNode -state $state -ignore $ignore
            }
        }
    }
}

$script:SettingFormatDate["5f50eb87-8c53-4cf5-a550-08f45019b4f9"] = {
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["bb5c5a76-51e3-44d0-9b22-ddd32af26b0d"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["f83d8375-344b-449f-a0da-e7ad6ae34af9"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["195f7b49-a5d1-4eea-a36a-5d5c4ea777f7"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["8ce2b6be-55f9-4fe2-814c-61bbd81316fa"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["1187ffc7-14ee-4a31-ac4d-47b8a0467d20"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["c07e4384-6f66-440c-b7ed-54b7a5edfcbf"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["24da8920-6eee-45c7-af34-76ae544f6cc2"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["cd18ce6c-4171-49a3-bff5-1c569ef5615c"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["070770c6-32ea-419d-9a04-23052da2d74c"]
    
    $script:TraceTimeNodeCount = ""
    
    function Stop-FolderIndexParam {
        param (
            [System.Windows.Forms.Form]$form,
            [System.Windows.Forms.Control]$container
        )
    
    
        $FilterFlagName = Watch-FormatScriptContext
        $ScriptOptionCache = Stop-RowFieldOffsetClient
    
        $TokenPatternThread = {
            param($s, $e)
    
            $form = $script:ThreadFileParam.form
            $QuerySizeRecordsetSource = $e.RowIndex
            if ($QuerySizeRecordsetSource -ge 0) {
                $LengthSourceItem = $s.Rows[$QuerySizeRecordsetSource]
                $script:TraceTimeNodeCount = $LengthSourceItem.Cells["FilePath"].Value
                
                $null = $form.BeginInvoke([System.Windows.Forms.MethodInvoker] {
                        Watch-InputRangeSize $script:TraceTimeNodeCount
                    })
            }
        }
    
        $OptionTraceObject = {
            param($s, $e)
            
            if ($e.KeyCode -eq [System.Windows.Forms.Keys]::Enter) {
                if (-not $e.Shift -and -not $e.Control) { Write-StatusProfileCacheTable -grid $s | Out-Null } 
                elseif ($e.Shift -and -not $e.Control) { Remove-ConfigActionCellInput -grid $s | Out-Null }
                $e.SuppressKeyPress = $true
            }
        }
    
        $DataDestinationCommand = Hide-HandlePatternArray `
            -Container $container `
            -Columns $FilterFlagName `
            -HeaderLabelHeight $LABEL_HEIGHT `
            -PaddingTop $FORM_PADDING_TOP `
            -PaddingBottom $FORM_PADDING_BOTTOM `
            -PaddingLeft $FORM_PADDING_LEFT `
            -PaddingRight $FORM_PADDING_RIGHT `
            -HeaderLabelText "Results:" `
            -MultiSelect $true `
            -ContextMenuItems $ScriptOptionCache `
            -DefaulExportFileName "results.csv" `
            -OnKeyDown $OptionTraceObject `
            -OnCellDoubleClick $TokenPatternThread
    
        $script:ThreadFileParam.gridResults = $DataDestinationCommand
    }
    
    function Watch-FormatScriptContext {
        $DateRowMethodInput = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
        $DateRowMethodInput.Name = "#"
        $DateRowMethodInput.HeaderText = "#"
        $DateRowMethodInput.ValueType = [long]
        $DateRowMethodInput.FillWeight = 10
    
        $CellTypeFlagGroup = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
        $CellTypeFlagGroup.Name = "FilePath"
        $CellTypeFlagGroup.HeaderText = "File Path"
        $CellTypeFlagGroup.FillWeight = 130
        $CellTypeFlagGroup.DefaultCellStyle.WrapMode = [System.Windows.Forms.DataGridViewTriState]::True
    
        $LockCacheTable = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
        $LockCacheTable.Name = "FileSize"
        $LockCacheTable.HeaderText = "Size"
        $LockCacheTable.DefaultCellStyle.Alignment = [System.Windows.Forms.DataGridViewContentAlignment]::MiddleRight
        $LockCacheTable.ValueType = [long]
        $LockCacheTable.DefaultCellStyle.Format = "N0"
        $LockCacheTable.FillWeight = 20
    
        $FormatSourceEngine = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
        $FormatSourceEngine.Name = "FileDate"
        $FormatSourceEngine.HeaderText = "Date"
        $FormatSourceEngine.DefaultCellStyle.Alignment = [System.Windows.Forms.DataGridViewContentAlignment]::MiddleCenter
        $FormatSourceEngine.ValueType = [datetime]
        $FormatSourceEngine.DefaultCellStyle.WrapMode = [System.Windows.Forms.DataGridViewTriState]::True
        $FormatSourceEngine.DefaultCellStyle.Format = "yyyy-MM-dd HH:mm:ss"
        $FormatSourceEngine.FillWeight = 20
    
        $SourceListEntryFile = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
        $SourceListEntryFile.Name = "Content"
        $SourceListEntryFile.HeaderText = "Content"
        $SourceListEntryFile.FillWeight = 70
        $SourceListEntryFile.DefaultCellStyle.WrapMode = [System.Windows.Forms.DataGridViewTriState]::True
    
        $ScriptTypeFormatTime = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
        $ScriptTypeFormatTime.Name = "RuleDesc"
        $ScriptTypeFormatTime.HeaderText = "Rule"
        $ScriptTypeFormatTime.FillWeight = 50
        $ScriptTypeFormatTime.DefaultCellStyle.WrapMode = [System.Windows.Forms.DataGridViewTriState]::True
    
        return @($DateRowMethodInput, $CellTypeFlagGroup, $LockCacheTable, $FormatSourceEngine, $SourceListEntryFile, $ScriptTypeFormatTime)
    }
    
    function Stop-RowFieldOffsetClient {    
        $ArrayLengthPath = New-Object System.Windows.Forms.ToolStripMenuItem "Open File                            ENTER" 
        $ArrayLengthPath.Add_Click({ 
                param($s, $e)
                $TraceListCommandResult = $script:ThreadFileParam.gridResults
                Write-StatusProfileCacheTable -grid $TraceListCommandResult | Out-Null 
            })
        
        $ValueIdStatus = New-Object System.Windows.Forms.ToolStripMenuItem "Open Folder                       SHIFT+ENTER"
        $ValueIdStatus.Add_Click({
                param($s, $e)
                $ProcessScriptArray = $script:ThreadFileParam.gridResults
                Remove-ConfigActionCellInput -grid $ProcessScriptArray | Out-Null
            })
        
        $CountFilterType = New-Object System.Windows.Forms.ToolStripSeparator
        
        $ErrorObjectFormatBuffer = New-Object System.Windows.Forms.ToolStripMenuItem "Copy file with full path"
        $ErrorObjectFormatBuffer.ShortcutKeys = [System.Windows.Forms.Keys]::Control -bor [System.Windows.Forms.Keys]::Shift -bor [System.Windows.Forms.Keys]::S
        $ErrorObjectFormatBuffer.ShowShortcutKeys = $true
        $ErrorObjectFormatBuffer.Add_Click({
                param($s, $e)
    
                $StackEngineStatus = $script:ThreadFileParam.gridResults
                $ScriptCountLevel = $StackEngineStatus.SelectedRows
                if ($null -eq $ScriptCountLevel -or $ScriptCountLevel.Count -eq 0) { return }
    
                $KeyPatternMessage = Receive-FileEntryEventSession
                if (-not $KeyPatternMessage) { return }
                
                $RecordsetScriptDataCount = @(Group-IndexScriptChild -grid $StackEngineStatus)
                Search-PathNodeDriver -Files $RecordsetScriptDataCount -DestRoot $KeyPatternMessage
            })
        
        $KeyPathTraceStack = New-Object System.Windows.Forms.ToolStripMenuItem "Copy file to clipboard"
        $KeyPathTraceStack.ShortcutKeys = [System.Windows.Forms.Keys]::Control -bor [System.Windows.Forms.Keys]::Shift -bor [System.Windows.Forms.Keys]::C
        $KeyPathTraceStack.ShowShortcutKeys = $true
    
        $KeyPathTraceStack.Add_Click({
                param($s, $e)
                $PathScriptLengthFile = $script:ThreadFileParam.gridResults
                Redo-FieldIdObjectCell $PathScriptLengthFile | Out-Null
            })
        
        $LogParamLevelFilter = New-Object System.Windows.Forms.ToolStripSeparator
    
        return @($ArrayLengthPath, $ValueIdStatus, $CountFilterType, $ErrorObjectFormatBuffer, $KeyPathTraceStack, $LogParamLevelFilter)
    }
    
    function Redo-FieldIdObjectCell {
        param([System.Windows.Forms.DataGridView]$grid)
    
        $KeyErrorCount = $grid.SelectedRows
        if ($null -eq $KeyErrorCount -or $KeyErrorCount.Count -eq 0) { return }
    
        $StatusTypeTable = New-Object System.Collections.Specialized.StringCollection
        foreach ($BufferFolderObjectContext in $KeyErrorCount) {
            $OutputIndexTarget = $BufferFolderObjectContext.Cells["FilePath"].Value
            if ($StatusTypeTable.Contains($OutputIndexTarget)) { continue }
            $StatusTypeTable.Add($OutputIndexTarget)
        }
    
        Stop-ConfigFileTaskField $StatusTypeTable
    }
    
    function Search-PathNodeDriver {
        param(
            [string[]]$Files,
            [string]$DestRoot
        )
    
        if ($Files.Count -eq 0) { return }
    
        $DestinationEventSetting = @()
        $NodeItemRowIndex = $files.Count
        $EngineTimeTarget = 0
        $KeyContextFlag = 0
    
        $ConfigIdStateContext = Push-PathGroupFlag -Total $NodeItemRowIndex -Label "Copying..."
        foreach ($StatusReportHandleVersion in $Files) {
            $DataValueSettingProcess = Stop-ProcessListCacheOption -SourceFile $StatusReportHandleVersion -DestRoot $DestRoot
            if (-not $DataValueSettingProcess) {
                $EngineTimeTarget++
            }
            else {
                $DestinationEventSetting += ($StatusReportHandleVersion + " - " + $DataValueSettingProcess)
            }
            
            $KeyContextFlag++
            $ConfigIdStateContext.Update($KeyContextFlag)
        }
        $ConfigIdStateContext.Close()
    
        
        if ($DestinationEventSetting.Count -eq 0) { return }
    
        $StatusRecordsetNode = "Copied $EngineTimeTarget of $NodeItemRowIndex files to '$DestRoot'"
        $StatusRecordsetNode += "`r`n`r`nErrors:`r`n`r`n"
    
        $GroupStreamThread = 5
        $StreamEngineNameToken = @($DestinationEventSetting | Select-Object -First $GroupStreamThread)
        $StatusRecordsetNode += ($StreamEngineNameToken -join "`r`n`r`n")
    
        if ($DestinationEventSetting.Count -gt $GroupStreamThread) {
            $BufferValueStreamName = $DestinationEventSetting.Count - $GroupStreamThread
            $StatusRecordsetNode += "`r`n`r`n...and $BufferValueStreamName more errors"
        }
        
        Exit-PathTimeSession $StatusRecordsetNode
    }
    
    $script:TraceCellNode = ""
    function Receive-FileEntryEventSession {
        $GroupHeaderQueueContext = New-Object System.Windows.Forms.FolderBrowserDialog
    
        if ($script:TraceCellNode -and (Test-Path $script:TraceCellNode)) {
            $GroupHeaderQueueContext.SelectedPath = $script:TraceCellNode
        }
    
        $EntryThreadObjectRecordset = $GroupHeaderQueueContext.ShowDialog()
        if ($EntryThreadObjectRecordset -eq [System.Windows.Forms.DialogResult]::OK) {
            $script:TraceCellNode = $GroupHeaderQueueContext.SelectedPath
            return $script:TraceCellNode
        }
        else {
            return $null
        }
    }
    
    function Write-StatusProfileCacheTable {
        param ([System.Windows.Forms.DataGridView]$grid)
    
        $CacheChildRangeProcess = @(Group-IndexScriptChild -grid $grid)
        if ($CacheChildRangeProcess.Count -eq 0) { return }
    
        $CountNameRange = 0
        foreach ($TaskBufferTime in $CacheChildRangeProcess) {
            Watch-InputRangeSize $TaskBufferTime
            $CountNameRange++
            if ($CountNameRange -ge 20) { break }
        }
    }
    
    function Remove-ConfigActionCellInput {
        param ([System.Windows.Forms.DataGridView]$grid)
    
        $StreamGroupCache = @(Group-IndexScriptChild -grid $grid)
        if ($StreamGroupCache.Count -eq 0) { return }
    
        $BufferNodeConfig = 0
        foreach ($SourceLengthStatus in $StreamGroupCache) {
            Join-MethodValueListLength $SourceLengthStatus
            $BufferNodeConfig++
            if ($BufferNodeConfig -ge 20) { break }
        }
    }
    
    function Group-IndexScriptChild {
        param ([System.Windows.Forms.DataGridView]$grid)
    
        $QueryCountDate = $grid.SelectedRows
        if ($null -eq $QueryCountDate -or $QueryCountDate.Count -eq 0) { return ,@() }
    
        $OptionClientCache = @()
        foreach ($NameValueLockDriver in $QueryCountDate) {
            $StatusErrorLengthRow = $NameValueLockDriver.Cells["FilePath"].Value
            $OptionClientCache += $StatusErrorLengthRow
        }
        
        return @(Stop-FilterThreadColumn -Arr $OptionClientCache)
    }
    
    function Remove-OptionConfigLengthOffset {
        param(
            [string]$resultFilePath,
            [System.Collections.Specialized.OrderedDictionary]$values
        )
    
        $PatternCommandModeArray = $script:ThreadFileParam.gridResults
        $script:ResultEngineFlag.totalFound++
    
        $values["#"] = $script:ResultEngineFlag.totalFound
    
        Push-StatusCountHandleField -grid $PatternCommandModeArray -values $values
    
        $script:ResultEngineFlag.session.unsaved = $true
    
        if (-not $resultFilePath) { return }
        Open-TokenInputEntry -savePath $resultFilePath -values $values 
    }
    
}

$script:SettingFormatDate["831b5244-c2a9-464b-894c-bd8cf8a5ecdf"] = {
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["1187ffc7-14ee-4a31-ac4d-47b8a0467d20"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["5f50eb87-8c53-4cf5-a550-08f45019b4f9"]
    
    function Start-DateMethodTargetKey {
        param (
            [System.Windows.Forms.Form]$form,
            [System.Windows.Forms.TabControl]$tabControl
        )
    
        $TaskStackConfigStatus = New-Object System.Windows.Forms.TabPage
        $script:ThreadFileParam.tabPageResult = $TaskStackConfigStatus
        $TaskStackConfigStatus.Name = "tabPageResult"
        $TaskStackConfigStatus.Text = 'Results'
        $tabControl.TabPages.Add($TaskStackConfigStatus)
        [void]$TaskStackConfigStatus.Handle 
        
        Stop-FolderIndexParam -form $form -container $TaskStackConfigStatus | Out-Null    
        
    }
}

$script:SettingFormatDate["4a4aea57-afa7-4d45-8793-dfd883af5df1"] = {
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["d2df1254-0b52-4673-b437-829498abdfe7"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["f83d8375-344b-449f-a0da-e7ad6ae34af9"]
    
    function Switch-EngineRecordsetConfig {
        try {
            $ReportQueryArray = New-Object System.Windows.Forms.SaveFileDialog
            $ReportQueryArray.Filter = "XML files (*.xml)|*.xml"
            $ReportQueryArray.FileName = "search-session.xml"
            if ($ReportQueryArray.ShowDialog() -ne 'OK') { return }
    
            $FileQueueSession = $script:ThreadFileParam.gridResults
            $TimeMessageSourceBuffer = $script:ThreadFileParam.gridLocations
            $HeaderCellEntry = $script:ThreadFileParam.gridSearchPatterns
            $DriverStateMode = @{}
    
            $TraceOffsetOutputMethod = 0
            $CommandEngineVersionChild = Push-PathGroupFlag -Total 3 -Label "Saving..." -canStop $true
    
            $TaskOffsetEntryStream = [System.Diagnostics.Stopwatch]::StartNew()
    
            $ReportContextKeyLock = New-Object System.IO.StringWriter
            $RecordsetStatusEntry = $FileQueueSession.DataSource.DataSource
            if (-not $RecordsetStatusEntry.TableName) { $RecordsetStatusEntry.TableName = "GridResults" }
            $RecordsetStatusEntry.WriteXml($ReportContextKeyLock, [System.Data.XmlWriteMode]::WriteSchema)
            $TraceOffsetOutputMethod++
            $CommandEngineVersionChild.Update($TraceOffsetOutputMethod)
    
            $StatusTraceKeyMode = New-Object System.IO.StringWriter
            $ResultEngineContext = $TimeMessageSourceBuffer.DataSource.DataSource
            if (-not $ResultEngineContext.TableName) { $ResultEngineContext.TableName = "GridLocations" }
            $ResultEngineContext.WriteXml($StatusTraceKeyMode, [System.Data.XmlWriteMode]::WriteSchema)
            $TraceOffsetOutputMethod++
            $CommandEngineVersionChild.Update($TraceOffsetOutputMethod)
    
            $DriverFormatLevelValue = New-Object System.IO.StringWriter
            $FilePathParent = $HeaderCellEntry.DataSource.DataSource
            if (-not $FilePathParent.TableName) { $FilePathParent.TableName = "GridSearchPatterns" }
            $FilePathParent.WriteXml($DriverFormatLevelValue, [System.Data.XmlWriteMode]::WriteSchema)
            $TraceOffsetOutputMethod++
            $CommandEngineVersionChild.Update($TraceOffsetOutputMethod)
    
    
            $ItemIdHandle = $null
            $StatusFilterRow = $null
            $CacheInputRow = $null
            $FlagConfigClientContext = 0
            if ($script:ResultEngineFlag.session) {
                $ItemIdHandle = $script:ResultEngineFlag.session.locationValue
                $StatusFilterRow = $script:ResultEngineFlag.session.locationType
                $CacheInputRow = $script:ResultEngineFlag.session.filePath
                $FlagConfigClientContext = $script:ResultEngineFlag.totalFound
            }
    
            $DriverStateMode["GridResults"] = $ReportContextKeyLock.ToString()
            $DriverStateMode["GridLocations"] = $StatusTraceKeyMode.ToString()        
            $DriverStateMode["GridSearchPatterns"] = $DriverFormatLevelValue.ToString()
            $DriverStateMode["AllowedMasks"] = $script:ThreadFileParam.txtAllowedMasks.Text
            $DriverStateMode["ExcludedMasks"] = $script:ThreadFileParam.txtExcludedMasks.Text
            $DriverStateMode["MaxFileSize"] = $script:ThreadFileParam.cbMaxFileSize.Text
            $DriverStateMode["Encodings"] = Send-RowConfigProcessCount
            $DriverStateMode["AutoSaveResults"] = $script:ThreadFileParam.chbAutoSaveResults.Checked
            $DriverStateMode["ResultFilePath"] = $script:ThreadFileParam.txtAutoSaveResults.Text.Trim()
            $DriverStateMode["FileDateStart"] = $script:ThreadFileParam.dpFileDateStart.Text
            $DriverStateMode["FileDateEnd"] = $script:ThreadFileParam.dpFileDateEnd.Text
            $DriverStateMode["ResumeLocationValue"] = $ItemIdHandle
            $DriverStateMode["ResumeLocationType"] = $StatusFilterRow
            $DriverStateMode["ResumeFilePath"] = $CacheInputRow
            $DriverStateMode["VisitedPaths"] = $script:ResultEngineFlag.session.visitedPaths
            $DriverStateMode["TotalFound"] = $FlagConfigClientContext
    
            $DriverStateMode | Export-Clixml $ReportQueryArray.FileName
    
            $CommandEngineVersionChild.Close()
            $TaskOffsetEntryStream.Stop()
    
            $script:ResultEngineFlag.session.unsaved = $false
            $IndexValueConfigCommand = Read-CountOffsetTypeOutput -seconds $TaskOffsetEntryStream.Elapsed.TotalSeconds
    
            Exit-PathTimeSession "Session saved to file: $($ReportQueryArray.FileName) in $IndexValueConfigCommand"
        }
        catch {
            $CommandEngineVersionChild.Close()
            Write-Error "Failed to save session: $($_.Exception)"
            Read-IndexLevelLog "Failed to save session: $($_.Exception.Message)"
        }
    }
    
    function Compress-DateProfileGroup {
        if ($PSVersionTable.PSVersion.Major -lt 5) {         
            Read-IndexLevelLog "This function is not supported in PowerShell 2.0"
            return 
        }
    
        try {
            $OutputErrorRecordsetId = New-Object System.Windows.Forms.OpenFileDialog
            $OutputErrorRecordsetId.Filter = "XML files (*.xml)|*.xml"
            if ($OutputErrorRecordsetId.ShowDialog() -ne 'OK') { return }
    
    
            if (-not (Test-Path $OutputErrorRecordsetId.FileName)) {
                Read-IndexLevelLog "File not found: $($OutputErrorRecordsetId.FileName)"
                return $null
            }
    
            $FolderPathOptionRow = $script:ThreadFileParam.gridResults
            $BufferParamDriver = $script:ThreadFileParam.gridLocations
            $ParentValueCountLog = $script:ThreadFileParam.gridSearchPatterns
    
            $CacheStatusTokenTarget = 0
            $ChildParamSourceRecordset = [System.Diagnostics.Stopwatch]::StartNew()
            $KeyArrayFilterRecordset = Push-PathGroupFlag -Total 3 -Label "Loading..." -canStop $true 
    
            $IndexTypeColumnFile = Import-Clixml $OutputErrorRecordsetId.FileName
    
            $HeaderOutputItem = New-Object System.IO.StringReader($IndexTypeColumnFile["GridSearchPatterns"])
            $ProfileCommandFlag = New-Object System.Data.DataTable
            [void]$ProfileCommandFlag.ReadXml($HeaderOutputItem)
            $ParentValueCountLog.DataSource.DataSource = $ProfileCommandFlag
            $CacheStatusTokenTarget++
            $KeyArrayFilterRecordset.Update($CacheStatusTokenTarget)
    
            $HeaderOutputItem = New-Object System.IO.StringReader($IndexTypeColumnFile["GridLocations"])
            $ParentActionStack = New-Object System.Data.DataTable
            [void]$ParentActionStack.ReadXml($HeaderOutputItem)
            $BufferParamDriver.DataSource.DataSource = $ParentActionStack
            $CacheStatusTokenTarget++
            $KeyArrayFilterRecordset.Update($CacheStatusTokenTarget)
    
            $HeaderOutputItem = New-Object System.IO.StringReader($IndexTypeColumnFile["GridResults"])
            $ProfileLengthList = New-Object System.Data.DataTable
            [void]$ProfileLengthList.ReadXml($HeaderOutputItem)
            $FolderPathOptionRow.DataSource.DataSource = $ProfileLengthList
            $CacheStatusTokenTarget++
            $KeyArrayFilterRecordset.Update($CacheStatusTokenTarget)
    
            $script:ThreadFileParam.txtAllowedMasks.Text = $IndexTypeColumnFile["AllowedMasks"]
            $script:ThreadFileParam.txtExcludedMasks.Text = $IndexTypeColumnFile["ExcludedMasks"]
            $script:ThreadFileParam.cbMaxFileSize.Text = $IndexTypeColumnFile["MaxFileSize"]
            Step-OutputErrorMessage -encodings $IndexTypeColumnFile["Encodings"]
            $script:ThreadFileParam.dpFileDateStart.Text = $IndexTypeColumnFile["FileDateStart"]
            $script:ThreadFileParam.dpFileDateEnd.Text = $IndexTypeColumnFile["FileDateEnd"]
            $script:ThreadFileParam.chbAutoSaveResults.Checked = $IndexTypeColumnFile["AutoSaveResults"]
            $script:ThreadFileParam.txtAutoSaveResults.Text = $IndexTypeColumnFile["ResultFilePath"]
            $script:ResultEngineFlag.session.locationValue = $IndexTypeColumnFile["ResumeLocationValue"]
            $script:ResultEngineFlag.session.locationType = $IndexTypeColumnFile["ResumeLocationType"]
            $script:ResultEngineFlag.session.filePath = $IndexTypeColumnFile["ResumeFilePath"]
            $script:ResultEngineFlag.session.visitedPaths = $IndexTypeColumnFile["VisitedPaths"]
            $script:ResultEngineFlag.totalFound = [int]$IndexTypeColumnFile["TotalFound"]
    
            if ($script:ResultEngineFlag.session.locationValue -and $script:ResultEngineFlag.session.locationType -and $script:ResultEngineFlag.session.filePath) {
                $script:ThreadFileParam.txtStatusBar.Text = "Search stopped at $($script:ResultEngineFlag.session.filePath)"
            }
            else { $script:ThreadFileParam.txtStatusBar.Text = "Session resumed" }
    
            Close-ErrorPathLogReport -val $false | Out-Null
    
            $script:ResultEngineFlag.session.unsaved = $false
    
            $KeyArrayFilterRecordset.Close()
            $ScriptStackSize = Read-CountOffsetTypeOutput -seconds $ChildParamSourceRecordset.Elapsed.TotalSeconds
            Exit-PathTimeSession "Session loaded in $ScriptStackSize"
        }
        catch {
            $KeyArrayFilterRecordset.Close()
            Write-Error "Error loading session: $($_.Exception)"
            Read-IndexLevelLog "Error loading session: $($_.Exception.Message)"
        }
    }
    
}

$script:SettingFormatDate["20acd722-023f-47fa-a474-a7076d41de2e"] = {
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["195f7b49-a5d1-4eea-a36a-5d5c4ea777f7"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["bb5c5a76-51e3-44d0-9b22-ddd32af26b0d"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["f83d8375-344b-449f-a0da-e7ad6ae34af9"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["c07e4384-6f66-440c-b7ed-54b7a5edfcbf"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["24da8920-6eee-45c7-af34-76ae544f6cc2"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["cd18ce6c-4171-49a3-bff5-1c569ef5615c"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["1187ffc7-14ee-4a31-ac4d-47b8a0467d20"]
    
    $script:ObjectItemSize = $false
    function Close-NodeIndexStatus {
        param (
            [System.Windows.Forms.Form]$form,
            [System.Windows.Forms.Control]$container
        )
    
        $NodeResultOption = Join-FileHandlePath
    
        $DestinationOptionFlag = { 
            Redo-IndexNameDate -form $form -mode "edit" | Out-Null 
        }
    
        $QueryFolderFile = {
            if ($_.KeyCode -eq [System.Windows.Forms.Keys]::Insert) { Redo-IndexNameDate -form $form -mode "add" | Out-Null }
            elseif ($_.KeyCode -eq [System.Windows.Forms.Keys]::Enter) { 
                Redo-IndexNameDate -form $form -mode "edit" | Out-Null 
                $_.SuppressKeyPress = $true
            }
        }
    
    
        $ResultSessionClient = @(
            @{ 
                "type"    = "button"
                "name"    = "Add"
                "width"   = 60
                "height"  = $LABEL_HEIGHT + 2 
                "onClick" = { Redo-IndexNameDate -form $form -mode "add" | Out-Null }
            },
    
            @{ 
                "type"    = "button"
                "name"    = "Edit"
                "width"   = 60
                "height"  = $LABEL_HEIGHT + 2 
                "onClick" = { Redo-IndexNameDate -form $form -mode "edit" | Out-Null }
            },
    
            @{ 
                "type"    = "button"
                "name"    = "Remove"
                "width"   = 60
                "height"  = $LABEL_HEIGHT + 2 
                "onClick" = { 
                    Mount-LimitDataOutput | Out-Null 
                    $script:ResultEngineFlag.session.unsaved = $true
                }
            }
        )
    
        $InputPatternLevel = Hide-HandlePatternArray `
            -Container $container `
            -Columns $NodeResultOption `
            -Buttons $ResultSessionClient `
            -Height ($container.ClientSize.Height - 320) `
            -HeaderLabelHeight $LABEL_HEIGHT `
            -HeaderLabelWidth 100 `
            -PaddingTop $FORM_PADDING_TOP `
            -PaddingBottom $FORM_PADDING_BOTTOM `
            -PaddingLeft $FORM_PADDING_LEFT `
            -PaddingRight $FORM_PADDING_RIGHT `
            -HeaderLabelText "Search Patterns:" `
            -HeaderLabelTooltip "Regex patterns to search. Can be for file names or for content search" `
            -ReadOnly $true `
            -MultiSelect $true `
            -CheckboxColumn "Selected" `
            -DefaulExportFileName "patterns.csv" `
            -OnKeyDown $QueryFolderFile `
            -OnCellDoubleClick $DestinationOptionFlag
    
        $script:ThreadFileParam.gridSearchPatterns = $InputPatternLevel
    
    
        return $InputPatternLevel
    }
    
    function Join-FileHandlePath {
        $ThreadKeyChild = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
        $ThreadKeyChild.Name = "Type"
        $ThreadKeyChild.HeaderText = "Type"
        $ThreadKeyChild.FillWeight = 20
        $ThreadKeyChild.ReadOnly = $true
        $ThreadKeyChild.DefaultCellStyle.WrapMode = [System.Windows.Forms.DataGridViewTriState]::True
        
        $InputIndexEngine = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
        $InputIndexEngine.Name = "Pattern"
        $InputIndexEngine.HeaderText = "Pattern"
        $InputIndexEngine.FillWeight = 140
        $InputIndexEngine.ReadOnly = $true
        $InputIndexEngine.DefaultCellStyle.WrapMode = [System.Windows.Forms.DataGridViewTriState]::True
        $InputIndexEngine.DefaultCellStyle.Font = New-Object System.Drawing.Font("Courier New", 9)
    
        $NameVersionOutputStatus = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
        $NameVersionOutputStatus.Name = "Desc"
        $NameVersionOutputStatus.HeaderText = "Desc"
        $NameVersionOutputStatus.FillWeight = 40
        $NameVersionOutputStatus.ReadOnly = $true
        $NameVersionOutputStatus.DefaultCellStyle.WrapMode = [System.Windows.Forms.DataGridViewTriState]::True
    
        $TaskCountStackIndex = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
        $TaskCountStackIndex.Name = "IncludedMasks"
        $TaskCountStackIndex.HeaderText = "Included masks"
        $TaskCountStackIndex.FillWeight = 40
        $TaskCountStackIndex.Visible = $false
        $TaskCountStackIndex.ReadOnly = $true
        $TaskCountStackIndex.DefaultCellStyle.WrapMode = [System.Windows.Forms.DataGridViewTriState]::True
    
        $RecordStatusScriptEntry = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
        $RecordStatusScriptEntry.Name = "ExcludedMasks"
        $RecordStatusScriptEntry.HeaderText = "Excluded masks"
        $RecordStatusScriptEntry.FillWeight = 40
        $RecordStatusScriptEntry.Visible = $false
        $RecordStatusScriptEntry.ReadOnly = $true
        $RecordStatusScriptEntry.DefaultCellStyle.WrapMode = [System.Windows.Forms.DataGridViewTriState]::True
    
        $FormatCountStreamName = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
        $FormatCountStreamName.Name = "MaxContentLength"
        $FormatCountStreamName.HeaderText = "Max content Length"
        $FormatCountStreamName.FillWeight = 20
        $FormatCountStreamName.Visible = $false
        $FormatCountStreamName.ReadOnly = $true
        $FormatCountStreamName.DefaultCellStyle.WrapMode = [System.Windows.Forms.DataGridViewTriState]::True
    
        $OutputKeyOptionProcess = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
        $OutputKeyOptionProcess.Name = "MinFileSize"
        $OutputKeyOptionProcess.HeaderText = "Min file size"
        $OutputKeyOptionProcess.FillWeight = 20
        $OutputKeyOptionProcess.Visible = $false
        $OutputKeyOptionProcess.ReadOnly = $true
        $OutputKeyOptionProcess.DefaultCellStyle.WrapMode = [System.Windows.Forms.DataGridViewTriState]::True
        
        $ValueHandleStatusScript = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
        $ValueHandleStatusScript.Name = "MaxFileSize"
        $ValueHandleStatusScript.HeaderText = "Max file size"
        $ValueHandleStatusScript.FillWeight = 20
        $ValueHandleStatusScript.Visible = $false
        $ValueHandleStatusScript.ReadOnly = $true
        $ValueHandleStatusScript.DefaultCellStyle.WrapMode = [System.Windows.Forms.DataGridViewTriState]::True
    
        return $($ThreadKeyChild, $InputIndexEngine, $NameVersionOutputStatus, $TaskCountStackIndex, $RecordStatusScriptEntry, $FormatCountStreamName, $OutputKeyOptionProcess, $ValueHandleStatusScript)
    }
    
    function Redo-IndexNameDate {
        param (
            [System.Windows.Forms.Form]$form,   
            [string]$mode)
    
        $ListCellRowHandle = $script:ThreadFileParam.gridSearchPatterns
    
        $FlagPatternReportData = $ListCellRowHandle.CurrentRow
    
        $ClientMethodDriverHeader = New-Object System.Windows.Forms.Form
        $ClientMethodDriverHeader.Tag = @{
            mode       = $mode
            currentRow = $FlagPatternReportData
        }
        $ClientMethodDriverHeader.Text = if ($mode -eq "add") { "Add Pattern" } else { "Edit Pattern" }
        $ClientMethodDriverHeader.StartPosition = "CenterParent"
        $ClientMethodDriverHeader.Width = 550
        $ClientMethodDriverHeader.Height = 610
        $ClientMethodDriverHeader.MinimumSize = "250,420"
        $ClientMethodDriverHeader.KeyPreview = $true
        $ClientMethodDriverHeader.Add_KeyDown({ if ($_.KeyCode -eq [System.Windows.Forms.Keys]::Escape) { $this.Close() } })
    
        $OffsetLengthListCell = $ClientMethodDriverHeader.ClientSize.Width - $FORM_PADDING_LEFT - $FORM_PADDING_RIGHT
        
        $SessionTraceRecordsetContext = New-Object System.Windows.Forms.Label
        $SessionTraceRecordsetContext.Name = "lbSearchPatternType"
        $SessionTraceRecordsetContext.Text = "Pattern Type*:"
        $SessionTraceRecordsetContext.Top = $FORM_PADDING_TOP
        $SessionTraceRecordsetContext.Left = $FORM_PADDING_LEFT
        $SessionTraceRecordsetContext.Height = $LABEL_HEIGHT
        $SessionTraceRecordsetContext.Width = $OffsetLengthListCell
        $SessionTraceRecordsetContext.AutoEllipsis = $true
        $SessionTraceRecordsetContext.Anchor = "Top, Left, Right"
        $ClientMethodDriverHeader.Controls.Add($SessionTraceRecordsetContext)
    
        $DestinationSourceMessage = New-Object System.Windows.Forms.ComboBox
        $DestinationSourceMessage.Name = "cmbSearchPatternType"
        $DestinationSourceMessage.DropDownStyle = [System.Windows.Forms.ComboBoxStyle]::DropDownList
        $DestinationSourceMessage.Top = $SessionTraceRecordsetContext.Bottom
        $DestinationSourceMessage.Left = $FORM_PADDING_LEFT
        $DestinationSourceMessage.Height = $FIELD_HEIGHT
        $DestinationSourceMessage.Width = $OffsetLengthListCell
        $DestinationSourceMessage.Items.Add("Content")
        $DestinationSourceMessage.Items.Add("Filename")
        $DestinationSourceMessage.Text = "Content"
        $DestinationSourceMessage.Anchor = "Top, Left, Right"
        $ClientMethodDriverHeader.Controls.Add($DestinationSourceMessage)
        
        $DestinationSourceMessage.Add_SelectedIndexChanged({
                param($s, $e)
                $InputCountDestination = $s.SelectedItem
                Lock-ActionFlagNode -modalForm $ClientMethodDriverHeader -type $InputCountDestination
            })    
    
        $FolderSourceTrace = New-Object System.Windows.Forms.SplitContainer
        $FolderSourceTrace.Name = "patternsSplitContainer"
        $FolderSourceTrace.Dock = [System.Windows.Forms.DockStyle]::None
        $FolderSourceTrace.Orientation = 'Horizontal'
        $FolderSourceTrace.Top = $DestinationSourceMessage.Bottom + $FIELD_MARGIN_BOTTOM
        $FolderSourceTrace.Height = 260
        $FolderSourceTrace.Width = $ClientMethodDriverHeader.ClientSize.Width
        $FolderSourceTrace.Anchor = "Top, Bottom, Left, Right"
        $FolderSourceTrace.SplitterDistance = 150
        $ClientMethodDriverHeader.Controls.Add($FolderSourceTrace)
        
        $CountProcessCommand = New-Object System.Windows.Forms.Panel
        $CountProcessCommand.Name = "panel1"    
        $CountProcessCommand.Dock = 'Fill'
        $FolderSourceTrace.Panel1.Controls.Add($CountProcessCommand)
    
        $EngineSettingData = New-Object System.Windows.Forms.Panel    
        $EngineSettingData.Name = "panel2"
        $EngineSettingData.Dock = 'Fill'
        $FolderSourceTrace.Panel2.Controls.Add($EngineSettingData)
    
        [void]$FolderSourceTrace.Handle
        [void]$CountProcessCommand.Handle 
        [void]$EngineSettingData.Handle 
        
        $TargetLevelEntryLimit = New-Object System.Windows.Forms.Label
        $TargetLevelEntryLimit.Name = "lbSearchPattern"
        $TargetLevelEntryLimit.Text = "Search pattern (regexp)*:"
        $TargetLevelEntryLimit.Top = $FIELD_MARGIN_BOTTOM
        $TargetLevelEntryLimit.Left = $FORM_PADDING_LEFT
        $TargetLevelEntryLimit.Height = $LABEL_HEIGHT
        $TargetLevelEntryLimit.Width = $OffsetLengthListCell
        $TargetLevelEntryLimit.Anchor = "Top, Left, Right"
        $TargetLevelEntryLimit.AutoEllipsis = $true
        $CountProcessCommand.Controls.Add($TargetLevelEntryLimit)
        
        $StackCountLimitThread = New-Object System.Windows.Forms.TextBox
        $StackCountLimitThread.Name = "txtSearchPattern"
        $StackCountLimitThread.Top = $TargetLevelEntryLimit.Bottom
        $StackCountLimitThread.Left = $FORM_PADDING_LEFT
        $StackCountLimitThread.Height = $CountProcessCommand.Height - $StackCountLimitThread.Top
        $StackCountLimitThread.Width = $OffsetLengthListCell
        $StackCountLimitThread.Anchor = "Top, Left, Right, Bottom"
        $StackCountLimitThread.Multiline = $true          
        $StackCountLimitThread.WordWrap = $true
        $StackCountLimitThread.Font = New-Object System.Drawing.Font("Courier New", 9)
        $StackCountLimitThread.ScrollBars = "Vertical"
    
        $StackCountLimitThread.Add_KeyPress({
                if ($_.KeyChar -eq "`n" -or $_.KeyChar -eq "`r") { $_.Handled = $true   }
            })
    
        $OutputIndexFolderEntry = New-Object System.Windows.Forms.RichTextBox
        $GroupRecordsetVersionDriver = {
            Mount-ScriptPathOutputEvent -StateObj $OutputIndexFolderEntry -DelayMs 100 -Action {
                if ($StackCountLimitThread.Text -and (Test-ObjectFolderCache $StackCountLimitThread.Text)) {
                    $StackCountLimitThread.BackColor = [System.Drawing.Color]::White
                }
                else {
                    $StackCountLimitThread.BackColor = [System.Drawing.Color]::LightCoral
                }
                
                Group-LogFilterStream $OutputIndexFolderEntry $StackCountLimitThread.Text
            }
        }
    
        $StackCountLimitThread.Add_TextChanged($GroupRecordsetVersionDriver)
    
        $CountProcessCommand.Controls.Add($StackCountLimitThread)    
        
        $TargetDateState = New-Object System.Windows.Forms.Label
        $TargetDateState.Name = "lbRegexpTest"
        $TargetDateState.Text = "Pattern test field:"
        $TargetDateState.Top = $FIELD_MARGIN_BOTTOM
        $TargetDateState.Left = $FORM_PADDING_LEFT
        $TargetDateState.Height = $LABEL_HEIGHT
        $TargetDateState.Width = $OffsetLengthListCell
        $TargetDateState.Anchor = "Top, Left, Right"
        $TargetDateState.AutoEllipsis = $true
        $EngineSettingData.Controls.Add($TargetDateState)
    
        $OutputIndexFolderEntry.Name = "txtRegexpTest"
        $OutputIndexFolderEntry.Top = $TargetDateState.Bottom
        $OutputIndexFolderEntry.Left = $FORM_PADDING_LEFT
        $OutputIndexFolderEntry.Height = $EngineSettingData.Height - $OutputIndexFolderEntry.Top
        $OutputIndexFolderEntry.Width = $OffsetLengthListCell
        $OutputIndexFolderEntry.Anchor = "Top, Bottom, Left, Right"
        $EngineSettingData.Controls.Add($OutputIndexFolderEntry)
    
        $TableOutputEvent = {
            Mount-ScriptPathOutputEvent -StateObj $OutputIndexFolderEntry -DelayMs 100 -Action {
                Group-LogFilterStream $OutputIndexFolderEntry $StackCountLimitThread.Text
            }
        }
        $OutputIndexFolderEntry.Add_TextChanged($TableOutputEvent)    
            
        $OffsetFilterLimitTime = New-Object System.Windows.Forms.Label
        $OffsetFilterLimitTime.Name = "lbSearchDesc"
        $OffsetFilterLimitTime.Text = "Pattern description:"
        $OffsetFilterLimitTime.Top = $FolderSourceTrace.Bottom + $FIELD_MARGIN_BOTTOM
        $OffsetFilterLimitTime.Left = $FORM_PADDING_LEFT
        $OffsetFilterLimitTime.Height = $LABEL_HEIGHT
        $OffsetFilterLimitTime.Width = $OffsetLengthListCell
        $OffsetFilterLimitTime.Anchor = "Bottom, Left, Right"
        $OffsetFilterLimitTime.AutoEllipsis = $true
        $ClientMethodDriverHeader.Controls.Add($OffsetFilterLimitTime)
        
        $LimitCacheColumn = New-Object System.Windows.Forms.TextBox
        $LimitCacheColumn.Name = "txtSearchDesc"
        $LimitCacheColumn.Top = $OffsetFilterLimitTime.Bottom
        $LimitCacheColumn.Left = $FORM_PADDING_LEFT
        $LimitCacheColumn.Height = $FIELD_HEIGHT * 4
        $LimitCacheColumn.Width = $OffsetLengthListCell
        $LimitCacheColumn.Anchor = "Bottom, Left, Right"
        $ClientMethodDriverHeader.Controls.Add($LimitCacheColumn)    
        
        $QueryHandleReportRow = New-Object System.Windows.Forms.GroupBox
        $QueryHandleReportRow.Name = "gbPatternLimits"
        $QueryHandleReportRow.Text = "Additional search rules"
        $QueryHandleReportRow.Top = $LimitCacheColumn.Bottom + $FIELD_MARGIN_BOTTOM
        $QueryHandleReportRow.Left = $FORM_PADDING_LEFT
        $QueryHandleReportRow.Width = $OffsetLengthListCell
        $QueryHandleReportRow.Height = 123
        $QueryHandleReportRow.Anchor = "Bottom, Left, Right"
        $LockActionRecord = $QueryHandleReportRow.Width - $FORM_PADDING_LEFT - $FORM_PADDING_RIGHT
        $ClientMethodDriverHeader.Controls.Add($QueryHandleReportRow)    
        
        $FilterPatternQueryKey = New-Object System.Windows.Forms.Label
        $FilterPatternQueryKey.Name = "lbPatternIncludedFileMasks"
        $FilterPatternQueryKey.Top = $FORM_PADDING_TOP
        $FilterPatternQueryKey.Text = "Included file masks:"
        $FilterPatternQueryKey.Left = $FORM_PADDING_LEFT
        $FilterPatternQueryKey.Height = $LABEL_HEIGHT
        $FilterPatternQueryKey.Width = $LockActionRecord
        $FilterPatternQueryKey.AutoEllipsis = $true
        $FilterPatternQueryKey.Anchor = "Bottom, Left, Right"
        $QueryHandleReportRow.Controls.Add($FilterPatternQueryKey)
        $TaskStackStream = New-Object System.Windows.Forms.ToolTip
        $TaskStackStream.SetToolTip($FilterPatternQueryKey, "Search pattern will be applied to files with these masks. Empty or '*.*' means all files. For no extension use '*.'")
        $TaskStackStream.IsBalloon = $true
    
        $LockHandleFolderLog = New-Object System.Windows.Forms.TextBox
        $LockHandleFolderLog.Name = "txtPatternIncludedFileMasks"
        $LockHandleFolderLog.Left = $FORM_PADDING_LEFT
        $LockHandleFolderLog.Top = $FilterPatternQueryKey.Bottom
        $LockHandleFolderLog.Height = $FIELD_HEIGHT
        $LockHandleFolderLog.Width = $LockActionRecord
        $LockHandleFolderLog.Font = New-Object System.Drawing.Font("Courier New", 9)
        $LockHandleFolderLog.Anchor = "Bottom, Left, Right"
        $QueryHandleReportRow.Controls.Add($LockHandleFolderLog)    
        
        $KeyNodeItem = New-Object System.Windows.Forms.Label
        $KeyNodeItem.Name = "lbPatternExcludedFileMasks"
        $KeyNodeItem.Text = "Excluded files masks:"
        $KeyNodeItem.Top = $LockHandleFolderLog.Bottom + $FIELD_MARGIN_BOTTOM
        $KeyNodeItem.Left = $FORM_PADDING_LEFT
        $KeyNodeItem.Height = $LABEL_HEIGHT
        $KeyNodeItem.Width = $LockActionRecord - $FIELD_MARGIN_RIGHT - 100
        $KeyNodeItem.Anchor = "Bottom, Left, Right"
        $KeyNodeItem.AutoEllipsis = $true
        $QueryHandleReportRow.Controls.Add($KeyNodeItem)
        $CountEventTypeContext = New-Object System.Windows.Forms.ToolTip
        $CountEventTypeContext.SetToolTip($KeyNodeItem, "Search pattern will not be applied to files with these masks. Empty means no excluded files.")
        $CountEventTypeContext.IsBalloon = $true
    
        $ValueResultLengthOffset = New-Object System.Windows.Forms.TextBox
        $ValueResultLengthOffset.Name = "txtPatternExcludedFileMasks"
        $ValueResultLengthOffset.Top = $KeyNodeItem.Bottom
        $ValueResultLengthOffset.Left = $FORM_PADDING_LEFT
        $ValueResultLengthOffset.Height = $FIELD_HEIGHT
        $ValueResultLengthOffset.Width = $LockActionRecord - $FIELD_MARGIN_RIGHT - 100
        $ValueResultLengthOffset.Font = New-Object System.Drawing.Font("Courier New", 9)
        $ValueResultLengthOffset.Anchor = "Bottom, Left, Right"
        $QueryHandleReportRow.Controls.Add($ValueResultLengthOffset)    
        
        $EntryCountTable = New-Object System.Windows.Forms.Label
        $EntryCountTable.Name = "lbPatternMaxContentLength"
        $EntryCountTable.Text = "Max content length:"
        $EntryCountTable.Top = $KeyNodeItem.Top
        $EntryCountTable.Left = $KeyNodeItem.Right + $FIELD_MARGIN_RIGHT
        $EntryCountTable.Height = $LABEL_HEIGHT
        $EntryCountTable.Width = 100
        $EntryCountTable.Anchor = "Bottom, Right"
        $EntryCountTable.AutoEllipsis = $true
        $QueryHandleReportRow.Controls.Add($EntryCountTable)
        $LengthValueParent = New-Object System.Windows.Forms.ToolTip
        $LengthValueParent.SetToolTip($EntryCountTable, "Max content length in chars (not file size). Empty means no limit.")
        $LengthValueParent.IsBalloon = $true
    
        $LogStatusCellField = New-Object System.Windows.Forms.TextBox
        $LogStatusCellField.Name = "txtPatternMaxContentLength"
        $LogStatusCellField.Top = $EntryCountTable.Bottom
        $LogStatusCellField.Left = $EntryCountTable.Left
        $LogStatusCellField.Height = $FIELD_HEIGHT
        $LogStatusCellField.Width = 100
        $LogStatusCellField.Anchor = "Bottom, Right"
        $QueryHandleReportRow.Controls.Add($LogStatusCellField)    
        
        $BufferProfilePathLock = New-Object System.Windows.Forms.Label
        $BufferProfilePathLock.Name = "lbPatternMinFileSize"
        $BufferProfilePathLock.Top = $FORM_PADDING_TOP
        $BufferProfilePathLock.Text = "Min file size:"
        $BufferProfilePathLock.Left = $FORM_PADDING_LEFT
        $BufferProfilePathLock.Height = $LABEL_HEIGHT
        $BufferProfilePathLock.Width = $LockActionRecord
        $BufferProfilePathLock.AutoEllipsis = $true
        $BufferProfilePathLock.Anchor = "Bottom, Left, Right"
        $QueryHandleReportRow.Controls.Add($BufferProfilePathLock)
        $TypeEntryCacheState = New-Object System.Windows.Forms.ToolTip
        $TypeEntryCacheState.SetToolTip($BufferProfilePathLock, "Min file size in bytes. Empty means no limit. Can use Kb, Mb, Gb or just bytes.")
        $TypeEntryCacheState.IsBalloon = $true
    
        $InputProcessGroupSource = New-Object System.Windows.Forms.TextBox
        $InputProcessGroupSource.Name = "txtPatternMinFileSize"
        $InputProcessGroupSource.Left = $FORM_PADDING_LEFT
        $InputProcessGroupSource.Top = $BufferProfilePathLock.Bottom
        $InputProcessGroupSource.Height = $FIELD_HEIGHT
        $InputProcessGroupSource.Width = $LockActionRecord
        $InputProcessGroupSource.Anchor = "Bottom, Left, Right"
        $QueryHandleReportRow.Controls.Add($InputProcessGroupSource)    
        
        $FilterFieldTableLevel = New-Object System.Windows.Forms.Label
        $FilterFieldTableLevel.Name = "lbPatternMaxFileSize"
        $FilterFieldTableLevel.Top = $InputProcessGroupSource.Bottom + $FIELD_MARGIN_BOTTOM
        $FilterFieldTableLevel.Text = "Max file size:"
        $FilterFieldTableLevel.Left = $FORM_PADDING_LEFT
        $FilterFieldTableLevel.Height = $LABEL_HEIGHT
        $FilterFieldTableLevel.Width = $LockActionRecord
        $FilterFieldTableLevel.AutoEllipsis = $true
        $FilterFieldTableLevel.Anchor = "Bottom, Left, Right"
        $QueryHandleReportRow.Controls.Add($FilterFieldTableLevel)
        $ResultConfigSourceEngine = New-Object System.Windows.Forms.ToolTip
        $ResultConfigSourceEngine.SetToolTip($FilterFieldTableLevel, "Max file size in bytes. Empty means no limit. Can use Kb, Mb, Gb or just bytes.")
        $ResultConfigSourceEngine.IsBalloon = $true
    
        $QueryCountOptionChild = New-Object System.Windows.Forms.TextBox
        $QueryCountOptionChild.Name = "txtPatternMaxFileSize"
        $QueryCountOptionChild.Left = $FORM_PADDING_LEFT
        $QueryCountOptionChild.Top = $FilterFieldTableLevel.Bottom
        $QueryCountOptionChild.Height = $FIELD_HEIGHT
        $QueryCountOptionChild.Width = $LockActionRecord
        $QueryCountOptionChild.Anchor = "Bottom, Left, Right"
        $QueryHandleReportRow.Controls.Add($QueryCountOptionChild)    
        
        $TraceThreadDriver = New-Object System.Windows.Forms.Button
        $TraceThreadDriver.Name = "btnOK"
        $TraceThreadDriver.Text = "OK"
        $TraceThreadDriver.Top = $ClientMethodDriverHeader.ClientSize.Height - 30 - $FORM_PADDING_BOTTOM
        $TraceThreadDriver.Left = $OffsetLengthListCell - 80 - 80 - 10
        $TraceThreadDriver.Size = '80,30'
        $TraceThreadDriver.Anchor = "Right, Bottom"
        $TraceThreadDriver.Add_Click({ 
                param( $s, $e)
                
                $LevelBufferEntryState = $s.FindForm()
                $IdOffsetArrayLevel = $LevelBufferEntryState.Tag.mode
                $BufferTaskTypeValue = $LevelBufferEntryState.Tag.currentRow
    
                $CellCacheOffsetHandle = Add-ConfigParamSizeStack -modalForm $LevelBufferEntryState
                if (-not $CellCacheOffsetHandle) { return }
    
                $RecordsetFormatLockTable = Split-ChildStackTable -modalForm $LevelBufferEntryState
                if ($null -eq $RecordsetFormatLockTable) { return }
    
                if ($IdOffsetArrayLevel -eq "add") { $BufferTaskTypeValue = $null }
                
                Step-RowTableCommand -currentRow $BufferTaskTypeValue -data $RecordsetFormatLockTable | Out-Null
                $script:ResultEngineFlag.session.unsaved = $true
    
                $ClientMethodDriverHeader.Close()
            })
        $ClientMethodDriverHeader.Controls.Add($TraceThreadDriver)    
        
        $StatusPathTask = New-Object System.Windows.Forms.Button
        $StatusPathTask.Name = "btnCancel"
        $StatusPathTask.Text = "Cancel"
        $StatusPathTask.Top = $ClientMethodDriverHeader.ClientSize.Height - 30 - $FORM_PADDING_BOTTOM
        $StatusPathTask.Left = $TraceThreadDriver.Right + 20
        $StatusPathTask.Size = '80,30'
        $StatusPathTask.Anchor = "Right, Bottom"
        $StatusPathTask.Add_Click({ $ClientMethodDriverHeader.Close() })
        $ClientMethodDriverHeader.Controls.Add($StatusPathTask)    
    
        if ($mode -eq "add") {
            Lock-ActionFlagNode -modalForm $ClientMethodDriverHeader -type "Content" | Out-Null
        }
        else {
            if (-not $FlagPatternReportData) { return }
            Convert-NodeCellSource -row $FlagPatternReportData -modalForm $ClientMethodDriverHeader | Out-Null
        }
    
        $ClientMethodDriverHeader.ShowDialog($form) 
    }
    
    $script:ScriptOptionStatus = ""
    $script:RecordsetStackFileOutput = ""
    
    function Group-LogFilterStream {
        param($richTextBox, $pattern)
    
        if ($script:RecordsetStackFileOutput -eq $pattern -and $script:ScriptOptionStatus -eq $richTextBox.Text) { return }
        $script:RecordsetStackFileOutput = $pattern
        $script:ScriptOptionStatus = $richTextBox.Text
        
        $ArrayModeId = $richTextBox.SelectionStart
        $SizeDateData = $richTextBox.SelectionLength
    
        $richTextBox.SuspendLayout()
        $richTextBox.HideSelection = $true
        
        $richTextBox.SelectAll()
        $richTextBox.SelectionBackColor = [System.Drawing.Color]::White
    
        $ScriptValueCellDate = Search-DestinationSourceOffsetValue -text $richTextBox.Text -pattern $pattern
        if ($ScriptValueCellDate) { 
            foreach ($StateRecordsetHandleChild in $ScriptValueCellDate) {
                $richTextBox.Select($StateRecordsetHandleChild.Index, $StateRecordsetHandleChild.Length)
                $richTextBox.SelectionBackColor = [System.Drawing.Color]::Yellow
            }
        }
        
        $richTextBox.Select($ArrayModeId, $SizeDateData)
        $richTextBox.HideSelection = $false
        $richTextBox.ResumeLayout()
    }
    
    function Lock-ActionFlagNode {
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
    
    function Add-ConfigParamSizeStack {
        param (
            [System.Windows.Forms.Form]$modalForm
        )
    
        $EventQueryFilterCommand = $modalForm.Controls["cmbSearchPatternType"].SelectedItem
    
        if ($EventQueryFilterCommand -ieq "Content" -Or $EventQueryFilterCommand -ieq "Filename") {
            $NameTargetRangeFolder = $modalForm.Controls["patternsSplitContainer"].Panel1.Controls[0].Controls["txtSearchPattern"].Text.Trim()
            if ([string]::IsNullOrEmpty($NameTargetRangeFolder)) {
                Read-IndexLevelLog "Regexp pattern is required"
                return $false
            }
    
            if (-not (Test-ObjectFolderCache $NameTargetRangeFolder)) { 
                Read-IndexLevelLog "Invalid regexp pattern: $NameTargetRangeFolder"
                return $false   
            }
        }
        if ($EventQueryFilterCommand -ieq "Content") {
            $SettingProfileProcessRange = $modalForm.Controls["gbPatternLimits"].Controls["txtPatternMaxContentLength"].Text.Trim()
    
            if ($SettingProfileProcessRange) {
                $ThreadVersionData = Switch-StreamMethodHandle -str $SettingProfileProcessRange
                if ($null -eq $ThreadVersionData -or $ThreadVersionData -lt 0) {
                    Read-IndexLevelLog "Invalid max content length: $SettingProfileProcessRange" 
                    return $false
                }
            }
    
            return $true
        }
    
    
        if ($EventQueryFilterCommand -ieq "Filename") {
            $TypeMethodStatus = $modalForm.Controls["gbPatternLimits"].Controls["txtPatternMinFileSize"].Text.Trim()
            $RangeFilterDestinationRecord = $modalForm.Controls["gbPatternLimits"].Controls["txtPatternMaxFileSize"].Text.Trim()
    
            if (-not [string]::IsNullOrEmpty($TypeMethodStatus)) {
                $IndexListOptionType = Convert-DataPathEngine -size $TypeMethodStatus
                if ($null -eq $IndexListOptionType -or $IndexListOptionType -lt 0) {
                    Read-IndexLevelLog "Invalid Min file size: $TypeMethodStatus" 
                    return $false
                }
            }
    
            if (-not [string]::IsNullOrEmpty($RangeFilterDestinationRecord)) {
                $LogMethodCache = Convert-DataPathEngine -size $RangeFilterDestinationRecord
                if ($null -eq $LogMethodCache -or $LogMethodCache -lt 0) {
                    Read-IndexLevelLog "Invalid Max file size: $RangeFilterDestinationRecord" 
                    return $false
                }
            }
    
            return $true
        }
    
        Read-IndexLevelLog "Invalid search pattern type: $EventQueryFilterCommand"
    
        return $false
    }
    
    function Split-ChildStackTable {
        param(
            [System.Windows.Forms.Form]$modalForm
        )
    
        $QueueSourceTraceTable = $modalForm.Controls["cmbSearchPatternType"].SelectedItem
    
        $CountDestinationOffset = @{
            Type = $QueueSourceTraceTable
        }
    
        $FormatProcessLength = $modalForm.Tag.mode
        $RecordCountActionScript = $modalForm.Tag.currentRow
        
        if ($FormatProcessLength -eq "add") { $CountDestinationOffset.Selected = $true }
        else { $CountDestinationOffset.Selected = [bool]$RecordCountActionScript.DataBoundItem["Selected"] }
    
        if ($QueueSourceTraceTable -ieq "Content") {
            $CountDestinationOffset.Pattern = $modalForm.Controls["patternsSplitContainer"].Panel1.Controls[0].Controls["txtSearchPattern"].Text.Trim()
            $CountDestinationOffset.Desc = $modalForm.Controls["txtSearchDesc"].Text.Trim()
            $CountDestinationOffset.IncludedMasks = $modalForm.Controls["gbPatternLimits"].Controls["txtPatternIncludedFileMasks"].Text.Trim()
            $CountDestinationOffset.ExcludedMasks = $modalForm.Controls["gbPatternLimits"].Controls["txtPatternExcludedFileMasks"].Text.Trim()
            $CountDestinationOffset.MaxContentLength = $modalForm.Controls["gbPatternLimits"].Controls["txtPatternMaxContentLength"].Text.Trim()
        }
        elseif ($QueueSourceTraceTable -ieq "Filename") {
            $CountDestinationOffset.Pattern = $modalForm.Controls["patternsSplitContainer"].Panel1.Controls[0].Controls["txtSearchPattern"].Text.Trim()
            $CountDestinationOffset.Desc = $modalForm.Controls["txtSearchDesc"].Text.Trim()
            $CountDestinationOffset.MinFileSize = $modalForm.Controls["gbPatternLimits"].Controls["txtPatternMinFileSize"].Text.Trim()
            $CountDestinationOffset.MaxFileSize = $modalForm.Controls["gbPatternLimits"].Controls["txtPatternMaxFileSize"].Text.Trim()
        }
        else {
            return $null
        }
    
        return $CountDestinationOffset
    }
    
    function Step-RowTableCommand {
        param (
            [System.Windows.Forms.DataGridViewRow]$currentRow,
            [hashtable]$data
        )
    
        $OutputVersionSourceProcess = $script:ThreadFileParam.gridSearchPatterns
    
        if (-not $data.ContainsKey("Type") -or -not $data.ContainsKey("Pattern")) { return }
    
        if (-not $currentRow) { Push-StatusCountHandleField -grid $OutputVersionSourceProcess -values $data -selectAddedRow $true }
        else { Get-FilterKeyValue -grid $OutputVersionSourceProcess -row $currentRow -values $data }
    }
    
    function Convert-NodeCellSource {
        param (
            [System.Windows.Forms.DataGridViewRow]$row,
            [System.Windows.Forms.Form]$modalForm
        )
    
        if ($null -eq $row) { return $null }
    
        $ParentTimeArrayFolder = $row.Cells["Type"].Value
        $StreamConfigFilterMode = $row.Cells["Pattern"].Value
        $DateValueScript = $row.Cells["Desc"].Value
        $ReportKeyConfig = $row.Cells["IncludedMasks"].Value
        $DateSizeArrayOption = $row.Cells["ExcludedMasks"].Value
        $OutputObjectGroupProcess = $row.Cells["MaxContentLength"].Value
        $ItemGroupCountCell = $row.Cells["MinFileSize"].Value
        $LockRowMethod = $row.Cells["MaxFileSize"].Value
    
        Lock-ActionFlagNode -modalForm $modalForm -type $ParentTimeArrayFolder
    
        if ($ParentTimeArrayFolder -ieq "Content") {
            $modalForm.Controls["patternsSplitContainer"].Panel1.Controls[0].Controls["txtSearchPattern"].Text = $StreamConfigFilterMode
            $modalForm.Controls["txtSearchDesc"].Text = $DateValueScript
            $modalForm.Controls["gbPatternLimits"].Controls["txtPatternIncludedFileMasks"].Text = $ReportKeyConfig
            $modalForm.Controls["gbPatternLimits"].Controls["txtPatternExcludedFileMasks"].Text = $DateSizeArrayOption
            $modalForm.Controls["gbPatternLimits"].Controls["txtPatternMaxContentLength"].Text = $OutputObjectGroupProcess
        }
        elseif ($ParentTimeArrayFolder -ieq "Filename") {
            $modalForm.Controls["patternsSplitContainer"].Panel1.Controls[0].Controls["txtSearchPattern"].Text = $StreamConfigFilterMode
            $modalForm.Controls["txtSearchDesc"].Text = $DateValueScript
            $modalForm.Controls["gbPatternLimits"].Controls["txtPatternMinFileSize"].Text = $ItemGroupCountCell
            $modalForm.Controls["gbPatternLimits"].Controls["txtPatternMaxFileSize"].Text = $LockRowMethod
        }
    
        return $true
    }
    
    function Mount-LimitDataOutput {
        $FolderNodeValueFilter = $script:ThreadFileParam.gridSearchPatterns
        Sync-CellProfileScript -grid $FolderNodeValueFilter
    }
    
    
    function Undo-ParentGroupStatus {
        $RowMethodHandle = $script:ThreadFileParam.gridSearchPatterns
        Stop-PatternTaskParentTarget -Grid $RowMethodHandle 
    }
    
    function Pop-OptionStatusModeStatus {
        param (
            [hashtable[]]$searchPatterns
        )
    
        if (-not $searchPatterns) { 
            Undo-ParentGroupStatus
            return 
        }
    
        foreach ($FileTokenObjectResult in $searchPatterns) {
            Step-RowTableCommand -currentRow $null -data $FileTokenObjectResult
        }
    
    
        Join-SizeVersionNameChild -grid $script:ThreadFileParam.gridSearchPatterns -rowIndex 0
    }
    
}

$script:SettingFormatDate["7d8f1788-71ca-45e0-b545-41435187649d"] = {
    
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["cd18ce6c-4171-49a3-bff5-1c569ef5615c"]
    
    function Unlock-TypeFolderBuffer {
        $IdSettingStackValue = New-Object System.Windows.Forms.Panel
        $IdSettingStackValue.Width = 150
        $IdSettingStackValue.BorderStyle = [System.Windows.Forms.BorderStyle]::None
    
        $CommandHeaderRecord = New-Object System.Windows.Forms.MaskedTextBox
        $CountDataFilter = New-Object System.Windows.Forms.Button
        $OutputSizeFlag = New-Object System.Windows.Forms.Button
        $OffsetSettingSourceRecord = New-Object System.Windows.Forms.MonthCalendar
        $ChildModeFolderToken = New-Object System.Windows.Forms.ToolStripControlHost($OffsetSettingSourceRecord)
        $EventDateAction = New-Object System.Windows.Forms.ToolStripDropDown
        [void]$EventDateAction.Items.Add($ChildModeFolderToken)
        
        $IdSettingStackValue | Add-Member -MemberType NoteProperty -Name __props -Value @{ 
            dateBox     = $CommandHeaderRecord
            btnCalendar = $CountDataFilter
            btnClear    = $OutputSizeFlag
            calendar    = $OffsetSettingSourceRecord
            dropDown    = $EventDateAction
            value       = $null            
        }
    
        $IdSettingStackValue | Add-Member -MemberType ScriptProperty -Name Value `
            -Value { return $this.__props.value } `
            -SecondValue {
            param($val)
            $StatusCountParamCell = $this.__props.dateBox
            $this.__props.value = Update-ParamLengthKey $val
            if ($null -eq $this.__props.value) { $StatusCountParamCell.text = '' }
            else { $StatusCountParamCell.Text = $this.__props.value.ToString("dd.MM.yyyy") }
        }
    
        $IdSettingStackValue | Add-Member -MemberType ScriptProperty -Name Text -Force `
            -Value { 
            if (-not $this.__props.value) { return '' }
            return $this.__props.value.ToString("dd.MM.yyyy") 
        } `
            -SecondValue {
            param($val)
            $this.Value = $val
        }
    
        $IdSettingStackValue | Add-Member -MemberType ScriptMethod -Name ShowCalendar -Value {
            param([boolean]$show = $true)
    
            if (-not $show) {
                $this.__props.dropDown.Close()
                return
            } 
            
            $ParentSourceMethodOutput = $this.__props.btnCalendar
            $ProfileKeyIndexMode = $this.__props.dropDown
            $RecordsetFolderProfileTable = $this.__props.dateBox
            $FormatTargetHandle = $this.__props.calendar
    
            $MessageDestinationKeyFile = $RecordsetFolderProfileTable.Text.Trim()
            $StreamCacheFilter = Update-ParamLengthKey $MessageDestinationKeyFile
    
            if ($null -eq $StreamCacheFilter) { $StreamCacheFilter = [datetime]::Today } 
    
            $FormatTargetHandle.SelectionStart = $StreamCacheFilter
            $FormatTargetHandle.SelectionEnd = $StreamCacheFilter
    
            $SettingRecordsetScript = $ParentSourceMethodOutput.PointToScreen((New-Object System.Drawing.Point 0, $ParentSourceMethodOutput.Height))
            $ProfileKeyIndexMode.Show($SettingRecordsetScript)
        } 
    
        $IdSettingStackValue | Add-Member -MemberType ScriptProperty -Name BorderStyle -Force `
            -Value { return $this.__props.dateBox.BorderStyle } `
            -SecondValue {
            param($val)
            $this.__props.dateBox.BorderStyle = $val
        }
    
        $IdSettingStackValue | Add-Member -MemberType ScriptProperty -Name BackColor -Force `
            -Value { return $this.__props.dateBox.BackColor } `
            -SecondValue {
            param($val)
            $this.__props.dateBox.BackColor = $val
        }
    
        $IdSettingStackValue | Add-Member -MemberType ScriptProperty -Name ForeColor -Force `
            -Value { return $this.__props.dateBox.ForeColor } `
            -SecondValue {
            param($val)
            $this.__props.dateBox.ForeColor = $val
        }
        
        
        $CommandHeaderRecord.Mask = "00.00.0000"
        $CommandHeaderRecord.TextMaskFormat = [System.Windows.Forms.MaskFormat]::IncludeLiterals
        $CommandHeaderRecord.PromptChar = '_'
        $CommandHeaderRecord.Width = $IdSettingStackValue.Width - 23 * 2 - 4
        $CommandHeaderRecord.Left = 0
        $CommandHeaderRecord.Top = 0
        $CommandHeaderRecord.Anchor = "Top, Left, Right"
        $CommandHeaderRecord.Tag = @{ panel = $IdSettingStackValue }
        $CommandHeaderRecord.Add_Validating({
                param($s, [System.ComponentModel.CancelEventArgs]$e)
    
                $LockNameCountTime = $s.Tag.panel
                $TypeKeyStackToken = $s.Text.Trim()
    
                $s.TextMaskFormat = [System.Windows.Forms.MaskFormat]::ExcludePromptAndLiterals
                $OffsetStackFormatPattern = $s.Text.Trim().Length -gt 0
                $s.TextMaskFormat = [System.Windows.Forms.MaskFormat]::IncludeLiterals
                if (-not $OffsetStackFormatPattern) {
                    $s.Text = $null
                    $LockNameCountTime.__props.value = $null
                    return
                }   
    
                $DateParentKeyTask = Update-ParamLengthKey $TypeKeyStackToken
                if (-not $DateParentKeyTask) { $DateParentKeyTask = $LockNameCountTime.__props.value }
                $LockNameCountTime.__props.value = $DateParentKeyTask
    
                if ($null -eq $DateParentKeyTask) { $s.Text = $null }
                else { $s.Text = $DateParentKeyTask.ToString('dd.MM.yyyy') }
            })    
        
        $CountDataFilter.Text = "..."
        $CountDataFilter.Width = 23
        $CountDataFilter.Height = $CommandHeaderRecord.Height
        $CountDataFilter.Left = $CommandHeaderRecord.Right + 2
        $CountDataFilter.Top = $CommandHeaderRecord.Top
        $CountDataFilter.Anchor = "Top, Right"
        $CountDataFilter.Tag = @{ panel = $IdSettingStackValue } 
        $CountDataFilter.Add_Click({
                param($s, $e)
                $ResultScriptErrorTarget = $s.Tag.panel
                $ResultScriptErrorTarget.ShowCalendar()
            })    
        
        $OutputSizeFlag.Text = "x"
        $OutputSizeFlag.Width = 23
        $OutputSizeFlag.Height = $CommandHeaderRecord.Height
        $OutputSizeFlag.Left = $CountDataFilter.Right + 2
        $OutputSizeFlag.Top = $CommandHeaderRecord.Top
        $OutputSizeFlag.Anchor = "Top, Right"
        $OutputSizeFlag.Tag = @{ panel = $IdSettingStackValue }
        $OutputSizeFlag.Add_Click({
                param($s, $e)
                $GroupBufferToken = $s.Tag.panel
                $LogContextFlagItem = $GroupBufferToken.__props.dateBox
                $GroupBufferToken.__props.value = $null
                $LogContextFlagItem.Text = $null
            })    
        
        $OffsetSettingSourceRecord.MaxSelectionCount = 1
        $OffsetSettingSourceRecord.Tag = @{ panel = $IdSettingStackValue }
        $OffsetSettingSourceRecord.Add_DateSelected({
                param($s, $e)
                $EntryProcessCommandTable = $s.Tag.panel
                $OptionColumnOutput = $EntryProcessCommandTable.__props.dropDown
                $HeaderSettingTask = $EntryProcessCommandTable.__props.dateBox
                $KeyOptionFormat = $e.Start
                $EntryProcessCommandTable.__props.value = $KeyOptionFormat
                $HeaderSettingTask.Text = $KeyOptionFormat.ToString('dd.MM.yyyy')
    
                try {
                    $OptionColumnOutput.Close()
                }
                catch {}
            })
        
    
        $IdSettingStackValue.Height = $CommandHeaderRecord.Height
        $IdSettingStackValue.Controls.Add($CommandHeaderRecord)
        $IdSettingStackValue.Controls.Add($CountDataFilter)
        $IdSettingStackValue.Controls.Add($OutputSizeFlag)
    
        return $IdSettingStackValue
    }
}

$script:SettingFormatDate["d34b866c-fffc-4c55-973b-61417b94b5f8"] = {
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["195f7b49-a5d1-4eea-a36a-5d5c4ea777f7"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["c07e4384-6f66-440c-b7ed-54b7a5edfcbf"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["bb5c5a76-51e3-44d0-9b22-ddd32af26b0d"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["f83d8375-344b-449f-a0da-e7ad6ae34af9"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["24da8920-6eee-45c7-af34-76ae544f6cc2"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["cd18ce6c-4171-49a3-bff5-1c569ef5615c"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["1187ffc7-14ee-4a31-ac4d-47b8a0467d20"]
    
    function Exit-ReportMethodDestinationPath {
        param (
            [System.Windows.Forms.Form]$form,
            [System.Windows.Forms.Control]$container
        )
    
        $FilterLimitClientThread = Find-FilterMessageRecordQueue
    
        $RecordSettingDateKey = { 
            Undo-QueryStatusCount -form $form -mode "edit" | Out-Null 
        }
    
        $FilterTypeQueueOption = {
            if ($_.KeyCode -eq [System.Windows.Forms.Keys]::Insert) { Undo-QueryStatusCount -form $form -mode "add" | Out-Null }
            elseif ($_.KeyCode -eq [System.Windows.Forms.Keys]::Enter) { 
                Undo-QueryStatusCount -form $form -mode "edit" | Out-Null 
                $_.SuppressKeyPress = $true
            }
        }
    
        $CommandIndexReport = @(
            @{ 
                "type"    = "button"
                "name"    = "Add"
                "width"   = 60
                "height"  = $LABEL_HEIGHT + 2 
                "onClick" = { Undo-QueryStatusCount -form $form -mode "add" | Out-Null }
            },
    
            @{ 
                "type"    = "button"
                "name"    = "Edit"
                "width"   = 60
                "height"  = $LABEL_HEIGHT + 2 
                "onClick" = { Undo-QueryStatusCount -form $form -mode "edit" | Out-Null }
            },
    
            @{ 
                "type"    = "button"
                "name"    = "Remove"
                "width"   = 60
                "height"  = $LABEL_HEIGHT + 2 
                "onClick" = { 
                    Search-StatusProfileDateRecordset | Out-Null 
                    $script:ResultEngineFlag.session.unsaved = $true
                }
            }
        )
    
        $RangeMethodProcessStack = Hide-HandlePatternArray `
            -Container $container `
            -Columns $FilterLimitClientThread `
            -Buttons $CommandIndexReport `
            -HeaderLabelHeight $LABEL_HEIGHT `
            -HeaderLabelWidth 100 `
            -PaddingTop $FORM_PADDING_TOP `
            -PaddingBottom $FORM_PADDING_BOTTOM `
            -PaddingLeft $FORM_PADDING_LEFT `
            -PaddingRight $FORM_PADDING_RIGHT `
            -HeaderLabelText "Search Locations:" `
            -HeaderLabelTooltip "Locations to search. If specified host only, will try to resolve all shared folders" `
            -ReadOnly $true `
            -MultiSelect $true `
            -CheckboxColumn "Selected" `
            -DefaulExportFileName "locations.csv" `
            -OnKeyDown $FilterTypeQueueOption `
            -OnCellDoubleClick $RecordSettingDateKey
    
        $script:ThreadFileParam.gridLocations = $RangeMethodProcessStack
    }
    
    function Find-FilterMessageRecordQueue {
    
        $IndexProfileScript = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
        $IndexProfileScript.Name = "Type"
        $IndexProfileScript.HeaderText = "Type"
        $IndexProfileScript.FillWeight = 20
        $IndexProfileScript.DefaultCellStyle.WrapMode = [System.Windows.Forms.DataGridViewTriState]::True
    
        $OptionMessageIndex = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
        $OptionMessageIndex.Name = "Value"
        $OptionMessageIndex.HeaderText = "Value"
        $OptionMessageIndex.FillWeight = 140
        $OptionMessageIndex.DefaultCellStyle.WrapMode = [System.Windows.Forms.DataGridViewTriState]::True
    
        $QueueTraceFormat = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
        $QueueTraceFormat.Name = "Desc"
        $QueueTraceFormat.HeaderText = "Desc"
        $QueueTraceFormat.FillWeight = 40
        $QueueTraceFormat.DefaultCellStyle.WrapMode = [System.Windows.Forms.DataGridViewTriState]::True
    
        return $($IndexProfileScript, $OptionMessageIndex, $QueueTraceFormat)
    }
    
    function Undo-QueryStatusCount {
        param (
            [System.Windows.Forms.Form]$form,   
            [string]$mode)
    
        $LengthCellFormat = $script:ThreadFileParam.gridLocations
        $HandlePathBufferList = $LengthCellFormat.CurrentRow
    
        $IndexOptionStateOutput = New-Object System.Windows.Forms.Form
    
        $IndexOptionStateOutput.Tag = @{
            mode       = $mode
            currentRow = $HandlePathBufferList
        }
        
        $IndexOptionStateOutput.Text = if ($mode -eq "add") { "Add Location" } else { "Edit Location" }
        $IndexOptionStateOutput.StartPosition = "CenterParent"
        $IndexOptionStateOutput.Width = 400
        $IndexOptionStateOutput.Height = 250
        $IndexOptionStateOutput.MinimumSize = "250,250"
        $IndexOptionStateOutput.KeyPreview = $true
        $IndexOptionStateOutput.Add_KeyDown({ if ($_.KeyCode -eq [System.Windows.Forms.Keys]::Escape) { $this.Close() } })
        
        $CountRecordTypeFile = $IndexOptionStateOutput.ClientSize.Width - $FORM_PADDING_LEFT - $FORM_PADDING_RIGHT
        
        $ModeOptionCommandTarget = New-Object System.Windows.Forms.Label
        $ModeOptionCommandTarget.Name = "lbLocationType"
        $ModeOptionCommandTarget.Text = "Location Type*:"
        $ModeOptionCommandTarget.Top = $FORM_PADDING_TOP
        $ModeOptionCommandTarget.Left = $FORM_PADDING_LEFT
        $ModeOptionCommandTarget.Height = $LABEL_HEIGHT
        $ModeOptionCommandTarget.Width = $CountRecordTypeFile
        $ModeOptionCommandTarget.AutoEllipsis = $true
        $ModeOptionCommandTarget.Anchor = "Top, Left, Right"
        $IndexOptionStateOutput.Controls.Add($ModeOptionCommandTarget)
    
        $RecordsetParamTypeEngine = New-Object System.Windows.Forms.ComboBox
        $RecordsetParamTypeEngine.Name = "cmbLocationType"
        $RecordsetParamTypeEngine.DropDownStyle = [System.Windows.Forms.ComboBoxStyle]::DropDownList
        $RecordsetParamTypeEngine.Top = $ModeOptionCommandTarget.Bottom
        $RecordsetParamTypeEngine.Left = $FORM_PADDING_LEFT
        $RecordsetParamTypeEngine.Height = $FIELD_HEIGHT
        $RecordsetParamTypeEngine.Width = $CountRecordTypeFile
        $RecordsetParamTypeEngine.Items.Add("Folder")
        $RecordsetParamTypeEngine.Items.Add("IP range")
        $RecordsetParamTypeEngine.Items.Add("Host")
        $RecordsetParamTypeEngine.Text = "Folder"
        $RecordsetParamTypeEngine.Anchor = "Top, Left, Right"
        $IndexOptionStateOutput.Controls.Add($RecordsetParamTypeEngine)
        
        $RecordsetParamTypeEngine.Add_SelectedIndexChanged({
                param($s, $e)
                $SourceActionInputHeader = $s.SelectedItem
                Unlock-LockQueueOffset -modalForm $IndexOptionStateOutput -type $SourceActionInputHeader
            })    
        
        $SourceOutputParamTarget = New-Object System.Windows.Forms.Label
        $SourceOutputParamTarget.Name = "lbFolderPath"
        $SourceOutputParamTarget.Text = "Folder Path*:"
        $SourceOutputParamTarget.Top = $RecordsetParamTypeEngine.Bottom + $FIELD_MARGIN_BOTTOM
        $SourceOutputParamTarget.Left = $FORM_PADDING_LEFT
        $SourceOutputParamTarget.Height = $LABEL_HEIGHT
        $SourceOutputParamTarget.Width = $CountRecordTypeFile
        $SourceOutputParamTarget.Anchor = "Top, Left, Right"
        $SourceOutputParamTarget.AutoEllipsis = $true
        $IndexOptionStateOutput.Controls.Add($SourceOutputParamTarget)
        $DataLogConfigValue = New-Object System.Windows.Forms.ToolTip
        $DataLogConfigValue.SetToolTip($SourceOutputParamTarget, "Folder Path. Must be a valid local or UNC path (like \\server\share). Not just a host name")
        $DataLogConfigValue.IsBalloon = $true
        
        $TokenFilterName = New-Object System.Windows.Forms.TextBox
        $TokenFilterName.Name = "txtFolderPath"
        $TokenFilterName.Top = $SourceOutputParamTarget.Bottom
        $TokenFilterName.Left = $FORM_PADDING_LEFT
        $TokenFilterName.Height = $FIELD_HEIGHT
        $TokenFilterName.Width = $CountRecordTypeFile - 80
        $TokenFilterName.Anchor = "Top, Left, Right"
        $IndexOptionStateOutput.Controls.Add($TokenFilterName)
    
        $IndexStackTypeCount = New-Object System.Windows.Forms.Button
        $IndexStackTypeCount.Name = "btnFolderBrowse"
        $IndexStackTypeCount.Text = "Browse..."
        $IndexStackTypeCount.Top = $TokenFilterName.Top - 1
        $IndexStackTypeCount.Left = $TokenFilterName.Right - 2
        $IndexStackTypeCount.Width = 80
        $IndexStackTypeCount.Height = $TokenFilterName.Height + 2 
        $IndexStackTypeCount.Anchor = "Top, Right"
        $IndexOptionStateOutput.Controls.Add($IndexStackTypeCount)
    
        $IndexStackTypeCount.Add_Click({
                param($s, $e)
    
                $StatusNodeResult = $s.Parent.Controls["txtFolderPath"]
                $FieldCountHandleConfig = New-Object System.Windows.Forms.FolderBrowserDialog
    
                if ([System.IO.Directory]::Exists($StatusNodeResult.Text)) { $FieldCountHandleConfig.SelectedPath = $StatusNodeResult.Text }
    
                if ($FieldCountHandleConfig.ShowDialog() -eq "OK") {
                    $StatusNodeResult.Text = $FieldCountHandleConfig.SelectedPath
                }
            }) 
        
        
        $ColumnOffsetStatus = New-Object System.Windows.Forms.Label
        $ColumnOffsetStatus.Name = "lbStartIp"
        $ColumnOffsetStatus.Text = "Start IP*:"
        $ColumnOffsetStatus.Top = $RecordsetParamTypeEngine.Bottom + $FIELD_MARGIN_BOTTOM
        $ColumnOffsetStatus.Left = $FORM_PADDING_LEFT
        $ColumnOffsetStatus.Height = $LABEL_HEIGHT
        $ColumnOffsetStatus.Width = 100
        $ColumnOffsetStatus.AutoEllipsis = $true
        $IndexOptionStateOutput.Controls.Add($ColumnOffsetStatus)
        
        $ListOffsetColumnThread = New-Object System.Windows.Forms.TextBox
        $ListOffsetColumnThread.Name = "txtStartIp"
        $ListOffsetColumnThread.Top = $ColumnOffsetStatus.Bottom
        $ListOffsetColumnThread.Left = $FORM_PADDING_LEFT
        $ListOffsetColumnThread.Height = $FIELD_HEIGHT
        $ListOffsetColumnThread.Width = 100
        $IndexOptionStateOutput.Controls.Add($ListOffsetColumnThread)
    
    
        $StateSessionContextField = New-Object System.Windows.Forms.Label
        $StateSessionContextField.Name = "lbEndIp"
        $StateSessionContextField.Text = "End IP*:"
        $StateSessionContextField.Top = $RecordsetParamTypeEngine.Bottom + $FIELD_MARGIN_BOTTOM
        $StateSessionContextField.Left = $ColumnOffsetStatus.Right + $FIELD_MARGIN_RIGHT
        $StateSessionContextField.Height = $LABEL_HEIGHT
        $StateSessionContextField.Width = 100
        $StateSessionContextField.AutoEllipsis = $true
        $IndexOptionStateOutput.Controls.Add($StateSessionContextField)
    
        $SettingFolderDriverState = New-Object System.Windows.Forms.TextBox
        $SettingFolderDriverState.Name = "txtEndIp"
        $SettingFolderDriverState.Top = $StateSessionContextField.Bottom
        $SettingFolderDriverState.Left = $ColumnOffsetStatus.Right + $FIELD_MARGIN_RIGHT
        $SettingFolderDriverState.Height = $FIELD_HEIGHT
        $SettingFolderDriverState.Width = 100
        $IndexOptionStateOutput.Controls.Add($SettingFolderDriverState)
    
        $ParentStateCount = New-Object System.Windows.Forms.Label
        $ParentStateCount.Name = "lbExtraFolder"
        $ParentStateCount.Text = "Folder:"
        $ParentStateCount.Top = $RecordsetParamTypeEngine.Bottom + $FIELD_MARGIN_BOTTOM
        $ParentStateCount.Left = $StateSessionContextField.Right + $FIELD_MARGIN_RIGHT
        $ParentStateCount.Height = $LABEL_HEIGHT
        $ParentStateCount.Width = $CountRecordTypeFile - $ColumnOffsetStatus.Width - $StateSessionContextField.Width - $FIELD_MARGIN_RIGHT - $FIELD_MARGIN_RIGHT
        $ParentStateCount.Anchor = "Top, Left, Right"
        $ParentStateCount.AutoEllipsis = $true
        $IndexOptionStateOutput.Controls.Add($ParentStateCount)
        $HeaderFlagReport = New-Object System.Windows.Forms.ToolTip
        $HeaderFlagReport.SetToolTip($ParentStateCount, "If specified, will search in this folder for each IP in range. Otherwise, will try to discover all shared folders for each IP")
        $HeaderFlagReport.IsBalloon = $true
    
        $ParamStackIndex = New-Object System.Windows.Forms.TextBox
        $ParamStackIndex.Name = "txtExtraFolder"
        $ParamStackIndex.Top = $ParentStateCount.Bottom
        $ParamStackIndex.Left = $StateSessionContextField.Right + $FIELD_MARGIN_RIGHT
        $ParamStackIndex.Height = $FIELD_HEIGHT
        $ParamStackIndex.Width = $CountRecordTypeFile - $ColumnOffsetStatus.Width - $StateSessionContextField.Width - $FIELD_MARGIN_RIGHT - $FIELD_MARGIN_RIGHT
        $ParamStackIndex.Anchor = "Top, Left, Right"
        $IndexOptionStateOutput.Controls.Add($ParamStackIndex)    
        
        $VersionStateFolderObject = New-Object System.Windows.Forms.Label
        $VersionStateFolderObject.Name = "lbHostname"
        $VersionStateFolderObject.Text = "Hostname*:"
        $VersionStateFolderObject.Top = $RecordsetParamTypeEngine.Bottom + $FIELD_MARGIN_BOTTOM
        $VersionStateFolderObject.Left = $FORM_PADDING_LEFT
        $VersionStateFolderObject.Height = $LABEL_HEIGHT
        $VersionStateFolderObject.Width = $CountRecordTypeFile
        $VersionStateFolderObject.Anchor = "Top, Left, Right"
        $VersionStateFolderObject.AutoEllipsis = $true
        $IndexOptionStateOutput.Controls.Add($VersionStateFolderObject)
        $ListParentPath = New-Object System.Windows.Forms.ToolTip
        $ListParentPath.SetToolTip($VersionStateFolderObject, "Hostname or IP address without path. Will try to discover all shared folders for this host")
        $ListParentPath.IsBalloon = $true
    
        $HandleParamInputFlag = New-Object System.Windows.Forms.TextBox
        $HandleParamInputFlag.Name = "txtHostname"
        $HandleParamInputFlag.Top = $VersionStateFolderObject.Bottom
        $HandleParamInputFlag.Left = $FORM_PADDING_LEFT
        $HandleParamInputFlag.Height = $FIELD_HEIGHT
        $HandleParamInputFlag.Width = $CountRecordTypeFile
        $HandleParamInputFlag.Anchor = "Top, Left, Right"
        $IndexOptionStateOutput.Controls.Add($HandleParamInputFlag)    
        
        $FlagFolderSetting = New-Object System.Windows.Forms.Label
        $FlagFolderSetting.Name = "lbLocationDesc"
        $FlagFolderSetting.Text = "Location description:"
        $FlagFolderSetting.Top = $HandleParamInputFlag.Bottom + $FIELD_MARGIN_BOTTOM
        $FlagFolderSetting.Left = $FORM_PADDING_LEFT
        $FlagFolderSetting.Height = $LABEL_HEIGHT
        $FlagFolderSetting.Width = $CountRecordTypeFile
        $FlagFolderSetting.Anchor = "Top, Left, Right"
        $FlagFolderSetting.AutoEllipsis = $true
        $IndexOptionStateOutput.Controls.Add($FlagFolderSetting)
        
        $DestinationClientConfig = New-Object System.Windows.Forms.TextBox
        $DestinationClientConfig.Name = "txtLocationDesc"
        $DestinationClientConfig.Top = $FlagFolderSetting.Bottom
        $DestinationClientConfig.Left = $FORM_PADDING_LEFT
        $DestinationClientConfig.Height = $FIELD_HEIGHT * 4
        $DestinationClientConfig.Width = $CountRecordTypeFile
        $DestinationClientConfig.Anchor = "Top, Left, Right"
        $IndexOptionStateOutput.Controls.Add($DestinationClientConfig)    
        
    
        $SettingRecordsetPattern = New-Object System.Windows.Forms.Button
        $SettingRecordsetPattern.Name = "btnOK"
        $SettingRecordsetPattern.Text = "OK"
        $SettingRecordsetPattern.Top = $IndexOptionStateOutput.ClientSize.Height - 30 - $FORM_PADDING_BOTTOM
        $SettingRecordsetPattern.Left = $CountRecordTypeFile - 80 - 80 - 10
        $SettingRecordsetPattern.Size = '80,30'
        $SettingRecordsetPattern.Anchor = "Right, Bottom"
        $SettingRecordsetPattern.Add_Click({ 
                param( $s, $e)
                
                $ErrorTaskParentDriver = $s.FindForm()
    
                $StatusIndexVersionArray = $ErrorTaskParentDriver.Tag.mode
                $ProfileEntryCountObject = $ErrorTaskParentDriver.Tag.currentRow
    
                $ValueObjectPath = Get-StreamSessionState -modalForm $ErrorTaskParentDriver
                if (-not $ValueObjectPath) { return }
    
                $SourceOptionIdSource = Convert-HandleSessionQueueOption -modalForm $ErrorTaskParentDriver
                if ($null -eq $SourceOptionIdSource) { return }
                if ($StatusIndexVersionArray -eq "add") { $ProfileEntryCountObject = $null }
    
                Invoke-LockTargetSourceLevel -currentRow $ProfileEntryCountObject -data $SourceOptionIdSource | Out-Null
                $script:ResultEngineFlag.session.unsaved = $true
    
                $IndexOptionStateOutput.Close()
            })
        $IndexOptionStateOutput.Controls.Add($SettingRecordsetPattern)    
        
        $LevelSizeList = New-Object System.Windows.Forms.Button
        $LevelSizeList.Name = "btnCancel"
        $LevelSizeList.Text = "Cancel"
        $LevelSizeList.Top = $IndexOptionStateOutput.ClientSize.Height - 30 - $FORM_PADDING_BOTTOM
        $LevelSizeList.Left = $SettingRecordsetPattern.Right + 20
        $LevelSizeList.Size = '80,30'
        $LevelSizeList.Anchor = "Right, Bottom"
        $LevelSizeList.Add_Click({ $IndexOptionStateOutput.Close() })
        $IndexOptionStateOutput.Controls.Add($LevelSizeList)    
    
        if ($mode -eq "add") {
            Unlock-LockQueueOffset -modalForm $IndexOptionStateOutput -type "Folder" | Out-Null
        }
        else {
            if (-not $HandlePathBufferList) { return }
            Start-CacheNameRecord -row $HandlePathBufferList -modalForm $IndexOptionStateOutput | Out-Null
        }
    
        $IndexOptionStateOutput.ShowDialog($form) 
    }
    
    function Unlock-LockQueueOffset {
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
    
    function Get-StreamSessionState {
        param (
            [System.Windows.Forms.Form]$modalForm
        )
    
        $TraceModeSetting = $modalForm.Controls["cmbLocationType"].SelectedItem
    
        if ($TraceModeSetting -eq "Folder") {
            $SourceReportObject = $modalForm.Controls["txtFolderPath"].Text.Trim() 
            if ([string]::IsNullOrEmpty($SourceReportObject) -or -not (Test-Path -LiteralPath $SourceReportObject)) {
                Read-IndexLevelLog "Folder not found: $SourceReportObject"
                return $false
            }
    
            return $true
    
        }
        
        if ($TraceModeSetting -eq "IP Range") {
            $ParamQueryStack = $modalForm.Controls["txtStartIp"].Text.Trim()
            $IndexActionStream = $modalForm.Controls["txtEndIp"].Text.Trim()
    
            if ($ParamQueryStack -eq "" -or $IndexActionStream -eq "") {
                Read-IndexLevelLog "Start and End IP cannot be empty" 
                return $false 
            }
    
            $FolderPatternParamSource = Search-FieldLimitLevelBuffer -startIp $ParamQueryStack -endIp $IndexActionStream
            if ($null -ne $FolderPatternParamSource) {
                Read-IndexLevelLog $FolderPatternParamSource
                return $false
            }
    
            return $true
        }
    
        if ($TraceModeSetting -eq "Host") {
            $ParamSettingFolderData = $modalForm.Controls["txtHostname"].Text.Trim()
    
            $FolderPatternParamSource = Redo-HandleIndexColumnLevel -hostName $ParamSettingFolderData
            if ($null -ne $FolderPatternParamSource) {
                Read-IndexLevelLog $FolderPatternParamSource
                return $false
            }
    
            return $true
        }
    
        Read-IndexLevelLog "Invalid location type: $TraceModeSetting"
    
        return $false
    }
    
    function Convert-HandleSessionQueueOption {
        param(
            [System.Windows.Forms.Form]$modalForm
        )
    
        $ContextRowNameStatus = $modalForm.Controls["cmbLocationType"].SelectedItem
    
        $FilterStreamEventStatus = @{
            Type = $ContextRowNameStatus
            Desc = $modalForm.Controls["txtLocationDesc"].Text.Trim()
        }
    
        $CacheChildOption = $modalForm.Tag.mode
        $ChildTargetCommand = $modalForm.Tag.currentRow
        
        if ($CacheChildOption -eq "add") { $FilterStreamEventStatus.Selected = $true }
        else { $FilterStreamEventStatus.Selected = [bool]$ChildTargetCommand.DataBoundItem["Selected"] }
    
    
        if ($ContextRowNameStatus -eq "Folder") {
            $FilterStreamEventStatus.Value = $modalForm.Controls["txtFolderPath"].Text.Trim()
        }
        elseif ($ContextRowNameStatus -eq "IP Range") {
            $ActionKeyItemResult = $modalForm.Controls["txtStartIp"].Text.Trim()
            $OptionDateParamCell = $modalForm.Controls["txtEndIp"].Text.Trim()
            
            $ObjectQueueLimitVersion = "$(Rename-IdParentValue $ActionKeyItemResult) - $(Rename-IdParentValue $OptionDateParamCell)"
    
            $ParamTimeFilterKey = $modalForm.Controls["txtExtraFolder"].Text.Trim()
            if (-not [string]::IsNullOrEmpty($ParamTimeFilterKey)) {
                $ObjectQueueLimitVersion = $ObjectQueueLimitVersion + (Join-Path " " $ParamTimeFilterKey)
            }
    
            $FilterStreamEventStatus.Value = $ObjectQueueLimitVersion
        }
        elseif ($ContextRowNameStatus -eq "Host") {
            $FilterStreamEventStatus.Value = $modalForm.Controls["txtHostname"].Text.Trim()
        }
        else {
            return $null
        }
    
        return $FilterStreamEventStatus
    }
    
    function Invoke-LockTargetSourceLevel {
        param (
            [System.Windows.Forms.DataGridViewRow]$currentRow,
            [hashtable]$data
        )
    
        $ArrayNodeFormat = $script:ThreadFileParam.gridLocations
    
        if (-not $data.ContainsKey("Type") -or -not $data.ContainsKey("Value")) { return }
    
        if (-not $currentRow) { Push-StatusCountHandleField -grid $ArrayNodeFormat -values $data -selectAddedRow $true }
        else { Get-FilterKeyValue -grid $ArrayNodeFormat -row $currentRow -values $data }
    }
    
    function Start-CacheNameRecord {
        param (
            [System.Windows.Forms.DataGridViewRow]$row,
            [System.Windows.Forms.Form]$modalForm
        )
    
        if ($null -eq $row) { return $null }
    
        $StatusSourceItemFilter = $row.Cells["Type"].Value
        $ChildCountRow = $row.Cells["Value"].Value
        $ProcessFileFormatInput = $row.Cells["Desc"].Value
    
        Unlock-LockQueueOffset -modalForm $modalForm -type $StatusSourceItemFilter
    
        $modalForm.Controls["txtLocationDesc"].Text = $ProcessFileFormatInput
    
        if ($StatusSourceItemFilter -eq "Folder") {
            $modalForm.Controls["txtFolderPath"].Text = $ChildCountRow
        }
        elseif ($StatusSourceItemFilter -eq "IP Range") {
            $ThreadRangeDestination = Format-FilterNodeLimit $ChildCountRow
            if ($null -eq $ThreadRangeDestination) { return $false }
    
            $modalForm.Controls["txtStartIp"].Text = $ThreadRangeDestination.startIp
            $modalForm.Controls["txtEndIp"].Text = $ThreadRangeDestination.endIp
            $modalForm.Controls["txtExtraFolder"].Text = $ThreadRangeDestination.folder
        }
        elseif ($StatusSourceItemFilter -eq "Host") {
            $modalForm.Controls["txtHostname"].Text = $ChildCountRow
        }
    
        return $true
    }
    
    function Search-StatusProfileDateRecordset {
        $LogConfigVersionContext = $script:ThreadFileParam.gridLocations
        Sync-CellProfileScript -grid $LogConfigVersionContext
    }
    
    function Exit-TokenNameSourceTask {
        $ProfilePatternValue = $script:ThreadFileParam.gridLocations
        Stop-PatternTaskParentTarget -Grid $ProfilePatternValue 
    }
    
    function Group-NodeStackConfigClient {
        param (
            [hashtable[]]$locations
        )
    
        if (-not $locations) { 
            Exit-TokenNameSourceTask
            return 
        }
    
        foreach ($ObjectProfileMethodOption in $locations) {
            Invoke-LockTargetSourceLevel -currentRow $null -data $ObjectProfileMethodOption
        }
    
        Join-SizeVersionNameChild -grid $script:ThreadFileParam.gridLocations -rowIndex 0
    }
}

$script:SettingFormatDate["2b989605-9c63-4479-bbf5-7ea32071f8d0"] = {
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["1187ffc7-14ee-4a31-ac4d-47b8a0467d20"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["d34b866c-fffc-4c55-973b-61417b94b5f8"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["20acd722-023f-47fa-a474-a7076d41de2e"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["7d8f1788-71ca-45e0-b545-41435187649d"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["cd18ce6c-4171-49a3-bff5-1c569ef5615c"]
    
    function Submit-StackEngineIndex {
        param (
            [hashTable]$baseParams,
            [System.Windows.Forms.Form]$form,
            [System.Windows.Forms.TabControl]$tabControl
        )
    
        $SettingIndexBufferData = New-Object System.Windows.Forms.TabPage
        $script:ThreadFileParam.tabPageConfig = $SettingIndexBufferData
        $SettingIndexBufferData.Name = "tabPageConfig"
        $SettingIndexBufferData.Text = 'Config'
        $tabControl.TabPages.Add($SettingIndexBufferData)
        [void]$SettingIndexBufferData.Handle 
    
        $ScriptDateParam = $SettingIndexBufferData.ClientSize.Width - $FORM_PADDING_LEFT - $FORM_PADDING_RIGHT
    
        
        $ProcessOffsetPathId = New-Object System.Windows.Forms.SplitContainer
        $ProcessOffsetPathId.Name = "splitContainer"
        $ProcessOffsetPathId.Dock = 'Fill'
        $ProcessOffsetPathId.Orientation = 'Horizontal' 
    
        $SettingIndexBufferData.Controls.Add($ProcessOffsetPathId)
    
        $StatusEntryList = New-Object System.Windows.Forms.Panel
        $StatusEntryList.Name = "panel1"
        $StatusEntryList.Dock = 'Fill'    
        $ProcessOffsetPathId.Panel1.Controls.Add($StatusEntryList)
    
        $EngineQueueSettingFilter = New-Object System.Windows.Forms.Panel
        $EngineQueueSettingFilter.Name = "panel2"
        $EngineQueueSettingFilter.Dock = 'Fill'    
        $ProcessOffsetPathId.Panel2.Controls.Add($EngineQueueSettingFilter)
    
    
        [void]$ProcessOffsetPathId.Handle
        [void]$StatusEntryList.Handle 
        [void]$EngineQueueSettingFilter.Handle 
    
        $ProcessOffsetPathId.SplitterDistance = 150    
    
        
        Exit-ReportMethodDestinationPath -form $form -container $StatusEntryList | Out-Null    
        
        $LevelValueMessage = Close-NodeIndexStatus -form $form -container $EngineQueueSettingFilter     
    
        $EventValueRange = New-Object System.Windows.Forms.GroupBox
        $EventValueRange.Name = "gbContentSearchParams"
        $EventValueRange.Text = "Content search parameters"
        $EventValueRange.Top = $LevelValueMessage.Bottom + $FIELD_MARGIN_BOTTOM
        $EventValueRange.Left = $FORM_PADDING_LEFT
        $EventValueRange.Width = $ScriptDateParam
        $EventValueRange.Height = 150
        $EventValueRange.Anchor = "Bottom, Left, Right"
        $EngineQueueSettingFilter.Controls.Add($EventValueRange)
        $LengthOffsetSizeGroup = $EventValueRange.Width - $FORM_PADDING_LEFT - $FORM_PADDING_RIGHT
        $OutputDriverThread = New-Object System.Windows.Forms.ToolTip
        $OutputDriverThread.SetToolTip($EventValueRange, "Applies to content search only. Ignored for file name search")
        $OutputDriverThread.IsBalloon = $true
        
        $EventOutputBufferToken = New-Object System.Windows.Forms.Label
        $EventOutputBufferToken.Name = "lblAllowedMasks"
        $EventOutputBufferToken.Top = $FORM_PADDING_TOP
        $EventOutputBufferToken.Text = "File masks for content search: (*.txt,*.log,...):"
        $EventOutputBufferToken.Left = $FORM_PADDING_LEFT
        $EventOutputBufferToken.Height = $LABEL_HEIGHT
        $EventOutputBufferToken.Width = $LengthOffsetSizeGroup
        $EventOutputBufferToken.AutoEllipsis = $true
        $EventOutputBufferToken.Anchor = "Bottom, Left, Right"
        $EventValueRange.Controls.Add($EventOutputBufferToken)
        $ListDataFilter = New-Object System.Windows.Forms.ToolTip
        $ListDataFilter.SetToolTip($EventOutputBufferToken, "Content search will be applied to files with these masks. Empty or '*.*' means all files. For no extension use '*.'")
        $ListDataFilter.IsBalloon = $true
    
    
        $ArrayNameStateQuery = New-Object System.Windows.Forms.TextBox
        $script:ThreadFileParam.txtAllowedMasks = $ArrayNameStateQuery
        $ArrayNameStateQuery.Name = "txtAllowedMasks"
        $ArrayNameStateQuery.Left = $FORM_PADDING_LEFT
        $ArrayNameStateQuery.Top = $EventOutputBufferToken.Bottom
        $ArrayNameStateQuery.Height = $FIELD_HEIGHT
        $ArrayNameStateQuery.Width = $LengthOffsetSizeGroup
        $ArrayNameStateQuery.Font = New-Object System.Drawing.Font("Courier New", 9)
        $ArrayNameStateQuery.Anchor = "Bottom, Left, Right"
        $EventValueRange.Controls.Add($ArrayNameStateQuery)    
        
        $MethodMessageListMode = New-Object System.Windows.Forms.Label
        $MethodMessageListMode.Name = "lblExcludedMasks"
        $MethodMessageListMode.Text = "Excluded files masks (*.txt,*.log,...)"
        $MethodMessageListMode.Top = $ArrayNameStateQuery.Bottom + $FIELD_MARGIN_BOTTOM
        $MethodMessageListMode.Left = $FORM_PADDING_LEFT
        $MethodMessageListMode.Height = $LABEL_HEIGHT
        $MethodMessageListMode.Width = $LengthOffsetSizeGroup - 100 - $FIELD_MARGIN_RIGHT
        $MethodMessageListMode.Anchor = "Bottom, Left, Right"
        $MethodMessageListMode.AutoEllipsis = $true
        $EventValueRange.Controls.Add($MethodMessageListMode)
        $DateSizeSettingItem = New-Object System.Windows.Forms.ToolTip
        $DateSizeSettingItem.SetToolTip($MethodMessageListMode, "File with these masks will be excluded from content search. Empty means no excluded files.")
        $DateSizeSettingItem.IsBalloon = $true
    
        $ValueFormatProfileContext = New-Object System.Windows.Forms.TextBox
        $script:ThreadFileParam.txtExcludedMasks = $ValueFormatProfileContext
        $ValueFormatProfileContext.Name = "txtExcludedMasks"
        $ValueFormatProfileContext.Top = $MethodMessageListMode.Bottom
        $ValueFormatProfileContext.Left = $FORM_PADDING_LEFT
        $ValueFormatProfileContext.Height = $FIELD_HEIGHT
        $ValueFormatProfileContext.Width = $LengthOffsetSizeGroup - 100 - $FIELD_MARGIN_RIGHT
        $ValueFormatProfileContext.Font = New-Object System.Drawing.Font("Courier New", 9)
        $ValueFormatProfileContext.Anchor = "Bottom, Left, Right"
        $EventValueRange.Controls.Add($ValueFormatProfileContext)    
            
        $OffsetSizeSession = New-Object System.Windows.Forms.Label
        $OffsetSizeSession.Name = "lblMaxFileSize"
        $OffsetSizeSession.Text = "Max file size:"
        $OffsetSizeSession.Top = $MethodMessageListMode.Top
        $OffsetSizeSession.Left = $MethodMessageListMode.Right + $FIELD_MARGIN_RIGHT
        $OffsetSizeSession.Height = $LABEL_HEIGHT
        $OffsetSizeSession.Width = 100
        $OffsetSizeSession.Anchor = "Bottom, Right"
        $OffsetSizeSession.AutoEllipsis = $true
        $EventValueRange.Controls.Add($OffsetSizeSession)
        $ErrorVersionSettingLog = New-Object System.Windows.Forms.ToolTip
        $ErrorVersionSettingLog.SetToolTip($OffsetSizeSession, "Max file size for content search. 0 or empty means no limit. Can use Kb, Mb, Gb or just bytes.")
        $ErrorVersionSettingLog.IsBalloon = $true
    
        $PatternColumnDestinationHeader = New-Object System.Windows.Forms.ComboBox
        $script:ThreadFileParam.cbMaxFileSize = $PatternColumnDestinationHeader
        $PatternColumnDestinationHeader.Name = "cbMaxFileSize"
        $PatternColumnDestinationHeader.DropDownStyle = 'DropDown'
        $PatternColumnDestinationHeader.Top = $ValueFormatProfileContext.Top
        $PatternColumnDestinationHeader.Left = $ValueFormatProfileContext.Right + $FIELD_MARGIN_RIGHT
        $PatternColumnDestinationHeader.Height = $FIELD_HEIGHT
        $PatternColumnDestinationHeader.Width = 100
        $PatternColumnDestinationHeader.Items.AddRange(@("1Kb", "5Kb", "10Kb", "50Kb", "100Kb", "500Kb", "1Mb", "3Mb", "5Mb", "10Mb", "50Mb", "100Mb", "500Mb", "1Gb"))
        $PatternColumnDestinationHeader.Anchor = "Bottom, Right"
        $EventValueRange.Controls.Add($PatternColumnDestinationHeader)    
        
        $HeaderGroupPattern = New-Object System.Windows.Forms.Label
        $HeaderGroupPattern.Name = "lblEncodings"
        $HeaderGroupPattern.Text = "Encodings:"
        $HeaderGroupPattern.Top = $ValueFormatProfileContext.Bottom + $FIELD_MARGIN_BOTTOM
        $HeaderGroupPattern.Left = $FORM_PADDING_LEFT
        $HeaderGroupPattern.Height = $LABEL_HEIGHT
        $HeaderGroupPattern.Width = 70
        $HeaderGroupPattern.Anchor = "Bottom, Left"
        $HeaderGroupPattern.AutoEllipsis = $true
        $EventValueRange.Controls.Add($HeaderGroupPattern)
        $DateSizeSettingItem = New-Object System.Windows.Forms.ToolTip
        $DateSizeSettingItem.SetToolTip($HeaderGroupPattern, "Select encodings for content search (each adds ~50% to search time)")
        $DateSizeSettingItem.IsBalloon = $true
    
        $LevelThreadQuery = New-Object System.Windows.Forms.CheckBox
        $script:ThreadFileParam.chbEncodeWin1251 = $LevelThreadQuery
        $LevelThreadQuery.Name = "chbEncodeWin1251"
        $LevelThreadQuery.Top = $HeaderGroupPattern.Top
        $LevelThreadQuery.Left = $HeaderGroupPattern.Right + $FIELD_MARGIN_RIGHT
        $LevelThreadQuery.Height = $FIELD_HEIGHT
        $LevelThreadQuery.Width = 80
        $LevelThreadQuery.Text = "Win-1251"
        $LevelThreadQuery.Anchor = "Bottom, Left"
        $EventValueRange.Controls.Add($LevelThreadQuery)
    
    
        $ListOptionEventValue = New-Object System.Windows.Forms.CheckBox
        $script:ThreadFileParam.chbEncodeWinUtf8 = $ListOptionEventValue
        $ListOptionEventValue.Name = "chbEncodeWinUtf8"
        $ListOptionEventValue.Top = $HeaderGroupPattern.Top
        $ListOptionEventValue.Left = $LevelThreadQuery.Right + $FIELD_MARGIN_RIGHT
        $ListOptionEventValue.Height = $FIELD_HEIGHT
        $ListOptionEventValue.Width = 60
        $ListOptionEventValue.Text = "UTF-8"
        $ListOptionEventValue.Anchor = "Bottom, Left"
        $EventValueRange.Controls.Add($ListOptionEventValue)
    
        $KeySourceParamChild = New-Object System.Windows.Forms.CheckBox
        $script:ThreadFileParam.chbEncodeWinUtf16 = $KeySourceParamChild
        $KeySourceParamChild.Name = "chbEncodeWinUtf16"
        $KeySourceParamChild.Top = $HeaderGroupPattern.Top
        $KeySourceParamChild.Left = $ListOptionEventValue.Right + $FIELD_MARGIN_RIGHT
        $KeySourceParamChild.Height = $FIELD_HEIGHT
        $KeySourceParamChild.Width = 70
        $KeySourceParamChild.Text = "UTF-16"
        $KeySourceParamChild.Anchor = "Bottom, Left"
        $EventValueRange.Controls.Add($KeySourceParamChild)
    
        $ContextDateCell = New-Object System.Windows.Forms.CheckBox
        $script:ThreadFileParam.chbEncodeWinKoi8 = $ContextDateCell
        $ContextDateCell.Name = "chbEncodeWinKoi8"
        $ContextDateCell.Top = $HeaderGroupPattern.Top
        $ContextDateCell.Left = $KeySourceParamChild.Right + $FIELD_MARGIN_RIGHT
        $ContextDateCell.Height = $FIELD_HEIGHT
        $ContextDateCell.Width = 60
        $ContextDateCell.Text = "KOI-8"
        $ContextDateCell.Anchor = "Bottom, Left"
        $EventValueRange.Controls.Add($ContextDateCell)    
        
        $SizeActionParentIndex = New-Object System.Windows.Forms.GroupBox
        $SizeActionParentIndex.Name = "gbCommonParams"
        $SizeActionParentIndex.Text = "Common parameters"
        $SizeActionParentIndex.Top = $EventValueRange.Bottom + $FIELD_MARGIN_BOTTOM
        $SizeActionParentIndex.Left = $FORM_PADDING_LEFT
        $SizeActionParentIndex.Width = $ScriptDateParam
        $SizeActionParentIndex.Height = 70
        $SizeActionParentIndex.Anchor = "Bottom, Left, Right"
        $EngineQueueSettingFilter.Controls.Add($SizeActionParentIndex)
        $LengthOffsetSizeGroup = $SizeActionParentIndex.Width - $FORM_PADDING_LEFT - $FORM_PADDING_RIGHT
        $ProcessHeaderMethod = New-Object System.Windows.Forms.ToolTip
        $ProcessHeaderMethod.SetToolTip($SizeActionParentIndex, "Applies both to content search and filename search")
        $ProcessHeaderMethod.IsBalloon = $true    
        
        $SettingHandleScript = New-Object System.Windows.Forms.Label
        $SettingHandleScript.Name = "lbFileDateStart"
        $SettingHandleScript.Top = $FORM_PADDING_TOP
        $SettingHandleScript.Text = "File start date:"
        $SettingHandleScript.Left = $FORM_PADDING_LEFT
        $SettingHandleScript.Height = $LABEL_HEIGHT
        $SettingHandleScript.Width = 150
        $SettingHandleScript.AutoEllipsis = $true
        $SettingHandleScript.Anchor = "Bottom, Left"
        $SizeActionParentIndex.Controls.Add($SettingHandleScript)
        $IndexStreamCacheReport = New-Object System.Windows.Forms.ToolTip
        $IndexStreamCacheReport.SetToolTip($SettingHandleScript, "Files will be searched from this date and later. If empty, search will be applied to all files")
        $IndexStreamCacheReport.IsBalloon = $true
    
        $StatusCountTraceLog = Unlock-TypeFolderBuffer
        $script:ThreadFileParam.dpFileDateStart = $StatusCountTraceLog
        $StatusCountTraceLog.Width = $SettingHandleScript.Width
        $StatusCountTraceLog.Top = $SettingHandleScript.Bottom
        $StatusCountTraceLog.Left = $FORM_PADDING_LEFT
        $StatusCountTraceLog.Anchor = "Bottom, Left"
        $SizeActionParentIndex.Controls.Add($StatusCountTraceLog)    
        
        $NameTypeError = New-Object System.Windows.Forms.Label
        $NameTypeError.Name = "lbFileDateEnd"
        $NameTypeError.Top = $FORM_PADDING_TOP
        $NameTypeError.Text = "File end date:"
        $NameTypeError.Left = $SettingHandleScript.Right + $FIELD_MARGIN_RIGHT * 3
        $NameTypeError.Height = $LABEL_HEIGHT
        $NameTypeError.Width = 150
        $NameTypeError.AutoEllipsis = $true
        $NameTypeError.Anchor = "Bottom, Left"
        $SizeActionParentIndex.Controls.Add($NameTypeError)
        $ThreadIdCommandBuffer = New-Object System.Windows.Forms.ToolTip
        $ThreadIdCommandBuffer.SetToolTip($NameTypeError, "Files will be searched to this date and earlier. If empty, search will be applied to all files")
        $ThreadIdCommandBuffer.IsBalloon = $true
    
        $ActionStreamNode = Unlock-TypeFolderBuffer
        $script:ThreadFileParam.dpFileDateEnd = $ActionStreamNode
        $ActionStreamNode.Width = 150
        $ActionStreamNode.Top = $NameTypeError.Bottom
        $ActionStreamNode.Left = $NameTypeError.Left
        $ActionStreamNode.Anchor = "Bottom, Left"
        $SizeActionParentIndex.Controls.Add($ActionStreamNode)    
        
        $OutputColumnId = New-Object System.Windows.Forms.CheckBox
        $script:ThreadFileParam.chbAutoSaveResults = $OutputColumnId
        $OutputColumnId.Name = "chbAutoSaveResults"
        $OutputColumnId.Top = $SizeActionParentIndex.Bottom + $FIELD_MARGIN_BOTTOM
        $OutputColumnId.Left = $FORM_PADDING_LEFT
        $OutputColumnId.Height = $FIELD_HEIGHT
        $OutputColumnId.Width = 115
        $OutputColumnId.Text = "Auto-save results"
        $OutputColumnId.Checked = $false
        $OutputColumnId.Anchor = "Bottom, Left"
        $EngineQueueSettingFilter.Controls.Add($OutputColumnId)    
        $OutputColumnId.Add_CheckedChanged({
                param($s, $e)
       
                $RecordsetReportResult = $s.Parent
                $OptionContextParentLimit = $RecordsetReportResult.Controls["txtAutoSaveResults"]
                $TypeCommandColumnValue = $RecordsetReportResult.Controls["btnAutoSaveResults"]
    
                $OptionContextParentLimit.Visible = $s.Checked
                $TypeCommandColumnValue.Visible = $s.Checked
            })
    
    
        $HandleSourceEngineDriver = New-Object System.Windows.Forms.TextBox
        $script:ThreadFileParam.txtAutoSaveResults = $HandleSourceEngineDriver
        $HandleSourceEngineDriver.Name = "txtAutoSaveResults"
        $HandleSourceEngineDriver.Top = $OutputColumnId.Top
        $HandleSourceEngineDriver.Left = $OutputColumnId.Right + $FIELD_MARGIN_RIGHT
        $HandleSourceEngineDriver.Height = $FIELD_HEIGHT
        $HandleSourceEngineDriver.Width = 195
        $HandleSourceEngineDriver.Visible = $false
        $HandleSourceEngineDriver.Anchor = "Bottom, Left"
        $EngineQueueSettingFilter.Controls.Add($HandleSourceEngineDriver)
    
        $InputCommandStatus = New-Object System.Windows.Forms.Button
        $InputCommandStatus.Name = "btnAutoSaveResults"
        $InputCommandStatus.Text = "..."
        $InputCommandStatus.Top = $HandleSourceEngineDriver.Top - 1
        $InputCommandStatus.Left = $HandleSourceEngineDriver.Right - 2
        $InputCommandStatus.Height = $HandleSourceEngineDriver.Height
        $InputCommandStatus.Width = 23
        $InputCommandStatus.Visible = $false
        $InputCommandStatus.Anchor = "Bottom, Left"
        $EngineQueueSettingFilter.Controls.Add($InputCommandStatus)
        $InputCommandStatus.Add_Click({
                param($s, $e)
                $NodeStreamEngine = New-Object System.Windows.Forms.SaveFileDialog
                $NodeStreamEngine.Filter = "CSV files (*.csv)|*.csv|Text files (*.txt)|*.txt|All files (*.*)|*.*"
                if ($NodeStreamEngine.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
                    $NameIndexToken = $s.Parent
                    $ConfigRecordsetParam = $NameIndexToken.Controls["txtAutoSaveResults"]
                    $ConfigRecordsetParam.Text = $NodeStreamEngine.FileName
                }
            })    
    }
    
    function Initialize-DestinationRowQuery {
        param (
            [string]$encoding
        )
    
        $ModeIdQuery = @{
            "windows-1251" = $true
            "utf-8"        = $false
            "utf-16"       = $false
            "koi8-r"       = $false
        }
    
        $encoding = $encoding.Trim().ToLower()
    
        if ([string]::IsNullOrEmpty($encoding)) { return $ModeIdQuery }
    
        $ContextIndexSourceEngine = Resize-TypeRecordTraceTime -str $encoding
        
        foreach ($ObjectCommandList in $ContextIndexSourceEngine) {
            $QueueProfileInputProcess = Find-CacheValueItemRow -name $ObjectCommandList
            if ($QueueProfileInputProcess.Length -ne 0) { $ModeIdQuery[$QueueProfileInputProcess] = $true }
        }
    
        return $ModeIdQuery
    }
    
    function Step-OutputErrorMessage {
        param (
            [string]$encodings
        )
    
        if (-not $encodings) { 
            $script:ThreadFileParam.chbEncodeWin1251.Checked = $false
            $script:ThreadFileParam.chbEncodeWinUtf8.Checked = $false
            $script:ThreadFileParam.chbEncodeWinUtf16.Checked = $false
            $script:ThreadFileParam.chbEncodeWinKoi8.Checked = $false
            return 
        }
        
        $SourceStatusRowQueue = Initialize-DestinationRowQuery -encoding $encodings
        $script:ThreadFileParam.chbEncodeWin1251.Checked = $SourceStatusRowQueue["windows-1251"]
        $script:ThreadFileParam.chbEncodeWinUtf8.Checked = $SourceStatusRowQueue["utf-8"]
        $script:ThreadFileParam.chbEncodeWinUtf16.Checked = $SourceStatusRowQueue["utf-16"]
        $script:ThreadFileParam.chbEncodeWinKoi8.Checked = $SourceStatusRowQueue["koi8-r"]
    }
    
    function Send-RowConfigProcessCount {
        $ConfigEventSession = @()
    
        if ($script:ThreadFileParam.chbEncodeWin1251.Checked) { $ConfigEventSession += "windows-1251" }
        if ($script:ThreadFileParam.chbEncodeWinUtf8.Checked) { $ConfigEventSession += "utf-8" }
        if ($script:ThreadFileParam.chbEncodeWinUtf16.Checked) { $ConfigEventSession += "utf-16" }
        if ($script:ThreadFileParam.chbEncodeWinKoi8.Checked) { $ConfigEventSession += "koi8-r" }
    
        if ($ConfigEventSession.Length -eq 0) { return "" }
        return $ConfigEventSession -join ", "
    }
    
    function Copy-MethodLevelChild {
        param (
            [hashtable]$params,
            [boolean]$clear = $false
        )
        
        if ($params.ContainsKey('locations')) {
            Exit-TokenNameSourceTask
            Group-NodeStackConfigClient -locations $params.locations | Out-Null
        }
        elseif ($clear) { Exit-TokenNameSourceTask | Out-Null }
        
    
        if ($params.ContainsKey('searchPatterns')) {
            Undo-ParentGroupStatus
            Pop-OptionStatusModeStatus -searchPatterns $params.searchPatterns | Out-Null
        }
        elseif ($clear) { Exit-TokenNameSourceTask | Out-Null }
        
    
        if ($params.ContainsKey('allowedMasks')) { $script:ThreadFileParam.txtAllowedMasks.Text = $params.allowedMasks }
        elseif ($clear) { $script:ThreadFileParam.txtAllowedMasks.Text = "" }
        
        
        if ($params.ContainsKey('excludedMasks')) { $script:ThreadFileParam.txtExcludedMasks.Text = $params.excludedMasks }
        elseif ($clear) { $script:ThreadFileParam.txtExcludedMasks.Text = "" }
        
    
        if ($params.ContainsKey('maxFileSize')) { $script:ThreadFileParam.cbMaxFileSize.Text = $params.maxFileSize }
        elseif ($clear) { $script:ThreadFileParam.cbMaxFileSize.Text = "" }
    
        if ($params.ContainsKey('encodings')) { Step-OutputErrorMessage -encodings $params.encodings }
        elseif ($clear) { Step-OutputErrorMessage -encodings $null }
        
        if ($params.ContainsKey('resultFilePath')) {
            $script:ThreadFileParam.chbAutoSaveResults.Checked = $params.ResultFilePath.Length -gt 0
            $script:ThreadFileParam.txtAutoSaveResults.Text = $params.resultFilePath
        }
        elseif ($clear) {
            $script:ThreadFileParam.chbAutoSaveResults.Checked = $false 
            $script:ThreadFileParam.txtAutoSaveResults.Text = ""
        }
    
        if ($params.ContainsKey('fileDateStart')) { $script:ThreadFileParam.dpFileDateStart.Text = $params.fileDateStart }
        elseif ($clear) { $script:ThreadFileParam.dpFileDateStart.Text = "" }
    
        if ($params.ContainsKey('fileDateEnd')) { $script:ThreadFileParam.dpFileDateEnd.Text = $params.fileDateEnd }
        elseif ($clear) { $script:ThreadFileParam.dpFileDateEnd.Text = "" }
    }
}

$script:SettingFormatDate["755f9252-ae2a-4d77-bff4-75f09bb87e04"] = {
    
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["c2ad8ad7-2cc3-42ad-81ca-31cf06349265"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["c07e4384-6f66-440c-b7ed-54b7a5edfcbf"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["5f50eb87-8c53-4cf5-a550-08f45019b4f9"]
    
    $script:FilterRecordsetValue = $null
    
    $script:ProfileTimeEventRecordset = [hashtable]::Synchronized(@{
            params            = $null
            setStatusText     = ""
            resultsQueue      = [System.Collections.Queue]::Synchronized((New-Object System.Collections.Queue))
            hasError          = $null
            searchJustStarted = $false
            searchStopped     = $false
            isDebug           = $false
            resume            = $false
        })
    
    function New-CountFileSettingMessage {
        param(
            [hashtable]$params,
            [boolean]$resume
        )
    
        Split-ColumnCountContextStream | Out-Null
    
        $StackDestinationKey = [runspacefactory]::CreateRunspace()
        $StackDestinationKey.ApartmentState = "STA"
        $StackDestinationKey.ThreadOptions = "ReuseThread"
        $StackDestinationKey.Open()
    
        $FieldSourceHandleRange = [powershell]::Create()
        $FieldSourceHandleRange.Runspace = $StackDestinationKey
    
        $script:QueueNodeConfig.ps = $FieldSourceHandleRange
        $script:QueueNodeConfig.rs = $StackDestinationKey
    
        $DateParentNameLog = Stop-ChildVersionMethod
    
        $null = $FieldSourceHandleRange.AddScript($DateParentNameLog).Invoke()
        $FieldSourceHandleRange.Commands.Clear()
    
        $script:ProfileTimeEventRecordset.params = $params
        $script:ProfileTimeEventRecordset.setStatusText = ""
        $script:ProfileTimeEventRecordset.resultsQueue = [System.Collections.Queue]::Synchronized((New-Object System.Collections.Queue))
        $script:ProfileTimeEventRecordset.hasError = $null
        $script:ProfileTimeEventRecordset.searchJustStarted = $false
        $script:ProfileTimeEventRecordset.searchStopped = $false
        $script:ProfileTimeEventRecordset.isDebug = Lock-ValueSettingPath
        $script:ProfileTimeEventRecordset.resume = $resume
    
        $OptionIndexSizeCommand = Lock-GroupKeyVersion
        $null = $FieldSourceHandleRange.AddScript($OptionIndexSizeCommand).AddArgument($script:ProfileTimeEventRecordset) 
    
        $FieldSourceHandleRange.BeginInvoke()
    
        $script:FilterRecordsetValue = New-Object System.Windows.Forms.Timer
        $script:FilterRecordsetValue.Interval = 200 
        $script:FilterRecordsetValue.Start()
    
        $IndexRecordIndexCache = Add-PathLevelLog
        $script:FilterRecordsetValue.Add_Tick($IndexRecordIndexCache)
                    
             
    
    }
    
    function Lock-GroupKeyVersion {
        return (Get-Command -Name Exit-QueryCacheTable | Select-Object -ExpandProperty Definition)
    }
    
    function Exit-QueryCacheTable {
        param ([System.Collections.IDictionary]$context)
        
        $script:ProfileTimeEventRecordset = $context
    
        if ( $script:ProfileTimeEventRecordset.isDebug ) { $DebugPreference = 'Continue' }    
    
        Invoke-ConfigIndexGroupDestination "***************************** Start-InRunspace *****************************"
        try {
            Invoke-ConfigIndexGroupDestination "Runspace start"
    
            $KeyOffsetFolderHandle = @{}
            foreach ($TypeKeyStream in $script:ProfileTimeEventRecordset.params.Keys) {
                $KeyOffsetFolderHandle[$TypeKeyStream] = $script:ProfileTimeEventRecordset.params[$TypeKeyStream]
            }
    
            $KeyOffsetFolderHandle.setStatusText = {
                param([string]$text)
                $script:ProfileTimeEventRecordset.setStatusText = $text
            } 
            $KeyOffsetFolderHandle.addToResult = {
                param([System.Collections.Specialized.OrderedDictionary]$values)
                $script:ProfileTimeEventRecordset.resultsQueue.Enqueue($values)
            }
            $KeyOffsetFolderHandle.onError = {
                param([string]$err)
                $script:ProfileTimeEventRecordset.hasError = $err
            } 
            $KeyOffsetFolderHandle.onSearchStart = {
                $script:ProfileTimeEventRecordset.searchJustStarted = $true
            } 
            $KeyOffsetFolderHandle.onSearchStop = {
                param ([string]$msg)
                $script:ProfileTimeEventRecordset.searchStopped = $msg
            }
    
            Copy-FolderTraceDestinationFile -searchParams $KeyOffsetFolderHandle -resume $script:ProfileTimeEventRecordset.resume | Out-Null
            Invoke-ConfigIndexGroupDestination "Runspace end"
        }
        catch {
            Hide-ScriptLevelDestination $_
        }
        finally {
            Invoke-ConfigIndexGroupDestination "----------------------------- Runspace finished ----------------------------"
        }
    
            
    }
    function Add-PathLevelLog {
        return {
            if ($script:ProfileTimeEventRecordset.searchJustStarted) { 
                $script:ProfileTimeEventRecordset.searchJustStarted = $false
                Unlock-LimitTableMessageError | Out-Null
            }
    
            if ($script:ProfileTimeEventRecordset.setStatusText) { Reset-ParentScriptChild $script:ProfileTimeEventRecordset.setStatusText | Out-Null }
                    
            if (($script:ProfileTimeEventRecordset.resultsQueue.Count) -gt 0) {
                while ($script:ProfileTimeEventRecordset.resultsQueue.Count -gt 0) {
                    $ClientSourceKey = $script:ProfileTimeEventRecordset.resultsQueue.Dequeue()
                    Remove-OptionConfigLengthOffset -resultFilePath $script:ProfileTimeEventRecordset.params.resultFilePath -values $ClientSourceKey | Out-Null
                }
            }
    
            if ($script:ProfileTimeEventRecordset.hasError) {
                $FormatResultChild = $script:ProfileTimeEventRecordset.hasError
                $script:ProfileTimeEventRecordset.hasError = $null
                $script:FilterRecordsetValue.Stop()
                Read-IndexLevelLog $FormatResultChild
            }
    
            if ($script:ProfileTimeEventRecordset.searchStopped -ne $false) {
                $script:FilterRecordsetValue.Stop()
                $CountScriptContext = $script:ProfileTimeEventRecordset.searchStopped
                $script:ProfileTimeEventRecordset.searchStopped = $false
                Skip-PatternKeyFlag -msg $CountScriptContext | Out-Null
            }
        }
    }
    
    function Split-ColumnCountContextStream {
        if ($null -ne $script:QueueNodeConfig.ps) { 
            $script:QueueNodeConfig.ps.Dispose() 
            $script:QueueNodeConfig.ps = $null
        }
    
        if ($null -ne $script:QueueNodeConfig.rs) {
            $script:QueueNodeConfig.rs.Dispose()
            $script:QueueNodeConfig.rs = $null
        }
    }
    
    function Stop-ChildVersionMethod {
        $FilterOptionError = $PSVersionTable.PSVersion
        
        $PatternTraceLimitArray = $null
    
        if ($FilterOptionError.Major -lt 3 ) {         
            $PatternTraceLimitArray = Get-Command -CommandType Function | Where-Object { $_.Name -cmatch '^[A-Z][a-zA-Z0-9]+-[A-Z][a-zA-Z0-9]+$' -and $_.Name -ne "Get-Verb" } 
        }
        else {        
            $PatternTraceLimitArray = Get-Command -ListImported -CommandType Function | Where-Object { $_.Name -cmatch '^[A-Z][a-zA-Z0-9]+-[A-Z][a-zA-Z0-9]+$' -and $_.Name -ne "Get-Verb" -and -not $_.Source } 
        }
    
        $IdConfigTrace = @()
        foreach ($NodeOptionEntry in $PatternTraceLimitArray) {
            $IdConfigTrace += "function $($NodeOptionEntry.Name) {" + $NodeOptionEntry.Definition + "}"
        }
    
        return ($IdConfigTrace -join "`n`n")
    }
}

$script:SettingFormatDate["b590aec9-6938-4416-be62-79e73e94a599"] = {
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["2b989605-9c63-4479-bbf5-7ea32071f8d0"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["831b5244-c2a9-464b-894c-bd8cf8a5ecdf"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["1187ffc7-14ee-4a31-ac4d-47b8a0467d20"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["d2df1254-0b52-4673-b437-829498abdfe7"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["755f9252-ae2a-4d77-bff4-75f09bb87e04"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["4a4aea57-afa7-4d45-8793-dfd883af5df1"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["f83d8375-344b-449f-a0da-e7ad6ae34af9"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["24da8920-6eee-45c7-af34-76ae544f6cc2"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["cd18ce6c-4171-49a3-bff5-1c569ef5615c"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["c2ad8ad7-2cc3-42ad-81ca-31cf06349265"] 
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["15bf762b-e394-48d9-8da8-0906f87e584c"] 
    . ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["988f3d39-a928-4d74-9f8a-a91f5c6873ef"]
    
    
    $script:ThreadFileParam = [hashtable]::Synchronized(@{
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
    
    $script:HeaderTypeIndex = $null
    
    
    function Select-TableRowLengthRange {
        param (
            [hashTable]$baseParams
        )
            
        $form = New-Object System.Windows.Forms.Form
        $script:ThreadFileParam.form = $form
        $form.Name = "form"
        $form.Text = "$($script:TokenListStatus) v.$($script:PathFilterChildTime)"
        $form.Width = 950
        $form.Height = 770
        $form.MinimumSize = '450,550'
        $form.StartPosition = "CenterScreen"
        
        $form.Add_FormClosing({
                if ($script:ResultEngineFlag.state -eq "exit" ) {                 
                    $_.Cancel = $true
                    return 
                } 
    
                if ($script:ResultEngineFlag.state -ne "running") { 
                    if (-not $script:ResultEngineFlag.session.unsaved) {
                        Split-ColumnCountContextStream
                        return 
                    }
                    $HandleSizeEvent = [System.Windows.Forms.MessageBox]::Show(
                        "You have unsaved session. Close application?",
                        "Confirm Exit",
                        [System.Windows.Forms.MessageBoxButtons]::YesNo,
                        [System.Windows.Forms.MessageBoxIcon]::Warning
                    ) 
    
                    if ($HandleSizeEvent -eq [System.Windows.Forms.DialogResult]::No) { $_.Cancel = $true } 
                    return 
                } 
    
                $HandleSizeEvent = [System.Windows.Forms.MessageBox]::Show(
                    "Search is in progress. Cancel search and close application?",
                    "Confirm Exit",
                    [System.Windows.Forms.MessageBoxButtons]::YesNo,
                    [System.Windows.Forms.MessageBoxIcon]::Warning
                ) 
    
                if ($HandleSizeEvent -eq [System.Windows.Forms.DialogResult]::No) {
                    $_.Cancel = $true 
                    return
                } 
                 
    
                $script:ResultEngineFlag.state = "exit" 
                $_.Cancel = $true
    
                    
                $script:ThreadFileParam.overlayPanel.Visible = $true
    
                $script:ThreadFileParam.btnStop.Enabled = $false
                $script:ThreadFileParam.btnStop.Text = "Stopping..."
                $script:ThreadFileParam.form.Enabled = $false
    
                $script:HeaderTypeIndex = New-Object System.Windows.Forms.Timer
                $script:HeaderTypeIndex.Interval = 200 
                $script:HeaderTypeIndex.Start()
    
                $script:HeaderTypeIndex.Add_Tick({
                        if ($script:QueueNodeConfig.ps.InvocationStateInfo.State -ne 'Running' -and $script:HeaderTypeIndex.Enabled) {
                            $script:HeaderTypeIndex.Stop()
                            $script:ThreadFileParam.btnStop.Text = "Stopped..."
                            Split-ColumnCountContextStream
                            $script:ThreadFileParam.form.Dispose()
                        }
                    })
                
            })
        
    
        
        $CountBufferModeDate = New-Object System.Windows.Forms.TabControl
        $script:ThreadFileParam.tabControl = $CountBufferModeDate
        $CountBufferModeDate.Name = "tabControl"
        $CountBufferModeDate.width = $form.ClientSize.Width
        $CountBufferModeDate.Height = $form.ClientSize.Height - 80
        $CountBufferModeDate.Location = "0,10"
        $CountBufferModeDate.SizeMode = 'Fixed'
        $CountBufferModeDate.Anchor = "Top, Bottom, Left, Right"
        $form.Controls.Add($CountBufferModeDate)
        [void]$form.Handle 
        [void]$CountBufferModeDate.Handle 
    
        Submit-StackEngineIndex -baseParams $baseParams `
            -form $form `
            -tabControl $CountBufferModeDate | Out-Null
            
        Start-DateMethodTargetKey -form $form -tabControl $CountBufferModeDate | Out-Null
        
              
        $DriverThreadBuffer = New-Object System.Windows.Forms.StatusStrip
        $DriverThreadBuffer.Name = "statusStrip"
        
        $OutputIndexIdLog = New-Object System.Windows.Forms.ToolStripStatusLabel
        $script:ThreadFileParam.txtStatusBar = $OutputIndexIdLog
        $OutputIndexIdLog.Name = "txtStatusBar"
        $OutputIndexIdLog.Text = "Ready" 
        $OutputIndexIdLog.BackColor = [System.Drawing.Color]::LightGray
        $OutputIndexIdLog.Spring = $true 
        $OutputIndexIdLog.TextAlign = 'MiddleLeft'
        $DriverThreadBuffer.Items.Add($OutputIndexIdLog) | Out-Null
        $form.Controls.Add($DriverThreadBuffer)
            
        $CellArraySession = New-Object System.Windows.Forms.Button
        $script:ThreadFileParam.btnSearch = $CellArraySession
        $CellArraySession.Name = "btnSearch"
        $CellArraySession.Text = "Start new Search"
        $CellArraySession.Top = $form.ClientSize.Height - 30 - $FORM_PADDING_BOTTOM - $OutputIndexIdLog.Height
        $CellArraySession.Left = $form.ClientSize.Width - 110 - $FORM_PADDING_RIGHT
        $CellArraySession.Size = '110,30'
        $CellArraySession.Anchor = "Right, Bottom"
        $CellArraySession.Tag = $baseParams 
        $CellArraySession.Add_Click({ 
                param($s, $e)
                $InputMessageHeaderOption = $s.Tag
                $script:ThreadFileParam.txtStatusBar.Text = "Starting new search..."
                Rename-PathReportEngineCache -form $form -baseParams $InputMessageHeaderOption | Out-Null 
            })
        $form.Controls.Add($CellArraySession)    
        
        $EventTableFieldLimit = New-Object System.Windows.Forms.Button
        $script:ThreadFileParam.btnStop = $EventTableFieldLimit
        $EventTableFieldLimit.Name = "btnStop"
        $EventTableFieldLimit.Text = "Stop Search"
        $EventTableFieldLimit.Top = $CellArraySession.Top
        $EventTableFieldLimit.Left = $CellArraySession.Left
        $EventTableFieldLimit.Height = $CellArraySession.Height
        $EventTableFieldLimit.Width = $CellArraySession.Width
        $EventTableFieldLimit.Anchor = "Right, Bottom"
        $EventTableFieldLimit.Visible = $false
        $EventTableFieldLimit.Add_Click({ 
                $script:ThreadFileParam.btnStop.Enabled = $false
                $script:ThreadFileParam.btnStop.Text = "Stopping..."
                $script:ResultEngineFlag.state = "stopped" 
            })
        $form.Controls.Add($EventTableFieldLimit)    
        
        $LimitProfileObject = New-Object System.Windows.Forms.Button
        $script:ThreadFileParam.btnResume = $LimitProfileObject
        $LimitProfileObject.Name = "btnResume"
        $LimitProfileObject.Text = "Resume Search"
        $LimitProfileObject.Top = $EventTableFieldLimit.Top
        $LimitProfileObject.Height = $EventTableFieldLimit.Height
        $LimitProfileObject.Width = $EventTableFieldLimit.Width
        $LimitProfileObject.Left = $EventTableFieldLimit.Left
        $LimitProfileObject.Anchor = "Right, Bottom"
        $LimitProfileObject.Visible = $false
        $LimitProfileObject.Tag = $baseParams 
        $LimitProfileObject.Add_Click({ 
                param($s, $e)
                $EngineModeChildStatus = $s.Tag
                $script:ThreadFileParam.txtStatusBar.Text = "Resuming search from $($script:ResultEngineFlag.session.filePath)"
                Rename-PathReportEngineCache -form $form -baseParams $EngineModeChildStatus -resume $true | Out-Null 
            })
        $form.Controls.Add($LimitProfileObject)    
        
        $DestinationFileField = New-Object System.Windows.Forms.Button
        $script:ThreadFileParam.btnSaveSession = $DestinationFileField
        $DestinationFileField.Name = "btnSaveSession"
        $DestinationFileField.Text = "Save session"
        $DestinationFileField.Top = $CellArraySession.Top
        $DestinationFileField.Left = $FORM_PADDING_LEFT
        $DestinationFileField.Height = $CellArraySession.Height
        $DestinationFileField.Width = 85
        $DestinationFileField.Anchor = "Left, Bottom"
        $DestinationFileField.Add_Click({ 
                Switch-EngineRecordsetConfig
            })
        $form.Controls.Add($DestinationFileField)    
        
        $RowRangeLimitType = New-Object System.Windows.Forms.Button
        $script:ThreadFileParam.btnLoadSession = $RowRangeLimitType
        $RowRangeLimitType.Name = "btnLoadSession"
        $RowRangeLimitType.Text = "Load session"
        $RowRangeLimitType.Top = $DestinationFileField.Top
        $RowRangeLimitType.Left = $DestinationFileField.Right + $FIELD_MARGIN_RIGHT
        $RowRangeLimitType.Height = $DestinationFileField.Height
        $RowRangeLimitType.Width = 85
        $RowRangeLimitType.Anchor = "Left, Bottom"
        $RowRangeLimitType.Add_Click({ 
                if ($script:ResultEngineFlag.session.unsaved) {
                    $ProfileListReport = [System.Windows.Forms.MessageBox]::Show(
                        "You have unsaved session. Loading session will override your current session.`r`nDo you want to continue?",
                        "Confirm Exit",
                        [System.Windows.Forms.MessageBoxButtons]::YesNo,
                        [System.Windows.Forms.MessageBoxIcon]::Warning
                    ) 
    
                    if ($ProfileListReport -ne [System.Windows.Forms.DialogResult]::Yes) { return } 
                }
    
                Compress-DateProfileGroup
            })
        $form.Controls.Add($RowRangeLimitType)    
        
        $ParamParentRowGroup = New-Object Windows.Forms.Panel
        $script:ThreadFileParam.overlayPanel = $ParamParentRowGroup
        $ParamParentRowGroup.BackColor = [System.Drawing.Color]::DarkGray
        $ParamParentRowGroup.Dock = 'Fill'
        $ParamParentRowGroup.Visible = $false
        $form.Controls.Add($ParamParentRowGroup)
        $form.Controls.SetChildIndex($ParamParentRowGroup, 0)  
    
        $StatusCommandTaskRecord = New-Object System.Windows.Forms.Label
        $StatusCommandTaskRecord.Text = "Please wait, form is closing..."
        $StatusCommandTaskRecord.ForeColor = [System.Drawing.Color]::White
        $StatusCommandTaskRecord.Font = New-Object System.Drawing.Font($form.Font.FontFamily, 24, $form.Font.Style)
        $StatusCommandTaskRecord.AutoSize = $true
        $StatusCommandTaskRecord.Top = 50
        $StatusCommandTaskRecord.Left = 50
        $ParamParentRowGroup.Controls.Add($StatusCommandTaskRecord)    
    
        return $form
    }
    
    function Rename-PathReportEngineCache {
        param (
            [System.Windows.Forms.Form]$form,
            [hashTable]$baseParams,
            [boolean]$resume
        )
    
        $RangeMethodClientFolder = $script:ThreadFileParam.gridLocations
        $ContextStateSession = $script:ThreadFileParam.gridSearchPatterns
        $RecordsetStackSourceLock = $script:ThreadFileParam.txtAllowedMasks
        $TaskMessageTimeStatus = $script:ThreadFileParam.txtExcludedMasks
        $IdFileChild = $script:ThreadFileParam.cbMaxFileSize
        $RowRangeRecord = $script:ThreadFileParam.chbAutoSaveResults
        $StateListIndex = $script:ThreadFileParam.txtAutoSaveResults
        $LengthIndexChild = $script:ThreadFileParam.dpFileDateStart
        $GroupFolderOption = $script:ThreadFileParam.dpFileDateEnd
    
        $EventValueListToken = ""
        if ($RowRangeRecord.Checked) {
            $EventValueListToken = $StateListIndex.Text.Trim()
        }
    
        $ListScriptEngineObject = @{}    
        foreach ($DriverEngineKeyCount in $baseParams.Keys) {
            $ListScriptEngineObject[$DriverEngineKeyCount] = $baseParams[$DriverEngineKeyCount]
        }
    
        $ListScriptEngineObject.appContext = $script:ResultEngineFlag
        $ListScriptEngineObject.locations = Open-CellFormatObject -grid $RangeMethodClientFolder -filterColumn "Selected"
        $ListScriptEngineObject.searchPatterns = Open-CellFormatObject -grid $ContextStateSession -filterColumn "Selected"
        $ListScriptEngineObject.allowedMasks = [string]$RecordsetStackSourceLock.Text
        $ListScriptEngineObject.excludedMasks = [string]$TaskMessageTimeStatus.Text
        $ListScriptEngineObject.maxFileSize = [string]$IdFileChild.Text
        $ListScriptEngineObject.encodings = Select-EngineDriverCount -form $form
        $ListScriptEngineObject.resultFilePath = $EventValueListToken
        $ListScriptEngineObject.fileDateStart = $LengthIndexChild.Text
        $ListScriptEngineObject.fileDateEnd = $GroupFolderOption.Text
        $ListScriptEngineObject.keepResults = $false
            
        $ListScriptEngineObject.setStatusText = $null
        $ListScriptEngineObject.onError = $null
        $ListScriptEngineObject.onSearchStart = $null 
        $ListScriptEngineObject.onSearchStop = $null
        $ListScriptEngineObject.addToResult = $null
    
        $ColumnIndexTrace = Mount-FlagCommandStatus -params $ListScriptEngineObject
        if ($ColumnIndexTrace) {
            Read-IndexLevelLog $ColumnIndexTrace
            return 
        }
    
        $ObjectSettingLog = Sync-DestinationStatusType -params $ListScriptEngineObject
    
        $SettingTimeEngineDestination = Read-FormatFilterItemTime -resume $resume
        if ($null -eq $SettingTimeEngineDestination ) { return }
        
        $ObjectSettingLog.keepResults = $SettingTimeEngineDestination
            
        $ColumnIndexTrace = Open-DataContextProfile -searchParams $ObjectSettingLog
        if ($ColumnIndexTrace) {
            Read-IndexLevelLog $ColumnIndexTrace
            return 
        }
    
        Close-ErrorPathLogReport -val $true | Out-Null
        New-CountFileSettingMessage -params $ObjectSettingLog -resume $resume | Out-Null
    }
    
    
}

$script:SettingFormatDate["b156b387-1286-401e-b292-d2772bd1cf18"] = {
    function Switch-DateTokenFilter {
        param (
            [hashtable]$params
        )
    
        Write-Host "$($script:TokenListStatus) v$($script:PathFilterChildTime)"
    
        $params.onError = Read-OptionModeDestinationHeader
        $params.onSearchStart = Sync-ConfigStreamProfile
        $params.onSearchStop = Rename-FileOffsetList
        $params.addToResult = Format-LevelGroupDestinationFormat 
        $params.setStatusText = Save-NodeSourceSession
    
        $ParentLengthParam = Mount-FlagCommandStatus -params $params
        if ($ParentLengthParam) {
            &$params.onError $ParentLengthParam
            return
        }
    
        $TypeModeCommandParam = Sync-DestinationStatusType -params $params
    
        $ParentLengthParam = Open-DataContextProfile -searchParams $TypeModeCommandParam
    
        if ($ParentLengthParam) {
            &$params.onError $ParentLengthParam
            return
        }
        
        Copy-FolderTraceDestinationFile -searchParams $TypeModeCommandParam | Out-Null
    }
}



$script:TokenListStatus = "Regexp Search Tool"
$script:PathFilterChildTime = "1.4.39"

Set-StrictMode -Version 2

. ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["1646e008-68e1-4d5e-98f6-cf77399f7ee7"]
. ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["c2ad8ad7-2cc3-42ad-81ca-31cf06349265"]
. ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["0dae5ace-8836-4cdc-beb1-d306c8f8a1e2"]
. ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["b156b387-1286-401e-b292-d2772bd1cf18"]
. ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["b590aec9-6938-4416-be62-79e73e94a599"]
. ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["aed65dde-3162-40ad-b88f-3dedb785dce7"]
. ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["cb273069-3de3-4e40-abbc-fd99a7e4a8f9"]
. ($ExecutionContext.SessionState.PSVariable.GetValue("SettingFormatDate"))["a8fb6907-354a-45c2-b1ce-d0ba6ba39ad4"]


$script:ResultEngineFlag = [hashtable]::Synchronized(@{        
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

$script:QueueNodeConfig = [hashtable]::Synchronized(@{
        ps = $null
        rs = $null
    })

$script:DestinationPatternItemHandle = $false

function Resize-RecordValueTargetStack {
    param (
        [boolean]$gui
    )

    if (-not $gui) { $script:DestinationPatternItemHandle = $true }

    Lock-ValueConfigClient -gui $gui | Out-Null
    $SizeRangeStateEntry = $script:ResultEngineFlag

    $EngineFieldTypeProfile = @{
        appContext        = $SizeRangeStateEntry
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
        $form = Select-TableRowLengthRange -baseParams $EngineFieldTypeProfile 
        Copy-MethodLevelChild -params $EngineFieldTypeProfile
        [System.Windows.Forms.Application]::Run($form)
    }
    else {
        Switch-DateTokenFilter -params $EngineFieldTypeProfile
    }

    Redo-MethodStatusChild $SizeRangeStateEntry
    Step-StatusOptionEngineArray $SizeRangeStateEntry
    Clear-ObjectTracePath $SizeRangeStateEntry
}

Resize-RecordValueTargetStack -gui $gui
