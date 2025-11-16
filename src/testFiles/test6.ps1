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


$script:__PS_BUNDLER_MODULES__ = @{}


$script:__PS_BUNDLER_MODULES__["0a3febec-bbee-489b-9618-f1463899439e"] = {
    
    function Get-HostShares {
        param (
            [string]$hostName
        )
    
        try {
            $output = net view "\\$hostName" /All 2>$null
    
            $shares = @()
            $parsing = $false
            foreach ($line in $output) {
                if ($line -match '^---+$') {
                    $parsing = $true
                    continue
                }
    
                if (-not $parsing) { continue }
    
                $line = $line.Trim()
                if ([string]::IsNullOrEmpty($line)) { continue }
                
                $parts = $line -split '\s{2,}'
            
                if ($parts.Length -lt 2) { continue }
                $name = $parts[0]
                $shares += $name
            }
    
            return , $shares
        }
        catch {
            return ,@()
        }
    }
    
    function Get-HostSharedFoldersPath {
        param (
            [string]$hostName
        )
    
        $shares = Get-HostShares $hostName
        $result = @()
        foreach ($share in $shares) {
            $result += "\\$hostName\$share"
        }
        if ($result.Count -gt 0) { $result += "\\$hostName\dfs" }
    
        return , $result
    }
    
    function Invoke-NetUse {
        param(
            [string]$path,
            [string]$username,
            [string]$pass
        )
    
        $output = (net use $path /user:$username $pass 2>&1)
    
        $lines = $output -split "`r?`n"
        foreach ($line in $lines) {
            if ($line -match '\b(\d{2,4})\b') {
                return [int]$Matches[1]
            }
        }
    
        return 0
    }
}

$script:__PS_BUNDLER_MODULES__["070770c6-32ea-419d-9a04-23052da2d74c"] = {
    
    
    function Get-UniqueStringValuesArray {
        param (
            [string[]]$Arr
        )   
    
        if (-not $Arr) { return ,@() }
    
        $dict = New-Object System.Collections.Specialized.OrderedDictionary
        foreach ($str in $Arr) {
            if ($dict.Contains($str)) { continue }        
            $dict[$str] = $true
        }
        return $dict.Keys
    }
    
    function Convert-HashtableToPSObject {
        param (
            $hash 
        )
        $result = New-Object PSObject
        foreach ($key in $hash.Keys) {
            $result | Add-Member -MemberType NoteProperty -Name $key -Value $hash[$key]
        }
        return $result
    }
}

$script:__PS_BUNDLER_MODULES__["195f7b49-a5d1-4eea-a36a-5d5c4ea777f7"] = {
    
    function Show-Error {
        param ([string] $msg)
        Add-Type -AssemblyName System.Windows.Forms
        [void][System.Windows.Forms.MessageBox]::Show($script:GUI_CONTROLS.form, $msg, "Error", [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Error)
    }
    
    function Show-Info {
        param ([string] $msg)
        Add-Type -AssemblyName System.Windows.Forms
        [void][System.Windows.Forms.MessageBox]::Show($script:GUI_CONTROLS.form, $msg, "Info", [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Information)
    }
}

$script:__PS_BUNDLER_MODULES__["c07e4384-6f66-440c-b7ed-54b7a5edfcbf"] = {
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["070770c6-32ea-419d-9a04-23052da2d74c"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["195f7b49-a5d1-4eea-a36a-5d5c4ea777f7"]
    
    function Test-FileNameMaskMatch {
        param (
            [string]$fileName,
            [string]$extension,
            [string[]]$masks
        )
    
        $fileName = $fileName.ToLower()
    
        if ($extension -eq "") { $fileName = $fileName + "." }
    
        foreach ($mask in $masks) {
            if ($fileName -like $mask) { return $true }
        }
    
        return $false
    }
    
    
    function Open-FileFolder {
        param (
            [string]$filePath
        )
    
        try {
            if ([string]::IsNullOrEmpty($filePath)) { return }
    
            if (-not (Test-Path -LiteralPath $filePath)) {
                Show-Error "File no exists: $filePath"
                return
            }
    
            Start-Process explorer.exe -ArgumentList "/select,`"$filePath`""
        }
        catch {
            Show-Error "Failed to open file folder: $filePath"
        }
    }
    
    function Open-FileView {
        param (
            [string]$filePath
        )
    
        try {
            if ([string]::IsNullOrEmpty($filePath)) { return }
    
            if (-not (Test-Path -LiteralPath $filePath)) {
                Show-Error "File no exists: $filePath"
                return
            }
    
            $ext = [System.IO.Path]::GetExtension($filePath).ToLower()
    
        
            $openWithDefault = @(
                '.doc', '.docx', ".docm", '.xls', '.xlsx', '.xlsm', '.ppt', '.pptx', '.msg', '.rtf',          
                '.mdb', '.accdb',                                                                             
                '.pdf',                                                                                       
                '.jpg', '.jpeg', '.png', '.bmp', '.gif', '.tiff', '.tif', '.tga', '.svg', '.webp', '.ico',    
                '.zip', '.rar', '.7z', '.tar', '.gz', '.bz2'                                                  
            )
    
            if ($openWithDefault -contains $ext) {
                Start-Process $filePath
            }
            else {
                Start-Process -FilePath "notepad.exe" -ArgumentList "`"$filePath`""
            }
        }
        catch {
            Show-Error "Failed to open file: $filePath"
        }
    }
    
    function Copy-FilesToClipboard {
        param (
            [System.Collections.Specialized.StringCollection]$fileList
        )
    
        [System.Windows.Forms.Clipboard]::SetFileDropList($fileList)
    }
    
    function Copy-FileWithFullPath {
        param(
            [string]$SourceFile,
            [string]$DestRoot
        )
    
        try {
            if (-not (Test-Path $SourceFile)) { 
                return "File not found." 
            }
            
            $relativePath = $SourceFile -replace ":", ""
            
            if ($relativePath -like "\\*") {
                $relativePath = $relativePath.TrimStart("\")
            }
    
            $destFile = Join-Path $DestRoot $relativePath
    
            $destDir = Split-Path $destFile -Parent
            if (-not (Test-Path $destDir)) {
                New-Item -ItemType Directory -Path $destDir -Force | Out-Null
            }
    
            Copy-Item -Path $SourceFile -Destination $destFile -Force | Out-Null
            return $null
        }
        catch {
            return $_.Exception.Message
        }
    }
    
    function Add-ContentToFileSafely {
        param(
            [string]$Path,
            [string]$Value,
            [string]$Encoding = "utf8",
            [int]$MaxRetries = 5,
            [int]$DelayMs = 100
        )
    
        for ($i = 0; $i -lt $MaxRetries; $i++) {
            try {
                Add-Content -Path $Path -Value $Value -Encoding $Encoding
                return 
            }
            catch {
                if ($i -eq $MaxRetries - 1) { throw }
                Start-Sleep -Milliseconds $DelayMs
            }
        }
    }
    
    function Add-ValueToResultFile {
        param (
            [string]$savePath,
            $values 
        )
    
        if ([string]::IsNullOrEmpty($savePath)) { return }
    
        try {
            $object = Convert-HashtableToPSObject $values
            $csvLines = @($object | ConvertTo-Csv -NoTypeInformation -Delimiter ";")
    
            if ($csvLines.Length -gt 1) {            
                Add-ContentToFileSafely -Path $savePath -Value $csvLines[1] -Encoding utf8 | Out-Null
            }
        }
        catch {
            Write-DebugErrorLog $_
        }
    }
    
    function Test-DirInPath($filePath, $dirPath) {
        if (-not $dirPath.EndsWith('\')) { $dirPath += '\' }
        $isPart = $filePath.StartsWith($dirPath, [StringComparison]::OrdinalIgnoreCase)
        return $isPart
    }
    
    function Test-DirIsFileParent($filePath, $dirPath) {
        if ($dirPath.EndsWith('\') -and $dirPath.Length -gt 3) { $dirPath = $dirPath.TrimEnd('\') } 
        $fileParent = Split-Path $filePath -Parent
        return $fileParent.Equals($dirPath, [System.StringComparison]::OrdinalIgnoreCase)
    }
    
    
    function Write-Log {
        param (
            [string]$msg,
            [string]$logFile = "log.txt",
            [string]$type = "Info"
        )
    
        $curDateTime = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
        $output = "$curDateTime" + ": " + "$msg"
        
        if ($script:LOG_TO_SCREEN) {
            $color = "White"
            if ($type -eq "Error") { $color = "Red" }
            elseif ($type -eq "Warning") { $color = "Yellow" }
            elseif ($type -eq "Info") { $color = "Cyan" }
            
            Write-Host $output -ForegroundColor $Color
        }
        else {
            Add-Content -Path $logFile -Value $output
        }
    }
    
    function Write-DebugLog {
        param (
            [string]$msg,
            [string]$logFile = "log.txt"
        )
        $isDebug = Get-IsDebug
        if (-not $isDebug) { return }
    
        Write-Log -msg $msg -logFile $logFile -type "Info"
    }
    
    function Write-DebugErrorLog {
        param (
            [System.Management.Automation.ErrorRecord]$err,
            [string]$prefix = "Error:",
            [string]$logFile = "log.txt"
        )
    
        $isDebug = Get-IsDebug
        if (-not $isDebug) { return }
    
        $msg = Get-ErrorText -err $err -prefix $prefix
        Write-Log -msg $msg -logFile $logFile -type "Error"
        
    }
    
    function Get-IsDebug {
        return ($DebugPreference -eq 'Continue' -or $DebugPreference -eq 'Inquire' -or $DebugPreference -eq 'Stop')
    }
    
    
}

$script:__PS_BUNDLER_MODULES__["cd18ce6c-4171-49a3-bff5-1c569ef5615c"] = {
    function Search-ByRegexpPattern {
        param (
            [string]$text,
            [string]$pattern
        )
        if ($pattern -eq "") { return $null }
        try {
            $resultMatches = [regex]::Matches($text, $pattern, [System.Text.RegularExpressions.RegexOptions]::IgnoreCase -bor [System.Text.RegularExpressions.RegexOptions]::Multiline) 
            return $resultMatches
        }
        catch {
            return $null
        }
    }
    
    function Test-RegexPattern {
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
    
    function Convert-ToInt {
        param (
            [string]$str
        )
        
        [int]$result = 0
        if ([int]::TryParse($str, [ref]$result)) { return $result }
        else { return $null }
    }
    
    function Convert-ToLong {
        param (
            [string]$str
        )
        
        [long]$result = 0
        if ([long]::TryParse($str, [ref]$result)) { return $result }
        else { return $null }
    }
    
    function Convert-ToBoolean {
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
    
    function Convert-ToDateTime {
        param (
            [object]$val
        )
    
        if (-not $val) { return $null }
    
        if ($val -is [datetime]) { return $val }
    
        try {
            if ($val -match '^\d{4}$') { $val = "$val-01-01" }
            
            $dt = [datetime]::Parse($val)
            if ($dt.Year -ge 1900 -and $dt.Year -le 2999) { return $dt }
            else { return $null }
        }
        catch {
            return $null
        }
    }
    
    function Convert-ToBytes {
        param (
            [string]$size
        )
    
        $multipliers = @{
            B  = 1
            KB = 1KB
            MB = 1MB
            GB = 1GB
            TB = 1TB
        }
    
        $size = $size.Trim().ToUpper()
        
        if ($size -match '^(\d+(?:[.,]\d+)?)\s*([KMGT]?B)$') {
            $number = $matches[1] -replace ',', '.' 
            $unit = $matches[2]
            if ($multipliers.ContainsKey($unit)) {
                return [math]::Round([double]$number * $multipliers[$unit])
            }
            
            return $null
        }
        else {
            return Convert-ToInt -str $size
        }
    }
    
    function Test-IsValidIp {
        param (
            [string]$str
        )
        
    
        $dotted = Test-IsIpAddress $str
        if ($dotted) { return $true }
            
        try {
            $num = [uint32]$str
            if ($num -ge 0 -and $num -le 4294967295) { return $true }
        }
        catch {}
    
        return $false
    }
    
    function Test-IsIpAddress {
        param (
            [string]$str
        )
    
        if ( $str -match '^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$') { return $true }
        
        return $false
    }
    
    function Test-IsStringCanBeHostName {
        param (
            [string]$str
        )
    
        if ($str.Length -lt 1 -or $str.Length -gt 253) { return $false }
        
        if (-not ($str -match '^(?!\-)([a-zA-Z0-9_\-]{1,63})(\.([a-zA-Z0-9_\-]{1,63}))*$')) { return $false }
    
        return $true
    }
    
    
    function Test-IsValidIpRange {
        param (
            [string]$startIp,
            [string]$endIp
        )
        
        if (-not (Test-IsValidIp $startIp)) { return "Invalid start IP address: $startIp" }
        if (-not (Test-IsValidIp $endIp)) { return "Invalid end IP address: $endIp" }
        
        $startInt = Convert-IPToUint $startIp
        $endInt = Convert-IPToUint $endIp
    
        if ($startInt -gt $endInt) { return "Start IP $startIp is greater than end IP $endIp" }
    
        if ($endInt - $startInt -gt 10000) { return "IP range is too large: $($endInt - $startInt) addresses" }
    
        return $null
    }
    
    function Test-IsValidHostName {
        param (
            [string]$hostName
        )
    
        if (-not (Test-IsStringCanBeHostName $hostName) -and -not (Test-IsIpAddress $hostName)) { return "Invalid host name or IP: $hostName" }
        return $null
    }
    
    function Get-NormalizedIp {
        param (
            [string]$str
        )
        
        if (Test-IsIpAddress $str) {
            $parts = $str.Split('.') | ForEach-Object { [int]$_ }
            return ($parts -join '.')
        }
        
        try {
            $n = [uint32]$str
            if ($n -lt 0 -or $n -gt 4294967295) { throw "Out of range" }
    
            $b1 = [math]::Floor($n / 16777216)
            $remainder = $n % 16777216
    
            $b2 = [math]::Floor($remainder / 65536)
            $remainder = $remainder % 65536
    
            $b3 = [math]::Floor($remainder / 256)
            $b4 = $remainder % 256
    
            return "$b1.$b2.$b3.$b4"
        }
        catch {
            throw "Invalid IP address: $str"
        }
    }
    
    
    function Get-IpRangesList {
        param (
            [string]$startIp,
            [string]$endIp
        )
        
        $startInt = Convert-IPToUint $startIp
        $endInt = Convert-IPToUint $endIp
    
        $result = @()
        for ($i = $startInt; $i -le $endInt; $i++) {        
            $b1 = [math]::Floor($i / 16777216)       
            $b2 = [math]::Floor(($i % 16777216) / 65536)
            $b3 = [math]::Floor(($i % 65536) / 256)
            $b4 = $i % 256
            $result += "$b1.$b2.$b3.$b4"
        }
    
        return , $result
    }
    
    function Convert-IPToUint {
        param (
            [string]$ipOrInt
        )
        
        try {
            $asInt = [uint32]$ipOrInt
            return $asInt
        }
        catch {}
        
        if (-not (Test-IsIpAddress $ipOrInt)) { throw "Invalid IP address format: $ipOrInt" }
    
        $parts = $ipOrInt.Split('.')
        if ($parts.Count -ne 4) { throw "Invalid IP: not 4 octets" }
    
        $b1 = [uint32]$parts[0]
        $b2 = [uint32]$parts[1]
        $b3 = [uint32]$parts[2]
        $b4 = [uint32]$parts[3]
        
        $result = ($b1 * 16777216) + ($b2 * 65536) + ($b3 * 256) + $b4
        return $result
    }
    
    function Split-IpRangeToParts {
        param (
            [string]$str
        )
        
        $ipRange = $str
        $folder = ""
        $index = $str.IndexOf('\')
    
        if ($index -ge 0) {
            $ipRange = $str.Substring(0, $index)
            $folder = $str.Substring($index)
        }
    
        $startIp = $ipRange
        $endIp = ""
        $index = $ipRange.IndexOf('-')
        
        if ($index -lt 0) { return $null }
        
        $startIp = $ipRange.Substring(0, $index).Trim()
        $endIp = $ipRange.Substring($index + 1).Trim()  
    
        return @{
            startIp = $startIp
            endIp   = $endIp
            folder  = $folder
        }
    }
    
    
    function Split-StringToArray {
        param (
            [string]$str,
            [string]$separator = ","
        )
    
        $str = $str.Trim()
        if (-not $str) { return , @() }
    
        $result = New-Object System.Collections.ArrayList
    
        $items = $str -split $separator
    
        foreach ($item in $items) {
            $trimmed = $item.Trim()
            if ([string]::IsNullOrEmpty($trimmed)) { continue }
            $null = $result.Add($trimmed)
        }
    
        return , $result.ToArray() 
    }
    
    function Get-CanonicalEncodingName {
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
    
    function Split-StringToEncodings {
        param (
            [string]$encodings
        )
        
        $encList = Split-StringToArray -str $encodings -separator ","
    
        $result = @()
        foreach ($enc in $encList) {
            $canonicalName = Get-CanonicalEncodingName -name $enc.ToLower()
            if ($canonicalName.Length -eq 0) { 
                Write-Verbose "Unknown encoding: $enc, skipping"
                continue 
            }
            $result += $canonicalName
        }
    
        return , $result
    }
    
    function Get-ErrorText {
        param(
            [System.Management.Automation.ErrorRecord]$err,
            [string]$prefix = "Error:"
        )
        $errorInfo = "$prefix
        Message: $($err.Exception.Message)
        Category: $($err.CategoryInfo.Category)
        Target: $($err.InvocationInfo.MyCommand)
        Script: $($err.InvocationInfo.ScriptName)
        Line: $($err.InvocationInfo.ScriptLineNumber)
        Position: $($err.InvocationInfo.OffsetInLine)
        StackTrace:
        $($err.ScriptStackTrace)"
    
        return $errorInfo
    }
    
    function Get-ComErrorCode {
        param(
            [System.Management.Automation.ErrorRecord]$err
        )
    
        $ex = $err.Exception
        while ($ex) {
            if ($ex -is [System.Runtime.InteropServices.COMException]) {
                return $ex.ErrorCode
            }
            $ex = $ex.InnerException
        }
    
        return $null
    }
    
    function Test-IsBrokenEncoding {
        param (
            [string]$str
        )
            
        $latin1Garbage = '[\u00A0-\u00FF]'
    
        return $str -match $latin1Garbage
    }
    
    function Convert-Cp866ToCp1251 {
        param([string]$wrongName)
        $bytes = [System.Text.Encoding]::GetEncoding(1251).GetBytes($wrongName)
        return [System.Text.Encoding]::GetEncoding(866).GetString($bytes)
    }
    
    
    function Remove-SurroundingQuotes {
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
    
    function Get-EncodingsByBomDetection {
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
    
    function Format-SecondsToReadableTime {
        param(
            [double]$seconds
        )
    
        $rounded = [Math]::Round($seconds, 2)
        $ts = [System.TimeSpan]::FromSeconds($rounded)
    
        $parts = @()
    
        if ($ts.Days -gt 0) { $parts += "$($ts.Days) $(Format-Unit $ts.Days 'day' 'days')" }
        if ($ts.Hours -gt 0) { $parts += "$($ts.Hours) $(Format-Unit $ts.Hours 'hour' 'hours')" }
        if ($ts.Minutes -gt 0) { $parts += "$($ts.Minutes) $(Format-Unit $ts.Minutes 'minute' 'minutes')" }
    
        $secs = $ts.Seconds + $ts.Milliseconds / 1000.0
        if ($parts.Count -eq 0 -or $secs -gt 0) { $parts += "$secs $(Format-Unit $secs 'second' 'seconds')" }    
    
        return ($parts -join " ")
    }
    
    function Format-Unit {
        param(
            [int]$value,
            [string]$singular,
            [string]$plural
        )
        if ($value -le 1) { return "$singular" }
        else { return "$plural" }
    }
    
    function Convert-ToBase64 {
        param(
            [string]$str
        )
        return [System.Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($str))
    }
    
    function Convert-FromBase64 {
        param(
            [string]$str
        )
        return [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String($str))
    }
}

$script:__PS_BUNDLER_MODULES__["6245d8c1-c387-4851-a2df-8a81c9d6a081"] = {
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["cd18ce6c-4171-49a3-bff5-1c569ef5615c"]
    
    function Test-FileNameForPatterns {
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
    
        $patterns = $searchParams.filenamePatterns
    
        foreach ($p in $patterns) {
            if ($searchParams.appContext.state -ne "running") { return }
            if ($null -ne $p.MinFileSize -and $fileSize -lt $p.MinFileSize) { continue }
            if ($null -ne $p.MaxFileSize -and $fileSize -gt $p.MaxFileSize) { continue }
    
            $resultMatches = [regex]::Matches($fileName, $p.Pattern, [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
    
            if ($resultMatches.Count -lt 1) { continue }
    
            $result = "$prefix[Filename match]: $($resultMatches[0].Value)$postfix"
    
            if ($deduplicatedMatches.ContainsKey($result)) { continue }
            $deduplicatedMatches.Add($result, $null)
    
            $values = New-Object System.Collections.Specialized.OrderedDictionary
            $values.Add("#", 0)
            $values.Add("FilePath", $filePath)
            $values.Add("FileSize", $fileSize)
            $values.Add("FileDate", $fileDate)
            $values.Add("Content", $result)
            $values.Add("RuleDesc", $p.desc)
    
            &$searchParams.addToResult -searchParams $searchParams -values $values | Out-Null
            return 
        }
    }
    
    function Test-FileContentSearchSkip {
        param (
            [hashtable]$searchParams,
            [string]$fileName,
            [string]$extension,
            [long]$fileSize,
            [datetime]$fileDate 
        )
    
        if (-not $fileSize) {return $true}
        if ($null -ne $searchParams.maxFileSize -and $fileSize -gt $searchParams.maxFileSize) {return $true}
        if (-not (Test-FileNameMaskMatch -fileName $fileName -extension $extension -masks $searchParams.allowedMasks)) {return $true}
        if (Test-FileNameMaskMatch -fileName $fileName -extension $extension -masks $searchParams.excludedMasks) {return $true}
    
        return $false
    }
    
    function Test-ContentForPatterns {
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
    
        $extension = [System.IO.Path]::GetExtension($fileName)
    
        $patterns = $searchParams.contentPatterns
    
        foreach ($p in $patterns) {
            if ($searchParams.appContext.state -ne "running") { return }
    
            if ($null -ne $p.MaxContentLength -and $content.Length -gt $p.MaxContentLength) { continue }
            if ($p.IncludedMasks -and -not (Test-FileNameMaskMatch -fileName $fileName -extension $extension -masks $p.IncludedMasks)) { continue }
            if ($p.ExcludedMasks -and (Test-FileNameMaskMatch -fileName $fileName -extension $extension -masks $p.ExcludedMasks)) { continue }
    
            $resultMatches = Search-ByRegexpPattern -text $content -pattern $p.Pattern
            if (-not $resultMatches) { continue }
    
            $matchCount = 0
            foreach ($m in $resultMatches) {
                $matchCount++
                if ($matchCount -ge 10) { break } 
    
                $headText = Get-SearchResultHead -searchParams $searchParams -content $content -match $m
                $trailingText = Get-SearchResultTrail -searchParams $searchParams -content $content -match $m
    
                $val = $m.Value -replace '(\r?\n)+', "`r`n"
                $result = "$prefix$headText$val$trailingText$postfix"
                if ($result.Length -gt 200) {
                    $result = $result.Substring(0, 200)
                }
    
                if ($deduplicatedMatches.ContainsKey($result)) { continue }
                $deduplicatedMatches.Add($result, $null)
    
                $values = New-Object System.Collections.Specialized.OrderedDictionary
                $values.Add("#", 0)
                $values.Add("FilePath", $filePath)
                $values.Add("FileSize", $fileSize)
                $values.Add("FileDate", $fileDate)
                $values.Add("Content", $result)
                $values.Add("RuleDesc", $p.desc)
    
                &$searchParams.addToResult -searchParams $searchParams -values $values | Out-Null
            }
        }
    }
    
    function Get-SearchResultHead {
        param (
            [hashtable]$searchParams,
            [string]$content,
            [System.Text.RegularExpressions.Match]$match
        )
    
        $result = ""
        $headLength = $searchParams.searchResultHead
        if (-not $headLength -or $match.Index -le 0) { return $result }
    
        $length = $headLength
        $dots = "..."
        if ($match.Index -le $headLength) {
            $length = $match.Index
            $dots = ""
        }
        $startIdx = $match.Index - $length
    
        $result = $content.Substring($startIdx, $length)
        return "$dots$result"
    }
    
    function Get-SearchResultTrail {
        param (
            [hashtable]$searchParams,
            [string]$content,
            [System.Text.RegularExpressions.Match]$match
        )
    
        $result = ""
        $trailLength = $searchParams.searchResultTrail
        if (-not $trailLength) { return $result }
    
        $startIdx = $match.Index + $match.Length
        if ($startIdx -ge $content.Length) { return $result }
    
        $length = $trailLength
        $dots = "..."
        if (($content.Length - $startIdx) -le $trailLength) {
            $length = $content.Length - $startIdx
            $dots = ""
        }
    
        $result = $content.Substring($startIdx, $length)
        return "$result$dots"
    }
}

$script:__PS_BUNDLER_MODULES__["29598531-fe1a-4f4d-91ec-23bcb541ac67"] = {
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["6245d8c1-c387-4851-a2df-8a81c9d6a081"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["c07e4384-6f66-440c-b7ed-54b7a5edfcbf"]
    
    function Read-FileSimpleMethod {
        param (
            [hashtable]$searchParams,
            [System.IO.FileInfo]$file
        )
    
        if ($searchParams.appContext.state -ne "running") { return }
    
        try {
            $content = Get-Content $file.FullName -Raw -ErrorAction Stop
            $deduplicatedMatches = @{}
            $null = Test-ContentForPatterns -searchParams $searchParams `
                -content $content `
                -filePath $file.FullName `
                -fileName $file.Name `
                -fileSize $file.Length `
                -fileDate $file.LastWriteTime `
                -deduplicatedMatches $deduplicatedMatches
        }
        catch {
            Write-DebugErrorLog $_
        }
    }
    
    function Read-FileAtOnce {
        param (
            [hashtable]$searchParams,
            [System.IO.FileInfo]$file, 
            [hashtable]$deduplicatedMatches = @{}
        )
        
        $stream = $null
        
        try {
            $stream = New-Object System.IO.FileStream (
                $file.FullName,
                [System.IO.FileMode]::Open,
                [System.IO.FileAccess]::Read,
                [System.IO.FileShare]::ReadWrite
            )
        
            Read-StreamContent -stream $stream -searchParams $searchParams -filePath $file.FullName -fileName $file.Name -fileSize $file.Length -fileDate $file.LastWriteTime -deduplicatedMatches $deduplicatedMatches | Out-Null
        }
        catch {
            Write-DebugErrorLog $_
        }
        finally {
            if ($stream) { $stream.Dispose() }
        }
    }
    
    function Read-StreamContent {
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
            $buffer = New-Object byte[] $stream.Length
            $stream.Read($buffer, 0, $buffer.Length) | Out-Null
        
            $encoding = Get-EncodingsByBomDetection -Buffer $buffer
            if ($encoding) {
                $content = $encoding.GetString($buffer)
                $null = Test-ContentForPatterns -searchParams $searchParams `
                    -content $content `
                    -filePath $filePath `
                    -fileName $fileName `
                    -fileSize $fileSize `
                    -fileDate $fileDate `
                    -deduplicatedMatches $deduplicatedMatches `
                    -prefix $prefix `
                    -postfix $postfix
                return 
            }
    
            foreach ($name in $searchParams.encodings) {
                try {
                    $encoding = [System.Text.Encoding]::GetEncoding($name)
                    $content = $encoding.GetString($buffer)
                    $null = Test-ContentForPatterns -searchParams $searchParams `
                        -content $content `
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
            Write-DebugErrorLog $_
        }
    }
    
    
}

$script:__PS_BUNDLER_MODULES__["aed65dde-3162-40ad-b88f-3dedb785dce7"] = {
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["6245d8c1-c387-4851-a2df-8a81c9d6a081"]
    
    function Test-IsMsg {
        param ([System.IO.FileInfo]$file)
        return ($file.Extension.ToLower() -eq ".msg") 
    }
    
    function Initialize-OutlookInstance {
        try {        
            $outlook = [System.Activator]::CreateInstance(
                [System.Type]::GetTypeFromProgID("Outlook.Application", $null)
            )
            
            $namespace = $outlook.GetNamespace("MAPI")
            
            return @{
                outlook   = $outlook
                namespace = $namespace
            }
        }
        catch {
            return $false
        }
    }
    
    function Close-OutlookInstance {
        param (
            [System.Collections.IDictionary]$appContext
        )
    
        if (-not $appContext.features.outlook) { return }
    
        $outlook = $appContext.features.outlook.outlook
        $namespace = $appContext.features.outlook.namespace
    
    
        try {
            if ($namespace) {
                [System.Runtime.Interopservices.Marshal]::ReleaseComObject($namespace) | Out-Null
                $namespace = $null
            }
    
            if ($outlook) {
                [System.Runtime.Interopservices.Marshal]::ReleaseComObject($outlook) | Out-Null
                $outlook = $null
            }
    
            $appContext.features.outlook = $null
        }
        catch { }
    }
    
    function Get-OutlookMsgContent {
        param (
            [hashtable]$searchParams,
            [System.IO.FileInfo]$file
        )
    
        $namespace = $searchParams.appContext.features.outlook.namespace
        $msg = $null
    
        try {
            $msg = $namespace.OpenSharedItem($file.FullName)
    
            $result = "$($msg.Subject)`r`n$($msg.Body)"
    
            return $result
        }
        catch {
            return $null
        }
        finally {
            if ($null -ne $msg) { [System.Runtime.Interopservices.Marshal]::ReleaseComObject($msg) | Out-Null }
        }
    }
    
    function Search-InMsg {
        param (
            [hashtable]$searchParams,
            [System.IO.FileInfo]$file,
            [hashtable]$deduplicatedMatches = @{}
        )
    
        if (-not $searchParams.appContext.features.outlook) { return $false }
    
        $content = Get-OutlookMsgContent -searchParams $searchParams -file $file
        if ($null -eq $content) { return $false }
    
        $null = Test-ContentForPatterns -searchParams $searchParams `
            -content $content `
            -filePath $file.FullName `
            -fileName $file.Name `
            -fileSize $file.Length `
            -fileDate $file.LastWriteTime `
            -deduplicatedMatches $deduplicatedMatches
        return $true
    }
}

$script:__PS_BUNDLER_MODULES__["2ba47e26-885e-432d-b63f-e6ee44e56524"] = {
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["29598531-fe1a-4f4d-91ec-23bcb541ac67"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["6245d8c1-c387-4851-a2df-8a81c9d6a081"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["c07e4384-6f66-440c-b7ed-54b7a5edfcbf"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["cd18ce6c-4171-49a3-bff5-1c569ef5615c"]
    
    function Test-IsZip {
        param (
            [System.IO.FileInfo]$file,
            [boolean]$strict = $false
        )
    
        if ($file.Extension.ToLower() -ne ".zip") { return $false }
    
        if (-not $strict) { return $true }
        return Test-ZipHeader -file $file
    }
    
    function Test-ZipHeader {
        param (
            [System.IO.FileInfo]$file
        )
    
        $zipHeader = [byte[]](0x50, 0x4B, 0x03, 0x04)  
    
        $fs = New-Object System.IO.FileStream (
            $file.FullName,
            [System.IO.FileMode]::Open,
            [System.IO.FileAccess]::Read,
            [System.IO.FileShare]::ReadWrite
        )
    
        $buffer = New-Object byte[] 4
        $bytesRead = $fs.Read($buffer, 0, 4)
        $fs.Close()
    
        if ($bytesRead -ne 4) { return $false }
        
        for ($i = 0; $i -lt 4; $i++) {
            if ($buffer[$i] -ne $zipHeader[$i]) {
                return $false
            }
        }
    
        return $true
    }
    
    function Search-InZip {
        param (
            [hashtable]$searchParams,
            [System.IO.FileInfo]$file, 
            [hashtable]$deduplicatedMatches = @{}
        )
    
        $queue = New-Object System.Collections.Queue
        
        $rootZip = $null
        $rootStream = $null 
    
        try {
            $rootStream = New-Object System.IO.FileStream (
                $file.FullName,
                [System.IO.FileMode]::Open,
                [System.IO.FileAccess]::Read,
                [System.IO.FileShare]::ReadWrite
            )
            $rootZip = New-Object System.IO.Compression.ZipArchive ($rootStream, [System.IO.Compression.ZipArchiveMode]::Read)
    
            $queue.Enqueue(@{
                    zip        = $rootZip
                    stream     = $rootStream
                    nestedPath = ""
                })
    
            $allErrors = $true
            while ($queue.Count -gt 0) {
                $zipInfo = $queue.Dequeue()
    
                foreach ($entry in $zipInfo.zip.Entries) {
                    $entryStream = $null
                    $ms = $null
                
                    try {
                        $entryFullName = $entry.FullName
                        $entryName = $entry.Name
    
                        if (Test-IsBrokenEncoding $entryFullName) { 
                            $entryFullName = Convert-Cp866ToCp1251 $entryFullName 
                            $entryName = Convert-Cp866ToCp1251 $entryName
                        }
    
                        $entryExtension = ([System.IO.Path]::GetExtension($entryName)).ToLower()
                        
                        if ($entryFullName.EndsWith("/")) { continue }
    
                        $deduplicatedMatches = @{}
                        $postfix = "`r`n[ZIP$($zipInfo.nestedPath)/$entryFullName]"
    
                        $fileDate = $entry.LastWriteTime.DateTime
    
                        if ($searchParams.fileDateStart -and $fileDate -lt $searchParams.fileDateStart) { continue }
                        if ($searchParams.fileDateEnd -and $fileDate -gt $searchParams.fileDateEnd) { continue }
    
                        $null = Test-FileNameForPatterns -searchParams $searchParams -fileName $entryFullName -filePath $file.FullName -fileSize $entry.Length -fileDate $fileDate -postfix $postfix -deduplicatedMatches $deduplicatedMatches
                    
                        if ($entryExtension -ne ".zip") {
                            if (Test-FileContentSearchSkip -searchParams $searchParams -fileName $entryName -extension $entryExtension -fileSize $entry.Length -fileDate $fileDate) { 
                                continue            
                            }
                        }
    
                        $entryStream = $entry.Open() 
                        $ms = New-Object System.IO.MemoryStream
                        $entryStream.CopyTo($ms)
                        $entryStream.Dispose()
                        $ms.Position = 0
                        $allErrors = $false
    
                        if ($entryExtension -ne ".zip") {                        
                            Read-StreamContent -stream $ms -searchParams $searchParams -filePath $file.FullName -fileName $entryName -fileSize $entry.Length -fileDate $entry.LastWriteTime.DateTime -postfix $postfix
                            $ms.Dispose()
                            $ms = $null
                            continue
                        }
                
                        $nestedZip = New-Object System.IO.Compression.ZipArchive($ms, [System.IO.Compression.ZipArchiveMode]::Read)
                        $queue.Enqueue(@{
                                zip        = $nestedZip
                                stream     = $ms
                                nestedPath = $zipInfo.nestedPath + '/' + $entryName
                            })
                        $ms = $null
                    }
                    catch {
                        Write-DebugErrorLog $_
                        if ($ms) { $ms.Dispose() }
                        if ($entryStream) { $entryStream.Dispose() }
                    }
                }
    
                $zipInfo.zip.Dispose()
                if ($zipInfo.stream) { $zipInfo.stream.Dispose() }
            }
    
            if ($allErrors) {             
                $values = New-Object System.Collections.Specialized.OrderedDictionary
                $values.Add("#", 0)
                $values.Add("FilePath", $file.FullName)
                $values.Add("FileSize", $file.Length)
                $values.Add("FileDate", $file.LastWriteTime)
                $values.Add("Content", "[Password protected]")
                $values.Add("RuleDesc", "")
                &$searchParams.addToResult -searchParams $searchParams -values $values | Out-Null
            }
             
            return $true
        }
        catch {
            Write-DebugErrorLog $_
        }
        finally {
            if ($rootZip) { $rootZip.Dispose() }
            if ($rootStream) { $rootStream.Dispose() }
        }
        return $false
    }
}

$script:__PS_BUNDLER_MODULES__["cb273069-3de3-4e40-abbc-fd99a7e4a8f9"] = {
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["2ba47e26-885e-432d-b63f-e6ee44e56524"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["6245d8c1-c387-4851-a2df-8a81c9d6a081"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["cd18ce6c-4171-49a3-bff5-1c569ef5615c"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["c07e4384-6f66-440c-b7ed-54b7a5edfcbf"]
    
    function Test-IsWordDoc {
        param (
            [System.IO.FileInfo]$file
        )
    
        $ext = $file.Extension.ToLower()
    
        return ($ext -eq ".doc" -or $ext -eq ".docx" -or $ext -eq ".docm" -or $ext -eq ".rtf" -or $ext -eq ".odt" -or $ext -eq ".pdf") 
    }
    
    function Initialize-WordInstance {
        try {
    
            $word = [System.Activator]::CreateInstance(
                [System.Type]::GetTypeFromProgID("Word.Application", $null)
            )
            
            $word.Visible = $false
            $word.DisplayAlerts = 0
            $word.Options.UpdateLinksAtOpen = $false
            
            return $word
        }
        catch {
            return $false
        }
    }
    
    function Close-WordInstance {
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
    
    function Get-DocContentByXmlParsing {
        param (
            [System.IO.FileInfo]$file,
            [hashtable]$searchParams
        )
        $zip = $null
        $fs = $null
        
        try {
            $fs = New-Object System.IO.FileStream (
                $file.FullName,
                [System.IO.FileMode]::Open,
                [System.IO.FileAccess]::Read,
                [System.IO.FileShare]::ReadWrite
            )
    
            $zip = New-Object System.IO.Compression.ZipArchive (
                $fs,
                [System.IO.Compression.ZipArchiveMode]::Read,
                $false
            )
    
    
            $docEntry = $null
            foreach ($entry in $zip.Entries) {
                if ($entry.FullName -eq "word/document.xml") {
                    $docEntry = $entry
                    break
                }
            }
    
            if (-not $docEntry) { 
                $zip.Dispose()
                return $null 
            }
            
            if ($null -ne $searchParams.maxFileSize -and $docEntry.Length -gt $searchParams.maxFileSize * 3) {
                $zip.Dispose()
                return ""
            }
    
            $stream = $docEntry.Open()
            $xml = [xml](New-Object System.IO.StreamReader($stream)).ReadToEnd()
            $stream.Close()
    
            $nsmgr = New-Object System.Xml.XmlNamespaceManager($xml.NameTable)
            $nsmgr.AddNamespace("w", "http://schemas.openxmlformats.org/wordprocessingml/2006/main")
            
            $paragraphs = $xml.SelectNodes("//w:p", $nsmgr)
    
            $lines = @()
            foreach ($p in $paragraphs) {
                $texts = @()
                $nodes = $p.SelectNodes(".//w:t", $nsmgr)
                foreach ($node in $nodes) {
                    $texts += $node.InnerText
                }
                $lines += ($texts -join "")
            }
    
            return ($lines -join "`n")
        }
        catch {
            Write-DebugErrorLog $_
            return $null
        }
        finally {
            $zip.Dispose()
            $fs.Close()
        }
    }
    
    function Get-DocContentByComObject {
        param (
            [hashtable]$searchParams,
            [System.IO.FileInfo]$file
        )
    
        $word = $searchParams.appContext.features.word
        $doc = $null
        $missing = [System.Reflection.Missing]::Value
        try {
            $doc = $word.Documents.Open(
                $file.FullName, 
                $false,         
                $true,          
                $false,         
                "'",            
                "'",            
                $false,         
                $missing,       
                $missing,       
                $missing,       
                $missing,       
                $false,         
                $false,         
                $false          
            )
    
            $pageCount = $doc.ComputeStatistics([Microsoft.Office.Interop.Word.WdStatistic]::wdStatisticPages)
            if ($pageCount -gt 1000) {             
                return "" 
            }
            return [string]$doc.Content.Text
        }
        catch {
            $errorCode = Get-ComErrorCode $_
            if ($errorCode -eq -2146822880) {
                $values = New-Object System.Collections.Specialized.OrderedDictionary
                $values.Add("#", 0)
                $values.Add("FilePath", $file.FullName)
                $values.Add("FileSize", $file.Length)
                $values.Add("FileDate", $file.LastWriteTime)
                $values.Add("Content", "[Password protected]")
                $values.Add("RuleDesc", "")
                &$searchParams.addToResult -searchParams $searchParams -filePath -values $values | Out-Null
                return $true
            }
            Write-DebugErrorLog $_
            return $null
        }
        finally {
            if ($doc) {
                $doc.Close([ref]$false) | Out-Null
                [System.Runtime.Interopservices.Marshal]::ReleaseComObject($doc) | Out-Null
                $doc = $null
            }
        }
    }
    
    function Search-InWordDoc {
        param (
            [hashtable]$searchParams,
            [System.IO.FileInfo]$file,
            [hashtable]$deduplicatedMatches = @{}
        )
    
        $content = $null    
        if ($searchParams.appContext.features.zip) {
            if (Test-ZipHeader -file $file) {
                $content = Get-DocContentByXmlParsing -file $file -searchParams $searchParams
            }
        }
        
        if ($null -eq $content -and $searchParams.appContext.features.word) {
            $content = Get-DocContentByComObject -searchParams $searchParams -file $file
        }
    
        if ($null -eq $content) { return $false }
        if ($content -is [bool] -and $content -eq $true) { return $true }
    
        $null = Test-ContentForPatterns -searchParams $searchParams `
            -content $content `
            -filePath $file.FullName `
            -fileName $file.Name `
            -fileSize $file.Length `
            -fileDate $file.LastWriteTime `
            -deduplicatedMatches $deduplicatedMatches
        return $true
    }
}

$script:__PS_BUNDLER_MODULES__["a8fb6907-354a-45c2-b1ce-d0ba6ba39ad4"] = {
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["2ba47e26-885e-432d-b63f-e6ee44e56524"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["cd18ce6c-4171-49a3-bff5-1c569ef5615c"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["c07e4384-6f66-440c-b7ed-54b7a5edfcbf"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["6245d8c1-c387-4851-a2df-8a81c9d6a081"]
    
    function Test-IsExcel {
        param (
            [Parameter(Mandatory = $true)]
            [System.IO.FileInfo]$file
        )
    
        $ext = $file.Extension.ToLower()
        return ($ext -eq ".xlsx" -or $ext -eq ".xlsm" -or $ext -eq ".xls")
    }
    
    function Get-ExcelSheetsFromZip {
        param ([System.IO.Compression.ZipArchive]$zip)
        
        
        $entry = $null
        foreach ($e in $zip.Entries) {
            if ($e.FullName -eq "xl/workbook.xml") {
                $entry = $e
                break
            }
        }
        
        if (-not $entry) { return ,@() }
        
        $stream = $null
    
        try {
            $stream = $entry.Open()
            $xml = New-Object System.Xml.XmlDocument
            $xml.Load($stream)
        }
        catch {
            Write-DebugErrorLog $_
            return [PSCustomObject]@{}
        }
        finally {
            if ($stream) { $stream.Close() }
        }
    
        $nsmgr = New-Object System.Xml.XmlNamespaceManager($xml.NameTable)
        $nsmgr.AddNamespace("s", "http://schemas.openxmlformats.org/spreadsheetml/2006/main")
    
        $sheets = $xml.SelectNodes("//s:sheet", $nsmgr)
        $result = @{}
        for ($i = 0; $i -lt $sheets.Count; $i++) {
            $result[($i + 1)] = $sheets[$i].name
        }
        return $result
    }
    
    
    function Get-SharedStringsFromZip {
        param ([System.IO.Compression.ZipArchive]$zip)
        
        $entry = $null
        foreach ($e in $zip.Entries) {
            if ($e.FullName -eq "xl/sharedStrings.xml") {
                $entry = $e
                break
            }
        }
    
        if (-not $entry) { return ,@() }
    
        $stream = $null
    
        try {
            $stream = $entry.Open()
            $xml = New-Object System.Xml.XmlDocument
            $xml.Load($stream)
            
            $nodes = $xml.GetElementsByTagName("t", "http://schemas.openxmlformats.org/spreadsheetml/2006/main")
            $texts = New-Object System.Collections.ArrayList
            foreach ($node in $nodes) {
                $null = $texts.Add($node.InnerText)
            }
    
            return $texts.ToArray()  
    
        }
        catch {
            Write-DebugErrorLog $_
            return ,@()
        }
        finally {
            if ($stream) { $stream.Close() }
        }
    }
    
    
    function Get-ExcelSheetDataFromZip {
        param (
            [hashtable]$searchParams,
            [System.IO.Compression.ZipArchive]$zip,
            [int]$sheetIndex,
            [string[]]$sharedStrings
        )
    
        $sheetPath = "xl/worksheets/sheet$sheetIndex.xml"    
    
        $entry = $null
        foreach ($e in $zip.Entries) {
            if ($e.FullName -eq $sheetPath) {
                $entry = $e
                break
            }
        }
    
        if (-not $entry) { return "" }
    
        $stream = $null
    
        try {
            $stream = $entry.Open()
            $xml = New-Object System.Xml.XmlDocument
            $xml.Load($stream)
    
            $nsMgr = New-Object System.Xml.XmlNamespaceManager($xml.NameTable)
            $nsMgr.AddNamespace("s", "http://schemas.openxmlformats.org/spreadsheetml/2006/main")
            
            $rows = $xml.SelectNodes("//s:sheetData/s:row", $nsMgr)
            $lines = New-Object System.Collections.Generic.List[string]
    
            foreach ($row in $rows) {
                if ($searchParams.appContext.state -ne "running") { return }
    
                $cellsText = @()
                $cells = $row.SelectNodes("s:c", $nsMgr)
                foreach ($cell in $cells) {
                    if ($searchParams.appContext.state -ne "running") { return }
    
                    $type = $cell.GetAttribute("t")
                    $valNode = $cell.SelectSingleNode("s:v", $nsMgr)
                    $val = if ($valNode) { $valNode.InnerText } else { "" }
    
                    if ($type -ne "s" -or $val -eq "") { continue }
    
                    $index = 0
                    if ([int]::TryParse($val, [ref]$index)) {
                        if ($index -ge 0 -and $index -lt $sharedStrings.Length) {
                            $val = $sharedStrings[$index]
                        }
                        else {
                            $val = ""
                        }
                    }
                    else {
                        $val = ""
                    }
    
                    $cellsText += $val
                }
                $line = ($cellsText -join ' ').Trim()
                $lines.Add($line)
            }
    
            $res = $lines -join "`n"
    
            return $res
        }
        finally {
            $stream.Close()
        }
    }
    
    function Search-InXlsByXmlParsing {
        param (
            [hashtable]$searchParams,
            [System.IO.FileInfo]$file,
            [hashtable]$deduplicatedMatches = @{}
        )
    
        if (-not $searchParams.appContext.features.zip) { return $false }
    
        $zip = $null
        $fs = $null
    
        try {
            $fs = New-Object System.IO.FileStream (
                $file.FullName,
                [System.IO.FileMode]::Open,
                [System.IO.FileAccess]::Read,
                [System.IO.FileShare]::ReadWrite
            )
    
            $zip = New-Object System.IO.Compression.ZipArchive (
                $fs,
                [System.IO.Compression.ZipArchiveMode]::Read,
                $false
            )
        
    
            $sharedStrings = Get-SharedStringsFromZip -zip $zip
            $sheets = Get-ExcelSheetsFromZip -zip $zip
    
            foreach ($sheetIndex in $sheets.Keys) {
                $sheetName = $sheets[$sheetIndex]
                if ($searchParams.appContext.state -ne "running") { return }
                
                $content = Get-ExcelSheetDataFromZip -searchParams $searchParams -zip $zip -sheetIndex $sheetIndex -sharedStrings $sharedStrings
                $null = Test-ContentForPatterns -searchParams $searchParams `
                    -content $content `
                    -filePath $file.FullName `
                    -fileName $file.Name `
                    -fileSize $file.Length `
                    -fileDate $file.LastWriteTime `
                    -deduplicatedMatches $deduplicatedMatches `
                    -prefix "$($sheetName): "
            }
    
            return $true
        }
        catch {
            Write-DebugErrorLog $_
            return $false
        }
        finally {
            $zip.Dispose()
            $fs.Close()
        }
    }
    
    function Initialize-ExcelInstance {
        try {
            
    
            $excel = [System.Activator]::CreateInstance(
                [System.Type]::GetTypeFromProgID("Excel.Application", $null)
            )
                            
            return $excel
        }
        catch {
            return $false
        }
    }
    
    function Close-ExcelInstance {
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
    
    
    function Get-ExcelSheetContentByComObject {
        param (
            $sheet
        )
    
        $usedRange = $sheet.UsedRange
        $values = $usedRange.Value2
        [System.Runtime.InteropServices.Marshal]::ReleaseComObject($usedRange) | Out-Null
        $usedRange = $null
    
        $lines = @()
    
        if ($values -isnot [System.Array]) {
            if ($values) { $lines += $values.ToString() }
        }
        else {
            $rowCount = $values.GetLength(0)
            $colCount = $values.GetLength(1)
    
            for ($row = 1; $row -le $rowCount; $row++) {
                $lineArray = for ($col = 1; $col -le $colCount; $col++) {
                    $val = $values[$row, $col]
                    if ($val) { $val.ToString() }
                }
                if ($lineArray.Count -gt 0) {
                    $lines += ($lineArray -join ' ')
                }
            }
        }
    
        return $lines -join "`n"
    }
    
    
    function Search-InXlsByComObject {
        param (
            [hashtable]$searchParams,
            [System.IO.FileInfo]$file,
            [hashtable]$deduplicatedMatches = @{}
        )
    
        $excel = $searchParams.appContext.features.excel
    
        $missing = [System.Type]::Missing
        $workbook = $null
        try {
            $workbook = $excel.Workbooks.Open(
                $file.FullName,  
                $false,          
                $true,           
                $missing,        
                "'"              
            )
    
            foreach ($sheet in $workbook.Worksheets) {
                if ($searchParams.appContext.state -ne "running") { return }
                try {
                    $content = Get-ExcelSheetContentByComObject -sheet $sheet
                    $null = Test-ContentForPatterns -searchParams $searchParams `
                        -content $content `
                        -filePath $file.FullName `
                        -fileName $file.Name `
                        -fileSize $file.Length `
                        -fileDate $file.LastWriteTime `
                        -deduplicatedMatches $deduplicatedMatches `
                        -prefix "$($sheet.Name): "
                }
                finally {
                    [System.Runtime.InteropServices.Marshal]::ReleaseComObject($sheet) | Out-Null
                }
    
            }
    
            return $true
        }
        catch {
            $errorCode = Get-ComErrorCode $_
            if ($errorCode -eq -2146827284) {
                $values = New-Object System.Collections.Specialized.OrderedDictionary
                $values.Add("#", 0)
                $values.Add("FilePath", $file.FullName)
                $values.Add("FileSize", $file.Length)
                $values.Add("FileDate", $file.LastWriteTime)
                $values.Add("Content", "[Password protected]")
                $values.Add("RuleDesc", "")
                &$searchParams.addToResult -searchParams $searchParams -values $values | Out-Null
                return $true
            }
            Write-DebugErrorLog $_
            return $false
        }
    
        finally {
            $workbook.Close([ref]$false)
            [System.Runtime.InteropServices.Marshal]::ReleaseComObject($workbook) | Out-Null
        }
    
        return $false
    }
    
    function Search-InExcel {
        param (
            [hashtable]$searchParams,
            [System.IO.FileInfo]$file,
            [hashtable]$deduplicatedMatches = @{}
        )
        
        if ($searchParams.appContext.features.excel) { 
            $completed = Search-InXlsByComObject -searchParams $searchParams -file $file -deduplicatedMatches $deduplicatedMatches
            if ($completed) { return $true }
        }
        
        if ($searchParams.appContext.features.zip -and (Test-ZipHeader -file $file)) {
            return  Search-InXlsByXmlParsing -searchParams $searchParams -file $file -deduplicatedMatches $deduplicatedMatches
        }  
    }
}

$script:__PS_BUNDLER_MODULES__["988f3d39-a928-4d74-9f8a-a91f5c6873ef"] = {
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["cd18ce6c-4171-49a3-bff5-1c569ef5615c"]
    
    function Test-IsLocationsValid {
        param (
            [hashTable[]]$locations
        )
        if (-not $locations -or $locations.Count -eq 0) { return "There are no search locations set" }
    
        foreach ($loc in $locations) {
            if (-not $loc.Type) { return "Location type is empty for location: $($loc.Value)" }
            if ($loc.Type -ine "Folder" -and $loc.Type -ine "Ip range" -and $loc.Type -ine "Host") { return "Unknown location type: $($loc.Type)" }
    
            if (-not $loc.Value) { return "No location specified for location type: $($loc.Type)" }
            
            if ($loc.Type -ieq "Ip range") {
                $parts = Split-IpRangeToParts $loc.Value
                if ($null -eq $parts) { return "Invalid IP range: $($loc.Value)" }
                $ipErr = Test-IsValidIpRange -startIp $parts.startIp -endIp $parts.endIp
                if ($ipErr) { return $ipErr }
            }
            elseif ($loc.Type -ieq "Host") {
                $hostErr = Test-IsValidHostName -hostname $loc.Value
                if ($hostErr) { return $hostErr }
            }
        }
    
        return $null
    }
    
    function Test-IsSearchPatternsValid {
        param (
            [hashTable[]]$searchPatterns
        )
        if (-not $searchPatterns -or $searchPatterns.Count -eq 0) { return "There are no search patterns set" }
    
        foreach ($p in $searchPatterns) {
            if (-not $p.Type) { return "Pattern type is empty for pattern: $($p.Pattern)" }
            if ($p.Type -ine "Content" -and $p.Type -ine "Filename") { return "Unknown pattern type: $($p.Type)" }
    
            if (-not $p.Pattern) { return "No pattern specified for pattern type: $($p.type)" }
            if (-not (Test-RegexPattern -pattern $p.Pattern)) { return "Invalid regexp pattern: $($p.Pattern)" }
        }
    
        return $null
    }
    
    function Test-IsMaxFileSizeValid {
        param (
            [string]$maxFileSize
        )
        if ([string]::IsNullOrEmpty($maxFileSize)) { return $null }
    
        $size = Convert-ToBytes -size $maxFileSize
        if ($null -eq $size -or $size -lt 0) { return "Invalid max file size: $maxFileSize" }
    
        return $null
    }
    
    function Test-IsEncodingsValid {
        param (
            [string[]]$encodings
        )
    
        if (-not $encodings -or [string]::IsNullOrEmpty($encodings)) { return "No encodings specified" }
        $encodingArr = Split-StringToEncodings -encodings $encodings
        if ($encodingArr.Count -eq 0) { return "No valid encodings specified" }
    
        return $null
    }
    
    function Test-IsAllParamsValid {
        param (
            [hashtable]$params
        )
    
        $err = Test-IsLocationsValid -locations $params.locations
        if ($err) { return $err }   
    
        $err = Test-IsSearchPatternsValid -searchPatterns $params.searchPatterns
        if ($err) { return $err }   
    
        $err = Test-IsMaxFileSizeValid -maxFileSize $params.maxFileSize
        if ($err) { return $err }   
    
        $err = Test-IsEncodingsValid -encodings $params.encodings
        if ($err) { return $err }   
    
        return $null
    }
    
}

$script:__PS_BUNDLER_MODULES__["15bf762b-e394-48d9-8da8-0906f87e584c"] = {
    
    function Get-PreparedParams {
        param (
            [hashtable]$params
        )   
    
        $allowedMasks = "*.*"
        if ($params.allowedMasks.trim()) { $allowedMasks = $params.allowedMasks.trim() }
    
        $patterns = Split-PatternsByType -patterns $params.searchPatterns
        $locations = Convert-LocationsByType -locations $params.locations
    
        $resultFilePath = $params.resultFilePath.Trim()
        if (-not [string]::IsNullOrEmpty($resultFilePath)) { $resultFilePath = [System.IO.Path]::GetFullPath($resultFilePath) }
    
        $searchParams = @{}
        
        foreach ($key in $params.Keys) {
            $searchParams[$key] = $params[$key]
        }
        
        $searchParams.contentPatterns = $patterns.Content 
        $searchParams.filenamePatterns = $patterns.Filename
        $searchParams.locations = $locations
        $searchParams.allowedMasks = Split-StringToArray -str $allowedMasks
        $searchParams.excludedMasks = Split-StringToArray -str $params.excludedMasks
        $searchParams.maxFileSize = Convert-ToBytes -size $params.maxFileSize
        $searchParams.encodings = Split-StringToEncodings -encodings $params.encodings
        $searchParams.fileDateStart = Convert-ToDateTime $params.fileDateStart
        $searchParams.fileDateEnd = Convert-ToDateTime $params.fileDateEnd
        $searchParams.resultFilePath = $resultFilePath
    
        return $searchParams
    }
    
    function Split-PatternsByType {
        param (
            [hashtable[]]$patterns
        )
    
        $contentItems = @()
        $filenameItems = @()
    
        foreach ($item in $patterns) {
            if ($item.ContainsKey("Selected") -and -not $item["Selected"]) { continue }
    
            if (-not $item.ContainsKey("Type") -or -not $item.ContainsKey("Pattern")) { 
                Write-Verbose "Invalid pattern: $item"
                continue 
            }
    
            $pattern = @{
                Type             = $item.Type
                Pattern          = $item.Pattern
                Desc             = $item.Desc
                IncludedMasks    = if ($item.ContainsKey("IncludedMasks")) { Split-StringToArray -str $item.IncludedMasks } else { $null }
                ExcludedMasks    = if ($item.ContainsKey("ExcludedMasks")) { Split-StringToArray -str $item.ExcludedMasks } else { $null }
                MaxContentLength = if ($item.ContainsKey("MaxContentLength") -and -not [string]::IsNullOrEmpty($item.MaxContentLength)) { Convert-ToInt -str $item.MaxContentLength } else { $null }
                MinFileSize      = if ($item.ContainsKey("MinFileSize") -and -not [string]::IsNullOrEmpty($item.MinFileSize)) { Convert-ToBytes -size $item.MinFileSize } else { $null } 
                MaxFileSize      = if ($item.ContainsKey("MaxFileSize") -and -not [string]::IsNullOrEmpty($item.MaxFileSize)) { Convert-ToBytes -size $item.MaxFileSize } else { $null } 
            }
    
            if ($item.type -ieq 'Content') { $contentItems += $pattern } 
            elseif ($item.type -ieq 'Filename') { $filenameItems += $pattern }
        }
    
        return @{
            Content  = $contentItems
            Filename = $filenameItems
        }
    }
    
    function Convert-LocationsByType {
        param (
            [hashtable[]]$locations
        )
    
        $items = @()
    
        foreach ($item in $locations) {
            if (-not $item.ContainsKey("Selected") -or -not $item["Selected"]) { continue }
    
            if (-not $item.ContainsKey("type") -or -not $item.ContainsKey("value")) { 
                Write-Verbose "Invalid location: $item"
                continue 
            }
    
            $itemType = $item.type.ToLower()
            if ($itemType -ieq 'folder' -or $itemType -ieq 'host') { $items += $item } 
            elseif ($itemType -ieq 'ip range') {
                $range = Split-IpRangeToParts $item.value
                if ($null -eq $range) { continue }
                $ipRanges = Get-IpRangesList -startIp $range.startIp -endIp $range.endIp
                $desc = $item['desc']
                
                foreach ($ip in $ipRanges) {
                    $hostVal = $ip
                    $type = "Host"
    
                    if ($range['folder']) { 
                        $hostVal = "\\$ip$($range.folder)" 
                        $type = "Folder"
                    }
    
                    $ipItem = @{ type = $type; value = $hostVal; desc = $desc }
                    $items += $ipItem
                }
            }
            else { Write-Verbose "Unknown location type: $($item.type)" }
        }
    
        return , $items
    }
    
    function Initialize-ResultSaveFile {
        param(
            [hashtable]$searchParams
        )
    
        if ([string]::IsNullOrEmpty($searchParams.resultFilePath)) { return $null }
    
        $absPath = $searchParams.resultFilePath
        $folder = Split-Path $absPath -Parent
        
        if (-not (Test-Path -LiteralPath $folder)) {
            try {
                $null = New-Item -Type Directory -Path $folder -ErrorAction Stop 
            }
            catch {
                return "Can not create folder $folder to save result"
            }
        }
    
        try {
            if (Test-Path -LiteralPath $absPath) {
                if ($searchParams.keepResults) { return $null }
                Remove-Item $absPath
            }
    
            Initialize-AutoSaveResultFile -absPath $absPath | Out-Null
            return $null
    
        }
        catch {
            return "Can not initialize the result file $($absPath): $($_.Exception.Message)" 
        }
    
        return $null
    }
    
    function Initialize-AutoSaveResultFile {
        param(
            [string]$absPath
        )
        $header = '"#";"File Path";"Size";"Date";"Content";"Rule"'
        Set-Content -Path $absPath -Value $header -Encoding utf8
    }
    
}

$script:__PS_BUNDLER_MODULES__["c2ad8ad7-2cc3-42ad-81ca-31cf06349265"] = {
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["29598531-fe1a-4f4d-91ec-23bcb541ac67"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["15bf762b-e394-48d9-8da8-0906f87e584c"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["6245d8c1-c387-4851-a2df-8a81c9d6a081"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["988f3d39-a928-4d74-9f8a-a91f5c6873ef"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["cb273069-3de3-4e40-abbc-fd99a7e4a8f9"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["a8fb6907-354a-45c2-b1ce-d0ba6ba39ad4"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["2ba47e26-885e-432d-b63f-e6ee44e56524"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["aed65dde-3162-40ad-b88f-3dedb785dce7"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["c07e4384-6f66-440c-b7ed-54b7a5edfcbf"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["0a3febec-bbee-489b-9618-f1463899439e"]
    
    
    function Invoke-SearchProcess {
        param (
            [hashtable]$searchParams,
            [boolean]$resume = $false
        )
    
        Write-DebugLog "Invoke-SearchProcess function start"    
    
        $resumeData = $null
        if (-not $resume) { 
            $searchParams.appContext.session.locationValue = $null
            $searchParams.appContext.session.locationType = $null
            $searchParams.appContext.session.filePath = $null
            $searchParams.appContext.session.visitedPaths = @{}
        }
        elseif ($searchParams.appContext.session.locationValue -and $searchParams.appContext.session.locationType -and $searchParams.appContext.session.filePath) {
            $resumeData = @{
                locationValue = $searchParams.appContext.session.locationValue
                locationType  = $searchParams.appContext.session.locationType
                filePath      = $searchParams.appContext.session.filePath
            }
        }
    
        
        $setStatusText = $searchParams.setStatusText
        $onSearchStart = $searchParams.onSearchStart
        $onSearchStop = $searchParams.onSearchStop
    
        $resumed = $false
    
        $searchParams.appContext.state = "running"
        if ($onSearchStart) { &$onSearchStart }
    
        if ($resumeData) { &$setStatusText "Resuming search from: $($resumeData.filePath)" }
    
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $resumed = Invoke-LocationsIteration -searchParams $searchParams -resumeData $resumeData
        if ($resumed) { $resumeData = $null }
        $sw.Stop()
    
        if ($searchParams.appContext.state -eq "running") { 
            $searchParams.appContext.state = "completed" 
            
            if (-not $resumeData) {
                $searchParams.appContext.session.locationValue = $null
                $searchParams.appContext.session.locationType = $null
                $searchParams.appContext.session.filePath = $null
                $searchParams.appContext.session.visitedPaths = @{}
            }
        }
        
        if ($onSearchStop) { 
            if ($resumeData -and $searchParams.appContext.state -eq "completed") {
                &$onSearchStop "Failed to resume search from: $($resumeData.filePath)"
            }
            else {
                $time = Format-SecondsToReadableTime -seconds $sw.Elapsed.TotalSeconds
                $msg = "Search completed in $time"
                if ($searchParams.appContext.state -eq "stopped") { $msg = "Search stopped at $($searchParams.appContext.session.filePath) after $time" }
                &$onSearchStop $msg
            }
        }
        
        Write-DebugLog "Invoke-SearchProcess function end"
    }
    
    function Invoke-LocationsIteration {
        param ( 
            [hashtable]$searchParams,
            [hashtable]$resumeData = $null
        )
    
        $resumed = $false
    
        foreach ($loc in $searchParams.locations) {
            if ($searchParams.appContext.state -ne "running") { return $resumed }
    
            $locType = $loc.type.ToLower()
    
            if ($resumeData) {
                if ($resumeData.locationValue -ne $loc.value -or $resumeData.locationType -ne $locType) { continue }
            }
            else {
                $searchParams.appContext.session.locationValue = $loc.value
                $searchParams.appContext.session.locationType = $locType
            }
    
            if ($locType -eq "folder") {
                $resumed = Invoke-FoldersIteration -searchParams $searchParams -rootFolder $loc.value -resumeData $resumeData
                if ($resumed) { $resumeData = $null }
            }
            elseif ($locType -eq "host") {
                &$searchParams.setStatusText "Host: $($loc.value)"
                $foldersPath = Get-HostSharedFoldersPath -hostName $loc.value
                foreach ($folderPath in $foldersPath) {
                    $resumed = Invoke-FoldersIteration -searchParams $searchParams -rootFolder $folderPath -resumeData $resumeData
                    if ($resumed) { $resumeData = $null }
                }
            }
        }
    
        return $resumed
    }
    
    
    function Invoke-FoldersIteration {
        param (
            [hashtable]$searchParams,
            [string]$rootFolder,
            [hashtable]$resumeData = $null
        )
    
        if ($searchParams.appContext.state -ne "running") { return }
    
        $foldersStack = New-Object System.Collections.Stack
        $foldersStack.Push($rootFolder)
    
        Write-DebugLog "Invoke-FoldersIteration function start"
    
        while ($foldersStack.Count -gt 0) {
            if ($searchParams.appContext.state -ne "running") { return }
    
            $folderPath = $foldersStack.Pop()
            $visitedPaths = $searchParams.appContext.session.visitedPaths
           
            if ($resumeData) {
                $dirInPath = Test-DirInPath -filePath $resumeData.filePath -dirPath $folderPath 
                if (-not $dirInPath) { continue }
            }
            else {
                &$searchParams.setStatusText "Folder: $folderPath"
                Write-DebugLog "Folder: $folderPath"
            }
    
    
            try {
                $items = @(Get-ChildItem -Path $folderPath -Force -ErrorAction SilentlyContinue) 
                                    
                for ($i = $items.Count - 1; $i -ge 0; $i--) {
                    $dir = $items[$i]
                    if ((-not $dir.PSIsContainer) -or ($null -eq $dir) -or ($null -eq $dir.FullName)) { continue }
                    $dirName = $dir.FullName.Trim()
                    if ($dirName -eq "" -or $dirName -eq "." -or $dirName -eq "..") { continue }
                    
    
                    $foldersStack.Push($dir.FullName)
                }
                
    
                if ($resumeData -and -not (Test-DirIsFileParent -filePath $resumeData.filePath -dirPath $folderPath)) { continue }
                
                foreach ($item in $items) {
                    if ($searchParams.appContext.state -ne "running") { return }
                    if ($item.PSIsContainer) { continue }
                    
                    if ($resumeData) { 
                        if ($resumeData.filePath -eq $item.FullName) { $resumeData = $null }
                        continue
                    }
                    else {
                        $searchParams.appContext.session.filePath = $item.FullName
                    }
                    
                    Invoke-ProcessFile -searchParams $searchParams -file $item
                }
    
                $visitedPaths[$folderPath] = $true
            }
            catch {
                &$searchParams.setStatusText "Can't read: $folderPath"
                Write-DebugErrorLog $_
                continue
            }
        }
    
        Write-DebugLog "Invoke-FoldersIteration function end"
    
        return ($null -eq $resumeData)
    }
    
    function Invoke-ProcessFile {
        param (
            [hashtable]$searchParams,
            [System.IO.FileInfo]$file
        )
    
        if ($searchParams.appContext.state -ne "running") { return }
        if ($null -eq $file) { continue }
                
        &$searchParams.setStatusText "File: $($file.FullName)"
    
        try {
            $fileDate = $file.LastWriteTime
            if ($searchParams.fileDateStart -and $fileDate -lt $searchParams.fileDateStart) { return }
            if ($searchParams.fileDateEnd -and $fileDate -gt $searchParams.fileDateEnd) { return }
            
            Invoke-ProcessFileNameSearch -searchParams $searchParams -file $file | Out-Null
                            
            if (Test-FileContentSearchSkip -searchParams $searchParams -fileName $file.Name -extension $file.Extension -fileSize $file.Length -fileDate $fileDate) { 
                if ($searchParams.setStatusText) { &$searchParams.setStatusText "Skipped: $($file.FullName)" }
                return 
            }
    
            Invoke-ProcessFileContentSearch -searchParams $searchParams -file $file | Out-Null
        }
        catch {
            &$searchParams.setStatusText "Can't parse: $($file.FullName)"
            Write-DebugErrorLog $_
        }
    }
    
    function Invoke-ProcessFileNameSearch {
        param (
            [hashtable]$searchParams,
            [System.IO.FileInfo]$file
        )
    
        $null = Test-FileNameForPatterns -searchParams $searchParams -fileName $file.Name -fileSize $file.Length -fileDate $file.LastWriteTime -filePath $file.FullName
    }
    
    function Invoke-ProcessFileContentSearch {
        param (
            [hashtable]$searchParams,
            [System.IO.FileInfo]$file,
            [hashtable]$deduplicatedMatches = @{}
        )
    
        Write-DebugLog "Invoke-ProcessFileContentSearch: $($file.FullName)"
        
        if (Test-IsZip -file $file) { Search-InZip -searchParams $searchParams -file $file -deduplicatedMatches $deduplicatedMatches }
        elseif (Test-IsWordDoc -file $file) { Search-InWordDoc -searchParams $searchParams -file $file -deduplicatedMatches $deduplicatedMatches }
        elseif (Test-IsExcel -file $file) { Search-InExcel -searchParams $searchParams -file $file -deduplicatedMatches $deduplicatedMatches }
        elseif (Test-IsMsg -file $file) { Search-InMsg -searchParams $searchParams -file $file -deduplicatedMatches $deduplicatedMatches }
        else {
            $null = Read-FileAtOnce -searchParams $searchParams -file $file        
        }
    }
    
    
    
}

$script:__PS_BUNDLER_MODULES__["0dae5ace-8836-4cdc-beb1-d306c8f8a1e2"] = {
    
    
    function Get-SetStatusTextCoreHandler {
        return {
            param([string]$msg)
            Write-Verbose $msg
        } 
    }
    
    function Get-OnErrorCoreHandler {
        return {
            param ([string]$msg)
            Write-Host "Error: $msg" -ForegroundColor Red
        } 
    }
    
    function Get-OnInfoCoreHandler {
        return {
            param ([string]$msg)
            Write-Host $msg -ForegroundColor Cyan
        } 
    }
    
    
    function Get-OnSearchStartCoreHandler {
        return {
            Write-Host "Search started"
        } 
    }
    
    function Get-OnSearchStopCoreHandler {
        return {
            param ([string]$msg)
            if ($script:APP_CONTEXT.state -eq "exit") { return }
            Write-Host $msg
        } 
    }
    
    function Get-AddToResultCoreHandler {
        return {
            param(
                [hashtable]$searchParams,
                [System.Collections.Specialized.OrderedDictionary]$values
            )
    
            $script:APP_CONTEXT.totalFound++
            $values["#"] = $script:APP_CONTEXT.totalFound
    
            Write-Host "Found: $($script:APP_CONTEXT.totalFound). $($values.FilePath) => $($values.Content)`r`n"
    
            if (-not $searchParams.resultFilePath) { return }
    
            Add-ValueToResultFile -savePath $searchParams.resultFilePath -values $values
        } 
    }
    
}

$script:__PS_BUNDLER_MODULES__["1187ffc7-14ee-4a31-ac4d-47b8a0467d20"] = {
    
    
    $FORM_PADDING_TOP = 20
    $FORM_PADDING_BOTTOM = 10
    $FORM_PADDING_LEFT = 10
    $FORM_PADDING_RIGHT = 10
    $FIELD_MARGIN_BOTTOM = 10
    $FIELD_MARGIN_RIGHT = 10
    $LABEL_HEIGHT = 20
    $FIELD_HEIGHT = 20
}

$script:__PS_BUNDLER_MODULES__["f83d8375-344b-449f-a0da-e7ad6ae34af9"] = {
    
    function Convert-GridDataTableToObject {
        param (
            [System.Windows.Forms.DataGridView]$grid,
            [psobject]$pb
        )
    
        $dt = $grid.DataSource.DataSource
        return Convert-GridRowsToObject -grid $grid -rows $dt.Rows -pb $pb
    }
    
    function Convert-GridDataViewToObject {
        param (
            [System.Windows.Forms.DataGridView]$grid,
            [psobject]$pb
        )
    
        $dataView = $grid.DataSource
        return Convert-GridRowsToObject -grid $grid -rows $dataView -pb $pb
    }
    
    function Convert-GridRowsToObject {
        param (
            [System.Windows.Forms.DataGridView]$grid,
            [System.Object[]]$rows,
            [psobject]$pb
        )
    
        $result = New-Object object[] $rows.Count 
        $rowIdx = 0
        foreach ($row in $rows) {
            $result[$rowIdx] = Convert-GridRowToObject -row $row -columns $grid.Columns
            $rowIdx++
        
            if (-not $pb) { continue }
            $pb.Update($rowIdx)
            if ($pb.IsCanceled) { return $false }
        }
    
        if ($rowIdx -gt 0) { return $result[0..($rowIdx - 1)] }
        else { return ,@() }
    }
    
    function Convert-GridRowToObject {
        param (
            [System.Object]$row,
            [System.Windows.Forms.DataGridViewColumnCollection]$columns
        )
    
        $obj = New-Object System.Collections.Specialized.OrderedDictionary
        foreach ($col in $columns) {
            $value = $row[$col.Name]
            if ($col.ValueType -eq [datetime] -and $value -ne [DBNull]::Value) { $value = $value.ToString("yyyy-MM-dd HH:mm:ss") }
            $obj.Add($col.HeaderText, $value)
        }
        return New-Object PSObject -Property $obj 
    }
    
    function Get-AdvancedGridDataHashtables {
        param (
            [System.Windows.Forms.DataGridView]$grid,
            [string]$filterColumn = $null
        )
    
        $dt = $grid.DataSource.DataSource
    
        $result = New-Object object[] $dt.Rows.Count 
        $rowIdx = 0
    
        foreach ($row in $dt.Rows) {
            if ($filterColumn -and ([DBNull]::Value.Equals($row[$filterColumn]) -or -not $row[$filterColumn])) { continue }
    
            $rowObj = @{}
            $hasVal = $false
            foreach ($col in $dt.Columns) { 
                $val = $row[$col.ColumnName]
                if ([DBNull]::Value.Equals($val)) { $val = $null }
                if ($val) { $hasVal = $true }
                $rowObj[$col.ColumnName] = $val
            }
    
            if ($hasVal) {
                $result[$rowIdx] = $rowObj
                $rowIdx++
            }
        }
    
        if ($rowIdx -gt 0) { return $result[0..($rowIdx - 1)] }
        else { return  ,@() }
    }
    
    function Add-GridRowToDataTable {
        param(
            [System.Windows.Forms.DataGridView]$grid,
            [System.Collections.Hashtable]$values
        )
    
        $hasCells = $false
    
        $dt = $grid.DataSource.DataSource
        $row = $dt.NewRow()
        foreach ($col in $dt.Columns) {
            if (-not $values.ContainsKey($col.ColumnName)) { continue }
            $hasCells = $true
            $row[$col.ColumnName] = $values[$col.ColumnName]
                
        }
        if ($hasCells) { 
            [void]$dt.Rows.Add($row) 
            return $true
        }
    
        return $false
    }
    
    function Add-GridRowToBindingSource {
        param(
            [System.Windows.Forms.DataGridView]$grid,
            [System.Collections.Hashtable]$values
        )
    
        $hasCells = $false
    
        $bs = $grid.DataSource
        $dt = $bs.DataSource
        $drv = $bs.AddNew()  
    
        foreach ($col in $dt.Columns) {
            if (-not $values.ContainsKey($col.ColumnName)) { continue }
            $hasCells = $true
            $drv[$col.ColumnName] = $values[$col.ColumnName]
        }
    
        if (-not $hasCells) { 
            $bs.CancelEdit()
            return $false 
        }
    
        $bs.EndEdit()
        
        return $true
    }
    
    function Add-GridRow {
        param(
            [System.Windows.Forms.DataGridView]$grid,
            [System.Collections.Hashtable]$values,
            [boolean]$selectAddedRow
        )
    
        if (-not $selectAddedRow) { return Add-GridRowToDataTable -grid $grid -values $values }
        else { return Add-GridRowToBindingSource -grid $grid -values $values }
    }
    
    function Update-GridRow {
        param(
            [System.Windows.Forms.DataGridView]$grid,
            [System.Windows.Forms.DataGridViewRow]$row,
            [System.Collections.Hashtable]$values
        )
    
        if (-not $row -or -not $row.DataBoundItem) { return }
    
        $drv = $row.DataBoundItem
        $dt = $grid.DataSource.DataSource
    
        $drv.BeginEdit()
        foreach ($col in $dt.Columns) {
            if (-not $values.ContainsKey($col.ColumnName) -or $null -eq $values[$col.ColumnName]) { 
                if ($col.DataType -eq [string]) { $drv[$col.ColumnName] = $null }
                else { $drv[$col.ColumnName] = [DBNull]::Value }
            }
            else { $drv[$col.ColumnName] = $values[$col.ColumnName] }
        }
        $drv.EndEdit()
    }
    
    function Remove-GridRow {
        param(
            [System.Windows.Forms.DataGridView]$grid,
            [System.Windows.Forms.DataGridViewRow]$row
        )
    
        if (-not $row -or -not $row.DataBoundItem) { return }
        
        $bs = $grid.DataSource
        $drv = $row.DataBoundItem
        [void]$bs.Remove($drv)
        
    }
    
    function Remove-SelectedGridRows {
        param(
            [System.Windows.Forms.DataGridView]$grid
        )
    
        $rows = $grid.SelectedRows
    
        $dt = $grid.DataSource.DataSource
        if ($rows.Count -eq $dt.Rows.Count) {
            $grid.SuspendLayout()
            $dt.Rows.Clear()
            $grid.ResumeLayout()
            return
        }
    
        foreach ($row in $rows) {
            if ($row.IsNewRow) { continue }
            Remove-GridRow -grid $grid -row $row | Out-Null
        }
    }   
    
    function Clear-GridRows {
        param(
            [System.Windows.Forms.DataGridView]$Grid
        )
        
        $dt = $Grid.DataSource.DataSource
        [void]$dt.Rows.Clear()
    }
    
    function Get-FullRowsCount {
        param (
            [System.Windows.Forms.DataGridView]$grid
        )
        
        $dt = $grid.DataSource.DataSource
        return $dt.Rows.Count
    }
    
    function Set-GridCursorPosition {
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

$script:__PS_BUNDLER_MODULES__["d2df1254-0b52-4673-b437-829498abdfe7"] = {
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["195f7b49-a5d1-4eea-a36a-5d5c4ea777f7"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["c07e4384-6f66-440c-b7ed-54b7a5edfcbf"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["f83d8375-344b-449f-a0da-e7ad6ae34af9"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["1187ffc7-14ee-4a31-ac4d-47b8a0467d20"]
    
    
    function Set-RunningState {
        param (
            [boolean]$val
        )
    
        $btnSearch = $script:GUI_CONTROLS.btnSearch
        $btnStop = $script:GUI_CONTROLS.btnStop
        $btnResume = $script:GUI_CONTROLS.btnResume
        $btnSaveSession = $script:GUI_CONTROLS.btnSaveSession
        $btnLoadSession = $script:GUI_CONTROLS.btnLoadSession
        $tabPageConfig = $script:GUI_CONTROLS.tabPageConfig
    
        $hasResumeData = $script:APP_CONTEXT.session.locationValue -and $script:APP_CONTEXT.session.locationType -and $script:APP_CONTEXT.session.filePath
    
        if ($hasResumeData) { $btnSearch.Left = $btnStop.Left - $FIELD_MARGIN_RIGHT - $btnResume.Width }
        else { $btnSearch.Left = $btnStop.Left }
    
        if ($val) { $btnStop.Text = "Stop Search" }
            
        $btnStop.Visible = $val
        $btnStop.Enabled = $val
        $btnSearch.Visible = (-not $val)
        $btnSearch.Enabled = (-not $val)
        $btnSaveSession.Enabled = (-not $val)
        $btnLoadSession.Enabled = (-not $val)
        $btnResume.Visible = (-not $val -and $hasResumeData)
    
        Set-ControlEnabledRecursive -container $tabPageConfig -state (-not $val) | Out-Null
    }
    
    function Get-EncodingsCheckBoxValues {
        param ([System.Windows.Forms.Form]$form)
    
        $chbEncodeWin1251 = Find-FormControl -container $form -name "chbEncodeWin1251"
        $chbEncodeWinUtf8 = Find-FormControl -container $form -name "chbEncodeWinUtf8"
        $chbEncodeWinUtf16 = Find-FormControl -container $form -name "chbEncodeWinUtf16"
        $chbEncodeWinKoi8 = Find-FormControl -container $form -name "chbEncodeWinKoi8"
    
        $result = ""
        if ($chbEncodeWin1251.Checked) { 
            if ($result.Length -ne 0) { $result += ", " }
            $result += "windows-1251"
        }
        if ($chbEncodeWinUtf8.Checked) { 
            if ($result.Length -ne 0) { $result += ", " }
            $result += "utf-8"
        }
        if ($chbEncodeWinUtf16.Checked) {
            if ($result.Length -ne 0) { $result += ", " }
            $result += "utf-16"
        }
        if ($chbEncodeWinKoi8.Checked) { 
            if ($result.Length -ne 0) { $result += ", " }
            $result += "koi8-r"
        }
        return $result
    }
    
    function Test-ShouldKeepResults {
        param(
            [boolean]$resume = $false
        )
    
        $grid = $script:GUI_CONTROLS.gridResults
        $tabControl = $script:GUI_CONTROLS.tabControl
        $tabPageResult = $script:GUI_CONTROLS.tabPageResult
        
        $tabControl.SelectedTab = $tabPageResult
    
        if ($resume) { return $true }
    
        if ($script:APP_CONTEXT.session.filePath) { 
            $result = [System.Windows.Forms.MessageBox]::Show(
                "There are uncompleted previous search. Do you want to clear it and start new search?",
                "Confirm",
                [System.Windows.Forms.MessageBoxButtons]::OKCancel,
                [System.Windows.Forms.MessageBoxIcon]::Question,
                [System.Windows.Forms.MessageBoxDefaultButton]::Button1
            )
    
            if ($result -ne [System.Windows.Forms.DialogResult]::OK) { return $null }
            else {
                Clear-GridRows -grid $grid | Out-Null
                $script:APP_CONTEXT.totalFound = 0
                return $false
            }
        }
    
        if ((Get-FullRowsCount -grid $grid) -eq 0) { 
            $script:APP_CONTEXT.totalFound = 0
            return $false 
        }
    
        $result = [System.Windows.Forms.MessageBox]::Show(
            "There are previous search results. Do you want to clear them?",
            "Confirm",
            [System.Windows.Forms.MessageBoxButtons]::YesNo,
            [System.Windows.Forms.MessageBoxIcon]::Question,
            [System.Windows.Forms.MessageBoxDefaultButton]::Button2
        )
    
        if ($result -eq [System.Windows.Forms.DialogResult]::Yes) { 
            Clear-GridRows -grid $grid | Out-Null
            $script:APP_CONTEXT.totalFound = 0
            return $false
        }
    
        return $true
    }
    
    function Set-StatusTextValue {
        param([string]$msg)
            
        $txtStatusBar = $script:GUI_CONTROLS.txtStatusBar
        if ($txtStatusBar.Text -eq $msg) { return }
        $txtStatusBar.Text = $msg
    } 
    
    function Get-OnErrorHandler {
        return {
            param ([string]$msg)        
            Show-Error $msg
        } 
    }
    
    function Get-OnInfoHandler {
        return {
            param ([string]$msg)
            Show-Info $msg
        } 
    }
    
    
    function Set-SearchStartState {
        Set-RunningState -val $true | Out-Null
        $script:GUI_CONTROLS.txtStatusBar.Text = "Search started"
    }
    
    function Set-SearchStopState {
        param ([string]$msg)
    
        if ($script:APP_CONTEXT.state -eq "exit") { return }
        Set-RunningState -val $false | Out-Null
    
        $statusMsg = $msg
        if ($script:APP_CONTEXT.state -ne "stopped") { $statusMsg = "Search $($script:APP_CONTEXT.state)" }
        $script:GUI_CONTROLS.txtStatusBar.Text = $statusMsg
        Show-Info $msg
    }
    
}

$script:__PS_BUNDLER_MODULES__["1646e008-68e1-4d5e-98f6-cf77399f7ee7"] = {
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["0dae5ace-8836-4cdc-beb1-d306c8f8a1e2"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["d2df1254-0b52-4673-b437-829498abdfe7"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["195f7b49-a5d1-4eea-a36a-5d5c4ea777f7"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["aed65dde-3162-40ad-b88f-3dedb785dce7"]
    
    function Test-Requirements {
        param(
            [boolean]$gui,
            [scriptblock]$onError,
            [scriptblock]$onWarning
        )
    
        if ($gui) {
            $onError = Get-OnErrorHandler
            $onWarning = Get-OnInfoHandler
        }
        else {
            $onError = Get-OnErrorCoreHandler
            $onWarning = Get-OnInfoCoreHandler
        }
    
        $appContext = $script:APP_CONTEXT
    
        $info = ""
        
        $psVer = $PSVersionTable.PSVersion
        
        if ($psVer.Major -lt 5 -or ($psVer.Major -eq 5 -and $psVer.Minor -lt 1)) {
            $info = $info + "Recommended to powershell version 5.1. Current version is: $psVer. Some features may be unsupported.`r`n"
        }    
            
        if ($appContext.features.zip -ne $false) {
    
            try {
                Add-Type -AssemblyName System.IO.Compression -ErrorAction Stop
                Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction Stop
                $appContext.features.zip = $true
            }
            catch {
                $info = "The module System.IO.Compression could not be loaded. The searching in .zip files is not available.`r`n"
                $appContext.features.zip = $false
            }
        }    
    
        
        if ($appContext.features.outlook -ne $false) {
            $appContext.features.outlook = Initialize-OutlookInstance
        
            if (-not $appContext.features.outlook) { $info = $info + "MS Outlook could not be loaded. Searching in .msg files is not available.`r`n" }
        }    
        
        if ($appContext.features.word -ne $false) {
            $appContext.features.word = Initialize-WordInstance
        
        
            if (-not $appContext.features.word) { 
                if (-not $appContext.features.zip) {
                    $info = $info + "MS Word could not be loaded. Searching in MS Word files (.docx, .docm, .doc, .rtf) is not available.`r`n"
                }
                else {
                    $info = $info + "MS Word could not be loaded. Searching in old binary MS Word files (.doc and .rtf) is not available.`r`n" 
                }
            }
        }    
        
        if ($appContext.features.excel -ne $false) {
            $appContext.features.excel = Initialize-ExcelInstance
        
            if (-not $appContext.features.excel) { 
                if (-not $appContext.features.zip) {
                    $info = $info + "MS Excel could not be loaded. Searching in MS Excel files (.xlsx, .xlsm, .xls) is not available.`r`n"
                }
                else {
                    $info = $info + "MS Excel could not be loaded. Searching in old binary MS Excel files (.xls) is not available.`r`n" 
                }
            }
        }    
    
        if ($info -ne "") { &$onWarning $info } 
    
        if (-not $gui) { return }
    
        if ([System.Threading.Thread]::CurrentThread.ApartmentState -ne 'STA') {
            $err = "GUI requires STA-thread. Please restart PowerShell with -STA key"
            &$onError $err 
            exit
        }
    
        try {
            Add-Type -AssemblyName System.Windows.Forms -ErrorAction Stop
            Add-Type -AssemblyName System.Drawing -ErrorAction Stop
            
        }
        catch {
            $err = "The module System.Windows.Forms cannot be loaded"
            &$onError $err
            exit
        }
    }
}

$script:__PS_BUNDLER_MODULES__["8ce2b6be-55f9-4fe2-814c-61bbd81316fa"] = {
    function Start-ProgressBar {
        param(
            [int]$Total,
            [string]$Label = "",
            [boolean]$canStop = $false,
            [int]$ThrottlePercent = 5  
        )
    
        $mainForm = $script:GUI_CONTROLS.form
        
        $formHeight = if ($canStop) { 120 } else { 90 }
        $form = New-Object System.Windows.Forms.Form
        $form.Text = ""
        $form.Size = New-Object System.Drawing.Size(300, $formHeight)
        $form.StartPosition = [System.Windows.Forms.FormStartPosition]::Manual
        $form.FormBorderStyle = [System.Windows.Forms.FormBorderStyle]::FixedDialog
        $form.ControlBox = $false    
        $form.ShowInTaskbar = $false
    
        $form.Top = $mainForm.Top + [int](($mainForm.Height - $form.Height) / 2)
        $form.Left = $mainForm.Left + [int](($mainForm.Width - $form.Width) / 2)
        
        $progressLabel = New-Object System.Windows.Forms.Label
        $progressLabel.AutoSize = $true
        $progressLabel.Location = New-Object System.Drawing.Point(20, 15)
        $progressLabel.Text = $Label
        
        $progressBar = New-Object System.Windows.Forms.ProgressBar
        $progressBar.Minimum = 0
        $progressBar.Maximum = 100
        $progressBar.Value = 0
        $progressBar.Step = 1
        $progressBar.Style = "Continuous"
        $progressBar.Size = New-Object System.Drawing.Size(260, 20)
        $progressBar.Location = New-Object System.Drawing.Point(20, 35)
        
        $percentLabel = New-Object System.Windows.Forms.Label
        $percentLabel.AutoSize = $true
        $percentLabel.Location = New-Object System.Drawing.Point(130, 60)
        $percentLabel.Text = "0 %"
        
        if ($canStop) {
            $btnStop = New-Object System.Windows.Forms.Button
            $btnStop.Text = "Cancel"
            $btnStop.Width = 80
            $btnStop.Height = 25
            $btnStop.Location = New-Object System.Drawing.Point(($progressBar.Right - $btnStop.Width), ($form.Height - $btnStop.Height - 20))
            $btnStop.Add_Click({ 
                    param($s, $e)
    
                    $pb = $s.Parent.Tag
                    $s.Text = "Cancelling..."
                    $s.Enabled = $false
                    $pb.IsCanceled = $true
                })
            $form.Controls.Add($btnStop)
        }
    
        $form.Controls.Add($progressLabel)
        $form.Controls.Add($progressBar)
        $form.Controls.Add($percentLabel)
    
    
        $mainForm.Enabled = $false
        
        $pb = New-Object PSObject
        $pb | Add-Member -MemberType NoteProperty -Name "Total" -Value $Total
        $pb | Add-Member -MemberType NoteProperty -Name "Form" -Value $form
        $pb | Add-Member -MemberType NoteProperty -Name "ProgressBar" -Value $progressBar
        $pb | Add-Member -MemberType NoteProperty -Name "PercentLabel" -Value $percentLabel
        $pb | Add-Member -MemberType NoteProperty -Name "ThrottlePercent" -Value $ThrottlePercent
        $pb | Add-Member -MemberType NoteProperty -Name "CurrentValue" -Value 0
        $pb | Add-Member -MemberType NoteProperty -Name "IsCanceled" -Value $false
        $pb | Add-Member -MemberType NoteProperty -Name "LastPercent" -Value 0
        
        $updateScript = {
            param($Value)
            $this.CurrentValue = $Value
    
            if ($this.Total -eq 0) { return }   
    
            $percent = [math]::Round(($this.CurrentValue / $this.Total) * 100)
            if ($percent -gt 100) { $percent = 100 }
    
            if (-not $this.LastPercent) { $this.LastPercent = 0 }
            
            if (($percent - $this.LastPercent) -ge $this.ThrottlePercent -or $percent -eq 100) {
                $this.ProgressBar.Value = $percent
                $this.PercentLabel.Text = "$percent %"
                [System.Windows.Forms.Application]::DoEvents()
    
                $this.LastPercent = $percent
            }
        }
        $pb | Add-Member -MemberType ScriptMethod -Name "Update" -Value $updateScript
        
        $closeScript = {
            $mainForm = $script:GUI_CONTROLS.form
            $mainForm.Enabled = $true
            $this.Form.Close()
            $this.Form.Dispose()
        }
        $pb | Add-Member -MemberType ScriptMethod -Name "Close" -Value $closeScript
    
        $form.Tag = $pb
    
        $form.Show($mainForm)
        $form.Refresh()
        
        return $pb
    }
}

$script:__PS_BUNDLER_MODULES__["bcd06b4a-9ebe-418e-8fe9-6c61da5fb3f6"] = {
    
    function Initialize-AdvancedGridCheckboxes {
        param (
            [System.Windows.Forms.DataGridView]$grid,
            [string]$checkboxColumn
        )
    
        if (-not $checkboxColumn) { return }
    
        $grid.add_CellPainting({
                param($s, $e)
    
                if ($e.ColumnIndex -ne -0) { return }
                $col = $s.Columns[$e.ColumnIndex]
                $checkName = $col.Tag.columnName   
    
                $e.PaintBackground($e.ClipBounds, $true)
                    
                $state = $false
    
                if ($e.RowIndex -eq -1) { 
                    $allChecked = $true
                    $allUnchecked = $true
                    $dt = $s.DataSource.DataSource
                    foreach ($dr in $dt.Rows) {
                        if ($dr[$checkName] -eq $true) { $allUnchecked = $false }
                        else { $allChecked = $false }
                    }
    
                    if ($allChecked) { $state = $true }
                    elseif ($allUnchecked) { $state = $false }
                    else { $state = $null }
                    $col.Tag.checkState = $state 
                }
                else { 
                    $val = $s.Rows[$e.RowIndex].DataBoundItem[$checkName]
                    if (-not [System.DBNull]::Value.Equals($val)) { $state = [bool]$val } else { $state = $false }
                }
    
                $buttonState = [Windows.Forms.ButtonState]::Normal 
                if ($state) { $buttonState = [Windows.Forms.ButtonState]::Checked }
                
                $cbSize = 14
                $cbX = $e.CellBounds.X + ($e.CellBounds.Width - $cbSize) / 2
                $cbY = $e.CellBounds.Y + ($e.CellBounds.Height - $cbSize) / 2
                $rect = New-Object Drawing.Rectangle([int]$cbX, [int]$cbY, $cbSize, $cbSize)
    
                [Windows.Forms.ControlPaint]::DrawCheckBox($e.Graphics, $rect, $buttonState)
    
                if ($null -eq $state) {
                    $inner = $rect
                    $inner.Inflate(-3, -3)
                    $e.Graphics.FillRectangle([Drawing.Brushes]::Gray, $inner)
                }
    
                $e.Handled = $true
            })
    
        $grid.add_CellClick({
                param($s, $e)
                
                if ($e.ColumnIndex -ne -0) { return }
    
                $col = $s.Columns[$e.ColumnIndex]
                $checkName = $col.Tag.columnName
                $dt = $s.DataSource.DataSource
    
                $state = $false
    
                if ($e.RowIndex -eq -1) {                
                    $state = $col.Tag.checkState
                    $newState = -not $state
                    $col.Tag.checkState = $newState
                    foreach ($r in $dt.rows) {
                        $r[$checkName] = $newState
                    } 
    
                    $s.Invalidate()
                }
                else {                
                    $rowView = $s.Rows[$e.RowIndex].DataBoundItem
                    $val = $rowView[$checkName]
                    if (-not [System.DBNull]::Value.Equals($val)) { $state = [bool]$val } else { $state = $false }
                    $rowView[$checkName] = -not $state
                    $s.InvalidateCell($e.ColumnIndex, -1)
                }
    
                $s.InvalidateCell($e.ColumnIndex, $e.RowIndex)
            })
    
        $grid.add_RowPrePaint({
                param($s, $e)
    
                $col = $s.Columns[0]
                $checkName = $col.Tag.columnName
                $rowView = $s.Rows[$e.RowIndex].DataBoundItem
                $val = $rowView[$checkName]
                $state = $false
                if (-not [System.DBNull]::Value.Equals($val)) { $state = [bool]$val } else { $state = $false }
                
                if (-not $state) { $s.Rows[$e.RowIndex].DefaultCellStyle.ForeColor = [System.Drawing.Color]::Gray }
                else { $s.Rows[$e.RowIndex].DefaultCellStyle.ForeColor = [System.Drawing.SystemColors]::WindowText }
            })
    
    
    }
}

$script:__PS_BUNDLER_MODULES__["2e8d919a-a89b-4f91-a6f8-ea95cd5ed0a3"] = {
    function Start-Debounce {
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
        
        $timer = New-Object System.Windows.Forms.Timer
        $timer.Interval = $DelayMs
        
        $timer | Add-Member -MemberType NoteProperty -Name "_StateObj" -Value $StateObj
        
        $timer.Add_Tick({
                param($t, $e)
    
                $obj = $t._StateObj
                $action = $obj._Action
                $obj._DebounceTimer.Stop()
                $obj._DebounceTimer.Dispose()
                $obj._DebounceTimer = $null
    
                & $action $obj
            })
        
        $StateObj | Add-Member -MemberType NoteProperty -Name "_DebounceTimer" -Value $timer -Force
        $StateObj | Add-Member -MemberType NoteProperty -Name "_Action" -Value $Action -Force
    
        $timer.Start()
    }
    
}

$script:__PS_BUNDLER_MODULES__["8a346704-17d7-455d-8c2f-e3188aa036e5"] = {
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["2e8d919a-a89b-4f91-a6f8-ea95cd5ed0a3"]
    
    function Initialize-GridSearchPanel {
        param(
            [System.Windows.Forms.Control]$container,    
            [System.Windows.Forms.DataGridView]$grid
        )
    
        $panelSearch = New-Object System.Windows.Forms.Panel
    
        $txtSearch = New-Object System.Windows.Forms.TextBox
        $txtSearch.Name = "txtSearch"
        $txtSearch.Width = 100
        $txtSearch.Left = 3
        $txtSearch.BackColor = [System.Drawing.Color]::LemonChiffon
        $txtSearch.BorderStyle = [System.Windows.Forms.BorderStyle]::None
        $txtSearch.Tag = $grid
    
        $prevButton = New-Object System.Windows.Forms.Button
        $prevButton.Text = "<"
        $prevButton.Width = $txtSearch.Height
        $prevButton.Height = $txtSearch.Height
        $prevButton.Left = $txtSearch.Right + 3
        $prevButton.Top = $txtSearch.Top
        $prevButton.FlatStyle = [System.Windows.Forms.FlatStyle]::Flat
        $prevButton.FlatAppearance.BorderSize = 0
        $prevButton.Tag = $grid
        $prevButton.Add_Click({ 
                param($s, $e)
                $txtSearch = $s.Parent.Controls["txtSearch"]
                $txtSearch.Focus()
                Search-AdvancedGridValue -txtFilter $txtSearch -direction "Prev" | Out-Null
            })
        $panelSearch.Controls.Add($prevButton) | Out-Null
        
        $nextButton = New-Object System.Windows.Forms.Button
        $nextButton.Text = ">"
        $nextButton.Width = $txtSearch.Height
        $nextButton.Height = $txtSearch.Height
        $nextButton.Left = $prevButton.Right
        $nextButton.Top = $txtSearch.Top
        $nextButton.FlatStyle = [System.Windows.Forms.FlatStyle]::Flat
        $nextButton.FlatAppearance.BorderSize = 0
        $nextButton.Tag = $grid
        $nextButton.Add_Click({ 
                param($s, $e)
                $txtSearch = $s.Parent.Controls["txtSearch"]
                $txtSearch.Focus()
                Search-AdvancedGridValue -txtFilter $txtSearch -direction "Next" | Out-Null
            })
        $panelSearch.Controls.Add($nextButton) | Out-Null
    
        $closeButton = New-Object System.Windows.Forms.Button
        $closeButton.Text = "X"
        $closeButton.Width = $txtSearch.Height
        $closeButton.Height = $txtSearch.Height
        $closeButton.Left = $nextButton.Right
        $closeButton.Top = $txtSearch.Top
        $closeButton.FlatStyle = [System.Windows.Forms.FlatStyle]::Flat
        $closeButton.FlatAppearance.BorderSize = 0
        $closeButton.Tag = $grid
        $closeButton.Add_Click({ 
                param($s, $e)
                $s.Parent.Visible = $false
                $s.Parent.Controls["txtSearch"].Text = "" 
                $grid = $s.Tag
                Set-AdvancedGridCellHighlight -grid $grid -cell $null | Out-Null
                $grid.Focus()
            })
        $panelSearch.Controls.Add($closeButton) | Out-Null
    
        $panelSearch.Height = $txtSearch.Height
        $panelSearch.Width = $closeButton.Right
        $panelSearch.BackColor = $txtSearch.BackColor
        $panelSearch.Visible = $false
        $panelSearch.Anchor = "Top,Right"
        $panelSearch.Top = $grid.Top + 3
        $panelSearch.Left = $grid.Right - $panelSearch.Width - 3
        $panelSearch.BorderStyle = [System.Windows.Forms.BorderStyle]::FixedSingle
        $panelSearch.Controls.Add($txtSearch) | Out-Null
        
        $container.Controls.Add($panelSearch) | Out-Null
        $panelSearch.BringToFront() | Out-Null
    
        $grid.Tag.panelSearch = $panelSearch
        $grid.Tag.txtSearch = $txtSearch
            
    
        $txtSearch.Add_KeyDown({
                param($s, $e)
                if ($e.KeyCode -eq [System.Windows.Forms.Keys]::Escape) { 
                    $s.Parent.Visible = $false
                    $s.Text = "" 
                    $grid = $s.Tag
                    Set-AdvancedGridCellHighlight -grid $grid -cell $null | Out-Null
                    $grid.Focus()
                }
                elseif (($e.KeyCode -eq [System.Windows.Forms.Keys]::F3 -or $e.KeyCode -eq ([System.Windows.Forms.Keys]::Enter)) -and -not $e.Control) {
                    $direction = if ($e.Shift) { "Prev" } else { "Next" }
                    Search-AdvancedGridValue -txtFilter $s -direction $direction | Out-Null
                }
            }) | Out-Null
    
        $txtSearch.Add_TextChanged({
                param($s, $e)
                Start-Debounce -StateObj $s -Action { param($ctrl) Search-AdvancedGridValue -txtFilter $ctrl }
            }) | Out-Null 
    
    }
    
    function Search-AdvancedGridValue {
        param(
            [System.Windows.Forms.TextBox]$txtFilter,
            [string]$direction = $null
        )
    
        $grid = $txtFilter.Tag
    
        $value = $txtFilter.Text
        if (-not  $value) { 
            Set-AdvancedGridCellHighlight -grid $grid -cell $null | Out-Null
            return 
        }
    
        $rowCount = $grid.Rows.Count
        $colCount = $grid.Columns.Count
        if ($rowCount -eq 0 -or $colCount -eq 0) { return }
        
        $startRow = 0
        $startCol = 0
        if ($grid.CurrentCell) {
            $startRow = $grid.CurrentCell.RowIndex
            $startCol = $grid.CurrentCell.ColumnIndex
        }
    
        $row = $startRow
        $col = $startCol
    
        do {
            if (-not $direction -or $row -ne $startRow -or $col -ne $startCol) {
                $res = Search-AdvancedGridCellValue -grid $grid -rowIndex $row -colIndex $col -value $value
                if ($res) { return }
            }
            
            if ($direction -eq "Prev") {
                $col--
                if ($col -lt 0) {
                    $col = $colCount - 1
                    $row--
                    if ($row -lt 0) { $row = $rowCount - 1 }
                }
            }
            else {
                $col++
                if ($col -ge $colCount) {
                    $col = 0
                    $row++
                    if ($row -ge $rowCount) { $row = 0 }
                }
            }
    
        } while ($row -ne $startRow -or $col -ne $startCol)
    
        if ($direction -and (Search-AdvancedGridCellValue -grid $grid -rowIndex $row -colIndex $col -value $value)) { return }
    
        Set-AdvancedGridCellHighlight -grid $grid -cell $null | Out-Null
    }
    
    function Search-AdvancedGridCellValue {
        param(
            [System.Windows.Forms.DataGridView]$grid,
            [int]$rowIndex,
            [int]$colIndex,
            [string]$value
        )
        
        $dgRow = $grid.Rows[$rowIndex]
        if (-not $dgRow.Visible) { return $false }
        
        $cell = $dgRow.Cells[$colIndex]
        if ($cell.Visible -and $null -ne $cell.FormattedValue -and ($cell.FormattedValue.ToString() -like "*$value*")) {
            $grid.CurrentCell = $cell
            Set-AdvancedGridCellHighlight -grid $grid -cell $cell | Out-Null
            return $true
        }
    
        return $false
    }
    
    function Set-AdvancedGridCellHighlight {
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

$script:__PS_BUNDLER_MODULES__["43780545-00d2-41f9-8252-602851582464"] = {
    function Initialize-AdvancedGridButtons {
        param (
            [System.Windows.Forms.Control]$Container,
            [hashtable[]]$Buttons,
            [int]$PaddingRight,
            [int]$PaddingTop
        )
    
        $spacing = 10
        $y = $PaddingTop - 4
        $x = $Container.ClientSize.Width - $PaddingRight
    
        for ($i = $buttons.Count - 1; $i -ge 0; $i--) {
            $btnInfo = $buttons[$i]
    
            if ($btnInfo.type -eq "button") {
                $ctrl = New-Object System.Windows.Forms.Button
            }
            else { contunue }
    
            $ctrl.Text = $btnInfo.name
            $ctrl.Width = $btnInfo.width
            $ctrl.Height = $btnInfo.height
            $ctrl.Add_Click($btnInfo.onClick)
    
            $x -= $ctrl.Width
            $ctrl.Left = $x
            $ctrl.Top = $y
            $ctrl.Anchor = "Top,Right"
            $Container.Controls.Add($ctrl)
    
            $x -= $spacing
        }
    }
}

$script:__PS_BUNDLER_MODULES__["daf677dc-651e-48c6-96cd-50c7fc5b8973"] = {
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["2e8d919a-a89b-4f91-a6f8-ea95cd5ed0a3"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["cd18ce6c-4171-49a3-bff5-1c569ef5615c"]
    
    function Initialize-GridFilterPanel {
        param(
            [System.Windows.Forms.Control]$container,
            [System.Windows.Forms.DataGridView]$grid
        )
    
        $panelFilter = New-Object System.Windows.Forms.Panel
    
        $txtFilter = New-Object System.Windows.Forms.TextBox
        $txtFilter.Name = "txtFilter"
        $txtFilter.Left = 3
        $txtFilter.Width = 200
        $txtFilter.BorderStyle = [System.Windows.Forms.BorderStyle]::None
        $txtFilter.BackColor = [System.Drawing.Color]::LemonChiffon
        $txtFilter.Tag = $grid
    
        $closeButton = New-Object System.Windows.Forms.Button
        $closeButton.Text = "X"
        $closeButton.Width = $txtFilter.Height
        $closeButton.Height = $txtFilter.Height
        $closeButton.Left = $txtFilter.Right + 3
        $closeButton.Top = $txtFilter.Top
        $closeButton.FlatStyle = [System.Windows.Forms.FlatStyle]::Flat
        $closeButton.FlatAppearance.BorderSize = 0
        $closeButton.Tag = $grid
        $closeButton.Add_Click({ 
                param($s, $e)
                $s.Parent.Controls["txtFilter"].Text = "" 
                $grid = $s.Tag
                $grid.Focus()
            })
        $panelFilter.Controls.Add($closeButton) | Out-Null
    
        $panelFilter.Height = $txtFilter.Height
        $panelFilter.Width = $closeButton.Right
        $panelFilter.Top = $grid.Bottom - $panelFilter.Height
        $panelFilter.Left = $grid.left
        $panelFilter.BackColor = $txtFilter.BackColor
        $panelFilter.Visible = $false
        $panelFilter.Anchor = "Bottom,Left"
        $panelFilter.BorderStyle = [System.Windows.Forms.BorderStyle]::FixedSingle
        $panelFilter.Controls.Add($txtFilter) | Out-Null
        
        $container.Controls.Add($panelFilter) | Out-Null
        $panelFilter.BringToFront() | Out-Null
    
        $grid.Tag.panelFilter = $panelFilter
        $grid.Tag.txtFilter = $txtFilter
            
    
        $txtFilter.Add_KeyDown({
                param($s, $e)
                if ($e.KeyCode -eq [System.Windows.Forms.Keys]::Escape) { 
                    $s.Text = "" 
                    $grid = $s.Tag
                    $grid.Focus()
                }
            }) | Out-Null
    
        $txtFilter.Add_TextChanged({
                param($s, $e)
                $hasFilter = $s.Text.Length -gt 0
                $s.Parent.Visible = $hasFilter
                Start-Debounce -StateObj $s -Action { param($ctrl) Set-AdvancedGridFilter -txtFilter $ctrl }
            }) | Out-Null 
    
    }
    
    function Set-AdvancedGridFilter {
        param([System.Windows.Forms.TextBox]$txtFilter)
        
        $grid = $txtFilter.Tag
        $dt = $grid.DataSource
        $columns = $grid.Columns | Where-Object { $_.Visible }
    
        $filterText = $txtFilter.Text
    
        if (-not $filterText) { 
            $dt.RemoveFilter()
            $grid.DefaultCellStyle.BackColor = [System.Drawing.Color]::White
            return 
        }
    
        $finalFilter = $null
    
        $queryMode = Test-IsTextIsQueryFilter -text $filterText -columns $columns
        if ($queryMode) {
            try {
                $finalFilter = Get-GridQueryFilterString -text $filterText -grid $grid            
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
            $finalFilter = Get-GridSimpleFilterString -text $filterText -columns $columns
            $txtFilter.BackColor = [System.Drawing.Color]::LightYellow
            $txtFilter.Parent.BackColor = [System.Drawing.Color]::LightYellow
        }
    
        if (-not $finalFilter) {
            $dt.RemoveFilter()
            $grid.DefaultCellStyle.BackColor = [System.Drawing.Color]::White
            return
        }
    
        try {
            $dt.Filter = $finalFilter
            $grid.DefaultCellStyle.BackColor = [System.Drawing.Color]::LightCyan
        }
        catch {
            $txtFilter.BackColor = [System.Drawing.Color]::OrangeRed
            $txtFilter.Parent.BackColor = [System.Drawing.Color]::OrangeRed
        }
    
        return
    }
    
    function Test-IsTextIsQueryFilter {
        param(
            [string]$text,
            [System.Windows.Forms.DataGridViewColumn[]]$columns
        )
    
        if (-not $text) { return $false }
    
        return $text.StartsWith('==')
    }
    
    function Get-GridSimpleFilterString {
        param(
            [string]$text,
            [System.Windows.Forms.DataGridViewColumn[]]$columns
        )
    
        if (-not $text) { return $null }
        
        $text = Convert-EscapeRowFilterValue -value $text
        
        $globalFilters = @()
        $isNumeric = $text -match '^-?\d+(\.\d+)?$'
        $isDate = $false
        $parsedDate = Convert-ToDateTime $text
        if ($parsedDate) { $isDate = $true }
    
        foreach ($col in $columns) {
            $colName = Convert-EscapeRowFilterValue -value $col.DataPropertyName
            $colType = $col.ValueType
    
            if (@([int], [long], [double]) -contains $colType -and $isNumeric) { 
                $globalFilters += "$colName = $text"
            }
            elseif ($colType -eq [datetime] -and $isDate) {
                $globalFilters += (Get-FlexibleDateFilter -parsedDate $parsedDate -colName $colName)
            }
            elseif ($colType -eq [string]) {
                $globalFilters += "$colName LIKE '%$text%'"
            }
        }
    
        if ($globalFilters.Count -gt 0) {
            return '(' + [string]::Join(' OR ', $globalFilters) + ')'
        }
        else {
            return $null
        }
    }
    
    function Get-FlexibleDateFilter {
        param(
            [datetime]$parsedDate,
            [string]$colName
        )
    
        if (-not $parsedDate) { return $null }
    
        $fmt = 'yyyy-MM-dd HH:mm:ss'
        $start = $parsedDate
        $end = $null
    
        if ($parsedDate.Second -ne 0) { $end = $parsedDate.AddSeconds(1) }
        elseif ($parsedDate.Minute -ne 0) { $end = $parsedDate.AddMinutes(1) }
        elseif ($parsedDate.Hour -ne 0) { $end = $parsedDate.AddHours(1) }
        elseif ($parsedDate.Day -ne 1) { $end = $parsedDate.AddDays(1) }
        elseif ($parsedDate.Month -ne 1) { $end = $parsedDate.AddMonths(1) }
        else { $end = $parsedDate.AddYears(1) }
    
        return "($colName >= #$($start.ToString($fmt))# AND $colName < #$($end.ToString($fmt))#)"
    }
    
    
    function Get-GridQueryFilterString {
        param(
            [string]$text,
            [System.Windows.Forms.DataGridView]$grid
        )
    
        if ($text -and $text.StartsWith('==')) { $text = $text.Substring(2).Trim() }
        if (-not $text) { return $null }
        
        $tokenPattern = '(\(|\)|[''][^'']*['']|[""][^""]*[""]|!=|>=|<=|=|>|<|LIKE|NOTLIKE|AND|OR|[^\s()=!<>]+)'
    
        $regMatches = [regex]::Matches($text, $tokenPattern, [System.Text.RegularExpressions.RegexOptions]::Singleline)
    
        $tokens = @()
        foreach ($m in $regMatches) { $tokens += $m.Value }
    
        if ($tokens.Count -eq 0) { return $null }
    
        $rootNode = Convert-GridFilterTokensToNodes -tokens $tokens -grid $grid
        $query = Convert-GridFilterNodesToQuery -rootNode $rootNode
        return $query
    }
    
    function Convert-GridFilterTokensToNodes {
        param(
            [string[]]$tokens,
            [System.Windows.Forms.DataGridView]$grid
        )
    
        function ConvertValue ($value, $type) {
            $value = Remove-SurroundingQuotes -Text $value
            if (-not $value) { return $null }
            $value = Convert-EscapeRowFilterValue -value $value
    
            try {
                if ($type -eq [string]) { return $value }
                if ($type -eq [bool]) { return Convert-ToBoolean $value }
                elseif ($type -eq [datetime]) { return  Convert-ToDateTime $value }
                else { return [System.Convert]::ChangeType($value, $type) }
            }
            catch {
                return $null
            }
        }
        
    
        $operators = @('=', '!=', '>', '<', '>=', '<=', 'LIKE', 'NOTLIKE')
    
        $root = @{ Type = 'Group'; Children = @(); Parent = $null }
        $currentGroup = $root
        $curExpression = $null
        $nextToken = "Column"
        $i = 0
    
        while ($i -lt $tokens.Count) {
            $token = $tokens[$i].Trim()
            $upperToken = $token.ToUpper()
            $i++
            
            if ($upperToken -eq '(') {
                if ($nextToken -ne "Column") { Throw "Unexpected '('" } 
                $newGroup = @{ Type = 'Group'; Children = @(); Parent = $currentGroup }
                $currentGroup.Children += , $newGroup
                $currentGroup = $newGroup
                $nextToken = "Column"
                $curExpression = $null
                continue
            }
            
            if ($upperToken -eq ')') {
                if ($currentGroup.Parent) { $currentGroup = $currentGroup.Parent }
                $nextToken = "Logical"
                $curExpression = $null
                continue
            }
            
            if ($upperToken -eq 'AND' -or $upperToken -eq 'OR' ) {
                if ($nextToken -ne "Logical") { Throw "Unexpected logical operator" }
                $currentGroup.Children += , @{ Type = 'Logical'; Value = $token; Parent = $currentGroup }
                $nextToken = "Column"
                $curExpression = $null
                continue
            }
                    
            if ($nextToken -eq 'Column') {
                $columnToken = Remove-SurroundingQuotes -Text $token
                $column = Get-AdvancedGridColumnByToken -columnToken $columnToken -grid $grid
                $colName = $null
                $colType = [string]
                if ($column) { 
                    $colName = $column.Name
                    $colType = $column.ValueType
                }            
                $curExpression = @{ Type = 'Expression'; Column = $colName; Operator = $null; Value = $null; Parent = $currentGroup; ColType = $colType }
                $currentGroup.Children += , $curExpression
                $nextToken = "Operator"
                continue
    
            }
            
            if ($operators -contains $upperToken -and $curExpression) {
                if ($nextToken -ne 'Operator') { Throw "Unexpected operator" }
                if ($curExpression.ColType -ne [string] -and ($upperToken -eq 'LIKE' -or $upperToken -eq 'NOTLIKE')) { Throw "LIKE/NOTLIKE operators is not allowed for non-string columns" }    
                $curExpression.Operator = $upperToken
                $nextToken = "Value"
                continue
            }
            
            if ($nextToken -eq 'Operator' -and $curExpression -and $upperToken -ne 'AND' -and $upperToken -ne 'OR') {
                $operator = 'LIKE'
                if ($curExpression.ColType -ne [string]) { $operator = '=' }
                $curExpression.Operator = $operator
                $curExpression.Value = ConvertValue -value $token -type $curExpression.ColType
                $curExpression = $null
                $nextToken = "Logical"
                continue
            }
            
            if ($nextToken -eq 'Value' -and $curExpression) {
                $curExpression.Value = ConvertValue -value $token -type $curExpression.ColType
                $curExpression = $null
                $nextToken = "Logical"
                continue
            }
            
            if ($curExpression) {            
                $parent = $curExpression.Parent
                $parent.Children = $($parent.Children | Where-Object { -not [object]::ReferenceEquals($_, $curExpression) })
                $curExpression = $null
                $nextToken = "Column"
                continue
            }
    
            Throw "Unexpected token: $token"
        }
    
        return $root
    }
    
    function Convert-GridFilterNodesToQuery {
        param(
            [hashtable]$rootNode
        )
    
        function BuildGroup($children) {
            if (-not $children) { return $null }
    
            $parts = @()
            $prevWasLogical = $true  
            $i = 0
    
            while ($i -lt $children.Count) {
                $child = $children[$i]
                $str = $null
    
                if ($child.Type -eq 'Expression' -and (IsNodeValid $child)) {
                    $v = $child.Value
                    $colType = $child.ColType
    
                    if (@([int], [long], [double], [bool]) -contains $colType) {                     
                    }
                    elseif ($colType -eq [datetime]) {
                        $v = "#$($v.ToString('yyyy-MM-dd HH:mm:ss'))#"
                    }
                    elseif ($child.Operator -eq 'LIKE' -OR $child.Operator -eq 'NOTLIKE') { $v = "'%$v%'" }
                    else { $v = "'$v'" }
    
                    $colName = Convert-EscapeRowFilterValue -value $child.Column
                    if ($child.Operator -eq 'NOTLIKE') { 
                        $str = "NOT ($colName LIKE $v)"
                    }
                    elseif ($colType -eq [bool]) {
                        if ($v) { $str = "$colName = TRUE" }
                        else { $str = "($colName = FALSE) or ($colName IS NULL)" }
                    }
                    else {
                        $str = "$colName $($child.Operator) $v"
                    }
                }
                elseif ($child.Type -eq 'Group') {
                    $str = BuildGroup($child.Children)
                    if ($str -and -not $prevWasLogical) {                    
                        $str = $null
                    }
                }
                elseif ($child.Type -eq 'Logical') {                
                    $nextValid = $false
                    if ($i + 1 -lt $children.Count) {
                        $nextChild = $children[$i + 1]
                        $nextValid = IsNodeValid $nextChild
                    }
    
                    if (-not $prevWasLogical -and $nextValid) {
                        $str = $child.Value
                    }
                }
    
                if ($str) {
                    $parts += $str
                    $prevWasLogical = ($child.Type -eq 'Logical')
                }
    
                $i++
            }
    
            if ($parts.Count -eq 0) { return $null }
    
            return '(' + ($parts -join ' ') + ')'
        }
    
        function IsNodeValid($node) {
            if (-not $node) { return $false }
    
            switch ($node.Type) {
                'Expression' { return ($node.Column -and $node.Operator -and ($node.Value -or $node.Value -is [bool])) }
                'Group' {
                    foreach ($c in $node.Children) {
                        if (IsNodeValid $c) { return $true }
                    }
                    return $false
                }
                default { return $false }
            }
        }
    
        $result = BuildGroup($rootNode.Children)
        
        if ($result -match '^\((.*)\)$') { $result = $matches[1] }
    
        return $result
    }
    
    function Get-AdvancedGridColumnByToken {
        param(
            [string]$columnToken,
            [System.Windows.Forms.DataGridView]$grid
        )
    
        $visibleCols = $grid.Columns | Where-Object { $_.Visible }
    
        if ($columnToken -match '^\d+$') {        
            $displayIndex = [int]$columnToken
            foreach ($c in $visibleCols) {
                if ($c.DisplayIndex + 1 -eq $displayIndex) { return $c }
            }
        }
        else {        
            foreach ($c in $visibleCols) {
                if ($c.Name -ieq $columnToken -or $c.HeaderText -ieq $columnToken) { return $c }
            }
        }
    
        return $null
    }
    
    function Convert-EscapeRowFilterValue($value) {
        if (-not $value) { return "" }
    
        $escaped = $value
        
        $escaped = $escaped.Replace("'", "''")
        
        $escaped = $escaped.Replace("[", "[[]")    
        $escaped = $escaped.Replace("#", "[#]")
        $escaped = $escaped.Replace("%", "[%]")
        $escaped = $escaped.Replace("_", "[_]")
        $escaped = $escaped.Replace("*", "[*]")
    
        return $escaped
    }
}

$script:__PS_BUNDLER_MODULES__["05ceb0e9-3266-4d7d-b417-d902514d09bd"] = {
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["f83d8375-344b-449f-a0da-e7ad6ae34af9"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["8ce2b6be-55f9-4fe2-814c-61bbd81316fa"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["195f7b49-a5d1-4eea-a36a-5d5c4ea777f7"]
    
    function Import-GridFromCsvFile {
        param (
            [System.Windows.Forms.DataGridView]$grid
        )
    
        $dialog = New-Object System.Windows.Forms.OpenFileDialog
        $dialog.Filter = "CSV files (*.csv)|*.csv"
        if ($dialog.ShowDialog() -ne 'OK') { return }
        
        $clearGrid = $false
        if ((Get-FullRowsCount -grid $grid) -gt 0) {
            $result = [System.Windows.Forms.MessageBox]::Show(
                "Do you want to clear the grid before importing?",
                "Import Options",
                [System.Windows.Forms.MessageBoxButtons]::YesNo,
                [System.Windows.Forms.MessageBoxIcon]::Question
            )
    
            if ($result -eq 'Yes') { $clearGrid = $true }
        }
    
        try {
            $data = @(Import-Csv -Path $dialog.FileName -Delimiter ";") 
    
            if ($data.Count -eq 0) {
                Show-Info "File is empty"      
                return
            }
    
            $pb = Start-ProgressBar -Total $data.Count -Label "Importing..." -canStop $true 
            $importedCount = Import-GridFromCsvData -grid $grid -data $data -clearGrid $clearGrid -pb $pb
            $pb.Close()
    
            if ($importedCount -is [bool] -and $importedCount -eq $false) { return }
    
            if (-not $importedCount) {
                Show-Info "No data was imported"
                return
            }
    
            Show-Info "Imported $importedCount rows from file: $($dialog.FileName)"
        }
        catch {
            $grid.ResumeLayout()
            Show-Error "CSV export error:`n$($_.Exception.Message)"
        }
    }
    
    function Import-GridFromCsvData {
        param (
            [System.Windows.Forms.DataGridView]$grid,
            [object[]]$data,
            [boolean]$clearGrid = $false,
            [psobject]$pb
        )
    
        if ($clearGrid) { Clear-GridRows -grid $grid | Out-Null }
    
        if (-not $data -or $data.Count -eq 0) { return 0 }
        
        $csvColumns = @( $data[0] | Get-Member -MemberType NoteProperty | ForEach-Object { $_.Name.ToLower() } )
        
        $columnMap = @{}
        $typesMap = @{}
        for ($i = 0; $i -lt $grid.Columns.Count; $i++) {
            $headerName = [string]$grid.Columns[$i].HeaderText.ToLower()
            if ($csvColumns -contains $headerName) { 
                $columnMap[$headerName] = $grid.Columns[$i].Name 
                $typesMap[$grid.Columns[$i].Name ] = $grid.Columns[$i].ValueType
            }
        }
    
        $dtNew = $grid.DataSource.DataSource.Copy()
    
        $rowsCount = 0
        $importedCount = 0
    
        foreach ($row in $data) {
            $rowsCount++
    
            $newRow = $dtNew.NewRow()
        
            $allEmpty = $true
            $cells = $row.PSObject.Properties
            foreach ($cell in $cells) {
                $cellName = $cell.name.ToLower()
                if (-not $columnMap.ContainsKey($cellName)) { continue }
                $colName = $columnMap[$cellName]
                $colType = $typesMap[$colName]
    
                $value = $cell.value
    
                if ($null -eq $value) { $value = [System.DBNull]::Value }
                else {
                    try {
                        if ($colType -eq [datetime]) { $value = [datetime]::Parse($value) } 
                        elseif ($colType -ne [string]) { $value = [System.Convert]::ChangeType($value, $colType) }
                    }
                    catch { $value = [System.DBNull]::Value }
                }
    
                $newRow[$colName] = $value
                if (-not [System.DBNull]::Value.Equals($value)) { $allEmpty = $false }
            } 
    
            if (-not $allEmpty) {
                $dtNew.Rows.Add($newRow)
                $importedCount++
            }
    
            if (-not $pb) { continue }
            $pb.Update($rowsCount)
            if ($pb.IsCanceled) { return $false }
        }
    
        $grid.DataSource.DataSource = $dtNew
        return $importedCount
    }
}

$script:__PS_BUNDLER_MODULES__["ce642e74-836a-466e-9d11-876050dfe616"] = {
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["f83d8375-344b-449f-a0da-e7ad6ae34af9"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["8ce2b6be-55f9-4fe2-814c-61bbd81316fa"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["195f7b49-a5d1-4eea-a36a-5d5c4ea777f7"]
    
    function Export-GridToCsv {
        param (
            [System.Windows.Forms.DataGridView]$grid,
            [string]$fileName = "data.csv"
        )
    
        $dialog = New-Object System.Windows.Forms.SaveFileDialog
        $dialog.Filter = "CSV files (*.csv)|*.csv"
        $dialog.FileName = $fileName
        if ($dialog.ShowDialog() -ne 'OK') { return }
    
        try {
            $pb = Start-ProgressBar -Total $grid.DataSource.Count -Label "Saving..." -canStop $true
            $gridData = Convert-GridDataViewToObject -grid $grid -pb $pb
    
            if ($gridData -is [bool] -and $gridData -eq $false) { 
                $pb.Close()
                return 
            }
    
            $gridData | Export-Csv -Path $dialog.FileName -Encoding UTF8 -NoTypeInformation -Delimiter ";"
            $pb.Close()
    
            Show-Info "File saved: $($dialog.FileName)"
        }
        catch {
            $pb.Close()
            Show-Error "CSV export error:`n$($_.Exception.Message)"
        }
    }
}

$script:__PS_BUNDLER_MODULES__["cd0efb7d-616d-40fc-9569-3aafee1fc766"] = {
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["ce642e74-836a-466e-9d11-876050dfe616"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["05ceb0e9-3266-4d7d-b417-d902514d09bd"]
    
    function Initialize-AdvancedGridContextMenu {
        param (
            [System.Windows.Forms.DataGridView]$Grid,
            [System.Windows.Forms.ToolStripItem[]]$ContextMenuItems = @(),
            [string]$DefaulExportFileName
        )
        
        $contextMenu = New-Object System.Windows.Forms.ContextMenuStrip
    
        foreach ($menuItem in $ContextMenuItems) {
            $contextMenu.Items.Add($menuItem) | Out-Null
        }
        
        $menuItemExportToFile = New-Object System.Windows.Forms.ToolStripMenuItem "Export to file"
        $menuItemExportToFile.Add_Click({
                param($s, $e)
    
                $menu = $s.Owner  
                $grid = $menu.SourceControl
                Export-GridToCSV -grid $grid -fileName $grid.Tag.defaulExportFileName | Out-Null
            }) | Out-Null
        $contextMenu.Items.Add($menuItemExportToFile) | Out-Null
        
        $menuItemImportFromFile = New-Object System.Windows.Forms.ToolStripMenuItem "Import from file"
        $menuItemImportFromFile.Add_Click({ 
                param($s, $e)
    
                $menu = $s.Owner  
                $grid = $menu.SourceControl
                Import-GridFromCsvFile -grid $grid | Out-Null
            }) | Out-Null
        $contextMenu.Items.Add($menuItemImportFromFile) | Out-Null
    
        $grid.ContextMenuStrip = $contextMenu
    }
    
}

$script:__PS_BUNDLER_MODULES__["84a08cfc-40f4-435e-8446-6160c3b8d5d1"] = {
    function Initialize-AdvancedGridColumns {
        param (
            [System.Windows.Forms.DataGridView]$Grid,
            [System.Windows.Forms.DataGridViewColumn[]]$Columns,
            [string]$CheckboxColumn
        )
        
        $dt = New-Object System.Data.DataTable
    
        if ($CheckboxColumn) {
            $colCheck = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
            $colCheck.HeaderText = $CheckboxColumn
            $colCheck.FillWeight = 10
            $colCheck.Tag = @{
                columnName = $CheckboxColumn
                checkState = $null
            }
            $colCheck.Name = $CheckboxColumn
            $colCheck.ValueType = [bool]
            $dt.Columns.Add($CheckboxColumn, [bool]) | Out-Null
            $grid.Columns.Add($colCheck) | Out-Null
        }
            
        foreach ($col in $Columns) {
            $col.DataPropertyName = $col.Name
            $type = [string]
            if ($col.ValueType) { $type = $col.ValueType }
            $dt.Columns.Add($col.Name, $type) | Out-Null 
            $grid.Columns.Add($col) | Out-Null
        }
    
        $binding = New-Object System.Windows.Forms.BindingSource
        $binding.DataSource = $dt
        $grid.DataSource = $binding
    }
}

$script:__PS_BUNDLER_MODULES__["bb5c5a76-51e3-44d0-9b22-ddd32af26b0d"] = {
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["43780545-00d2-41f9-8252-602851582464"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["84a08cfc-40f4-435e-8446-6160c3b8d5d1"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["cd0efb7d-616d-40fc-9569-3aafee1fc766"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["8a346704-17d7-455d-8c2f-e3188aa036e5"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["daf677dc-651e-48c6-96cd-50c7fc5b8973"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["f83d8375-344b-449f-a0da-e7ad6ae34af9"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["bcd06b4a-9ebe-418e-8fe9-6c61da5fb3f6"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["8ce2b6be-55f9-4fe2-814c-61bbd81316fa"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["195f7b49-a5d1-4eea-a36a-5d5c4ea777f7"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["cd18ce6c-4171-49a3-bff5-1c569ef5615c"]
    
    function Initialize-AdvancedGrid {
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
    
        $grid = New-Object System.Windows.Forms.DataGridView
        $grid.Tag = @{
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
    
        $containerInnerWidth = $Container.ClientSize.Width - $FORM_PADDING_LEFT - $FORM_PADDING_RIGHT
    
        $gridTop = $PaddingTop
        if ($headerLabelText) {
            $lbGridHeader = New-Object System.Windows.Forms.Label
            $lbGridHeader.Text = $HeaderLabelText
            $lbGridHeader.Top = $PaddingTop
            $lbGridHeader.Left = $PaddingLeft
            $lbGridHeader.Height = $HeaderLabelHeight
            $lbGridHeader.Width = if ($HeaderLabelWidth) { $HeaderLabelWidth } else { $containerInnerWidth }
            $lbGridHeader.Anchor = "Top, Left"
            $grid.Tag.lbGridHeader = $lbGridHeader
            $container.Controls.Add($lbGridHeader) | Out-Null
            $gridTop = $lbGridHeader.Bottom
    
            if ($HeaderLabelTooltip) {
                $ttpHeaderLabel = New-Object System.Windows.Forms.ToolTip
                $ttpHeaderLabel.SetToolTip($lbGridHeader, $HeaderLabelTooltip)
                $ttpHeaderLabel.IsBalloon = $true
            }
        }
    
        Initialize-AdvancedGridButtons -Container $container -Buttons $Buttons -PaddingRight $PaddingRight -PaddingTop $PaddingTop | Out-Null
    
        $grid.AutoGenerateColumns = $false
    
        $grid.Top = $gridTop
        $grid.Left = $PaddingLeft
        $grid.Height = if ($Height) { $height } else { $Container.ClientSize.Height - $gridTop - $PaddingBottom }
        $grid.Width = if ($width) { $width } else { $containerInnerWidth }
        $grid.ReadOnly = $ReadOnly
        $grid.SelectionMode = $SelectionMode
        $grid.MultiSelect = $MultiSelect
        $grid.AllowUserToAddRows = $false
        $grid.AutoSizeRowsMode = $AutoSizeRowsMode
        $grid.AutoSizeColumnsMode = $AutoSizeColumnsMode
        $grid.Anchor = $Anchor
        $grid.RowHeadersVisible = $RowHeadersVisible
        $grid.Add_KeyDown({
                param($s, $e)
    
                if ($s.Tag.onKeyDown) {
                    $cont = & $s.Tag.onKeyDown $s $e
                    if ($cont -is [bool] -and $cont -eq $false) { return }
                }
    
                if ($e.KeyCode -eq [System.Windows.Forms.Keys]::Back) {
                    $txtFilter = $s.Tag.txtFilter
                    if ($txtFilter.Text.Length -le 0) { return }
                    
                    $txtFilter.Text = $txtFilter.Text.Substring(0, $txtFilter.Text.Length - 1)
                    $txtFilter.SelectionStart = $txtFilter.Text.Length
                    $txtFilter.SelectionLength = 0
                    
                }
                elseif ($e.KeyCode -eq [System.Windows.Forms.Keys]::Escape) { 
                    $panelSearch = $s.Tag.panelSearch
                    $txtSearch = $s.Tag.txtSearch
                    if ($panelSearch.Visible) {
                        $panelSearch.Visible = $false
                        $txtSearch.Text = ""
                        $grid = $txtSearch.Tag
                        Set-AdvancedGridCellHighlight -grid $grid -cell $null | Out-Null
                        return
                    }
    
                    $txtFilter = $s.Tag.txtFilter
                    $txtFilter.Text = ""
                }
                elseif ($e.Control -and $e.KeyCode -eq [System.Windows.Forms.Keys]::F) {
                    $panelSearch = $s.Tag.panelSearch
                    $txtSearch = $s.Tag.txtSearch
                    
                    if ($panelSearch.Visible) {
                        $panelSearch.Visible = $false
                        $txtSearch.Text = ""
                        return
                    }
                    
                    $panelSearch.Visible = $true
                    $txtSearch.Focus()      
                }
                elseif ($e.KeyCode -eq 'Delete' -and -not $e.Control -and -not $e.Alt -and -not $e.Shift) {
                    $dt = $s.DataSource.DataSource
                    if ($s.SelectedRows.Count -eq $dt.Rows.Count) {                    
                        $dt.Rows.Clear()
                        $e.SuppressKeyPress = $true
                        return
                    }
                } 
            }) | Out-Null
    
        $grid.Add_KeyPress({
                param($s, $e)
    
                if ($s.Tag.onKeyPress) {
                    $cont = & $s.Tag.onKeyPress $s $e
                    if ($cont -is [bool] -and $cont -eq $false) { return }
                }
                
                if ([char]::IsControl($e.KeyChar)) { return }
    
                $txtFilter = $s.Tag.txtFilter
                $txtFilter.Text += $e.KeyChar
                
                $txtFilter.SelectionStart = $txtFilter.Text.Length
                $txtFilter.SelectionLength = 0
            }) | Out-Null
        
        $grid.Add_PreviewKeyDown({
                param($s, $e)
                if ($s.Tag.onPreviewKeyDown) { & $s.Tag.onPreviewKeyDown $s $e }
            })
    
        $grid.Add_CellClick({
                param($s, $e)
                if ($s.Tag.onCellClick) { & $s.Tag.onCellClick $s $e }
            }) | Out-Null
        
        $grid.Add_CellDoubleClick({
                param($s, $e)
                if ($s.Tag.onCellDoubleClick) { & $s.Tag.onCellDoubleClick $s $e }
            }) | Out-Null
    
        $grid.Add_MouseDown({
                param($s, $e)
                if ($e.Button -eq [System.Windows.Forms.MouseButtons]::Right) {
                    $hit = $s.HitTest($e.X, $e.Y)
                    if ($hit.RowIndex -lt 0) { return }
                    
                    $row = $s.Rows[$hit.RowIndex]
                    if ($row.Selected) { return }
    
                    $s.ClearSelection()
                    $row.Selected = $true
                    $s.CurrentCell = $row.Cells[0]
                 }
            })
    
        Initialize-AdvancedGridCheckboxes -Grid $grid -checkboxColumn $CheckboxColumn | Out-Null
        Initialize-AdvancedGridColumns -Grid $grid -Columns $Columns -CheckboxColumn $CheckboxColumn | Out-Null
        Initialize-AdvancedGridContextMenu -Grid $grid -ContextMenuItems $ContextMenuItems -DefaulExportFileName $DefaulExportFileName | Out-Null
    
        $container.Controls.Add($grid) | Out-Null
    
        Initialize-GridFilterPanel -container $container -Grid $grid | Out-Null
        Initialize-GridSearchPanel -container $container -Grid $grid | Out-Null
       
        return $grid
    }
    
    
}

$script:__PS_BUNDLER_MODULES__["24da8920-6eee-45c7-af34-76ae544f6cc2"] = {
    
    function Find-FormControl {
        param (
            [System.Windows.Forms.Control]$container,
            [string]$name
        )
    
        foreach ($control in $container.Controls) {
            if ($control.Name -eq $name) { return $control }
            if ($control.HasChildren) {
                $found = Find-FormControl -container $control -name $name
                if ($found) { return $found }
            }
    
            if (-not ($control -is [System.Windows.Forms.ToolStrip])) { continue }
            
            foreach ($item in $control.Items) {
                if ($item.Name -eq $name) { return $item }
            }
        }
    
        return $null
    }
    
    function Set-ControlEnabledRecursive {
        param (
            [System.Windows.Forms.Control]$container,
            [boolean]$state,
            [hashtable]$ignore
        )
    
        foreach ($control in $container.Controls) {
            if ($control.HasChildren) {
                if ($ignore -and $ignore[$control.Name]) { continue }
                
                $control.Enabled = $state
                Set-ControlEnabledRecursive -container $control -state $state -ignore $ignore
            }
        }
    }
}

$script:__PS_BUNDLER_MODULES__["5f50eb87-8c53-4cf5-a550-08f45019b4f9"] = {
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["bb5c5a76-51e3-44d0-9b22-ddd32af26b0d"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["f83d8375-344b-449f-a0da-e7ad6ae34af9"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["195f7b49-a5d1-4eea-a36a-5d5c4ea777f7"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["8ce2b6be-55f9-4fe2-814c-61bbd81316fa"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["1187ffc7-14ee-4a31-ac4d-47b8a0467d20"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["c07e4384-6f66-440c-b7ed-54b7a5edfcbf"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["24da8920-6eee-45c7-af34-76ae544f6cc2"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["cd18ce6c-4171-49a3-bff5-1c569ef5615c"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["070770c6-32ea-419d-9a04-23052da2d74c"]
    
    $script:TEMP_FILE_PATH_TO_OPEN = ""
    
    function Initialize-GridResults {
        param (
            [System.Windows.Forms.Form]$form,
            [System.Windows.Forms.Control]$container
        )
    
    
        $columns = Get-GridResultsColumns
        $contextMenuItems = Get-GridResultsContextMenu
    
        $onCellDoubleClick = {
            param($s, $e)
    
            $form = $script:GUI_CONTROLS.form
            $rowIndex = $e.RowIndex
            if ($rowIndex -ge 0) {
                $row = $s.Rows[$rowIndex]
                $script:TEMP_FILE_PATH_TO_OPEN = $row.Cells["FilePath"].Value
                
                $null = $form.BeginInvoke([System.Windows.Forms.MethodInvoker] {
                        Open-FileView $script:TEMP_FILE_PATH_TO_OPEN
                    })
            }
        }
    
        $onKeyDown = {
            param($s, $e)
            
            if ($e.KeyCode -eq [System.Windows.Forms.Keys]::Enter) {
                if (-not $e.Shift -and -not $e.Control) { Open-GridResultFiles -grid $s | Out-Null } 
                elseif ($e.Shift -and -not $e.Control) { Open-GridResultFileFolders -grid $s | Out-Null }
                $e.SuppressKeyPress = $true
            }
        }
    
        $grid = Initialize-AdvancedGrid `
            -Container $container `
            -Columns $columns `
            -HeaderLabelHeight $LABEL_HEIGHT `
            -PaddingTop $FORM_PADDING_TOP `
            -PaddingBottom $FORM_PADDING_BOTTOM `
            -PaddingLeft $FORM_PADDING_LEFT `
            -PaddingRight $FORM_PADDING_RIGHT `
            -HeaderLabelText "Results:" `
            -MultiSelect $true `
            -ContextMenuItems $contextMenuItems `
            -DefaulExportFileName "results.csv" `
            -OnKeyDown $onKeyDown `
            -OnCellDoubleClick $onCellDoubleClick
    
        $script:GUI_CONTROLS.gridResults = $grid
    }
    
    function Get-GridResultsColumns {
        $colNum = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
        $colNum.Name = "#"
        $colNum.HeaderText = "#"
        $colNum.ValueType = [long]
        $colNum.FillWeight = 10
    
        $colFilePath = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
        $colFilePath.Name = "FilePath"
        $colFilePath.HeaderText = "File Path"
        $colFilePath.FillWeight = 130
        $colFilePath.DefaultCellStyle.WrapMode = [System.Windows.Forms.DataGridViewTriState]::True
    
        $colFileSize = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
        $colFileSize.Name = "FileSize"
        $colFileSize.HeaderText = "Size"
        $colFileSize.DefaultCellStyle.Alignment = [System.Windows.Forms.DataGridViewContentAlignment]::MiddleRight
        $colFileSize.ValueType = [long]
        $colFileSize.DefaultCellStyle.Format = "N0"
        $colFileSize.FillWeight = 20
    
        $colFileDate = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
        $colFileDate.Name = "FileDate"
        $colFileDate.HeaderText = "Date"
        $colFileDate.DefaultCellStyle.Alignment = [System.Windows.Forms.DataGridViewContentAlignment]::MiddleCenter
        $colFileDate.ValueType = [datetime]
        $colFileDate.DefaultCellStyle.WrapMode = [System.Windows.Forms.DataGridViewTriState]::True
        $colFileDate.DefaultCellStyle.Format = "yyyy-MM-dd HH:mm:ss"
        $colFileDate.FillWeight = 20
    
        $colContent = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
        $colContent.Name = "Content"
        $colContent.HeaderText = "Content"
        $colContent.FillWeight = 70
        $colContent.DefaultCellStyle.WrapMode = [System.Windows.Forms.DataGridViewTriState]::True
    
        $colRuleDesc = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
        $colRuleDesc.Name = "RuleDesc"
        $colRuleDesc.HeaderText = "Rule"
        $colRuleDesc.FillWeight = 50
        $colRuleDesc.DefaultCellStyle.WrapMode = [System.Windows.Forms.DataGridViewTriState]::True
    
        return @($colNum, $colFilePath, $colFileSize, $colFileDate, $colContent, $colRuleDesc)
    }
    
    function Get-GridResultsContextMenu {    
        $menuItemOpenFile = New-Object System.Windows.Forms.ToolStripMenuItem "Open File                            ENTER" 
        $menuItemOpenFile.Add_Click({ 
                param($s, $e)
                $grid = $script:GUI_CONTROLS.gridResults
                Open-GridResultFiles -grid $grid | Out-Null 
            })
        
        $menuItemOpenFolder = New-Object System.Windows.Forms.ToolStripMenuItem "Open Folder                       SHIFT+ENTER"
        $menuItemOpenFolder.Add_Click({
                param($s, $e)
                $grid = $script:GUI_CONTROLS.gridResults
                Open-GridResultFileFolders -grid $grid | Out-Null
            })
        
        $separator1 = New-Object System.Windows.Forms.ToolStripSeparator
        
        $menuItemCopyFileWithFullPath = New-Object System.Windows.Forms.ToolStripMenuItem "Copy file with full path"
        $menuItemCopyFileWithFullPath.ShortcutKeys = [System.Windows.Forms.Keys]::Control -bor [System.Windows.Forms.Keys]::Shift -bor [System.Windows.Forms.Keys]::S
        $menuItemCopyFileWithFullPath.ShowShortcutKeys = $true
        $menuItemCopyFileWithFullPath.Add_Click({
                param($s, $e)
    
                $grid = $script:GUI_CONTROLS.gridResults
                $rows = $grid.SelectedRows
                if ($null -eq $rows -or $rows.Count -eq 0) { return }
    
                $folder = Select-DestinationFolderForCopy
                if (-not $folder) { return }
                
                $files = @(Get-GridResultSelectedUniqueFiles -grid $grid)
                Copy-FilesWithFullPath -Files $files -DestRoot $folder
            })
        
        $menuItemClipboardCopy = New-Object System.Windows.Forms.ToolStripMenuItem "Copy file to clipboard"
        $menuItemClipboardCopy.ShortcutKeys = [System.Windows.Forms.Keys]::Control -bor [System.Windows.Forms.Keys]::Shift -bor [System.Windows.Forms.Keys]::C
        $menuItemClipboardCopy.ShowShortcutKeys = $true
    
        $menuItemClipboardCopy.Add_Click({
                param($s, $e)
                $grid = $script:GUI_CONTROLS.gridResults
                Copy-SelectedFilesToClipboard $grid | Out-Null
            })
        
        $separator2 = New-Object System.Windows.Forms.ToolStripSeparator
    
        return @($menuItemOpenFile, $menuItemOpenFolder, $separator1, $menuItemCopyFileWithFullPath, $menuItemClipboardCopy, $separator2)
    }
    
    function Copy-SelectedFilesToClipboard {
        param([System.Windows.Forms.DataGridView]$grid)
    
        $rows = $grid.SelectedRows
        if ($null -eq $rows -or $rows.Count -eq 0) { return }
    
        $fileList = New-Object System.Collections.Specialized.StringCollection
        foreach ($row in $rows) {
            $filePath = $row.Cells["FilePath"].Value
            if ($fileList.Contains($filePath)) { continue }
            $fileList.Add($filePath)
        }
    
        Copy-FilesToClipboard $fileList
    }
    
    function Copy-FilesWithFullPath {
        param(
            [string[]]$Files,
            [string]$DestRoot
        )
    
        if ($Files.Count -eq 0) { return }
    
        $errors = @()
        $total = $files.Count
        $copied = 0
        $current = 0
    
        $pb = Start-ProgressBar -Total $total -Label "Copying..."
        foreach ($file in $Files) {
            $err = Copy-FileWithFullPath -SourceFile $file -DestRoot $DestRoot
            if (-not $err) {
                $copied++
            }
            else {
                $errors += ($file + " - " + $err)
            }
            
            $current++
            $pb.Update($current)
        }
        $pb.Close()
    
        
        if ($errors.Count -eq 0) { return }
    
        $resultMsg = "Copied $copied of $total files to '$DestRoot'"
        $resultMsg += "`r`n`r`nErrors:`r`n`r`n"
    
        $maxShow = 5
        $shown = @($errors | Select-Object -First $maxShow)
        $resultMsg += ($shown -join "`r`n`r`n")
    
        if ($errors.Count -gt $maxShow) {
            $more = $errors.Count - $maxShow
            $resultMsg += "`r`n`r`n...and $more more errors"
        }
        
        Show-Info $resultMsg
    }
    
    $script:LAST_DESCTINATION_PATH = ""
    function Select-DestinationFolderForCopy {
        $dialog = New-Object System.Windows.Forms.FolderBrowserDialog
    
        if ($script:LAST_DESCTINATION_PATH -and (Test-Path $script:LAST_DESCTINATION_PATH)) {
            $dialog.SelectedPath = $script:LAST_DESCTINATION_PATH
        }
    
        $result = $dialog.ShowDialog()
        if ($result -eq [System.Windows.Forms.DialogResult]::OK) {
            $script:LAST_DESCTINATION_PATH = $dialog.SelectedPath
            return $script:LAST_DESCTINATION_PATH
        }
        else {
            return $null
        }
    }
    
    function Open-GridResultFiles {
        param ([System.Windows.Forms.DataGridView]$grid)
    
        $files = @(Get-GridResultSelectedUniqueFiles -grid $grid)
        if ($files.Count -eq 0) { return }
    
        $i = 0
        foreach ($file in $files) {
            Open-FileView $file
            $i++
            if ($i -ge 20) { break }
        }
    }
    
    function Open-GridResultFileFolders {
        param ([System.Windows.Forms.DataGridView]$grid)
    
        $files = @(Get-GridResultSelectedUniqueFiles -grid $grid)
        if ($files.Count -eq 0) { return }
    
        $i = 0
        foreach ($file in $files) {
            Open-FileFolder $file
            $i++
            if ($i -ge 20) { break }
        }
    }
    
    function Get-GridResultSelectedUniqueFiles {
        param ([System.Windows.Forms.DataGridView]$grid)
    
        $rows = $grid.SelectedRows
        if ($null -eq $rows -or $rows.Count -eq 0) { return ,@() }
    
        $files = @()
        foreach ($row in $rows) {
            $filePath = $row.Cells["FilePath"].Value
            $files += $filePath
        }
        
        return @(Get-UniqueStringValuesArray -Arr $files)
    }
    
    function Add-ToSearchResult {
        param(
            [string]$resultFilePath,
            [System.Collections.Specialized.OrderedDictionary]$values
        )
    
        $grid = $script:GUI_CONTROLS.gridResults
        $script:APP_CONTEXT.totalFound++
    
        $values["#"] = $script:APP_CONTEXT.totalFound
    
        Add-GridRow -grid $grid -values $values
    
        $script:APP_CONTEXT.session.unsaved = $true
    
        if (-not $resultFilePath) { return }
        Add-ValueToResultFile -savePath $resultFilePath -values $values 
    }
    
}

$script:__PS_BUNDLER_MODULES__["831b5244-c2a9-464b-894c-bd8cf8a5ecdf"] = {
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["1187ffc7-14ee-4a31-ac4d-47b8a0467d20"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["5f50eb87-8c53-4cf5-a550-08f45019b4f9"]
    
    function Initialize-TabResults {
        param (
            [System.Windows.Forms.Form]$form,
            [System.Windows.Forms.TabControl]$tabControl
        )
    
        $tabPageResult = New-Object System.Windows.Forms.TabPage
        $script:GUI_CONTROLS.tabPageResult = $tabPageResult
        $tabPageResult.Name = "tabPageResult"
        $tabPageResult.Text = 'Results'
        $tabControl.TabPages.Add($tabPageResult)
        [void]$tabPageResult.Handle 
        
        Initialize-GridResults -form $form -container $tabPageResult | Out-Null    
        
    }
}

$script:__PS_BUNDLER_MODULES__["4a4aea57-afa7-4d45-8793-dfd883af5df1"] = {
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["d2df1254-0b52-4673-b437-829498abdfe7"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["f83d8375-344b-449f-a0da-e7ad6ae34af9"]
    
    function Save-Session {
        try {
            $dialog = New-Object System.Windows.Forms.SaveFileDialog
            $dialog.Filter = "XML files (*.xml)|*.xml"
            $dialog.FileName = "search-session.xml"
            if ($dialog.ShowDialog() -ne 'OK') { return }
    
            $gridResults = $script:GUI_CONTROLS.gridResults
            $gridLocations = $script:GUI_CONTROLS.gridLocations
            $gridSearchPatterns = $script:GUI_CONTROLS.gridSearchPatterns
            $state = @{}
    
            $pbStep = 0
            $pb = Start-ProgressBar -Total 3 -Label "Saving..." -canStop $true
    
            $sw = [System.Diagnostics.Stopwatch]::StartNew()
    
            $dtResultsXml = New-Object System.IO.StringWriter
            $dtResults = $gridResults.DataSource.DataSource
            if (-not $dtResults.TableName) { $dtResults.TableName = "GridResults" }
            $dtResults.WriteXml($dtResultsXml, [System.Data.XmlWriteMode]::WriteSchema)
            $pbStep++
            $pb.Update($pbStep)
    
            $dtLocationsXml = New-Object System.IO.StringWriter
            $dtLocations = $gridLocations.DataSource.DataSource
            if (-not $dtLocations.TableName) { $dtLocations.TableName = "GridLocations" }
            $dtLocations.WriteXml($dtLocationsXml, [System.Data.XmlWriteMode]::WriteSchema)
            $pbStep++
            $pb.Update($pbStep)
    
            $dtSearchPatternsXml = New-Object System.IO.StringWriter
            $dtSearchPatterns = $gridSearchPatterns.DataSource.DataSource
            if (-not $dtSearchPatterns.TableName) { $dtSearchPatterns.TableName = "GridSearchPatterns" }
            $dtSearchPatterns.WriteXml($dtSearchPatternsXml, [System.Data.XmlWriteMode]::WriteSchema)
            $pbStep++
            $pb.Update($pbStep)
    
    
            $resumeLocationValue = $null
            $resumeLocationType = $null
            $resumeFilePath = $null
            $totalFound = 0
            if ($script:APP_CONTEXT.session) {
                $resumeLocationValue = $script:APP_CONTEXT.session.locationValue
                $resumeLocationType = $script:APP_CONTEXT.session.locationType
                $resumeFilePath = $script:APP_CONTEXT.session.filePath
                $totalFound = $script:APP_CONTEXT.totalFound
            }
    
            $state["GridResults"] = $dtResultsXml.ToString()
            $state["GridLocations"] = $dtLocationsXml.ToString()        
            $state["GridSearchPatterns"] = $dtSearchPatternsXml.ToString()
            $state["AllowedMasks"] = $script:GUI_CONTROLS.txtAllowedMasks.Text
            $state["ExcludedMasks"] = $script:GUI_CONTROLS.txtExcludedMasks.Text
            $state["MaxFileSize"] = $script:GUI_CONTROLS.cbMaxFileSize.Text
            $state["Encodings"] = Get-TabConfigEncodings
            $state["AutoSaveResults"] = $script:GUI_CONTROLS.chbAutoSaveResults.Checked
            $state["ResultFilePath"] = $script:GUI_CONTROLS.txtAutoSaveResults.Text.Trim()
            $state["FileDateStart"] = $script:GUI_CONTROLS.dpFileDateStart.Text
            $state["FileDateEnd"] = $script:GUI_CONTROLS.dpFileDateEnd.Text
            $state["ResumeLocationValue"] = $resumeLocationValue
            $state["ResumeLocationType"] = $resumeLocationType
            $state["ResumeFilePath"] = $resumeFilePath
            $state["VisitedPaths"] = $script:APP_CONTEXT.session.visitedPaths
            $state["TotalFound"] = $totalFound
    
            $state | Export-Clixml $dialog.FileName
    
            $pb.Close()
            $sw.Stop()
    
            $script:APP_CONTEXT.session.unsaved = $false
            $time = Format-SecondsToReadableTime -seconds $sw.Elapsed.TotalSeconds
    
            Show-Info "Session saved to file: $($dialog.FileName) in $time"
        }
        catch {
            $pb.Close()
            Write-Error "Failed to save session: $($_.Exception)"
            Show-Error "Failed to save session: $($_.Exception.Message)"
        }
    }
    
    function Restore-Session {
        if ($PSVersionTable.PSVersion.Major -lt 5) {         
            Show-Error "This function is not supported in PowerShell 2.0"
            return 
        }
    
        try {
            $dialog = New-Object System.Windows.Forms.OpenFileDialog
            $dialog.Filter = "XML files (*.xml)|*.xml"
            if ($dialog.ShowDialog() -ne 'OK') { return }
    
    
            if (-not (Test-Path $dialog.FileName)) {
                Show-Error "File not found: $($dialog.FileName)"
                return $null
            }
    
            $gridResults = $script:GUI_CONTROLS.gridResults
            $gridLocations = $script:GUI_CONTROLS.gridLocations
            $gridSearchPatterns = $script:GUI_CONTROLS.gridSearchPatterns
    
            $pbStep = 0
            $sw = [System.Diagnostics.Stopwatch]::StartNew()
            $pb = Start-ProgressBar -Total 3 -Label "Loading..." -canStop $true 
    
            $state = Import-Clixml $dialog.FileName
    
            $reader = New-Object System.IO.StringReader($state["GridSearchPatterns"])
            $dtPatterns = New-Object System.Data.DataTable
            [void]$dtPatterns.ReadXml($reader)
            $gridSearchPatterns.DataSource.DataSource = $dtPatterns
            $pbStep++
            $pb.Update($pbStep)
    
            $reader = New-Object System.IO.StringReader($state["GridLocations"])
            $dtLocations = New-Object System.Data.DataTable
            [void]$dtLocations.ReadXml($reader)
            $gridLocations.DataSource.DataSource = $dtLocations
            $pbStep++
            $pb.Update($pbStep)
    
            $reader = New-Object System.IO.StringReader($state["GridResults"])
            $dtResults = New-Object System.Data.DataTable
            [void]$dtResults.ReadXml($reader)
            $gridResults.DataSource.DataSource = $dtResults
            $pbStep++
            $pb.Update($pbStep)
    
            $script:GUI_CONTROLS.txtAllowedMasks.Text = $state["AllowedMasks"]
            $script:GUI_CONTROLS.txtExcludedMasks.Text = $state["ExcludedMasks"]
            $script:GUI_CONTROLS.cbMaxFileSize.Text = $state["MaxFileSize"]
            Set-TabConfigEncodings -encodings $state["Encodings"]
            $script:GUI_CONTROLS.dpFileDateStart.Text = $state["FileDateStart"]
            $script:GUI_CONTROLS.dpFileDateEnd.Text = $state["FileDateEnd"]
            $script:GUI_CONTROLS.chbAutoSaveResults.Checked = $state["AutoSaveResults"]
            $script:GUI_CONTROLS.txtAutoSaveResults.Text = $state["ResultFilePath"]
            $script:APP_CONTEXT.session.locationValue = $state["ResumeLocationValue"]
            $script:APP_CONTEXT.session.locationType = $state["ResumeLocationType"]
            $script:APP_CONTEXT.session.filePath = $state["ResumeFilePath"]
            $script:APP_CONTEXT.session.visitedPaths = $state["VisitedPaths"]
            $script:APP_CONTEXT.totalFound = [int]$state["TotalFound"]
    
            if ($script:APP_CONTEXT.session.locationValue -and $script:APP_CONTEXT.session.locationType -and $script:APP_CONTEXT.session.filePath) {
                $script:GUI_CONTROLS.txtStatusBar.Text = "Search stopped at $($script:APP_CONTEXT.session.filePath)"
            }
            else { $script:GUI_CONTROLS.txtStatusBar.Text = "Session resumed" }
    
            Set-RunningState -val $false | Out-Null
    
            $script:APP_CONTEXT.session.unsaved = $false
    
            $pb.Close()
            $time = Format-SecondsToReadableTime -seconds $sw.Elapsed.TotalSeconds
            Show-Info "Session loaded in $time"
        }
        catch {
            $pb.Close()
            Write-Error "Error loading session: $($_.Exception)"
            Show-Error "Error loading session: $($_.Exception.Message)"
        }
    }
    
}

$script:__PS_BUNDLER_MODULES__["20acd722-023f-47fa-a474-a7076d41de2e"] = {
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["195f7b49-a5d1-4eea-a36a-5d5c4ea777f7"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["bb5c5a76-51e3-44d0-9b22-ddd32af26b0d"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["f83d8375-344b-449f-a0da-e7ad6ae34af9"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["c07e4384-6f66-440c-b7ed-54b7a5edfcbf"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["24da8920-6eee-45c7-af34-76ae544f6cc2"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["cd18ce6c-4171-49a3-bff5-1c569ef5615c"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["1187ffc7-14ee-4a31-ac4d-47b8a0467d20"]
    
    $script:headerChecked = $false
    function Initialize-GridSearchPatterns {
        param (
            [System.Windows.Forms.Form]$form,
            [System.Windows.Forms.Control]$container
        )
    
        $columns = Get-GridSearchPatternsColumns
    
        $onCellDoubleClick = { 
            Initialize-SearchPatternModalForm -form $form -mode "edit" | Out-Null 
        }
    
        $onKeyDown = {
            if ($_.KeyCode -eq [System.Windows.Forms.Keys]::Insert) { Initialize-SearchPatternModalForm -form $form -mode "add" | Out-Null }
            elseif ($_.KeyCode -eq [System.Windows.Forms.Keys]::Enter) { 
                Initialize-SearchPatternModalForm -form $form -mode "edit" | Out-Null 
                $_.SuppressKeyPress = $true
            }
        }
    
    
        $buttons = @(
            @{ 
                "type"    = "button"
                "name"    = "Add"
                "width"   = 60
                "height"  = $LABEL_HEIGHT + 2 
                "onClick" = { Initialize-SearchPatternModalForm -form $form -mode "add" | Out-Null }
            },
    
            @{ 
                "type"    = "button"
                "name"    = "Edit"
                "width"   = 60
                "height"  = $LABEL_HEIGHT + 2 
                "onClick" = { Initialize-SearchPatternModalForm -form $form -mode "edit" | Out-Null }
            },
    
            @{ 
                "type"    = "button"
                "name"    = "Remove"
                "width"   = 60
                "height"  = $LABEL_HEIGHT + 2 
                "onClick" = { 
                    Remove-SearchPatternFromGrid | Out-Null 
                    $script:APP_CONTEXT.session.unsaved = $true
                }
            }
        )
    
        $grid = Initialize-AdvancedGrid `
            -Container $container `
            -Columns $columns `
            -Buttons $buttons `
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
            -OnKeyDown $onKeyDown `
            -OnCellDoubleClick $onCellDoubleClick
    
        $script:GUI_CONTROLS.gridSearchPatterns = $grid
    
    
        return $grid
    }
    
    function Get-GridSearchPatternsColumns {
        $colType = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
        $colType.Name = "Type"
        $colType.HeaderText = "Type"
        $colType.FillWeight = 20
        $colType.ReadOnly = $true
        $colType.DefaultCellStyle.WrapMode = [System.Windows.Forms.DataGridViewTriState]::True
        
        $colPattern = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
        $colPattern.Name = "Pattern"
        $colPattern.HeaderText = "Pattern"
        $colPattern.FillWeight = 140
        $colPattern.ReadOnly = $true
        $colPattern.DefaultCellStyle.WrapMode = [System.Windows.Forms.DataGridViewTriState]::True
        $colPattern.DefaultCellStyle.Font = New-Object System.Drawing.Font("Courier New", 9)
    
        $colDesc = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
        $colDesc.Name = "Desc"
        $colDesc.HeaderText = "Desc"
        $colDesc.FillWeight = 40
        $colDesc.ReadOnly = $true
        $colDesc.DefaultCellStyle.WrapMode = [System.Windows.Forms.DataGridViewTriState]::True
    
        $colIncludedMasks = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
        $colIncludedMasks.Name = "IncludedMasks"
        $colIncludedMasks.HeaderText = "Included masks"
        $colIncludedMasks.FillWeight = 40
        $colIncludedMasks.Visible = $false
        $colIncludedMasks.ReadOnly = $true
        $colIncludedMasks.DefaultCellStyle.WrapMode = [System.Windows.Forms.DataGridViewTriState]::True
    
        $colExcludedMasks = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
        $colExcludedMasks.Name = "ExcludedMasks"
        $colExcludedMasks.HeaderText = "Excluded masks"
        $colExcludedMasks.FillWeight = 40
        $colExcludedMasks.Visible = $false
        $colExcludedMasks.ReadOnly = $true
        $colExcludedMasks.DefaultCellStyle.WrapMode = [System.Windows.Forms.DataGridViewTriState]::True
    
        $colMaxContentLength = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
        $colMaxContentLength.Name = "MaxContentLength"
        $colMaxContentLength.HeaderText = "Max content Length"
        $colMaxContentLength.FillWeight = 20
        $colMaxContentLength.Visible = $false
        $colMaxContentLength.ReadOnly = $true
        $colMaxContentLength.DefaultCellStyle.WrapMode = [System.Windows.Forms.DataGridViewTriState]::True
    
        $colMinFileSize = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
        $colMinFileSize.Name = "MinFileSize"
        $colMinFileSize.HeaderText = "Min file size"
        $colMinFileSize.FillWeight = 20
        $colMinFileSize.Visible = $false
        $colMinFileSize.ReadOnly = $true
        $colMinFileSize.DefaultCellStyle.WrapMode = [System.Windows.Forms.DataGridViewTriState]::True
        
        $colMaxFileSize = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
        $colMaxFileSize.Name = "MaxFileSize"
        $colMaxFileSize.HeaderText = "Max file size"
        $colMaxFileSize.FillWeight = 20
        $colMaxFileSize.Visible = $false
        $colMaxFileSize.ReadOnly = $true
        $colMaxFileSize.DefaultCellStyle.WrapMode = [System.Windows.Forms.DataGridViewTriState]::True
    
        return $($colType, $colPattern, $colDesc, $colIncludedMasks, $colExcludedMasks, $colMaxContentLength, $colMinFileSize, $colMaxFileSize)
    }
    
    function Initialize-SearchPatternModalForm {
        param (
            [System.Windows.Forms.Form]$form,   
            [string]$mode)
    
        $grid = $script:GUI_CONTROLS.gridSearchPatterns
    
        $currentRow = $grid.CurrentRow
    
        $formChild = New-Object System.Windows.Forms.Form
        $formChild.Tag = @{
            mode       = $mode
            currentRow = $currentRow
        }
        $formChild.Text = if ($mode -eq "add") { "Add Pattern" } else { "Edit Pattern" }
        $formChild.StartPosition = "CenterParent"
        $formChild.Width = 550
        $formChild.Height = 610
        $formChild.MinimumSize = "250,420"
        $formChild.KeyPreview = $true
        $formChild.Add_KeyDown({ if ($_.KeyCode -eq [System.Windows.Forms.Keys]::Escape) { $this.Close() } })
    
        $innerWidth = $formChild.ClientSize.Width - $FORM_PADDING_LEFT - $FORM_PADDING_RIGHT
        
        $lbSearchPatternType = New-Object System.Windows.Forms.Label
        $lbSearchPatternType.Name = "lbSearchPatternType"
        $lbSearchPatternType.Text = "Pattern Type*:"
        $lbSearchPatternType.Top = $FORM_PADDING_TOP
        $lbSearchPatternType.Left = $FORM_PADDING_LEFT
        $lbSearchPatternType.Height = $LABEL_HEIGHT
        $lbSearchPatternType.Width = $innerWidth
        $lbSearchPatternType.AutoEllipsis = $true
        $lbSearchPatternType.Anchor = "Top, Left, Right"
        $formChild.Controls.Add($lbSearchPatternType)
    
        $cmbSearchPatternType = New-Object System.Windows.Forms.ComboBox
        $cmbSearchPatternType.Name = "cmbSearchPatternType"
        $cmbSearchPatternType.DropDownStyle = [System.Windows.Forms.ComboBoxStyle]::DropDownList
        $cmbSearchPatternType.Top = $lbSearchPatternType.Bottom
        $cmbSearchPatternType.Left = $FORM_PADDING_LEFT
        $cmbSearchPatternType.Height = $FIELD_HEIGHT
        $cmbSearchPatternType.Width = $innerWidth
        $cmbSearchPatternType.Items.Add("Content")
        $cmbSearchPatternType.Items.Add("Filename")
        $cmbSearchPatternType.Text = "Content"
        $cmbSearchPatternType.Anchor = "Top, Left, Right"
        $formChild.Controls.Add($cmbSearchPatternType)
        
        $cmbSearchPatternType.Add_SelectedIndexChanged({
                param($s, $e)
                $selected = $s.SelectedItem
                Set-SearchPatternType -modalForm $formChild -type $selected
            })    
    
        $splitContainer = New-Object System.Windows.Forms.SplitContainer
        $splitContainer.Name = "patternsSplitContainer"
        $splitContainer.Dock = [System.Windows.Forms.DockStyle]::None
        $splitContainer.Orientation = 'Horizontal'
        $splitContainer.Top = $cmbSearchPatternType.Bottom + $FIELD_MARGIN_BOTTOM
        $splitContainer.Height = 260
        $splitContainer.Width = $formChild.ClientSize.Width
        $splitContainer.Anchor = "Top, Bottom, Left, Right"
        $splitContainer.SplitterDistance = 150
        $formChild.Controls.Add($splitContainer)
        
        $panel1 = New-Object System.Windows.Forms.Panel
        $panel1.Name = "panel1"    
        $panel1.Dock = 'Fill'
        $splitContainer.Panel1.Controls.Add($panel1)
    
        $panel2 = New-Object System.Windows.Forms.Panel    
        $panel2.Name = "panel2"
        $panel2.Dock = 'Fill'
        $splitContainer.Panel2.Controls.Add($panel2)
    
        [void]$splitContainer.Handle
        [void]$panel1.Handle 
        [void]$panel2.Handle 
        
        $lbSearchPattern = New-Object System.Windows.Forms.Label
        $lbSearchPattern.Name = "lbSearchPattern"
        $lbSearchPattern.Text = "Search pattern (regexp)*:"
        $lbSearchPattern.Top = $FIELD_MARGIN_BOTTOM
        $lbSearchPattern.Left = $FORM_PADDING_LEFT
        $lbSearchPattern.Height = $LABEL_HEIGHT
        $lbSearchPattern.Width = $innerWidth
        $lbSearchPattern.Anchor = "Top, Left, Right"
        $lbSearchPattern.AutoEllipsis = $true
        $panel1.Controls.Add($lbSearchPattern)
        
        $txtSearchPattern = New-Object System.Windows.Forms.TextBox
        $txtSearchPattern.Name = "txtSearchPattern"
        $txtSearchPattern.Top = $lbSearchPattern.Bottom
        $txtSearchPattern.Left = $FORM_PADDING_LEFT
        $txtSearchPattern.Height = $panel1.Height - $txtSearchPattern.Top
        $txtSearchPattern.Width = $innerWidth
        $txtSearchPattern.Anchor = "Top, Left, Right, Bottom"
        $txtSearchPattern.Multiline = $true          
        $txtSearchPattern.WordWrap = $true
        $txtSearchPattern.Font = New-Object System.Drawing.Font("Courier New", 9)
        $txtSearchPattern.ScrollBars = "Vertical"
    
        $txtSearchPattern.Add_KeyPress({
                if ($_.KeyChar -eq "`n" -or $_.KeyChar -eq "`r") { $_.Handled = $true   }
            })
    
        $txtRegexpTest = New-Object System.Windows.Forms.RichTextBox
        $updateHighlight1 = {
            Start-Debounce -StateObj $txtRegexpTest -DelayMs 100 -Action {
                if ($txtSearchPattern.Text -and (Test-RegexPattern $txtSearchPattern.Text)) {
                    $txtSearchPattern.BackColor = [System.Drawing.Color]::White
                }
                else {
                    $txtSearchPattern.BackColor = [System.Drawing.Color]::LightCoral
                }
                
                Set-HighlightRegexMatches $txtRegexpTest $txtSearchPattern.Text
            }
        }
    
        $txtSearchPattern.Add_TextChanged($updateHighlight1)
    
        $panel1.Controls.Add($txtSearchPattern)    
        
        $lbRegexpTest = New-Object System.Windows.Forms.Label
        $lbRegexpTest.Name = "lbRegexpTest"
        $lbRegexpTest.Text = "Pattern test field:"
        $lbRegexpTest.Top = $FIELD_MARGIN_BOTTOM
        $lbRegexpTest.Left = $FORM_PADDING_LEFT
        $lbRegexpTest.Height = $LABEL_HEIGHT
        $lbRegexpTest.Width = $innerWidth
        $lbRegexpTest.Anchor = "Top, Left, Right"
        $lbRegexpTest.AutoEllipsis = $true
        $panel2.Controls.Add($lbRegexpTest)
    
        $txtRegexpTest.Name = "txtRegexpTest"
        $txtRegexpTest.Top = $lbRegexpTest.Bottom
        $txtRegexpTest.Left = $FORM_PADDING_LEFT
        $txtRegexpTest.Height = $panel2.Height - $txtRegexpTest.Top
        $txtRegexpTest.Width = $innerWidth
        $txtRegexpTest.Anchor = "Top, Bottom, Left, Right"
        $panel2.Controls.Add($txtRegexpTest)
    
        $updateHighlight2 = {
            Start-Debounce -StateObj $txtRegexpTest -DelayMs 100 -Action {
                Set-HighlightRegexMatches $txtRegexpTest $txtSearchPattern.Text
            }
        }
        $txtRegexpTest.Add_TextChanged($updateHighlight2)    
            
        $lbSearchDesc = New-Object System.Windows.Forms.Label
        $lbSearchDesc.Name = "lbSearchDesc"
        $lbSearchDesc.Text = "Pattern description:"
        $lbSearchDesc.Top = $splitContainer.Bottom + $FIELD_MARGIN_BOTTOM
        $lbSearchDesc.Left = $FORM_PADDING_LEFT
        $lbSearchDesc.Height = $LABEL_HEIGHT
        $lbSearchDesc.Width = $innerWidth
        $lbSearchDesc.Anchor = "Bottom, Left, Right"
        $lbSearchDesc.AutoEllipsis = $true
        $formChild.Controls.Add($lbSearchDesc)
        
        $txtSearchDesc = New-Object System.Windows.Forms.TextBox
        $txtSearchDesc.Name = "txtSearchDesc"
        $txtSearchDesc.Top = $lbSearchDesc.Bottom
        $txtSearchDesc.Left = $FORM_PADDING_LEFT
        $txtSearchDesc.Height = $FIELD_HEIGHT * 4
        $txtSearchDesc.Width = $innerWidth
        $txtSearchDesc.Anchor = "Bottom, Left, Right"
        $formChild.Controls.Add($txtSearchDesc)    
        
        $gbPatternLimits = New-Object System.Windows.Forms.GroupBox
        $gbPatternLimits.Name = "gbPatternLimits"
        $gbPatternLimits.Text = "Additional search rules"
        $gbPatternLimits.Top = $txtSearchDesc.Bottom + $FIELD_MARGIN_BOTTOM
        $gbPatternLimits.Left = $FORM_PADDING_LEFT
        $gbPatternLimits.Width = $innerWidth
        $gbPatternLimits.Height = 123
        $gbPatternLimits.Anchor = "Bottom, Left, Right"
        $groupInnerWidth = $gbPatternLimits.Width - $FORM_PADDING_LEFT - $FORM_PADDING_RIGHT
        $formChild.Controls.Add($gbPatternLimits)    
        
        $lbPatternIncludedFileMasks = New-Object System.Windows.Forms.Label
        $lbPatternIncludedFileMasks.Name = "lbPatternIncludedFileMasks"
        $lbPatternIncludedFileMasks.Top = $FORM_PADDING_TOP
        $lbPatternIncludedFileMasks.Text = "Included file masks:"
        $lbPatternIncludedFileMasks.Left = $FORM_PADDING_LEFT
        $lbPatternIncludedFileMasks.Height = $LABEL_HEIGHT
        $lbPatternIncludedFileMasks.Width = $groupInnerWidth
        $lbPatternIncludedFileMasks.AutoEllipsis = $true
        $lbPatternIncludedFileMasks.Anchor = "Bottom, Left, Right"
        $gbPatternLimits.Controls.Add($lbPatternIncludedFileMasks)
        $ttpIncludedFileMasks = New-Object System.Windows.Forms.ToolTip
        $ttpIncludedFileMasks.SetToolTip($lbPatternIncludedFileMasks, "Search pattern will be applied to files with these masks. Empty or '*.*' means all files. For no extension use '*.'")
        $ttpIncludedFileMasks.IsBalloon = $true
    
        $txtPatternIncludedFileMasks = New-Object System.Windows.Forms.TextBox
        $txtPatternIncludedFileMasks.Name = "txtPatternIncludedFileMasks"
        $txtPatternIncludedFileMasks.Left = $FORM_PADDING_LEFT
        $txtPatternIncludedFileMasks.Top = $lbPatternIncludedFileMasks.Bottom
        $txtPatternIncludedFileMasks.Height = $FIELD_HEIGHT
        $txtPatternIncludedFileMasks.Width = $groupInnerWidth
        $txtPatternIncludedFileMasks.Font = New-Object System.Drawing.Font("Courier New", 9)
        $txtPatternIncludedFileMasks.Anchor = "Bottom, Left, Right"
        $gbPatternLimits.Controls.Add($txtPatternIncludedFileMasks)    
        
        $lbPatternExcludedFileMasks = New-Object System.Windows.Forms.Label
        $lbPatternExcludedFileMasks.Name = "lbPatternExcludedFileMasks"
        $lbPatternExcludedFileMasks.Text = "Excluded files masks:"
        $lbPatternExcludedFileMasks.Top = $txtPatternIncludedFileMasks.Bottom + $FIELD_MARGIN_BOTTOM
        $lbPatternExcludedFileMasks.Left = $FORM_PADDING_LEFT
        $lbPatternExcludedFileMasks.Height = $LABEL_HEIGHT
        $lbPatternExcludedFileMasks.Width = $groupInnerWidth - $FIELD_MARGIN_RIGHT - 100
        $lbPatternExcludedFileMasks.Anchor = "Bottom, Left, Right"
        $lbPatternExcludedFileMasks.AutoEllipsis = $true
        $gbPatternLimits.Controls.Add($lbPatternExcludedFileMasks)
        $ttpExcludedFileMasks = New-Object System.Windows.Forms.ToolTip
        $ttpExcludedFileMasks.SetToolTip($lbPatternExcludedFileMasks, "Search pattern will not be applied to files with these masks. Empty means no excluded files.")
        $ttpExcludedFileMasks.IsBalloon = $true
    
        $txtPatternExcludedFileMasks = New-Object System.Windows.Forms.TextBox
        $txtPatternExcludedFileMasks.Name = "txtPatternExcludedFileMasks"
        $txtPatternExcludedFileMasks.Top = $lbPatternExcludedFileMasks.Bottom
        $txtPatternExcludedFileMasks.Left = $FORM_PADDING_LEFT
        $txtPatternExcludedFileMasks.Height = $FIELD_HEIGHT
        $txtPatternExcludedFileMasks.Width = $groupInnerWidth - $FIELD_MARGIN_RIGHT - 100
        $txtPatternExcludedFileMasks.Font = New-Object System.Drawing.Font("Courier New", 9)
        $txtPatternExcludedFileMasks.Anchor = "Bottom, Left, Right"
        $gbPatternLimits.Controls.Add($txtPatternExcludedFileMasks)    
        
        $lbPatternMaxContentLength = New-Object System.Windows.Forms.Label
        $lbPatternMaxContentLength.Name = "lbPatternMaxContentLength"
        $lbPatternMaxContentLength.Text = "Max content length:"
        $lbPatternMaxContentLength.Top = $lbPatternExcludedFileMasks.Top
        $lbPatternMaxContentLength.Left = $lbPatternExcludedFileMasks.Right + $FIELD_MARGIN_RIGHT
        $lbPatternMaxContentLength.Height = $LABEL_HEIGHT
        $lbPatternMaxContentLength.Width = 100
        $lbPatternMaxContentLength.Anchor = "Bottom, Right"
        $lbPatternMaxContentLength.AutoEllipsis = $true
        $gbPatternLimits.Controls.Add($lbPatternMaxContentLength)
        $ttpMaxContentLength = New-Object System.Windows.Forms.ToolTip
        $ttpMaxContentLength.SetToolTip($lbPatternMaxContentLength, "Max content length in chars (not file size). Empty means no limit.")
        $ttpMaxContentLength.IsBalloon = $true
    
        $txtPatternMaxContentLength = New-Object System.Windows.Forms.TextBox
        $txtPatternMaxContentLength.Name = "txtPatternMaxContentLength"
        $txtPatternMaxContentLength.Top = $lbPatternMaxContentLength.Bottom
        $txtPatternMaxContentLength.Left = $lbPatternMaxContentLength.Left
        $txtPatternMaxContentLength.Height = $FIELD_HEIGHT
        $txtPatternMaxContentLength.Width = 100
        $txtPatternMaxContentLength.Anchor = "Bottom, Right"
        $gbPatternLimits.Controls.Add($txtPatternMaxContentLength)    
        
        $lbPatternMinFileSize = New-Object System.Windows.Forms.Label
        $lbPatternMinFileSize.Name = "lbPatternMinFileSize"
        $lbPatternMinFileSize.Top = $FORM_PADDING_TOP
        $lbPatternMinFileSize.Text = "Min file size:"
        $lbPatternMinFileSize.Left = $FORM_PADDING_LEFT
        $lbPatternMinFileSize.Height = $LABEL_HEIGHT
        $lbPatternMinFileSize.Width = $groupInnerWidth
        $lbPatternMinFileSize.AutoEllipsis = $true
        $lbPatternMinFileSize.Anchor = "Bottom, Left, Right"
        $gbPatternLimits.Controls.Add($lbPatternMinFileSize)
        $ttpMinFileSize = New-Object System.Windows.Forms.ToolTip
        $ttpMinFileSize.SetToolTip($lbPatternMinFileSize, "Min file size in bytes. Empty means no limit. Can use Kb, Mb, Gb or just bytes.")
        $ttpMinFileSize.IsBalloon = $true
    
        $txtPatternMinFileSize = New-Object System.Windows.Forms.TextBox
        $txtPatternMinFileSize.Name = "txtPatternMinFileSize"
        $txtPatternMinFileSize.Left = $FORM_PADDING_LEFT
        $txtPatternMinFileSize.Top = $lbPatternMinFileSize.Bottom
        $txtPatternMinFileSize.Height = $FIELD_HEIGHT
        $txtPatternMinFileSize.Width = $groupInnerWidth
        $txtPatternMinFileSize.Anchor = "Bottom, Left, Right"
        $gbPatternLimits.Controls.Add($txtPatternMinFileSize)    
        
        $lbPatternMaxFileSize = New-Object System.Windows.Forms.Label
        $lbPatternMaxFileSize.Name = "lbPatternMaxFileSize"
        $lbPatternMaxFileSize.Top = $txtPatternMinFileSize.Bottom + $FIELD_MARGIN_BOTTOM
        $lbPatternMaxFileSize.Text = "Max file size:"
        $lbPatternMaxFileSize.Left = $FORM_PADDING_LEFT
        $lbPatternMaxFileSize.Height = $LABEL_HEIGHT
        $lbPatternMaxFileSize.Width = $groupInnerWidth
        $lbPatternMaxFileSize.AutoEllipsis = $true
        $lbPatternMaxFileSize.Anchor = "Bottom, Left, Right"
        $gbPatternLimits.Controls.Add($lbPatternMaxFileSize)
        $ttpMaxFileSize = New-Object System.Windows.Forms.ToolTip
        $ttpMaxFileSize.SetToolTip($lbPatternMaxFileSize, "Max file size in bytes. Empty means no limit. Can use Kb, Mb, Gb or just bytes.")
        $ttpMaxFileSize.IsBalloon = $true
    
        $txtPatternMaxFileSize = New-Object System.Windows.Forms.TextBox
        $txtPatternMaxFileSize.Name = "txtPatternMaxFileSize"
        $txtPatternMaxFileSize.Left = $FORM_PADDING_LEFT
        $txtPatternMaxFileSize.Top = $lbPatternMaxFileSize.Bottom
        $txtPatternMaxFileSize.Height = $FIELD_HEIGHT
        $txtPatternMaxFileSize.Width = $groupInnerWidth
        $txtPatternMaxFileSize.Anchor = "Bottom, Left, Right"
        $gbPatternLimits.Controls.Add($txtPatternMaxFileSize)    
        
        $btnOK = New-Object System.Windows.Forms.Button
        $btnOK.Name = "btnOK"
        $btnOK.Text = "OK"
        $btnOK.Top = $formChild.ClientSize.Height - 30 - $FORM_PADDING_BOTTOM
        $btnOK.Left = $innerWidth - 80 - 80 - 10
        $btnOK.Size = '80,30'
        $btnOK.Anchor = "Right, Bottom"
        $btnOK.Add_Click({ 
                param( $s, $e)
                
                $modalForm = $s.FindForm()
                $mode = $modalForm.Tag.mode
                $currentRow = $modalForm.Tag.currentRow
    
                $validationResult = Test-ValidateSearchPatternForm -modalForm $modalForm
                if (-not $validationResult) { return }
    
                $data = Get-SearchPatternFormValue -modalForm $modalForm
                if ($null -eq $data) { return }
    
                if ($mode -eq "add") { $currentRow = $null }
                
                Add-SearchPatternValueToGrid -currentRow $currentRow -data $data | Out-Null
                $script:APP_CONTEXT.session.unsaved = $true
    
                $formChild.Close()
            })
        $formChild.Controls.Add($btnOK)    
        
        $btnCancel = New-Object System.Windows.Forms.Button
        $btnCancel.Name = "btnCancel"
        $btnCancel.Text = "Cancel"
        $btnCancel.Top = $formChild.ClientSize.Height - 30 - $FORM_PADDING_BOTTOM
        $btnCancel.Left = $btnOK.Right + 20
        $btnCancel.Size = '80,30'
        $btnCancel.Anchor = "Right, Bottom"
        $btnCancel.Add_Click({ $formChild.Close() })
        $formChild.Controls.Add($btnCancel)    
    
        if ($mode -eq "add") {
            Set-SearchPatternType -modalForm $formChild -type "Content" | Out-Null
        }
        else {
            if (-not $currentRow) { return }
            Set-SearchPatternCurrentRowValue -row $currentRow -modalForm $formChild | Out-Null
        }
    
        $formChild.ShowDialog($form) 
    }
    
    $script:PREV_TEST_FIELD_VALUE = ""
    $script:PREV_PATTERN = ""
    
    function Set-HighlightRegexMatches {
        param($richTextBox, $pattern)
    
        if ($script:PREV_PATTERN -eq $pattern -and $script:PREV_TEST_FIELD_VALUE -eq $richTextBox.Text) { return }
        $script:PREV_PATTERN = $pattern
        $script:PREV_TEST_FIELD_VALUE = $richTextBox.Text
        
        $selStart = $richTextBox.SelectionStart
        $selLength = $richTextBox.SelectionLength
    
        $richTextBox.SuspendLayout()
        $richTextBox.HideSelection = $true
        
        $richTextBox.SelectAll()
        $richTextBox.SelectionBackColor = [System.Drawing.Color]::White
    
        $resultMatches = Search-ByRegexpPattern -text $richTextBox.Text -pattern $pattern
        if ($resultMatches) { 
            foreach ($m in $resultMatches) {
                $richTextBox.Select($m.Index, $m.Length)
                $richTextBox.SelectionBackColor = [System.Drawing.Color]::Yellow
            }
        }
        
        $richTextBox.Select($selStart, $selLength)
        $richTextBox.HideSelection = $false
        $richTextBox.ResumeLayout()
    }
    
    function Set-SearchPatternType {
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
    
    function Test-ValidateSearchPatternForm {
        param (
            [System.Windows.Forms.Form]$modalForm
        )
    
        $type = $modalForm.Controls["cmbSearchPatternType"].SelectedItem
    
        if ($type -ieq "Content" -Or $type -ieq "Filename") {
            $pattern = $modalForm.Controls["patternsSplitContainer"].Panel1.Controls[0].Controls["txtSearchPattern"].Text.Trim()
            if ([string]::IsNullOrEmpty($pattern)) {
                Show-Error "Regexp pattern is required"
                return $false
            }
    
            if (-not (Test-RegexPattern $pattern)) { 
                Show-Error "Invalid regexp pattern: $pattern"
                return $false   
            }
        }
        if ($type -ieq "Content") {
            $maxContentLength = $modalForm.Controls["gbPatternLimits"].Controls["txtPatternMaxContentLength"].Text.Trim()
    
            if ($maxContentLength) {
                $toInt = Convert-ToInt -str $maxContentLength
                if ($null -eq $toInt -or $toInt -lt 0) {
                    Show-Error "Invalid max content length: $maxContentLength" 
                    return $false
                }
            }
    
            return $true
        }
    
    
        if ($type -ieq "Filename") {
            $minFileSize = $modalForm.Controls["gbPatternLimits"].Controls["txtPatternMinFileSize"].Text.Trim()
            $maxFileSize = $modalForm.Controls["gbPatternLimits"].Controls["txtPatternMaxFileSize"].Text.Trim()
    
            if (-not [string]::IsNullOrEmpty($minFileSize)) {
                $minSize = Convert-ToBytes -size $minFileSize
                if ($null -eq $minSize -or $minSize -lt 0) {
                    Show-Error "Invalid Min file size: $minFileSize" 
                    return $false
                }
            }
    
            if (-not [string]::IsNullOrEmpty($maxFileSize)) {
                $maxSize = Convert-ToBytes -size $maxFileSize
                if ($null -eq $maxSize -or $maxSize -lt 0) {
                    Show-Error "Invalid Max file size: $maxFileSize" 
                    return $false
                }
            }
    
            return $true
        }
    
        Show-Error "Invalid search pattern type: $type"
    
        return $false
    }
    
    function Get-SearchPatternFormValue {
        param(
            [System.Windows.Forms.Form]$modalForm
        )
    
        $type = $modalForm.Controls["cmbSearchPatternType"].SelectedItem
    
        $data = @{
            Type = $type
        }
    
        $mode = $modalForm.Tag.mode
        $currentRow = $modalForm.Tag.currentRow
        
        if ($mode -eq "add") { $data.Selected = $true }
        else { $data.Selected = [bool]$currentRow.DataBoundItem["Selected"] }
    
        if ($type -ieq "Content") {
            $data.Pattern = $modalForm.Controls["patternsSplitContainer"].Panel1.Controls[0].Controls["txtSearchPattern"].Text.Trim()
            $data.Desc = $modalForm.Controls["txtSearchDesc"].Text.Trim()
            $data.IncludedMasks = $modalForm.Controls["gbPatternLimits"].Controls["txtPatternIncludedFileMasks"].Text.Trim()
            $data.ExcludedMasks = $modalForm.Controls["gbPatternLimits"].Controls["txtPatternExcludedFileMasks"].Text.Trim()
            $data.MaxContentLength = $modalForm.Controls["gbPatternLimits"].Controls["txtPatternMaxContentLength"].Text.Trim()
        }
        elseif ($type -ieq "Filename") {
            $data.Pattern = $modalForm.Controls["patternsSplitContainer"].Panel1.Controls[0].Controls["txtSearchPattern"].Text.Trim()
            $data.Desc = $modalForm.Controls["txtSearchDesc"].Text.Trim()
            $data.MinFileSize = $modalForm.Controls["gbPatternLimits"].Controls["txtPatternMinFileSize"].Text.Trim()
            $data.MaxFileSize = $modalForm.Controls["gbPatternLimits"].Controls["txtPatternMaxFileSize"].Text.Trim()
        }
        else {
            return $null
        }
    
        return $data
    }
    
    function Add-SearchPatternValueToGrid {
        param (
            [System.Windows.Forms.DataGridViewRow]$currentRow,
            [hashtable]$data
        )
    
        $grid = $script:GUI_CONTROLS.gridSearchPatterns
    
        if (-not $data.ContainsKey("Type") -or -not $data.ContainsKey("Pattern")) { return }
    
        if (-not $currentRow) { Add-GridRow -grid $grid -values $data -selectAddedRow $true }
        else { Update-GridRow -grid $grid -row $currentRow -values $data }
    }
    
    function Set-SearchPatternCurrentRowValue {
        param (
            [System.Windows.Forms.DataGridViewRow]$row,
            [System.Windows.Forms.Form]$modalForm
        )
    
        if ($null -eq $row) { return $null }
    
        $type = $row.Cells["Type"].Value
        $pattern = $row.Cells["Pattern"].Value
        $desc = $row.Cells["Desc"].Value
        $includedMasks = $row.Cells["IncludedMasks"].Value
        $excludedMasks = $row.Cells["ExcludedMasks"].Value
        $maxContentLength = $row.Cells["MaxContentLength"].Value
        $minFileSize = $row.Cells["MinFileSize"].Value
        $maxFileSize = $row.Cells["MaxFileSize"].Value
    
        Set-SearchPatternType -modalForm $modalForm -type $type
    
        if ($type -ieq "Content") {
            $modalForm.Controls["patternsSplitContainer"].Panel1.Controls[0].Controls["txtSearchPattern"].Text = $pattern
            $modalForm.Controls["txtSearchDesc"].Text = $desc
            $modalForm.Controls["gbPatternLimits"].Controls["txtPatternIncludedFileMasks"].Text = $includedMasks
            $modalForm.Controls["gbPatternLimits"].Controls["txtPatternExcludedFileMasks"].Text = $excludedMasks
            $modalForm.Controls["gbPatternLimits"].Controls["txtPatternMaxContentLength"].Text = $maxContentLength
        }
        elseif ($type -ieq "Filename") {
            $modalForm.Controls["patternsSplitContainer"].Panel1.Controls[0].Controls["txtSearchPattern"].Text = $pattern
            $modalForm.Controls["txtSearchDesc"].Text = $desc
            $modalForm.Controls["gbPatternLimits"].Controls["txtPatternMinFileSize"].Text = $minFileSize
            $modalForm.Controls["gbPatternLimits"].Controls["txtPatternMaxFileSize"].Text = $maxFileSize
        }
    
        return $true
    }
    
    function Remove-SearchPatternFromGrid {
        $grid = $script:GUI_CONTROLS.gridSearchPatterns
        Remove-SelectedGridRows -grid $grid
    }
    
    
    function Clear-SearchPatternsGrid {
        $grid = $script:GUI_CONTROLS.gridSearchPatterns
        Clear-GridRows -Grid $grid 
    }
    
    function Set-SearchPatternsToGrid {
        param (
            [hashtable[]]$searchPatterns
        )
    
        if (-not $searchPatterns) { 
            Clear-SearchPatternsGrid
            return 
        }
    
        foreach ($pat in $searchPatterns) {
            Add-SearchPatternValueToGrid -currentRow $null -data $pat
        }
    
    
        Set-GridCursorPosition -grid $script:GUI_CONTROLS.gridSearchPatterns -rowIndex 0
    }
    
}

$script:__PS_BUNDLER_MODULES__["7d8f1788-71ca-45e0-b545-41435187649d"] = {
    
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["cd18ce6c-4171-49a3-bff5-1c569ef5615c"]
    
    function New-DatePicker {
        $panel = New-Object System.Windows.Forms.Panel
        $panel.Width = 150
        $panel.BorderStyle = [System.Windows.Forms.BorderStyle]::None
    
        $dateBox = New-Object System.Windows.Forms.MaskedTextBox
        $btnCalendar = New-Object System.Windows.Forms.Button
        $btnClear = New-Object System.Windows.Forms.Button
        $calendar = New-Object System.Windows.Forms.MonthCalendar
        $calendarHost = New-Object System.Windows.Forms.ToolStripControlHost($calendar)
        $dropDown = New-Object System.Windows.Forms.ToolStripDropDown
        [void]$dropDown.Items.Add($calendarHost)
        
        $panel | Add-Member -MemberType NoteProperty -Name __props -Value @{ 
            dateBox     = $dateBox
            btnCalendar = $btnCalendar
            btnClear    = $btnClear
            calendar    = $calendar
            dropDown    = $dropDown
            value       = $null            
        }
    
        $panel | Add-Member -MemberType ScriptProperty -Name Value `
            -Value { return $this.__props.value } `
            -SecondValue {
            param($val)
            $dateBox = $this.__props.dateBox
            $this.__props.value = Convert-ToDateTime $val
            if ($null -eq $this.__props.value) { $dateBox.text = '' }
            else { $dateBox.Text = $this.__props.value.ToString("dd.MM.yyyy") }
        }
    
        $panel | Add-Member -MemberType ScriptProperty -Name Text -Force `
            -Value { 
            if (-not $this.__props.value) { return '' }
            return $this.__props.value.ToString("dd.MM.yyyy") 
        } `
            -SecondValue {
            param($val)
            $this.Value = $val
        }
    
        $panel | Add-Member -MemberType ScriptMethod -Name ShowCalendar -Value {
            param([boolean]$show = $true)
    
            if (-not $show) {
                $this.__props.dropDown.Close()
                return
            } 
            
            $btnCalendar = $this.__props.btnCalendar
            $dropDown = $this.__props.dropDown
            $dateBox = $this.__props.dateBox
            $calendar = $this.__props.calendar
    
            $text = $dateBox.Text.Trim()
            $dt = Convert-ToDateTime $text
    
            if ($null -eq $dt) { $dt = [datetime]::Today } 
    
            $calendar.SelectionStart = $dt
            $calendar.SelectionEnd = $dt
    
            $screenPoint = $btnCalendar.PointToScreen((New-Object System.Drawing.Point 0, $btnCalendar.Height))
            $dropDown.Show($screenPoint)
        } 
    
        $panel | Add-Member -MemberType ScriptProperty -Name BorderStyle -Force `
            -Value { return $this.__props.dateBox.BorderStyle } `
            -SecondValue {
            param($val)
            $this.__props.dateBox.BorderStyle = $val
        }
    
        $panel | Add-Member -MemberType ScriptProperty -Name BackColor -Force `
            -Value { return $this.__props.dateBox.BackColor } `
            -SecondValue {
            param($val)
            $this.__props.dateBox.BackColor = $val
        }
    
        $panel | Add-Member -MemberType ScriptProperty -Name ForeColor -Force `
            -Value { return $this.__props.dateBox.ForeColor } `
            -SecondValue {
            param($val)
            $this.__props.dateBox.ForeColor = $val
        }
        
        
        $dateBox.Mask = "00.00.0000"
        $dateBox.TextMaskFormat = [System.Windows.Forms.MaskFormat]::IncludeLiterals
        $dateBox.PromptChar = '_'
        $dateBox.Width = $panel.Width - 23 * 2 - 4
        $dateBox.Left = 0
        $dateBox.Top = 0
        $dateBox.Anchor = "Top, Left, Right"
        $dateBox.Tag = @{ panel = $panel }
        $dateBox.Add_Validating({
                param($s, [System.ComponentModel.CancelEventArgs]$e)
    
                $panel = $s.Tag.panel
                $text = $s.Text.Trim()
    
                $s.TextMaskFormat = [System.Windows.Forms.MaskFormat]::ExcludePromptAndLiterals
                $hasValue = $s.Text.Trim().Length -gt 0
                $s.TextMaskFormat = [System.Windows.Forms.MaskFormat]::IncludeLiterals
                if (-not $hasValue) {
                    $s.Text = $null
                    $panel.__props.value = $null
                    return
                }   
    
                $dt = Convert-ToDateTime $text
                if (-not $dt) { $dt = $panel.__props.value }
                $panel.__props.value = $dt
    
                if ($null -eq $dt) { $s.Text = $null }
                else { $s.Text = $dt.ToString('dd.MM.yyyy') }
            })    
        
        $btnCalendar.Text = "..."
        $btnCalendar.Width = 23
        $btnCalendar.Height = $dateBox.Height
        $btnCalendar.Left = $dateBox.Right + 2
        $btnCalendar.Top = $dateBox.Top
        $btnCalendar.Anchor = "Top, Right"
        $btnCalendar.Tag = @{ panel = $panel } 
        $btnCalendar.Add_Click({
                param($s, $e)
                $panel = $s.Tag.panel
                $panel.ShowCalendar()
            })    
        
        $btnClear.Text = "x"
        $btnClear.Width = 23
        $btnClear.Height = $dateBox.Height
        $btnClear.Left = $btnCalendar.Right + 2
        $btnClear.Top = $dateBox.Top
        $btnClear.Anchor = "Top, Right"
        $btnClear.Tag = @{ panel = $panel }
        $btnClear.Add_Click({
                param($s, $e)
                $panel = $s.Tag.panel
                $dateBox = $panel.__props.dateBox
                $panel.__props.value = $null
                $dateBox.Text = $null
            })    
        
        $calendar.MaxSelectionCount = 1
        $calendar.Tag = @{ panel = $panel }
        $calendar.Add_DateSelected({
                param($s, $e)
                $panel = $s.Tag.panel
                $dropDown = $panel.__props.dropDown
                $dateBox = $panel.__props.dateBox
                $sel = $e.Start
                $panel.__props.value = $sel
                $dateBox.Text = $sel.ToString('dd.MM.yyyy')
    
                try {
                    $dropDown.Close()
                }
                catch {}
            })
        
    
        $panel.Height = $dateBox.Height
        $panel.Controls.Add($dateBox)
        $panel.Controls.Add($btnCalendar)
        $panel.Controls.Add($btnClear)
    
        return $panel
    }
}

$script:__PS_BUNDLER_MODULES__["d34b866c-fffc-4c55-973b-61417b94b5f8"] = {
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["195f7b49-a5d1-4eea-a36a-5d5c4ea777f7"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["c07e4384-6f66-440c-b7ed-54b7a5edfcbf"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["bb5c5a76-51e3-44d0-9b22-ddd32af26b0d"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["f83d8375-344b-449f-a0da-e7ad6ae34af9"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["24da8920-6eee-45c7-af34-76ae544f6cc2"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["cd18ce6c-4171-49a3-bff5-1c569ef5615c"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["1187ffc7-14ee-4a31-ac4d-47b8a0467d20"]
    
    function Initialize-GridLocations {
        param (
            [System.Windows.Forms.Form]$form,
            [System.Windows.Forms.Control]$container
        )
    
        $columns = Get-GridLocationsColumns
    
        $onCellDoubleClick = { 
            Initialize-LocationModalForm -form $form -mode "edit" | Out-Null 
        }
    
        $onKeyDown = {
            if ($_.KeyCode -eq [System.Windows.Forms.Keys]::Insert) { Initialize-LocationModalForm -form $form -mode "add" | Out-Null }
            elseif ($_.KeyCode -eq [System.Windows.Forms.Keys]::Enter) { 
                Initialize-LocationModalForm -form $form -mode "edit" | Out-Null 
                $_.SuppressKeyPress = $true
            }
        }
    
        $buttons = @(
            @{ 
                "type"    = "button"
                "name"    = "Add"
                "width"   = 60
                "height"  = $LABEL_HEIGHT + 2 
                "onClick" = { Initialize-LocationModalForm -form $form -mode "add" | Out-Null }
            },
    
            @{ 
                "type"    = "button"
                "name"    = "Edit"
                "width"   = 60
                "height"  = $LABEL_HEIGHT + 2 
                "onClick" = { Initialize-LocationModalForm -form $form -mode "edit" | Out-Null }
            },
    
            @{ 
                "type"    = "button"
                "name"    = "Remove"
                "width"   = 60
                "height"  = $LABEL_HEIGHT + 2 
                "onClick" = { 
                    Remove-LocationsFromGrid | Out-Null 
                    $script:APP_CONTEXT.session.unsaved = $true
                }
            }
        )
    
        $grid = Initialize-AdvancedGrid `
            -Container $container `
            -Columns $columns `
            -Buttons $buttons `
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
            -OnKeyDown $onKeyDown `
            -OnCellDoubleClick $onCellDoubleClick
    
        $script:GUI_CONTROLS.gridLocations = $grid
    }
    
    function Get-GridLocationsColumns {
    
        $colType = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
        $colType.Name = "Type"
        $colType.HeaderText = "Type"
        $colType.FillWeight = 20
        $colType.DefaultCellStyle.WrapMode = [System.Windows.Forms.DataGridViewTriState]::True
    
        $colValue = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
        $colValue.Name = "Value"
        $colValue.HeaderText = "Value"
        $colValue.FillWeight = 140
        $colValue.DefaultCellStyle.WrapMode = [System.Windows.Forms.DataGridViewTriState]::True
    
        $colDesc = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
        $colDesc.Name = "Desc"
        $colDesc.HeaderText = "Desc"
        $colDesc.FillWeight = 40
        $colDesc.DefaultCellStyle.WrapMode = [System.Windows.Forms.DataGridViewTriState]::True
    
        return $($colType, $colValue, $colDesc)
    }
    
    function Initialize-LocationModalForm {
        param (
            [System.Windows.Forms.Form]$form,   
            [string]$mode)
    
        $grid = $script:GUI_CONTROLS.gridLocations
        $currentRow = $grid.CurrentRow
    
        $formChild = New-Object System.Windows.Forms.Form
    
        $formChild.Tag = @{
            mode       = $mode
            currentRow = $currentRow
        }
        
        $formChild.Text = if ($mode -eq "add") { "Add Location" } else { "Edit Location" }
        $formChild.StartPosition = "CenterParent"
        $formChild.Width = 400
        $formChild.Height = 250
        $formChild.MinimumSize = "250,250"
        $formChild.KeyPreview = $true
        $formChild.Add_KeyDown({ if ($_.KeyCode -eq [System.Windows.Forms.Keys]::Escape) { $this.Close() } })
        
        $innerWidth = $formChild.ClientSize.Width - $FORM_PADDING_LEFT - $FORM_PADDING_RIGHT
        
        $lbLocationType = New-Object System.Windows.Forms.Label
        $lbLocationType.Name = "lbLocationType"
        $lbLocationType.Text = "Location Type*:"
        $lbLocationType.Top = $FORM_PADDING_TOP
        $lbLocationType.Left = $FORM_PADDING_LEFT
        $lbLocationType.Height = $LABEL_HEIGHT
        $lbLocationType.Width = $innerWidth
        $lbLocationType.AutoEllipsis = $true
        $lbLocationType.Anchor = "Top, Left, Right"
        $formChild.Controls.Add($lbLocationType)
    
        $cmbLocationType = New-Object System.Windows.Forms.ComboBox
        $cmbLocationType.Name = "cmbLocationType"
        $cmbLocationType.DropDownStyle = [System.Windows.Forms.ComboBoxStyle]::DropDownList
        $cmbLocationType.Top = $lbLocationType.Bottom
        $cmbLocationType.Left = $FORM_PADDING_LEFT
        $cmbLocationType.Height = $FIELD_HEIGHT
        $cmbLocationType.Width = $innerWidth
        $cmbLocationType.Items.Add("Folder")
        $cmbLocationType.Items.Add("IP range")
        $cmbLocationType.Items.Add("Host")
        $cmbLocationType.Text = "Folder"
        $cmbLocationType.Anchor = "Top, Left, Right"
        $formChild.Controls.Add($cmbLocationType)
        
        $cmbLocationType.Add_SelectedIndexChanged({
                param($s, $e)
                $selected = $s.SelectedItem
                Set-LocationType -modalForm $formChild -type $selected
            })    
        
        $lbFolderPath = New-Object System.Windows.Forms.Label
        $lbFolderPath.Name = "lbFolderPath"
        $lbFolderPath.Text = "Folder Path*:"
        $lbFolderPath.Top = $cmbLocationType.Bottom + $FIELD_MARGIN_BOTTOM
        $lbFolderPath.Left = $FORM_PADDING_LEFT
        $lbFolderPath.Height = $LABEL_HEIGHT
        $lbFolderPath.Width = $innerWidth
        $lbFolderPath.Anchor = "Top, Left, Right"
        $lbFolderPath.AutoEllipsis = $true
        $formChild.Controls.Add($lbFolderPath)
        $ttpFolderPath = New-Object System.Windows.Forms.ToolTip
        $ttpFolderPath.SetToolTip($lbFolderPath, "Folder Path. Must be a valid local or UNC path (like \\server\share). Not just a host name")
        $ttpFolderPath.IsBalloon = $true
        
        $txtFolderPath = New-Object System.Windows.Forms.TextBox
        $txtFolderPath.Name = "txtFolderPath"
        $txtFolderPath.Top = $lbFolderPath.Bottom
        $txtFolderPath.Left = $FORM_PADDING_LEFT
        $txtFolderPath.Height = $FIELD_HEIGHT
        $txtFolderPath.Width = $innerWidth - 80
        $txtFolderPath.Anchor = "Top, Left, Right"
        $formChild.Controls.Add($txtFolderPath)
    
        $btnFolderBrowse = New-Object System.Windows.Forms.Button
        $btnFolderBrowse.Name = "btnFolderBrowse"
        $btnFolderBrowse.Text = "Browse..."
        $btnFolderBrowse.Top = $txtFolderPath.Top - 1
        $btnFolderBrowse.Left = $txtFolderPath.Right - 2
        $btnFolderBrowse.Width = 80
        $btnFolderBrowse.Height = $txtFolderPath.Height + 2 
        $btnFolderBrowse.Anchor = "Top, Right"
        $formChild.Controls.Add($btnFolderBrowse)
    
        $btnFolderBrowse.Add_Click({
                param($s, $e)
    
                $txtFolderPath = $s.Parent.Controls["txtFolderPath"]
                $folderDlg = New-Object System.Windows.Forms.FolderBrowserDialog
    
                if ([System.IO.Directory]::Exists($txtFolderPath.Text)) { $folderDlg.SelectedPath = $txtFolderPath.Text }
    
                if ($folderDlg.ShowDialog() -eq "OK") {
                    $txtFolderPath.Text = $folderDlg.SelectedPath
                }
            }) 
        
        
        $lbStartIp = New-Object System.Windows.Forms.Label
        $lbStartIp.Name = "lbStartIp"
        $lbStartIp.Text = "Start IP*:"
        $lbStartIp.Top = $cmbLocationType.Bottom + $FIELD_MARGIN_BOTTOM
        $lbStartIp.Left = $FORM_PADDING_LEFT
        $lbStartIp.Height = $LABEL_HEIGHT
        $lbStartIp.Width = 100
        $lbStartIp.AutoEllipsis = $true
        $formChild.Controls.Add($lbStartIp)
        
        $txtStartIp = New-Object System.Windows.Forms.TextBox
        $txtStartIp.Name = "txtStartIp"
        $txtStartIp.Top = $lbStartIp.Bottom
        $txtStartIp.Left = $FORM_PADDING_LEFT
        $txtStartIp.Height = $FIELD_HEIGHT
        $txtStartIp.Width = 100
        $formChild.Controls.Add($txtStartIp)
    
    
        $lbEndIp = New-Object System.Windows.Forms.Label
        $lbEndIp.Name = "lbEndIp"
        $lbEndIp.Text = "End IP*:"
        $lbEndIp.Top = $cmbLocationType.Bottom + $FIELD_MARGIN_BOTTOM
        $lbEndIp.Left = $lbStartIp.Right + $FIELD_MARGIN_RIGHT
        $lbEndIp.Height = $LABEL_HEIGHT
        $lbEndIp.Width = 100
        $lbEndIp.AutoEllipsis = $true
        $formChild.Controls.Add($lbEndIp)
    
        $txtEndIp = New-Object System.Windows.Forms.TextBox
        $txtEndIp.Name = "txtEndIp"
        $txtEndIp.Top = $lbEndIp.Bottom
        $txtEndIp.Left = $lbStartIp.Right + $FIELD_MARGIN_RIGHT
        $txtEndIp.Height = $FIELD_HEIGHT
        $txtEndIp.Width = 100
        $formChild.Controls.Add($txtEndIp)
    
        $lbExtraFolder = New-Object System.Windows.Forms.Label
        $lbExtraFolder.Name = "lbExtraFolder"
        $lbExtraFolder.Text = "Folder:"
        $lbExtraFolder.Top = $cmbLocationType.Bottom + $FIELD_MARGIN_BOTTOM
        $lbExtraFolder.Left = $lbEndIp.Right + $FIELD_MARGIN_RIGHT
        $lbExtraFolder.Height = $LABEL_HEIGHT
        $lbExtraFolder.Width = $innerWidth - $lbStartIp.Width - $lbEndIp.Width - $FIELD_MARGIN_RIGHT - $FIELD_MARGIN_RIGHT
        $lbExtraFolder.Anchor = "Top, Left, Right"
        $lbExtraFolder.AutoEllipsis = $true
        $formChild.Controls.Add($lbExtraFolder)
        $ttpExtraFolder = New-Object System.Windows.Forms.ToolTip
        $ttpExtraFolder.SetToolTip($lbExtraFolder, "If specified, will search in this folder for each IP in range. Otherwise, will try to discover all shared folders for each IP")
        $ttpExtraFolder.IsBalloon = $true
    
        $txtExtraFolder = New-Object System.Windows.Forms.TextBox
        $txtExtraFolder.Name = "txtExtraFolder"
        $txtExtraFolder.Top = $lbExtraFolder.Bottom
        $txtExtraFolder.Left = $lbEndIp.Right + $FIELD_MARGIN_RIGHT
        $txtExtraFolder.Height = $FIELD_HEIGHT
        $txtExtraFolder.Width = $innerWidth - $lbStartIp.Width - $lbEndIp.Width - $FIELD_MARGIN_RIGHT - $FIELD_MARGIN_RIGHT
        $txtExtraFolder.Anchor = "Top, Left, Right"
        $formChild.Controls.Add($txtExtraFolder)    
        
        $lbHostname = New-Object System.Windows.Forms.Label
        $lbHostname.Name = "lbHostname"
        $lbHostname.Text = "Hostname*:"
        $lbHostname.Top = $cmbLocationType.Bottom + $FIELD_MARGIN_BOTTOM
        $lbHostname.Left = $FORM_PADDING_LEFT
        $lbHostname.Height = $LABEL_HEIGHT
        $lbHostname.Width = $innerWidth
        $lbHostname.Anchor = "Top, Left, Right"
        $lbHostname.AutoEllipsis = $true
        $formChild.Controls.Add($lbHostname)
        $ttpHostname = New-Object System.Windows.Forms.ToolTip
        $ttpHostname.SetToolTip($lbHostname, "Hostname or IP address without path. Will try to discover all shared folders for this host")
        $ttpHostname.IsBalloon = $true
    
        $txtHostname = New-Object System.Windows.Forms.TextBox
        $txtHostname.Name = "txtHostname"
        $txtHostname.Top = $lbHostname.Bottom
        $txtHostname.Left = $FORM_PADDING_LEFT
        $txtHostname.Height = $FIELD_HEIGHT
        $txtHostname.Width = $innerWidth
        $txtHostname.Anchor = "Top, Left, Right"
        $formChild.Controls.Add($txtHostname)    
        
        $lbLocationDesc = New-Object System.Windows.Forms.Label
        $lbLocationDesc.Name = "lbLocationDesc"
        $lbLocationDesc.Text = "Location description:"
        $lbLocationDesc.Top = $txtHostname.Bottom + $FIELD_MARGIN_BOTTOM
        $lbLocationDesc.Left = $FORM_PADDING_LEFT
        $lbLocationDesc.Height = $LABEL_HEIGHT
        $lbLocationDesc.Width = $innerWidth
        $lbLocationDesc.Anchor = "Top, Left, Right"
        $lbLocationDesc.AutoEllipsis = $true
        $formChild.Controls.Add($lbLocationDesc)
        
        $txtLocationDesc = New-Object System.Windows.Forms.TextBox
        $txtLocationDesc.Name = "txtLocationDesc"
        $txtLocationDesc.Top = $lbLocationDesc.Bottom
        $txtLocationDesc.Left = $FORM_PADDING_LEFT
        $txtLocationDesc.Height = $FIELD_HEIGHT * 4
        $txtLocationDesc.Width = $innerWidth
        $txtLocationDesc.Anchor = "Top, Left, Right"
        $formChild.Controls.Add($txtLocationDesc)    
        
    
        $btnOK = New-Object System.Windows.Forms.Button
        $btnOK.Name = "btnOK"
        $btnOK.Text = "OK"
        $btnOK.Top = $formChild.ClientSize.Height - 30 - $FORM_PADDING_BOTTOM
        $btnOK.Left = $innerWidth - 80 - 80 - 10
        $btnOK.Size = '80,30'
        $btnOK.Anchor = "Right, Bottom"
        $btnOK.Add_Click({ 
                param( $s, $e)
                
                $modalForm = $s.FindForm()
    
                $mode = $modalForm.Tag.mode
                $currentRow = $modalForm.Tag.currentRow
    
                $validationResult = Test-ValidateLocationForm -modalForm $modalForm
                if (-not $validationResult) { return }
    
                $data = Get-LocationFormData -modalForm $modalForm
                if ($null -eq $data) { return }
                if ($mode -eq "add") { $currentRow = $null }
    
                Add-LocationValueToGrid -currentRow $currentRow -data $data | Out-Null
                $script:APP_CONTEXT.session.unsaved = $true
    
                $formChild.Close()
            })
        $formChild.Controls.Add($btnOK)    
        
        $btnCancel = New-Object System.Windows.Forms.Button
        $btnCancel.Name = "btnCancel"
        $btnCancel.Text = "Cancel"
        $btnCancel.Top = $formChild.ClientSize.Height - 30 - $FORM_PADDING_BOTTOM
        $btnCancel.Left = $btnOK.Right + 20
        $btnCancel.Size = '80,30'
        $btnCancel.Anchor = "Right, Bottom"
        $btnCancel.Add_Click({ $formChild.Close() })
        $formChild.Controls.Add($btnCancel)    
    
        if ($mode -eq "add") {
            Set-LocationType -modalForm $formChild -type "Folder" | Out-Null
        }
        else {
            if (-not $currentRow) { return }
            Set-LocationCurrentRowValue -row $currentRow -modalForm $formChild | Out-Null
        }
    
        $formChild.ShowDialog($form) 
    }
    
    function Set-LocationType {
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
    
    function Test-ValidateLocationForm {
        param (
            [System.Windows.Forms.Form]$modalForm
        )
    
        $type = $modalForm.Controls["cmbLocationType"].SelectedItem
    
        if ($type -eq "Folder") {
            $folderPath = $modalForm.Controls["txtFolderPath"].Text.Trim() 
            if ([string]::IsNullOrEmpty($folderPath) -or -not (Test-Path -LiteralPath $folderPath)) {
                Show-Error "Folder not found: $folderPath"
                return $false
            }
    
            return $true
    
        }
        
        if ($type -eq "IP Range") {
            $startIp = $modalForm.Controls["txtStartIp"].Text.Trim()
            $endIp = $modalForm.Controls["txtEndIp"].Text.Trim()
    
            if ($startIp -eq "" -or $endIp -eq "") {
                Show-Error "Start and End IP cannot be empty" 
                return $false 
            }
    
            $err = Test-IsValidIpRange -startIp $startIp -endIp $endIp
            if ($null -ne $err) {
                Show-Error $err
                return $false
            }
    
            return $true
        }
    
        if ($type -eq "Host") {
            $hostName = $modalForm.Controls["txtHostname"].Text.Trim()
    
            $err = Test-IsValidHostName -hostName $hostName
            if ($null -ne $err) {
                Show-Error $err
                return $false
            }
    
            return $true
        }
    
        Show-Error "Invalid location type: $type"
    
        return $false
    }
    
    function Get-LocationFormData {
        param(
            [System.Windows.Forms.Form]$modalForm
        )
    
        $type = $modalForm.Controls["cmbLocationType"].SelectedItem
    
        $data = @{
            Type = $type
            Desc = $modalForm.Controls["txtLocationDesc"].Text.Trim()
        }
    
        $mode = $modalForm.Tag.mode
        $currentRow = $modalForm.Tag.currentRow
        
        if ($mode -eq "add") { $data.Selected = $true }
        else { $data.Selected = [bool]$currentRow.DataBoundItem["Selected"] }
    
    
        if ($type -eq "Folder") {
            $data.Value = $modalForm.Controls["txtFolderPath"].Text.Trim()
        }
        elseif ($type -eq "IP Range") {
            $start = $modalForm.Controls["txtStartIp"].Text.Trim()
            $end = $modalForm.Controls["txtEndIp"].Text.Trim()
            
            $val = "$(Get-NormalizedIp $start) - $(Get-NormalizedIp $end)"
    
            $extraFolder = $modalForm.Controls["txtExtraFolder"].Text.Trim()
            if (-not [string]::IsNullOrEmpty($extraFolder)) {
                $val = $val + (Join-Path " " $extraFolder)
            }
    
            $data.Value = $val
        }
        elseif ($type -eq "Host") {
            $data.Value = $modalForm.Controls["txtHostname"].Text.Trim()
        }
        else {
            return $null
        }
    
        return $data
    }
    
    function Add-LocationValueToGrid {
        param (
            [System.Windows.Forms.DataGridViewRow]$currentRow,
            [hashtable]$data
        )
    
        $grid = $script:GUI_CONTROLS.gridLocations
    
        if (-not $data.ContainsKey("Type") -or -not $data.ContainsKey("Value")) { return }
    
        if (-not $currentRow) { Add-GridRow -grid $grid -values $data -selectAddedRow $true }
        else { Update-GridRow -grid $grid -row $currentRow -values $data }
    }
    
    function Set-LocationCurrentRowValue {
        param (
            [System.Windows.Forms.DataGridViewRow]$row,
            [System.Windows.Forms.Form]$modalForm
        )
    
        if ($null -eq $row) { return $null }
    
        $type = $row.Cells["Type"].Value
        $value = $row.Cells["Value"].Value
        $desc = $row.Cells["Desc"].Value
    
        Set-LocationType -modalForm $modalForm -type $type
    
        $modalForm.Controls["txtLocationDesc"].Text = $desc
    
        if ($type -eq "Folder") {
            $modalForm.Controls["txtFolderPath"].Text = $value
        }
        elseif ($type -eq "IP Range") {
            $parts = Split-IpRangeToParts $value
            if ($null -eq $parts) { return $false }
    
            $modalForm.Controls["txtStartIp"].Text = $parts.startIp
            $modalForm.Controls["txtEndIp"].Text = $parts.endIp
            $modalForm.Controls["txtExtraFolder"].Text = $parts.folder
        }
        elseif ($type -eq "Host") {
            $modalForm.Controls["txtHostname"].Text = $value
        }
    
        return $true
    }
    
    function Remove-LocationsFromGrid {
        $grid = $script:GUI_CONTROLS.gridLocations
        Remove-SelectedGridRows -grid $grid
    }
    
    function Clear-LocationsGrid {
        $grid = $script:GUI_CONTROLS.gridLocations
        Clear-GridRows -Grid $grid 
    }
    
    function Set-LocationsToGrid {
        param (
            [hashtable[]]$locations
        )
    
        if (-not $locations) { 
            Clear-LocationsGrid
            return 
        }
    
        foreach ($loc in $locations) {
            Add-LocationValueToGrid -currentRow $null -data $loc
        }
    
        Set-GridCursorPosition -grid $script:GUI_CONTROLS.gridLocations -rowIndex 0
    }
}

$script:__PS_BUNDLER_MODULES__["2b989605-9c63-4479-bbf5-7ea32071f8d0"] = {
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["1187ffc7-14ee-4a31-ac4d-47b8a0467d20"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["d34b866c-fffc-4c55-973b-61417b94b5f8"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["20acd722-023f-47fa-a474-a7076d41de2e"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["7d8f1788-71ca-45e0-b545-41435187649d"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["cd18ce6c-4171-49a3-bff5-1c569ef5615c"]
    
    function Initialize-TabConfig {
        param (
            [hashTable]$baseParams,
            [System.Windows.Forms.Form]$form,
            [System.Windows.Forms.TabControl]$tabControl
        )
    
        $tabPageConfig = New-Object System.Windows.Forms.TabPage
        $script:GUI_CONTROLS.tabPageConfig = $tabPageConfig
        $tabPageConfig.Name = "tabPageConfig"
        $tabPageConfig.Text = 'Config'
        $tabControl.TabPages.Add($tabPageConfig)
        [void]$tabPageConfig.Handle 
    
        $tabInnerWidth = $tabPageConfig.ClientSize.Width - $FORM_PADDING_LEFT - $FORM_PADDING_RIGHT
    
        
        $splitContainer = New-Object System.Windows.Forms.SplitContainer
        $splitContainer.Name = "splitContainer"
        $splitContainer.Dock = 'Fill'
        $splitContainer.Orientation = 'Horizontal' 
    
        $tabPageConfig.Controls.Add($splitContainer)
    
        $panel1 = New-Object System.Windows.Forms.Panel
        $panel1.Name = "panel1"
        $panel1.Dock = 'Fill'    
        $splitContainer.Panel1.Controls.Add($panel1)
    
        $panel2 = New-Object System.Windows.Forms.Panel
        $panel2.Name = "panel2"
        $panel2.Dock = 'Fill'    
        $splitContainer.Panel2.Controls.Add($panel2)
    
    
        [void]$splitContainer.Handle
        [void]$panel1.Handle 
        [void]$panel2.Handle 
    
        $splitContainer.SplitterDistance = 150    
    
        
        Initialize-GridLocations -form $form -container $panel1 | Out-Null    
        
        $gridSearchPatterns = Initialize-GridSearchPatterns -form $form -container $panel2     
    
        $gbContentSearchParams = New-Object System.Windows.Forms.GroupBox
        $gbContentSearchParams.Name = "gbContentSearchParams"
        $gbContentSearchParams.Text = "Content search parameters"
        $gbContentSearchParams.Top = $gridSearchPatterns.Bottom + $FIELD_MARGIN_BOTTOM
        $gbContentSearchParams.Left = $FORM_PADDING_LEFT
        $gbContentSearchParams.Width = $tabInnerWidth
        $gbContentSearchParams.Height = 150
        $gbContentSearchParams.Anchor = "Bottom, Left, Right"
        $panel2.Controls.Add($gbContentSearchParams)
        $groupInnerWidth = $gbContentSearchParams.Width - $FORM_PADDING_LEFT - $FORM_PADDING_RIGHT
        $ttpgbContentSearchParams = New-Object System.Windows.Forms.ToolTip
        $ttpgbContentSearchParams.SetToolTip($gbContentSearchParams, "Applies to content search only. Ignored for file name search")
        $ttpgbContentSearchParams.IsBalloon = $true
        
        $lblAllowedMasks = New-Object System.Windows.Forms.Label
        $lblAllowedMasks.Name = "lblAllowedMasks"
        $lblAllowedMasks.Top = $FORM_PADDING_TOP
        $lblAllowedMasks.Text = "File masks for content search: (*.txt,*.log,...):"
        $lblAllowedMasks.Left = $FORM_PADDING_LEFT
        $lblAllowedMasks.Height = $LABEL_HEIGHT
        $lblAllowedMasks.Width = $groupInnerWidth
        $lblAllowedMasks.AutoEllipsis = $true
        $lblAllowedMasks.Anchor = "Bottom, Left, Right"
        $gbContentSearchParams.Controls.Add($lblAllowedMasks)
        $ttpAllowedMasks = New-Object System.Windows.Forms.ToolTip
        $ttpAllowedMasks.SetToolTip($lblAllowedMasks, "Content search will be applied to files with these masks. Empty or '*.*' means all files. For no extension use '*.'")
        $ttpAllowedMasks.IsBalloon = $true
    
    
        $txtAllowedMasks = New-Object System.Windows.Forms.TextBox
        $script:GUI_CONTROLS.txtAllowedMasks = $txtAllowedMasks
        $txtAllowedMasks.Name = "txtAllowedMasks"
        $txtAllowedMasks.Left = $FORM_PADDING_LEFT
        $txtAllowedMasks.Top = $lblAllowedMasks.Bottom
        $txtAllowedMasks.Height = $FIELD_HEIGHT
        $txtAllowedMasks.Width = $groupInnerWidth
        $txtAllowedMasks.Font = New-Object System.Drawing.Font("Courier New", 9)
        $txtAllowedMasks.Anchor = "Bottom, Left, Right"
        $gbContentSearchParams.Controls.Add($txtAllowedMasks)    
        
        $lblExcludedMasks = New-Object System.Windows.Forms.Label
        $lblExcludedMasks.Name = "lblExcludedMasks"
        $lblExcludedMasks.Text = "Excluded files masks (*.txt,*.log,...)"
        $lblExcludedMasks.Top = $txtAllowedMasks.Bottom + $FIELD_MARGIN_BOTTOM
        $lblExcludedMasks.Left = $FORM_PADDING_LEFT
        $lblExcludedMasks.Height = $LABEL_HEIGHT
        $lblExcludedMasks.Width = $groupInnerWidth - 100 - $FIELD_MARGIN_RIGHT
        $lblExcludedMasks.Anchor = "Bottom, Left, Right"
        $lblExcludedMasks.AutoEllipsis = $true
        $gbContentSearchParams.Controls.Add($lblExcludedMasks)
        $ttpExcludedMasks = New-Object System.Windows.Forms.ToolTip
        $ttpExcludedMasks.SetToolTip($lblExcludedMasks, "File with these masks will be excluded from content search. Empty means no excluded files.")
        $ttpExcludedMasks.IsBalloon = $true
    
        $txtExcludedMasks = New-Object System.Windows.Forms.TextBox
        $script:GUI_CONTROLS.txtExcludedMasks = $txtExcludedMasks
        $txtExcludedMasks.Name = "txtExcludedMasks"
        $txtExcludedMasks.Top = $lblExcludedMasks.Bottom
        $txtExcludedMasks.Left = $FORM_PADDING_LEFT
        $txtExcludedMasks.Height = $FIELD_HEIGHT
        $txtExcludedMasks.Width = $groupInnerWidth - 100 - $FIELD_MARGIN_RIGHT
        $txtExcludedMasks.Font = New-Object System.Drawing.Font("Courier New", 9)
        $txtExcludedMasks.Anchor = "Bottom, Left, Right"
        $gbContentSearchParams.Controls.Add($txtExcludedMasks)    
            
        $lblMaxFileSize = New-Object System.Windows.Forms.Label
        $lblMaxFileSize.Name = "lblMaxFileSize"
        $lblMaxFileSize.Text = "Max file size:"
        $lblMaxFileSize.Top = $lblExcludedMasks.Top
        $lblMaxFileSize.Left = $lblExcludedMasks.Right + $FIELD_MARGIN_RIGHT
        $lblMaxFileSize.Height = $LABEL_HEIGHT
        $lblMaxFileSize.Width = 100
        $lblMaxFileSize.Anchor = "Bottom, Right"
        $lblMaxFileSize.AutoEllipsis = $true
        $gbContentSearchParams.Controls.Add($lblMaxFileSize)
        $ttpMaxFileSize = New-Object System.Windows.Forms.ToolTip
        $ttpMaxFileSize.SetToolTip($lblMaxFileSize, "Max file size for content search. 0 or empty means no limit. Can use Kb, Mb, Gb or just bytes.")
        $ttpMaxFileSize.IsBalloon = $true
    
        $cbMaxFileSize = New-Object System.Windows.Forms.ComboBox
        $script:GUI_CONTROLS.cbMaxFileSize = $cbMaxFileSize
        $cbMaxFileSize.Name = "cbMaxFileSize"
        $cbMaxFileSize.DropDownStyle = 'DropDown'
        $cbMaxFileSize.Top = $txtExcludedMasks.Top
        $cbMaxFileSize.Left = $txtExcludedMasks.Right + $FIELD_MARGIN_RIGHT
        $cbMaxFileSize.Height = $FIELD_HEIGHT
        $cbMaxFileSize.Width = 100
        $cbMaxFileSize.Items.AddRange(@("1Kb", "5Kb", "10Kb", "50Kb", "100Kb", "500Kb", "1Mb", "3Mb", "5Mb", "10Mb", "50Mb", "100Mb", "500Mb", "1Gb"))
        $cbMaxFileSize.Anchor = "Bottom, Right"
        $gbContentSearchParams.Controls.Add($cbMaxFileSize)    
        
        $lblEncodings = New-Object System.Windows.Forms.Label
        $lblEncodings.Name = "lblEncodings"
        $lblEncodings.Text = "Encodings:"
        $lblEncodings.Top = $txtExcludedMasks.Bottom + $FIELD_MARGIN_BOTTOM
        $lblEncodings.Left = $FORM_PADDING_LEFT
        $lblEncodings.Height = $LABEL_HEIGHT
        $lblEncodings.Width = 70
        $lblEncodings.Anchor = "Bottom, Left"
        $lblEncodings.AutoEllipsis = $true
        $gbContentSearchParams.Controls.Add($lblEncodings)
        $ttpExcludedMasks = New-Object System.Windows.Forms.ToolTip
        $ttpExcludedMasks.SetToolTip($lblEncodings, "Select encodings for content search (each adds ~50% to search time)")
        $ttpExcludedMasks.IsBalloon = $true
    
        $chbEncodeWin1251 = New-Object System.Windows.Forms.CheckBox
        $script:GUI_CONTROLS.chbEncodeWin1251 = $chbEncodeWin1251
        $chbEncodeWin1251.Name = "chbEncodeWin1251"
        $chbEncodeWin1251.Top = $lblEncodings.Top
        $chbEncodeWin1251.Left = $lblEncodings.Right + $FIELD_MARGIN_RIGHT
        $chbEncodeWin1251.Height = $FIELD_HEIGHT
        $chbEncodeWin1251.Width = 80
        $chbEncodeWin1251.Text = "Win-1251"
        $chbEncodeWin1251.Anchor = "Bottom, Left"
        $gbContentSearchParams.Controls.Add($chbEncodeWin1251)
    
    
        $chbEncodeWinUtf8 = New-Object System.Windows.Forms.CheckBox
        $script:GUI_CONTROLS.chbEncodeWinUtf8 = $chbEncodeWinUtf8
        $chbEncodeWinUtf8.Name = "chbEncodeWinUtf8"
        $chbEncodeWinUtf8.Top = $lblEncodings.Top
        $chbEncodeWinUtf8.Left = $chbEncodeWin1251.Right + $FIELD_MARGIN_RIGHT
        $chbEncodeWinUtf8.Height = $FIELD_HEIGHT
        $chbEncodeWinUtf8.Width = 60
        $chbEncodeWinUtf8.Text = "UTF-8"
        $chbEncodeWinUtf8.Anchor = "Bottom, Left"
        $gbContentSearchParams.Controls.Add($chbEncodeWinUtf8)
    
        $chbEncodeWinUtf16 = New-Object System.Windows.Forms.CheckBox
        $script:GUI_CONTROLS.chbEncodeWinUtf16 = $chbEncodeWinUtf16
        $chbEncodeWinUtf16.Name = "chbEncodeWinUtf16"
        $chbEncodeWinUtf16.Top = $lblEncodings.Top
        $chbEncodeWinUtf16.Left = $chbEncodeWinUtf8.Right + $FIELD_MARGIN_RIGHT
        $chbEncodeWinUtf16.Height = $FIELD_HEIGHT
        $chbEncodeWinUtf16.Width = 70
        $chbEncodeWinUtf16.Text = "UTF-16"
        $chbEncodeWinUtf16.Anchor = "Bottom, Left"
        $gbContentSearchParams.Controls.Add($chbEncodeWinUtf16)
    
        $chbEncodeWinKoi8 = New-Object System.Windows.Forms.CheckBox
        $script:GUI_CONTROLS.chbEncodeWinKoi8 = $chbEncodeWinKoi8
        $chbEncodeWinKoi8.Name = "chbEncodeWinKoi8"
        $chbEncodeWinKoi8.Top = $lblEncodings.Top
        $chbEncodeWinKoi8.Left = $chbEncodeWinUtf16.Right + $FIELD_MARGIN_RIGHT
        $chbEncodeWinKoi8.Height = $FIELD_HEIGHT
        $chbEncodeWinKoi8.Width = 60
        $chbEncodeWinKoi8.Text = "KOI-8"
        $chbEncodeWinKoi8.Anchor = "Bottom, Left"
        $gbContentSearchParams.Controls.Add($chbEncodeWinKoi8)    
        
        $gbCommonParams = New-Object System.Windows.Forms.GroupBox
        $gbCommonParams.Name = "gbCommonParams"
        $gbCommonParams.Text = "Common parameters"
        $gbCommonParams.Top = $gbContentSearchParams.Bottom + $FIELD_MARGIN_BOTTOM
        $gbCommonParams.Left = $FORM_PADDING_LEFT
        $gbCommonParams.Width = $tabInnerWidth
        $gbCommonParams.Height = 70
        $gbCommonParams.Anchor = "Bottom, Left, Right"
        $panel2.Controls.Add($gbCommonParams)
        $groupInnerWidth = $gbCommonParams.Width - $FORM_PADDING_LEFT - $FORM_PADDING_RIGHT
        $ttpgbCommonParams = New-Object System.Windows.Forms.ToolTip
        $ttpgbCommonParams.SetToolTip($gbCommonParams, "Applies both to content search and filename search")
        $ttpgbCommonParams.IsBalloon = $true    
        
        $lbFileDateStart = New-Object System.Windows.Forms.Label
        $lbFileDateStart.Name = "lbFileDateStart"
        $lbFileDateStart.Top = $FORM_PADDING_TOP
        $lbFileDateStart.Text = "File start date:"
        $lbFileDateStart.Left = $FORM_PADDING_LEFT
        $lbFileDateStart.Height = $LABEL_HEIGHT
        $lbFileDateStart.Width = 150
        $lbFileDateStart.AutoEllipsis = $true
        $lbFileDateStart.Anchor = "Bottom, Left"
        $gbCommonParams.Controls.Add($lbFileDateStart)
        $ttpFileDateStart = New-Object System.Windows.Forms.ToolTip
        $ttpFileDateStart.SetToolTip($lbFileDateStart, "Files will be searched from this date and later. If empty, search will be applied to all files")
        $ttpFileDateStart.IsBalloon = $true
    
        $dpFileDateStart = New-DatePicker
        $script:GUI_CONTROLS.dpFileDateStart = $dpFileDateStart
        $dpFileDateStart.Width = $lbFileDateStart.Width
        $dpFileDateStart.Top = $lbFileDateStart.Bottom
        $dpFileDateStart.Left = $FORM_PADDING_LEFT
        $dpFileDateStart.Anchor = "Bottom, Left"
        $gbCommonParams.Controls.Add($dpFileDateStart)    
        
        $lbFileDateEnd = New-Object System.Windows.Forms.Label
        $lbFileDateEnd.Name = "lbFileDateEnd"
        $lbFileDateEnd.Top = $FORM_PADDING_TOP
        $lbFileDateEnd.Text = "File end date:"
        $lbFileDateEnd.Left = $lbFileDateStart.Right + $FIELD_MARGIN_RIGHT * 3
        $lbFileDateEnd.Height = $LABEL_HEIGHT
        $lbFileDateEnd.Width = 150
        $lbFileDateEnd.AutoEllipsis = $true
        $lbFileDateEnd.Anchor = "Bottom, Left"
        $gbCommonParams.Controls.Add($lbFileDateEnd)
        $ttpFileDateEnd = New-Object System.Windows.Forms.ToolTip
        $ttpFileDateEnd.SetToolTip($lbFileDateEnd, "Files will be searched to this date and earlier. If empty, search will be applied to all files")
        $ttpFileDateEnd.IsBalloon = $true
    
        $dpFileDateEnd = New-DatePicker
        $script:GUI_CONTROLS.dpFileDateEnd = $dpFileDateEnd
        $dpFileDateEnd.Width = 150
        $dpFileDateEnd.Top = $lbFileDateEnd.Bottom
        $dpFileDateEnd.Left = $lbFileDateEnd.Left
        $dpFileDateEnd.Anchor = "Bottom, Left"
        $gbCommonParams.Controls.Add($dpFileDateEnd)    
        
        $chbAutoSaveResults = New-Object System.Windows.Forms.CheckBox
        $script:GUI_CONTROLS.chbAutoSaveResults = $chbAutoSaveResults
        $chbAutoSaveResults.Name = "chbAutoSaveResults"
        $chbAutoSaveResults.Top = $gbCommonParams.Bottom + $FIELD_MARGIN_BOTTOM
        $chbAutoSaveResults.Left = $FORM_PADDING_LEFT
        $chbAutoSaveResults.Height = $FIELD_HEIGHT
        $chbAutoSaveResults.Width = 115
        $chbAutoSaveResults.Text = "Auto-save results"
        $chbAutoSaveResults.Checked = $false
        $chbAutoSaveResults.Anchor = "Bottom, Left"
        $panel2.Controls.Add($chbAutoSaveResults)    
        $chbAutoSaveResults.Add_CheckedChanged({
                param($s, $e)
       
                $parent = $s.Parent
                $txtAutoSaveResults = $parent.Controls["txtAutoSaveResults"]
                $btnAutoSaveResults = $parent.Controls["btnAutoSaveResults"]
    
                $txtAutoSaveResults.Visible = $s.Checked
                $btnAutoSaveResults.Visible = $s.Checked
            })
    
    
        $txtAutoSaveResults = New-Object System.Windows.Forms.TextBox
        $script:GUI_CONTROLS.txtAutoSaveResults = $txtAutoSaveResults
        $txtAutoSaveResults.Name = "txtAutoSaveResults"
        $txtAutoSaveResults.Top = $chbAutoSaveResults.Top
        $txtAutoSaveResults.Left = $chbAutoSaveResults.Right + $FIELD_MARGIN_RIGHT
        $txtAutoSaveResults.Height = $FIELD_HEIGHT
        $txtAutoSaveResults.Width = 195
        $txtAutoSaveResults.Visible = $false
        $txtAutoSaveResults.Anchor = "Bottom, Left"
        $panel2.Controls.Add($txtAutoSaveResults)
    
        $btnAutoSaveResults = New-Object System.Windows.Forms.Button
        $btnAutoSaveResults.Name = "btnAutoSaveResults"
        $btnAutoSaveResults.Text = "..."
        $btnAutoSaveResults.Top = $txtAutoSaveResults.Top - 1
        $btnAutoSaveResults.Left = $txtAutoSaveResults.Right - 2
        $btnAutoSaveResults.Height = $txtAutoSaveResults.Height
        $btnAutoSaveResults.Width = 23
        $btnAutoSaveResults.Visible = $false
        $btnAutoSaveResults.Anchor = "Bottom, Left"
        $panel2.Controls.Add($btnAutoSaveResults)
        $btnAutoSaveResults.Add_Click({
                param($s, $e)
                $fileDialog = New-Object System.Windows.Forms.SaveFileDialog
                $fileDialog.Filter = "CSV files (*.csv)|*.csv|Text files (*.txt)|*.txt|All files (*.*)|*.*"
                if ($fileDialog.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
                    $parent = $s.Parent
                    $txtAutoSaveResults = $parent.Controls["txtAutoSaveResults"]
                    $txtAutoSaveResults.Text = $fileDialog.FileName
                }
            })    
    }
    
    function Get-EncodingDefaultValues {
        param (
            [string]$encoding
        )
    
        $result = @{
            "windows-1251" = $true
            "utf-8"        = $false
            "utf-16"       = $false
            "koi8-r"       = $false
        }
    
        $encoding = $encoding.Trim().ToLower()
    
        if ([string]::IsNullOrEmpty($encoding)) { return $result }
    
        $codes = Split-StringToArray -str $encoding
        
        foreach ($code in $codes) {
            $codeName = Get-CanonicalEncodingName -name $code
            if ($codeName.Length -ne 0) { $result[$codeName] = $true }
        }
    
        return $result
    }
    
    function Set-TabConfigEncodings {
        param (
            [string]$encodings
        )
    
        if (-not $encodings) { 
            $script:GUI_CONTROLS.chbEncodeWin1251.Checked = $false
            $script:GUI_CONTROLS.chbEncodeWinUtf8.Checked = $false
            $script:GUI_CONTROLS.chbEncodeWinUtf16.Checked = $false
            $script:GUI_CONTROLS.chbEncodeWinKoi8.Checked = $false
            return 
        }
        
        $encList = Get-EncodingDefaultValues -encoding $encodings
        $script:GUI_CONTROLS.chbEncodeWin1251.Checked = $encList["windows-1251"]
        $script:GUI_CONTROLS.chbEncodeWinUtf8.Checked = $encList["utf-8"]
        $script:GUI_CONTROLS.chbEncodeWinUtf16.Checked = $encList["utf-16"]
        $script:GUI_CONTROLS.chbEncodeWinKoi8.Checked = $encList["koi8-r"]
    }
    
    function Get-TabConfigEncodings {
        $result = @()
    
        if ($script:GUI_CONTROLS.chbEncodeWin1251.Checked) { $result += "windows-1251" }
        if ($script:GUI_CONTROLS.chbEncodeWinUtf8.Checked) { $result += "utf-8" }
        if ($script:GUI_CONTROLS.chbEncodeWinUtf16.Checked) { $result += "utf-16" }
        if ($script:GUI_CONTROLS.chbEncodeWinKoi8.Checked) { $result += "koi8-r" }
    
        if ($result.Length -eq 0) { return "" }
        return $result -join ", "
    }
    
    function Set-TabConfigParams {
        param (
            [hashtable]$params,
            [boolean]$clear = $false
        )
        
        if ($params.ContainsKey('locations')) {
            Clear-LocationsGrid
            Set-LocationsToGrid -locations $params.locations | Out-Null
        }
        elseif ($clear) { Clear-LocationsGrid | Out-Null }
        
    
        if ($params.ContainsKey('searchPatterns')) {
            Clear-SearchPatternsGrid
            Set-SearchPatternsToGrid -searchPatterns $params.searchPatterns | Out-Null
        }
        elseif ($clear) { Clear-LocationsGrid | Out-Null }
        
    
        if ($params.ContainsKey('allowedMasks')) { $script:GUI_CONTROLS.txtAllowedMasks.Text = $params.allowedMasks }
        elseif ($clear) { $script:GUI_CONTROLS.txtAllowedMasks.Text = "" }
        
        
        if ($params.ContainsKey('excludedMasks')) { $script:GUI_CONTROLS.txtExcludedMasks.Text = $params.excludedMasks }
        elseif ($clear) { $script:GUI_CONTROLS.txtExcludedMasks.Text = "" }
        
    
        if ($params.ContainsKey('maxFileSize')) { $script:GUI_CONTROLS.cbMaxFileSize.Text = $params.maxFileSize }
        elseif ($clear) { $script:GUI_CONTROLS.cbMaxFileSize.Text = "" }
    
        if ($params.ContainsKey('encodings')) { Set-TabConfigEncodings -encodings $params.encodings }
        elseif ($clear) { Set-TabConfigEncodings -encodings $null }
        
        if ($params.ContainsKey('resultFilePath')) {
            $script:GUI_CONTROLS.chbAutoSaveResults.Checked = $params.ResultFilePath.Length -gt 0
            $script:GUI_CONTROLS.txtAutoSaveResults.Text = $params.resultFilePath
        }
        elseif ($clear) {
            $script:GUI_CONTROLS.chbAutoSaveResults.Checked = $false 
            $script:GUI_CONTROLS.txtAutoSaveResults.Text = ""
        }
    
        if ($params.ContainsKey('fileDateStart')) { $script:GUI_CONTROLS.dpFileDateStart.Text = $params.fileDateStart }
        elseif ($clear) { $script:GUI_CONTROLS.dpFileDateStart.Text = "" }
    
        if ($params.ContainsKey('fileDateEnd')) { $script:GUI_CONTROLS.dpFileDateEnd.Text = $params.fileDateEnd }
        elseif ($clear) { $script:GUI_CONTROLS.dpFileDateEnd.Text = "" }
    }
}

$script:__PS_BUNDLER_MODULES__["755f9252-ae2a-4d77-bff4-75f09bb87e04"] = {
    
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["c2ad8ad7-2cc3-42ad-81ca-31cf06349265"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["c07e4384-6f66-440c-b7ed-54b7a5edfcbf"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["5f50eb87-8c53-4cf5-a550-08f45019b4f9"]
    
    $script:GUI_SYNC_TIMER = $null
    
    $script:HashSync = [hashtable]::Synchronized(@{
            params            = $null
            setStatusText     = ""
            resultsQueue      = [System.Collections.Queue]::Synchronized((New-Object System.Collections.Queue))
            hasError          = $null
            searchJustStarted = $false
            searchStopped     = $false
            isDebug           = $false
            resume            = $false
        })
    
    function Start-InRunspace {
        param(
            [hashtable]$params,
            [boolean]$resume
        )
    
        Clear-RunSpace | Out-Null
    
        $rs = [runspacefactory]::CreateRunspace()
        $rs.ApartmentState = "STA"
        $rs.ThreadOptions = "ReuseThread"
        $rs.Open()
    
        $ps = [powershell]::Create()
        $ps.Runspace = $rs
    
        $script:RS_CONTEXT.ps = $ps
        $script:RS_CONTEXT.rs = $rs
    
        $functionsStrings = Get-FunctionsForRunspace
    
        $null = $ps.AddScript($functionsStrings).Invoke()
        $ps.Commands.Clear()
    
        $script:HashSync.params = $params
        $script:HashSync.setStatusText = ""
        $script:HashSync.resultsQueue = [System.Collections.Queue]::Synchronized((New-Object System.Collections.Queue))
        $script:HashSync.hasError = $null
        $script:HashSync.searchJustStarted = $false
        $script:HashSync.searchStopped = $false
        $script:HashSync.isDebug = Get-IsDebug
        $script:HashSync.resume = $resume
    
        $scriptBlockTxt = Get-RunspaceScriptBlockText
        $null = $ps.AddScript($scriptBlockTxt).AddArgument($script:HashSync) 
    
        $ps.BeginInvoke()
    
        $script:GUI_SYNC_TIMER = New-Object System.Windows.Forms.Timer
        $script:GUI_SYNC_TIMER.Interval = 200 
        $script:GUI_SYNC_TIMER.Start()
    
        $syncTimerHandler = Get-GuiSyncTimerHandler
        $script:GUI_SYNC_TIMER.Add_Tick($syncTimerHandler)
                    
             
    
    }
    
    function Get-RunspaceScriptBlockText {
        return (Get-Command -Name Get-RunspaceHandlerCode | Select-Object -ExpandProperty Definition)
    }
    
    function Get-RunspaceHandlerCode {
        param ([System.Collections.IDictionary]$context)
        
        $script:HashSync = $context
    
        if ( $script:HashSync.isDebug ) { $DebugPreference = 'Continue' }    
    
        Write-DebugLog "***************************** Start-InRunspace *****************************"
        try {
            Write-DebugLog "Runspace start"
    
            $searchParams = @{}
            foreach ($key in $script:HashSync.params.Keys) {
                $searchParams[$key] = $script:HashSync.params[$key]
            }
    
            $searchParams.setStatusText = {
                param([string]$text)
                $script:HashSync.setStatusText = $text
            } 
            $searchParams.addToResult = {
                param([System.Collections.Specialized.OrderedDictionary]$values)
                $script:HashSync.resultsQueue.Enqueue($values)
            }
            $searchParams.onError = {
                param([string]$err)
                $script:HashSync.hasError = $err
            } 
            $searchParams.onSearchStart = {
                $script:HashSync.searchJustStarted = $true
            } 
            $searchParams.onSearchStop = {
                param ([string]$msg)
                $script:HashSync.searchStopped = $msg
            }
    
            Invoke-SearchProcess -searchParams $searchParams -resume $script:HashSync.resume | Out-Null
            Write-DebugLog "Runspace end"
        }
        catch {
            Write-DebugErrorLog $_
        }
        finally {
            Write-DebugLog "----------------------------- Runspace finished ----------------------------"
        }
    
            
    }
    function Get-GuiSyncTimerHandler {
        return {
            if ($script:HashSync.searchJustStarted) { 
                $script:HashSync.searchJustStarted = $false
                Set-SearchStartState | Out-Null
            }
    
            if ($script:HashSync.setStatusText) { Set-StatusTextValue $script:HashSync.setStatusText | Out-Null }
                    
            if (($script:HashSync.resultsQueue.Count) -gt 0) {
                while ($script:HashSync.resultsQueue.Count -gt 0) {
                    $values = $script:HashSync.resultsQueue.Dequeue()
                    Add-ToSearchResult -resultFilePath $script:HashSync.params.resultFilePath -values $values | Out-Null
                }
            }
    
            if ($script:HashSync.hasError) {
                $err = $script:HashSync.hasError
                $script:HashSync.hasError = $null
                $script:GUI_SYNC_TIMER.Stop()
                Show-Error $err
            }
    
            if ($script:HashSync.searchStopped -ne $false) {
                $script:GUI_SYNC_TIMER.Stop()
                $msg = $script:HashSync.searchStopped
                $script:HashSync.searchStopped = $false
                Set-SearchStopState -msg $msg | Out-Null
            }
        }
    }
    
    function Clear-RunSpace {
        if ($null -ne $script:RS_CONTEXT.ps) { 
            $script:RS_CONTEXT.ps.Dispose() 
            $script:RS_CONTEXT.ps = $null
        }
    
        if ($null -ne $script:RS_CONTEXT.rs) {
            $script:RS_CONTEXT.rs.Dispose()
            $script:RS_CONTEXT.rs = $null
        }
    }
    
    function Get-FunctionsForRunspace {
        $psVer = $PSVersionTable.PSVersion
        
        $commands = $null
    
        if ($psVer.Major -lt 3 ) {         
            $commands = Get-Command -CommandType Function | Where-Object { $_.Name -cmatch '^[A-Z][a-zA-Z0-9]+-[A-Z][a-zA-Z0-9]+$' -and $_.Name -ne "Get-Verb" } 
        }
        else {        
            $commands = Get-Command -ListImported -CommandType Function | Where-Object { $_.Name -cmatch '^[A-Z][a-zA-Z0-9]+-[A-Z][a-zA-Z0-9]+$' -and $_.Name -ne "Get-Verb" -and -not $_.Source } 
        }
    
        $result = @()
        foreach ($cmd in $commands) {
            $result += "function $($cmd.Name) {" + $cmd.Definition + "}"
        }
    
        return ($result -join "`n`n")
    }
}

$script:__PS_BUNDLER_MODULES__["b590aec9-6938-4416-be62-79e73e94a599"] = {
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["2b989605-9c63-4479-bbf5-7ea32071f8d0"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["831b5244-c2a9-464b-894c-bd8cf8a5ecdf"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["1187ffc7-14ee-4a31-ac4d-47b8a0467d20"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["d2df1254-0b52-4673-b437-829498abdfe7"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["755f9252-ae2a-4d77-bff4-75f09bb87e04"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["4a4aea57-afa7-4d45-8793-dfd883af5df1"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["f83d8375-344b-449f-a0da-e7ad6ae34af9"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["24da8920-6eee-45c7-af34-76ae544f6cc2"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["cd18ce6c-4171-49a3-bff5-1c569ef5615c"]
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["c2ad8ad7-2cc3-42ad-81ca-31cf06349265"] 
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["15bf762b-e394-48d9-8da8-0906f87e584c"] 
    . ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["988f3d39-a928-4d74-9f8a-a91f5c6873ef"]
    
    
    $script:GUI_CONTROLS = [hashtable]::Synchronized(@{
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
    
    $script:GUI_CLOSE_TIMER = $null
    
    
    function Initialize-Form {
        param (
            [hashTable]$baseParams
        )
            
        $form = New-Object System.Windows.Forms.Form
        $script:GUI_CONTROLS.form = $form
        $form.Name = "form"
        $form.Text = "$($script:APP_NAME) v.$($script:APP_VERSION)"
        $form.Width = 950
        $form.Height = 770
        $form.MinimumSize = '450,550'
        $form.StartPosition = "CenterScreen"
        
        $form.Add_FormClosing({
                if ($script:APP_CONTEXT.state -eq "exit" ) {                 
                    $_.Cancel = $true
                    return 
                } 
    
                if ($script:APP_CONTEXT.state -ne "running") { 
                    if (-not $script:APP_CONTEXT.session.unsaved) {
                        Clear-RunSpace
                        return 
                    }
                    $dialogResult = [System.Windows.Forms.MessageBox]::Show(
                        "You have unsaved session. Close application?",
                        "Confirm Exit",
                        [System.Windows.Forms.MessageBoxButtons]::YesNo,
                        [System.Windows.Forms.MessageBoxIcon]::Warning
                    ) 
    
                    if ($dialogResult -eq [System.Windows.Forms.DialogResult]::No) { $_.Cancel = $true } 
                    return 
                } 
    
                $dialogResult = [System.Windows.Forms.MessageBox]::Show(
                    "Search is in progress. Cancel search and close application?",
                    "Confirm Exit",
                    [System.Windows.Forms.MessageBoxButtons]::YesNo,
                    [System.Windows.Forms.MessageBoxIcon]::Warning
                ) 
    
                if ($dialogResult -eq [System.Windows.Forms.DialogResult]::No) {
                    $_.Cancel = $true 
                    return
                } 
                 
    
                $script:APP_CONTEXT.state = "exit" 
                $_.Cancel = $true
    
                    
                $script:GUI_CONTROLS.overlayPanel.Visible = $true
    
                $script:GUI_CONTROLS.btnStop.Enabled = $false
                $script:GUI_CONTROLS.btnStop.Text = "Stopping..."
                $script:GUI_CONTROLS.form.Enabled = $false
    
                $script:GUI_CLOSE_TIMER = New-Object System.Windows.Forms.Timer
                $script:GUI_CLOSE_TIMER.Interval = 200 
                $script:GUI_CLOSE_TIMER.Start()
    
                $script:GUI_CLOSE_TIMER.Add_Tick({
                        if ($script:RS_CONTEXT.ps.InvocationStateInfo.State -ne 'Running' -and $script:GUI_CLOSE_TIMER.Enabled) {
                            $script:GUI_CLOSE_TIMER.Stop()
                            $script:GUI_CONTROLS.btnStop.Text = "Stopped..."
                            Clear-RunSpace
                            $script:GUI_CONTROLS.form.Dispose()
                        }
                    })
                
            })
        
    
        
        $tabControl = New-Object System.Windows.Forms.TabControl
        $script:GUI_CONTROLS.tabControl = $tabControl
        $tabControl.Name = "tabControl"
        $tabControl.width = $form.ClientSize.Width
        $tabControl.Height = $form.ClientSize.Height - 80
        $tabControl.Location = "0,10"
        $tabControl.SizeMode = 'Fixed'
        $tabControl.Anchor = "Top, Bottom, Left, Right"
        $form.Controls.Add($tabControl)
        [void]$form.Handle 
        [void]$tabControl.Handle 
    
        Initialize-TabConfig -baseParams $baseParams `
            -form $form `
            -tabControl $tabControl | Out-Null
            
        Initialize-TabResults -form $form -tabControl $tabControl | Out-Null
        
              
        $statusStrip = New-Object System.Windows.Forms.StatusStrip
        $statusStrip.Name = "statusStrip"
        
        $txtStatusBar = New-Object System.Windows.Forms.ToolStripStatusLabel
        $script:GUI_CONTROLS.txtStatusBar = $txtStatusBar
        $txtStatusBar.Name = "txtStatusBar"
        $txtStatusBar.Text = "Ready" 
        $txtStatusBar.BackColor = [System.Drawing.Color]::LightGray
        $txtStatusBar.Spring = $true 
        $txtStatusBar.TextAlign = 'MiddleLeft'
        $statusStrip.Items.Add($txtStatusBar) | Out-Null
        $form.Controls.Add($statusStrip)
            
        $btnSearch = New-Object System.Windows.Forms.Button
        $script:GUI_CONTROLS.btnSearch = $btnSearch
        $btnSearch.Name = "btnSearch"
        $btnSearch.Text = "Start new Search"
        $btnSearch.Top = $form.ClientSize.Height - 30 - $FORM_PADDING_BOTTOM - $txtStatusBar.Height
        $btnSearch.Left = $form.ClientSize.Width - 110 - $FORM_PADDING_RIGHT
        $btnSearch.Size = '110,30'
        $btnSearch.Anchor = "Right, Bottom"
        $btnSearch.Tag = $baseParams 
        $btnSearch.Add_Click({ 
                param($s, $e)
                $params = $s.Tag
                $script:GUI_CONTROLS.txtStatusBar.Text = "Starting new search..."
                Start-GuiSearch -form $form -baseParams $params | Out-Null 
            })
        $form.Controls.Add($btnSearch)    
        
        $btnStop = New-Object System.Windows.Forms.Button
        $script:GUI_CONTROLS.btnStop = $btnStop
        $btnStop.Name = "btnStop"
        $btnStop.Text = "Stop Search"
        $btnStop.Top = $btnSearch.Top
        $btnStop.Left = $btnSearch.Left
        $btnStop.Height = $btnSearch.Height
        $btnStop.Width = $btnSearch.Width
        $btnStop.Anchor = "Right, Bottom"
        $btnStop.Visible = $false
        $btnStop.Add_Click({ 
                $script:GUI_CONTROLS.btnStop.Enabled = $false
                $script:GUI_CONTROLS.btnStop.Text = "Stopping..."
                $script:APP_CONTEXT.state = "stopped" 
            })
        $form.Controls.Add($btnStop)    
        
        $btnResume = New-Object System.Windows.Forms.Button
        $script:GUI_CONTROLS.btnResume = $btnResume
        $btnResume.Name = "btnResume"
        $btnResume.Text = "Resume Search"
        $btnResume.Top = $btnStop.Top
        $btnResume.Height = $btnStop.Height
        $btnResume.Width = $btnStop.Width
        $btnResume.Left = $btnStop.Left
        $btnResume.Anchor = "Right, Bottom"
        $btnResume.Visible = $false
        $btnResume.Tag = $baseParams 
        $btnResume.Add_Click({ 
                param($s, $e)
                $params = $s.Tag
                $script:GUI_CONTROLS.txtStatusBar.Text = "Resuming search from $($script:APP_CONTEXT.session.filePath)"
                Start-GuiSearch -form $form -baseParams $params -resume $true | Out-Null 
            })
        $form.Controls.Add($btnResume)    
        
        $btnSaveSession = New-Object System.Windows.Forms.Button
        $script:GUI_CONTROLS.btnSaveSession = $btnSaveSession
        $btnSaveSession.Name = "btnSaveSession"
        $btnSaveSession.Text = "Save session"
        $btnSaveSession.Top = $btnSearch.Top
        $btnSaveSession.Left = $FORM_PADDING_LEFT
        $btnSaveSession.Height = $btnSearch.Height
        $btnSaveSession.Width = 85
        $btnSaveSession.Anchor = "Left, Bottom"
        $btnSaveSession.Add_Click({ 
                Save-Session
            })
        $form.Controls.Add($btnSaveSession)    
        
        $btnLoadSession = New-Object System.Windows.Forms.Button
        $script:GUI_CONTROLS.btnLoadSession = $btnLoadSession
        $btnLoadSession.Name = "btnLoadSession"
        $btnLoadSession.Text = "Load session"
        $btnLoadSession.Top = $btnSaveSession.Top
        $btnLoadSession.Left = $btnSaveSession.Right + $FIELD_MARGIN_RIGHT
        $btnLoadSession.Height = $btnSaveSession.Height
        $btnLoadSession.Width = 85
        $btnLoadSession.Anchor = "Left, Bottom"
        $btnLoadSession.Add_Click({ 
                if ($script:APP_CONTEXT.session.unsaved) {
                    $dialogResult = [System.Windows.Forms.MessageBox]::Show(
                        "You have unsaved session. Loading session will override your current session.`r`nDo you want to continue?",
                        "Confirm Exit",
                        [System.Windows.Forms.MessageBoxButtons]::YesNo,
                        [System.Windows.Forms.MessageBoxIcon]::Warning
                    ) 
    
                    if ($dialogResult -ne [System.Windows.Forms.DialogResult]::Yes) { return } 
                }
    
                Restore-Session
            })
        $form.Controls.Add($btnLoadSession)    
        
        $overlayPanel = New-Object Windows.Forms.Panel
        $script:GUI_CONTROLS.overlayPanel = $overlayPanel
        $overlayPanel.BackColor = [System.Drawing.Color]::DarkGray
        $overlayPanel.Dock = 'Fill'
        $overlayPanel.Visible = $false
        $form.Controls.Add($overlayPanel)
        $form.Controls.SetChildIndex($overlayPanel, 0)  
    
        $waitLabel = New-Object System.Windows.Forms.Label
        $waitLabel.Text = "Please wait, form is closing..."
        $waitLabel.ForeColor = [System.Drawing.Color]::White
        $waitLabel.Font = New-Object System.Drawing.Font($form.Font.FontFamily, 24, $form.Font.Style)
        $waitLabel.AutoSize = $true
        $waitLabel.Top = 50
        $waitLabel.Left = 50
        $overlayPanel.Controls.Add($waitLabel)    
    
        return $form
    }
    
    function Start-GuiSearch {
        param (
            [System.Windows.Forms.Form]$form,
            [hashTable]$baseParams,
            [boolean]$resume
        )
    
        $gridLocations = $script:GUI_CONTROLS.gridLocations
        $gridSearchPatterns = $script:GUI_CONTROLS.gridSearchPatterns
        $txtAllowedMasks = $script:GUI_CONTROLS.txtAllowedMasks
        $txtExcludedMasks = $script:GUI_CONTROLS.txtExcludedMasks
        $cbMaxFileSize = $script:GUI_CONTROLS.cbMaxFileSize
        $chbAutoSaveResults = $script:GUI_CONTROLS.chbAutoSaveResults
        $txtAutoSaveResults = $script:GUI_CONTROLS.txtAutoSaveResults
        $dpFileDateStart = $script:GUI_CONTROLS.dpFileDateStart
        $dpFileDateEnd = $script:GUI_CONTROLS.dpFileDateEnd
    
        $resultFilePath = ""
        if ($chbAutoSaveResults.Checked) {
            $resultFilePath = $txtAutoSaveResults.Text.Trim()
        }
    
        $params = @{}    
        foreach ($key in $baseParams.Keys) {
            $params[$key] = $baseParams[$key]
        }
    
        $params.appContext = $script:APP_CONTEXT
        $params.locations = Get-AdvancedGridDataHashtables -grid $gridLocations -filterColumn "Selected"
        $params.searchPatterns = Get-AdvancedGridDataHashtables -grid $gridSearchPatterns -filterColumn "Selected"
        $params.allowedMasks = [string]$txtAllowedMasks.Text
        $params.excludedMasks = [string]$txtExcludedMasks.Text
        $params.maxFileSize = [string]$cbMaxFileSize.Text
        $params.encodings = Get-EncodingsCheckBoxValues -form $form
        $params.resultFilePath = $resultFilePath
        $params.fileDateStart = $dpFileDateStart.Text
        $params.fileDateEnd = $dpFileDateEnd.Text
        $params.keepResults = $false
            
        $params.setStatusText = $null
        $params.onError = $null
        $params.onSearchStart = $null 
        $params.onSearchStop = $null
        $params.addToResult = $null
    
        $err = Test-IsAllParamsValid -params $params
        if ($err) {
            Show-Error $err
            return 
        }
    
        $searchParams = Get-PreparedParams -params $params
    
        $keepResults = Test-ShouldKeepResults -resume $resume
        if ($null -eq $keepResults ) { return }
        
        $searchParams.keepResults = $keepResults
            
        $err = Initialize-ResultSaveFile -searchParams $searchParams
        if ($err) {
            Show-Error $err
            return 
        }
    
        Set-RunningState -val $true | Out-Null
        Start-InRunspace -params $searchParams -resume $resume | Out-Null
    }
    
    
}

$script:__PS_BUNDLER_MODULES__["b156b387-1286-401e-b292-d2772bd1cf18"] = {
    function Initialize-ConsoleSearch {
        param (
            [hashtable]$params
        )
    
        Write-Host "$($script:APP_NAME) v$($script:APP_VERSION)"
    
        $params.onError = Get-OnErrorCoreHandler
        $params.onSearchStart = Get-OnSearchStartCoreHandler
        $params.onSearchStop = Get-OnSearchStopCoreHandler
        $params.addToResult = Get-AddToResultCoreHandler 
        $params.setStatusText = Get-SetStatusTextCoreHandler
    
        $err = Test-IsAllParamsValid -params $params
        if ($err) {
            &$params.onError $err
            return
        }
    
        $searchParams = Get-PreparedParams -params $params
    
        $err = Initialize-ResultSaveFile -searchParams $searchParams
    
        if ($err) {
            &$params.onError $err
            return
        }
        
        Invoke-SearchProcess -searchParams $searchParams | Out-Null
    }
}



$script:APP_NAME = "Regexp Search Tool"
$script:APP_VERSION = "1.4.39"

Set-StrictMode -Version 2

. ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["1646e008-68e1-4d5e-98f6-cf77399f7ee7"]
. ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["c2ad8ad7-2cc3-42ad-81ca-31cf06349265"]
. ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["0dae5ace-8836-4cdc-beb1-d306c8f8a1e2"]
. ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["b156b387-1286-401e-b292-d2772bd1cf18"]
. ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["b590aec9-6938-4416-be62-79e73e94a599"]
. ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["aed65dde-3162-40ad-b88f-3dedb785dce7"]
. ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["cb273069-3de3-4e40-abbc-fd99a7e4a8f9"]
. ($ExecutionContext.SessionState.PSVariable.GetValue("__PS_BUNDLER_MODULES__"))["a8fb6907-354a-45c2-b1ce-d0ba6ba39ad4"]


$script:APP_CONTEXT = [hashtable]::Synchronized(@{        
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

$script:RS_CONTEXT = [hashtable]::Synchronized(@{
        ps = $null
        rs = $null
    })

$script:LOG_TO_SCREEN = $false

function Start-Application {
    param (
        [boolean]$gui
    )

    if (-not $gui) { $script:LOG_TO_SCREEN = $true }

    Test-Requirements -gui $gui | Out-Null
    $appContext = $script:APP_CONTEXT

    $params = @{
        appContext        = $appContext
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
        $form = Initialize-Form -baseParams $params 
        Set-TabConfigParams -params $params
        [System.Windows.Forms.Application]::Run($form)
    }
    else {
        Initialize-ConsoleSearch -params $params
    }

    Close-OutlookInstance $appContext
    Close-WordInstance $appContext
    Close-ExcelInstance $appContext
}

Start-Application -gui $gui
