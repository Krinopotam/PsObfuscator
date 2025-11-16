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
function Convert-GridDataTableToObject {
    param (
        [System.Windows.Forms.DataGridView]$grid,
        [psobject]$pb
    )

    $dt = $grid.DataSource.DataSource
    return Convert-GridRowsToObject -grid $grid -rows $dt.Rows -pb $pb
}
