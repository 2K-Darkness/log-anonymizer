<#
.SYNOPSIS
    Anonymisiert AudioCodes SBC Syslog-Dateien sowie PCAP/PCAPNG-Mitschnitte lokal unter Windows.

.DESCRIPTION
    Erkennt automatisch anhand der Datei-Signatur (Magic Bytes), ob es sich um eine
    Text-Syslog-Datei oder einen Binaer-Netzwerkmitschnitt (.pcap / .pcapng) handelt.

    Maskiert sensible Daten (IPv4/IPv6, FQDNs, Hostnames, Rufnummern, SIP-Userparts,
    E-Mail-Adressen, MAC-Adressen, Auth-/Zertifikatsdaten, Trunk-/Kundennamen-Header sowie
    optionale Schlagwoerter inkl. automatisch antizipierter Abkuerzungen, case-insensitive).
    Bei PCAP/PCAPNG bleiben Paketstrukturen, L2/L3/L4-Header, Checksummen und SIP
    Content-Length intakt, sodass die Datei wieder in Wireshark geoeffnet werden kann.

    Erzeugt:
      1. <Name>_anonymized.<ext>  - Anonymisierte Log- oder PCAP/PCAPNG-Datei
      2. <Name>_mapping.csv       - Semikolon-CSV (UTF-8 BOM) fuer Excel
      3. <Name>_report.md         - Markdown-Report mit Summary und Mapping-Tabelle

.PARAMETER Path
    Pfad zu einer oder mehreren Dateien (Syslog oder PCAP/PCAPNG).

.PARAMETER Keywords
    Optionale zusaetzliche Schlagwoerter (Array oder kommagetrennt).

.PARAMETER OutputDir
    Optionales Basis-Zielverzeichnis. Standard: Verzeichnis der jeweiligen Eingabedatei.

.PARAMETER OutputName
    Optionaler Name fuer den erstellten Datums-Unterordner (<yyyy-MM-dd>_<Name>).

.PARAMETER NoSubfolder
    Optional: Ausgabedateien direkt im Zielverzeichnis ablegen, ohne Datums-Unterordner zu erstellen.

.PARAMETER Mode
    Verarbeitungsmodus: Auto (Standard, erkennt Magic Bytes), Syslog oder Pcap.

.PARAMETER NonInteractive
    Keine Rueckfragen stellen (nuetzlich fuer Automatisierung/Tests).

.PARAMETER PreserveMicrosoftDomains
    Optional: Bekannte Microsoft Teams / SIP-Infrastruktur-Adressen (Domains & Teams-IPs) nicht maskieren.

.PARAMETER AnonymizeMicrosoftAddresses
    Optional: Bekannte Microsoft Teams / SIP-Infrastruktur-Adressen explizit mitmaskieren (ohne Rueckfrage).

.PARAMETER Version
    Gibt die aktuelle Script-Version aus und beendet das Script.
#>
[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [string[]]$Path,

    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$ExtraPaths,

    [string[]]$Keywords,

    [string]$OutputDir,

    [string]$OutputName,

    [switch]$NoSubfolder,

    [ValidateSet('Auto', 'Syslog', 'Pcap')]
    [string]$Mode = 'Auto',

    [switch]$NonInteractive,

    [switch]$PreserveMicrosoftDomains,

    [switch]$AnonymizeMicrosoftAddresses,

    [switch]$Version
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Script:ScriptVersion = '1.5.0'

if ($Version) {
    Write-Output "log-anonymizer v$($Script:ScriptVersion)"
    exit 0
}

# Schutzliste fuer technische SIP-/SBC-/Netzwerk-Begriffe, die NIEMALS als
# automatisch abgeleitete Abkuerzung oder Bare-Hostname maskiert werden duerfen.
$Script:ProtectedTerms = [System.Collections.Generic.HashSet[string]]::new(
    [System.StringComparer]::OrdinalIgnoreCase
)
@(
    'SIP', 'SIPS', 'SBC', 'TLS', 'TCP', 'UDP', 'RTP', 'SRTP', 'RTCP', 'SDP',
    'ACK', 'BYE', 'INVITE', 'CANCEL', 'REGISTER', 'OPTIONS', 'PRACK', 'REFER',
    'NOTIFY', 'INFO', 'UPDATE', 'PUBLISH', 'SUBSCRIBE', 'MESSAGE', 'TRYING',
    'RINGING', 'OK', 'ERR', 'ERROR', 'WARN', 'WARNING', 'DEBUG', 'TRACE', 'NOTICE',
    'NAT', 'DNS', 'NTP', 'HTTP', 'HTTPS', 'LDAP', 'LDAPS', 'VLAN', 'DSCP', 'QOS',
    'DTMF', 'PCMU', 'PCMA', 'G711', 'G722', 'G729', 'OPUS', 'ICE', 'STUN', 'TURN',
    'SRD', 'IPG', 'GW', 'PBX', 'PSTN', 'ISDN', 'FAX', 'VOIP', 'MAC', 'IP4', 'IP6',
    'IPV4', 'IPV6', 'CPU', 'RAM', 'UTC', 'GMT', 'CET', 'CEST', 'UTF', 'UTF8',
    'XML', 'JSON', 'INI', 'CFG', 'LOG', 'TXT', 'CSV', 'PEM', 'CRT', 'CER', 'KEY',
    'AUDIOCODES', 'MEDIANT', 'TEAMS', 'MICROSOFT', 'ANONYMOUS', 'UNAVAILABLE',
    'UNKNOWN', 'RESTRICTED', 'LOCALHOST', 'KEEPALIVE', 'PING', 'PONG', 'PROXY',
    'TRUNK', 'SERVER', 'CLIENT', 'NODE', 'HOST', 'VOICE', 'MAIL', 'WWW', 'CORE',
    'MAIN', 'TEST', 'PROD', 'DEV', 'DMZ', 'LAN', 'WAN', 'VPN', 'MPLS', 'BGP',
    'OSPF', 'SNMP', 'SYSLOG', 'RADIUS', 'DIAMETER', 'ENUM', 'SS7', 'PRI', 'BRI',
    'FXO', 'FXS', 'CODEC', 'AUDIO', 'VIDEO', 'MEDIA', 'CONTROL', 'SIGNALING',
    'CALL', 'USER', 'ADMIN', 'ROOT', 'SYSTEM', 'DEFAULT', 'NONE', 'NULL', 'TRUE',
    'FALSE', 'AUTO', 'BOTH', 'SEND', 'RECV', 'SENDRECV', 'SENDONLY', 'RECVONLY',
    'INACTIVE', 'ACTIVE', 'PASSIVE', 'SETUP', 'ACTPASS', 'HOLDCONN', 'PHONE',
    'TRANSPORT', 'BRANCH', 'RPORT', 'RECEIVED', 'MADDR', 'TTL', 'LR', 'COMP',
    'EXPIRES', 'CSEQ', 'MAX', 'FORWARDS', 'CONTENT', 'LENGTH', 'TYPE', 'ALLOW',
    'SUPPORTED', 'REQUIRE', 'ACCEPT', 'ENCODING', 'LANGUAGE', 'SESSION', 'EVENT',
    'REASON', 'STATUS', 'STATE', 'PEER', 'LOCAL', 'REMOTE', 'PORT', 'ADDR',
    'EMERG', 'ALERT', 'CRIT', 'INFORMATIONAL', 'DAEMON', 'KERN', 'AUTHPRIV',
    'LOCAL0', 'LOCAL1', 'LOCAL2', 'LOCAL3', 'LOCAL4', 'LOCAL5', 'LOCAL6', 'LOCAL7'
) | ForEach-Object { [void]$Script:ProtectedTerms.Add($_) }

# Dateiendungen / technische Suffixe, die NICHT als FQDN-TLD fehlinterpretiert werden sollen.
$Script:NonFqdnExtensions = [System.Collections.Generic.HashSet[string]]::new(
    [System.StringComparer]::OrdinalIgnoreCase
)
@(
    'c', 'h', 'cpp', 'hpp', 'cc', 'cs', 'java', 'py', 'ps1', 'psm1', 'psd1',
    'sh', 'bat', 'cmd', 'js', 'ts', 'go', 'rs', 'php', 'rb', 'pl',
    'ini', 'cfg', 'conf', 'cnf', 'log', 'txt', 'md', 'csv', 'tsv', 'xml',
    'json', 'yaml', 'yml', 'toml', 'html', 'htm', 'css', 'sql', 'wasm',
    'pem', 'crt', 'cer', 'key', 'pfx', 'p12', 'der', 'csr', 'crl',
    'bin', 'img', 'cmp', 'dat', 'db', 'sqlite', 'dll', 'exe', 'so', 'sys',
    'zip', 'gz', 'tar', 'tgz', 'bz2', 'xz', '7z', 'rar',
    'wav', 'mp3', 'ogg', 'pcap', 'pcapng', 'cap', 'sdp', 'rtp', 'rtcp',
    'png', 'jpg', 'jpeg', 'gif', 'svg', 'pdf', 'doc', 'docx', 'xls', 'xlsx',
    'v1', 'v2', 'v3', 'v4', 'a', 'u'
) | ForEach-Object { [void]$Script:NonFqdnExtensions.Add($_) }

# Rechtsformen und Fuellwoerter fuer Abkuerzungs-Generierung
$Script:StopWords = [System.Collections.Generic.HashSet[string]]::new(
    [System.StringComparer]::OrdinalIgnoreCase
)
@(
    'gmbh', 'ag', 'kg', 'ohg', 'ug', 'mbh', 'co', 'ltd', 'inc', 'corp', 'llc',
    'se', 'ev', 'und', 'and', 'or', 'oder', 'der', 'die', 'das', 'the', 'for',
    'fuer', 'fur', 'von', 'van', 'zu', 'zur', 'zum', 'am', 'im', 'in', 'mit'
) | ForEach-Object { [void]$Script:StopWords.Add($_) }

$Script:IgnoredIps = [System.Collections.Generic.HashSet[string]]::new(
    [System.StringComparer]::OrdinalIgnoreCase
)
@('0.0.0.0', '127.0.0.1', '255.255.255.255', '::', '::1') | ForEach-Object {
    [void]$Script:IgnoredIps.Add($_)
}

function New-AnonymizerContext {
    <# Erstellt den Zustand fuer ein konsistentes Mapping ueber eine Syslog- oder PCAP-Datei. #>
    param(
        [string[]]$UserKeywords,
        [bool]$KeepMicrosoftDomains,
        [bool]$PcapMode = $false
    )

    $ctx = [PSCustomObject]@{
        MapOriginalToToken     = [System.Collections.Generic.Dictionary[string, string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        MapNormalizedKeyToItem = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::Ordinal)
        CategoryCounters       = [System.Collections.Generic.Dictionary[string, int]]::new([System.StringComparer]::Ordinal)
        CategoryTotals         = [System.Collections.Generic.Dictionary[string, int]]::new([System.StringComparer]::Ordinal)
        MappingRecords         = [System.Collections.Generic.List[object]]::new()
        DiscoveredHosts        = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        KeywordRules           = @()
        AnticipatedSummary     = [System.Collections.Generic.List[object]]::new()
        KeepMicrosoftDomains   = $KeepMicrosoftDomains
        PcapMode               = $PcapMode
        DetectedFormat         = $(if ($PcapMode) { 'PCAP' } else { 'Syslog' })
        TotalReplacements      = 0
        LinesProcessed         = 0
        LinesModified          = 0
        PacketsProcessed       = 0
        PacketsModified        = 0
        PacketsTextAnonymized  = 0
        NrbBlocksRemoved       = 0
        TcpFlowDeltas          = [System.Collections.Generic.Dictionary[string, int]]::new([System.StringComparer]::Ordinal)
        HostRegex              = $null
    }

    if ($UserKeywords -and $UserKeywords.Count -gt 0) {
        $generated = Get-AnticipatedKeywords -RawKeywords $UserKeywords
        $ctx.KeywordRules = $generated.Rules
        $ctx.AnticipatedSummary = $generated.Summary
    }

    return $ctx
}

function ConvertTo-UmlautVariants {
    <# Erzeugt deutsche Umlaut-/ASCII-Varianten (z.B. Muenchen <-> München). #>
    param([string]$Text)

    $variants = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    [void]$variants.Add($Text)

    $ascii = $Text `
        -replace [char]0x00E4, 'ae' -replace [char]0x00C4, 'Ae' `
        -replace [char]0x00F6, 'oe' -replace [char]0x00D6, 'Oe' `
        -replace [char]0x00FC, 'ue' -replace [char]0x00DC, 'Ue' `
        -replace [char]0x00DF, 'ss'
    [void]$variants.Add($ascii)

    $shortAscii = $Text `
        -replace [char]0x00E4, 'a' -replace [char]0x00C4, 'A' `
        -replace [char]0x00F6, 'o' -replace [char]0x00D6, 'O' `
        -replace [char]0x00FC, 'u' -replace [char]0x00DC, 'U' `
        -replace [char]0x00DF, 'ss'
    [void]$variants.Add($shortAscii)

    $withUmlauts = $Text `
        -replace 'ae', ([string][char]0x00E4) `
        -replace 'oe', ([string][char]0x00F6) `
        -replace 'ue', ([string][char]0x00FC)
    [void]$variants.Add($withUmlauts)

    return @($variants)
}

function Get-AnticipatedKeywords {
    <#
        Leitet aus benutzerdefinierten Schlagwoertern case-insensitive Suchvarianten
        und wahrscheinliche Abkuerzungen ab, geschuetzt durch ProtectedTerms.
    #>
    param([string[]]$RawKeywords)

    $ruleMap = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $summary = [System.Collections.Generic.List[object]]::new()

    $addRule = {
        param([string]$Candidate, [string]$Source, [string]$Kind, [bool]$IsExplicit)
        $trimmed = $Candidate.Trim()
        if ([string]::IsNullOrWhiteSpace($trimmed)) { return }
        if ($trimmed.Length -lt 2) { return }
        if (-not $IsExplicit -and $Script:ProtectedTerms.Contains($trimmed)) { return }
        if (-not $IsExplicit -and $Script:StopWords.Contains($trimmed)) { return }
        if ($trimmed -match '^ANON_[A-Z0-9]+_\d+$') { return }

        if (-not $ruleMap.ContainsKey($trimmed)) {
            $ruleMap[$trimmed] = [PSCustomObject]@{
                Term       = $trimmed
                Source     = $Source
                Kind       = $Kind
                IsExplicit = $IsExplicit
                Regex      = [regex]::new("(?i)(?<![A-Za-z0-9])$([regex]::Escape($trimmed))(?![A-Za-z0-9])")
            }
        }
    }

    foreach ($raw in $RawKeywords) {
        $kw = $raw.Trim()
        if ([string]::IsNullOrWhiteSpace($kw)) { continue }

        $derivedForThis = [System.Collections.Generic.List[string]]::new()

        # 1. Exaktes Schlagwort + Umlautvarianten
        foreach ($v in (ConvertTo-UmlautVariants -Text $kw)) {
            $isOrig = ($v -ceq $kw)
            & $addRule $v $kw $(if ($isOrig) { 'Exakt' } else { 'Umlaut-Variante' }) $isOrig
            if (-not $isOrig) { $derivedForThis.Add($v) }
        }

        # Woerter zerlegen (Leerzeichen, Bindestrich, Unterstrich, Punkt)
        $tokens = @($kw -split '[\s\-_\.]+' | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
        $sigTokens = @($tokens | Where-Object { -not $Script:StopWords.Contains($_) })
        if ($sigTokens.Count -eq 0) { $sigTokens = $tokens }

        # 2. Separator-Varianten bei Mehrwort-Schlagwoertern
        if ($tokens.Count -gt 1) {
            foreach ($sep in @('', '-', '_', '.')) {
                $joined = ($tokens -join $sep)
                foreach ($jv in (ConvertTo-UmlautVariants -Text $joined)) {
                    & $addRule $jv $kw 'Trennzeichen-Variante' $false
                    $derivedForThis.Add($jv)
                }
            }
            if ($sigTokens.Count -gt 1 -and $sigTokens.Count -ne $tokens.Count) {
                $joinedSig = ($sigTokens -join '')
                & $addRule $joinedSig $kw 'Kurzform ohne Rechtsform' $false
                $derivedForThis.Add($joinedSig)
            }
        }

        # 3. Signifikante Einzelwoerter (>= 4 Zeichen)
        foreach ($tok in $sigTokens) {
            if ($tok.Length -ge 4) {
                foreach ($tv in (ConvertTo-UmlautVariants -Text $tok)) {
                    & $addRule $tv $kw 'Einzelwort' $false
                    $derivedForThis.Add($tv)
                }
            }
            # Interne Grossbuchstaben-Akronyme (z.B. MusterTech -> MT nur >= 3 oder TeleKom -> TK)
            $caps = ([regex]::Matches($tok, '[A-Z]') | ForEach-Object { $_.Value }) -join ''
            if ($caps.Length -ge 3 -and $caps.Length -lt $tok.Length) {
                & $addRule $caps $kw 'Binnen-Akronym' $false
                $derivedForThis.Add($caps)
            }
        }

        # 4. Mehrwort-Initialen (>= 3 Zeichen, um Kollision mit 2-Buchstaben-Woertern zu vermeiden)
        if ($sigTokens.Count -ge 3) {
            $initials = ($sigTokens | ForEach-Object { $_.Substring(0, 1) }) -join ''
            & $addRule $initials $kw 'Initialen-Akronym' $false
            $derivedForThis.Add($initials)
        }
        elseif ($sigTokens.Count -eq 2) {
            # Z.B. "Beispiel FirmaTech" -> CamelCase-Initialen ("BFT") und 2+2 Silben ("BeFi")
            $camelChars = ($sigTokens | ForEach-Object {
                $m = [regex]::Matches($_, '[A-Z]')
                if ($m.Count -gt 1) { ($m | ForEach-Object { $_.Value }) -join '' }
                else { $_.Substring(0, 1) }
            }) -join ''
            if ($camelChars.Length -ge 3) {
                & $addRule $camelChars $kw 'Kombiniertes Akronym' $false
                $derivedForThis.Add($camelChars)
            }

            if ($sigTokens[0].Length -ge 2 -and $sigTokens[1].Length -ge 2) {
                $syll = $sigTokens[0].Substring(0, 2) + $sigTokens[1].Substring(0, 2)
                if ($syll.Length -ge 4) {
                    & $addRule $syll $kw 'Silben-Abkuerzung' $false
                    $derivedForThis.Add($syll)
                }
            }
        }

        $uniqueDerived = @($derivedForThis | Where-Object {
            $_ -ine $kw -and -not $Script:ProtectedTerms.Contains($_) -and -not $Script:StopWords.Contains($_)
        } | Select-Object -Unique)

        $summary.Add([PSCustomObject]@{
            Keyword     = $kw
            Anticipated = $uniqueDerived
        })
    }

    # Laengste zuerst, damit z.B. "Beispiel Firma" vor "Beispiel" ersetzt wird
    $orderedRules = @($ruleMap.Values | Sort-Object { $_.Term.Length } -Descending)
    return [PSCustomObject]@{
        Rules   = $orderedRules
        Summary = $summary
    }
}

function New-PlaceholderValue {
    <# Erzeugt fuer Text-Syslogs ANON_* Tags und fuer PCAPs Wireshark-kompatible Ersatzwerte. #>
    param(
        [bool]$PcapMode,
        [string]$Prefix,
        [int]$Index
    )

    if (-not $PcapMode) {
        return ("ANON_{0}_{1:D3}" -f $Prefix, $Index)
    }

    switch ($Prefix) {
        'IP' {
            if ($Index -le 254) { return "198.51.100.$Index" }
            if ($Index -le 508) { return "203.0.113.$($Index - 254)" }
            if ($Index -le 762) { return "192.0.2.$($Index - 508)" }
            $rem = $Index - 763
            $oct3 = [int][Math]::Floor($rem / 254) + 1
            $oct4 = ($rem % 254) + 1
            return "100.64.$oct3.$oct4"
        }
        'IP6' {
            if ($Index -le 65535) {
                return ("2001:db8:a909::{0:x}" -f $Index)
            }
            $hi = ($Index -shr 16) -band 0xFFFF
            $lo = $Index -band 0xFFFF
            return ("2001:db8:a909::{0:x}:{1:x}" -f $hi, $lo)
        }
        'MAC' {
            $hi = ($Index -shr 8) -band 0xFF
            $lo = $Index -band 0xFF
            return ("02:00:00:00:{0:x2}:{1:x2}" -f $hi, $lo)
        }
        'FQDN' { return ("fqdn-{0:D3}.anon.invalid" -f $Index) }
        'HOST' { return ("host-{0:D3}" -f $Index) }
        default { return ("ANON_{0}_{1:D3}" -f $Prefix, $Index) }
    }
}

function ConvertTo-NormalizedTokenOriginal {
    param(
        [string]$Value,
        [string]$Prefix
    )

    if ($Prefix -eq 'MAC') {
        $hex = ($Value -replace '[:\-.]', '').ToLowerInvariant()
        if ($hex.Length -eq 12) {
            return "{0}:{1}:{2}:{3}:{4}:{5}" -f `
                $hex.Substring(0, 2), $hex.Substring(2, 2), $hex.Substring(4, 2), `
                $hex.Substring(6, 2), $hex.Substring(8, 2), $hex.Substring(10, 2)
        }
    }
    elseif ($Prefix -eq 'IP6') {
        $parsed = $null
        if ([System.Net.IPAddress]::TryParse($Value, [ref]$parsed)) {
            return $parsed.ToString().ToLowerInvariant()
        }
    }
    return $Value
}

function Register-AnonToken {
    <#
        Weist einem Originalwert einen deterministischen Platzhalter zu
        und protokolliert jeden Treffer fuer Summary & Mapping-Tabelle.
    #>
    param(
        [Parameter(Mandatory)]$Context,
        [Parameter(Mandatory)][string]$OriginalValue,
        [Parameter(Mandatory)][string]$Category,
        [Parameter(Mandatory)][string]$Prefix,
        [string]$Details = '',
        [switch]$CaseSensitiveKey,
        [switch]$CountHit
    )

    $canonicalVal = ConvertTo-NormalizedTokenOriginal -Value $OriginalValue -Prefix $Prefix
    $normVal = if ($CaseSensitiveKey) { $canonicalVal } else { $canonicalVal.ToLowerInvariant() }
    $lookupKey = "$Prefix|$normVal"

    if (-not $Context.MapNormalizedKeyToItem.ContainsKey($lookupKey)) {
        if (-not $Context.CategoryCounters.ContainsKey($Prefix)) {
            $Context.CategoryCounters[$Prefix] = 0
        }
        $Context.CategoryCounters[$Prefix]++
        $num = $Context.CategoryCounters[$Prefix]
        $token = New-PlaceholderValue -PcapMode $Context.PcapMode -Prefix $Prefix -Index $num

        $item = [PSCustomObject]@{
            Placeholder = $token
            Category    = $Category
            Prefix      = $Prefix
            Original    = $canonicalVal
            Hits        = 0
            Details     = $Details
        }
        $Context.MapNormalizedKeyToItem[$lookupKey] = $item
        $Context.MapOriginalToToken[$canonicalVal] = $token
        $Context.MappingRecords.Add($item)
    }
    else {
        $item = $Context.MapNormalizedKeyToItem[$lookupKey]
        if ([string]::IsNullOrWhiteSpace($item.Details) -and -not [string]::IsNullOrWhiteSpace($Details)) {
            $item.Details = $Details
        }
    }

    if ($CountHit) {
        $item.Hits++
        if (-not $Context.CategoryTotals.ContainsKey($Category)) {
            $Context.CategoryTotals[$Category] = 0
        }
        $Context.CategoryTotals[$Category]++
        $Context.TotalReplacements++
    }

    return $item.Placeholder
}

function Test-IsExistingPlaceholderRange {
    <# Prueft, ob ein Match-Bereich in der Zeile einen bestehenden Platzhalter ueberlappt. #>
    param(
        [string]$Line,
        [int]$Index,
        [int]$Length
    )

    $end = $Index + $Length
    foreach ($pm in [regex]::Matches($Line, 'ANON_[A-Z0-9]+_\d+|fqdn-\d+\.anon\.invalid|\bhost-\d+\b')) {
        $pStart = $pm.Index
        $pEnd = $pm.Index + $pm.Length
        if ($Index -lt $pEnd -and $end -gt $pStart) {
            return $true
        }
    }
    return $false
}

function Invoke-SafeRegexReplace {
    <# Fuehrt Regex-Ersetzung durch und ueberspringt bereits maskierte ANON_* Bereiche. #>
    param(
        [string]$Line,
        [regex]$Pattern,
        [scriptblock]$Evaluator
    )

    if ([string]::IsNullOrEmpty($Line)) { return $Line }

    $matches = $Pattern.Matches($Line)
    if ($matches.Count -eq 0) { return $Line }

    $sb = [System.Text.StringBuilder]::new($Line.Length + 32)
    $cursor = 0

    foreach ($m in $matches) {
        if ($m.Index -lt $cursor) { continue }
        $sb.Append($Line, $cursor, $m.Index - $cursor) | Out-Null

        if ($m.Value -match '^ANON_[A-Z0-9]+_\d+$' -or (Test-IsExistingPlaceholderRange -Line $Line -Index $m.Index -Length $m.Length)) {
            $sb.Append($m.Value) | Out-Null
        }
        else {
            $replacement = & $Evaluator $m $Line
            $sb.Append($replacement) | Out-Null
        }
        $cursor = $m.Index + $m.Length
    }

    if ($cursor -lt $Line.Length) {
        $sb.Append($Line, $cursor, $Line.Length - $cursor) | Out-Null
    }

    return $sb.ToString()
}

function Test-MicrosoftTeamsDomain {
    <# Prueft auf globale Microsoft Teams / Direct-Routing-Domains (ohne kundenspezifische *.onmicrosoft.com). #>
    param([string]$Domain)
    if ([string]::IsNullOrWhiteSpace($Domain)) { return $false }
    if ($Domain -imatch '(?:^|\.)onmicrosoft\.com$') { return $false }
    return ($Domain -imatch '(?i)(?:^|\.)(?:pstnhub\.microsoft\.com|teams\.microsoft\.com|teams\.cloud\.microsoft|lync\.com|skype\.com|office\.com|office365\.com|microsoftonline\.com)$')
}

function Test-MicrosoftTeamsIpv4Bytes {
    param([byte]$A, [byte]$B)
    # Offizielle Microsoft Teams Direct Routing & Media Subnetze: 52.112.0.0/14 und 52.120.0.0/14
    return (($A -eq 52) -and (($B -ge 112 -and $B -le 115) -or ($B -ge 120 -and $B -le 123)))
}

function Test-MicrosoftTeamsIpv4 {
    param([string]$Ip)
    $parts = $Ip.Split('.')
    if ($parts.Length -ne 4) { return $false }
    return (Test-MicrosoftTeamsIpv4Bytes ([byte][int]$parts[0]) ([byte][int]$parts[1]))
}

function Test-MicrosoftTeamsIpv6Bytes {
    param([byte[]]$Bytes, [int]$Offset = 0)
    # Offizielle Teams Direct Routing IPv6-Netze: 2603:1027::/48, 2603:1037::/48, 2603:1047::/48, 2603:1057::/48, 2620:1ec:6::/48
    if ($Bytes[$Offset] -eq 0x26 -and $Bytes[$Offset + 1] -eq 0x03 -and
        $Bytes[$Offset + 2] -in 0x10 -and $Bytes[$Offset + 3] -in 0x27, 0x37, 0x47, 0x57 -and
        $Bytes[$Offset + 4] -eq 0x00 -and $Bytes[$Offset + 5] -eq 0x00) {
        return $true
    }
    if ($Bytes[$Offset] -eq 0x26 -and $Bytes[$Offset + 1] -eq 0x20 -and
        $Bytes[$Offset + 2] -eq 0x01 -and $Bytes[$Offset + 3] -eq 0xEC -and
        $Bytes[$Offset + 4] -eq 0x00 -and $Bytes[$Offset + 5] -eq 0x06) {
        return $true
    }
    return $false
}

function Test-ValidFqdn {
    param(
        [string]$Candidate,
        [bool]$KeepMicrosoftDomains
    )

    if ([string]::IsNullOrWhiteSpace($Candidate)) { return $false }
    if ($Candidate -match '^(?:ANON_[A-Z0-9]+_\d+|fqdn-\d+\.anon\.invalid)$') { return $false }
    if ($Candidate -notmatch '\.') { return $false }
    if ($Candidate.Length -lt 4) { return $false }

    $parts = $Candidate.Split('.')
    $tld = $parts[-1]
    if ($tld -match '^\d+$') { return $false }
    if ($Script:NonFqdnExtensions.Contains($tld)) { return $false }

    # Typische Produkt-/Protokoll-Strings ausschliessen
    if ($Candidate -imatch '^(SIP\.2\.0|TLS\.v\d|HTTP\.1\.\d|MIME\.|application\.|audio\.|video\.)') {
        return $false
    }

    if ($KeepMicrosoftDomains -and (Test-MicrosoftTeamsDomain -Domain $Candidate)) {
        return $false
    }

    return $true
}

function Test-SafeBareHostname {
    param([string]$Candidate)

    if ([string]::IsNullOrWhiteSpace($Candidate)) { return $false }
    if ($Candidate.Length -lt 3) { return $false }
    if ($Candidate -match '^\d+$') { return $false }
    if ($Candidate -match '^(?:ANON_[A-Z0-9]+_\d+|host-\d+)$') { return $false }
    if ($Script:ProtectedTerms.Contains($Candidate)) { return $false }
    return $true
}

# Vorkompilierte Regex-Muster fuer AudioCodes SBC Syslogs
$Script:RxMac = [regex]::new('(?<![0-9A-Fa-f:-])(?:(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}|(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4})(?![0-9A-Fa-f:-])')
$Script:RxIpv6 = [regex]::new('(?<![0-9A-Fa-f:])(?:(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}|(?:[0-9A-Fa-f]{1,4}:){1,7}:|(?:[0-9A-Fa-f]{1,4}:){1,6}:[0-9A-Fa-f]{1,4}|(?:[0-9A-Fa-f]{1,4}:){1,5}(?::[0-9A-Fa-f]{1,4}){1,2}|(?:[0-9A-Fa-f]{1,4}:){1,4}(?::[0-9A-Fa-f]{1,4}){1,3}|(?:[0-9A-Fa-f]{1,4}:){1,3}(?::[0-9A-Fa-f]{1,4}){1,4}|(?:[0-9A-Fa-f]{1,4}:){1,2}(?::[0-9A-Fa-f]{1,4}){1,5}|[0-9A-Fa-f]{1,4}:(?::[0-9A-Fa-f]{1,4}){1,6}|:(?::[0-9A-Fa-f]{1,4}){1,7}|::(?:ffff(?::0{1,4})?:)?(?:(?:25[0-5]|2[0-4]\d|1?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|1?\d\d?))(?![0-9A-Fa-f:])')
$Script:RxIpv4 = [regex]::new('(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?![\d.])')
$Script:RxFqdn = [regex]::new('(?<![A-Za-z0-9.-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}(?![A-Za-z0-9._-])')
$Script:RxSyslogHeaderHost = [regex]::new('^(?:<\d+>)?(?:(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+([A-Za-z][A-Za-z0-9_-]{2,62})(?=[\s\[\(:])')
$Script:RxHostKv = [regex]::new('(?i)\b(HostName|LocalHostName|PeerHost|SyslogServerName)\s*[:=]\s*"?([A-Za-z0-9_-]{3,63})"?')
$Script:RxSipDisplayName = [regex]::new('(?i)((?:From|To|P-Asserted-Identity|P-Preferred-Identity|Remote-Party-ID|Diversion|Contact|Referred-By|Refer-To)\s*:\s*)(?:"([^"\r\n]+)"|([^"<\r\n][^<\r\n]*?))\s*(?=<(?:sips?|tel):)')
$Script:RxSipUriUser = [regex]::new('(?i)\b(sips?):([^@\s>;:"''\r\n]+)(?=@)|\b(tel):([^@\s>;:"''\r\n&]+)(?=;|>|\s|&|$)')
$Script:RxEmail = [regex]::new('(?<![A-Za-z0-9._%+-])([A-Za-z0-9._%+-]+)@((?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24})(?![A-Za-z0-9._-])')
$Script:RxAuthKv = [regex]::new('(?i)\b(username|realm|nonce|response|opaque|password|passwd|secret|presharedkey|psk|token|apikey|api_key)\s*[:=]\s*"([^"\r\n]+)"|\b(password|passwd|secret|presharedkey|psk|token|apikey|api_key)\s*[:=]\s*([^\s,;\]\r\n]+)')
$Script:RxCertRdn = [regex]::new('\b(CN|O|OU|emailAddress)\s*=\s*([^,/\r\n\]"]+)')
$Script:RxCertId = [regex]::new('(?i)\b(Thumbprint|SerialNumber)\s*[:=]\s*([^\s,;\]\r\n]+)')
$Script:RxCertKv = [regex]::new('(?i)\b(CertSubject|CertIssuer|Subject|Issuer)\s*[:=]\s*([^\r\n\]]+?)(?=\s*(?:\]|Thumbprint|SerialNumber|$|\r|\n))')
$Script:RxTrunkCustomerKv = [regex]::new('(?i)\b(IPGroupName|TrunkName|ProxySetName|SRDName|AccountName|TenantName|CustomerName|ClassificationName|SipInterfaceName)\s*[:=]\s*"?([^"\s,;\]\r\n]+)"?')
$Script:RxPhoneKv = [regex]::new('(?i)\b(CallingNumber|CalledNumber|SrcNum|DstNum|SrcUser|DstUser|Caller|Callee|RedirectNumber|OriginalCalledNumber)\s*[:=]\s*"?([+]?[0-9][0-9\-\s]{2,18}[0-9]|[0-9]{3,16})"?')
$Script:RxPhoneStandalone = [regex]::new('(?<![\w+./-])(?:\+[1-9](?:[\s\-]?\d){6,14}|00[1-9]\d{6,14}|0[1-9]\d{1,4}[/-]?\d{4,10})(?![\w./-])')
$Script:RxDisplayNameKv = [regex]::new('(?i)\b(DisplayName|SrcDisplayName|DstDisplayName|CallingName|CalledName|CallerName|CalleeName)\s*[:=]\s*(?:"([^"\r\n]+)"|([^\s,;\]\r\n]+))')
$Script:RxWebRtcCred = [regex]::new('(?i)\b(ice-ufrag|ice-pwd|cname)\s*:\s*([^\s,;\]\r\n<]+)')
$Script:RxSdpFingerprint = [regex]::new('(?i)(a=fingerprint:sha-\d+\s+)([0-9A-Fa-f:]+)')
$Script:RxSdpSessionName = [regex]::new('^(?i)(s=)(?!-|SIP Call$)([^\r\n]+)$')
$Script:RxCloudIds = [regex]::new('(?i)\b(userId|voipCallId|sipPhoneId|personRouteId|routeId|deviceId|device\s+id|sourceRouteId|Report\s+ID)\s*([:=])\s*([A-Za-z0-9-]{3,})|\b(Calls\s+written\s+)(\d{3,})')
$Script:RxCallExtKv = [regex]::new('(?i)\b(Dialed\s+[Nn]umber\s*:\s*|targetNumber\s*=\s*(?:"|&quot;)?|from\s+|to\s+)(\d{2,16})(?=(?:"|&quot;)?(?:\s+(?:for|via|on)\b|<br|\s|$))|((?:remote|local|participant\d+)\s*=\s*(?:Internal|External)?\s*(?:<|&lt;))(\d{2,16})(?=(?:>|&gt;))')
$Script:RxHtmlAuthor = [regex]::new('(?i)(?<=\bby\s+)([A-Z\p{Lu}][A-Za-z\p{L}-]+(?:\s+[A-Z\p{Lu}][A-Za-z\p{L}-]+){1,3})(?=\s+(?:ANON_EMAIL_\d+|[A-Za-z0-9._%+-]+@|<br|$))')
$Script:RxHtmlUserLink = [regex]::new('(?i)(?<=userPage\.html\?[^"]*">)([^<]+)(?=</a>)')
$Script:RxHtmlDeviceLink = [regex]::new('(?i)(?<=(?:devicePage|routePage)\.html\?[^"]*">)([^<]+)(?=</a>)')
$Script:RxHtmlIdLink = [regex]::new('(?i)(?<=(?:deviceId|userId|voipCallId|sipPhoneId|personRouteId|routeId)=[^>]+>)(\d+)(?=</a>)')
$Script:RxHtmlSourceLine = [regex]::new('(?i)^(\s*Source\s*:\s*)(.+?)(\s+)(\d{2,16})(?=\s*(?:<br|$))')
$Script:RxHtmlDisplayQuoted = [regex]::new('(&quot;)([^&<>\r\n]+)(&quot;)(?=\s*(?:&lt;|<)(?:[0-9a-f-]{8,}|sips?:|tel:|\d{2,16}|ANON_PHONE_\d+)(?:&gt;|>))|(?<=(?:&gt;|>)\s*)(&quot;)([^&<>\r\n]+)(&quot;)')
$Script:RxHtmlDeviceParen = [regex]::new('(?i)(?<=Device\s+Id\s*=\s*(?:<a\b[^>]*>[^<]*</a>|[^\s(<]+)\s+\()([^()\r\n<>]+?)(?=\)\s+login\b)|(?<=Incoming\s+(?:WebRTC\s+)?Invite\s+from\s+)([^()\r\n<>]+?)(?=\s+\((?:sips?|tel):)')

function Find-HostCandidatesInLine {
    <# Pass 1: Sammelt Hostnames aus Syslog-Headern, HostName=-Feldern und FQDNs. #>
    param(
        [string]$Line,
        $Context
    )

    $mHeader = $Script:RxSyslogHeaderHost.Match($Line)
    if ($mHeader.Success) {
        $h = $mHeader.Groups[1].Value
        if (Test-SafeBareHostname -Candidate $h) {
            [void]$Context.DiscoveredHosts.Add($h)
        }
    }

    foreach ($mKv in $Script:RxHostKv.Matches($Line)) {
        $h = $mKv.Groups[2].Value
        if (Test-SafeBareHostname -Candidate $h) {
            [void]$Context.DiscoveredHosts.Add($h)
        }
    }

    foreach ($mFqdn in $Script:RxFqdn.Matches($Line)) {
        $fqdn = $mFqdn.Value
        # E-Mail-Local-Parts (z.B. vorname.nachname@...) nicht als Hostnamen behandeln
        $afterIdx = $mFqdn.Index + $mFqdn.Length
        if ($afterIdx -lt $Line.Length -and $Line[$afterIdx] -eq '@') {
            continue
        }
        if (-not (Test-ValidFqdn -Candidate $fqdn -KeepMicrosoftDomains $Context.KeepMicrosoftDomains)) {
            continue
        }
        $firstLabel = $fqdn.Split('.')[0]
        # Nur eindeutige Host-Labels (mit Ziffer/Bindestrich oder >= 5 Zeichen ohne Schutzbegriff)
        if ((Test-SafeBareHostname -Candidate $firstLabel) -and ($firstLabel -match '[\d-]' -or $firstLabel.Length -ge 6)) {
            [void]$Context.DiscoveredHosts.Add($firstLabel)
        }
    }
}

function Invoke-LineAnonymization {
    <# Pass 2: Wendet alle Anonymisierungsregeln in sicherer Reihenfolge auf eine Zeile an. #>
    param(
        [string]$Line,
        $Context
    )

    if ([string]::IsNullOrEmpty($Line)) { return $Line }
    $origLine = $Line

    # 1. MAC-Adressen
    $Line = Invoke-SafeRegexReplace -Line $Line -Pattern $Script:RxMac -Evaluator {
        param($m, $l)
        return Register-AnonToken -Context $Context -OriginalValue $m.Value -Category 'MAC-Adresse' -Prefix 'MAC' -CountHit
    }

    # 2. IPv6-Adressen
    $Line = Invoke-SafeRegexReplace -Line $Line -Pattern $Script:RxIpv6 -Evaluator {
        param($m, $l)
        $val = $m.Value
        if ($Script:IgnoredIps.Contains($val)) { return $val }
        # Keine kurzen Uhrzeiten HH:MM:SS verwechseln (RxIpv6 erfordert mind. 2 Doppelpunkte mit :: oder 7 Gruppen)
        if ($val -match '^\d{1,2}:\d{2}:\d{2}$') { return $val }
        if ($Context.KeepMicrosoftDomains) {
            $parsedV6 = $null
            if ([System.Net.IPAddress]::TryParse($val, [ref]$parsedV6) -and
                $parsedV6.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6 -and
                (Test-MicrosoftTeamsIpv6Bytes ($parsedV6.GetAddressBytes()) 0)) {
                return $val
            }
        }
        return Register-AnonToken -Context $Context -OriginalValue $val -Category 'IPv6-Adresse' -Prefix 'IP6' -CountHit
    }

    # 3. IPv4-Adressen (Firmware-Versionsnummern wie "Version 7.40.250.12" ausschliessen)
    $Line = Invoke-SafeRegexReplace -Line $Line -Pattern $Script:RxIpv4 -Evaluator {
        param($m, $l)
        $val = $m.Value
        if ($Script:IgnoredIps.Contains($val)) { return $val }
        if ($Context.KeepMicrosoftDomains -and (Test-MicrosoftTeamsIpv4 $val)) { return $val }
        $prefixWindow = $l.Substring([Math]::Max(0, $m.Index - 20), [Math]::Min(20, $m.Index))
        if ($prefixWindow -match '(?i)(?:ver(?:sion)?|fw|sw|firmware|build|release)[:=\s]+$') {
            return $val
        }
        return Register-AnonToken -Context $Context -OriginalValue $val -Category 'IPv4-Adresse' -Prefix 'IP' -CountHit
    }

    # 4. SIP Display-Namen ("Max Mustermann" <sip:...> oder unquoted)
    $Line = Invoke-SafeRegexReplace -Line $Line -Pattern $Script:RxSipDisplayName -Evaluator {
        param($m, $l)
        $prefix = $m.Groups[1].Value
        $quoted = $m.Groups[2].Success
        $rawName = if ($quoted) { $m.Groups[2].Value } else { $m.Groups[3].Value }
        $name = $rawName.Trim()
        if ([string]::IsNullOrWhiteSpace($name) -or $Script:ProtectedTerms.Contains($name)) { return $m.Value }
        $tok = Register-AnonToken -Context $Context -OriginalValue $name -Category 'Anzeigename' -Prefix 'NAME' -CountHit
        if ($quoted) { return '{0}"{1}" ' -f $prefix, $tok }
        return '{0}{1} ' -f $prefix, $tok
    }

    $isCallIdLine = ($Line -match '(?i)(?:^|\s)Call-ID\s*:')

    # 5. SIP/TEL URI Userparts (nicht auf Call-ID-Zeilen)
    if (-not $isCallIdLine) {
        $Line = Invoke-SafeRegexReplace -Line $Line -Pattern $Script:RxSipUriUser -Evaluator {
            param($m, $l)
            $scheme = if ($m.Groups[1].Success) { $m.Groups[1].Value } else { $m.Groups[3].Value }
            $user = if ($m.Groups[2].Success) { $m.Groups[2].Value } else { $m.Groups[4].Value }
            if ($Script:ProtectedTerms.Contains($user)) { return $m.Value }
            if ($user -match '^(?:ANON_[A-Z0-9]+_\d+|fqdn-\d+\.anon\.invalid)$') { return $m.Value }

            if ($scheme -imatch '^tel$' -or $user -match '^[+]?\d[\d\-\s]{2,}$') {
                $tok = Register-AnonToken -Context $Context -OriginalValue $user -Category 'Rufnummer' -Prefix 'PHONE' -Details 'SIP/TEL-URI' -CountHit
            }
            else {
                $tok = Register-AnonToken -Context $Context -OriginalValue $user -Category 'SIP-User' -Prefix 'USER' -Details 'SIP-URI' -CountHit
            }
            return '{0}:{1}' -f $scheme, $tok
        }

        # 5b. E-Mail-Adressen VOR FQDNs maskieren, damit max.mustermann@firma.de komplett maskiert wird
        $Line = Invoke-SafeRegexReplace -Line $Line -Pattern $Script:RxEmail -Evaluator {
            param($m, $l)
            $before = if ($m.Index -ge 5) { $l.Substring($m.Index - 5, 5) } else { $l.Substring(0, $m.Index) }
            if ($before -imatch '(?:sips?|tel):$') { return $m.Value }
            $domain = $m.Groups[2].Value
            if (-not (Test-ValidFqdn -Candidate $domain -KeepMicrosoftDomains $false)) { return $m.Value }
            return Register-AnonToken -Context $Context -OriginalValue $m.Value -Category 'E-Mail' -Prefix 'EMAIL' -CountHit
        }
    }

    # 6. FQDNs
    $Line = Invoke-SafeRegexReplace -Line $Line -Pattern $Script:RxFqdn -Evaluator {
        param($m, $l)
        $fqdn = $m.Value
        if (-not (Test-ValidFqdn -Candidate $fqdn -KeepMicrosoftDomains $Context.KeepMicrosoftDomains)) {
            return $fqdn
        }
        return Register-AnonToken -Context $Context -OriginalValue $fqdn -Category 'FQDN' -Prefix 'FQDN' -CountHit
    }

    # 7. Auth-/Secret-/Passwort-Werte
    $Line = Invoke-SafeRegexReplace -Line $Line -Pattern $Script:RxAuthKv -Evaluator {
        param($m, $l)
        if ($m.Groups[1].Success) {
            $k = $m.Groups[1].Value
            $v = $m.Groups[2].Value
            if ($v -match '^ANON_[A-Z0-9]+_\d+$') { return $m.Value }
            if ($Context.KeepMicrosoftDomains -and $k -ieq 'realm' -and (Test-MicrosoftTeamsDomain $v)) { return $m.Value }
            $tok = Register-AnonToken -Context $Context -OriginalValue $v -Category 'Auth/Secret' -Prefix 'AUTH' -Details $k -CaseSensitiveKey -CountHit
            return '{0}="{1}"' -f $k, $tok
        }
        else {
            $k = $m.Groups[3].Value
            $v = $m.Groups[4].Value
            if ($v -match '^ANON_[A-Z0-9]+_\d+$') { return $m.Value }
            $tok = Register-AnonToken -Context $Context -OriginalValue $v -Category 'Auth/Secret' -Prefix 'AUTH' -Details $k -CaseSensitiveKey -CountHit
            return '{0}={1}' -f $k, $tok
        }
    }

    # 8. Zertifikats-RDNs (CN, O, OU, emailAddress) und Zertifikats-Metadaten (Thumbprint, SerialNumber, Subject, Issuer)
    $Line = Invoke-SafeRegexReplace -Line $Line -Pattern $Script:RxCertRdn -Evaluator {
        param($m, $l)
        $k = $m.Groups[1].Value
        $v = $m.Groups[2].Value.Trim()
        if ([string]::IsNullOrWhiteSpace($v) -or $v -match '^ANON_[A-Z0-9]+_\d+$' -or $v.Length -lt 2) { return $m.Value }
        if ($Context.KeepMicrosoftDomains -and ($v -imatch '^Microsoft(?:\s+Corporation)?$' -or (Test-MicrosoftTeamsDomain $v))) {
            return $m.Value
        }
        $tok = Register-AnonToken -Context $Context -OriginalValue $v -Category 'Zertifikat/ID' -Prefix 'CERT' -Details $k -CountHit
        return '{0}={1}' -f $k, $tok
    }

    $Line = Invoke-SafeRegexReplace -Line $Line -Pattern $Script:RxCertId -Evaluator {
        param($m, $l)
        $k = $m.Groups[1].Value
        $v = $m.Groups[2].Value.Trim()
        if ([string]::IsNullOrWhiteSpace($v) -or $v -match '^ANON_[A-Z0-9]+_\d+$') { return $m.Value }
        $tok = Register-AnonToken -Context $Context -OriginalValue $v -Category 'Zertifikat/ID' -Prefix 'CERT' -Details $k -CaseSensitiveKey -CountHit
        return '{0}={1}' -f $k, $tok
    }

    $Line = Invoke-SafeRegexReplace -Line $Line -Pattern $Script:RxCertKv -Evaluator {
        param($m, $l)
        $k = $m.Groups[1].Value
        $v = $m.Groups[2].Value.Trim()
        if ([string]::IsNullOrWhiteSpace($v) -or $v -match 'ANON_[A-Z0-9]+_\d+') { return $m.Value }
        if ($v -match '(?i)\b(CN|O|OU|C)\s*=') { return $m.Value }
        $tok = Register-AnonToken -Context $Context -OriginalValue $v -Category 'Zertifikat/ID' -Prefix 'CERT' -Details $k -CaseSensitiveKey -CountHit
        return '{0}={1}' -f $k, $tok
    }

    # 10. Trunk- / IPGroup- / Kundennamen-Header
    $Line = Invoke-SafeRegexReplace -Line $Line -Pattern $Script:RxTrunkCustomerKv -Evaluator {
        param($m, $l)
        $k = $m.Groups[1].Value
        $v = $m.Groups[2].Value
        if ($v -match '^ANON_[A-Z0-9]+_\d+$' -or $Script:ProtectedTerms.Contains($v)) { return $m.Value }
        $tok = Register-AnonToken -Context $Context -OriginalValue $v -Category 'Trunk/Kunden-Header' -Prefix 'HDR' -Details $k -CountHit
        return '{0}={1}' -f $k, $tok
    }

    # 10b. Strukturierte Display-Name-Felder in SBC-Syslogs
    $Line = Invoke-SafeRegexReplace -Line $Line -Pattern $Script:RxDisplayNameKv -Evaluator {
        param($m, $l)
        $k = $m.Groups[1].Value
        $quoted = $m.Groups[2].Success
        $v = if ($quoted) { $m.Groups[2].Value.Trim() } else { $m.Groups[3].Value.Trim() }
        if ([string]::IsNullOrWhiteSpace($v) -or $v -match '^ANON_[A-Z0-9]+_\d+$' -or $Script:ProtectedTerms.Contains($v)) { return $m.Value }
        $tok = Register-AnonToken -Context $Context -OriginalValue $v -Category 'Anzeigename' -Prefix 'NAME' -Details $k -CountHit
        if ($quoted) { return '{0}="{1}"' -f $k, $tok }
        return '{0}={1}' -f $k, $tok
    }

    # 11. Bekannte Hostnames (Syslog-Header, HostName=..., Host-Labels aus FQDNs)
    if ($Context.DiscoveredHosts.Count -gt 0) {
        if ($null -eq $Context.HostRegex) {
            $escapedHosts = @($Context.DiscoveredHosts | Sort-Object { $_.Length } -Descending | ForEach-Object { [regex]::Escape($_) })
            $hostPattern = '(?i)(?<![A-Za-z0-9_-])(?:' + ($escapedHosts -join '|') + ')(?![A-Za-z0-9_-])'
            $Context.HostRegex = [regex]::new($hostPattern)
        }
        $Line = Invoke-SafeRegexReplace -Line $Line -Pattern $Context.HostRegex -Evaluator {
            param($m, $l)
            return Register-AnonToken -Context $Context -OriginalValue $m.Value -Category 'Hostname' -Prefix 'HOST' -CountHit
        }
    }

    # 12. Rufnummern (strukturierte Felder + E.164/nationale Nummern)
    $Line = Invoke-SafeRegexReplace -Line $Line -Pattern $Script:RxPhoneKv -Evaluator {
        param($m, $l)
        $k = $m.Groups[1].Value
        $v = $m.Groups[2].Value.Trim()
        if ($v -match '^ANON_[A-Z0-9]+_\d+$') { return $m.Value }
        $tok = Register-AnonToken -Context $Context -OriginalValue $v -Category 'Rufnummer' -Prefix 'PHONE' -Details $k -CaseSensitiveKey -CountHit
        return '{0}={1}' -f $k, $tok
    }

    if (-not $isCallIdLine) {
        $Line = Invoke-SafeRegexReplace -Line $Line -Pattern $Script:RxPhoneStandalone -Evaluator {
            param($m, $l)
            $prefixWindow = $l.Substring([Math]::Max(0, $m.Index - 15), [Math]::Min(15, $m.Index))
            if ($prefixWindow -match '(?i)(?:\[S=|\[SID=|0x|tag=|branch=|ssrc=|o=-\s+\d+\s+)$') {
                return $m.Value
            }
            return Register-AnonToken -Context $Context -OriginalValue $m.Value -Category 'Rufnummer' -Prefix 'PHONE' -CaseSensitiveKey -CountHit
        }
    }

    # 12b. WebRTC ICE-/SDP-Merkmale & numerische Diagnose-IDs
    $Line = Invoke-SafeRegexReplace -Line $Line -Pattern $Script:RxWebRtcCred -Evaluator {
        param($m, $l)
        $k = $m.Groups[1].Value
        $v = $m.Groups[2].Value
        $tok = Register-AnonToken -Context $Context -OriginalValue $v -Category 'Auth/Secret' -Prefix 'AUTH' -Details $k -CaseSensitiveKey -CountHit
        return '{0}:{1}' -f $k, $tok
    }

    $Line = Invoke-SafeRegexReplace -Line $Line -Pattern $Script:RxSdpFingerprint -Evaluator {
        param($m, $l)
        $tok = Register-AnonToken -Context $Context -OriginalValue $m.Groups[2].Value -Category 'Zertifikat/ID' -Prefix 'CERT' -Details 'SDP-Fingerprint' -CaseSensitiveKey -CountHit
        return '{0}{1}' -f $m.Groups[1].Value, $tok
    }

    $Line = Invoke-SafeRegexReplace -Line $Line -Pattern $Script:RxSdpSessionName -Evaluator {
        param($m, $l)
        $val = $m.Groups[2].Value.Trim()
        if ($Script:ProtectedTerms.Contains($val)) { return $m.Value }
        $tok = Register-AnonToken -Context $Context -OriginalValue $val -Category 'Trunk/Kunden-Header' -Prefix 'HDR' -Details 'SDP-Session' -CountHit
        return '{0}{1}' -f $m.Groups[1].Value, $tok
    }

    $Line = Invoke-SafeRegexReplace -Line $Line -Pattern $Script:RxCloudIds -Evaluator {
        param($m, $l)
        if ($m.Groups[4].Success) {
            $tok = Register-AnonToken -Context $Context -OriginalValue $m.Groups[5].Value -Category 'Diagnose-ID' -Prefix 'ID' -Details 'Call-Record-ID' -CaseSensitiveKey -CountHit
            return '{0}{1}' -f $m.Groups[4].Value, $tok
        }
        $k = $m.Groups[1].Value
        $sep = $m.Groups[2].Value
        $v = $m.Groups[3].Value
        if ($v -ieq 'null') { return $m.Value }
        $tok = Register-AnonToken -Context $Context -OriginalValue $v -Category 'Diagnose-ID' -Prefix 'ID' -Details $k -CaseSensitiveKey -CountHit
        return '{0}{1}{2}' -f $k, $sep, $tok
    }

    $Line = Invoke-SafeRegexReplace -Line $Line -Pattern $Script:RxCallExtKv -Evaluator {
        param($m, $l)
        $p = if ($m.Groups[1].Success) { $m.Groups[1].Value } else { $m.Groups[3].Value }
        $num = if ($m.Groups[2].Success) { $m.Groups[2].Value } else { $m.Groups[4].Value }
        $tok = Register-AnonToken -Context $Context -OriginalValue $num -Category 'Rufnummer' -Prefix 'PHONE' -Details 'Extension' -CaseSensitiveKey -CountHit
        return '{0}{1}' -f $p, $tok
    }

    # 13. Benutzerdefinierte Schlagwoerter & antizipierte Abkuerzungen (case-insensitive)
    foreach ($rule in $Context.KeywordRules) {
        $Line = Invoke-SafeRegexReplace -Line $Line -Pattern $rule.Regex -Evaluator {
            param($m, $l)
            $detail = if ($rule.IsExplicit) {
                "Schlagwort ($($rule.Source))"
            }
            else {
                "Antizipiert [$($rule.Kind)] aus '$($rule.Source)'"
            }
            return Register-AnonToken -Context $Context -OriginalValue $m.Value -Category 'Schlagwort/Abkuerzung' -Prefix 'KW' -Details $detail -CountHit
        }
    }

    if ($Line -cne $origLine) {
        $Context.LinesModified++
    }
    return $Line
}

function ConvertTo-CsvCell {
    param([string]$Value)
    if ($null -eq $Value) { return '""' }
    $escaped = $Value.Replace('"', '""')
    return '"' + $escaped + '"'
}

function Export-MappingCsv {
    param(
        [string]$CsvPath,
        $Context
    )

    $sb = [System.Text.StringBuilder]::new()
    [void]$sb.AppendLine('Platzhalter;Kategorie;Originalwert;Treffer;Details')
    foreach ($rec in ($Context.MappingRecords | Sort-Object Placeholder)) {
        $row = @(
            (ConvertTo-CsvCell $rec.Placeholder),
            (ConvertTo-CsvCell $rec.Category),
            (ConvertTo-CsvCell $rec.Original),
            (ConvertTo-CsvCell ([string]$rec.Hits)),
            (ConvertTo-CsvCell $rec.Details)
        ) -join ';'
        [void]$sb.AppendLine($row)
    }

    [System.IO.File]::WriteAllText($CsvPath, $sb.ToString(), [System.Text.UTF8Encoding]::new($true))
}

function Format-MarkdownTable {
    <# Formatiert eine Markdown-Tabelle mit gleichmaessiger Spaltenbreite fuer Editor & Preview. #>
    param(
        [string[]]$Headers,
        [System.Collections.Generic.List[string[]]]$Rows,
        [int[]]$RightAlignCols = @()
    )

    $colCount = $Headers.Length
    $widths = [int[]]::new($colCount)
    for ($c = 0; $c -lt $colCount; $c++) {
        $widths[$c] = [Math]::Max(3, $Headers[$c].Length)
    }
    foreach ($row in $Rows) {
        for ($c = 0; $c -lt $colCount; $c++) {
            $cell = if ($null -ne $row[$c]) { [string]$row[$c] } else { '' }
            if ($cell.Length -gt $widths[$c]) {
                $widths[$c] = $cell.Length
            }
        }
    }

    $rightSet = [System.Collections.Generic.HashSet[int]]::new()
    foreach ($idx in $RightAlignCols) { [void]$rightSet.Add($idx) }

    $formatRow = {
        param([string[]]$Cells)
        $parts = [string[]]::new($colCount)
        for ($c = 0; $c -lt $colCount; $c++) {
            $val = if ($null -ne $Cells[$c]) { [string]$Cells[$c] } else { '' }
            $parts[$c] = if ($rightSet.Contains($c)) { $val.PadLeft($widths[$c]) } else { $val.PadRight($widths[$c]) }
        }
        return '| ' + ($parts -join ' | ') + ' |'
    }

    $sepCells = [string[]]::new($colCount)
    for ($c = 0; $c -lt $colCount; $c++) {
        $w = $widths[$c]
        if ($rightSet.Contains($c)) {
            $sepCells[$c] = ('-' * ($w - 1)) + ':'
        }
        else {
            $sepCells[$c] = ':' + ('-' * ($w - 1))
        }
    }

    $lines = [System.Collections.Generic.List[string]]::new()
    $lines.Add((& $formatRow $Headers))
    $lines.Add(('| ' + ($sepCells -join ' | ') + ' |'))
    foreach ($row in $Rows) {
        $lines.Add((& $formatRow $row))
    }
    return $lines
}

function Export-MarkdownReport {
    param(
        [string]$ReportPath,
        [string]$SourceFile,
        [string]$AnonymizedFile,
        [string]$CsvFile,
        $Context
    )

    $sb = [System.Text.StringBuilder]::new()
    [void]$sb.AppendLine('# log-anonymizer - Anonymisierungs-Report')
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine("## Summary")
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine("- **Script-Version:** v$($Script:ScriptVersion)")
    [void]$sb.AppendLine("- **Zeitpunkt:** $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')")
    [void]$sb.AppendLine("- **Erkanntes Format:** $($Context.DetectedFormat)")
    [void]$sb.AppendLine("- **Microsoft (Teams) Adressen:** $(if ($Context.KeepMicrosoftDomains) { 'Lesbar belassen' } else { 'Anonymisiert' })")
    [void]$sb.AppendLine("- **Quelldatei:** ``$([System.IO.Path]::GetFileName($SourceFile))``")
    [void]$sb.AppendLine("- **Anonymisierte Datei:** ``$([System.IO.Path]::GetFileName($AnonymizedFile))``")
    if ($Context | Get-Member -Name 'DecodedTextFile' -ErrorAction SilentlyContinue) {
        if (-not [string]::IsNullOrWhiteSpace($Context.DecodedTextFile)) {
            [void]$sb.AppendLine("- **Lesbares Klartext-Log:** ``$([System.IO.Path]::GetFileName($Context.DecodedTextFile))``")
        }
    }
    [void]$sb.AppendLine("- **Excel-Mapping (CSV):** ``$([System.IO.Path]::GetFileName($CsvFile))``")
    if ($Context.PcapMode) {
        [void]$sb.AppendLine("- **Verarbeitete Pakete:** $($Context.PacketsProcessed)")
        [void]$sb.AppendLine("- **Geaenderte Pakete:** $($Context.PacketsModified)")
        [void]$sb.AppendLine("- **Pakete mit Text/SIP-Payload:** $($Context.PacketsTextAnonymized)")
        if ($Context.NrbBlocksRemoved -gt 0) {
            [void]$sb.AppendLine("- **Entfernte Name-Resolution-Bloecke (NRB):** $($Context.NrbBlocksRemoved)")
        }
    }
    else {
        [void]$sb.AppendLine("- **Verarbeitete Zeilen:** $($Context.LinesProcessed)")
        [void]$sb.AppendLine("- **Geaenderte Zeilen:** $($Context.LinesModified)")
    }
    [void]$sb.AppendLine("- **Eindeutige maskierte Werte:** $($Context.MappingRecords.Count)")
    [void]$sb.AppendLine("- **Ersetzungen gesamt:** $($Context.TotalReplacements)")
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('### Ersetzungen nach Kategorie')
    [void]$sb.AppendLine('')

    $catRows = [System.Collections.Generic.List[string[]]]::new()
    if ($Context.MappingRecords.Count -eq 0) {
        $catRows.Add([string[]]@('*(keine)*', '0', '0'))
    }
    else {
        foreach ($grp in ($Context.MappingRecords | Group-Object Category | Sort-Object Name)) {
            $hitsSum = ($grp.Group | Measure-Object -Property Hits -Sum).Sum
            $catRows.Add([string[]]@($grp.Name, [string]$grp.Count, [string]$hitsSum))
        }
    }
    foreach ($line in (Format-MarkdownTable -Headers @('Kategorie', 'Eindeutige Werte', 'Ersetzungen gesamt') -Rows $catRows -RightAlignCols @(1, 2))) {
        [void]$sb.AppendLine($line)
    }

    if ($Context.AnticipatedSummary.Count -gt 0) {
        [void]$sb.AppendLine('')
        [void]$sb.AppendLine('### Zusaetzliche Schlagwoerter & antizipierte Abkuerzungen (case-insensitive)')
        [void]$sb.AppendLine('')
        $kwRows = [System.Collections.Generic.List[string[]]]::new()
        foreach ($kwItem in $Context.AnticipatedSummary) {
            $antText = if ($kwItem.Anticipated.Count -gt 0) {
                ($kwItem.Anticipated | ForEach-Object { "``$_``" }) -join ', '
            }
            else {
                '*(keine weiteren)*'
            }
            $kwEsc = $kwItem.Keyword.Replace('|', '\|')
            $kwRows.Add([string[]]@("``$kwEsc``", $antText.Replace('|', '\|')))
        }
        foreach ($line in (Format-MarkdownTable -Headers @('Schlagwort', 'Antizipierte Varianten / Abkuerzungen') -Rows $kwRows)) {
            [void]$sb.AppendLine($line)
        }
    }

    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('## Mapping-Tabelle')
    [void]$sb.AppendLine('')

    $mapRows = [System.Collections.Generic.List[string[]]]::new()
    if ($Context.MappingRecords.Count -eq 0) {
        $mapRows.Add([string[]]@('*(keine)*', '-', '-', '0', '-'))
    }
    else {
        foreach ($rec in ($Context.MappingRecords | Sort-Object Placeholder)) {
            $origEsc = $rec.Original.Replace('|', '\|')
            $detEsc = $rec.Details.Replace('|', '\|')
            $mapRows.Add([string[]]@("``$($rec.Placeholder)``", $rec.Category, "``$origEsc``", [string]$rec.Hits, $detEsc))
        }
    }
    foreach ($line in (Format-MarkdownTable -Headers @('Platzhalter', 'Kategorie', 'Originalwert', 'Treffer', 'Details') -Rows $mapRows -RightAlignCols @(3))) {
        [void]$sb.AppendLine($line)
    }

    [System.IO.File]::WriteAllText($ReportPath, $sb.ToString(), [System.Text.UTF8Encoding]::new($true))
}

# --- Binaer- & PCAP/PCAPNG-Hilfsfunktionen ---

function Read-UInt16BE {
    param([byte[]]$Bytes, [int]$Offset)
    return (([int]$Bytes[$Offset] -shl 8) -bor [int]$Bytes[$Offset + 1])
}

function Write-UInt16BE {
    param([byte[]]$Bytes, [int]$Offset, [int]$Value)
    $Bytes[$Offset] = [byte](($Value -shr 8) -band 0xFF)
    $Bytes[$Offset + 1] = [byte]($Value -band 0xFF)
}

function Read-UInt32BE {
    param([byte[]]$Bytes, [int]$Offset)
    return [uint32](
        ([int64]$Bytes[$Offset] -shl 24) -bor
        ([int64]$Bytes[$Offset + 1] -shl 16) -bor
        ([int64]$Bytes[$Offset + 2] -shl 8) -bor
        [int64]$Bytes[$Offset + 3]
    )
}

function Write-UInt32BE {
    param([byte[]]$Bytes, [int]$Offset, [uint32]$Value)
    $Bytes[$Offset] = [byte](($Value -shr 24) -band 0xFF)
    $Bytes[$Offset + 1] = [byte](($Value -shr 16) -band 0xFF)
    $Bytes[$Offset + 2] = [byte](($Value -shr 8) -band 0xFF)
    $Bytes[$Offset + 3] = [byte]($Value -band 0xFF)
}

function Read-UInt16Order {
    param([byte[]]$Bytes, [int]$Offset, [bool]$LittleEndian)
    if ($LittleEndian) {
        return ([int]$Bytes[$Offset] -bor ([int]$Bytes[$Offset + 1] -shl 8))
    }
    return Read-UInt16BE $Bytes $Offset
}

function Read-UInt32Order {
    param([byte[]]$Bytes, [int]$Offset, [bool]$LittleEndian)
    if ($LittleEndian) {
        return [uint32](
            [int64]$Bytes[$Offset] -bor
            ([int64]$Bytes[$Offset + 1] -shl 8) -bor
            ([int64]$Bytes[$Offset + 2] -shl 16) -bor
            ([int64]$Bytes[$Offset + 3] -shl 24)
        )
    }
    return Read-UInt32BE $Bytes $Offset
}

function Write-UInt32Order {
    param([byte[]]$Bytes, [int]$Offset, [uint32]$Value, [bool]$LittleEndian)
    if ($LittleEndian) {
        $Bytes[$Offset] = [byte]($Value -band 0xFF)
        $Bytes[$Offset + 1] = [byte](($Value -shr 8) -band 0xFF)
        $Bytes[$Offset + 2] = [byte](($Value -shr 16) -band 0xFF)
        $Bytes[$Offset + 3] = [byte](($Value -shr 24) -band 0xFF)
    }
    else {
        Write-UInt32BE $Bytes $Offset $Value
    }
}

function Get-OnesComplementSum {
    param([byte[]]$Data, [int]$Offset, [int]$Length, [int64]$InitialSum = 0)
    $sum = $InitialSum
    $end = $Offset + $Length
    $i = $Offset
    while ($i + 1 -lt $end) {
        $sum += (([int64]$Data[$i] -shl 8) -bor [int64]$Data[$i + 1])
        $i += 2
    }
    if ($i -lt $end) {
        $sum += ([int64]$Data[$i] -shl 8)
    }
    return $sum
}

function Complete-OnesComplementChecksum {
    param([int64]$Sum)
    while ($Sum -gt 0xFFFF) {
        $Sum = ($Sum -band 0xFFFF) + ($Sum -shr 16)
    }
    return ((-bnot $Sum) -band 0xFFFF)
}

function Update-Ipv4HeaderChecksum {
    param([byte[]]$Packet, [int]$IpOff, [int]$Ihl)
    if ($IpOff + $Ihl -gt $Packet.Length) { return }
    $Packet[$IpOff + 10] = 0
    $Packet[$IpOff + 11] = 0
    $sum = Get-OnesComplementSum -Data $Packet -Offset $IpOff -Length $Ihl
    $csum = Complete-OnesComplementChecksum -Sum $sum
    Write-UInt16BE $Packet ($IpOff + 10) $csum
}

function Update-L4Checksum {
    param(
        [byte[]]$Packet,
        [int]$IpOff,
        [int]$L4Off,
        [int]$L4Len,
        [int]$Proto,
        [bool]$IsIpv6
    )

    if ($L4Off + $L4Len -gt $Packet.Length) { return }
    if ($Proto -eq 17 -and $L4Len -lt 8) { return }
    if ($Proto -eq 6 -and $L4Len -lt 20) { return }

    $csumFieldOff = if ($Proto -eq 17) { $L4Off + 6 } else { $L4Off + 16 }
    $Packet[$csumFieldOff] = 0
    $Packet[$csumFieldOff + 1] = 0

    [int64]$sum = 0
    if ($IsIpv6) {
        $sum = Get-OnesComplementSum -Data $Packet -Offset ($IpOff + 8) -Length 32 -InitialSum $sum
        $sum += ([int64]$L4Len -shr 16) + ([int64]$L4Len -band 0xFFFF)
        $sum += [int64]$Proto
    }
    else {
        $sum = Get-OnesComplementSum -Data $Packet -Offset ($IpOff + 12) -Length 8 -InitialSum $sum
        $sum += [int64]$Proto
        $sum += [int64]$L4Len
    }

    $sum = Get-OnesComplementSum -Data $Packet -Offset $L4Off -Length $L4Len -InitialSum $sum
    $csum = Complete-OnesComplementChecksum -Sum $sum
    if ($Proto -eq 17 -and $csum -eq 0) { $csum = 0xFFFF }
    Write-UInt16BE $Packet $csumFieldOff $csum
}

function Test-IgnoredBinaryMac {
    param([byte[]]$Packet, [int]$Offset)
    # Multicast / Broadcast (Bit 0 des ersten Oktetts) oder Null-MAC
    if (($Packet[$Offset] -band 0x01) -ne 0) { return $true }
    $allZero = $true
    for ($i = 0; $i -lt 6; $i++) {
        if ($Packet[$Offset + $i] -ne 0) { $allZero = $false; break }
    }
    return $allZero
}

function Test-IgnoredBinaryIpv4 {
    param([byte[]]$Packet, [int]$Offset)
    $a = $Packet[$Offset]
    $b = $Packet[$Offset + 1]
    $c = $Packet[$Offset + 2]
    $d = $Packet[$Offset + 3]
    if ($a -eq 0 -and $b -eq 0 -and $c -eq 0 -and $d -eq 0) { return $true }
    if ($a -eq 127) { return $true }
    if ($a -eq 255 -and $b -eq 255 -and $c -eq 255 -and $d -eq 255) { return $true }
    if ($a -ge 224 -and $a -le 239) { return $true }
    return $false
}

function Test-IgnoredBinaryIpv6 {
    param([byte[]]$Packet, [int]$Offset)
    if ($Packet[$Offset] -eq 0xFF) { return $true }
    $nonZero = $false
    for ($i = 0; $i -lt 15; $i++) {
        if ($Packet[$Offset + $i] -ne 0) { $nonZero = $true; break }
    }
    if (-not $nonZero -and ($Packet[$Offset + 15] -eq 0 -or $Packet[$Offset + 15] -eq 1)) {
        return $true
    }
    return $false
}

function Invoke-BinaryMacMask {
    param([byte[]]$Packet, [int]$Offset, $Context)
    if ($Offset + 6 -gt $Packet.Length) { return $false }
    if (Test-IgnoredBinaryMac $Packet $Offset) { return $false }
    $orig = "{0:x2}:{1:x2}:{2:x2}:{3:x2}:{4:x2}:{5:x2}" -f `
        $Packet[$Offset], $Packet[$Offset + 1], $Packet[$Offset + 2], `
        $Packet[$Offset + 3], $Packet[$Offset + 4], $Packet[$Offset + 5]
    $tok = Register-AnonToken -Context $Context -OriginalValue $orig -Category 'MAC-Adresse' -Prefix 'MAC' -CountHit
    $parts = $tok.Split(':')
    for ($i = 0; $i -lt 6; $i++) {
        $Packet[$Offset + $i] = [Convert]::ToByte($parts[$i], 16)
    }
    return $true
}

function Invoke-BinaryIpv4Mask {
    param([byte[]]$Packet, [int]$Offset, $Context)
    if ($Offset + 4 -gt $Packet.Length) { return $null }
    $orig = "{0}.{1}.{2}.{3}" -f $Packet[$Offset], $Packet[$Offset + 1], $Packet[$Offset + 2], $Packet[$Offset + 3]
    if (Test-IgnoredBinaryIpv4 $Packet $Offset) { return $orig }
    if ($Context.KeepMicrosoftDomains -and (Test-MicrosoftTeamsIpv4Bytes $Packet[$Offset] $Packet[$Offset + 1])) {
        return $orig
    }
    $tok = Register-AnonToken -Context $Context -OriginalValue $orig -Category 'IPv4-Adresse' -Prefix 'IP' -CountHit
    $octs = $tok.Split('.')
    for ($i = 0; $i -lt 4; $i++) {
        $Packet[$Offset + $i] = [byte][int]$octs[$i]
    }
    return $tok
}

function Invoke-BinaryIpv6Mask {
    param([byte[]]$Packet, [int]$Offset, $Context)
    if ($Offset + 16 -gt $Packet.Length) { return $null }
    $raw = [byte[]]::new(16)
    [Array]::Copy($Packet, $Offset, $raw, 0, 16)
    $orig = ([System.Net.IPAddress]::new($raw)).ToString().ToLowerInvariant()
    if (Test-IgnoredBinaryIpv6 $Packet $Offset) { return $orig }
    if ($Context.KeepMicrosoftDomains -and (Test-MicrosoftTeamsIpv6Bytes $Packet $Offset)) {
        return $orig
    }
    $tok = Register-AnonToken -Context $Context -OriginalValue $orig -Category 'IPv6-Adresse' -Prefix 'IP6' -CountHit
    $anonBytes = ([System.Net.IPAddress]::Parse($tok)).GetAddressBytes()
    [Array]::Copy($anonBytes, 0, $Packet, $Offset, 16)
    return $tok
}

function Test-IsPrintableTextPayload {
    param([byte[]]$Bytes, [int]$Offset, [int]$Length)
    if ($Length -lt 8 -or $Offset + $Length -gt $Bytes.Length) { return $false }

    # TLS Record (ContentType 20..23, SSL/TLS Version 0x03 0x00..0x04) ausschliessen
    $b0 = $Bytes[$Offset]
    $b1 = $Bytes[$Offset + 1]
    $b2 = $Bytes[$Offset + 2]
    if ($b0 -ge 20 -and $b0 -le 23 -and $b1 -eq 3 -and $b2 -le 4) { return $false }

    $printable = 0
    $sampleLen = [Math]::Min($Length, 512)
    for ($i = 0; $i -lt $sampleLen; $i++) {
        $c = $Bytes[$Offset + $i]
        if ($c -eq 0) { return $false }
        if ($c -eq 9 -or $c -eq 10 -or $c -eq 13 -or ($c -ge 32 -and $c -le 126)) {
            $printable++
        }
    }
    return (($printable / [double]$sampleLen) -ge 0.85)
}

function Invoke-TextPayloadPass1 {
    param([byte[]]$Bytes, [int]$Offset, [int]$Length, $Context)
    if (-not (Test-IsPrintableTextPayload $Bytes $Offset $Length)) { return }
    $text = [System.Text.Encoding]::UTF8.GetString($Bytes, $Offset, $Length)
    foreach ($line in ($text -split "\r?\n")) {
        Find-HostCandidatesInLine -Line $line -Context $Context
    }
}

function Invoke-TextPayloadPass2 {
    param([byte[]]$Bytes, [int]$Offset, [int]$Length, $Context)
    if (-not (Test-IsPrintableTextPayload $Bytes $Offset $Length)) { return $null }

    $text = [System.Text.Encoding]::UTF8.GetString($Bytes, $Offset, $Length)
    $eol = if ($text.Contains("`r`n")) { "`r`n" } else { "`n" }
    $lines = if ($eol -eq "`r`n") { $text -split "`r`n", -1 } else { $text -split "`n", -1 }

    $modified = $false
    for ($i = 0; $i -lt $lines.Length; $i++) {
        $origL = $lines[$i]
        $newL = Invoke-LineAnonymization -Line $origL -Context $Context
        if ($newL -cne $origL) {
            $lines[$i] = $newL
            $modified = $true
        }
    }

    if (-not $modified) {
        return [PSCustomObject]@{ Modified = $false; Bytes = $null }
    }

    $newText = $lines -join $eol

    # SIP Content-Length aktualisieren, falls Body vorhanden
    if ($newText -match '^(?:INVITE|ACK|BYE|CANCEL|REGISTER|OPTIONS|PRACK|REFER|NOTIFY|INFO|UPDATE|PUBLISH|SUBSCRIBE|MESSAGE|SIP/2\.0)\b' -and
        $newText -match '(?im)^Content-Length\s*:\s*\d+') {
        $sep = $eol + $eol
        $sepIdx = $newText.IndexOf($sep, [System.StringComparison]::Ordinal)
        if ($sepIdx -ge 0) {
            $bodyStr = $newText.Substring($sepIdx + $sep.Length)
            $bodyLen = [System.Text.Encoding]::UTF8.GetByteCount($bodyStr)
            $headersPart = $newText.Substring(0, $sepIdx)
            $headersPart = [regex]::Replace($headersPart, '(?im)^(Content-Length\s*:\s*)\d+', ('${1}' + $bodyLen))
            $newText = $headersPart + $sep + $bodyStr
        }
    }

    $Context.PacketsTextAnonymized++
    return [PSCustomObject]@{
        Modified = $true
        Bytes    = [System.Text.Encoding]::UTF8.GetBytes($newText)
    }
}

function Resolve-PacketNetworkLayer {
    param([byte[]]$Packet, [int]$LinkType)

    $len = $Packet.Length
    switch ($LinkType) {
        1 {
            # Ethernet II + optionale 802.1Q/802.1ad VLAN-Tags
            if ($len -lt 14) { return @{ Valid = $false } }
            $etherType = Read-UInt16BE $Packet 12
            $off = 14
            while (($etherType -eq 0x8100 -or $etherType -eq 0x88A8 -or $etherType -eq 0x9100) -and ($off + 4 -le $len)) {
                $etherType = Read-UInt16BE $Packet ($off + 2)
                $off += 4
            }
            return @{ Valid = $true; L3Off = $off; EtherType = $etherType; MacOffsets = @(0, 6) }
        }
        113 {
            # Linux cooked capture SLL
            if ($len -lt 16) { return @{ Valid = $false } }
            $addrLen = Read-UInt16BE $Packet 4
            $macs = if ($addrLen -eq 6) { @(6) } else { @() }
            return @{ Valid = $true; L3Off = 16; EtherType = (Read-UInt16BE $Packet 14); MacOffsets = $macs }
        }
        276 {
            # Linux cooked capture SLL2
            if ($len -lt 20) { return @{ Valid = $false } }
            $addrLen = [int]$Packet[11]
            $macs = if ($addrLen -eq 6) { @(12) } else { @() }
            return @{ Valid = $true; L3Off = 20; EtherType = (Read-UInt16BE $Packet 0); MacOffsets = $macs }
        }
        { $_ -in 101, 228, 229 } {
            if ($len -lt 1) { return @{ Valid = $false } }
            $ver = ($Packet[0] -shr 4) -band 0x0F
            $et = if ($ver -eq 4) { 0x0800 } elseif ($ver -eq 6) { 0x86DD } else { 0 }
            return @{ Valid = ($et -ne 0); L3Off = 0; EtherType = $et; MacOffsets = @() }
        }
        default {
            return @{ Valid = $false }
        }
    }
}

function Resolve-TransportOffset {
    param([byte[]]$Packet, [int]$L3Off, [int]$EtherType)

    $len = $Packet.Length
    if ($EtherType -eq 0x0800) {
        if ($L3Off + 20 -gt $len) { return @{ Valid = $false } }
        if ((($Packet[$L3Off] -shr 4) -band 0x0F) -ne 4) { return @{ Valid = $false } }
        $ihl = ($Packet[$L3Off] -band 0x0F) * 4
        $totalLen = Read-UInt16BE $Packet ($L3Off + 2)
        if ($ihl -lt 20 -or $totalLen -lt $ihl -or ($L3Off + $totalLen) -gt $len) {
            return @{ Valid = $false; IsIpv6 = $false; Ihl = $ihl; Fragmented = $true }
        }
        $frag = Read-UInt16BE $Packet ($L3Off + 6)
        if ((($frag -band 0x1FFF) -ne 0) -or (($frag -band 0x2000) -ne 0)) {
            return @{ Valid = $false; IsIpv6 = $false; Ihl = $ihl; Fragmented = $true }
        }
        return @{
            Valid      = $true
            IsIpv6     = $false
            Ihl        = $ihl
            Proto      = [int]$Packet[$L3Off + 9]
            L4Off      = $L3Off + $ihl
            L4Len      = $totalLen - $ihl
            PacketEnd  = $L3Off + $totalLen
        }
    }
    elseif ($EtherType -eq 0x86DD) {
        if ($L3Off + 40 -gt $len) { return @{ Valid = $false } }
        if ((($Packet[$L3Off] -shr 4) -band 0x0F) -ne 6) { return @{ Valid = $false } }
        $payloadLen = Read-UInt16BE $Packet ($L3Off + 4)
        $end = $L3Off + 40 + $payloadLen
        if ($end -gt $len) { return @{ Valid = $false } }
        $nextHdr = [int]$Packet[$L3Off + 6]
        $off = $L3Off + 40
        while ($nextHdr -in 0, 43, 60) {
            if ($off + 8 -gt $end) { return @{ Valid = $false } }
            $nextHdr = [int]$Packet[$off]
            $extLen = ([int]$Packet[$off + 1] + 1) * 8
            $off += $extLen
        }
        if ($nextHdr -eq 44) { return @{ Valid = $false } }
        return @{
            Valid     = $true
            IsIpv6    = $true
            Proto     = $nextHdr
            L4Off     = $off
            L4Len     = $end - $off
            PacketEnd = $end
        }
    }
    return @{ Valid = $false }
}

function Invoke-PacketPass1 {
    param([byte[]]$Packet, [int]$LinkType, $Context)
    $net = Resolve-PacketNetworkLayer $Packet $LinkType
    if (-not $net.Valid) { return }

    $tr = Resolve-TransportOffset $Packet $net.L3Off $net.EtherType
    if (-not $tr.Valid) { return }

    if ($tr.Proto -eq 17 -and $tr.L4Len -ge 8) {
        Invoke-TextPayloadPass1 $Packet ($tr.L4Off + 8) ($tr.L4Len - 8) $Context
    }
    elseif ($tr.Proto -eq 6 -and $tr.L4Len -ge 20) {
        $dataOff = (($Packet[$tr.L4Off + 12] -shr 4) -band 0x0F) * 4
        if ($dataOff -ge 20 -and $dataOff -lt $tr.L4Len) {
            Invoke-TextPayloadPass1 $Packet ($tr.L4Off + $dataOff) ($tr.L4Len - $dataOff) $Context
        }
    }
}

function Invoke-PacketPass2 {
    param([byte[]]$Packet, [int]$LinkType, $Context)

    $Context.PacketsProcessed++
    $pkt = [byte[]]::new($Packet.Length)
    [Array]::Copy($Packet, $pkt, $Packet.Length)
    $changed = $false

    $net = Resolve-PacketNetworkLayer $pkt $LinkType
    if (-not $net.Valid) { return $pkt }

    foreach ($macOff in $net.MacOffsets) {
        if (Invoke-BinaryMacMask $pkt $macOff $Context) { $changed = $true }
    }

    $l3Off = $net.L3Off
    $et = $net.EtherType

    # ARP (0x0806)
    if ($et -eq 0x0806 -and ($l3Off + 28 -le $pkt.Length)) {
        if ((Read-UInt16BE $pkt $l3Off) -eq 1 -and (Read-UInt16BE $pkt ($l3Off + 2)) -eq 0x0800 -and $pkt[$l3Off + 4] -eq 6 -and $pkt[$l3Off + 5] -eq 4) {
            if (Invoke-BinaryMacMask $pkt ($l3Off + 8) $Context) { $changed = $true }
            $null = Invoke-BinaryIpv4Mask $pkt ($l3Off + 14) $Context
            if (Invoke-BinaryMacMask $pkt ($l3Off + 18) $Context) { $changed = $true }
            $null = Invoke-BinaryIpv4Mask $pkt ($l3Off + 24) $Context
            $changed = $true
        }
        if ($changed) { $Context.PacketsModified++ }
        return $pkt
    }

    if ($et -ne 0x0800 -and $et -ne 0x86DD) {
        if ($changed) { $Context.PacketsModified++ }
        return $pkt
    }

    $srcIpKey = ''
    $dstIpKey = ''
    if ($et -eq 0x0800 -and ($l3Off + 20 -le $pkt.Length) -and ((($pkt[$l3Off] -shr 4) -band 0x0F) -eq 4)) {
        $srcIpKey = Invoke-BinaryIpv4Mask $pkt ($l3Off + 12) $Context
        $dstIpKey = Invoke-BinaryIpv4Mask $pkt ($l3Off + 16) $Context
        $changed = $true
    }
    elseif ($et -eq 0x86DD -and ($l3Off + 40 -le $pkt.Length) -and ((($pkt[$l3Off] -shr 4) -band 0x0F) -eq 6)) {
        $srcIpKey = Invoke-BinaryIpv6Mask $pkt ($l3Off + 8) $Context
        $dstIpKey = Invoke-BinaryIpv6Mask $pkt ($l3Off + 24) $Context
        $changed = $true
    }

    $tr = Resolve-TransportOffset $pkt $l3Off $et
    if (-not $tr.Valid) {
        if ($et -eq 0x0800 -and $tr.Ihl -ge 20) {
            Update-Ipv4HeaderChecksum $pkt $l3Off $tr.Ihl
        }
        if ($changed) { $Context.PacketsModified++ }
        return $pkt
    }

    $l4Off = $tr.L4Off
    $l4Len = $tr.L4Len
    $proto = $tr.Proto

    if ($proto -eq 17 -and $l4Len -ge 8) {
        $payOff = $l4Off + 8
        $payLen = $l4Len - 8
        $res = Invoke-TextPayloadPass2 $pkt $payOff $payLen $Context
        if ($res -and $res.Modified) {
            $newPay = $res.Bytes
            $delta = $newPay.Length - $payLen
            if ($delta -ne 0) {
                $newPkt = [byte[]]::new($payOff + $newPay.Length)
                [Array]::Copy($pkt, 0, $newPkt, 0, $payOff)
                [Array]::Copy($newPay, 0, $newPkt, $payOff, $newPay.Length)
                $pkt = $newPkt
                $l4Len += $delta
                if ($tr.IsIpv6) {
                    $newV6Len = (Read-UInt16BE $pkt ($l3Off + 4)) + $delta
                    Write-UInt16BE $pkt ($l3Off + 4) $newV6Len
                }
                else {
                    $newV4Len = (Read-UInt16BE $pkt ($l3Off + 2)) + $delta
                    Write-UInt16BE $pkt ($l3Off + 2) $newV4Len
                }
                Write-UInt16BE $pkt ($l4Off + 4) $l4Len
            }
            else {
                [Array]::Copy($newPay, 0, $pkt, $payOff, $newPay.Length)
            }
        }
        Update-L4Checksum $pkt $l3Off $l4Off $l4Len 17 $tr.IsIpv6
    }
    elseif ($proto -eq 6 -and $l4Len -ge 20) {
        $dataOff = (($pkt[$l4Off + 12] -shr 4) -band 0x0F) * 4
        if ($dataOff -ge 20 -and $dataOff -le $l4Len) {
            $srcPort = Read-UInt16BE $pkt $l4Off
            $dstPort = Read-UInt16BE $pkt ($l4Off + 2)
            $fwdKey = "$srcIpKey|$srcPort|$dstIpKey|$dstPort"
            $revKey = "$dstIpKey|$dstPort|$srcIpKey|$srcPort"

            $seqDelta = if ($Context.TcpFlowDeltas.ContainsKey($fwdKey)) { $Context.TcpFlowDeltas[$fwdKey] } else { 0 }
            if ($seqDelta -ne 0) {
                $seq = Read-UInt32BE $pkt ($l4Off + 4)
                Write-UInt32BE $pkt ($l4Off + 4) ([uint32](([int64]$seq + $seqDelta) -band 0xFFFFFFFFL))
            }
            if ((($pkt[$l4Off + 13] -band 0x10) -ne 0) -and $Context.TcpFlowDeltas.ContainsKey($revKey)) {
                $ackDelta = $Context.TcpFlowDeltas[$revKey]
                if ($ackDelta -ne 0) {
                    $ack = Read-UInt32BE $pkt ($l4Off + 8)
                    Write-UInt32BE $pkt ($l4Off + 8) ([uint32](([int64]$ack + $ackDelta) -band 0xFFFFFFFFL))
                }
            }

            $payOff = $l4Off + $dataOff
            $payLen = $l4Len - $dataOff
            if ($payLen -gt 0) {
                $res = Invoke-TextPayloadPass2 $pkt $payOff $payLen $Context
                if ($res -and $res.Modified) {
                    $newPay = $res.Bytes
                    $delta = $newPay.Length - $payLen
                    if ($delta -ne 0) {
                        $Context.TcpFlowDeltas[$fwdKey] = $seqDelta + $delta
                        $newPkt = [byte[]]::new($payOff + $newPay.Length)
                        [Array]::Copy($pkt, 0, $newPkt, 0, $payOff)
                        [Array]::Copy($newPay, 0, $newPkt, $payOff, $newPay.Length)
                        $pkt = $newPkt
                        $l4Len += $delta
                        if ($tr.IsIpv6) {
                            $newV6Len = (Read-UInt16BE $pkt ($l3Off + 4)) + $delta
                            Write-UInt16BE $pkt ($l3Off + 4) $newV6Len
                        }
                        else {
                            $newV4Len = (Read-UInt16BE $pkt ($l3Off + 2)) + $delta
                            Write-UInt16BE $pkt ($l3Off + 2) $newV4Len
                        }
                    }
                    else {
                        [Array]::Copy($newPay, 0, $pkt, $payOff, $newPay.Length)
                    }
                }
            }
            Update-L4Checksum $pkt $l3Off $l4Off $l4Len 6 $tr.IsIpv6
        }
    }

    if (-not $tr.IsIpv6) {
        Update-Ipv4HeaderChecksum $pkt $l3Off $tr.Ihl
    }

    if ($changed) { $Context.PacketsModified++ }
    return $pkt
}

function Get-DetectedFileType {
    param([string]$FilePath)

    $fs = [System.IO.File]::OpenRead($FilePath)
    try {
        $buf = [byte[]]::new(4096)
        $read = $fs.Read($buf, 0, $buf.Length)
    }
    finally {
        $fs.Dispose()
    }

    if ($read -ge 24) {
        $m0 = $buf[0]; $m1 = $buf[1]; $m2 = $buf[2]; $m3 = $buf[3]
        # Classic PCAP magic (LE/BE, usec/nsec)
        if (($m0 -eq 0xD4 -and $m1 -eq 0xC3 -and $m2 -eq 0xB2 -and $m3 -eq 0xA1) -or
            ($m0 -eq 0xA1 -and $m1 -eq 0xB2 -and $m2 -eq 0xC3 -and $m3 -eq 0xD4) -or
            ($m0 -eq 0x4D -and $m1 -eq 0x3C -and $m2 -eq 0xB2 -and $m3 -eq 0xA1) -or
            ($m0 -eq 0xA1 -and $m1 -eq 0xB2 -and $m2 -eq 0x3C -and $m3 -eq 0x4D)) {
            return 'Pcap'
        }
        # PCAPNG Section Header Block (0x0A0D0D0A) + Byte-Order Magic
        if ($m0 -eq 0x0A -and $m1 -eq 0x0D -and $m2 -eq 0x0D -and $m3 -eq 0x0A) {
            $b8 = $buf[8]; $b9 = $buf[9]; $b10 = $buf[10]; $b11 = $buf[11]
            if (($b8 -eq 0x4D -and $b9 -eq 0x3C -and $b10 -eq 0x2B -and $b11 -eq 0x1A) -or
                ($b8 -eq 0x1A -and $b9 -eq 0x2B -and $b10 -eq 0x3C -and $b11 -eq 0x4D)) {
                return 'PcapNg'
            }
        }
    }

    for ($i = 0; $i -lt $read; $i++) {
        if ($buf[$i] -eq 0) {
            return 'UnknownBinary'
        }
    }

    $headStr = [System.Text.Encoding]::UTF8.GetString($buf, 0, $read)
    if ($headStr -match 'window\.credPreloadedReport\s*=\s*[''"]') {
        return 'HtmlReport'
    }
    return 'Text'
}

function Invoke-HtmlDecodedLineAnonymization {
    param([string]$Line, $Context)

    if ([string]::IsNullOrEmpty($Line)) { return $Line }
    $orig = $Line

    $Line = Invoke-LineAnonymization -Line $Line -Context $Context
    $beforeExtra = $Line

    $Line = Invoke-SafeRegexReplace -Line $Line -Pattern $Script:RxHtmlAuthor -Evaluator {
        param($m, $l)
        return Register-AnonToken -Context $Context -OriginalValue $m.Groups[1].Value.Trim() -Category 'Anzeigename' -Prefix 'NAME' -Details 'Autor' -CountHit
    }

    $Line = Invoke-SafeRegexReplace -Line $Line -Pattern $Script:RxHtmlUserLink -Evaluator {
        param($m, $l)
        return Register-AnonToken -Context $Context -OriginalValue $m.Groups[1].Value.Trim() -Category 'Anzeigename' -Prefix 'NAME' -Details 'User-Link' -CountHit
    }

    $Line = Invoke-SafeRegexReplace -Line $Line -Pattern $Script:RxHtmlIdLink -Evaluator {
        param($m, $l)
        return Register-AnonToken -Context $Context -OriginalValue $m.Groups[1].Value.Trim() -Category 'Diagnose-ID' -Prefix 'ID' -Details 'Link-ID' -CaseSensitiveKey -CountHit
    }

    $Line = Invoke-SafeRegexReplace -Line $Line -Pattern $Script:RxHtmlDeviceLink -Evaluator {
        param($m, $l)
        return Register-AnonToken -Context $Context -OriginalValue $m.Groups[1].Value.Trim() -Category 'Trunk/Kunden-Header' -Prefix 'HDR' -Details 'Device/Route' -CountHit
    }

    $Line = Invoke-SafeRegexReplace -Line $Line -Pattern $Script:RxHtmlSourceLine -Evaluator {
        param($m, $l)
        $nameTok = Register-AnonToken -Context $Context -OriginalValue $m.Groups[2].Value.Trim() -Category 'Anzeigename' -Prefix 'NAME' -Details 'Source' -CountHit
        $numTok = Register-AnonToken -Context $Context -OriginalValue $m.Groups[4].Value -Category 'Rufnummer' -Prefix 'PHONE' -Details 'Source-Extension' -CaseSensitiveKey -CountHit
        return '{0}{1}{2}{3}' -f $m.Groups[1].Value, $nameTok, $m.Groups[3].Value, $numTok
    }

    $Line = Invoke-SafeRegexReplace -Line $Line -Pattern $Script:RxHtmlDisplayQuoted -Evaluator {
        param($m, $l)
        $q1 = if ($m.Groups[1].Success) { $m.Groups[1].Value } else { $m.Groups[4].Value }
        $val = if ($m.Groups[2].Success) { $m.Groups[2].Value.Trim() } else { $m.Groups[5].Value.Trim() }
        $q2 = if ($m.Groups[3].Success) { $m.Groups[3].Value } else { $m.Groups[6].Value }
        if ($Script:ProtectedTerms.Contains($val)) { return $m.Value }
        $tok = Register-AnonToken -Context $Context -OriginalValue $val -Category 'Anzeigename' -Prefix 'NAME' -CountHit
        return '{0}{1}{2}' -f $q1, $tok, $q2
    }

    $Line = Invoke-SafeRegexReplace -Line $Line -Pattern $Script:RxHtmlDeviceParen -Evaluator {
        param($m, $l)
        if ($m.Groups[1].Success) {
            return Register-AnonToken -Context $Context -OriginalValue $m.Groups[1].Value.Trim() -Category 'Trunk/Kunden-Header' -Prefix 'HDR' -Details 'Device' -CountHit
        }
        return Register-AnonToken -Context $Context -OriginalValue $m.Groups[2].Value.Trim() -Category 'Anzeigename' -Prefix 'NAME' -Details 'Invite-Caller' -CountHit
    }

    # Falls Invoke-LineAnonymization unveraendert war, aber HTML-Regeln gegriffen haben, Zaehler nachfuehren
    if (($beforeExtra -ceq $orig) -and ($Line -cne $beforeExtra)) {
        $Context.LinesModified++
    }
    return $Line
}

function Invoke-HtmlReportAnonymization {
    param([string]$SourceFile, [string]$DestHtmlFile, [string]$DestTextFile, $Context)

    $htmlText = [System.IO.File]::ReadAllText($SourceFile, [System.Text.Encoding]::UTF8)
    $rxB64 = [regex]::new("(?s)(window\.credPreloadedReport\s*=\s*')([A-Za-z0-9+/=\r\n]+)(')")
    $mB64 = $rxB64.Match($htmlText)
    if (-not $mB64.Success) {
        throw "Kein Base64-Diagnosebericht in HTML-Datei gefunden: $SourceFile"
    }

    $rawB64 = ($mB64.Groups[2].Value -replace '\s+', '')
    $decodedText = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($rawB64))
    $eol = if ($decodedText.Contains("`r`n")) { "`r`n" } else { "`n" }
    $decodedLines = if ($eol -eq "`r`n") { $decodedText -split "`r`n", -1 } else { $decodedText -split "`n", -1 }

    # Die aeussere HTML-Huelle (Viewer) enthaelt nur die Lade-Referenzen fuer CSS/JS/WASM
    # des Report-Viewers. Sie wird unveraendert uebernommen: wuerden diese URLs anonymisiert,
    # koennte der Browser den Viewer nicht mehr laden und die Datei waere nicht mehr lesbar.
    $outerHead = $htmlText.Substring(0, $mB64.Index)
    $outerTail = $htmlText.Substring($mB64.Index + $mB64.Length)

    # Pass 1: Hosts / FQDNs sammeln (nur im dekodierten Bericht)
    foreach ($dl in $decodedLines) {
        Find-HostCandidatesInLine -Line $dl -Context $Context
    }

    # Pass 2: Dekodierten Bericht & aeussere HTML-Zeilen anonymisieren
    $maskedLines = [System.Collections.Generic.List[string]]::new($decodedLines.Length)
    $plainLines = [System.Collections.Generic.List[string]]::new($decodedLines.Length)
    foreach ($dl in $decodedLines) {
        $Context.LinesProcessed++
        $masked = Invoke-HtmlDecodedLineAnonymization -Line $dl -Context $Context
        $maskedLines.Add($masked)

        $clean = $masked -replace '(?i)<br\s*/?>', ''
        $clean = [regex]::Replace($clean, '(?i)<a\b[^>]*>([^<]*)</a>', '$1')
        $clean = $clean -replace '(?i)</?pre>', ''
        $clean = [System.Net.WebUtility]::HtmlDecode($clean)
        $plainLines.Add($clean)
    }

    $maskedDecoded = ($maskedLines -join $eol)
    $newB64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($maskedDecoded))

    $finalHtml = $outerHead + $mB64.Groups[1].Value + $newB64 + $mB64.Groups[3].Value + $outerTail

    [System.IO.File]::WriteAllText($DestHtmlFile, $finalHtml, [System.Text.UTF8Encoding]::new($false))
    [System.IO.File]::WriteAllText($DestTextFile, ($plainLines -join "`r`n"), [System.Text.UTF8Encoding]::new($false))
}

function Invoke-PcapFileAnonymization {
    param([string]$SourceFile, [string]$DestFile, $Context)

    $raw = [System.IO.File]::ReadAllBytes($SourceFile)
    if ($raw.Length -lt 24) { throw "Ungueltige PCAP-Datei (zu kurz): $SourceFile" }

    $littleEndian = ($raw[0] -eq 0xD4 -or $raw[0] -eq 0x4D)
    $linkType = [int](Read-UInt32Order $raw 20 $littleEndian)

    # Pass 1: Hostnames / FQDNs in Klartext-Payloads einsammeln
    $pos = 24
    while ($pos + 16 -le $raw.Length) {
        $inclLen = [int](Read-UInt32Order $raw ($pos + 8) $littleEndian)
        $pos += 16
        if ($inclLen -lt 0 -or $pos + $inclLen -gt $raw.Length) { break }
        $pkt = [byte[]]::new($inclLen)
        [Array]::Copy($raw, $pos, $pkt, 0, $inclLen)
        Invoke-PacketPass1 $pkt $linkType $Context
        $pos += $inclLen
    }

    # Pass 2: Pakete anonymisieren und schreiben
    $out = [System.IO.File]::Create($DestFile)
    try {
        $out.Write($raw, 0, 24)
        $pos = 24
        while ($pos + 16 -le $raw.Length) {
            $hdr = [byte[]]::new(16)
            [Array]::Copy($raw, $pos, $hdr, 0, 16)
            $inclLen = [int](Read-UInt32Order $hdr 8 $littleEndian)
            $origLen = [int](Read-UInt32Order $hdr 12 $littleEndian)
            $pos += 16
            if ($inclLen -lt 0 -or $pos + $inclLen -gt $raw.Length) { break }

            $pkt = [byte[]]::new($inclLen)
            [Array]::Copy($raw, $pos, $pkt, 0, $inclLen)
            $pos += $inclLen

            $newPkt = Invoke-PacketPass2 $pkt $linkType $Context
            $delta = $newPkt.Length - $inclLen
            if ($delta -ne 0) {
                Write-UInt32Order $hdr 8 ([uint32]$newPkt.Length) $littleEndian
                Write-UInt32Order $hdr 12 ([uint32][Math]::Max($newPkt.Length, $origLen + $delta)) $littleEndian
            }
            $out.Write($hdr, 0, 16)
            $out.Write($newPkt, 0, $newPkt.Length)
        }
    }
    finally {
        $out.Dispose()
    }
}

function Invoke-PcapNgFileAnonymization {
    param([string]$SourceFile, [string]$DestFile, $Context)

    $raw = [System.IO.File]::ReadAllBytes($SourceFile)
    $ifaces = [System.Collections.Generic.List[int]]::new()

    # Pass 1: Interfaces und Host-Kandidaten sammeln
    $littleEndian = $true
    $pos = 0
    while ($pos + 12 -le $raw.Length) {
        if ($raw[$pos] -eq 0x0A -and $raw[$pos + 1] -eq 0x0D -and $raw[$pos + 2] -eq 0x0D -and $raw[$pos + 3] -eq 0x0A) {
            $littleEndian = ($raw[$pos + 8] -eq 0x4D)
            $ifaces.Clear()
        }
        $blockType = Read-UInt32Order $raw $pos $littleEndian
        $blockLen = [int](Read-UInt32Order $raw ($pos + 4) $littleEndian)
        if ($blockLen -lt 12 -or $pos + $blockLen -gt $raw.Length) { break }

        if ($blockType -eq 1 -and $blockLen -ge 20) {
            $lt = Read-UInt16Order $raw ($pos + 8) $littleEndian
            $ifaces.Add($lt)
        }
        elseif ($blockType -eq 6 -and $blockLen -ge 32) {
            $ifaceId = [int](Read-UInt32Order $raw ($pos + 8) $littleEndian)
            $capLen = [int](Read-UInt32Order $raw ($pos + 20) $littleEndian)
            if ($capLen -ge 0 -and ($pos + 28 + $capLen) -le ($pos + $blockLen - 4)) {
                $lt = if ($ifaceId -lt $ifaces.Count) { $ifaces[$ifaceId] } else { 1 }
                $pkt = [byte[]]::new($capLen)
                [Array]::Copy($raw, $pos + 28, $pkt, 0, $capLen)
                Invoke-PacketPass1 $pkt $lt $Context
            }
        }
        elseif ($blockType -eq 3 -and $blockLen -ge 16) {
            $origLen = [int](Read-UInt32Order $raw ($pos + 8) $littleEndian)
            $capLen = [Math]::Min($origLen, $blockLen - 16)
            if ($capLen -gt 0) {
                $lt = if ($ifaces.Count -gt 0) { $ifaces[0] } else { 1 }
                $pkt = [byte[]]::new($capLen)
                [Array]::Copy($raw, $pos + 12, $pkt, 0, $capLen)
                Invoke-PacketPass1 $pkt $lt $Context
            }
        }
        $pos += $blockLen
    }

    # Pass 2: Bloecke anonymisieren und schreiben
    $out = [System.IO.File]::Create($DestFile)
    try {
        $ifaces.Clear()
        $littleEndian = $true
        $pos = 0
        while ($pos + 12 -le $raw.Length) {
            if ($raw[$pos] -eq 0x0A -and $raw[$pos + 1] -eq 0x0D -and $raw[$pos + 2] -eq 0x0D -and $raw[$pos + 3] -eq 0x0A) {
                $littleEndian = ($raw[$pos + 8] -eq 0x4D)
                $ifaces.Clear()
            }
            $blockType = Read-UInt32Order $raw $pos $littleEndian
            $blockLen = [int](Read-UInt32Order $raw ($pos + 4) $littleEndian)
            if ($blockLen -lt 12 -or $pos + $blockLen -gt $raw.Length) { break }

            if ($blockType -eq 4) {
                # Name Resolution Block (NRB) entfernen, um DNS/Host-Cache nicht zu leaken
                $Context.NrbBlocksRemoved++
                $pos += $blockLen
                continue
            }

            if ($blockType -eq 1 -and $blockLen -ge 20) {
                $lt = Read-UInt16Order $raw ($pos + 8) $littleEndian
                $ifaces.Add($lt)
                $out.Write($raw, $pos, $blockLen)
            }
            elseif ($blockType -eq 6 -and $blockLen -ge 32) {
                $ifaceId = [int](Read-UInt32Order $raw ($pos + 8) $littleEndian)
                $capLen = [int](Read-UInt32Order $raw ($pos + 20) $littleEndian)
                $origLen = [int](Read-UInt32Order $raw ($pos + 24) $littleEndian)
                $oldPadded = $capLen + ((4 - ($capLen % 4)) % 4)
                $optStart = $pos + 28 + $oldPadded
                $optLen = ($pos + $blockLen - 4) - $optStart
                if ($optLen -lt 0) { $optLen = 0 }

                $lt = if ($ifaceId -lt $ifaces.Count) { $ifaces[$ifaceId] } else { 1 }
                $pkt = [byte[]]::new($capLen)
                [Array]::Copy($raw, $pos + 28, $pkt, 0, $capLen)
                $newPkt = Invoke-PacketPass2 $pkt $lt $Context

                $newPad = (4 - ($newPkt.Length % 4)) % 4
                $newBlockLen = 32 + $newPkt.Length + $newPad + $optLen
                $blockBuf = [byte[]]::new($newBlockLen)

                # Block-Header (8B) + EPB-Felder (20B) kopieren
                [Array]::Copy($raw, $pos, $blockBuf, 0, 28)
                $delta = $newPkt.Length - $capLen
                Write-UInt32Order $blockBuf 4 ([uint32]$newBlockLen) $littleEndian
                Write-UInt32Order $blockBuf 20 ([uint32]$newPkt.Length) $littleEndian
                if ($delta -ne 0) {
                    Write-UInt32Order $blockBuf 24 ([uint32][Math]::Max($newPkt.Length, $origLen + $delta)) $littleEndian
                }
                [Array]::Copy($newPkt, 0, $blockBuf, 28, $newPkt.Length)
                if ($optLen -gt 0) {
                    [Array]::Copy($raw, $optStart, $blockBuf, 28 + $newPkt.Length + $newPad, $optLen)
                }
                Write-UInt32Order $blockBuf ($newBlockLen - 4) ([uint32]$newBlockLen) $littleEndian
                $out.Write($blockBuf, 0, $newBlockLen)
            }
            elseif ($blockType -eq 3 -and $blockLen -ge 16) {
                $origLen = [int](Read-UInt32Order $raw ($pos + 8) $littleEndian)
                $capLen = [Math]::Min($origLen, $blockLen - 16)
                $lt = if ($ifaces.Count -gt 0) { $ifaces[0] } else { 1 }
                $pkt = [byte[]]::new($capLen)
                [Array]::Copy($raw, $pos + 12, $pkt, 0, $capLen)
                $newPkt = Invoke-PacketPass2 $pkt $lt $Context

                $newPad = (4 - ($newPkt.Length % 4)) % 4
                $newBlockLen = 16 + $newPkt.Length + $newPad
                $blockBuf = [byte[]]::new($newBlockLen)
                [Array]::Copy($raw, $pos, $blockBuf, 0, 12)
                Write-UInt32Order $blockBuf 4 ([uint32]$newBlockLen) $littleEndian
                Write-UInt32Order $blockBuf 8 ([uint32]([Math]::Max($newPkt.Length, $origLen + ($newPkt.Length - $capLen)))) $littleEndian
                [Array]::Copy($newPkt, 0, $blockBuf, 12, $newPkt.Length)
                Write-UInt32Order $blockBuf ($newBlockLen - 4) ([uint32]$newBlockLen) $littleEndian
                $out.Write($blockBuf, 0, $newBlockLen)
            }
            else {
                $out.Write($raw, $pos, $blockLen)
            }

            $pos += $blockLen
        }
    }
    finally {
        $out.Dispose()
    }
}

function Resolve-DatedOutputFolderName {
    <# Erstellt den Ordnernamen <yyyy-MM-dd>_<Name> bzw. <yyyy-MM-dd>_<HH-mm-ss> bei leerer Eingabe. #>
    param([string]$CustomName)

    $datePart = Get-Date -Format 'yyyy-MM-dd'
    $timePart = Get-Date -Format 'HH-mm-ss'

    if ([string]::IsNullOrWhiteSpace($CustomName)) {
        return "${datePart}_${timePart}"
    }

    $sanitized = ($CustomName.Trim() -replace '[\\/:*?"<>|]', '_')
    if ([string]::IsNullOrWhiteSpace($sanitized)) {
        return "${datePart}_${timePart}"
    }
    if ($sanitized -match '^\d{4}-\d{2}-\d{2}') {
        return $sanitized
    }
    return "${datePart}_${sanitized}"
}

function Invoke-FileAnonymization {
    param(
        [Parameter(Mandatory)][string]$InputFile,
        [string[]]$UserKeywords,
        [string]$TargetDir,
        [string]$SubfolderName,
        [bool]$SkipSubfolder,
        [bool]$KeepMicrosoftDomains,
        [string]$RequestedMode = 'Auto',
        [switch]$IsNonInteractive
    )

    $resolved = (Resolve-Path -LiteralPath $InputFile).Path
    $baseDir = if ([string]::IsNullOrWhiteSpace($TargetDir)) { [System.IO.Path]::GetDirectoryName($resolved) } else { $TargetDir }
    $dir = if ($SkipSubfolder -or [string]::IsNullOrWhiteSpace($SubfolderName)) {
        $baseDir
    }
    else {
        Join-Path $baseDir $SubfolderName
    }
    if (-not (Test-Path -LiteralPath $dir)) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
    }

    $baseName = [System.IO.Path]::GetFileNameWithoutExtension($resolved)
    $ext = [System.IO.Path]::GetExtension($resolved)
    if ([string]::IsNullOrWhiteSpace($ext)) { $ext = '.log' }

    $detected = Get-DetectedFileType -FilePath $resolved
    $effectiveType = $detected
    if ($RequestedMode -eq 'Syslog') {
        $effectiveType = 'Text'
    }
    elseif ($RequestedMode -eq 'Pcap') {
        if ($detected -ne 'Pcap' -and $detected -ne 'PcapNg') {
            throw "Modus 'Pcap' gewaehlt, aber kein gueltiger PCAP/PCAPNG-Header gefunden: $resolved"
        }
        $effectiveType = $detected
    }
    elseif ($detected -eq 'UnknownBinary') {
        if ($IsNonInteractive) {
            throw "Unbekanntes Binaerformat erkannt (kein gueltiger PCAP/PCAPNG-Header): $resolved"
        }
        Write-Host ''
        Write-Host "WARNUNG: '$resolved' scheint eine Binaerdatei zu sein, aber kein gueltiger PCAP/PCAPNG-Header wurde erkannt." -ForegroundColor Yellow
        $choice = Read-Host 'Trotzdem als [T]ext-Syslog verarbeiten oder [A]bbrechen? (T/A)'
        if ($choice -imatch '^t') {
            $effectiveType = 'Text'
        }
        else {
            throw 'Verarbeitung vom Benutzer abgebrochen.'
        }
    }

    $isPcap = ($effectiveType -eq 'Pcap' -or $effectiveType -eq 'PcapNg')
    $anonFile = Join-Path $dir ("{0}_anonymized{1}" -f $baseName, $ext)
    $decodedTextFile = if ($effectiveType -eq 'HtmlReport') { Join-Path $dir ("{0}_anonymized.txt" -f $baseName) } else { '' }
    $csvFile = Join-Path $dir ("{0}_mapping.csv" -f $baseName)
    $reportFile = Join-Path $dir ("{0}_report.md" -f $baseName)

    $ctx = New-AnonymizerContext -UserKeywords $UserKeywords -KeepMicrosoftDomains $KeepMicrosoftDomains -PcapMode $isPcap
    Add-Member -InputObject $ctx -MemberType NoteProperty -Name 'DecodedTextFile' -Value $decodedTextFile
    $ctx.DetectedFormat = switch ($effectiveType) {
        'Pcap'       { 'PCAP (libpcap)' }
        'PcapNg'     { 'PCAPNG (Wireshark NextGen)' }
        'HtmlReport' { 'HTML/Base64-Diagnosebericht' }
        default      { 'Text-Syslog' }
    }

    if ($effectiveType -eq 'Pcap') {
        Invoke-PcapFileAnonymization -SourceFile $resolved -DestFile $anonFile -Context $ctx
    }
    elseif ($effectiveType -eq 'PcapNg') {
        Invoke-PcapNgFileAnonymization -SourceFile $resolved -DestFile $anonFile -Context $ctx
    }
    elseif ($effectiveType -eq 'HtmlReport') {
        Invoke-HtmlReportAnonymization -SourceFile $resolved -DestHtmlFile $anonFile -DestTextFile $decodedTextFile -Context $ctx
    }
    else {
        # Pass 1: Hostnames und FQDN-Host-Labels einsammeln
        $reader1 = [System.IO.StreamReader]::new($resolved, [System.Text.Encoding]::UTF8, $true)
        try {
            while ($null -ne ($line = $reader1.ReadLine())) {
                Find-HostCandidatesInLine -Line $line -Context $ctx
            }
        }
        finally {
            $reader1.Dispose()
        }

        # Pass 2: Zeilenweise anonymisieren
        $reader2 = [System.IO.StreamReader]::new($resolved, [System.Text.Encoding]::UTF8, $true)
        $writer = [System.IO.StreamWriter]::new($anonFile, $false, [System.Text.UTF8Encoding]::new($false))
        try {
            while ($null -ne ($line = $reader2.ReadLine())) {
                $ctx.LinesProcessed++
                $masked = Invoke-LineAnonymization -Line $line -Context $ctx
                $writer.WriteLine($masked)
            }
        }
        finally {
            $writer.Dispose()
            $reader2.Dispose()
        }
    }

    Export-MappingCsv -CsvPath $csvFile -Context $ctx
    Export-MarkdownReport -ReportPath $reportFile -SourceFile $resolved -AnonymizedFile $anonFile -CsvFile $csvFile -Context $ctx

    return [PSCustomObject]@{
        SourceFile     = $resolved
        AnonymizedFile = $anonFile
        CsvFile        = $csvFile
        ReportFile     = $reportFile
        Context        = $ctx
    }
}

# --- Einstiegspunkt ---
$inputFiles = [System.Collections.Generic.List[string]]::new()
foreach ($pList in @($Path, $ExtraPaths)) {
    if ($pList) {
        foreach ($p in $pList) {
            $clean = $p.Trim().Trim('"').Trim("'")
            if (-not [string]::IsNullOrWhiteSpace($clean)) {
                $inputFiles.Add($clean)
            }
        }
    }
}

if ($inputFiles.Count -eq 0) {
    if ($NonInteractive) {
        throw 'Keine Eingabedatei angegeben.'
    }
    Write-Host ("=== log-anonymizer v{0} (AudioCodes SBC Syslog & PCAP) ===" -f $Script:ScriptVersion) -ForegroundColor Cyan
    $rawPath = Read-Host 'Bitte Pfad zur Syslog- oder PCAP-Datei eingeben (oder Datei hier in das Fenster ziehen)'
    $cleanPath = $rawPath.Trim().Trim('"').Trim("'")
    if ([string]::IsNullOrWhiteSpace($cleanPath)) {
        throw 'Keine Datei angegeben. Abbruch.'
    }
    $inputFiles.Add($cleanPath)
}

foreach ($f in $inputFiles) {
    if (-not (Test-Path -LiteralPath $f -PathType Leaf)) {
        throw "Datei nicht gefunden: $f"
    }
}

$parsedKeywords = [System.Collections.Generic.List[string]]::new()
if ($Keywords) {
    foreach ($k in $Keywords) {
        foreach ($part in ($k -split '[,;]')) {
            $t = $part.Trim()
            if (-not [string]::IsNullOrWhiteSpace($t)) { $parsedKeywords.Add($t) }
        }
    }
}

if (-not $NonInteractive -and (-not $PSBoundParameters.ContainsKey('Keywords'))) {
    Write-Host ''
    Write-Host 'Moechtest du zusaetzliche Schlagwoerter angeben (z.B. Firmenname, Standort, Projekt, Kundenname)?' -ForegroundColor Yellow
    Write-Host 'Hinweis: Suche ist nicht case-sensitive; moegliche Abkuerzungen werden automatisch mitberuecksichtigt.' -ForegroundColor DarkGray
    $kwInput = Read-Host 'Schlagwoerter (kommagetrennt, oder Enter zum Ueberspringen)'
    if (-not [string]::IsNullOrWhiteSpace($kwInput)) {
        foreach ($part in ($kwInput -split '[,;]')) {
            $t = $part.Trim()
            if (-not [string]::IsNullOrWhiteSpace($t)) { $parsedKeywords.Add($t) }
        }
    }
}

$keepMicrosoft = $false
if ($PSBoundParameters.ContainsKey('PreserveMicrosoftDomains')) {
    $keepMicrosoft = [bool]$PreserveMicrosoftDomains
}
elseif ($PSBoundParameters.ContainsKey('AnonymizeMicrosoftAddresses')) {
    $keepMicrosoft = -not [bool]$AnonymizeMicrosoftAddresses
}
elseif (-not $NonInteractive) {
    Write-Host ''
    Write-Host 'Sollen Microsoft (Teams) Adressen anonymisiert werden?' -ForegroundColor Yellow
    Write-Host 'Betrifft globale Teams-Adressen wie pstnhub.microsoft.com, teams.microsoft.com, 52.112.0.0/14, 52.120.0.0/14.' -ForegroundColor DarkGray
    Write-Host 'Hinweis: Kundenspezifische Domains (*.onmicrosoft.com) werden immer anonymisiert.' -ForegroundColor DarkGray
    $msChoice = Read-Host 'Microsoft-Adressen anonymisieren? [j/N] (Enter/N = lesbar lassen, J = anonymisieren)'
    $keepMicrosoft = -not ($msChoice -imatch '^(j|ja|y|yes)$')
}

$resolvedOutputFolderName = ''
if (-not $NoSubfolder) {
    if ($PSBoundParameters.ContainsKey('OutputName')) {
        $resolvedOutputFolderName = Resolve-DatedOutputFolderName -CustomName $OutputName
    }
    elseif ($NonInteractive) {
        $resolvedOutputFolderName = Resolve-DatedOutputFolderName -CustomName ''
    }
    else {
        $datePreview = Get-Date -Format 'yyyy-MM-dd'
        Write-Host ''
        Write-Host "Name fuer den Ausgabe-Ordner? (wird als '${datePreview}_<Name>' erstellt)" -ForegroundColor Yellow
        $folderInput = Read-Host 'Ordnername (Enter fuer nur Datum + Uhrzeit)'
        $resolvedOutputFolderName = Resolve-DatedOutputFolderName -CustomName $folderInput
    }
}

foreach ($file in $inputFiles) {
    Write-Host ''
    Write-Host "Anonymisiere: $file ..." -ForegroundColor Cyan
    $res = Invoke-FileAnonymization `
        -InputFile $file `
        -UserKeywords @($parsedKeywords) `
        -TargetDir $OutputDir `
        -SubfolderName $resolvedOutputFolderName `
        -SkipSubfolder ([bool]$NoSubfolder) `
        -KeepMicrosoftDomains $keepMicrosoft `
        -RequestedMode $Mode `
        -IsNonInteractive:([bool]$NonInteractive)

    $c = $res.Context
    Write-Host ''
    Write-Host '=== SUMMARY ===' -ForegroundColor Green
    Write-Host ("Script-Version          : v{0}" -f $Script:ScriptVersion)
    Write-Host ("Erkanntes Format        : {0}" -f $c.DetectedFormat)
    Write-Host ("Microsoft-Adressen      : {0}" -f $(if ($c.KeepMicrosoftDomains) { 'Lesbar belassen' } else { 'Anonymisiert' }))
    if ($c.PcapMode) {
        Write-Host ("Verarbeitete Pakete     : {0}" -f $c.PacketsProcessed)
        Write-Host ("Geaenderte Pakete       : {0}" -f $c.PacketsModified)
        Write-Host ("Text/SIP-Payloads       : {0}" -f $c.PacketsTextAnonymized)
        if ($c.NrbBlocksRemoved -gt 0) {
            Write-Host ("Entfernte NRB-Bloecke   : {0}" -f $c.NrbBlocksRemoved)
        }
    }
    else {
        Write-Host ("Verarbeitete Zeilen     : {0}" -f $c.LinesProcessed)
        Write-Host ("Geaenderte Zeilen       : {0}" -f $c.LinesModified)
    }
    Write-Host ("Eindeutige Platzhalter  : {0}" -f $c.MappingRecords.Count)
    Write-Host ("Ersetzungen gesamt      : {0}" -f $c.TotalReplacements)

    if ($c.MappingRecords.Count -gt 0) {
        Write-Host ''
        Write-Host 'Aufschluesselung nach Kategorie:' -ForegroundColor Gray
        foreach ($grp in ($c.MappingRecords | Group-Object Category | Sort-Object Name)) {
            $hitsSum = ($grp.Group | Measure-Object -Property Hits -Sum).Sum
            Write-Host ("  - {0,-22}: {1,4} eindeutig / {2,5} Treffer" -f $grp.Name, $grp.Count, $hitsSum)
        }
    }

    if ($c.AnticipatedSummary.Count -gt 0) {
        Write-Host ''
        Write-Host 'Antizipierte Abkuerzungen / Varianten:' -ForegroundColor Gray
        foreach ($kwItem in $c.AnticipatedSummary) {
            $listText = if ($kwItem.Anticipated.Count -gt 0) { $kwItem.Anticipated -join ', ' } else { '(keine weiteren)' }
            Write-Host ("  - {0} -> {1}" -f $kwItem.Keyword, $listText)
        }
    }

    Write-Host ''
    Write-Host 'Erzeugte Dateien:' -ForegroundColor Cyan
    Write-Host ("  [Output]  {0}" -f $res.AnonymizedFile)
    if ($c.DecodedTextFile) {
        Write-Host ("  [Klartext]{0}" -f $c.DecodedTextFile)
    }
    Write-Host ("  [Excel]   {0}" -f $res.CsvFile)
    Write-Host ("  [Report]  {0}" -f $res.ReportFile)
}
