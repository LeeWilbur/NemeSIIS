<#
.SYNOPSIS
    NemesIIS (CVE-2026-142748) compromise assessment for IIS / ASP.NET Framework hosts.

.DESCRIPTION
    Read-only hunt that correlates IIS W3C logs, HTTP.sys HTTPERR logs, ASP.NET code-generation
    artifacts, Security 4663/4688, Sysmon 1/11/23, process, file and network telemetry into a
    weighted likelihood-of-infection verdict.

    Runs in two passes. The fast pass (P1-P5: IIS and HTTPERR requests, Windows temp artifacts,
    processes, network) finishes with a preliminary verdict of SYSTEM IS INFECTED or NO INITIAL
    STRONG SIGNS OF INFECTION. The in-depth pass (D1-D8: event logs, compiler artifacts, file
    correlation, recursive implant scan, persistence, machine keys) then runs the checks that
    need event logs, hashing or recursive walks. No check runs twice.

    Request evidence (IIS/HTTPERR) is treated as ATTEMPT only. Host evidence (process, file,
    compiler artifact, carrier read, network) is what drives the infection verdict.

    Sources: Blackpoint Cyber APG, Huntress, Microsoft MSRC, CISA KEV, Rapid7, Sophos,
    SentinelOne, Palo Alto Unit 42, Cisco Talos, Elastic Security Labs, SANS ISC, CERT-EU.

.PARAMETER LogPaths
    IIS W3C log roots. The default is a seed: every <logFile directory> in applicationHost.config,
    including per-site overrides, is added automatically.

.PARAMETER SinceDate
    Earliest date to hunt. Defaults to 2026-12-08 (patch release, first exploitation).

.PARAMETER LogSince
    Do not open IIS logs older than this date, judged from the u_exYYMMDD.log filename. Defaults
    to 2026-11-01. The hunt window still governs which requests count as findings.

.PARAMETER FileSince
    Files older than this are not inspected at all - not read, hashed or reported. Defaults to
    2026-11-01, the earliest possible drop date for this campaign. Applies to payload artifacts,
    compiler output, web shell heuristics and file correlation.

.PARAMETER Role
    Server role: Auto (default), Exchange, RDGateway or IIS. Auto detects the role from installed
    registry keys, RpcProxy and the discovered web roots. The role changes how expected platform
    behaviour is scored: Exchange Control Panel and OWA run Exchange cmdlets through powershell.exe
    children of w3wp.exe, RD Gateway writes RAS session files into Windows\Temp, and both update
    their own web pages during patching.

.PARAMETER SkipDeep
    Run only the fast pass and the patch check. Useful for a first look across many servers;
    the verdict then covers fast checks only.

.PARAMETER FullDiskScan
    Also walk every fixed drive for known payload filenames. Slow; targeted paths are covered by default.

.EXAMPLE
    powershell.exe -ExecutionPolicy Bypass -File .\NemesIIS-Hunt.ps1 -DaysBack 7

.EXAMPLE
    powershell.exe -ExecutionPolicy Bypass -File .\NemesIIS-Hunt.ps1 -SkipDeep -LogSince 2026-12-01

.EXAMPLE
    powershell.exe -ExecutionPolicy Bypass -File .\NemesIIS-Hunt.ps1 -DaysBack 60 -LogSince 2026-10-01 -FileSince 2026-10-01

.NOTES
    Version 5.6.0 - 2026-12-10
    v5.6.0  Adds the two request-level markers that the published chain needs: decoded length over
            259 characters and a cookieless session token in the path, reported separately and as
            a full-shape HIGH when both appear with payload syntax. Adds the compile-then-shell
            sequence: a vbc.exe compile followed within 180s by cmd/powershell from w3wp.exe.
    v5.5.0  Role awareness for Exchange, RD Gateway and plain IIS. Exchange w3wp children that run
            Exchange cmdlets are expected and score 3 instead of 35; RD Gateway RAS session files
            are ignored by time correlation; vendor web roots (RDWeb, RpcProxy, Exchange
            ClientAccess/FrontEnd) need three execution primitives and no longer produce age-only
            findings. -Role overrides detection.
    v5.4.0  Fixes found on a Windows Server 2019 RD Gateway. The OS build is carried as a separate
            number: [version]"17763.9623" reports Build as -1, so the iis2bleed fixed-build table
            and the Server 2016 special case never matched. Compiled-assembly checks require a
            payload-specific string; generic .NET type names are reported at zero weight. Time
            correlation ignores files inside a burst of more than six requests, and the OS-owned
            RDWeb / RpcProxy roots no longer produce age-only findings.
    v5.3.0  Files dated before -FileSince (default 2026-11-01) are never opened, hashed or
            reported. Replaced -Include with an explicit name filter: on Windows PowerShell 5.1
            -Include with -LiteralPath can return every file in the tree, which produced false
            TDGate / web shell hits against unrelated system files.
    v5.2.1  Discovery reads per-site <logFile directory> overrides as well as siteDefaults, lists
            the roots and log paths it will scan, and warns loudly instead of silently falling back
            when IIS configuration cannot be read.
    v5.2.0  Two-pass execution with a preliminary verdict after the fast checks. IIS log files are
            filtered by the date in their filename (-LogSince, default 2026-11-01) instead of being
            opened wholesale, and lines outside the hunt window are skipped while reading.
    v5.1.0  Section 7 artifacts are now scored only when their timestamps fall inside the
            incident window; name-only matches in older files carry no weight. nw.exe / .dsync_rs.cache require hash or embedded strings
            for HIGH. Adds a creation-after-write timestamp anomaly check (timestomp).
    Read-only. Writes only its own report files to -OutputDir.
#>
[CmdletBinding()]
param(
    [string[]]$LogPaths = @("$env:SystemDrive\inetpub\logs\LogFiles"),
    [string]$HttpErrPath = "$env:SystemRoot\System32\LogFiles\HTTPERR",
    [string[]]$WebRoots = @("C:\inetpub\wwwroot"),   # seed only; IIS physical paths are added
    [int]$DaysBack = 30,
    [datetime]$SinceDate = [datetime]::Parse("2026-12-08", [Globalization.CultureInfo]::InvariantCulture),
    [datetime]$LogSince = [datetime]::Parse("2026-11-01", [Globalization.CultureInfo]::InvariantCulture),
    [datetime]$FileSince = [datetime]::Parse("2026-11-01", [Globalization.CultureInfo]::InvariantCulture),
    [ValidateSet("Auto","Exchange","RDGateway","IIS")]
    [string]$Role = "Auto",
    [switch]$SkipDeep,
    [int]$CorrelationSeconds = 120,
    [string]$OutputDir = "C:\Temp",
    [switch]$FullDiskScan,
    [switch]$SkipPowerShellPrompt
)

$ErrorActionPreference = "SilentlyContinue"
$Script:Version = "5.6.0"

if (-not $SkipPowerShellPrompt) {
    Write-Host "WARNING: close all other PowerShell windows before continuing." -ForegroundColor Yellow
    Write-Host "         Any other PowerShell instance found will be reported." -ForegroundColor Yellow
    [void](Read-Host "Press Enter to continue, or Ctrl+C to abort")
}

if (-not (Test-Path -LiteralPath $OutputDir)) { New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null }
$Stamp    = Get-Date -Format "yyyyMMdd-HHmmss"
$BaseName = "NemesIIS-Hunt_${env:COMPUTERNAME}_$Stamp"
$CsvPath      = Join-Path $OutputDir "$BaseName.csv"
$EvidencePath = Join-Path $OutputDir "${BaseName}_LogEvidence.csv"
$TxtPath      = Join-Path $OutputDir "$BaseName.txt"

$Findings      = New-Object System.Collections.Generic.List[object]
$PatchResults  = New-Object System.Collections.Generic.List[object]
$ExploitRequests = New-Object System.Collections.Generic.List[object]
$CarrierHits = 0          # set by the 4663 check; defaulted so -SkipDeep still prints a summary
$RunDeep = -not $SkipDeep

$WindowStart = (Get-Date).AddDays(-$DaysBack)
if ($SinceDate -lt $WindowStart) { $WindowStart = $SinceDate }
$StartTime = $WindowStart
# Nothing dated before this is opened, hashed or reported as an indicator. Applies to payload
# artifacts, compiler output, web shell heuristics and file correlation. Pass -FileSince to look
# further back; -DaysBack only widens the log window.
$FileCut = $FileSince

$IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $IsAdmin) { Write-Warning "Not running as administrator. Log, event and process checks will be incomplete." }

# ---------------------------------------------------------------------------------------------
# Reference data
# ---------------------------------------------------------------------------------------------
# Addresses correlated with successful or attempted NemesIIS exploitation (Blackpoint, Huntress,
# Recon InfoSec, Field Effect). Vendors warn IP lists age quickly, so hits are MEDIUM unless
# paired with host evidence.
$BadIps = @(
    "23.95.230.28","23.154.136.177","23.157.88.31","23.166.88.228","38.91.106.5","38.99.82.151",
    "38.107.226.234","38.114.123.5","38.143.66.60","64.227.158.5","67.220.72.79","67.220.73.34",
    "67.220.85.202","129.226.91.205","134.209.196.5","134.209.214.41","137.184.195.44",
    "138.197.154.169","143.110.248.102","149.104.111.71","159.65.90.60","159.223.33.120",
    "162.243.114.228","169.197.142.15","178.62.196.82","178.128.46.165","180.102.245.171",
    "203.55.81.2","211.167.32.172","211.167.38.218","211.167.38.226","211.167.49.15",
    "211.167.49.80","216.36.117.81","38.102.85.181","45.39.198.18"
)
$BadDomains = @(
    "888317.xyz","td-pool-01.f1push-eino.workers.dev","kaquanhao.oss-cn-hongkong.aliyuncs.com",
    "c05.45-39-198-18.sslip.io","sslip.io","moneroocean.stream","moneroocean.pool"
)

# TDGate (Rust RAT / tunnelling implant) delivered via NemesIIS.
$TdGateHash    = "F004643FE2538EAE4051661E0A567498D46C81C934BF0E0A8EA2ED454E39CC41"
$TdGateStrings = @("td-enc-v1","td-gate.local","td-tun.local","888317.xyz","Dadian1000")

# Marker family: NEMESIIS-RCE, NEMESIIShosak00..03, NEMESIIS<hex>, __NEM_
$MarkerRegex = 'NEMESIIS-RCE:|NEMESIIShosak\d{2}|NEMESIIS[0-9a-f]{6,}|__NEM_'
$BadCmdRegex = "td-gate|td-tun|888317\.xyz|$MarkerRegex"

# Post-exploitation command patterns (Huntress, Rapid7, Blackpoint, Recon InfoSec).
$CmdRegex = "$MarkerRegex" +
    "|findstr.*(machineKey|AWS_ACCESS_KEY_ID|connectionString|EncryptionKey|DecryptionKey)" +
    "|AutoGenKeys|reg(\.exe)? query .*ASP\.NET" +
    "|whoami /user|set /a \d{4,8}[-+]\d{1,8}" +
    "|o_[a-z0-9]{6}\.txt|KB\d{3,}\.tmp" +
    "|169\.254\.169\.254|metadata\.google\.internal|MSI_ENDPOINT" +
    "|GodPotato|gp\.exe|install\.ps1|Invoke-ConPtyShell|nm-helper"

# .NET Framework December 2026 updates (CVE-2026-142748).
$NetKbs = @("KB5134786","KB5137282","KB5137284","KB5137285","KB5137287","KB5137288",
            "KB5137289","KB5137290","KB5137295","KB5137297","KB5137299","KB5138063")

# Fixed OS builds for iis2bleed (CVE-2026-145705). Server 2016 / 2012 are NOT listed by Microsoft.
$HttpSysFixByBuild = @{
    26100 = [version]"10.0.26100.34029"
    26200 = [version]"10.0.26200.10248"
    26300 = [version]"10.0.26300.10248"
    28000 = [version]"10.0.28000.3779"
    20348 = [version]"10.0.20348.6016"
    17763 = [version]"10.0.17763.9623"
    19044 = [version]"10.0.19044.7940"
    19045 = [version]"10.0.19045.7940"
}

$ExecExt  = @(".exe",".dll",".aspx",".ashx",".asmx",".asp",".cshtml",".ps1",".bat",".cmd",".vbs",
               ".js",".jsp",".php",".config",".cache",".scr",".msi",".hta",".sys",".tmp")
$NoiseExt = @(".log",".etl",".cab",".msp",".mui",".pf",".evtx",".edb")
$TrimChars = [char[]]@('"',"'",'.',',',')',']','}',';',':')

# ---------------------------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------------------------
function Limit-Text {
    param([string]$Text, [int]$Max = 300)
    if ([string]::IsNullOrEmpty($Text)) { return "" }
    if ($Text.Length -le $Max) { return $Text }
    return $Text.Substring(0, $Max)
}

function Add-Finding {
    param(
        [string]$Check,
        [string]$Severity,
        [string]$Detail,
        [string]$Item,
        [string]$Category = "Host",
        [int]$Weight = -1
    )
    if ($Weight -lt 0) {
        switch ($Severity) {
            "HIGH"   { $Weight = 30 }
            "MEDIUM" { $Weight = 12 }
            default  { $Weight = 2 }
        }
    }
    $Findings.Add([pscustomobject]@{
        Time = (Get-Date).ToString("s"); Computer = $env:COMPUTERNAME; Category = $Category
        Severity = $Severity; Check = $Check; Item = $Item; Detail = $Detail; Weight = $Weight
    })
    $Color = switch ($Severity) { "HIGH" { "Red" } "MEDIUM" { "Yellow" } default { "Gray" } }
    Write-Host ("[{0}] {1}: {2} | {3}" -f $Severity, $Check, $Item, (Limit-Text $Detail 150)) -ForegroundColor $Color
}

function Get-IisLayout {
    # Reads IIS configuration so the hunt follows the server as configured, not a guess.
    # physicalPath can live on any drive (W:\Webs, D:\Apps\Portal) and logFile directory can be
    # overridden per site, so both are collected. Returns data only; the caller decides defaults.
    param([string]$ConfigPath)
    $Out = [pscustomobject]@{ Ok = $false; WebRoots = @(); LogDirs = @(); Sites = 0; Error = $null }
    if (-not $ConfigPath) { $Out.Error = "no configuration path"; return $Out }
    if (-not (Test-Path -LiteralPath $ConfigPath)) { $Out.Error = "not found: $ConfigPath"; return $Out }
    try {
        $Xml = [xml](Get-Content -LiteralPath $ConfigPath -Raw -ErrorAction Stop)
    } catch {
        $Out.Error = "unreadable (run as administrator): $($_.Exception.Message)"
        return $Out
    }
    try {
        $Roots = New-Object System.Collections.Generic.List[string]
        foreach ($Vdir in $Xml.SelectNodes("//virtualDirectory")) {
            $Phys = [Environment]::ExpandEnvironmentVariables([string]$Vdir.physicalPath)
            if ($Phys) { $Roots.Add($Phys.TrimEnd('\')) }
        }
        $Logs = New-Object System.Collections.Generic.List[string]
        # siteDefaults plus each site's own <logFile directory="..."> override
        foreach ($Node in $Xml.SelectNodes("//siteDefaults/logFile | //site/logFile")) {
            if ($Node.directory) {
                $Dir = [Environment]::ExpandEnvironmentVariables([string]$Node.directory)
                if ($Dir) { $Logs.Add($Dir.TrimEnd('\')) }
            }
        }
        $Out.Sites    = @($Xml.SelectNodes("//site")).Count
        $Out.WebRoots = @($Roots | Select-Object -Unique)
        $Out.LogDirs  = @($Logs | Select-Object -Unique)
        $Out.Ok = $true
    } catch {
        $Out.Error = "parse failed: $($_.Exception.Message)"
    }
    return $Out
}

function Get-InfectionScore {
    # Weighted score: group findings by Check, take the strongest in each group, sum, cap 100.
    # Grouping stops a single noisy check from stacking its way to a false verdict.
    param($FindingList)
    $Groups = @($FindingList | Where-Object { $_.Category -eq "Host" -and $_.Weight -gt 0 } | Group-Object Check)
    $Total = 0
    foreach ($G in $Groups) { $Total += ($G.Group | Measure-Object -Property Weight -Maximum).Maximum }
    if ($Total -gt 100) { $Total = 100 }
    return [pscustomobject]@{ Score = $Total; Groups = $Groups }
}

function Add-PatchResult {
    param([string]$Component, [string]$Status, [string]$Detail)
    $PatchResults.Add([pscustomobject]@{ Component = $Component; Status = $Status; Detail = $Detail })
    $Color = switch ($Status) { "PASS" { "Green" } "FAIL" { "Red" } default { "Yellow" } }
    Write-Host ("  [{0}] {1}: {2}" -f $Status, $Component, (Limit-Text $Detail 150)) -ForegroundColor $Color
}

function ConvertFrom-LogUri {
    param([string]$Text)
    $Out = $Text
    for ($i = 0; $i -lt 3; $i++) {
        try { $Next = [uri]::UnescapeDataString($Out) } catch { break }
        if ($Next -eq $Out) { break }
        $Out = $Next
    }
    return $Out
}

function Get-Field {
    param($Parts, $Map, [string]$Name)
    if ($Map.ContainsKey($Name)) {
        $Idx = $Map[$Name]
        if ($Idx -lt $Parts.Count) { return $Parts[$Idx] }
    }
    return $null
}

function Get-Sha256 {
    param([string]$Path)
    try { return (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash } catch { return $null }
}

function Get-ArtifactTiming {
    # Normalises the two timestamps that matter and reports whether the artifact falls
    # inside the hunt window. Creation is the useful one: payloads dropped by an
    # IIS-spawned cmd.exe redirect get the drop time, so a 2019 timestamp is not a drop.
    param([string]$Path)
    $Out = [pscustomobject]@{ Exists = $false; Created = $null; Modified = $null; InWindow = $false; Anomaly = $false }
    try { $Fi = Get-Item -LiteralPath $Path -Force -ErrorAction Stop } catch { return $Out }
    $Out.Exists   = $true
    $Out.Created  = $Fi.CreationTime
    $Out.Modified = $Fi.LastWriteTime
    $Out.InWindow = ($Fi.CreationTime -ge $StartTime) -or ($Fi.LastWriteTime -ge $StartTime)
    # Creation later than the last write cannot result from a normal write; it is the
    # cheap, non-forensic signal that timestamps were rewritten.
    $Out.Anomaly  = ($Fi.CreationTime -gt $Fi.LastWriteTime.AddMinutes(2))
    return $Out
}

$Script:ArtifactsTooOld = 0

function Add-ArtifactFinding {
    param(
        [string]$Check,
        [string]$Severity,
        [int]$Weight,
        [string]$Detail,
        [string]$Item,
        [switch]$Definitive
    )
    $T = Get-ArtifactTiming -Path $Item
    $Detail = "created $($T.Created); modified $($T.Modified); " + $Detail
    if ($T.Anomaly) {
        $Detail += "; TIMESTAMP ANOMALY: creation time is later than last write, possible timestomping"
        if ($Weight -lt 25) { $Weight = 25 }
        if ($Severity -eq "LOW") { $Severity = "MEDIUM" }
        Add-Finding $Check $Severity $Detail $Item "Host" $Weight
        return
    }
    if (-not $Definitive -and -not $T.InWindow) {
        # Before -FileSince: never opened, never reported. Between -FileSince and the hunt window:
        # reported but effectively unscored, so it cannot shift the verdict on its own.
        if ($T.Created -lt $FileCut -and $T.Modified -lt $FileCut) {
            $Script:ArtifactsTooOld++
            return
        }
        Add-Finding "$Check [outside hunt window]" "LOW" `
            ("$Detail; dated inside -FileSince but before the hunt window, so it carries no scoring weight") `
            $Item "Host" 2
        return
    }
    Add-Finding $Check $Severity $Detail $Item "Host" $Weight
}

function Get-FileText {
    param([string]$Path, [int]$MaxBytes = 20971520)
    try {
        $Fi = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
        if ($Fi.Length -gt $MaxBytes) { return $null }
        $Bytes = [System.IO.File]::ReadAllBytes($Path)
        return ([System.Text.Encoding]::ASCII.GetString($Bytes) -replace "`0", "")
    } catch { return $null }
}

function Get-FileBuild {
    param([string]$FilePath)
    if (-not (Test-Path -LiteralPath $FilePath)) { return $null }
    try {
        $Info = (Get-Item -LiteralPath $FilePath).VersionInfo
        if ($Info.FileMajorPart -eq 0 -and $Info.FileBuildPart -eq 0) { return $null }
        return [version]("{0}.{1}.{2}.{3}" -f $Info.FileMajorPart, $Info.FileMinorPart, $Info.FileBuildPart, $Info.FilePrivatePart)
    } catch { return $null }
}

function Get-EventData {
    param($Evt)
    $Table = @{}
    try {
        foreach ($Item in ([xml]$Evt.ToXml()).Event.EventData.Data) { $Table[$Item.Name] = $Item."#text" }
    } catch { }
    return $Table
}

function Get-OwnProcessIds {
    $Ids = @($PID)
    $Current = $PID
    for ($i = 0; $i -lt 8; $i++) {
        $P = Get-CimInstance Win32_Process -Filter "ProcessId=$Current" -ErrorAction SilentlyContinue
        if (-not $P) { break }
        if (-not $P.ParentProcessId) { break }
        $Ids += $P.ParentProcessId
        $Current = $P.ParentProcessId
    }
    return $Ids
}

function Test-NearRequest {
    param([datetime]$When)
    if ($Script:ReqTimes.Count -eq 0) { return $false }
    $Idx = [Array]::BinarySearch($Script:ReqTimes, $When)
    if ($Idx -lt 0) { $Idx = (-bnot $Idx) - 1 }
    if ($Idx -lt 0) { return $false }
    return (($When - $Script:ReqTimes[$Idx]).TotalSeconds -le $CorrelationSeconds)
}

function Get-NearRequestCount {
    # How many exploit-shaped requests sit within +/- $CorrelationSeconds of a timestamp. On a host
    # under sustained attack this climbs into the hundreds and correlation stops discriminating:
    # every file touched that afternoon sits near some request.
    param([datetime]$When)
    if ($Script:ReqTimes.Count -eq 0) { return 0 }
    $Lo = $When.AddSeconds(-$CorrelationSeconds)
    $Hi = $When.AddSeconds($CorrelationSeconds)
    $iLo = [Array]::BinarySearch($Script:ReqTimes, $Lo)
    if ($iLo -lt 0) { $iLo = -bnot $iLo }
    $iHi = [Array]::BinarySearch($Script:ReqTimes, $Hi)
    if ($iHi -lt 0) { $iHi = -bnot $iHi } else { $iHi = $iHi + 1 }
    if ($iHi -lt $iLo) { return 0 }
    return ($iHi - $iLo)
}

# ---------------------------------------------------------------------------------------------
# Target discovery
# ---------------------------------------------------------------------------------------------
Write-Host "`n=== NemesIIS (CVE-2026-142748) compromise assessment v$($Script:Version) ===" -ForegroundColor Cyan
Write-Host "Host $env:COMPUTERNAME | window from $($StartTime.ToString('s')) | admin: $IsAdmin" -ForegroundColor Cyan

$AppHostPath = "$env:SystemRoot\System32\inetsrv\config\applicationHost.config"
$Layout = Get-IisLayout -ConfigPath $AppHostPath
if ($Layout.Ok) {
    $WebRoots = @($WebRoots + $Layout.WebRoots)
    $LogPaths = @($LogPaths + $Layout.LogDirs)
    Write-Host ("IIS config: {0} site(s), {1} physical path(s), {2} log director(y/ies) discovered" -f `
        $Layout.Sites, $Layout.WebRoots.Count, $Layout.LogDirs.Count) -ForegroundColor DarkGray
} else {
    Write-Warning ("IIS configuration not read: {0}. Only -WebRoots / -LogPaths are in scope." -f $Layout.Error)
    Write-Warning "If sites live on another drive, pass them explicitly: -WebRoots W:\Webs -LogPaths W:\Logs"
}

$LogPaths = @($LogPaths | Where-Object { $_ } | Select-Object -Unique)

# A root on an unmounted drive (W: offline, share unavailable) would otherwise vanish silently
# and leave part of the estate unexamined. Say so rather than reporting a clean result.
$RootsGone = @($WebRoots | Where-Object { $_ -and -not (Test-Path -LiteralPath $_) } | Select-Object -Unique)
if ($RootsGone.Count -gt 0) {
    Write-Warning ("Web root(s) configured but not reachable, skipped: " + ($RootsGone -join "; "))
}
$LogsGone = @($LogPaths | Where-Object { -not (Test-Path -LiteralPath $_) } | Select-Object -Unique)
if ($LogsGone.Count -gt 0) {
    Write-Warning ("Log director(y/ies) configured but not reachable, skipped: " + ($LogsGone -join "; "))
}

$LogPaths = @($LogPaths | Where-Object { Test-Path -LiteralPath $_ })
$WebRoots = @($WebRoots | Where-Object { $_ -and (Test-Path -LiteralPath $_) } |
    ForEach-Object { $_.TrimEnd('\') } | Select-Object -Unique | Sort-Object)
$Pruned = New-Object System.Collections.Generic.List[string]
foreach ($Root in $WebRoots) {
    $IsChild = $false
    foreach ($Other in $WebRoots) {
        if ($Other -ne $Root -and $Root.StartsWith($Other + '\', [StringComparison]::OrdinalIgnoreCase)) { $IsChild = $true; break }
    }
    if (-not $IsChild) { $Pruned.Add($Root) }
}
$WebRoots = @($Pruned)

$WinTemp = if ($env:SystemRoot) { Join-Path $env:SystemRoot "TEMP" } else { $env:TEMP }
$TempRoots = @($WinTemp,
    "$env:SystemRoot\ServiceProfiles\NetworkService\AppData\Local\Temp",
    "$env:SystemRoot\ServiceProfiles\LocalService\AppData\Local\Temp",
    "$env:SystemRoot\System32\config\systemprofile\AppData\Local\Temp")
foreach ($UserDir in (Get-ChildItem "C:\Users" -Directory -Force)) {
    $TempRoots += (Join-Path $UserDir.FullName "AppData\Local\Temp")
}
$TempRoots = @($TempRoots | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -Unique)

if ($WebRoots.Count -eq 0) {
    Write-Warning "No readable web roots: web shell, file-creation and compiler checks will find nothing. Pass -WebRoots."
}
if ($LogPaths.Count -eq 0) {
    Write-Warning "No log directories resolved: request evidence will be empty. Pass -LogPaths."
}

Write-Host ("Targets: {0} web root(s), {1} temp root(s), {2} log path(s), HTTPERR {3}" -f `
    $WebRoots.Count, $TempRoots.Count, $LogPaths.Count, $HttpErrPath)
foreach ($R in $WebRoots) { Write-Host ("    web root: {0}" -f $R) -ForegroundColor DarkGray }
foreach ($L in $LogPaths) { Write-Host ("    log path: {0}" -f $L) -ForegroundColor DarkGray }

# ---------------------------------------------------------------------------------------------
# Server role - what counts as expected on this platform
# ---------------------------------------------------------------------------------------------
$RoleList = @()
if ($Role -ne "Auto") {
    $RoleList = @($Role)
} else {
    $ExKey = "HKLM:\SOFTWARE\Microsoft\ExchangeServer\v15\Setup"
    if ((Test-Path -LiteralPath $ExKey) -or (@($WebRoots | Where-Object { $_ -match '(?i)\\Microsoft\\Exchange Server\\V\d+\\' }).Count -gt 0)) {
        $RoleList += "Exchange"
    }
    if ((Test-Path -LiteralPath "$env:SystemRoot\System32\RpcProxy\RpcProxy.dll") -or
        (@($WebRoots | Where-Object { $_ -match '(?i)\\RpcProxy' }).Count -gt 0)) {
        $RoleList += "RDGateway"
    }
    if ($RoleList.Count -eq 0) { $RoleList = @("IIS") }
}
$Script:IsExchangeServer = ($RoleList -contains "Exchange")
$Script:IsRDGateway      = ($RoleList -contains "RDGateway")
$Script:RoleName         = ($RoleList -join " + ")
Write-Host ("Role: {0} (from -Role {1})" -f $Script:RoleName, $Role) -ForegroundColor DarkGray
if ($Script:IsExchangeServer) {
    Write-Host "    Exchange: w3wp children that run Exchange cmdlets, and churn in vendor page directories, are expected here." -ForegroundColor DarkGray
}
if ($Script:IsRDGateway) {
    Write-Host "    RD Gateway: RAS writes OProcSessId.dat into Windows\Temp; those are ignored by the correlation check." -ForegroundColor DarkGray
}

function Test-VendorWebRoot {
    # Roots whose page content ships with the platform and changes when it is patched. Age alone
    # means nothing there, and legitimate pages may use request/response primitives.
    param([string]$Path)
    if (-not $Path) { return $false }
    foreach ($Rx in @('(?i)\\Microsoft\\Exchange Server\\V\d+\\(ClientAccess|FrontEnd)\\',
                      '(?i)\\Windows\\Web\\',
                      '(?i)\\Windows\\System32\\RpcProxy\\')) {
        if ($Path -match $Rx) { return $true }
    }
    return $false
}

function Test-BenignW3wpChild {
    param([string]$Name, [string]$CmdLine)
    if (-not $Script:IsExchangeServer) { return $false }
    if ($CmdLine -and $CmdLine -match $CmdRegex) { return $false }
    if ($Name -match '(?i)^(powershell|pwsh)(_ise)?\.exe$') {
        return [bool]($CmdLine -and $CmdLine -match '(?i)Exchange Server|RemotePowerShell|New-PSSession|Get-ExchangeServer|MSExchange')
    }
    if ($Name -match '(?i)^MSExchange\w*\.exe$') { return $true }
    return $false
}

# ---------------------------------------------------------------------------------------------
# P1. IIS W3C logs - ATTEMPT evidence (fast pass)
# ---------------------------------------------------------------------------------------------
$FastStart = Get-Date
Write-Host "FAST PASS - obvious signs first; the in-depth pass follows." -ForegroundColor Cyan
Write-Host "`n[P1] IIS W3C logs (attempts only; not proof of compromise)..." -ForegroundColor Cyan

$ExploitPatterns = [ordered]@{
    "Path starts /:<quote>,1)"          = '/:(\u201D|\u201C|\uFF02|%E2%80%9D|%E2%80%9C|%EF%BC%82|%u201[CD]),1\)'
    "Quote + ,1) + line separator"      = '(\u201D|\u201C|\uFF02|%E2%80%9D|%E2%80%A8),1\).*(\u2028|\u2029|%E2%80%A8|%E2%80%A9)'
    "VB initializer + response object"  = 'Shared[+%]2?B?[+%]?Sub[+%]2?B?[+%]?New.*HttpContext\.Current\.Response'
    "Payload wrapper tail"              = 'Sub[+%]2?B?[+%]?R\(__ctrl\)[+%]2?B?[+%]?#Const[+%]2?B?[+%]?P=1'
    "Dot segments to WinSxS WebAdmin"   = '(?:/\.\.\.){3,}[\\/]Windows[\\/]WinSxS[\\/][^/\\ ]*aspnet_webadmin[^/\\ ]*[\\/]default\.aspx'
    "WinSxS / aspnet_webadmin path"     = 'aspnet_webadmin|WinSxS/[^ ]*netfx4'
    "X-Marker response header"          = 'X-Marker'
    "WScript.Shell / StdOut.ReadAll"    = 'WScript\.Shell|StdOut\.ReadAll'
    "NemesIIS marker"                   = $MarkerRegex
    "Output read-back o_xxxxxx.txt"     = 'o_[a-z0-9]{6}\.txt'
}
$CombinedRegex = (($ExploitPatterns.Values | ForEach-Object { "(?:$_)" }) -join "|")
$IpRegex = "(?<![\d.])(" + (($BadIps | ForEach-Object { [regex]::Escape($_) }) -join "|") + ")(?![\d.])"
$CarrierFolderRegex = '(?i)winsxs/([^/ ]*aspnet_webadmin[^/ ]*)/'

$BadIpCounts = @{}
# Only open logs that can matter. IIS writes one file per day named u_exYYMMDD.log or
# exYYMMDD.log, so the filename carries the date; LastWriteTime lies after a copy or restore.
# The effective cutoff is the earlier of -LogSince and the hunt window, so raising -LogSince
# above the window start can never hide an in-window file.
$LogCut = if ($LogSince -lt $StartTime) { $LogSince } else { $StartTime }
$LogFiles = @()
$LogSkipped = 0
foreach ($Path in $LogPaths) {
    if (-not (Test-Path -LiteralPath $Path)) { continue }
    foreach ($Candidate in (Get-ChildItem -LiteralPath $Path -Recurse -Filter *.log -File -ErrorAction SilentlyContinue)) {
        $FileDate = $null
        if ($Candidate.BaseName -match '(?:^|_)(?:u_ex|ex|u)(\d{2})(\d{2})(\d{2})$') {
            try {
                $FileDate = Get-Date -Year (2000 + [int]$Matches[1]) -Month ([int]$Matches[2]) -Day ([int]$Matches[3]) -Hour 0 -Minute 0 -Second 0
            } catch { $FileDate = $null }
        }
        if (-not $FileDate) {
            # Single-file logging (no date in the name): use whichever timestamp is newer, or an
            # actively appended log would look ancient forever.
            $FileDate = if ($Candidate.LastWriteTime -gt $Candidate.CreationTime) { $Candidate.LastWriteTime } else { $Candidate.CreationTime }
        }
        if ($FileDate -lt $LogCut) { $LogSkipped++; continue }
        $LogFiles += $Candidate
    }
}
$LogFiles = @($LogFiles | Sort-Object FullName)
Write-Host ("    {0} log file(s) from {1} onward; {2} older file(s) skipped" -f $LogFiles.Count, $LogCut.ToString('yyyy-MM-dd'), $LogSkipped) -ForegroundColor DarkGray

foreach ($File in $LogFiles) {
    $Map = @{}
    $FieldsHit = Select-String -LiteralPath $File.FullName -Pattern '^#Fields:' -List -Encoding UTF8
    if ($FieldsHit) {
        $Names = $FieldsHit.Line.Substring(9).Trim() -split '\s+'
        for ($i = 0; $i -lt $Names.Count; $i++) { $Map[$Names[$i]] = $i }
    }
    $FileRequests = New-Object System.Collections.Generic.List[object]

    foreach ($Hit in (Select-String -LiteralPath $File.FullName -Pattern $CombinedRegex -Encoding UTF8)) {
        $Parts = $Hit.Line -split ' '
        $When = $null
        $DatePart = Get-Field $Parts $Map "date"
        $TimePart = Get-Field $Parts $Map "time"
        if ($DatePart -and $TimePart) {
            $Parsed = [datetime]::MinValue
            $Styles = [Globalization.DateTimeStyles]::AssumeUniversal -bor [Globalization.DateTimeStyles]::AdjustToUniversal
            if ([datetime]::TryParseExact("$DatePart $TimePart", "yyyy-MM-dd HH:mm:ss",
                    [Globalization.CultureInfo]::InvariantCulture, $Styles, [ref]$Parsed)) {
                $When = $Parsed.ToLocalTime()
            }
        }
        $Matched = @($ExploitPatterns.Keys | Where-Object { $Hit.Line -match $ExploitPatterns[$_] })
        if ($When -and $When -lt $StartTime) { continue }
        $Decoded = ConvertFrom-LogUri (ConvertFrom-LogUri $Hit.Line)
        $Stem = Get-Field $Parts $Map "cs-uri-stem"
        if (-not $Stem) { $Stem = $Hit.Line }

        $Carrier = ""
        if ($Decoded -match $CarrierFolderRegex) { $Carrier = $Matches[1].ToLower() }

        $IsReadback = ($Stem -match 'o_[a-z0-9]{6}\.txt$') -or ($Decoded -match '/o_[a-z0-9]{6}\.txt')
        $HasQuestion = $Stem -match '\?'
        # The published chain needs a request long enough to break the 259-character path check and
        # a cookieless session token in the path, which is where the injected VB text is carried.
        $Overlong   = ($Decoded.Length -gt 259)
        $Cookieless = [bool]($Stem -match '\([A-Za-z]\([^)]{4,}\)\)')

        $Request = [pscustomobject]@{
            Time         = $When
            ClientIp     = (Get-Field $Parts $Map "c-ip")
            Status       = (Get-Field $Parts $Map "sc-status")
            TimeTaken    = (Get-Field $Parts $Map "time-taken")
            UserAgent    = (Get-Field $Parts $Map "cs(User-Agent)")
            Patterns     = ($Matched -join "; ")
            Carrier      = $Carrier
            IsReadback   = [bool]$IsReadback
            HasQuestion  = [bool]$HasQuestion
            Overlong     = [bool]$Overlong
            Cookieless   = [bool]$Cookieless
            UrlLength    = $Decoded.Length
            File         = $File.FullName
            Line         = $Hit.LineNumber
            Decoded      = (Limit-Text $Decoded 20000)
        }
        $ExploitRequests.Add($Request)
        $FileRequests.Add($Request)
    }

    foreach ($Hit in (Select-String -LiteralPath $File.FullName -Pattern $IpRegex -Encoding UTF8)) {
        $Parts = $Hit.Line -split ' '
        $ClientIp = Get-Field $Parts $Map "c-ip"
        if ($ClientIp -and ($BadIps -contains $ClientIp)) {
            if ($BadIpCounts.ContainsKey($ClientIp)) { $BadIpCounts[$ClientIp]++ } else { $BadIpCounts[$ClientIp] = 1 }
        }
    }

    if ($FileRequests.Count -gt 0) {
        $Times = @($FileRequests | Where-Object { $_.Time } | ForEach-Object { $_.Time } | Sort-Object)
        $Range = "time unknown"
        if ($Times.Count -gt 0) { $Range = "{0} to {1}" -f $Times[0].ToString("s"), $Times[-1].ToString("s") }
        $Shapes = @($FileRequests | ForEach-Object { $_.Patterns -split "; " } | Select-Object -Unique) -join ", "
        $FullShape = @($FileRequests | Where-Object { $_.Overlong -and $_.Cookieless })
        $LongCount = @($FileRequests | Where-Object { $_.Overlong }).Count
        $CookieCount = @($FileRequests | Where-Object { $_.Cookieless }).Count
        $Extra = ""
        if ($LongCount -gt 0)   { $Extra += "; over 259 chars: {0}" -f $LongCount }
        if ($CookieCount -gt 0) { $Extra += "; cookieless session token: {0}" -f $CookieCount }
        if ($FullShape.Count -gt 0) {
            Add-Finding "IIS W3C: full published exploit shape (over 259 chars, cookieless token, payload syntax)" "HIGH" `
                ("{0} request(s), {1}; first from {2} with {3} chars; shapes: {4}" -f `
                 $FullShape.Count, $Range, $FullShape[0].ClientIp, $FullShape[0].UrlLength, (Limit-Text $Shapes 160)) `
                $File.FullName "Attempt" 12
        }
        Add-Finding "IIS W3C: exploitation ATTEMPTS (not proof of compromise)" "MEDIUM" `
            ("{0} request(s), {1}{2}; shapes: {3}" -f $FileRequests.Count, $Range, $Extra, (Limit-Text $Shapes 180)) `
            $File.FullName "Attempt" 8
    }
}

foreach ($Ip in $BadIpCounts.Keys) {
    Add-Finding "IIS W3C: request from NemesIIS-associated IP" "MEDIUM" ("{0} request(s)" -f $BadIpCounts[$Ip]) $Ip "Attempt" 6
}

# WinSxS build-guess ladder: same client, several carrier folders, seconds apart.
$Ladders = @()
foreach ($Group in ($ExploitRequests | Where-Object { $_.Carrier -and $_.ClientIp } | Group-Object ClientIp)) {
    $Folders = @($Group.Group | ForEach-Object { $_.Carrier } | Select-Object -Unique)
    if ($Folders.Count -ge 2) { $Ladders += $Group.Name }
}
if ($Ladders.Count -gt 0) {
    Add-Finding "IIS W3C: carrier-folder guessing ladder (multiple WinSxS builds tried)" "HIGH" `
        ("Client(s): {0}" -f (($Ladders | Select-Object -First 10) -join ", ")) "WinSxS ladder" "Attempt" 10
}

# Output read-back: a command produced a file that was then fetched.
$Readbacks = @($ExploitRequests | Where-Object { $_.IsReadback })
if ($Readbacks.Count -gt 0) {
    Add-Finding "IIS W3C: output read-back request for o_xxxxxx.txt (implies a command ran)" "HIGH" `
        ("{0} request(s); first at {1} from {2}" -f $Readbacks.Count,
         ($(if ($Readbacks[0].Time) { $Readbacks[0].Time.ToString("s") } else { "unknown" })), $Readbacks[0].ClientIp) `
        ($Readbacks[0].File + ":" + $Readbacks[0].Line) "Host" 25
}

# ---------------------------------------------------------------------------------------------
# P2. HTTP.sys HTTPERR logs - attempts rejected before IIS
# ---------------------------------------------------------------------------------------------
Write-Host "[P2] HTTP.sys HTTPERR logs (rejected before IIS logged them)..." -ForegroundColor Cyan
$HttpErrRegex = '%E2%80%9[CD]|%EF%BC%82|%E2%80%A[89]|%u201[CD]|%u2028|aspnet_webadmin|WinSxS|Shared%2BSub|Shared\+Sub|X-Marker|NEMESIIS|(?:%2e|\.){3}/'
$HttpErrFiles = @()
if (Test-Path -LiteralPath $HttpErrPath) {
    $HttpErrFiles = @(Get-ChildItem -LiteralPath $HttpErrPath -Recurse -Filter *.log -File |
        Where-Object { $_.LastWriteTime -ge $StartTime })
}
if ($HttpErrFiles.Count -eq 0) {
    Add-Finding "HTTPERR: no log files in window (HTTP.sys rejects are not visible)" "LOW" `
        "Attempts blocked before IIS appear only here" $HttpErrPath "Info" 0
} else {
    foreach ($File in $HttpErrFiles) {
        $Map = @{ "date" = 0; "time" = 1; "c-ip" = 2; "cs-uri" = 8; "s-reason" = 11 }
        $FieldsHit = Select-String -LiteralPath $File.FullName -Pattern '^#Fields:' -List -Encoding UTF8
        if ($FieldsHit) {
            $Names = $FieldsHit.Line.Substring(9).Trim() -split '\s+'
            $Map = @{}
            for ($i = 0; $i -lt $Names.Count; $i++) { $Map[$Names[$i]] = $i }
        }
        $Hits = @(Select-String -LiteralPath $File.FullName -Pattern $HttpErrRegex -Encoding UTF8)
        if ($Hits.Count -eq 0) { continue }

        $Clients = @{}
        $Reasons = @{}
        $FirstWhen = $null
        foreach ($Hit in $Hits) {
            $Parts = $Hit.Line -split '\s+'
            $Ip = Get-Field $Parts $Map "c-ip"
            $Reason = Get-Field $Parts $Map "s-reason"
            if ($Ip) { if ($Clients.ContainsKey($Ip)) { $Clients[$Ip]++ } else { $Clients[$Ip] = 1 } }
            if ($Reason) { if ($Reasons.ContainsKey($Reason)) { $Reasons[$Reason]++ } else { $Reasons[$Reason] = 1 } }
            if (-not $FirstWhen) {
                $D = Get-Field $Parts $Map "date"
                $T = Get-Field $Parts $Map "time"
                if ($D -and $T) {
                    $Parsed = [datetime]::MinValue
                    $Styles = [Globalization.DateTimeStyles]::AssumeUniversal -bor [Globalization.DateTimeStyles]::AdjustToUniversal
                    if ([datetime]::TryParseExact("$D $T", "yyyy-MM-dd HH:mm:ss",
                            [Globalization.CultureInfo]::InvariantCulture, $Styles, [ref]$Parsed)) {
                        $FirstWhen = $Parsed.ToLocalTime()
                        $ExploitRequests.Add([pscustomobject]@{
                            Time = $FirstWhen; ClientIp = $Ip; Status = "400"; TimeTaken = ""
                            UserAgent = ""; Patterns = "HTTPERR reject"; Carrier = ""
                            IsReadback = $false; HasQuestion = $false
                            File = $File.FullName; Line = $Hit.LineNumber; Decoded = (Limit-Text $Hit.Line 2000)
                        })
                    }
                }
            }
        }
        $ClientText = ($Clients.Keys | ForEach-Object { "$_($($Clients[$_]))" }) -join ", "
        $ReasonText = ($Reasons.Keys | ForEach-Object { "$_($($Reasons[$_]))" }) -join ", "
        Add-Finding "HTTPERR: NemesIIS-shaped request rejected by HTTP.sys" "MEDIUM" `
            ("{0} hit(s); reasons: {1}; clients: {2}" -f $Hits.Count, (Limit-Text $ReasonText 120), (Limit-Text $ClientText 200)) `
            $File.FullName "Attempt" 8
    }
}

if ($ExploitRequests.Count -gt 0) {
    $TopIps = ($ExploitRequests | Where-Object { $_.ClientIp } | Group-Object ClientIp |
        Sort-Object Count -Descending | Select-Object -First 10 |
        ForEach-Object { "{0}({1})" -f $_.Name, $_.Count }) -join ", "
    $StatusMix = ($ExploitRequests | Group-Object Status |
        Sort-Object Count -Descending | ForEach-Object { "{0}:{1}" -f $_.Name, $_.Count }) -join ", "
    Add-Finding "Summary: top client IPs of exploit-shaped requests" "LOW" $TopIps "All logs" "Info" 0
    Add-Finding "Summary: status codes (do NOT indicate success or failure)" "LOW" $StatusMix "All logs" "Info" 0
    $ExploitRequests | Select-Object Time, ClientIp, Status, TimeTaken, Patterns, Carrier, IsReadback,
        File, Line, @{N = "Snippet"; E = { Limit-Text $_.Decoded 400 } } |
        Export-Csv -LiteralPath $EvidencePath -NoTypeInformation -Encoding UTF8
}

$Script:ReqTimes = [datetime[]]@($ExploitRequests | Where-Object { $_.Time } |
    ForEach-Object { $_.Time } | Sort-Object)

# ---------------------------------------------------------------------------------------------
# P3. Known payload artifacts in Windows temp
# ---------------------------------------------------------------------------------------------
Write-Host "[P3] Known payload artifacts in Windows temp..." -ForegroundColor Cyan
Write-Host "    Only files created or modified on/after $($FileCut.ToString('yyyy-MM-dd')) are inspected at all." -ForegroundColor DarkGray

# Command output / staging files
Get-ChildItem -LiteralPath $WinTemp -Filter "o_*.txt" -File -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -match '^o_[a-z0-9]{6}\.txt$' -and
                   ($_.CreationTime -ge $FileCut -or $_.LastWriteTime -ge $FileCut) } | ForEach-Object {
        $MarkerHit = [bool](Select-String -LiteralPath $_.FullName -Pattern $MarkerRegex -List -Encoding UTF8 -ErrorAction SilentlyContinue)
        Add-ArtifactFinding "Loader output file o_xxxxxx.txt (preserve before cleanup)" "HIGH" 30 `
            ("{0} bytes; NEMESIIS marker inside: {1}" -f $_.Length, $MarkerHit) $_.FullName
    }

Get-ChildItem -LiteralPath $WinTemp -Filter "KB*.tmp" -File -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -match '^KB\d{3,}\.tmp$' -and
                   ($_.CreationTime -ge $FileCut -or $_.LastWriteTime -ge $FileCut) } | ForEach-Object {
        Add-ArtifactFinding "whoami output file KB<digits>.tmp in Windows temp" "HIGH" 25 `
            ("{0} bytes" -f $_.Length) $_.FullName
    }

$NamedArtifacts = @(
    @{ Label = "svchost.exe staged in Windows temp (Stratum relay)"; File = "svchost.exe";  Weight = 45 },
    @{ Label = "gp.exe (GodPotato renamed)";                         File = "gp.exe";       Weight = 45 },
    @{ Label = "nm-helper.exe (XMRig)";                              File = "nm-helper.exe"; Weight = 45 },
    @{ Label = "install.ps1 loader";                                 File = "install.ps1";  Weight = 35 }
)
foreach ($Art in $NamedArtifacts) {
    $Fp = Join-Path $WinTemp $Art.File
    if (-not (Test-Path -LiteralPath $Fp -PathType Leaf)) { continue }
    $Info = Get-Item -LiteralPath $Fp -Force
    if ($Info.CreationTime -lt $FileCut -and $Info.LastWriteTime -lt $FileCut) { $Script:ArtifactsTooOld++; continue }
    Add-ArtifactFinding "Known NemesIIS payload artifact" "HIGH" $Art.Weight `
        ("{0}; {1} bytes; SHA256 {2}" -f $Art.Label, $Info.Length, (Get-Sha256 $Fp)) $Fp
}

# ---------------------------------------------------------------------------------------------
# P4. Processes
# ---------------------------------------------------------------------------------------------
Write-Host "[P4] Running processes..." -ForegroundColor Cyan
$OwnIds = Get-OwnProcessIds
$Procs = @(Get-CimInstance Win32_Process)
$W3wpIds = @($Procs | Where-Object { $_.Name -eq "w3wp.exe" } | ForEach-Object { $_.ProcessId })
$OtherPowerShell = 0

foreach ($Proc in $Procs) {
    $IsShell = $Proc.Name -match '^(powershell|pwsh)(_ise)?\.exe$'
    if ($IsShell -and ($OwnIds -contains $Proc.ProcessId)) { continue }

    if ($W3wpIds -contains $Proc.ParentProcessId) {
        $Sev = "HIGH"; $Weight = 35
        $Note = ""
        if ($Proc.Name -ieq "vbc.exe") { $Sev = "MEDIUM"; $Weight = 12 }
        elseif (Test-BenignW3wpChild $Proc.Name $Proc.CommandLine) { $Sev = "LOW"; $Weight = 3; $Note = "; Exchange ECP/OWA runs cmdlets this way" }
        Add-Finding "Child process of w3wp.exe" $Sev `
            ("PID {0}; parent w3wp; {1}{2}" -f $Proc.ProcessId, (Limit-Text $Proc.CommandLine 240), $Note) $Proc.Name "Host" $Weight
    }

    if ($IsShell) {
        $OtherPowerShell++
        $Sev = "MEDIUM"; $Weight = 8
        if ($Proc.CommandLine -and $Proc.CommandLine -match $BadCmdRegex) { $Sev = "HIGH"; $Weight = 30 }
        Add-Finding "Other PowerShell instance (close other windows and re-run to clear)" $Sev `
            ("PID {0}; {1}" -f $Proc.ProcessId, (Limit-Text $Proc.CommandLine 240)) $Proc.Name "Host" $Weight
    } elseif ($Proc.Name -match '^(xmrig|nm-helper|gp)\.exe$') {
        Add-Finding "Known payload process" "HIGH" (Limit-Text $Proc.CommandLine 240) $Proc.Name "Host" 45
    } elseif ($Proc.Name -ieq "nw.exe") {
        $ProcPath = $Proc.ExecutablePath
        if (-not $ProcPath -and $Proc.CommandLine) {
            if ($Proc.CommandLine -match '^\s*"([^"]+\.exe)"') { $ProcPath = $Matches[1] }
            elseif ($Proc.CommandLine -match '^\s*(\S+\.exe)') { $ProcPath = $Matches[1] }
        }
        $Staged = $ProcPath -and ($ProcPath -match '(?i)\\(Windows\\Temp|Temp|ProgramData|Users\\Public|AppData\\)')
        if ($Staged) {
            Add-Finding "nw.exe (TDGate) running from a staging directory" "HIGH" `
                ("{0}; {1}" -f $ProcPath, (Limit-Text $Proc.CommandLine 200)) $Proc.Name "Host" 40
        } else {
            Add-Finding "nw.exe running (also the NW.js runtime name; confirm the publisher)" "LOW" `
                ("{0}; {1}" -f $ProcPath, (Limit-Text $Proc.CommandLine 200)) $Proc.Name "Host" 3
        }
    } elseif ($Proc.CommandLine -and $Proc.CommandLine -match $BadCmdRegex) {
        Add-Finding "Process command line matches NemesIIS post-exploitation pattern" "HIGH" `
            (Limit-Text $Proc.CommandLine 240) $Proc.Name "Host" 35
    }
}

if ($OtherPowerShell -eq 0) {
    Add-Finding "No other PowerShell instance running" "LOW" "Single-instance check passed" "powershell.exe" "Info" 0
}

# ---------------------------------------------------------------------------------------------
# P5. Network and DNS
# ---------------------------------------------------------------------------------------------
Write-Host "[P5] Network connections and DNS cache..." -ForegroundColor Cyan
foreach ($Conn in (Get-NetTCPConnection -ErrorAction SilentlyContinue)) {
    if ($BadIps -contains $Conn.RemoteAddress) {
        $ProcName = ""
        $P = Get-Process -Id $Conn.OwningProcess -ErrorAction SilentlyContinue
        if ($P) { $ProcName = $P.ProcessName }
        Add-Finding "Connection to NemesIIS-associated IP" "HIGH" `
            ("{0}:{1} state {2}; process {3}" -f $Conn.RemoteAddress, $Conn.RemotePort, $Conn.State, $ProcName) `
            $Conn.RemoteAddress "Host" 35
    }
}
foreach ($Entry in (Get-DnsClientCache -ErrorAction SilentlyContinue)) {
    $Name = $Entry.Entry.ToLower()
    foreach ($Domain in $BadDomains) {
        if ($Name -like "*$Domain") {
            Add-Finding "DNS cache entry for NemesIIS infrastructure" "HIGH" $Entry.Data $Entry.Entry "Host" 35
            break
        }
    }
}


# ---------------------------------------------------------------------------------------------
# PRELIMINARY VERDICT - fast pass complete
# ---------------------------------------------------------------------------------------------
$FastElapsed  = (Get-Date) - $FastStart
$PrelimResult = Get-InfectionScore $Findings
$PrelimScore  = $PrelimResult.Score

if ($PrelimScore -ge 25) {
    $PrelimVerdict = "SYSTEM IS INFECTED"
    $PrelimDetail  = "Host-level evidence survived the fast checks. Preserve evidence before touching anything; do not reboot."
    $PrelimColor   = "Red"
    $PrelimMark    = "!!"
} elseif ($PrelimScore -ge 10) {
    $PrelimVerdict = "NO INITIAL STRONG SIGNS OF INFECTION"
    $PrelimDetail  = "Weak indicators only so far. The in-depth pass is running and may change this."
    $PrelimColor   = "Yellow"
    $PrelimMark    = "??"
} elseif ($ExploitRequests.Count -gt 0) {
    $PrelimVerdict = "NO INITIAL STRONG SIGNS OF INFECTION"
    $PrelimDetail  = "$($ExploitRequests.Count) exploit request(s) logged but no host evidence in the fast checks. Attempts are not proof of execution; the in-depth pass decides."
    $PrelimColor   = "Yellow"
    $PrelimMark    = "??"
} else {
    $PrelimVerdict = "NO INITIAL STRONG SIGNS OF INFECTION"
    $PrelimDetail  = "No exploit requests and no host indicators in the fast checks."
    $PrelimColor   = "Green"
    $PrelimMark    = "OK"
}

Add-Finding "PRELIMINARY VERDICT (fast pass)" $(if ($PrelimScore -ge 25) { "HIGH" } elseif ($PrelimScore -ge 10) { "MEDIUM" } else { "LOW" }) `
    ("Score {0}/100 from fast checks only. {1}" -f $PrelimScore, $PrelimDetail) $PrelimVerdict "Verdict" 0

$Bar = "=" * 96
Write-Host ""
Write-Host $Bar -ForegroundColor $PrelimColor
Write-Host ("  PRELIMINARY  [{0}]  {1}" -f $PrelimMark, $PrelimVerdict) -ForegroundColor $PrelimColor
Write-Host ("  {0}" -f $PrelimDetail) -ForegroundColor $PrelimColor
Write-Host ("  Fast-pass score {0}/100 | exploit requests seen: {1} | fast pass took {2:n1}s" -f `
    $PrelimScore, $ExploitRequests.Count, $FastElapsed.TotalSeconds) -ForegroundColor $PrelimColor
Write-Host $Bar -ForegroundColor $PrelimColor

if ($RunDeep) {
    $DeepStart = Get-Date
    Write-Host "`nIn-depth pass: event logs, compiler artifacts, correlation, persistence, machine keys." -ForegroundColor Cyan
    Write-Host "Expect this to take noticeably longer. Nothing already checked is repeated.`n" -ForegroundColor DarkGray
} else {
    Write-Host "`n-SkipDeep supplied: in-depth checks not run. This verdict covers the fast checks only." -ForegroundColor Yellow
}

# ---------------------------------------------------------------------------------------------
# IN-DEPTH PASS - everything that needs event logs, recursive walks or hashing
# ---------------------------------------------------------------------------------------------
if ($RunDeep) {
    # ---------------------------------------------------------------------------------------------
    # D1. Files and URLs named inside exploit payloads
    # ---------------------------------------------------------------------------------------------
    Write-Host "[D1] Extracting file and URL references from payloads..." -ForegroundColor Cyan
    $DriveRegex = '(?i)(?<![a-z0-9])[a-z]:[\\/][^\s"''<>|*?,;()\u2028\u201C\u201D]+'
    $EnvRegex   = '(?i)%(?:temp|tmp|windir|systemroot|programdata|appdata|localappdata|public|userprofile|systemdrive)%[\\/][^\s"''<>|*?,;()\u2028\u201C\u201D]+'
    $WriteRegex = '(?i)(?:>>?|-outfile|/out:|writealltext\(|writeallbytes\(|saveas\()\s*"?([^\s"''|&;)<>,]+)'
    $UrlRegex   = '(?i)https?://[^\s"''<>)\u2028\u201C\u201D]+'

    $Candidates = @{}
    $Urls = @{}

    function Add-Candidate {
        param([string]$Token, $Request)
        $Clean = $Token.Trim($TrimChars)
        if ($Clean.Length -lt 4) { return }
        if ($Clean -match '[<>|?*"]') { return }
        if ($Clean -match '^(nul|&|-)') { return }
        if ($Clean -notmatch '[\\/.]') { return }
        $Key = $Clean.ToLower()
        if (-not $Candidates.ContainsKey($Key)) {
            $Candidates[$Key] = [pscustomobject]@{
                Token = $Clean; First = $Request.Time
                Source = ("{0}:{1}" -f (Split-Path $Request.File -Leaf), $Request.Line); Count = 0
            }
        }
        $Entry = $Candidates[$Key]
        $Entry.Count++
        if ($Request.Time -and (-not $Entry.First -or $Request.Time -lt $Entry.First)) { $Entry.First = $Request.Time }
    }

    foreach ($Request in $ExploitRequests) {
        foreach ($M in [regex]::Matches($Request.Decoded, $DriveRegex)) { Add-Candidate $M.Value $Request }
        foreach ($M in [regex]::Matches($Request.Decoded, $EnvRegex))   { Add-Candidate $M.Value $Request }
        foreach ($M in [regex]::Matches($Request.Decoded, $WriteRegex)) { Add-Candidate $M.Groups[1].Value $Request }
        foreach ($M in [regex]::Matches($Request.Decoded, $UrlRegex)) {
            $UrlText = $M.Value.Trim($TrimChars)
            if ($UrlText.Length -gt 8 -and -not $Urls.ContainsKey($UrlText)) { $Urls[$UrlText] = $Request }
        }
    }

    function Resolve-CandidatePaths {
        param([string]$Token)
        $Out = New-Object System.Collections.Generic.List[string]
        $Norm = $Token.Replace("/", "\")
        if ($Norm -match '(?i)^%(temp|tmp)%\\(.+)$') {
            foreach ($Root in $TempRoots) { $Out.Add((Join-Path $Root $Matches[2])) }
        } elseif ($Norm -match '(?i)^%') {
            $Out.Add([Environment]::ExpandEnvironmentVariables($Norm))
        } elseif ($Norm -match '^[a-zA-Z]:\\') {
            $Out.Add($Norm)
        } elseif ($Norm -notmatch '^\\' -and $Norm -match '\.\w{1,6}$') {
            foreach ($Root in $TempRoots) { $Out.Add((Join-Path $Root $Norm)) }
            $Out.Add((Join-Path "$env:SystemRoot\System32\inetsrv" $Norm))
            $Out.Add((Join-Path "$env:SystemRoot\System32" $Norm))
            foreach ($Root in $WebRoots) { $Out.Add((Join-Path $Root $Norm)) }
        }
        return $Out
    }

    $MissingReported = 0
    $PredatingReported = 0
    foreach ($Cand in ($Candidates.Values | Sort-Object Count -Descending | Select-Object -First 500)) {
        $Found = $false
        foreach ($PathText in (Resolve-CandidatePaths $Cand.Token)) {
            if (-not (Test-Path -LiteralPath $PathText -PathType Leaf)) { continue }
            $Found = $true
            $Info = Get-Item -LiteralPath $PathText -Force
            $Latest = $Info.CreationTime
            if ($Info.LastWriteTime -gt $Latest) { $Latest = $Info.LastWriteTime }
            $Reference = $StartTime
            if ($Cand.First) { $Reference = $Cand.First }
            $Hash = Get-Sha256 $PathText
            $Detail = "Created {0}; modified {1}; {2} bytes; SHA256 {3}; referenced at {4}" -f `
                $Info.CreationTime, $Info.LastWriteTime, $Info.Length, $Hash, $Cand.Source
            if ($Hash -eq $TdGateHash) {
                Add-Finding "Payload-named file matches TDGate SHA-256" "HIGH" $Detail $PathText "Host" 45
            } elseif ($Latest -ge $Reference.AddMinutes(-5)) {
                Add-Finding "Payload-named file exists and is NEWER than the request" "HIGH" $Detail $PathText "Host" 35
            } elseif ($Latest -ge $FileCut -and $PredatingReported -lt 40) {
                $PredatingReported++
                Add-Finding "Payload-named file exists but predates the request (likely a tool, not a drop)" "LOW" $Detail $PathText "Host" 1
            }
        }
        if (-not $Found -and $MissingReported -lt 40) {
            $MissingReported++
            Add-Finding "Payload-named file not found (never written, or already deleted)" "LOW" `
                ("Referenced at {0}" -f $Cand.Source) $Cand.Token "Info" 0
        }
    }

    $DnsCache = @(Get-DnsClientCache)
    foreach ($UrlText in $Urls.Keys) {
        $UrlHost = ""
        try { $UrlHost = ([uri]$UrlText).Host } catch { }
        $Resolved = $false
        if ($UrlHost) { $Resolved = [bool]($DnsCache | Where-Object { $_.Entry -ieq $UrlHost }) }
        $Sev = "MEDIUM"; $Weight = 10
        if ($Resolved) { $Sev = "HIGH"; $Weight = 30 }
        Add-Finding ("URL in exploit payload (host resolved on this server: {0})" -f $Resolved) $Sev `
            ("Request at {0}:{1}" -f (Split-Path $Urls[$UrlText].File -Leaf), $Urls[$UrlText].Line) `
            $UrlText $(if ($Resolved) { "Host" } else { "Attempt" }) $Weight
    }

    # ---------------------------------------------------------------------------------------------
    # D2. Security 4663 - carrier read (highest-fidelity host signal)
    # ---------------------------------------------------------------------------------------------
    Write-Host "[D2] Security 4663 carrier reads and audit configuration..." -ForegroundColor Cyan

    $CarrierFiles = @()
    $WinSxSPath = "$env:SystemRoot\WinSxS"
    if (Test-Path -LiteralPath $WinSxSPath) {
        $CarrierDirs = @(Get-ChildItem -LiteralPath $WinSxSPath -Directory -Force |
            Where-Object { $_.Name -match 'aspnet_webadmin' })
        foreach ($Dir in $CarrierDirs) {
            $Page = Join-Path $Dir.FullName "default.aspx"
            if (Test-Path -LiteralPath $Page) { $CarrierFiles += $Page }
        }
    }
    if ($CarrierFiles.Count -gt 0) {
        $SaclCount = 0
        foreach ($Page in $CarrierFiles) {
            try { $Acl = Get-Acl -LiteralPath $Page -Audit -ErrorAction Stop; if ($Acl.Audit.Count -gt 0) { $SaclCount++ } } catch { }
        }
        Add-Finding ("WinSxS carrier present ({0} file(s)); SACL configured on {1}" -f $CarrierFiles.Count, $SaclCount) "LOW" `
            "The published chain requires this page; a SACL is needed for 4663 visibility" $WinSxSPath "Info" 0
    } else {
        Add-Finding "WinSxS aspnet_webadmin carrier not found" "LOW" "Published chain target absent on this build" $WinSxSPath "Info" 0
    }

    $FileAuditOn = $false
    try {
        $AuditPol = (auditpol /get /category:"Object Access" 2>$null) -join "`n"
        if ($AuditPol -match '(?im)^\s*File System.*(Success|成功)') { $FileAuditOn = $true }
    } catch { }
    if (-not $FileAuditOn) {
        Add-Finding "File System success auditing is off: 4663 carrier reads cannot be detected" "LOW" `
            "Absence of 4663 evidence is not evidence of absence" "auditpol" "Info" 0
    }

    $CarrierHits = 0
    try {
        $Events4663 = @(Get-WinEvent -FilterHashtable @{ LogName = "Security"; Id = 4663; StartTime = $StartTime } -MaxEvents 100000 -ErrorAction Stop)
        foreach ($Evt in $Events4663) {
            $Data = Get-EventData $Evt
            $Object = $Data["ObjectName"]
            if (-not $Object) { continue }
            if ($Object -notmatch 'aspnet_webadmin') { continue }
            $Proc = $Data["ProcessName"]
            if ($Proc -and $Proc -notmatch 'w3wp\.exe$') { continue }
            $CarrierHits++
            if ($CarrierHits -le 25) {
                Add-Finding "4663: w3wp.exe read the WinSxS aspnet_webadmin carrier" "HIGH" `
                    ("{0} | access {1} | {2}" -f $Evt.TimeCreated, $Data["AccessList"], (Limit-Text $Object 180)) `
                    $Data["SubjectUserName"] "Host" 40
            }
        }
        if ($CarrierHits -gt 25) {
            Add-Finding "4663: additional carrier reads suppressed" "LOW" ("{0} total" -f $CarrierHits) "Security log" "Info" 0
        }
    } catch { }

    # ---------------------------------------------------------------------------------------------
    # D3. ASP.NET code-generation artifacts
    # ---------------------------------------------------------------------------------------------
    Write-Host "[D3] ASP.NET compiler artifacts (generated source, App_Web assemblies)..." -ForegroundColor Cyan
    $AspTemp = @(
        "$env:SystemRoot\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files",
        "$env:SystemRoot\Microsoft.NET\Framework\v4.0.30319\Temporary ASP.NET Files"
    )
    # Generic .NET type names prove nothing: every compiled page references HttpResponse, and
    # MachineName appears in MachineKey handling. Only the payload-specific strings can drive a
    # finding, and the generic ones are reported as context at zero weight.
    $DistinctiveStrings = @('aspnet_webadmin','Sub R(__ctrl)','#Const P=1','X-NemesIIS','NEMESIIS-RCE:','__NEM_','NEMESIIShosak')
    $SourceStrings = @('Shared Sub New','HttpContext.Current.Response','aspnet_webadmin','Windows\WinSxS',
                       '#ExternalSource','Sub R(__ctrl)','#Const P=1','X-NemesIIS','NEMESIIS-RCE:')
    $AsmStrings = @('X-NemesIIS','NEMESIIS-RCE:','__NEM_','aspnet_webadmin','HttpContext.Current.Response')
    $AsmGeneric = @('HttpResponse','MachineName')

    foreach ($Dir in $AspTemp) {
        if (-not (Test-Path -LiteralPath $Dir)) { continue }
        $Files = @(Get-ChildItem -LiteralPath $Dir -Recurse -File -Force |
            Where-Object { $_.LastWriteTime -ge $FileCut -or $_.CreationTime -ge $FileCut })
        foreach ($F in $Files) {
            if ($F.Length -gt 20971520) { continue }
            $Ext = $F.Extension.ToLower()
            $Text = $null
            if ($Ext -eq ".vb" -or $Ext -eq ".cs" -or $Ext -eq ".cmdline" -or $Ext -eq ".rsp" -or $Ext -eq ".err" -or $Ext -eq ".tmp") {
                $Text = Get-FileText $F.FullName 5242880
                if ($Text) {
                    $Matched = @($SourceStrings | Where-Object { $Text.Contains($_) })
                    $Distinct = @($Matched | Where-Object { $DistinctiveStrings -contains $_ })
                    $Unicode = ($Text -match '\u201D|\u201C|\uFF02') -and ($Text -match '\u2028|\u2029')
                    if (($Distinct.Count -ge 1 -and $Matched.Count -ge 2) -or ($Unicode -and $Matched.Count -ge 2)) {
                        Add-Finding "Generated source contains NemesIIS payload strings" "HIGH" `
                            ("Matched: {0}; unicode breakout: {1}" -f ($Matched -join ", "), $Unicode) $F.FullName "Host" 45
                    }
                }
            } elseif ($Ext -eq ".dll" -and $F.Name -like "App_Web_*") {
                $Text = Get-FileText $F.FullName 20971520
                if ($Text) {
                    $Matched = @($AsmStrings | Where-Object { $Text.Contains($_) })
                    $Generic = @($AsmGeneric | Where-Object { $Text.Contains($_) })
                    if ($Matched.Count -ge 1) {
                        Add-Finding "Compiled ASP.NET assembly contains PoC marker strings" "HIGH" `
                            ("Payload marker: {0}" -f ($Matched -join ", ")) $F.FullName "Host" 45
                    } elseif ($Generic.Count -ge 2) {
                        Add-Finding "App_Web assembly references generic ASP.NET types only (not a payload marker)" "LOW" `
                            ("References {0}; no payload-specific string - normal compiler output" -f ($Generic -join ", ")) `
                            $F.FullName "Info" 0
                    }
                }
            }
        }
        if ($Files.Count -gt 0) {
            $Recent = @($Files | Where-Object { $_.Name -like "App_Web_*" }).Count
            Add-Finding "ASP.NET code-generation activity in window" "LOW" `
                ("{0} file(s), {1} App_Web assembly(ies); normal on first-request compilation" -f $Files.Count, $Recent) `
                $Dir "Info" 0
        }
    }

    # ---------------------------------------------------------------------------------------------
    # D4. Files created near an exploit request
    # ---------------------------------------------------------------------------------------------
    Write-Host "[D4] Files created within $CorrelationSeconds s of an exploit request..." -ForegroundColor Cyan
    $Script:CorrReported = 0
    $Script:CorrSuppressed = 0
    $Script:CorrDense = 0
    $CorrDenseLimit = 6

    function Find-CorrelatedFiles {
        param([string[]]$Dirs, [string[]]$OnlyExt)
        foreach ($Dir in $Dirs) {
            if (-not (Test-Path -LiteralPath $Dir)) { continue }
            $Files = Get-ChildItem -LiteralPath $Dir -Recurse -File -Force |
                Where-Object { $_.CreationTime -ge $FileCut -or $_.LastWriteTime -ge $FileCut }
            foreach ($F in $Files) {
                $Ext = $F.Extension.ToLower()
                if ($NoiseExt -contains $Ext) { continue }
                if ($Script:IsRDGateway -and $F.Name -match '(?i)OProcSessId\.dat$') { continue }
                if ($OnlyExt -and ($OnlyExt -notcontains $Ext)) { continue }
                if ($F.FullName -match '\\logs\\LogFiles\\|Temporary ASP\.NET Files') { continue }
                if ($F.FullName.StartsWith($OutputDir, [StringComparison]::OrdinalIgnoreCase)) { continue }
                if (-not ((Test-NearRequest $F.CreationTime) -or (Test-NearRequest $F.LastWriteTime))) { continue }
                $Density = [Math]::Max((Get-NearRequestCount $F.CreationTime), (Get-NearRequestCount $F.LastWriteTime))
                if ($Density -gt $CorrDenseLimit) { $Script:CorrDense++; continue }
                if ($Script:CorrReported -ge 150) { $Script:CorrSuppressed++; continue }
                $Script:CorrReported++
                $Sev = "MEDIUM"; $Weight = 12
                if (($ExecExt -contains $Ext) -or $F.Name -match '^o_[a-z0-9]{6}\.txt$') { $Sev = "HIGH"; $Weight = 20 }
                Add-Finding "File created or modified shortly after an exploit request" $Sev `
                    ("Created {0}; modified {1}; {2} bytes; {3} exploit request(s) in the same +/-{4}s" -f `
                     $F.CreationTime, $F.LastWriteTime, $F.Length, $Density, $CorrelationSeconds) `
                    $F.FullName "Host" $Weight
            }
        }
    }

    if ($Script:ReqTimes.Count -gt 0) {
        Find-CorrelatedFiles -Dirs ($TempRoots + @("C:\Users\Public", "C:\Windows\Tasks")) -OnlyExt $null
        Find-CorrelatedFiles -Dirs ($WebRoots + @("C:\inetpub", "$env:ProgramData", "$env:SystemRoot\System32\inetsrv")) -OnlyExt $ExecExt
        if ($Script:CorrDense -gt 0) {
            Add-Finding "Correlation skipped for busy periods" "LOW" `
                ("{0} file(s) ignored: more than {1} exploit requests inside +/-{2}s, so timing proves nothing for them" -f `
                 $Script:CorrDense, $CorrDenseLimit, $CorrelationSeconds) "Correlation scan" "Info" 0
        }
        if ($Script:CorrSuppressed -gt 0) {
            Add-Finding "Correlated-file results truncated" "LOW" ("{0} further match(es) not listed" -f $Script:CorrSuppressed) "Correlation scan" "Info" 0
        }
    } else {
        Add-Finding "Correlation skipped: no exploit-shaped requests in window" "LOW" "Nothing to correlate against" "Correlation scan" "Info" 0
    }

    # ---------------------------------------------------------------------------------------------
    # D5. TDGate implant and tunnelling client (recursive walk - slow)
    # ---------------------------------------------------------------------------------------------
    Write-Host "`n[D5] TDGate implant scan (recursive; this is the slow one)..." -ForegroundColor Cyan
    $ScanDirs = @($WinTemp, "$env:SystemRoot\System32\inetsrv", $env:ProgramData, "C:\inetpub") + $TempRoots
    if ($FullDiskScan) {
        $ScanDirs += (Get-PSDrive -PSProvider FileSystem | Where-Object { $_.Root -match '^[A-Z]:\\$' } | ForEach-Object { $_.Root })
    }
    $ScanDirs = @($ScanDirs | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -Unique)

    foreach ($Dir in $ScanDirs) {
        # -Include is unreliable with -LiteralPath on Windows PowerShell 5.1: it can return every
        # file in the tree, which then gets labelled from the wrong branch. Filter by name here.
        # Timestamp is checked before the file is read or hashed, so old files cost nothing.
        Get-ChildItem -LiteralPath $Dir -Recurse -File -Force -ErrorAction SilentlyContinue |
            Where-Object { ($_.Name -eq "nw.exe" -or $_.Name -eq ".dsync_rs.cache") -and
                           ($_.CreationTime -ge $FileCut -or $_.LastWriteTime -ge $FileCut) } |
            ForEach-Object {
                $Hash = Get-Sha256 $_.FullName
                if ($_.Name -eq "nw.exe") {
                    $Text = Get-FileText $_.FullName 20971520
                    $StringHits = @()
                    if ($Text) { $StringHits = @($TdGateStrings | Where-Object { $Text.Contains($_) }) }
                    if ($Hash -eq $TdGateHash) {
                        Add-ArtifactFinding "TDGate artifact" "HIGH" 45 ("SHA-256 matches the analysed TDGate sample") $_.FullName -Definitive
                        return
                    }
                    if ($StringHits.Count -ge 2) {
                        Add-ArtifactFinding "TDGate artifact" "HIGH" 40 ("{0} TDGate strings inside: {1}" -f $StringHits.Count, ($StringHits -join ", ")) $_.FullName
                        return
                    }
                    Add-ArtifactFinding "nw.exe present (filename only)" "MEDIUM" 10 `
                        ("no TDGate hash and no TDGate strings; nw.exe is also the NW.js runtime name, so this is weak on its own") $_.FullName
                } else {
                    Add-ArtifactFinding "TDGate cache marker (.dsync_rs.cache)" "MEDIUM" 14 `
                        ("embedded string in TDGate; a loose file with this name needs an accompanying nw.exe to be meaningful") $_.FullName
                }
            }
    }

    # ---------------------------------------------------------------------------------------------
    # D6. Process creation and file events
    # ---------------------------------------------------------------------------------------------
    Write-Host "[D6] Security 4688 and Sysmon 1/11/23..." -ForegroundColor Cyan
    $ChildRegex = 'whoami\.exe|hostname\.exe|ipconfig\.exe|tasklist\.exe|netstat\.exe|net1?\.exe|route\.exe|cmd\.exe|powershell\.exe|certutil\.exe|curl\.exe|bitsadmin\.exe|reg\.exe|findstr\.exe|cscript\.exe|mshta\.exe|wmic\.exe|systeminfo\.exe'
    $Script:VbcCount = 0
    $Script:VbcTimes = New-Object System.Collections.Generic.List[datetime]
    $Script:ShellEvents = New-Object System.Collections.Generic.List[object]
    $Script:ProcParseErrors = 0
    $Has4688 = $false
    $HasSysmon = $false

    function Test-ProcessRecord {
        param($When, $Parent, $Child, $CmdLine, $Source)
        if (-not $Child) { return }
        if ($Parent -and $Parent -match 'w3wp\.exe$') {
            if ($Child -match 'vbc\.exe$') {
                $Script:VbcCount++
                if ($When) { $Script:VbcTimes.Add($When) }
                return
            }
            if ($When -and $Child -match '(?i)(cmd|powershell|pwsh|wscript|cscript|mshta)\.exe$') {
                $Script:ShellEvents.Add([pscustomobject]@{
                    When = $When; Child = (Split-Path $Child -Leaf); Cmd = (Limit-Text $CmdLine 160); Source = $Source })
            }
            $Sev = "MEDIUM"; $Weight = 20
            if (($Child -match $ChildRegex) -or ($CmdLine -and $CmdLine -match $CmdRegex)) { $Sev = "HIGH"; $Weight = 40 }
            if (Test-BenignW3wpChild (Split-Path $Child -Leaf) $CmdLine) { $Sev = "LOW"; $Weight = 3 }
            Add-Finding "$Source w3wp.exe child process" $Sev `
                ("{0}; {1}; {2}" -f $When, $Child, (Limit-Text $CmdLine 240)) $Source "Host" $Weight
        } elseif ($CmdLine -and $CmdLine -match $CmdRegex) {
            Add-Finding "$Source command matches NemesIIS post-exploitation pattern" "HIGH" `
                ("{0}; {1}; {2}" -f $When, $Child, (Limit-Text $CmdLine 240)) $Source "Host" 30
        }
    }

    try {
        $SecEvents = @(Get-WinEvent -FilterHashtable @{ LogName = "Security"; Id = 4688; StartTime = $StartTime } -MaxEvents 50000 -ErrorAction Stop)
        $Has4688 = $SecEvents.Count -gt 0
        foreach ($Evt in $SecEvents) {
            # One malformed record must not abort the rest of the log.
            try {
                $D = Get-EventData $Evt
                Test-ProcessRecord $Evt.TimeCreated $D["ParentProcessName"] $D["NewProcessName"] $D["CommandLine"] "Security 4688"
            } catch { $Script:ProcParseErrors++ }
        }
    } catch { }

    try {
        $SysEvents = @(Get-WinEvent -FilterHashtable @{ LogName = "Microsoft-Windows-Sysmon/Operational"; Id = 1; StartTime = $StartTime } -MaxEvents 50000 -ErrorAction Stop)
        $HasSysmon = $true
        foreach ($Evt in $SysEvents) {
            try {
                $D = Get-EventData $Evt
                Test-ProcessRecord $Evt.TimeCreated $D["ParentImage"] $D["Image"] $D["CommandLine"] "Sysmon 1"
            } catch { $Script:ProcParseErrors++ }
        }
    } catch { }

    # The published chain compiles VB twice, then runs a command. A shell start preceded by a
    # compile in the same worker is the sequence itself, not two unrelated events.
    if ($Script:ShellEvents.Count -gt 0 -and $Script:VbcTimes.Count -gt 0) {
        $Shells = @($Script:ShellEvents | Sort-Object When |
            Group-Object { "{0}|{1}" -f $_.When.Ticks, $_.Child } | ForEach-Object { $_.Group[0] })
        $Chained = @()
        foreach ($E in $Shells) {
            $Prior = @($Script:VbcTimes | Where-Object { $_ -le $E.When -and ($E.When - $_).TotalSeconds -le 180 })
            if ($Prior.Count -ge 1) { $Chained += $E }
        }
        if ($Chained.Count -gt 0) {
            Add-Finding "Compile-then-shell sequence: vbc.exe then a command shell, both from w3wp.exe" "HIGH" `
                ("{0} shell start(s) preceded by a VB compile within 180s; first {1} at {2} ({3}); {4} compile event(s) total" -f `
                 $Chained.Count, $Chained[0].Child, $Chained[0].When, $Chained[0].Cmd, $Script:VbcTimes.Count) `
                $Chained[0].Source "Host" 45
        }
    }

    if ($Script:VbcCount -gt 0) {
        Add-Finding "vbc.exe started by w3wp.exe (compiles occur in pairs per request)" "MEDIUM" `
            ("{0} event(s); normal for first-request compilation, suspicious if correlated with exploit requests" -f $Script:VbcCount) `
            "vbc.exe" "Host" 12
    }

    if ($Script:ProcParseErrors -gt 0) {
        Add-Finding "Process event records could not be parsed" "LOW" `
            ("{0} record(s) skipped; process evidence may be incomplete" -f $Script:ProcParseErrors) "Telemetry" "Info" 0
    }

    if (-not $Has4688 -and -not $HasSysmon) {
        Add-Finding "No process-creation telemetry available" "LOW" `
            "4688 command-line auditing and Sysmon are both absent: host process evidence cannot be assessed" "Telemetry" "Info" 0
    }

    # ---------------------------------------------------------------------------------------------
    # D7. Persistence
    # ---------------------------------------------------------------------------------------------
    Write-Host "[D7] Persistence: web shells, accounts, tasks, IIS modules..." -ForegroundColor Cyan
    # Extension filter is explicit: -Include with -LiteralPath is unreliable on PowerShell 5.1.
    $WebShellExt = @('.aspx','.ashx','.asmx','.asp','.cshtml','.config')
    $ShellStrings = @('Request.Files','Request["','FromBase64String','ProcessStartInfo','cmd.exe /c',
                      'eval(','execute(','WScript.Shell','Assembly.Load','BinaryWrite')
    foreach ($Root in $WebRoots) {
        $Files = Get-ChildItem -LiteralPath $Root -Recurse -File -Force -ErrorAction SilentlyContinue |
            Where-Object { $WebShellExt -contains $_.Extension.ToLower() -and
                           ($_.CreationTime -ge $FileCut -or $_.LastWriteTime -ge $FileCut) }
        foreach ($F in $Files) {
            $Text = Get-FileText $F.FullName 5242880
            $Hits = @()
            if ($Text) { $Hits = @($ShellStrings | Where-Object { $Text.Contains($_) }) }
            # Vendor roots (RDWeb, RpcProxy, Exchange ClientAccess/FrontEnd) are patched in place,
            # so age alone is not a persistence signal and three primitives are needed, not two.
            $Vendor = Test-VendorWebRoot $F.FullName
            $Needed = if ($Vendor) { 3 } else { 2 }
            if ($Hits.Count -ge $Needed -and $F.Extension -ne ".config") {
                Add-Finding "Possible web shell in web root (recent file with execution primitives)" "HIGH" `
                    ("Matched: {0}; created {1}" -f ($Hits -join ", "), $F.CreationTime) $F.FullName "Host" 40
            } elseif ($Vendor) {
                continue
            } else {
                Add-Finding "Recently created or modified script/config file in web root" "MEDIUM" `
                    ("Created {0}; modified {1}" -f $F.CreationTime, $F.LastWriteTime) $F.FullName "Host" 12
            }
        }
    }

    foreach ($User in (Get-LocalUser -ErrorAction SilentlyContinue)) {
        if ($User.Enabled -and $User.PasswordLastSet -and $User.PasswordLastSet -ge $FileCut) {
            Add-Finding "Local account with password set inside the window" "MEDIUM" `
                ("PasswordLastSet {0}" -f $User.PasswordLastSet) $User.Name "Host" 12
        }
    }

    foreach ($Task in (Get-ScheduledTask -ErrorAction SilentlyContinue)) {
        $TaskDate = $null
        $Parsed = [datetime]::MinValue
        if ($Task.Date -and [datetime]::TryParse([string]$Task.Date, [ref]$Parsed)) { $TaskDate = $Parsed }
        if ($TaskDate -and $TaskDate -ge $FileCut) {
            $ActionText = ($Task.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join "; "
            Add-Finding "Scheduled task registered inside the window" "MEDIUM" $ActionText ($Task.TaskPath + $Task.TaskName) "Host" 12
        }
    }

    if (Get-Command Get-WebGlobalModule -ErrorAction SilentlyContinue) {
        foreach ($Mod in (Get-WebGlobalModule -ErrorAction SilentlyContinue)) {
            if ($Mod.Image -and $Mod.Image -notmatch '(?i)^(%windir%|%SystemRoot%|[a-z]:\\Windows)') {
                Add-Finding "IIS global module outside the Windows directory (review)" "LOW" $Mod.Image $Mod.Name "Host" 2
            }
        }
    }

    # ---------------------------------------------------------------------------------------------
    # D8. Machine key exposure
    # ---------------------------------------------------------------------------------------------
    Write-Host "[D8] ASP.NET machine key exposure indicators..." -ForegroundColor Cyan
    $NetConfigDirs = @("$env:SystemRoot\Microsoft.NET\Framework64\v4.0.30319\Config",
                       "$env:SystemRoot\Microsoft.NET\Framework\v4.0.30319\Config")
    foreach ($Dir in $NetConfigDirs) {
        foreach ($Cfg in (Get-ChildItem -LiteralPath $Dir -Filter *.config -File)) {
            if ($Cfg.LastAccessTime -ge $FileCut) {
                Add-Finding "ASP.NET config file accessed inside the window" "LOW" `
                    ("LastAccess {0}; LastWrite {1}" -f $Cfg.LastAccessTime, $Cfg.LastWriteTime) $Cfg.FullName "Info" 1
            }
        }
    }
    $AutoGen = "HKLM:\SOFTWARE\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys"
    if (Test-Path $AutoGen) {
        Add-Finding "AutoGenKeys present: rotate keys if compromise is confirmed or iis2bleed was unpatched" "LOW" `
            "Values are not read or exported by this script" $AutoGen "Info" 0
    }
    Add-Finding "ViewState abuse is possible after patching if keys were stolen" "LOW" `
        "Patching does not invalidate machine keys; watch for unexplained ViewState-driven execution" "Guidance" "Info" 0


    $DeepElapsed = (Get-Date) - $DeepStart
    if ($Script:ArtifactsTooOld -gt 0) {
        Write-Host ("    {0} file(s) matched an artifact name but are dated before {1}; not read or scored" -f `
            $Script:ArtifactsTooOld, $FileCut.ToString('yyyy-MM-dd')) -ForegroundColor DarkGray
    }
    Write-Host ("`nIn-depth pass complete in {0:n1}s." -f $DeepElapsed.TotalSeconds) -ForegroundColor Cyan
}

# ---------------------------------------------------------------------------------------------
# Patch status (always runs, regardless of -SkipDeep)
# ---------------------------------------------------------------------------------------------
Write-Host "`n[Patch] Patch status (CVE-2026-142748 and CVE-2026-145705)..." -ForegroundColor Cyan

$Cv = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion"
$ProductName = [string]$Cv.ProductName
# [version]"17763.9623" reports Build as -1, so the build number has to be carried separately or
# every table lookup and the Server 2016 special case silently miss.
$BuildNumber = 0
$Ubr = 0
try { $BuildNumber = [int]$Cv.CurrentBuildNumber } catch { $BuildNumber = 0 }
try { $Ubr = [int]$Cv.UBR } catch { $Ubr = 0 }
$OsBuild = $null
if ($BuildNumber -gt 0) {
    $OsBuild = [version]("10.0.{0}.{1}" -f $BuildNumber, $Ubr)
} else {
    try { $OsBuild = [Environment]::OSVersion.Version; $BuildNumber = $OsBuild.Build } catch { }
}
$OsLabel = "$ProductName $($Cv.DisplayVersion)".Trim()
$OsBuildText = if ($BuildNumber -gt 0) { "$BuildNumber.$Ubr" } else { [string]$OsBuild }
Write-Host ("  OS: {0} build {1}" -f $OsLabel, $OsBuildText)

$IsServer2016 = ($BuildNumber -eq 14393)
$IsLegacyOs   = ($BuildNumber -gt 0 -and $BuildNumber -lt 10240)

if ($IsLegacyOs) {
    Add-PatchResult "OS support" "FAIL" ("{0}: no fix listed for CVE-2026-142748; end of support - isolate or migrate" -f $OsLabel)
}

$InstalledIds = @(Get-HotFix | ForEach-Object { $_.HotFixID })
$MatchedNetKbs = @($NetKbs | Where-Object { $InstalledIds -contains $_ })

# .NET 4.x branch and required System.Web build
$Release = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full").Release
$Required4x = $null
$Branch = $null
if ($Release -ge 533320)     { $Branch = "4.8.1"; $Required4x = [version]"4.8.9366.0" }
elseif ($Release -ge 528040) { $Branch = "4.8";   $Required4x = [version]"4.8.4813.0" }
elseif ($Release -ge 394802) { $Branch = "4.6.2-4.7.2"; $Required4x = [version]"4.7.4152.0" }

$FrameworkDirs = @("$env:SystemRoot\Microsoft.NET\Framework64\v4.0.30319",
                   "$env:SystemRoot\Microsoft.NET\Framework\v4.0.30319")
$Installed4xBuild = $null
foreach ($Dir in $FrameworkDirs) {
    $Current = Get-FileBuild (Join-Path $Dir "System.Web.dll")
    if (-not $Current) { continue }
    if (-not $Installed4xBuild) { $Installed4xBuild = $Current }
    if (-not $Required4x) {
        Add-PatchResult ".NET 4.x System.Web.dll" "VERIFY" ("Version {0}; release {1} is below 4.6.2 - confirm with Microsoft" -f $Current, $Release)
    } elseif ($Current -ge $Required4x) {
        $Note = ""
        if ($Branch -eq "4.8.1" -and $BuildNumber -eq 26300) { $Note = " (26H2 requires 4.8.10011.0; confirm)" }
        Add-PatchResult ".NET $Branch System.Web.dll ($(Split-Path $Dir -Leaf))" "PASS" ("{0} >= required {1}{2}" -f $Current, $Required4x, $Note)
    } else {
        Add-PatchResult ".NET $Branch System.Web.dll ($(Split-Path $Dir -Leaf))" "FAIL" ("{0} < required {1}" -f $Current, $Required4x)
    }
}

# .NET 3.5 (CLR 2.0) - fixed build varies by Windows version
foreach ($Dir in @("$env:SystemRoot\Microsoft.NET\Framework64\v2.0.50727",
                   "$env:SystemRoot\Microsoft.NET\Framework\v2.0.50727")) {
    $Current = Get-FileBuild (Join-Path $Dir "System.Web.dll")
    if (-not $Current) { continue }
    if ($Current.Build -ne 50727) { continue }
    if ($Current.Revision -ge 9192) {
        Add-PatchResult ".NET 3.5 System.Web.dll ($(Split-Path $Dir -Leaf))" "PASS" ("{0} >= 2.0.50727.9192" -f $Current)
    } elseif ($Current.Revision -ge 8990) {
        Add-PatchResult ".NET 3.5 System.Web.dll ($(Split-Path $Dir -Leaf))" "VERIFY" `
            ("{0}: fixed build is 8990, 9077 or 9192 depending on Windows version" -f $Current)
    } else {
        Add-PatchResult ".NET 3.5 System.Web.dll ($(Split-Path $Dir -Leaf))" "FAIL" ("{0} < 2.0.50727.8990" -f $Current)
    }
}

if ($MatchedNetKbs.Count -gt 0) {
    Add-PatchResult ".NET fix KB present" "PASS" ($MatchedNetKbs -join ", ")
} else {
    Add-PatchResult ".NET fix KB present" "VERIFY" "No known KB via Get-HotFix; a superseding update may be installed - rely on the file build"
}

# Restart pending
$PendingReboot = (Test-Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending") -or
                 (Test-Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired")
if (-not $PendingReboot) {
    $Pfr = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager" -Name PendingFileRenameOperations -ErrorAction SilentlyContinue).PendingFileRenameOperations
    if ($Pfr) { $PendingReboot = $true }
}
if ($PendingReboot) {
    Add-PatchResult "Restart" "FAIL" "Reboot pending: patched binaries are on disk but a pre-patch http.sys / runtime can stay loaded until restart"
} else {
    Add-PatchResult "Restart" "PASS" "No pending reboot detected"
}

# Workers still holding a pre-patch System.Web
if ($Required4x) {
    $StaleWorkers = 0
    $CheckedWorkers = 0
    foreach ($P in (Get-Process -Name w3wp -ErrorAction SilentlyContinue)) {
        try {
            $Mod = $P.Modules | Where-Object { $_.ModuleName -eq "System.Web.dll" } | Select-Object -First 1
            if (-not $Mod) { continue }
            $CheckedWorkers++
            if ([version]$Mod.FileVersionInfo.FileVersion -lt $Required4x) { $StaleWorkers++ }
        } catch { }
    }
    if ($CheckedWorkers -eq 0) {
        Add-PatchResult "IIS worker processes" "VERIFY" "No w3wp.exe with System.Web.dll loaded; re-check while the site is serving"
    } elseif ($StaleWorkers -gt 0) {
        Add-PatchResult "IIS worker processes" "FAIL" ("{0} of {1} worker(s) loaded a pre-patch System.Web; recycle or restart IIS" -f $StaleWorkers, $CheckedWorkers)
    } else {
        Add-PatchResult "IIS worker processes" "PASS" ("{0} worker(s) running the patched runtime" -f $CheckedWorkers)
    }
}

# iis2bleed by OS build
$HttpSysNoPatch = $false
$HttpSysStatus = "VERIFY"
if ($BuildNumber -gt 0 -and $HttpSysFixByBuild.ContainsKey($BuildNumber)) {
    $Min = $HttpSysFixByBuild[$BuildNumber]
    if ($OsBuild -ge $Min) {
        Add-PatchResult "iis2bleed http.sys (CVE-2026-145705)" "PASS" ("build {0} >= {1}" -f $OsBuildText, $Min)
        $HttpSysStatus = "PASS"
    } else {
        Add-PatchResult "iis2bleed http.sys (CVE-2026-145705)" "FAIL" ("build {0} < {1}; apply the December cumulative update" -f $OsBuildText, $Min)
        $HttpSysStatus = "FAIL"
    }
} elseif ($IsServer2016) {
    Add-PatchResult "iis2bleed http.sys (CVE-2026-145705)" "FAIL" `
        "Windows Server 2016 is not listed by Microsoft for this CVE; treat as unpatched and unverified"
    $HttpSysNoPatch = $true
    $HttpSysStatus = "FAIL"
} elseif ($IsLegacyOs) {
    Add-PatchResult "iis2bleed http.sys (CVE-2026-145705)" "FAIL" ("{0}: no fix listed; end of support" -f $OsLabel)
    $HttpSysNoPatch = $true
    $HttpSysStatus = "FAIL"
} else {
    Add-PatchResult "iis2bleed http.sys (CVE-2026-145705)" "VERIFY" `
        ("build {0} is not in the published fixed-build table; confirm in the Security Update Guide" -f $OsBuildText)
}

# Overall patch verdict
$Fails = @($PatchResults | Where-Object { $_.Status -eq "FAIL" })
$Verifies = @($PatchResults | Where-Object { $_.Status -eq "VERIFY" })
if ($Fails.Count -gt 0) {
    $Verdict = "NOT PATCHED / EXPLOITABLE"
    $VerdictColor = "Red"; $VerdictSeverity = "HIGH"; $VerdictWeight = 0
    $OnlyHttpSys = $true
    foreach ($F in $Fails) { if ($F.Component -notlike "iis2bleed*") { $OnlyHttpSys = $false } }
    if ($OnlyHttpSys -and $HttpSysNoPatch) {
        if ($IsServer2016) { $Verdict += " - No Server 2016 patch currently available" }
        else { $Verdict += " - No $OsLabel patch currently available" }
    }
} elseif ($Verifies.Count -gt 0) {
    $Verdict = "LIKELY PATCHED - CONFIRM ITEMS MARKED VERIFY"; $VerdictColor = "Yellow"; $VerdictSeverity = "MEDIUM"; $VerdictWeight = 0
} else {
    $Verdict = "PATCHED (all checks passed)"; $VerdictColor = "Green"; $VerdictSeverity = "LOW"; $VerdictWeight = 0
}
foreach ($R in $PatchResults) {
    $Sev = switch ($R.Status) { "FAIL" { "HIGH" } "VERIFY" { "MEDIUM" } default { "LOW" } }
    Add-Finding "Patch status: $($R.Component)" $Sev $R.Detail $R.Status "Patch" $VerdictWeight
}
Add-Finding "OVERALL PATCH VERDICT" $VerdictSeverity $Verdict $env:COMPUTERNAME "Patch" 0

# ---------------------------------------------------------------------------------------------
# Likelihood of infection - final verdict
# ---------------------------------------------------------------------------------------------
Write-Host "`n[VERDICT] Likelihood of infection..." -ForegroundColor Cyan

$FinalResult = Get-InfectionScore $Findings
$Score = $FinalResult.Score
$HostGroups = $FinalResult.Groups

if ($Score -ge 60) {
    $InfVerdict = "LIKELY COMPROMISED"
    $InfDetail = "Multiple independent host signals. Isolate before rebooting, preserve IIS and HTTPERR logs, then rebuild or clean."
    $InfColor = "Red"
} elseif ($Score -ge 25) {
    $InfVerdict = "PROBABLE COMPROMISE - TREAT AS COMPROMISED"
    $InfDetail = "Host-level signals corroborate exploitation. Isolate and preserve evidence before remediation."
    $InfColor = "Red"
} elseif ($Score -ge 10) {
    $InfVerdict = "SUSPICIOUS - MANUAL REVIEW REQUIRED"
    $InfDetail = "Weak or single-source host signal. Review the listed items against change records."
    $InfColor = "Yellow"
} elseif ($ExploitRequests.Count -gt 0) {
    $InfVerdict = "EXPLOITATION ATTEMPTED - NO HOST EVIDENCE FOUND"
    $InfDetail = "Requests only. Confirm process and file telemetry coverage before relying on this."
    $InfColor = "Yellow"
} else {
    $InfVerdict = "NO EVIDENCE OF EXPLOITATION OR COMPROMISE"
    $InfDetail = "No exploit-shaped requests and no host indicators inside the window."
    $InfColor = "Green"
}

Add-Finding "LIKELIHOOD OF INFECTION" $(if ($Score -ge 25) { "HIGH" } elseif ($Score -ge 10) { "MEDIUM" } else { "LOW" }) `
    ("Score {0}/100. {1}" -f $Score, $InfDetail) $InfVerdict "Verdict" 0

$Contributors = ($HostGroups | Sort-Object { ($_.Group | Measure-Object -Property Weight -Maximum).Maximum } -Descending |
    Select-Object -First 8 | ForEach-Object {
        "{0} ({1})" -f $_.Name, ($_.Group | Measure-Object -Property Weight -Maximum).Maximum
    }) -join "; "
if ($Contributors) { Write-Host ("  Contributors: " + $Contributors) -ForegroundColor Gray }

# ---------------------------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------------------------
$Findings | Select-Object Time, Computer, Category, Severity, Check, Item, Detail |
    Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8

$High = @($Findings | Where-Object { $_.Severity -eq "HIGH" }).Count
$Med  = @($Findings | Where-Object { $_.Severity -eq "MEDIUM" }).Count
$Low  = @($Findings | Where-Object { $_.Severity -eq "LOW" }).Count

$Summary = @(
    "NemesIIS (CVE-2026-142748) compromise assessment v$($Script:Version)",
    "Host: $env:COMPUTERNAME | OS: $OsLabel build $OsBuildText | admin: $IsAdmin",
    "Role: $Script:RoleName | inspection floor: $($FileCut.ToString('yyyy-MM-dd'))",
    "Window: $($StartTime.ToString('s')) to $((Get-Date).ToString('s'))",
    "",
    "PATCH VERDICT:   $Verdict",
    "PRELIMINARY:     $PrelimVerdict (fast pass, score $PrelimScore/100, $($FastElapsed.TotalSeconds.ToString('n1'))s)",
    "INFECTION:       $InfVerdict (score $Score/100, all checks)",
    "",
    "Exploit-shaped requests (IIS + HTTPERR): $($ExploitRequests.Count)",
    "Carrier reads (4663): $CarrierHits",
    "Distinct client IPs: $(@($ExploitRequests | Where-Object { $_.ClientIp } | ForEach-Object { $_.ClientIp } | Select-Object -Unique).Count)",
    "",
    "Findings: HIGH=$High MEDIUM=$Med LOW=$Low",
    "CSV:      $CsvPath",
    "Evidence: $EvidencePath",
    "",
    "Patching does not evict an attacker and does not invalidate stolen machine keys.",
    "If compromise is confirmed: isolate first, preserve IIS/HTTPERR logs and o_*.txt files, then rotate pool credentials and machine keys."
)
$Summary | Set-Content -LiteralPath $TxtPath -Encoding UTF8
Write-Host ""
$Summary | ForEach-Object { Write-Host $_ -ForegroundColor Cyan }

Write-Host ""
if ($Score -ge 25) {
    Write-Host "VERDICT: $InfVerdict - isolate before rebooting, preserve logs, then rotate credentials and machine keys." -ForegroundColor Red
} elseif ($Score -ge 10 -or $ExploitRequests.Count -gt 0) {
    Write-Host "VERDICT: $InfVerdict - review the evidence file and confirm telemetry coverage." -ForegroundColor Yellow
} else {
    Write-Host "VERDICT: $InfVerdict" -ForegroundColor Green
}
Write-Host "Patch status: $Verdict" -ForegroundColor $VerdictColor
