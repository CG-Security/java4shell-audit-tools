<#
.SYNOPSIS
    Scans a Windows host for signs of attempted or successful Java4Shell (CVE-2026-114938) exploitation.

.DESCRIPTION
    Checks JVM crash logs (hs_err_pid*.log), application logs, and programs started by Java.

    There are no published file hashes, domains or webshell names for Java4Shell, so this script looks
    for the side effects of the bug instead.

    Findings are labelled:
      SUSPICIOUS - a crash that matches the bug. Investigate as a possible exploit attempt.
      REVIEW     - can have an innocent cause. Look at it in context.

.PARAMETER CrashPath
    One or more folders to search for JVM crash logs.
    Default: Program Files, ProgramData, the Windows and user temp folders, and service profiles.
    Java writes crash logs to its working directory, so add your application folders if they are elsewhere.

.PARAMETER LogPath
    One or more folders holding Java application logs. There is no default.

.PARAMETER BurstThreshold
    Number of Base64 decoding errors in one log file that counts as a burst. Default: 20

.EXAMPLE
    .\Invoke-Java4ShellIOCScan.ps1

.EXAMPLE
    .\Invoke-Java4ShellIOCScan.ps1 -CrashPath 'D:\Apps' -LogPath 'C:\Program Files\Apache Software Foundation\Tomcat 10.1\logs'

.NOTES
    Read-only. Does not modify any files or transmit data.
    Run as Administrator for best results.
#>

[CmdletBinding()]
param (
    [string[]]$CrashPath = @($env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramData, $env:TEMP,
                             "$env:SystemRoot\Temp", "$env:SystemRoot\ServiceProfiles" | Where-Object { $_ }),
    [string[]]$LogPath,
    [int]$BurstThreshold = 20
)

# --- Indicators (sources in docs/incident-summary.md) ---
# Stack frames of the vulnerable decoder. It is named implDecode in Java 17 and 21, and base64_decodeBlock in 25 and later.
$base64FramePattern = '^(#\s*)?[jJvV]\s.*(StubRoutines::(implDecode|base64_decodeBlock)|java\.util\.Base64\$Decoder)'

# Error text from java.util.Base64 when it rejects bad input
$decodeErrorPattern = 'Input byte array has (incorrect ending byte|wrong 4-byte ending unit)|Last unit does not have enough valid bits|Illegal base64 character'

$shellChildren = @("cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe",
                   "certutil.exe", "bitsadmin.exe", "curl.exe", "rundll32.exe", "whoami.exe", "net.exe", "schtasks.exe")

$counts  = @{ SUSPICIOUS = 0; REVIEW = 0 }
$skipped = 0

function Write-Finding {
    param ([string]$Level, [string]$Message)

    $script:counts[$Level]++
    $color = if ($Level -eq "SUSPICIOUS") { "Red" } else { "Yellow" }
    Write-Host "${Level}: $Message" -ForegroundColor $color
}

function Write-NotChecked {
    param ([string]$Message)

    $script:skipped++
    Write-Host "NOT CHECKED: $Message" -ForegroundColor DarkYellow
}

function Test-AffectedVersion {
    # True unless the version is known to be fixed or to predate the bug
    param ([string]$Version)

    $p = @($Version -split '\.' | ForEach-Object { [int]$_ }) + 0, 0, 0, 0
    switch ($p[0]) {
        { $_ -lt 17 } { return $false }
        17 { return ($p[2] -ge 6 -and ($p[2] -lt 21 -or ($p[2] -eq 21 -and $p[3] -lt 1))) }
        21 { return ($p[2] -lt 13 -or ($p[2] -eq 13 -and $p[3] -lt 1)) }
        25 { return ($p[2] -lt 5  -or ($p[2] -eq 5  -and $p[3] -lt 1)) }
        27 { return ($p[2] -lt 1  -or ($p[2] -eq 1  -and $p[3] -lt 1)) }
    }
    return $true
}

function Get-CrashVerdict {
    # Returns SUSPICIOUS, REVIEW or NONE for the text of one crash log
    param ([string[]]$Lines)

    $header = ($Lines | Select-Object -First 40) -join "`n"
    if ($header -notmatch '(?m)^#\s+(EXCEPTION_ACCESS_VIOLATION|SIGSEGV|SIGBUS)\b') { return "NONE" }

    # The Java 8 Enterprise Performance Pack reports 1.8.0_x-perf and is affected before update 513
    if ($header -match '1\.8\.0_(\d+)-perf') {
        if ([int]$Matches[1] -ge 513) { return "NONE" }
    } elseif ($header -match 'JRE version:.*?\((\d+(\.\d+)*)') {
        if (-not (Test-AffectedVersion $Matches[1])) { return "NONE" }
    }

    # The log records the CPU features. Without AVX-512 VBMI the vulnerable code cannot have run.
    $cpuLine = $Lines | Where-Object { $_ -match '^CPU: ?total' } | Select-Object -First 1
    if ($cpuLine -and $cpuLine -notmatch '\bavx512_vbmi\b') { return "NONE" }

    # Only the crashing thread counts. Later sections list Base64 methods on healthy systems too.
    foreach ($line in $Lines) {
        if ($line -match '-\s+P R O C E S S\s+-') { break }
        if ($line -match $base64FramePattern) { return "SUSPICIOUS" }
    }
    return "REVIEW"
}

Write-Host "=== Java4Shell IOC Scan - $env:COMPUTERNAME ===" -ForegroundColor Cyan

# --- 1. JVM crash logs ---
Write-Host "`n[1/3] JVM crash logs" -ForegroundColor Cyan
$crashLogs = @()
foreach ($folder in $CrashPath) {
    if (Test-Path -LiteralPath $folder) {
        $crashLogs += Get-ChildItem -LiteralPath $folder -Filter "hs_err*.log" -Recurse -File -Force -ErrorAction SilentlyContinue
    } else {
        Write-NotChecked "$folder does not exist"
    }
}
if ($env:SystemRoot) {
    # Services often start in System32. Not searched recursively.
    $crashLogs += Get-ChildItem -LiteralPath "$env:SystemRoot\System32" -Filter "hs_err*.log" -File -Force -ErrorAction SilentlyContinue
}

$unrelated = 0
foreach ($log in ($crashLogs | Sort-Object FullName -Unique)) {
    $readError = $null
    $lines = @(Get-Content -LiteralPath $log.FullName -ErrorAction SilentlyContinue -ErrorVariable readError)
    if ($readError) { Write-NotChecked "$($log.FullName) could not be read"; continue }

    $verdict = Get-CrashVerdict -Lines $lines
    if ($verdict -eq "NONE") { $unrelated++; continue }

    $reason = if ($verdict -eq "SUSPICIOUS") { "memory crash with the Base64 decoder on the stack" } else { "memory crash on an affected Java version" }
    Write-Finding $verdict "$($log.FullName) - $reason ($($log.LastWriteTime))"
    $lines | Select-Object -First 40 | Where-Object { $_ -match '^#\s+(EXCEPTION_|SIG|JRE version|[jJvVC]\s)' } |
        ForEach-Object { Write-Host "    $_" }
}
Write-Host "Crash logs found: $($crashLogs.Count). Not related to Java4Shell: $unrelated"

# --- 2. Application logs ---
Write-Host "`n[2/3] Base64 decoding errors in application logs" -ForegroundColor Cyan
if (-not $LogPath) { Write-NotChecked "no -LogPath given" }
foreach ($folder in $LogPath) {
    if (-not (Test-Path -LiteralPath $folder)) { Write-NotChecked "$folder does not exist"; continue }

    foreach ($log in (Get-ChildItem -LiteralPath $folder -Recurse -File -Force -ErrorAction SilentlyContinue)) {
        if ($log.Extension -in ".gz", ".zip", ".7z") { Write-NotChecked "$($log.FullName) is compressed"; continue }

        $readError = $null
        $hits = @(Select-String -LiteralPath $log.FullName -Pattern $decodeErrorPattern -ErrorAction SilentlyContinue -ErrorVariable readError)
        if ($readError) { Write-NotChecked "$($log.FullName) could not be read"; continue }

        if ($hits.Count -ge $BurstThreshold) {
            Write-Finding "REVIEW" "$($log.FullName) - $($hits.Count) Base64 decoding errors"
            $hits | Select-Object -First 3 | ForEach-Object {
                $line = $_.Line.Trim()
                if ($line.Length -gt 200) { $line = $line.Substring(0, 200) + "..." }
                Write-Host "    [line $($_.LineNumber)] $line"
            }
        } elseif ($hits.Count) {
            Write-Host "$($log.FullName) - $($hits.Count) Base64 decoding error(s), below the threshold of $BurstThreshold"
        }
    }
}

# --- 3. Processes ---
Write-Host "`n[3/3] Programs started by Java" -ForegroundColor Cyan
if (Get-Command Get-CimInstance -ErrorAction SilentlyContinue) {
    # Include launchers that load Java as a DLL, such as Tomcat
    $jvmHosts = @()
    foreach ($process in (Get-Process -ErrorAction SilentlyContinue)) {
        try { if ($process.Modules.ModuleName -contains "jvm.dll") { $jvmHosts += $process.Id } } catch { continue }
    }

    $processes = @(Get-CimInstance Win32_Process)
    $parents   = @{}
    $processes | Where-Object { $_.Name -match '^(javaw?|tomcat\d*)\.exe$' -or $_.ProcessId -in $jvmHosts } |
        ForEach-Object { $parents[[int]$_.ProcessId] = $_ }

    foreach ($child in ($processes | Where-Object { $_.Name -in $shellChildren })) {
        $parent = $parents[[int]$child.ParentProcessId]
        # Windows reuses process IDs, so the parent must be older than the child
        if ($parent -and $parent.CreationDate -le $child.CreationDate) {
            Write-Finding "REVIEW" "$($parent.Name) started $($child.Name) (PID $($child.ProcessId)): $($child.CommandLine)"
        }
    }
} else {
    Write-NotChecked "process list is not available on this system"
}

# --- Summary ---
Write-Host "`nSuspicious: $($counts.SUSPICIOUS)  Review: $($counts.REVIEW)  Not checked: $skipped" -ForegroundColor Cyan
if ($counts.SUSPICIOUS) {
    Write-Host "A crash matches Java4Shell. Preserve the crash log and memory dump, and follow your IR process." -ForegroundColor Red
} elseif ($counts.REVIEW) {
    Write-Host "Nothing matched Java4Shell directly, but the findings above need review." -ForegroundColor Yellow
} else {
    Write-Host "No known indicators found in the locations checked. This does not prove the host is clean." -ForegroundColor Green
}
