<#
.SYNOPSIS
    Finds Java runtimes on a Windows host and checks them against the Java4Shell (CVE-2026-114938) fixed versions.

.DESCRIPTION
    - Finds every jvm.dll, so runtimes bundled inside other applications are included.
    - Reads the version from each runtime's "release" file or file metadata. Java itself is never executed.
    - Classifies each runtime as VULNERABLE, PATCHED, NOT AFFECTED or REVIEW.
    - Checks whether this CPU can reach the vulnerable code (x86-64 with AVX-512 VBMI).
    - Looks for the known workaround flags in environment variables and running Java processes.

.PARAMETER RootPath
    Optional. One or more extra folders to search recursively.
    Example: D:\Apps

.EXAMPLE
    .\Audit-JavaRuntimes.ps1

.EXAMPLE
    .\Audit-JavaRuntimes.ps1 -RootPath 'D:\Apps','E:\Services'

.NOTES
    Read-only. Does not modify any files or transmit data.
    Run as Administrator so that service processes and other users' folders are visible.
    Run in PowerShell 7.4 or later for the CPU check. Everything else works in 5.1.
#>

[CmdletBinding()]
param (
    [string[]]$RootPath
)

# First release of each supported line with the fix (November 17, 2026)
# Source: OpenJDK update repositories and the Oracle November 2026 security update
$fixedVersions = @{
    17 = "17.0.21.1"
    21 = "21.0.13.1"
    25 = "25.0.5.1"
    27 = "27.0.1.1"
}
$firstAffected17   = "17.0.6"               # The vulnerable code was added to Java 17 in this update
$unfixedReleases   = 18, 19, 20, 22, 23, 24, 26
$fixedJava8PerfUpdate = 513                 # Oracle Java SE 8 Enterprise Performance Pack only

function Compare-JavaVersion {
    # Java versions can have more than four parts (17.0.21.0.3), which [version] does not support
    param ([string]$Left, [string]$Right)

    $l = @($Left  -split '\.' | ForEach-Object { [int]$_ })
    $r = @($Right -split '\.' | ForEach-Object { [int]$_ })
    for ($i = 0; $i -lt [Math]::Max($l.Count, $r.Count); $i++) {
        $a = if ($i -lt $l.Count) { $l[$i] } else { 0 }
        $b = if ($i -lt $r.Count) { $r[$i] } else { 0 }
        if ($a -ne $b) { return [Math]::Sign($a - $b) }
    }
    return 0
}

function Get-RuntimeInfo {
    param ([string]$JavaHome)

    $info = @{ Version = ""; Vendor = ""; Arch = ""; IsOpenJ9 = $false; IsPerf = $false; GraalVM = ""; Source = "" }

    # In a Java 8 JDK the release file is one level above the jre folder
    $releaseFile = Join-Path $JavaHome "release"
    if (-not (Test-Path -LiteralPath $releaseFile) -and (Split-Path $JavaHome -Leaf) -eq "jre") {
        $releaseFile = Join-Path (Split-Path $JavaHome -Parent) "release"
    }

    if (Test-Path -LiteralPath $releaseFile) {
        $text = (Get-Content -LiteralPath $releaseFile -ErrorAction SilentlyContinue) -join "`n"
        if ($text -match '(?m)^JAVA_VERSION="?([^"\r\n]+)')    { $info.Version = $Matches[1]; $info.Source = "release file" }
        if ($text -match '(?m)^IMPLEMENTOR="?([^"\r\n]+)')     { $info.Vendor  = $Matches[1] }
        if ($text -match '(?m)^OS_ARCH="?([^"\r\n]+)')         { $info.Arch    = $Matches[1] }
        if ($text -match '(?m)^GRAALVM_VERSION="?([^"\r\n]+)') { $info.GraalVM = $Matches[1] }
        $info.IsOpenJ9 = $text -match '(?im)^(JVM_VARIANT|JVM_VERSION)=.*openj9'
        $info.IsPerf   = $text -match '1\.8\.0_\d+-perf'
    }
    if (Test-Path -LiteralPath (Join-Path $JavaHome "bin\j9vm")) { $info.IsOpenJ9 = $true }

    if (-not $info.Version) {
        $dll = Get-ChildItem -LiteralPath (Join-Path $JavaHome "bin") -Filter "jvm.dll" -Recurse -File -ErrorAction SilentlyContinue |
            Select-Object -First 1
        if ($dll -and $dll.VersionInfo.FileVersion -match '^\d+(\.\d+)+') {
            $info.Version = $Matches[0]
            $info.Vendor  = $dll.VersionInfo.CompanyName
            $info.Source  = "jvm.dll"
        }
    }
    return $info
}

function Get-JavaStatus {
    param ([hashtable]$Info)

    if ($Info.IsOpenJ9) {
        return @{ Status = "NOT AFFECTED"; Detail = "OpenJ9 runtime (such as IBM Semeru). It does not use the vulnerable HotSpot code" }
    }
    if ($Info.Arch -match '^(aarch64|arm|x86$|i\d86)') {
        return @{ Status = "NOT AFFECTED"; Detail = "The vulnerable code exists only in x86-64 builds" }
    }
    if ($Info.Version -notmatch '^\d+(\.\d+)*') {
        return @{ Status = "REVIEW"; Detail = "Version could not be read. Check with: java -version" }
    }
    $version = $Matches[0]
    $parts   = $version -split '\.'

    # Java 8 reports 1.8.0_511 in the release file and 8.0.x in file metadata
    if ($version -match '^1\.8\.' -or $parts[0] -eq "8") {
        if ($Info.IsPerf) {
            $update = if ($Info.Version -match '_(\d+)') { [int]$Matches[1] } else { 0 }
            if ($update -ge $fixedJava8PerfUpdate) {
                return @{ Status = "PATCHED"; Detail = "Enterprise Performance Pack with the Java4Shell fix" }
            }
            return @{ Status = "VULNERABLE"; Detail = "Enterprise Performance Pack. Fixed in 8u$fixedJava8PerfUpdate-perf" }
        }
        if ($Info.GraalVM) {
            return @{ Status = "REVIEW"; Detail = "GraalVM $($Info.GraalVM) on Java 8. Check Oracle's advisory for this GraalVM release" }
        }
        if ($Info.Source -ne "release file") {
            return @{ Status = "REVIEW"; Detail = "Java 8. Only Oracle's Enterprise Performance Pack is affected. Check for 'perf' in: java -version" }
        }
        return @{ Status = "NOT AFFECTED"; Detail = "Standard Java 8 does not contain the vulnerable code" }
    }

    $major = [int]$parts[0]
    if ($Info.GraalVM -and $major -lt 17) {
        return @{ Status = "REVIEW"; Detail = "GraalVM $($Info.GraalVM) on Java $major. Check Oracle's advisory for this GraalVM release" }
    }
    if ($major -lt 17) {
        return @{ Status = "NOT AFFECTED"; Detail = "The vulnerable code was added after this version" }
    }
    if ($major -eq 17 -and (Compare-JavaVersion $version $firstAffected17) -lt 0) {
        return @{ Status = "NOT AFFECTED"; Detail = "Predates the vulnerable code ($firstAffected17), but is missing years of other security fixes. Update it" }
    }
    if ($major -in $unfixedReleases) {
        return @{ Status = "VULNERABLE"; Detail = "Java $major is out of support and has no fix. Move to 17, 21, 25 or 27" }
    }
    if (-not $fixedVersions.ContainsKey($major)) {
        return @{ Status = "REVIEW"; Detail = "Java $major is not known to this script. Check your vendor's advisory" }
    }
    if ((Compare-JavaVersion $version $fixedVersions[$major]) -lt 0) {
        return @{ Status = "VULNERABLE"; Detail = "Fixed in $($fixedVersions[$major]). Update to the latest Java $major release" }
    }
    return @{ Status = "PATCHED"; Detail = "Includes the Java4Shell fix" }
}

function Get-WorkaroundFlag {
    # Returns the flag that turns off the vulnerable code, or nothing. The last setting on a command line wins.
    param ([string]$Options)

    $base64 = [regex]::Matches($Options, '-XX:([+-])UseBASE64Intrinsics')
    if ($base64.Count -and $base64[$base64.Count - 1].Groups[1].Value -eq "-") { return "-XX:-UseBASE64Intrinsics" }

    $avx = [regex]::Matches($Options, '-XX:UseAVX=(\d+)')
    if ($avx.Count -and [int]$avx[$avx.Count - 1].Groups[1].Value -le 2) { return $avx[$avx.Count - 1].Value }

    if ($Options -match '-XX:DisableIntrinsic=\S*_base64_decodeBlock') { return "-XX:DisableIntrinsic=_base64_decodeBlock" }
}

function Get-CpuExposure {
    # Returns Exposed, NotExposed or Unknown. PowerShell can only read this CPU feature on .NET 8 or later (7.4+).
    if ($env:PROCESSOR_ARCHITECTURE -eq "ARM64" -or $env:PROCESSOR_ARCHITEW6432 -eq "ARM64") { return "NotExposed" }

    $vbmi = "System.Runtime.Intrinsics.X86.Avx512Vbmi" -as [type]
    if (-not $vbmi) { return "Unknown" }
    if ($vbmi::IsSupported) { return "Exposed" }
    return "NotExposed"
}

Write-Host "=== Java4Shell Runtime Audit - $env:COMPUTERNAME ===" -ForegroundColor Cyan

# --- CPU ---
$cpu = Get-CpuExposure
switch ($cpu) {
    "Exposed"    { Write-Host "CPU: supports AVX-512 VBMI. Vulnerable runtimes on this host are exposed." -ForegroundColor Red }
    "NotExposed" { Write-Host "CPU: no AVX-512 VBMI. The vulnerable code cannot run on this hardware, but still update: VMs can move to other hosts." -ForegroundColor Green }
    "Unknown"    { Write-Host "CPU: could not be checked. Run in PowerShell 7.4 or later, or treat this host as exposed." -ForegroundColor Yellow }
}

# --- Workaround flags that apply to every JVM ---
foreach ($name in "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS") {
    foreach ($scope in "Machine", "User") {
        $flag = Get-WorkaroundFlag ([Environment]::GetEnvironmentVariable($name, $scope))
        if ($flag) { Write-Host "Workaround: $flag is set in $name ($scope). Processes started before it was set are not covered." -ForegroundColor Yellow }
    }
}

# --- Running processes that have loaded a JVM (java.exe, Tomcat, and other launchers) ---
$running = @()
$commandLines = @{}
if (Get-Command Get-CimInstance -ErrorAction SilentlyContinue) {
    Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | ForEach-Object { $commandLines[[int]$_.ProcessId] = $_.CommandLine }
}
foreach ($process in (Get-Process -ErrorAction SilentlyContinue)) {
    $jvm = $null
    try { $jvm = $process.Modules | Where-Object { $_.ModuleName -eq "jvm.dll" } | Select-Object -First 1 } catch { continue }
    if ($jvm) {
        $running += [pscustomobject]@{ Name = $process.ProcessName; Id = $process.Id; Jvm = $jvm.FileName; CommandLine = $commandLines[[int]$process.Id] }
    }
}

# --- Folders to search ---
$searchRoots = @()
$searchRoots += $env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramData, $env:JAVA_HOME
if ($env:SystemDrive) {
    $searchRoots += "Java", "tools", "Tomcat", "Apps" | ForEach-Object { "$env:SystemDrive\$_" }
    foreach ($user in (Get-ChildItem -LiteralPath "$env:SystemDrive\Users" -Directory -ErrorAction SilentlyContinue)) {
        $searchRoots += ".jdks", ".gradle\jdks", "scoop\apps", "AppData\Local\Programs" | ForEach-Object { Join-Path $user.FullName $_ }
    }
}
foreach ($java in (Get-Command java -CommandType Application -All -ErrorAction SilentlyContinue)) {
    $searchRoots += Split-Path $java.Source -Parent
}
$searchRoots = @($searchRoots | Where-Object { $_ -and (Test-Path -LiteralPath $_) })

foreach ($root in $RootPath) {
    if (Test-Path -LiteralPath $root) {
        $searchRoots += $root
    } else {
        Write-Host "WARNING: Root path '$root' does not exist. Skipping." -ForegroundColor Yellow
    }
}

Write-Host "Searching for Java runtimes. This can take a few minutes..."
$jvmFiles = @($running | ForEach-Object { $_.Jvm })
foreach ($root in ($searchRoots | Sort-Object -Unique)) {
    $jvmFiles += Get-ChildItem -LiteralPath $root -Filter "jvm.dll" -Recurse -File -Force -ErrorAction SilentlyContinue |
        ForEach-Object { $_.FullName }
}

# <home>\bin\server\jvm.dll -> <home>
$javaHomes = @($jvmFiles | Sort-Object -Unique | ForEach-Object { Split-Path (Split-Path (Split-Path $_ -Parent) -Parent) -Parent } | Sort-Object -Unique)

if (-not $javaHomes) {
    Write-Host "No Java runtimes found in the locations searched." -ForegroundColor Green
    Write-Host "If Java is installed somewhere else, run again with -RootPath."
    exit 0
}

# --- Check each runtime ---
$colors  = @{ "VULNERABLE" = "Red"; "REVIEW" = "Yellow"; "PATCHED" = "Green"; "NOT AFFECTED" = "Green" }
$summary = @{ "VULNERABLE" = 0; "REVIEW" = 0; "PATCHED" = 0; "NOT AFFECTED" = 0 }

foreach ($javaHome in $javaHomes) {
    $info   = Get-RuntimeInfo -JavaHome $javaHome
    $result = Get-JavaStatus -Info $info
    $summary[$result.Status]++

    Write-Host "`n$($result.Status): $javaHome" -ForegroundColor $colors[$result.Status]
    Write-Host "    Version: $($info.Version) $($info.Vendor) (from $($info.Source))"
    Write-Host "    Detail:  $($result.Detail)"

    foreach ($process in ($running | Where-Object { (Split-Path (Split-Path (Split-Path $_.Jvm -Parent) -Parent) -Parent) -eq $javaHome })) {
        $flag = Get-WorkaroundFlag $process.CommandLine
        $note = if ($flag) { "workaround $flag on command line" } else { "no workaround on command line" }
        Write-Host "    Running: $($process.Name) (PID $($process.Id)), $note"
    }
}

Write-Host "`nVulnerable: $($summary['VULNERABLE'])  Review: $($summary['REVIEW'])  Patched: $($summary['PATCHED'])  Not affected: $($summary['NOT AFFECTED'])" -ForegroundColor Cyan
if ($summary["VULNERABLE"]) {
    Write-Host "Restart every Java application after updating. A running process keeps using the old version." -ForegroundColor Yellow
}
Write-Host "Audit complete. A patched version does not rule out earlier compromise; run Invoke-Java4ShellIOCScan.ps1 as well." -ForegroundColor Cyan
