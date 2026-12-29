# Testmatrix fuer M0. Laeuft unter PowerShell 5.1 oder 7 und schreibt results-<Label>.json.
# Die Faelle 4, 5 und 8 veraendern das System und laufen nur mit -AllowChanges auf einer VM.
# Die Datei bleibt reines ASCII, weil PowerShell 5.1 Dateien ohne BOM als ANSI liest.
param(
    [Parameter(Mandatory)] [string]$ModuleManifest,
    [Parameter(Mandatory)] [string]$OutDir,
    [string[]]$Cases = @('1', '2', '3', '4', '5', '6', '7', '8'),
    [string]$Label = 'system',
    [string]$TestPackageId = '7zip.7zip',
    [switch]$AllowChanges
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3.0

# Ueber -File kommt eine Liste als ein einziger Text an.
$Cases = @($Cases | ForEach-Object { $_ -split ',' })

$script:ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$script:Results = New-Object System.Collections.ArrayList
$script:Utf8 = New-Object System.Text.UTF8Encoding($false)
$script:PowerShellExe = [Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
$ProbeText = 'Pr' + [char]0xFC + 'fung ' + [char]0xE4 + [char]0xF6 + [char]0xFC + [char]0xDF + ' ' + [char]0xC4 + [char]0xD6 + [char]0xDC + ' ' + [char]0x20AC + ' ' + [char]0x65E5 + [char]0x672C + [char]0x8A9E

function Test-IsVm {
    $model = (Get-CimInstance Win32_ComputerSystem).Model
    return $model -match 'Virtual|VMware|KVM|QEMU|HVM|Parallels'
}

function Assert-ChangesAllowed {
    if (-not $AllowChanges) { throw 'Fall veraendert das System: -AllowChanges fehlt.' }
    if (-not (Test-IsVm)) { throw 'Fall veraendert das System: Rechner ist keine VM, Abbruch.' }
}

function Write-Artifact([string]$Name, $Data) {
    $path = Join-Path $OutDir "$Label-$Name.json"
    $json = ConvertTo-Json -InputObject $Data -Depth 8
    [IO.File]::WriteAllText($path, $json, $script:Utf8)
}

function Get-MemberNames($Object) {
    if ($null -eq $Object) { return @() }
    return @($Object | Get-Member -MemberType Properties | ForEach-Object { $_.Name })
}

function Convert-Package($Package) {
    return @{
        id               = $Package.Id
        name             = $Package.Name
        source           = $Package.Source
        installedVersion = [string]$Package.InstalledVersion
        isUpdateAvailable = [bool]$Package.IsUpdateAvailable
        availableVersions = @($Package.AvailableVersions | Select-Object -First 5)
    }
}

function Convert-OperationResult($Result) {
    # Install und Update liefern PSInstallResult (InstallerErrorCode), Uninstall liefert
    # PSUninstallResult (UninstallerErrorCode). Unter StrictMode nur vorhandene Felder lesen.
    $members = @(Get-MemberNames $Result)
    $data = [ordered]@{ type = $Result.GetType().FullName; members = $members }
    foreach ($name in $members) {
        $value = $Result.$name
        $data[$name] = if ($value -is [Exception]) { '{0}: {1} (0x{2:X8})' -f $value.GetType().FullName, $value.Message, $value.HResult } else { [string]$value }
    }
    return $data
}

function Invoke-Case([string]$Id, [string]$Name, [scriptblock]$Body) {
    if ($Cases -notcontains $Id.Substring(0, 1)) { return }
    [Console]::Error.WriteLine("[$(Get-Date -Format s)] Fall $Id gestartet: $Name")
    $entry = [ordered]@{ case = $Id; name = $Name; status = 'ok'; durationMs = 0; error = $null; hresult = $null; data = $null }
    $watch = [Diagnostics.Stopwatch]::StartNew()
    try {
        $entry.data = & $Body
    } catch {
        $entry.status = 'failed'
        $entry.error = $_.Exception.Message
        $entry.hresult = '0x{0:X8}' -f $_.Exception.HResult
    }
    $watch.Stop()
    $entry.durationMs = $watch.ElapsedMilliseconds
    [void]$script:Results.Add($entry)
    [Console]::Error.WriteLine("[$(Get-Date -Format s)] Fall $Id beendet: $($entry.status)")
    Save-Results
}

function Save-Results {
    $doc = [ordered]@{ environment = $script:Environment; results = @($script:Results) }
    $path = Join-Path $OutDir "results-$Label.json"
    [IO.File]::WriteAllText($path, (ConvertTo-Json -InputObject $doc -Depth 10), $script:Utf8)
}

function Get-InteractiveUsers {
    $owners = foreach ($p in @(Get-CimInstance Win32_Process -Filter "Name='explorer.exe'")) {
        $o = Invoke-CimMethod -InputObject $p -MethodName GetOwner
        "$($o.Domain)\$($o.User)"
    }
    return @($owners | Sort-Object -Unique)
}

function Get-Environment {
    $cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $wingetExe = $null
    $wingetVersion = $null
    try {
        $wingetExe = @(Resolve-Path "$env:ProgramFiles\WindowsApps\Microsoft.DesktopAppInstaller_*_x64__8wekyb3d8bbwe\winget.exe" | ForEach-Object { $_.Path }) | Select-Object -Last 1
        if ($wingetExe) { $wingetVersion = & $wingetExe --version 2>&1 | Out-String }
    } catch {
        $wingetVersion = "nicht ermittelbar: $($_.Exception.Message)"
    }
    return [ordered]@{
        label           = $Label
        user            = [Security.Principal.WindowsIdentity]::GetCurrent().Name
        isSystem        = [Security.Principal.WindowsIdentity]::GetCurrent().IsSystem
        interactiveUsers = @(Get-InteractiveUsers)
        computerModel   = (Get-CimInstance Win32_ComputerSystem).Model
        isVm            = [bool](Test-IsVm)
        windowsBuild    = "$($cv.CurrentBuild).$($cv.UBR)"
        displayVersion  = $cv.DisplayVersion
        psVersion       = $PSVersionTable.PSVersion.ToString()
        psEdition       = $PSVersionTable.PSEdition
        psPath          = $script:PowerShellExe
        uiCulture       = [Globalization.CultureInfo]::CurrentUICulture.Name
        moduleManifest  = $ModuleManifest
        wingetExe       = $wingetExe
        wingetVersion   = if ($wingetVersion) { $wingetVersion.Trim() } else { $null }
        startedAt       = (Get-Date).ToString('o')
    }
}

function Invoke-JsonProbe([string]$Variant) {
    # Wie der spaetere Runner: Bytes ueber stdin und stdout, kein Quoting in der Befehlszeile.
    $psi = New-Object Diagnostics.ProcessStartInfo
    # Dieselbe PowerShell wie der laufende Test, damit Stufe 2 (PowerShell 7) den Vertrag auch dort prueft.
    $psi.FileName = $script:PowerShellExe
    $probe = Join-Path $script:ScriptDir 'Json-Probe.ps1'
    $psi.Arguments = "-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$probe`" -Variant $Variant"
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true

    $process = [Diagnostics.Process]::Start($psi)
    $stderrTask = $process.StandardError.ReadToEndAsync()
    $stdinBytes = $script:Utf8.GetBytes((ConvertTo-Json -InputObject @{ text = $ProbeText } -Compress))
    $process.StandardInput.BaseStream.Write($stdinBytes, 0, $stdinBytes.Length)
    $process.StandardInput.Close()
    $buffer = New-Object IO.MemoryStream
    $process.StandardOutput.BaseStream.CopyTo($buffer)
    $process.WaitForExit()

    $stdout = $script:Utf8.GetString($buffer.ToArray())
    $echo = $null
    try { $echo = ($stdout | ConvertFrom-Json).echo } catch { $echo = $null }
    return [ordered]@{
        variant   = $Variant
        exitCode  = $process.ExitCode
        echoMatch = ($echo -ceq $ProbeText)
        stdout    = $stdout
        stderr    = $stderrTask.Result
    }
}

# Katalog und Installation schreiben Versionen verschieden (26.05 gegen 26.05.00.0, Lauf 4).
# Nur rein numerische Versionen normalisieren, sonst exakter Textvergleich.
function Test-SameVersion([string]$A, [string]$B) {
    if ($A -match '^\d+(\.\d+)*$' -and $B -match '^\d+(\.\d+)*$') {
        $norm = { param($v) $parts = @($v -split '\.' | ForEach-Object { [string][long]$_ }); $n = $parts.Count; while ($n -gt 1 -and $parts[$n - 1] -eq '0') { $n-- }; $parts[0..($n - 1)] -join '.' }
        return (& $norm $A) -eq (& $norm $B)
    }
    return $A -ceq $B
}

function Find-TestPackage {
    $found = @(Find-WinGetPackage -Id $TestPackageId -MatchOption Equals -Source winget)
    if ($found.Count -ne 1) { throw "Erwartet genau einen Treffer fuer $TestPackageId, erhalten: $($found.Count)" }
    return $found[0]
}

function Get-InstalledTestPackage {
    return @(Get-WinGetPackage -Id $TestPackageId -MatchOption Equals -Source winget)
}

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$script:Environment = Get-Environment
Save-Results

Invoke-Case '1a' 'Modulsignatur pruefen' {
    $root = Split-Path -Parent $ModuleManifest
    $signatures = @(Get-ChildItem $root -Recurse -File | Get-AuthenticodeSignature)
    $notValid = @($signatures | Where-Object { $_.Status -ne 'Valid' } | ForEach-Object { "$($_.Path.Substring($root.Length)) [$($_.Status)]" })
    $manifestSignature = Get-AuthenticodeSignature $ModuleManifest
    if ($manifestSignature.Status -ne 'Valid') { throw "Manifest nicht gueltig signiert: $($manifestSignature.Status)" }
    if ($manifestSignature.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') { throw "Falscher Aussteller: $($manifestSignature.SignerCertificate.Subject)" }
    return [ordered]@{
        files      = $signatures.Count
        notValid   = $notValid
        subject    = $manifestSignature.SignerCertificate.Subject
        thumbprint = $manifestSignature.SignerCertificate.Thumbprint
    }
}

Invoke-Case '1b' 'Manipuliertes Manifest wird erkannt' {
    $copy = Join-Path $OutDir 'tampered.psd1'
    Copy-Item $ModuleManifest $copy -Force
    Add-Content -Path $copy -Value '# manipuliert'
    try {
        $status = [string](Get-AuthenticodeSignature $copy).Status
    } finally {
        Remove-Item $copy -Force
    }
    if ($status -eq 'Valid') { throw 'Manipulation nicht erkannt' }
    return @{ status = $status }
}

Invoke-Case '1c' 'Modul per absolutem Pfad laden' {
    Import-Module $ModuleManifest -Force
    $module = Get-Module Microsoft.WinGet.Client
    return [ordered]@{
        version = $module.Version.ToString()
        path    = $module.Path
        cmdlets = @(Get-Command -Module Microsoft.WinGet.Client | ForEach-Object { $_.Name })
        wingetVersion = [string](Get-WinGetVersion)
        sources = @(Get-WinGetSource | ForEach-Object { $_.Name })
    }
}

# Laeuft Fall 1 nicht mit (etwa im Admin-Lauf mit -Cases 2), ist das Modul sonst nicht geladen.
if (-not (Get-Module Microsoft.WinGet.Client) -and @($Cases | Where-Object { '2', '3', '4', '5' -contains $_ }).Count -gt 0) {
    try { Import-Module $ModuleManifest -Force } catch { [Console]::Error.WriteLine("Modul nicht geladen: $($_.Exception.Message)") }
}

Invoke-Case '2' 'Installierte Pakete und Upgrades auflisten' {
    $packages = @(Get-WinGetPackage)
    $converted = @($packages | ForEach-Object { Convert-Package $_ })
    Write-Artifact 'inventory' $converted
    return [ordered]@{
        total        = $packages.Count
        fromWinget   = @($packages | Where-Object { $_.Source -eq 'winget' }).Count
        withUpgrade  = @($packages | Where-Object { $_.IsUpdateAvailable }).Count
        members      = @(if ($packages.Count -gt 0) { Get-MemberNames $packages[0] })
        artifact     = "$Label-inventory.json"
    }
}

Invoke-Case '3' 'Suche in der Quelle winget' {
    $exact = Find-TestPackage
    if ($exact.Id -cne $TestPackageId) { throw "Exakte Suche lieferte $($exact.Id)" }
    $fuzzy = @(Find-WinGetPackage -Query 'notepad' -Source winget -Count 10)
    return [ordered]@{
        id                = $exact.Id
        name              = $exact.Name
        members           = @(Get-MemberNames $exact)
        availableVersions = @($exact.AvailableVersions | Select-Object -First 5)
        fuzzyHits         = $fuzzy.Count
        fuzzySample       = @($fuzzy | Select-Object -First 3 | ForEach-Object { $_.Id })
    }
}

Invoke-Case '4' 'Aeltere Version installieren, Scope System' {
    Assert-ChangesAllowed
    # @() noetig: Eine leere Rueckgabe ist $null, und $null.Count bricht unter StrictMode in PowerShell 7 ab.
    if (@(Get-InstalledTestPackage).Count -gt 0) { throw "$TestPackageId ist bereits installiert, VM nicht im Ausgangszustand" }
    $versions = @((Find-TestPackage).AvailableVersions)
    if ($versions.Count -lt 2) { throw 'Testpaket bietet keine aeltere Version' }
    $older = $versions[1]
    $result = Install-WinGetPackage -Id $TestPackageId -MatchOption Equals -Source winget -Version $older -Scope System -Mode Silent
    $installed = @(Get-InstalledTestPackage)
    if ([string]$result.Status -ne 'Ok') { throw "Status $($result.Status), Installer $($result.InstallerErrorCode)" }
    if ($installed.Count -ne 1 -or -not (Test-SameVersion ([string]$installed[0].InstalledVersion) $older)) { throw "Nach der Installation falsche Version: $(@($installed | ForEach-Object { $_.InstalledVersion }) -join ',')" }
    return [ordered]@{ requested = $older; newest = $versions[0]; installed = [string]$installed[0].InstalledVersion; updateAvailable = [bool]$installed[0].IsUpdateAvailable; result = Convert-OperationResult $result }
}

Invoke-Case '5a' 'Upgrade' {
    Assert-ChangesAllowed
    $before = @(Get-InstalledTestPackage)
    if ($before.Count -ne 1) { throw 'Testpaket nicht installiert, Fall 4 pruefen' }
    $result = Update-WinGetPackage -Id $TestPackageId -MatchOption Equals -Source winget -Scope System -Mode Silent
    $after = @(Get-InstalledTestPackage)
    if ([string]$result.Status -ne 'Ok') { throw "Status $($result.Status), Installer $($result.InstallerErrorCode)" }
    if ($after.Count -ne 1 -or [string]$after[0].InstalledVersion -eq [string]$before[0].InstalledVersion) { throw 'Version nach dem Upgrade unveraendert' }
    return [ordered]@{ before = [string]$before[0].InstalledVersion; after = [string]$after[0].InstalledVersion; result = Convert-OperationResult $result }
}

Invoke-Case '5b' 'Entfernen' {
    Assert-ChangesAllowed
    $result = Uninstall-WinGetPackage -Id $TestPackageId -MatchOption Equals -Source winget -Mode Silent
    $after = @(Get-InstalledTestPackage)
    if ([string]$result.Status -ne 'Ok') { throw "Status $($result.Status), Uninstaller $($result.UninstallerErrorCode)" }
    if ($after.Count -ne 0) { throw 'Paket nach dem Entfernen noch vorhanden' }
    return [ordered]@{ result = Convert-OperationResult $result }
}

Invoke-Case '6a' 'JSON mit Umlauten, Variante contract' {
    $probe = Invoke-JsonProbe 'contract'
    if (-not $probe.echoMatch) { throw "Zeichen verfaelscht, stdout: $($probe.stdout), stderr: $($probe.stderr)" }
    return $probe
}

Invoke-Case '6b' 'JSON mit Umlauten, Variante raw' {
    $probe = Invoke-JsonProbe 'raw'
    if (-not $probe.echoMatch) { throw "Zeichen verfaelscht, stdout: $($probe.stdout), stderr: $($probe.stderr)" }
    return $probe
}

Invoke-Case '7' 'Windows-Update-Suche' {
    $session = New-Object -ComObject Microsoft.Update.Session
    $searcher = $session.CreateUpdateSearcher()
    $search = $searcher.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
    $updates = foreach ($update in @($search.Updates)) {
        [ordered]@{
            title      = $update.Title
            kb         = @($update.KBArticleIDs)
            categories = @($update.Categories | ForEach-Object { @{ id = $_.CategoryID; name = $_.Name } })
            canRequestUserInput = [bool]$update.InstallationBehavior.CanRequestUserInput
        }
    }
    Write-Artifact 'wu' @($updates)
    return [ordered]@{
        resultCode    = $search.ResultCode
        count         = $search.Updates.Count
        rebootPending = (New-Object -ComObject Microsoft.Update.SystemInfo).RebootRequired
        artifact      = "$Label-wu.json"
    }
}

Invoke-Case '8' 'Unsignierter Testdienst, Reaktion von Defender' {
    Assert-ChangesAllowed
    $serviceName = 'WinUpdSpikeSvc'
    $binary = Join-Path $script:ScriptDir 'testsvc.exe'
    $resultFile = Join-Path $script:ScriptDir 'testsvc-result.json'
    if (Test-Path $resultFile) { Remove-Item $resultFile -Force }
    $since = Get-Date
    $serviceError = $null
    $report = $null
    New-Service -Name $serviceName -BinaryPathName "`"$binary`" -ps `"$script:PowerShellExe`"" -StartupType Manual | Out-Null
    try {
        Start-Service -Name $serviceName
        $deadline = (Get-Date).AddSeconds(120)
        while (-not (Test-Path $resultFile) -and (Get-Date) -lt $deadline) { Start-Sleep -Seconds 2 }
        if (Test-Path $resultFile) { $report = [IO.File]::ReadAllText($resultFile, $script:Utf8) | ConvertFrom-Json }
    } catch {
        $serviceError = $_.Exception.Message
    } finally {
        & "$env:SystemRoot\System32\sc.exe" stop $serviceName | Out-Null
        Start-Sleep -Seconds 3
        & "$env:SystemRoot\System32\sc.exe" delete $serviceName | Out-Null
    }
    $defenderEvents = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Windows Defender/Operational'; Id = 1006, 1015, 1116, 1117; StartTime = $since } -ErrorAction SilentlyContinue | ForEach-Object { "$($_.Id): $($_.Message)" })
    $threats = @(Get-MpThreatDetection -ErrorAction SilentlyContinue | Where-Object { $_.InitialDetectionTime -ge $since } | ForEach-Object { [string]$_.Resources })
    $data = [ordered]@{
        binarySignature = [string](Get-AuthenticodeSignature $binary).Status
        binaryStillExists = (Test-Path $binary)
        serviceError   = $serviceError
        report         = $report
        defenderEvents = $defenderEvents
        threats        = $threats
    }
    if ($serviceError) { throw "Dienst nicht gestartet: $serviceError" }
    if ($null -eq $report) { throw 'Dienst hat keinen Bericht geschrieben' }
    if ($defenderEvents.Count -gt 0 -or $threats.Count -gt 0) { throw "Defender hat reagiert: $($defenderEvents -join ' | ') $($threats -join ' | ')" }
    return $data
}

$script:Environment['finishedAt'] = (Get-Date).ToString('o')
Save-Results
[IO.File]::WriteAllText((Join-Path $OutDir "done-$Label.txt"), (Get-Date).ToString('o'), $script:Utf8)
