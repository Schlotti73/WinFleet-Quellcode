# M3-Probe auf der Test-VM, als Administrator in Windows PowerShell 5.1 oder 7 ausfuehren.
# Baut auf der M2-Probe auf: Fehlt der Dienst, laeuft zuerst .\Test-M2.ps1.
#
# Ablauf:
#   1. inventory.scan: Auftrag kommt als done an, der Server hat danach ein Inventar
#   2. 7-Zip in einer aelteren Version als MSI maschinenweit installieren
#   3. Absichtlicher Fehlschlag: Der Test sperrt die Download-Adressen des 7-Zip-
#      Installers in der hosts-Datei. winget.upgrade muss nach 3 Versuchen als failed
#      ankommen. (Die gehaltene Sperre Global\_MSIExecute ignoriert Windows Installer,
#      siehe Lauf vom 26.11.2026.)
#   4. Unterbrechung: Adressen weiter gesperrt, Upgrade starten, Dienst in der Pause
#      zwischen zwei Versuchen beenden und neu starten. Der Auftrag kommt als
#      failed/interrupted an und wird nicht wiederholt.
#   5. Sperre aufgehoben, run.now mit Teil winget: 7-Zip wird aktualisiert. Andere
#      veraltete Pakete werden mitversucht, ihr Ergebnis zaehlt nicht fuer die Probe.
#   6. Inventar danach: 7-Zip ohne offenes Update
# Ergebnis: ergebnis\m3-<Zeit>.json mit Agent- und Serverlog. Dauer etwa 15 bis 30 Minuten.
#
#   .\Test-M3.ps1             Probe ausfuehren
#   .\Test-M3.ps1 -Cleanup    wie .\Test-M2.ps1 -Cleanup; 7-Zip bleibt installiert
param([switch]$Cleanup)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3.0
# winfleet-server schreibt UTF-8; ohne das liest PowerShell die Ausgabe in der Konsolen-Codepage.
[Console]::OutputEncoding = [Text.Encoding]::UTF8

$Here = Split-Path -Parent $MyInvocation.MyCommand.Path
$Store = Join-Path $env:ProgramData 'wus'
$AgentLog = Join-Path $Store 'log\agent.log'
$ServerData = Join-Path $Here 'server-data'
$ServerExe = Join-Path $Here 'winfleet-server.exe'
$ServiceName = 'winfleet-agent'
$PackageId = '7zip.7zip'

$HostsFile = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
$HostsMark = '# winfleet-m3'

# Entfernt die Sperreintraege dieses Tests aus der hosts-Datei.
function Remove-HostsBlock {
    if (-not (Test-Path $HostsFile)) { return }
    $lines = @([IO.File]::ReadAllLines($HostsFile))
    $keep = @($lines | Where-Object { $_ -notlike "*$HostsMark" })
    if ($keep.Count -ne $lines.Count) {
        [IO.File]::WriteAllLines($HostsFile, [string[]]$keep)
        & ipconfig.exe /flushdns | Out-Null
    }
}

if ($Cleanup) { Remove-HostsBlock; & (Join-Path $Here 'Test-M2.ps1') -Cleanup; return }

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Bitte als Administrator ausfuehren.' }

function Invoke-Server([string[]]$Arguments) {
    $ErrorActionPreference = 'Continue'
    $rest = @($Arguments | Select-Object -Skip 1)
    $out = & $ServerExe $Arguments[0] -data $ServerData @rest 2>$null
    if ($LASTEXITCODE -ne 0) { throw "winfleet-server $($Arguments -join ' ') fehlgeschlagen" }
    return $out
}

# Wartet, bis der Auftrag einen Endzustand hat. Liefert Zeile und Ergebnisdaten.
function Wait-WinFleetJob([string]$JobId, [int]$Minutes) {
    $deadline = (Get-Date).AddMinutes($Minutes)
    do {
        Start-Sleep -Seconds 5
        $out = @(Invoke-Server @('job', '-result', $JobId))
        $line = [string]$out[0]
    } while ($line -notmatch 'status=(failed|done|rejected|expired)' -and (Get-Date) -lt $deadline)
    $data = $null
    if ($out.Count -gt 1) { $data = ($out[1..($out.Count - 1)] -join "`n") | ConvertFrom-Json }
    return [pscustomobject]@{ line = $line; data = $data; finished = ($line -match 'status=(failed|done|rejected|expired)') }
}

# Parameter gehen ueber eine Datei: Windows PowerShell 5.1 entfernt die
# Anfuehrungszeichen, wenn JSON als Argument an ein Programm geht.
function Send-Command([string]$Name, [string]$Params) {
    $a = @('send')
    if ($Params) {
        $file = Join-Path $env:TEMP 'winfleet-m3-params.json'
        [IO.File]::WriteAllText($file, $Params, (New-Object Text.UTF8Encoding($false)))
        $a += @('-params-file', $file)
    }
    $a += @($script:AgentId, $Name)
    return ([string](Invoke-Server $a | Select-Object -Last 1)).Trim()
}

function Get-SevenZipEntry {
    $keys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
    return @(Get-ItemProperty $keys -ErrorAction SilentlyContinue |
        Where-Object { $_.PSObject.Properties['DisplayName'] -and $_.DisplayName -like '7-Zip*' })
}

# Liest ein Feld aus den Ergebnisdaten. Leere Felder fehlen im JSON (omitempty),
# und StrictMode bricht beim Zugriff auf fehlende Eigenschaften ab.
function Get-Field($Object, [string]$Name) {
    if ($null -ne $Object -and $Object.PSObject.Properties[$Name]) { return $Object.$Name }
    return $null
}

function Get-InventoryRow([string]$Id) {
    $rows = @(Invoke-Server @('inventory', $script:AgentId))
    return @($rows | Where-Object { $_ -match ('^' + [regex]::Escape($Id) + '\s') }) | Select-Object -First 1
}

# Vorbereitung: M2-Aufbau, falls noch nicht vorhanden.
if (-not (Get-Service $ServiceName -ErrorAction SilentlyContinue)) {
    Write-Host 'Dienst fehlt, fuehre zuerst .\Test-M2.ps1 aus ...'
    & (Join-Path $Here 'Test-M2.ps1')
}
if (-not (Get-Process winfleet-server -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $ServerExe })) {
    throw 'Testserver laeuft nicht. Erst .\Test-M3.ps1 -Cleanup, dann erneut starten.'
}
$row = Invoke-Server @('agents') | Select-Object -Skip 1 | Where-Object { $_ -match $env:COMPUTERNAME } | Select-Object -First 1
if (-not $row) { throw 'Agent nicht beim Testserver bekannt.' }
$script:AgentId = ($row -split '\s+')[0]

$checks = [ordered]@{}
$report = [ordered]@{ started = (Get-Date).ToString('s'); computer = $env:COMPUTERNAME; agent_id = $script:AgentId
    agent_version = (& (Join-Path $env:ProgramFiles 'WinFleet\winfleet-agent.exe') version); checks = $checks }

# Bricht ein Schritt ab, wird das Ergebnis trotzdem abgelegt, mit dem Fehler.
try {
# 1. Inventar
Write-Host '1. inventory.scan ...'
$j = Wait-WinFleetJob (Send-Command 'inventory.scan' '') 10
$inv = @(Invoke-Server @('inventory', $script:AgentId))
$checks.inventory = [ordered]@{
    ok      = ($j.line -match 'status=done' -and [string]$inv[0] -match '^Stand .*, [1-9][0-9]* Pakete')
    job     = $j.line
    summary = [string]$inv[0]
    sample  = @($inv | Select-Object -Skip 1 -First 15)
}

# 2. Aeltere 7-Zip-Version als MSI
Write-Host '2. 7-Zip in aelterer Version als MSI installieren ...'
$ErrorActionPreference = 'Continue'
$versions = @(& winget.exe show --id $PackageId -e --versions --source winget --accept-source-agreements 2>$null |
    ForEach-Object { $_.Trim() } | Where-Object { $_ -match '^[0-9]+(\.[0-9]+)+$' })
$ErrorActionPreference = 'Stop'
if ($versions.Count -lt 2) { throw "Versionen von $PackageId nicht lesbar: $($versions -join ',')" }
$old = $versions[1]
$ErrorActionPreference = 'Continue'
# Ein vorhandenes (neueres) 7-Zip zuerst entfernen, sonst verweigert das MSI den Downgrade.
if (@(Get-SevenZipEntry).Count) {
    Write-Host '  vorhandenes 7-Zip entfernen ...'
    & winget.exe uninstall --id $PackageId -e --silent --source winget --accept-source-agreements --force 2>&1 | Out-Null
}
# Der Katalog nennt den MSI-Installer je nach Manifest msi oder wix.
foreach ($type in 'msi', 'wix') {
    & winget.exe install --id $PackageId -e --version $old --scope machine --installer-type $type --silent --source winget `
        --accept-package-agreements --accept-source-agreements --force 2>&1 | Out-Null
    $installExit = $LASTEXITCODE
    if ($installExit -eq 0) { break }
}
$ErrorActionPreference = 'Stop'
$entries = Get-SevenZipEntry
$isMsi = [bool](@($entries | Where-Object { $_.PSObject.Properties['WindowsInstaller'] -and $_.WindowsInstaller -eq 1 }).Count)
$checks.old_version_installed = [ordered]@{
    ok            = ($installExit -eq 0 -and $isMsi)
    version       = $old
    newest        = $versions[0]
    winget_exit   = $installExit
    is_msi        = $isMsi
    entries       = @($entries | ForEach-Object { "$($_.DisplayName) $($_.DisplayVersion)" })
}
Write-Host '  Inventar mit der alten Version erheben ...'
[void](Wait-WinFleetJob (Send-Command 'inventory.scan' '') 10)
$checks.old_version_installed.inventory_row = [string](Get-InventoryRow $PackageId)

# 3. Absichtlicher Fehlschlag ueber gesperrte Download-Adressen
Write-Host '3. Upgrade bei gesperrtem Download (3 Versuche mit 2 Minuten Pause) ...'
$ErrorActionPreference = 'Continue'
$blocked = @()
foreach ($type in 'msi', 'wix') {
    foreach ($l in @(& winget.exe show --id $PackageId -e --installer-type $type --source winget --accept-source-agreements 2>$null)) {
        foreach ($m in [regex]::Matches([string]$l, 'https?://([A-Za-z0-9.-]+)')) { $blocked += $m.Groups[1].Value.ToLowerInvariant() }
    }
}
$ErrorActionPreference = 'Stop'
# Nie Microsoft-Adressen sperren, sonst faellt auch der Katalog aus.
$blocked = @($blocked | Where-Object { $_ -notmatch '(^|\.)(microsoft|windows|azureedge|msft)\.' } | Sort-Object -Unique)
if (-not $blocked.Count) { throw "Keine Download-Adressen fuer $PackageId gefunden." }
Write-Host "  gesperrt: $($blocked -join ', ')"
Remove-HostsBlock
try {
    $add = foreach ($h in $blocked) { "0.0.0.0 $h $HostsMark"; ":: $h $HostsMark" }
    [IO.File]::AppendAllText($HostsFile, "`r`n" + ($add -join "`r`n") + "`r`n")
    & ipconfig.exe /flushdns | Out-Null
    $j = Wait-WinFleetJob (Send-Command 'winget.upgrade' ('{"id":"' + $PackageId + '"}')) 15
    $p = $null
    if ($j.data -and $j.data.PSObject.Properties['package']) { $p = $j.data.package }
    $checks.deliberate_failure = [ordered]@{
        ok      = ($j.line -match 'status=failed' -and $p -and (Get-Field $p 'outcome') -eq 'failed' -and (Get-Field $p 'attempts') -eq 3)
        blocked = $blocked
        job     = $j.line
        package = $p
    }

    # 4. Unterbrechung mitten im Auftrag
    Write-Host '4. Dienst mitten im Auftrag beenden ...'
    $jobId = Send-Command 'winget.upgrade' ('{"id":"' + $PackageId + '"}')
    $deadline = (Get-Date).AddMinutes(3)
    $startedLine = $null
    while (-not $startedLine -and (Get-Date) -lt $deadline) {
        Start-Sleep -Seconds 2
        $startedLine = Get-Content $AgentLog -Encoding UTF8 | Where-Object { $_ -match 'Auftrag startet' -and $_ -match $jobId } | Select-Object -First 1
    }
    Start-Sleep -Seconds 20
    $watch = [Diagnostics.Stopwatch]::StartNew()
    & sc.exe stop $ServiceName | Out-Null
    while ((Get-Service $ServiceName).Status -ne 'Stopped' -and $watch.Elapsed.TotalSeconds -lt 60) { Start-Sleep -Seconds 1 }
    $stoppedIn = [int]$watch.Elapsed.TotalSeconds
    & sc.exe start $ServiceName | Out-Null
    $j = Wait-WinFleetJob $jobId 5
    $checks.interrupted = [ordered]@{
        ok         = ([bool]$startedLine -and $j.line -match 'status=failed' -and $j.line -match 'fehler=interrupted')
        started    = [bool]$startedLine
        stopped_in = $stoppedIn
        job        = $j.line
    }
} finally {
    Remove-HostsBlock
}

# 5. Lauf mit freier Sperre
Write-Host '5. run.now mit Teil winget (bis 45 Minuten) ...'
$j = Wait-WinFleetJob (Send-Command 'run.now' '{"parts":["winget"]}') 45
$packages = @()
if ($j.data -and $j.data.PSObject.Properties['winget'] -and $j.data.winget.PSObject.Properties['packages']) { $packages = @($j.data.winget.packages) }
$seven = $packages | Where-Object { (Get-Field $_ 'id') -eq $PackageId } | Select-Object -First 1
$checks.upgrade_run = [ordered]@{
    ok       = ($j.finished -and $seven -and (Get-Field $seven 'outcome') -eq 'upgraded')
    job      = $j.line
    seven    = $seven
    packages = @($packages | ForEach-Object { '{0}: {1} {2} -> {3} {4} ({5} Versuche)' -f (Get-Field $_ 'id'), (Get-Field $_ 'outcome'), (Get-Field $_ 'from_version'), (Get-Field $_ 'to_version'), (Get-Field $_ 'error'), (Get-Field $_ 'attempts') })
}

# 6. Inventar danach
Start-Sleep -Seconds 10
$after = [string](Get-InventoryRow $PackageId)
$checks.inventory_after = [ordered]@{ ok = ($after -and $after -notmatch '\sja\s'); row = $after; summary = [string](@(Invoke-Server @('inventory', $script:AgentId))[0]) }
} catch {
    $report.error = "$($_.Exception.Message) (Zeile $($_.InvocationInfo.ScriptLineNumber))"
    Write-Host "Abbruch: $($report.error)"
}

# Ergebnis ablegen.
$outDir = Join-Path $Here 'ergebnis'
New-Item -ItemType Directory -Path $outDir -Force | Out-Null
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$report.finished = (Get-Date).ToString('s')
$report.all_ok = -not $report.Contains('error') -and -not @($checks.Values | Where-Object { -not $_.ok })
$report | ConvertTo-Json -Depth 6 | Set-Content (Join-Path $outDir "m3-$stamp.json") -Encoding UTF8
if (Test-Path $AgentLog) { Copy-Item $AgentLog (Join-Path $outDir "agent-m3-$stamp.log") }
Copy-Item (Join-Path $ServerData 'server.log') (Join-Path $outDir "server-m3-$stamp.log")

foreach ($k in $checks.Keys) {
    $mark = if ($checks[$k].ok) { 'OK    ' } else { 'FEHLER' }
    Write-Host "$mark $k"
}
Write-Host "Ergebnis: $outDir\m3-$stamp.json"
Write-Host 'Aufraeumen: .\Test-M3.ps1 -Cleanup (7-Zip bleibt installiert)'
