# M5-Probe auf der Test-VM: Zeitplan und Ausnahmen, als Administrator in Windows
# PowerShell 5.1 oder 7. Baut auf der M2-Probe auf (Dienst und Testserver laufen,
# Agent ab 0.6.0). Fehlt der Dienst, laeuft zuerst .\Test-M2.ps1; laeuft der Testserver
# nicht, etwa nach einem Neustart, startet ihn die Probe selbst.
#
# Ablauf:
#   1. 7-Zip in einer aelteren Version als MSI installieren (wie Test-M3)
#   2. Ausnahme fuer 7zip.7zip auf PC-Ebene: run.now (winget) meldet 7-Zip als excluded
#   3. Ausnahme loeschen
#   4. Wartungsfenster in 4 Minuten setzen (heute, 30 Minuten, nur winget,
#      ohne Verschieben), Policy-Abgleich abwarten, dann den SERVER STOPPEN
#   5. Der Agent startet den Lauf im Fenster selbst und aktualisiert 7-Zip
#   6. Server wieder starten: Das Ergebnis kommt nach (Lauf mit Ausloeser zeitplan)
#   7. Optional (-WithDeferral): Verschieben bei angemeldetem Nutzer, dann Lauf trotz
#      Anmeldung beim zweiten Fenster (Dauer etwa 40 Minuten mehr)
#   8. Einstellungen zuruecksetzen
# Ergebnis: ergebnis\m5-<Zeit>.json mit Agent- und Serverlog. Dauer etwa 20 Minuten.
#
#   .\Test-M5.ps1                 Probe ausfuehren
#   .\Test-M5.ps1 -WithDeferral   mit Verschieben
#   .\Test-M5.ps1 -Cleanup        wie .\Test-M2.ps1 -Cleanup; 7-Zip bleibt installiert
param([switch]$Cleanup, [switch]$WithDeferral)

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
$Addr = '127.0.0.1:8443'

if ($Cleanup) { & (Join-Path $Here 'Test-M2.ps1') -Cleanup; return }

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Bitte als Administrator ausfuehren.' }

function Invoke-Server([string[]]$Arguments) {
    $ErrorActionPreference = 'Continue'
    $rest = @($Arguments | Select-Object -Skip 1)
    $out = & $ServerExe $Arguments[0] -data $ServerData @rest 2>$null
    if ($LASTEXITCODE -ne 0) { throw "winfleet-server $($Arguments -join ' ') fehlgeschlagen" }
    return $out
}

function Write-JsonFile([string]$Name, [string]$Json) {
    $file = Join-Path $env:TEMP $Name
    [IO.File]::WriteAllText($file, $Json, (New-Object Text.UTF8Encoding($false)))
    return $file
}

function Send-Command([string]$Name, [string]$Params) {
    $a = @('send')
    if ($Params) { $a += @('-params-file', (Write-JsonFile 'winfleet-m5-params.json' $Params)) }
    $a += @($script:AgentId, $Name)
    return ([string](Invoke-Server $a | Select-Object -Last 1)).Trim()
}

function Set-Setting([string]$Key, [string]$Json) {
    if ($Json) {
        [void](Invoke-Server @('setting', '-scope', 'global', '-key', $Key, '-value-file', (Write-JsonFile "winfleet-m5-$Key.json" $Json)))
    } else {
        [void](Invoke-Server @('setting', '-scope', 'global', '-key', $Key, '-clear'))
    }
}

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

function Get-Field($Object, [string]$Name) {
    if ($null -ne $Object -and $Object.PSObject.Properties[$Name]) { return $Object.$Name }
    return $null
}

# Wartet, bis der Agent genau die Policy uebernommen hat, die der Server jetzt
# berechnet (das Long-Polling holt sie meist nach etwa einer Minute). Der Agent
# schreibt dann "Neue Policy uebernommen version=<v>" ins Log.
function Wait-PolicySync([int]$Minutes) {
    $json = (Invoke-Server @('policy', $script:AgentId)) -join "`n"
    $want = ($json | ConvertFrom-Json).version
    $deadline = (Get-Date).AddMinutes($Minutes)
    do {
        Start-Sleep -Seconds 10
        $logOk = Select-String -Path $AgentLog -Pattern "version=$want" -SimpleMatch -ErrorAction SilentlyContinue |
            Where-Object { $_.LineNumber -gt $script:LogMark }
    } while (-not $logOk -and (Get-Date) -lt $deadline)
    $script:LogMark = (Get-Content $AgentLog).Count
    return [bool]$logOk
}

function Get-SevenZipEntry {
    $keys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
    return @(Get-ItemProperty $keys -ErrorAction SilentlyContinue |
        Where-Object { $_.PSObject.Properties['DisplayName'] -and $_.DisplayName -like '7-Zip*' })
}

function Install-OldSevenZip {
    $ErrorActionPreference = 'Continue'
    $versions = @(& winget.exe show --id $PackageId -e --versions --source winget --accept-source-agreements 2>$null |
        ForEach-Object { $_.Trim() } | Where-Object { $_ -match '^[0-9]+(\.[0-9]+)+$' })
    if (@(Get-SevenZipEntry).Count) {
        & winget.exe uninstall --id $PackageId -e --silent --source winget --accept-source-agreements --force 2>&1 | Out-Null
    }
    $exit = -1
    foreach ($type in 'msi', 'wix') {
        & winget.exe install --id $PackageId -e --version $versions[1] --scope machine --installer-type $type --silent --source winget `
            --accept-package-agreements --accept-source-agreements --force 2>&1 | Out-Null
        $exit = $LASTEXITCODE
        if ($exit -eq 0) { break }
    }
    $ErrorActionPreference = 'Stop'
    return [ordered]@{ version = $versions[1]; exit = $exit }
}

function Start-TestServer([string]$LogName) {
    $log = Join-Path $ServerData $LogName
    Start-Process -FilePath $ServerExe -ArgumentList @('serve', '-data', "`"$ServerData`"", '-agent-addr', $Addr, '-web-addr', '127.0.0.1:8444', '-names', 'localhost,127.0.0.1') `
        -RedirectStandardError $log -RedirectStandardOutput (Join-Path $ServerData "$LogName.out") -WindowStyle Hidden | Out-Null
    $deadline = (Get-Date).AddSeconds(30)
    while (-not (Select-String -Path $log -Pattern 'Agent-Port bereit' -Quiet -ErrorAction SilentlyContinue)) {
        if ((Get-Date) -gt $deadline) { throw "Server startet nicht, siehe $log" }
        Start-Sleep -Milliseconds 500
    }
}

function Stop-TestServer {
    Get-Process winfleet-server -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $ServerExe } | Stop-Process -Force
}

# Fenster heute ab $Start fuer $Minutes Minuten. Wochentag wie .NET: 0 = Sonntag.
function New-WindowJson([datetime]$Start, [int]$Minutes) {
    return '[{"days":[' + [int]$Start.DayOfWeek + '],"start":"' + $Start.ToString('HH:mm') + '","minutes":' + $Minutes + '}]'
}

# Vorbereitung
if (-not (Get-Service $ServiceName -ErrorAction SilentlyContinue)) {
    Write-Host 'Dienst fehlt, fuehre zuerst .\Test-M2.ps1 aus ...'
    & (Join-Path $Here 'Test-M2.ps1')
}
# Nach einem Neustart der VM laeuft der Testserver nicht mehr; dann hier starten.
if (-not (Get-Process winfleet-server -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $ServerExe })) {
    Start-TestServer 'server-m5a.log'
    Write-Host '  Testserver gestartet'
}
$version = (& (Join-Path $env:ProgramFiles 'WinFleet\winfleet-agent.exe') version)
if ($version -notmatch '^0\.([6-9]|[1-9][0-9])\.') { throw "Agent $version ist zu alt (ab 0.6.0). Erst .\Test-M5.ps1 -Cleanup, dann erneut starten." }
$row = Invoke-Server @('agents') | Select-Object -Skip 1 | Where-Object { $_ -match $env:COMPUTERNAME } | Select-Object -First 1
if (-not $row) { throw 'Agent nicht beim Testserver bekannt.' }
$script:AgentId = ($row -split '\s+')[0]
$script:LogMark = (Get-Content $AgentLog).Count

$checks = [ordered]@{}
$report = [ordered]@{ started = (Get-Date).ToString('s'); computer = $env:COMPUTERNAME; agent_id = $script:AgentId; agent_version = $version; checks = $checks }

try {
    # Ohne Verschieben, damit der angemeldete Testnutzer den Lauf nicht aufhaelt.
    Set-Setting 'defer_when_user' 'false'
    Set-Setting 'reboot' '"never"'
    [void](Wait-PolicySync 4)

    # 1. Alte 7-Zip-Version
    Write-Host '1. 7-Zip in aelterer Version installieren ...'
    $old = Install-OldSevenZip
    $checks.old_version = [ordered]@{ ok = ($old.exit -eq 0); version = $old.version; exit = $old.exit }

    # 2. Ausnahme auf PC-Ebene
    Write-Host '2. Ausnahme fuer 7-Zip, dann run.now (winget) ...'
    $exId = ([string](Invoke-Server @('exclude', '-scope', "pc:$($script:AgentId)", '-kind', 'package', '-target', $PackageId, '-reason', 'M5-Probe') | Select-Object -Last 1)).Trim()
    $synced = Wait-PolicySync 6
    $j = Wait-WinFleetJob (Send-Command 'run.now' '{"parts":["winget"]}') 45
    $pkgs = @()
    $w = Get-Field $j.data 'winget'
    if ($w) { $pkgs = @(Get-Field $w 'packages') }
    $seven = $pkgs | Where-Object { (Get-Field $_ 'id') -eq $PackageId } | Select-Object -First 1
    $checks.exclusion = [ordered]@{ ok = ($synced -and $seven -and (Get-Field $seven 'outcome') -eq 'excluded'); synced = $synced; job = $j.line
        seven = $seven }

    # 3. Ausnahme loeschen
    Write-Host '3. Ausnahme loeschen ...'
    [void](Invoke-Server @('exclude', '-delete', $exId))
    $checks.exclusion_removed = [ordered]@{ ok = (Wait-PolicySync 6) }

    # 4. Fenster in 4 Minuten, dann Server stoppen
    $start = (Get-Date).AddMinutes(4)
    $start = $start.AddSeconds(-$start.Second)
    Write-Host "4. Wartungsfenster ab $($start.ToString('HH:mm')) setzen, Abgleich abwarten, Server stoppen ..."
    Set-Setting 'parts' '["winget"]'
    Set-Setting 'windows' (New-WindowJson $start 30)
    $synced = Wait-PolicySync 4
    Stop-TestServer
    $stoppedAt = Get-Date
    $checks.schedule_synced = [ordered]@{ ok = $synced; window = $start.ToString('s'); server_stopped = $stoppedAt.ToString('s') }

    # 5. Lauf ohne Server
    Write-Host '5. Warten auf den geplanten Lauf ohne Server (bis 40 Minuten) ...'
    $deadline = $start.AddMinutes(40)
    $queued = $null; $finished = $null
    while ((Get-Date) -lt $deadline -and -not $finished) {
        Start-Sleep -Seconds 15
        $lines = @(Get-Content $AgentLog -Encoding UTF8 | Select-Object -Skip $script:LogMark)
        $queued = $lines | Where-Object { $_ -match 'Geplanter Lauf eingereiht' } | Select-Object -First 1
        if ($queued) { $finished = $lines | Where-Object { $_ -match 'Auftrag beendet' -and $_ -match 'run\.now' } | Select-Object -First 1 }
    }
    $checks.offline_run = [ordered]@{ ok = ([bool]$queued -and [bool]$finished -and -not (Get-Process winfleet-server -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $ServerExe }))
        queued = [string]$queued; finished = [string]$finished }

    # 6. Server wieder starten, Ergebnis kommt nach
    Write-Host '6. Server wieder starten, Nachlieferung abwarten ...'
    Start-TestServer 'server-m5.log'
    $deadline = (Get-Date).AddMinutes(5)
    $runRow = $null
    while ((Get-Date) -lt $deadline -and -not $runRow) {
        Start-Sleep -Seconds 10
        $runRow = @(Invoke-Server @('runs', '-agent', $script:AgentId, '-n', '5')) | Where-Object { $_ -match '\szeitplan\s' -or $_ -match '\sschedule\s' } | Select-Object -First 1
    }
    $checks.delivered_later = [ordered]@{ ok = ([bool]$runRow -and [string]$runRow -match 'upgraded=1'); run = [string]$runRow }

    # 7. Verschieben (optional)
    if ($WithDeferral) {
        Write-Host '7. Verschieben: zwei Fenster, beim ersten verschieben, beim zweiten trotzdem laufen (etwa 40 Minuten) ...'
        $old2 = Install-OldSevenZip
        $t1 = (Get-Date).AddMinutes(3); $t1 = $t1.AddSeconds(-$t1.Second)
        $t2 = $t1.AddMinutes(35)
        $win = '[{"days":[' + [int]$t1.DayOfWeek + '],"start":"' + $t1.ToString('HH:mm') + '","minutes":30},{"days":[' + [int]$t2.DayOfWeek + '],"start":"' + $t2.ToString('HH:mm') + '","minutes":30}]'
        Set-Setting 'defer_when_user' 'true'
        Set-Setting 'max_deferrals' '1'
        Set-Setting 'windows' $win
        [void](Wait-PolicySync 4)
        $deadline = $t2.AddMinutes(30)
        $deferred = $null; $forced = $null
        while ((Get-Date) -lt $deadline -and -not $forced) {
            Start-Sleep -Seconds 20
            $lines = @(Get-Content $AgentLog -Encoding UTF8 | Select-Object -Skip $script:LogMark)
            $deferred = $lines | Where-Object { $_ -match 'verschoben' } | Select-Object -First 1
            $forced = $lines | Where-Object { $_ -match 'Geplanter Lauf eingereiht' -and $_ -match 'trotz_anmeldung=true' } | Select-Object -First 1
        }
        $checks.deferral = [ordered]@{ ok = ([bool]$deferred -and [bool]$forced); deferred = [string]$deferred; forced = [string]$forced; old = $old2.version }
    }
} catch {
    $report.error = "$($_.Exception.Message) (Zeile $($_.InvocationInfo.ScriptLineNumber))"
    Write-Host "Abbruch: $($report.error)"
} finally {
    if (-not (Get-Process winfleet-server -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $ServerExe })) { Start-TestServer 'server-m5b.log' }
    Write-Host '8. Einstellungen zuruecksetzen ...'
    foreach ($k in 'windows', 'parts', 'defer_when_user', 'max_deferrals', 'reboot') { try { Set-Setting $k '' } catch { } }
}

$outDir = Join-Path $Here 'ergebnis'
New-Item -ItemType Directory -Path $outDir -Force | Out-Null
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$report.finished = (Get-Date).ToString('s')
$report.all_ok = -not $report.Contains('error') -and -not @($checks.Values | Where-Object { -not $_.ok })
$report | ConvertTo-Json -Depth 8 | Set-Content (Join-Path $outDir "m5-$stamp.json") -Encoding UTF8
if (Test-Path $AgentLog) { Copy-Item $AgentLog (Join-Path $outDir "agent-m5-$stamp.log") }
foreach ($l in 'server.log', 'server-m5a.log', 'server-m5.log', 'server-m5b.log') {
    $p = Join-Path $ServerData $l
    if (Test-Path $p) { Copy-Item $p (Join-Path $outDir ("server-m5-$stamp-" + $l)) }
}
foreach ($k in $checks.Keys) {
    $mark = if ($checks[$k].ok) { 'OK    ' } else { 'FEHLER' }
    Write-Host "$mark $k"
}
Write-Host "Ergebnis: $outDir\m5-$stamp.json"
