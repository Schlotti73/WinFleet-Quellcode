# M6-Probe auf der Test-VM: Windows Update und Neustart-Regeln, als Administrator in
# Windows PowerShell 5.1 oder 7. Baut auf der M2-Probe auf (Agent ab 0.6.0).
# Die VM startet dabei mehrmals neu, deshalb laeuft die Probe in Phasen. Der Stand
# zwischen den Phasen steht in m6-state.json; jede Phase schreibt ergebnis\m6-<Phase>-<Zeit>.json.
#
#   .\Test-M6.ps1 -Phase scan      wu.scan: gefundene Updates und Entscheidung des Filters
#   .\Test-M6.ps1 -Phase install   run.now (wu, reboot) mit Regel never: installiert, startet nicht neu.
#                                  Prueft: nichts ausserhalb von E14 installiert (keine Treiber,
#                                  keine Funktionsupdates). Dauer bis 2 Stunden.
#   .\Test-M6.ps1 -Phase user      angemeldet, Regel when_no_user: Neustart bleibt ausstehend;
#                                  Regel never: ebenso. Kein Neustart.
#   .\Test-M6.ps1 -Phase warn      angemeldet, Regel always_with_warning: 15 Minuten Warnung, dann
#                                  Neustart. Danach anmelden und -Phase after.
#   .\Test-M6.ps1 -Phase nouser    Regel when_no_user ohne Anmeldung: Der Lauf startet in 3 Minuten
#                                  als geplante Aufgabe. SOFORT ABMELDEN mit logoff; ein geschlossenes
#                                  RDP-Fenster trennt nur und zaehlt als angemeldet. Neustart nach etwa 1 Minute.
#                                  Danach anmelden und -Phase after. Der Testserver laeuft in den
#                                  nouser-Phasen als SYSTEM-Aufgabe (winfleet-m6-server), sonst
#                                  endete er mit dem Abmelden; -Phase reset entfernt sie.
#   .\Test-M6.ps1 -Phase alwaysnouser  wie nouser mit Regel always_with_warning (ohne Warnung)
#   .\Test-M6.ps1 -Phase nevernouser   wie nouser mit Regel never: kein Neustart; nach 5 Minuten
#                                  anmelden und -Phase after.
#   .\Test-M6.ps1 -Phase manual    Neustart per Klick (system.reboot): wirkt ausserhalb des Fensters,
#                                  warnt 15 Minuten. Danach anmelden und -Phase after.
#   .\Test-M6.ps1 -Phase after     prueft den Auftrag der letzten Neustart-Phase
#   .\Test-M6.ps1 -Phase reset     Einstellungen zuruecksetzen, Hilfsschluessel und Aufgabe entfernen
#   .\Test-M6.ps1 -Phase defender  E20 (Agent ab 0.8.0 mit E20, Dauer bis 1 Stunde, VORHER SNAPSHOT):
#                                  1. defender.update per Befehl: done, Definitionen danach juenger als 24 h.
#                                  2. Der Server kennt den Stand aus dem Heartbeat (winfleet-server defender).
#                                  3. Definitionen mit MpCmdRun -RemoveDefinitions -All entfernen, Stand des
#                                     Agents loeschen, Dienst neu starten: Der Agent laedt sie von selbst nach.
#                                     Geht nur mit ausgeschaltetem Manipulationsschutz (Windows-Sicherheit),
#                                     sonst meldet die Phase das und laesst Schritt 3 aus.
#                                  Bleiben sie veraltet, stellt die Phase sie mit -SignatureUpdate wieder her.
#
# Jede Phase vergleicht zuerst winfleet-agent.exe im Paket mit der installierten und ersetzt die
# installierte, wenn sie abweicht (Dienst stoppen, kopieren, starten). So laeuft nach einem neuen
# VM-Paket auch der neue Agent.
#
# -ForcePending setzt vor user, warn, nouser, alwaysnouser und nevernouser den Registry-Schluessel
# RebootRequired, falls Windows keinen Neustart erwartet (sonst ist das Ergebnis "kein Neustart
# noetig"). Die Phase after entfernt ihn wieder.
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('scan', 'install', 'user', 'warn', 'nouser', 'alwaysnouser', 'nevernouser', 'manual', 'after', 'reset', 'defender')]
    [string]$Phase,
    [switch]$ForcePending
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3.0
# Mit Stop meldet PowerShell nur die Aufrufzeile; die Stelle im Skript steht im Stacktrace.
trap { Write-Host "Abbruch: $($_.Exception.Message)" -ForegroundColor Red; Write-Host $_.ScriptStackTrace; break }
# winfleet-server schreibt UTF-8; ohne das liest PowerShell die Ausgabe in der Konsolen-Codepage.
[Console]::OutputEncoding = [Text.Encoding]::UTF8

$Here = Split-Path -Parent $MyInvocation.MyCommand.Path
$ServerData = Join-Path $Here 'server-data'
$ServerExe = Join-Path $Here 'winfleet-server.exe'
$StateFile = Join-Path $Here 'm6-state.json'
$Addr = '127.0.0.1:8443'
$TaskName = 'winfleet-m6-probe'
$ServerTask = 'winfleet-m6-server'
$TaskJobFile = Join-Path $Here 'm6-task-job.txt'
$PendingKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
$ForcedMarker = 'HKLM:\SOFTWARE\winfleet-m6-probe'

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

function Set-Setting([string]$Key, [string]$Json) {
    if ($Json) {
        [void](Invoke-Server @('setting', '-scope', 'global', '-key', $Key, '-value-file', (Write-JsonFile "winfleet-m6-$Key.json" $Json)))
    } else {
        [void](Invoke-Server @('setting', '-scope', 'global', '-key', $Key, '-clear'))
    }
}

function Send-Command([string]$Name, [string]$Params) {
    $a = @('send')
    if ($Params) { $a += @('-params-file', (Write-JsonFile 'winfleet-m6-params.json' $Params)) }
    $a += @($script:AgentId, $Name)
    return ([string](Invoke-Server $a | Select-Object -Last 1)).Trim()
}

function Wait-WinFleetJob([string]$JobId, [int]$Minutes) {
    $deadline = (Get-Date).AddMinutes($Minutes)
    do {
        Start-Sleep -Seconds 10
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

function Wait-PolicySync([int]$Minutes) {
    $want = ((Invoke-Server @('policy', $script:AgentId)) -join "`n" | ConvertFrom-Json).version
    $log = Join-Path $env:ProgramData 'wus\log\agent.log'
    $deadline = (Get-Date).AddMinutes($Minutes)
    do {
        Start-Sleep -Seconds 10
        $ok = Select-String -Path $log -Pattern "version=$want" -SimpleMatch -ErrorAction SilentlyContinue
        # Gleiche Version schon frueher uebernommen: nichts zu tun. Der Server meldet den
        # Stand auf stderr; unter 5.1 wird das mit 2>&1 und Stop zum Abbruch, daher Continue.
        $stderr = & {
            $ErrorActionPreference = 'Continue'
            & $ServerExe policy -data $ServerData $script:AgentId 2>&1 | Where-Object { $_ -is [Management.Automation.ErrorRecord] }
        }
        $current = (@($stderr) -join ' ') -match "meldet Version `"$want`""
    } while (-not $ok -and -not $current -and (Get-Date) -lt $deadline)
    return ([bool]$ok -or $current)
}

function Wait-ServerReady([string]$Log) {
    $deadline = (Get-Date).AddSeconds(30)
    while (-not (Select-String -Path $Log -Pattern 'Agent-Port bereit' -Quiet -ErrorAction SilentlyContinue)) {
        if ((Get-Date) -gt $deadline) { throw "Server startet nicht, siehe $Log" }
        Start-Sleep -Milliseconds 500
    }
}

function Test-ServerTaskRunning {
    $task = Get-ScheduledTask -TaskName $ServerTask -ErrorAction SilentlyContinue
    return [bool]($task -and $task.State -eq 'Running')
}

function Stop-ProbeServer {
    Get-Process winfleet-server -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $ServerExe } | Stop-Process -Force
    Start-Sleep -Seconds 1
}

function Ensure-Server {
    if (Test-ServerTaskRunning) { return }
    if (Get-Process winfleet-server -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $ServerExe }) { return }
    $log = Join-Path $ServerData ("server-m6-" + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.log')
    Start-Process -FilePath $ServerExe -ArgumentList @('serve', '-data', "`"$ServerData`"", '-agent-addr', $Addr, '-web-addr', '127.0.0.1:8444', '-names', 'localhost,127.0.0.1') `
        -RedirectStandardError $log -RedirectStandardOutput "$log.out" -WindowStyle Hidden | Out-Null
    Wait-ServerReady $log
}

# Aufgabe der Probe entfernen. Ohne schtasks.exe: Unter Windows PowerShell 5.1 bricht dessen
# Fehlerausgabe bei einer fehlenden Aufgabe mit Stop das Skript ab, auch mit 2>$null.
function Remove-ProbeTask([string]$Name) {
    if (Get-ScheduledTask -TaskName $Name -ErrorAction SilentlyContinue) {
        Unregister-ScheduledTask -TaskName $Name -Confirm:$false
    }
}

# Aufgabe unter SYSTEM, ohne Zeitlimit; ohne $At startet sie nur per Start-ScheduledTask.
function Register-SystemTask([string]$Name, [string]$Execute, [string]$Argument, $At) {
    Remove-ProbeTask $Name
    $action = New-ScheduledTaskAction -Execute $Execute -Argument $Argument
    $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    $system = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    if ($At) {
        Register-ScheduledTask -TaskName $Name -Action $action -Trigger (New-ScheduledTaskTrigger -Once -At $At) -Principal $system -Settings $settings | Out-Null
    } else {
        Register-ScheduledTask -TaskName $Name -Action $action -Principal $system -Settings $settings | Out-Null
    }
}

# Fuer die Phasen ohne Anmeldung: Beim Abmelden beendet Windows alle Prozesse der Sitzung,
# also auch den Testserver aus Ensure-Server. Der Agent bekaeme den Auftrag dann erst nach
# dem Anmelden. Deshalb laeuft der Server hier als SYSTEM-Aufgabe; nach einem Neustart
# startet ihn -Phase after wieder in der Sitzung.
function Start-SystemServer {
    if (Test-ServerTaskRunning) { return }
    Stop-ProbeServer
    $log = Join-Path $ServerData ("server-m6-system-" + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.log')
    $cmdArgs = "/c `"`"$ServerExe`" serve -data `"$ServerData`" -agent-addr $Addr -web-addr 127.0.0.1:8444 -names localhost,127.0.0.1 1>`"$log.out`" 2>`"$log`"`""
    Register-SystemTask $ServerTask (Join-Path $env:SystemRoot 'System32\cmd.exe') $cmdArgs $null
    Start-ScheduledTask -TaskName $ServerTask
    Wait-ServerReady $log
    Write-Host '  Testserver laeuft als SYSTEM-Aufgabe und uebersteht das Abmelden'
}

function Remove-SystemServer {
    if (Get-ScheduledTask -TaskName $ServerTask -ErrorAction SilentlyContinue) {
        if (Test-ServerTaskRunning) { Stop-ProbeServer }
        Unregister-ScheduledTask -TaskName $ServerTask -Confirm:$false
    }
}

# Fenster ueber den ganzen Tag, damit automatische Neustarts erlaubt sind. Der
# Zeitplan startet in diesem Fenster selbst einen Lauf; damit er nicht neu startet,
# bekommt er nur den Teil winget (Set-AllDay).
$AllDay = '[{"days":[0,1,2,3,4,5,6],"start":"00:00","minutes":1440}]'

function Set-AllDay {
    Set-Setting 'parts' '["winget"]'
    Set-Setting 'defer_when_user' 'false'
    Set-Setting 'windows' $AllDay
}

# Liefert, ob der Schluessel von der Probe stammt. Erwartet Windows keinen Neustart, bricht
# die Phase ab: Sonst meldete der Agent nur "kein Neustart noetig", und die Phase saehe
# erst in -Phase after wie ein Fehler aus.
function Set-Pending {
    if ($ForcePending -and -not (Test-Path $PendingKey)) {
        New-Item -Path $PendingKey -Force | Out-Null
        New-Item -Path $ForcedMarker -Force | Out-Null
        Write-Host '  RebootRequired gesetzt (Probe)'
    }
    $cbs = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'
    if (-not (Test-Path $PendingKey) -and -not (Test-Path $cbs)) {
        throw 'Windows erwartet keinen Neustart. Die Phase bitte mit -ForcePending starten.'
    }
    return [bool](Test-Path $ForcedMarker)
}

function Clear-ForcedPending {
    if (Test-Path $ForcedMarker) {
        if (Test-Path $PendingKey) { Remove-Item $PendingKey -Force }
        Remove-Item $ForcedMarker -Force
    }
}

function Save-State($State) { $State | ConvertTo-Json -Depth 6 | Set-Content $StateFile -Encoding UTF8 }

# Richtlinie der automatischen Installation von Windows (E19): Mit einem Agent,
# der E19 umsetzt, erwartet NoAutoUpdate=0 AUOptions=2. Nur zur Information im Bericht.
function Get-AutoUpdatePolicy {
    $p = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' -ErrorAction SilentlyContinue
    if (-not $p) { return 'nicht gesetzt' }
    return (@('NoAutoUpdate', 'AUOptions') | ForEach-Object { "$_=$(Get-Field $p $_)" }) -join ' '
}

function Write-Report([string]$Name, $Report) {
    $outDir = Join-Path $Here 'ergebnis'
    New-Item -ItemType Directory -Path $outDir -Force | Out-Null
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $Report.auto_update_policy = Get-AutoUpdatePolicy
    $Report.finished = (Get-Date).ToString('s')
    # Log zuerst, damit es auch bleibt, wenn der Bericht nicht geschrieben werden kann.
    $agentLog = Join-Path $env:ProgramData 'wus\log\agent.log'
    if (Test-Path $agentLog) { Copy-Item $agentLog (Join-Path $outDir "agent-m6-$Name-$stamp.log") }
    $Report | ConvertTo-Json -Depth 10 | Set-Content (Join-Path $outDir "m6-$Name-$stamp.json") -Encoding UTF8
    $mark = if ($Report.ok) { 'OK    ' } else { 'FEHLER' }
    Write-Host "$mark $Name"
    Write-Host "Ergebnis: $outDir\m6-$Name-$stamp.json"
}

# Alter eines Zeitpunkts in Stunden. ConvertFrom-Json liefert unter 5.1 einen
# Text, unter 7 ein DateTime; beides wird in UTC verglichen.
function Get-AgeHours($Value) {
    if (-not $Value) { return $null }
    $t = $Value
    if ($t -isnot [datetime]) {
        $t = [datetime]::Parse([string]$t, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind)
    }
    return [math]::Round(((Get-Date).ToUniversalTime() - $t.ToUniversalTime()).TotalHours, 1)
}

# Defender-Stand direkt von Windows, unabhaengig vom Agent. Ohne Definitionen fehlt
# der Zeitpunkt; updated und age_hours sind dann leer.
function Get-DefenderLocal {
    $s = Get-CimInstance -Namespace 'root/Microsoft/Windows/Defender' -ClassName MSFT_MpComputerStatus -ErrorAction SilentlyContinue
    if (-not $s) { return [ordered]@{ present = $false } }
    $at = $s.AntivirusSignatureLastUpdated
    if ($at -isnot [datetime]) { $at = $null }
    $updated = $null; if ($at) { $updated = $at.ToString('s') }
    return [ordered]@{ present = $true; mode = [string]$s.AMRunningMode; antivirus = [bool]$s.AntivirusEnabled
        realtime = [bool]$s.RealTimeProtectionEnabled; tamper = [bool]$s.IsTamperProtected; version = [string]$s.AntivirusSignatureVersion
        updated = $updated; age_hours = (Get-AgeHours $at) }
}

# Veraltet heisst: mindestens 24 Stunden alt oder ohne Zeitpunkt (wie im Agent).
# Vorsicht: $null -lt 24 ist in PowerShell wahr.
function Test-DefenderStale($Local) {
    return [bool]($Local.present -and ($null -eq $Local.age_hours -or $Local.age_hours -ge 24))
}

# MpCmdRun mit Ausgabe und Exitcode. Unter 5.1 bricht stderr mit 2>&1 und Stop ab, daher Continue.
function Invoke-MpCmdRun([string[]]$Arguments) {
    $mp = Join-Path $env:ProgramFiles 'Windows Defender\MpCmdRun.exe'
    $out = & {
        $ErrorActionPreference = 'Continue'
        & $mp @Arguments 2>&1 | ForEach-Object { "$_" }
    }
    return [ordered]@{ exit = $LASTEXITCODE; output = ((@($out) -join ' ') -replace '\s+', ' ').Trim() }
}

# Neue Zeilen im Agent-Log ab Zeile $From (nach einer Rotation alle). Als reine Texte:
# Get-Content haengt jeder Zeile PSPath, PSDrive, PSProvider usw. an, und daran
# scheitert ConvertTo-Json im Bericht unter 5.1.
function Get-NewLogLines([int]$From) {
    $log = Join-Path $env:ProgramData 'wus\log\agent.log'
    $lines = @(Get-Content $log -Encoding UTF8 -ErrorAction SilentlyContinue)
    if ($lines.Count -lt $From) { $From = 0 }
    return @($lines | Select-Object -Skip $From | ForEach-Object { "$_" })
}

function Get-RebootPart($Data) {
    $r = Get-Field $Data 'reboot'
    return [pscustomobject]@{ part = $r; data = (Get-Field $r 'reboot') }
}

# Der Dienst laeuft aus dem Programmordner, den nur Test-M2 befuellt. Nach einem neuen
# VM-Paket liefe sonst der alte Agent weiter (gleiche Versionsnummer, anderer Build).
function Sync-Agent {
    $installDir = Join-Path $env:ProgramFiles 'WinFleet'
    $new = Join-Path $Here 'winfleet-agent.exe'
    $old = Join-Path $installDir 'winfleet-agent.exe'
    if (-not (Test-Path $new) -or -not (Test-Path $old)) { return $false }
    if ((Get-FileHash $new).Hash -eq (Get-FileHash $old).Hash) { return $false }
    Write-Host '  Agent im Paket weicht vom installierten ab, ersetze ihn ...'
    $log = Join-Path $env:ProgramData 'wus\log\agent.log'
    Stop-Service winfleet-agent
    (Get-Service winfleet-agent).WaitForStatus('Stopped', (New-TimeSpan -Seconds 60))
    Copy-Item $new $installDir -Force
    Copy-Item (Join-Path $Here 'runtime\*.zip') (Join-Path $installDir 'runtime') -Force
    $from = @(Get-Content $log -Encoding UTF8 -ErrorAction SilentlyContinue).Count
    Start-Service winfleet-agent
    $deadline = (Get-Date).AddSeconds(90)
    do {
        Start-Sleep -Seconds 3
        $up = @(Get-NewLogLines $from | Where-Object { $_ -match 'Agent l.uft' })
    } while ($up.Count -eq 0 -and (Get-Date) -lt $deadline)
    if ($up.Count -eq 0) { throw "Agent startet nach dem Ersetzen nicht, siehe $log" }
    return $true
}

# Vorbereitung
if ($Phase -in 'nouser', 'alwaysnouser', 'nevernouser') { Start-SystemServer } else { Ensure-Server }
$replaced = Sync-Agent
$version = (& (Join-Path $env:ProgramFiles 'WinFleet\winfleet-agent.exe') version)
if ($version -notmatch '^0\.([6-9]|[1-9][0-9])\.') { throw "Agent $version ist zu alt (ab 0.6.0)." }
$row = Invoke-Server @('agents') | Select-Object -Skip 1 | Where-Object { $_ -match $env:COMPUTERNAME } | Select-Object -First 1
if (-not $row) { throw 'Agent nicht beim Testserver bekannt.' }
$script:AgentId = ($row -split '\s+')[0]
$report = [ordered]@{ phase = $Phase; started = (Get-Date).ToString('s'); agent_version = $version; agent_replaced = $replaced; ok = $false }

switch ($Phase) {
    'scan' {
        $j = Wait-WinFleetJob (Send-Command 'wu.scan' '') 40
        # Ohne Updates liefert Get-Field $null; @($null) waere ein leeres Element.
        $updates = @(Get-Field $j.data 'updates' | Where-Object { $null -ne $_ })
        $report.job = $j.line
        $report.updates = @($updates | ForEach-Object {
            $o = Get-Field $_ 'outcome'; if (-not $o) { $o = 'wuerde installiert' }
            "$(Get-Field $_ 'id') | $o | $(Get-Field $_ 'reason') | $(Get-Field $_ 'name')" })
        $report.reboot_pending = Get-Field $j.data 'reboot_pending'
        $report.ok = ($j.line -match 'status=done')
        Save-State ([ordered]@{ scan = $updates })
    }
    'install' {
        Set-Setting 'reboot' '"never"'
        [void](Wait-PolicySync 4)
        $j = Wait-WinFleetJob (Send-Command 'run.now' '{"parts":["wu","reboot"]}') 150
        $wu = Get-Field $j.data 'wu'
        $pkgs = @(Get-Field $wu 'packages' | Where-Object { $null -ne $_ })
        $installed = @($pkgs | Where-Object { (Get-Field $_ 'outcome') -eq 'installed' })
        $bad = @($pkgs | Where-Object { (Get-Field $_ 'outcome') -eq 'installed' -and (Get-Field $_ 'name') -match '(?i)treiber|driver|version 2[0-9]H[12]|Feature|Funktionsupdate' })
        $skippedFeature = @($pkgs | Where-Object { (Get-Field $_ 'reason') -in @('feature_update', 'driver') })
        # Mit dem Stand aus -Phase scan: Kein dort als Treiber oder Funktionsupdate
        # erkanntes Update darf installiert sein.
        if (Test-Path $StateFile) {
            $scan = @((Get-Content $StateFile -Raw | ConvertFrom-Json).scan)
            $forbidden = @($scan | Where-Object { (Get-Field $_ 'reason') -in @('feature_update', 'driver') } | ForEach-Object { Get-Field $_ 'id' })
            $bad += @($installed | Where-Object { $forbidden -contains (Get-Field $_ 'id') })
        }
        $rb = Get-RebootPart $j.data
        $report.job = $j.line
        $report.wu_detail = Get-Field $wu 'detail'
        $report.wu_auto_update = Get-Field $wu 'auto_update'
        $report.packages = @($pkgs | ForEach-Object { "$(Get-Field $_ 'id') | $(Get-Field $_ 'outcome') | $(Get-Field $_ 'reason') $(Get-Field $_ 'error') | $(Get-Field $_ 'name')" })
        $report.reboot = $rb.data
        $report.no_driver_or_feature = ($bad.Count -eq 0)
        $report.skipped_driver_or_feature = $skippedFeature.Count
        $report.ok = ($j.finished -and $bad.Count -eq 0 -and $rb.data -and (Get-Field $rb.data 'state') -in @('pending', 'not_needed') -and
            ((Get-Field $rb.data 'state') -eq 'not_needed' -or (Get-Field $rb.data 'reason') -in @('rule_never', 'outside_window')))
    }
    'user' {
        $report.pending_forced = Set-Pending
        Set-AllDay
        $results = [ordered]@{}
        foreach ($rule in 'when_no_user', 'never') {
            Set-Setting 'reboot' ('"' + $rule + '"')
            [void](Wait-PolicySync 4)
            $j = Wait-WinFleetJob (Send-Command 'run.now' '{"parts":["reboot"]}') 10
            $rb = Get-RebootPart $j.data
            $want = @{ when_no_user = 'user_logged_on'; never = 'rule_never' }[$rule]
            $results[$rule] = [ordered]@{ job = $j.line; reboot = $rb.data
                ok = ((Get-Field $rb.data 'state') -eq 'pending' -and (Get-Field $rb.data 'reason') -eq $want) }
        }
        $report.rules = $results
        $report.ok = -not @($results.Values | Where-Object { -not $_.ok })
        Clear-ForcedPending
    }
    { $_ -in 'warn', 'nouser', 'alwaysnouser', 'nevernouser' } {
        $report.pending_forced = Set-Pending
        Set-AllDay
        $rule = @{ warn = 'always_with_warning'; nouser = 'when_no_user'; alwaysnouser = 'always_with_warning'; nevernouser = 'never' }[$Phase]
        Set-Setting 'reboot' ('"' + $rule + '"')
        [void](Wait-PolicySync 4)
        if ($Phase -eq 'warn') {
            $id = Send-Command 'run.now' '{"parts":["reboot"]}'
            Write-Host "Auftrag $($id): Der PC warnt jetzt 15 Minuten und startet dann neu. Danach anmelden und .\Test-M6.ps1 -Phase after"
        } else {
            # Auftrag in 3 Minuten als SYSTEM anlegen, damit der Testende sich abmelden kann.
            $params = Write-JsonFile 'winfleet-m6-task.json' '{"parts":["reboot"]}'
            Copy-Item $params (Join-Path $Here 'm6-task-params.json') -Force
            $at = (Get-Date).AddMinutes(3)
            # send gibt die Auftrags-ID aus; die Datei bekommt -Phase after. Die Liste der Laeufe
            # taugt dafuer nicht, weil der Zeitplan im Fenster selbst Laeufe startet.
            if (Test-Path $TaskJobFile) { Remove-Item $TaskJobFile -Force }
            $sendArgs = "/c `"`"$ServerExe`" send -data `"$ServerData`" -params-file `"$(Join-Path $Here 'm6-task-params.json')`" $($script:AgentId) run.now 1>`"$TaskJobFile`" 2>`"$TaskJobFile.err`"`""
            Register-SystemTask $TaskName (Join-Path $env:SystemRoot 'System32\cmd.exe') $sendArgs $at
            Write-Host "Geplante Aufgabe um $($at.ToString('HH:mm:ss')). JETZT ABMELDEN mit dem Befehl logoff (oder Start > Abmelden)." -ForegroundColor Yellow
            Write-Host 'Sperren oder RDP-Fenster schliessen reicht nicht: Eine getrennte Sitzung zaehlt als angemeldet (E12).' -ForegroundColor Yellow
            Write-Host "Danach erneut per RDP verbinden, sobald die VM wieder da ist. Nach dem Neustart (oder bei Regel never nach 5 Minuten) anmelden und .\Test-M6.ps1 -Phase after"
            $id = ''
        }
        Save-State ([ordered]@{ phase = $Phase; rule = $rule; job = $id; forced = $report.pending_forced; since = (Get-Date).ToString('o'); boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToString('o') })
        $report.ok = $true
        $report.rule = $rule
    }
    'manual' {
        Set-Setting 'windows' ''
        [void](Wait-PolicySync 4)
        $id = Send-Command 'system.reboot' '{"delay_seconds":0}'
        Save-State ([ordered]@{ phase = 'manual'; rule = 'manual'; job = $id; since = (Get-Date).ToString('o'); boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToString('o') })
        Write-Host "Auftrag $($id): Neustart per Klick mit 15 Minuten Warnung. Danach anmelden und .\Test-M6.ps1 -Phase after"
        $report.ok = $true
    }
    'after' {
        if (-not (Test-Path $StateFile)) { throw 'Kein Stand einer Neustart-Phase (m6-state.json).' }
        $st = Get-Content $StateFile -Raw | ConvertFrom-Json
        Remove-ProbeTask $TaskName
        $jobId = [string]$st.job
        if (-not $jobId) {
            # Auftrag aus der geplanten Aufgabe: Seine ID steht in der Datei, die sie geschrieben hat.
            if (-not (Test-Path $TaskJobFile)) { throw "Die geplante Aufgabe hat keinen Auftrag angelegt ($TaskJobFile fehlt)." }
            $jobId = ([string](Get-Content $TaskJobFile -Raw)).Trim()
            if (-not $jobId) { throw "Die geplante Aufgabe hat keinen Auftrag angelegt, siehe $TaskJobFile.err" }
            $report.task_job = $jobId
        }
        $boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
        $rebooted = $boot -gt [datetime]$st.boot
        $j = Wait-WinFleetJob $jobId 15
        $rb = Get-RebootPart $j.data
        $state = Get-Field $rb.data 'state'
        $report.rule = $st.rule
        $report.pending_forced = Get-Field $st 'forced'
        $report.job = $j.line
        $report.reboot = $rb.data
        $report.windows_rebooted = $rebooted
        switch ($st.rule) {
            'never' { $report.ok = (-not $rebooted -and $state -eq 'pending' -and (Get-Field $rb.data 'reason') -eq 'rule_never') }
            'manual' { $report.ok = ($rebooted -and $j.line -match 'status=done' -and $state -eq 'rebooted' -and (Get-Field $rb.data 'warned')) }
            default {
                $report.ok = ($rebooted -and $state -eq 'rebooted')
                if ($st.phase -eq 'warn') { $report.ok = $report.ok -and [bool](Get-Field $rb.data 'warned') }
                if ($st.phase -in 'nouser', 'alwaysnouser') { $report.ok = $report.ok -and -not [bool](Get-Field $rb.data 'warned') }
            }
        }
        Clear-ForcedPending
        Remove-Item $StateFile -Force
        Remove-Item "$TaskJobFile*" -Force -ErrorAction SilentlyContinue
    }
    'defender' {
        $report.local_before = Get-DefenderLocal

        # 1. Per Befehl aktualisieren.
        $sent = (Get-Date).ToUniversalTime()
        $j = Wait-WinFleetJob (Send-Command 'defender.update' '') 20
        $after = Get-Field $j.data 'after'
        $age = Get-AgeHours (Get-Field $after 'signature_updated')
        $report.command = [ordered]@{ job = $j.line; before = (Get-Field (Get-Field $j.data 'before') 'signature_version')
            after = (Get-Field $after 'signature_version'); after_age_hours = $age; local = (Get-DefenderLocal) }
        $report.command.ok = ($j.line -match 'status=done' -and [bool](Get-Field $after 'present') -and $null -ne $age -and $age -lt 24)

        # 2. Stand auf dem Server: kommt mit dem naechsten Heartbeat.
        $deadline = (Get-Date).AddMinutes(5)
        do {
            Start-Sleep -Seconds 15
            $srv = (Invoke-Server @('defender', $script:AgentId)) -join "`n" | ConvertFrom-Json
            $checked = Get-Field $srv 'checked_at'
            $fresh = $checked -and (Get-AgeHours $checked) -le (((Get-Date).ToUniversalTime() - $sent).TotalHours + 0.02)
        } while (-not $fresh -and (Get-Date) -lt $deadline)
        $report.server = [ordered]@{ checked_at = $checked; signature_version = (Get-Field $srv 'signature_version')
            realtime = (Get-Field $srv 'realtime'); mode = (Get-Field $srv 'mode'); update_error = (Get-Field $srv 'update_error') }
        $report.server.ok = ([bool]$fresh -and (Get-Field $srv 'signature_version') -eq (Get-Field $after 'signature_version'))

        # 3. Selbst nachladen: Definitionen entfernen, Stand des Agents loeschen, Dienst neu starten.
        # Bei eingeschaltetem Manipulationsschutz lehnt Defender -RemoveDefinitions ab (0x80070005).
        $self = [ordered]@{}
        $removed = Get-DefenderLocal
        if ($removed.present -and $removed.tamper) {
            $self.note = 'Manipulationsschutz ist an, Definitionen lassen sich nicht entfernen. Fuer diesen Schritt in ' +
                'Windows-Sicherheit > Viren- und Bedrohungsschutz > Einstellungen verwalten den Manipulationsschutz ' +
                'ausschalten, die Phase erneut starten und ihn danach wieder einschalten.'
            Write-Host "  $($self.note)"
        } else {
            $self.remove = Invoke-MpCmdRun @('-RemoveDefinitions', '-All')
            $removed = Get-DefenderLocal
        }
        $self.removed = $removed
        if ($self.Contains('remove') -and (Test-DefenderStale $removed)) {
            Stop-Service winfleet-agent
            Remove-Item (Join-Path $env:ProgramData 'wus\state\defender.json') -Force -ErrorAction SilentlyContinue
            $from = @(Get-Content (Join-Path $env:ProgramData 'wus\log\agent.log') -Encoding UTF8 -ErrorAction SilentlyContinue).Count
            Start-Service winfleet-agent
            Write-Host '  Definitionen entfernt, Dienst neu gestartet; warte bis zu 30 Minuten auf das Nachladen ...'
            $deadline = (Get-Date).AddMinutes(30)
            do {
                Start-Sleep -Seconds 20
                $new = Get-NewLogLines $from
                $hit = @($new | Where-Object { $_ -match 'Defender-Definitionen (nicht )?aktualisiert' })
            } while ($hit.Count -eq 0 -and (Get-Date) -lt $deadline)
            $self.log = @($new | Where-Object { $_ -match 'Defender' })
            $self.final = Get-DefenderLocal
            $self.ok = ($hit.Count -gt 0 -and $hit[0] -notmatch 'nicht aktualisiert' -and -not (Test-DefenderStale $self.final))
        } else {
            $self.ok = $false
            if (-not $self.Contains('note')) { $self.note = 'Definitionen liessen sich nicht entfernen; Selbst-Nachladen nicht pruefbar.' }
        }
        $last = Get-DefenderLocal
        if (Test-DefenderStale $last) {
            Write-Host '  Definitionen weiter veraltet, stelle sie mit -SignatureUpdate wieder her ...'
            $self.restore = Invoke-MpCmdRun @('-SignatureUpdate')
            $self.restored = Get-DefenderLocal
        }
        $report.self_update = $self
        $report.ok = ($report.command.ok -and $report.server.ok -and $self.ok)
    }
    'reset' {
        foreach ($k in 'windows', 'parts', 'defer_when_user', 'max_deferrals', 'reboot') { try { Set-Setting $k '' } catch { } }
        Remove-ProbeTask $TaskName
        Remove-SystemServer
        Clear-ForcedPending
        if (Test-Path $StateFile) { Remove-Item $StateFile -Force }
        $report.ok = $true
    }
}
Write-Report $Phase $report
