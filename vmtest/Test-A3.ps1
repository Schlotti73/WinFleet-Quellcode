# Probe von A3 auf der Test-VM: Symbol im Infobereich (E41). Als Administrator in PowerShell 7 oder
# Windows PowerShell 5.1 ausfuehren, angemeldet an der Konsole der VM (nicht ueber eine erweiterte
# Sitzung mit anderem Nutzer), vorher Snapshot. Die VM muss frei von frueheren Proben sein und ein
# zweites festes Volume haben (Standard E:). Alles im Paket ist ein Test-Build (vmtest\Build-A3.ps1).
#
#   .\Test-A3.ps1 -Step all         install bis crash nacheinander (etwa 45 Minuten, laedt 7-Zip)
#   .\Test-A3.ps1 -Step boot        legt den Nutzer a3anna ohne Adminrechte an und laesst ihn beim
#                                    naechsten Start automatisch anmelden. Danach:
#                                      1. VM neu starten; a3anna ist von selbst angemeldet.
#                                      2. Symbol ansehen (neben der Uhr, zuerst hinter dem Pfeil ^),
#                                         Maus darueber, anklicken, Fenster wieder schliessen.
#                                      3. Strg+Alt+Entf, Benutzer wechseln (a3anna NICHT abmelden),
#                                         als Administrator anmelden.
#   .\Test-A3.ps1 -Step afterboot   prueft beide Sitzungen
#   .\Test-A3.ps1 -Step uninstall   Deinstallieren bei zwei laufenden Symbolen; zuletzt
#   .\Test-A3.ps1 -Cleanup           alles entfernen (besser: Snapshot zuruecksetzen)
#
# Einzeln: install, old, symbol, states, rollback, update, crash, boot, afterboot, uninstall
# Ergebnis je Schritt: ergebnis\b2lauf-a3-<phase>-<Zeit>.json, dazu Bilder des Fensters und Logs.
param(
    [ValidateSet('install', 'old', 'symbol', 'states', 'rollback', 'update', 'crash', 'boot', 'afterboot', 'uninstall', 'all')]
    [string[]]$Step = @('all'),
    [string]$RepoPath = 'E:\WinFleet-B2\repo',
    [switch]$Cleanup
)
$ErrorActionPreference = 'Stop'
$CleanupA3 = [bool]$Cleanup # die Hilfen haben einen eigenen Parameter dieses Namens
. (Join-Path (Split-Path -Parent $MyInvocation.MyCommand.Path) 'Test-B2Lauf.ps1') -Phase lib -RepoPath $RepoPath

$Msi = Join-Path $Here 'winfleet-agent-0.10.2.msi'
$FirstAgent = '0.10.2'
$Imports = @('0.10.2', '0.10.90', '0.10.91', '0.10.92')
$SymbolDir = Join-Path $ProgDir 'symbol'
$SymbolExe = Join-Path $SymbolDir 'winfleet-symbol.exe'
$Anna = 'a3anna'
$Share = Join-Path $env:SystemDrive 'A3Probe'
$BootFile = Join-Path $OutDir 'a3-boot.json'
$Winlogon = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
$OobeKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\OOBE'
$LogonValues = 'AutoAdminLogon', 'DefaultUserName', 'DefaultPassword', 'DefaultDomainName'
$RebootKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
$Normal = 'S-1-16-8192'

# --- Hilfen -------------------------------------------------------------------------------------

function Get-Symbols {
    return @(Get-CimInstance Win32_Process -Filter "Name='winfleet-symbol.exe'" | ForEach-Object {
            $o = Invoke-CimMethod -InputObject $_ -MethodName GetOwner -ErrorAction SilentlyContinue
            [pscustomobject]@{ pid = $_.ProcessId; session = $_.SessionId; user = [string]$o.User; path = [string]$_.ExecutablePath; started = $_.CreationDate.ToString('s') }
        })
}

# Wartet, bis in der eigenen Sitzung genau ein Symbol laeuft (und nicht das mit der Nummer $Not).
function Wait-Symbol([int]$Seconds, [uint32]$Not = 0) {
    $mine = (Get-Process -Id $PID).SessionId
    $deadline = (Get-Date).AddSeconds($Seconds)
    do {
        $s = @(Get-Symbols | Where-Object { $_.session -eq $mine -and $_.pid -ne $Not })
        if ($s.Count -eq 1) { return $s[0] }
        Start-Sleep -Seconds 1
    } while ((Get-Date) -lt $deadline)
    return $null
}
function Wait-NoSymbol([int]$Seconds) {
    $deadline = (Get-Date).AddSeconds($Seconds)
    while (@(Get-Symbols).Count -gt 0 -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 500 }
    return (@(Get-Symbols).Count -eq 0)
}

function Read-Symbol([string]$Name) {
    $f = Join-Path $OutDir "a3-$Name-$Stamp.json"
    & (Join-Path $Here 'trayprobe.exe') read -out $f -png (Join-Path $OutDir "a3-$Name-$Stamp.png") | Out-Null
    return Read-Utf8Json $f
}
# trayprobe schreibt UTF-8 ohne BOM; Windows PowerShell 5.1 laese es sonst als ANSI.
function Read-Utf8Json([string]$Path) {
    if (-not (Test-Path $Path)) { return $null }
    return [IO.File]::ReadAllText($Path) | ConvertFrom-Json
}
function Get-Row($R, [string]$Label) {
    foreach ($p in $R.rows.PSObject.Properties) { if ($p.Name -match $Label) { return [string]$p.Value } }
    return ''
}
function Get-RowText($R) { return (@($R.rows.PSObject.Properties | ForEach-Object { "$($_.Name): $($_.Value)" }) -join "`n") }

# Liest das Fenster immer wieder, bis $Until zutrifft.
function Wait-Look([string]$Name, [scriptblock]$Until, [int]$Seconds) {
    $deadline = (Get-Date).AddSeconds($Seconds)
    do {
        $r = Read-Symbol $Name
        if ($r -and (& $Until $r)) { return $r }
        Start-Sleep -Seconds 3
    } while ((Get-Date) -lt $deadline)
    return $r
}

function Start-Watch([string]$Name, [int]$Seconds, [string[]]$Until) {
    $f = Join-Path $OutDir "a3-$Name-$Stamp.json"
    $list = @('watch', '-out', "`"$f`"", '-seconds', "$Seconds")
    foreach ($u in $Until) { $list += @('-until', "`"$u`"") }
    $p = Start-Process (Join-Path $Here 'trayprobe.exe') -ArgumentList $list -PassThru -WindowStyle Hidden
    $null = $p.Handle
    return [pscustomobject]@{ proc = $p; file = $f }
}
function Complete-Watch($W, [int]$Seconds) {
    if (-not $W.proc.WaitForExit($Seconds * 1000)) { $W.proc.Kill() }
    if (-not (Test-Path $W.file)) { return @() }
    return @(ConvertFrom-JsonList ([IO.File]::ReadAllText($W.file)) | ForEach-Object { $_ })
}

# Setzt die Einstellung am Server; der Agent holt sie bei der naechsten Meldung.
function Set-Tray([string]$Value) { Set-Setting 'tray' $Value 'global' }

function Send-AgentUpdate([string]$AgentId, [string]$Version) {
    $u = Invoke-Server @('update') @($Version, $AgentId)
    return (([string]($u.out | Select-Object -Last 1)) -split '\s+')[1]
}

# --- Phasen -------------------------------------------------------------------------------------

# Der Agent 0.10.2 kennt die Einstellung nicht. Er muss trotzdem arbeiten, und nach dem Update
# erscheint das Symbol von selbst, ohne neues Setup.
function Invoke-Old {
    $c = [ordered]@{}
    $id = (Get-State).agent
    Set-Tray 'details'
    # Zur Kontrolle etwas aendern, das 0.10.2 kennt: Es muss ankommen.
    Set-Setting 'reboot' 'never' "pc:$id"
    $deadline = (Get-Date).AddMinutes(4)
    do {
        Start-Sleep -Seconds 5
        $raw = Read-Raw (Join-Path $Store 'state\policy.json')
    } while ($raw -notmatch '"never"' -and (Get-Date) -lt $deadline)
    $c.old_agent_gets_policy = [ordered]@{ ok = ($raw -match '"never"' -and $raw -notmatch '"tray"'); policy = $raw }
    $c.old_agent_no_symbol = [ordered]@{ ok = (@(Get-Symbols).Count -eq 0 -and -not (Test-Path $SymbolDir)) }
    $start = Get-Date
    $job = Wait-Job (Send-AgentUpdate $id '0.10.90') 15
    $a = Wait-AgentVersion '0.10.90' 5
    $c.updated = [ordered]@{ ok = ($job.status -eq 'done' -and $a -and $a.version -eq '0.10.90'); job = $job; agent = $a; minutes = [math]::Round(((Get-Date) - $start).TotalMinutes, 1) }
    $s = Wait-Symbol 240
    $c.symbol_appears = [ordered]@{ ok = ($s -and $s.path -eq $SymbolExe); symbol = $s }
    Save-Result 'a3-old' $c
}

function Invoke-Symbol {
    $c = [ordered]@{}
    $id = (Get-State).agent
    Set-Tray 'basic'
    $r = Wait-Look 'alltag' { param($x) $x.windows -eq 1 -and -not $x.details } 240
    $text = Get-RowText $r
    $c.everyday = [ordered]@{ ok = ($r.windows -eq 1 -and $r.icon -and -not $r.details -and -not $r.log -and (Get-Row $r '^Version') -eq '0.10.90' -and (Get-Row $r '^Verbindung') -eq 'in Ordnung'); title = $r.title; rows = $r.rows }
    $c.no_paths = [ordered]@{ ok = ($text -and $text -notmatch '\\' -and $text -notmatch '[A-Za-z]:/') }
    $c.not_open_by_itself = [ordered]@{ ok = (-not $r.open_before) }
    $c.user_rights = [ordered]@{ ok = ($r.integrity -eq $Normal -and $r.user -eq $r.me); user = $r.user; integrity = $r.integrity; note = 'auch beim Administrator ohne erhoehte Rechte' }
    $conhost = @(Get-CimInstance Win32_Process -Filter "Name='conhost.exe' AND ParentProcessId=$($r.pid)")
    $c.no_console = [ordered]@{ ok = ($conhost.Count -eq 0) }

    # Laufende Sicherung und laufender Auftrag, beides in der Alltagssicht.
    New-ProbeData
    $c.backup_policy = [ordered]@{ ok = (Enable-ProbeBackup $id 6000) }
    $known = Get-RunIds $id
    $w = Start-Watch 'arbeitet' 900 @('Sicherung: l.uft, \d+ %, noch etwa', 'Laufende Aufgabe: 7.?zip.* wird installiert')
    [void](Send-BackupRun $id)
    $run = Wait-Run $id $known { param($x) $x.Status -ne 'running' -or $x.Uploaded -ge 5 * $MB } 12
    $job = Send-Job $id 'winget.install' @{ id = '7zip.7zip' }
    $seen = Complete-Watch $w 900
    $texts = @($seen | ForEach-Object { Get-RowText $_ })
    $bk = @($texts | ForEach-Object { if ($_ -match '(?m)^Sicherung: (.*)$') { $Matches[1] } } | Select-Object -Unique)
    $tk = @($texts | ForEach-Object { if ($_ -match '(?m)^Laufende Aufgabe: (.*)$') { $Matches[1] } } | Select-Object -Unique)
    $c.backup_shown = [ordered]@{ ok = (@($bk | Where-Object { $_ -match 'l.uft, \d+ %, noch etwa .*Laufwerk [A-Z]:\)' }).Count -gt 0); seen = $bk }
    $c.task_shown = [ordered]@{ ok = (@($tk | Where-Object { $_ -match '7.?zip.* wird installiert' }).Count -gt 0); seen = $tk }
    $c.title_working = [ordered]@{ ok = (@($seen | Where-Object { $_.title -eq 'WinFleet arbeitet' }).Count -gt 0) }
    $c.no_paths_while_working = [ordered]@{ ok = ($texts.Count -gt 0 -and @($texts | Where-Object { $_ -match '\\' }).Count -eq 0) }
    $j = Wait-Job $job 15
    $c.job_undisturbed = [ordered]@{ ok = ($j.status -eq 'done'); job = $j }
    if ($run -and $run.Status -eq 'running') { [void](Send-Job $id 'backup.cancel' @{ run = $run.ID }) }
    $ab = Wait-Run $id $known { param($x) $x.Status -ne 'running' } 5
    $r = Wait-Look 'abgebrochen' { param($x) (Get-Row $x '^Letzte Sicherung') -match 'abgebrochen' } 60
    $c.cancel_shown = [ordered]@{ ok = ($ab -and (Get-Row $r '^Letzte Sicherung') -match 'vom Administrator abgebrochen'); row = (Get-Row $r '^Letzte Sicherung') }
    Set-Setting 'backup_enabled' $false "pc:$id"

    Set-Tray 'details'
    $r = Wait-Look 'technisch' { param($x) $x.details } 240
    $c.details = [ordered]@{ ok = ($r.details -and $r.log -match 'level=' -and (Get-Row $r '^Defender') -and (Get-Row $r '^Offene Windows')); rows = $r.rows }

    # Aus: Symbol und Kopie verschwinden; an: beides kommt wieder.
    Set-Tray ''
    $gone = Wait-NoSymbol 240
    Start-Sleep -Seconds 5
    $c.off = [ordered]@{ ok = ($gone -and -not (Test-Path $SymbolDir)); folder = (Test-Path $SymbolDir) }
    Set-Tray 'details'
    $s = Wait-Symbol 240
    $c.on_again = [ordered]@{ ok = [bool]$s; symbol = $s }
    Save-Result 'a3-symbol' $c
}

function Invoke-States {
    $c = [ordered]@{}
    $r = Wait-Look 'bereit' { param($x) $x.title -match 'bereit' } 120
    $pending = Test-Path $RebootKey
    $c.ready = [ordered]@{ ok = ($pending -or $r.title -eq 'WinFleet ist bereit'); title = $r.title; reboot_pending = $pending }
    if (-not $pending) {
        # Den Schluessel setzt sonst Windows Update; hier nur kurz und leer.
        [void](New-Item $RebootKey -Force)
        try { $r = Wait-Look 'neustart' { param($x) $x.title -match '^Neustart' } 90 } finally { Remove-Item $RebootKey }
        $c.reboot = [ordered]@{ ok = ($r.title -match '^Neustart n.tig$' -and (Get-Row $r '^Neustart') -match 'Windows wartet'); title = $r.title }
    }
    Stop-Service $ServerService
    try { $r = Wait-Look 'offline' { param($x) (Get-Row $x '^Verbindung') -match '^keine' } 480 } finally { Start-Service $ServerService }
    $c.offline = [ordered]@{ ok = (($pending -or $r.title -eq 'Keine Verbindung zum Server') -and (Get-Row $r '^Verbindung') -match 'keine, zuletzt heute'); title = $r.title; row = (Get-Row $r '^Verbindung') }
    $r = Wait-Look 'wieder' { param($x) (Get-Row $x '^Verbindung') -eq 'in Ordnung' } 420
    $c.online_again = [ordered]@{ ok = ((Get-Row $r '^Verbindung') -eq 'in Ordnung'); title = $r.title }
    Save-Result 'a3-states' $c
}

# Ruecksprung bei laufendem Symbol: 0.10.91 erreicht den Server nie.
function Invoke-Rollback {
    $c = [ordered]@{}
    $id = (Get-State).agent
    $s = Wait-Symbol 60
    $c.symbol_before = [ordered]@{ ok = [bool]$s; symbol = $s }
    $start = Get-Date
    $job = Wait-Job (Send-AgentUpdate $id '0.10.91') 20
    $c.rolled_back = [ordered]@{ ok = ($job.status -eq 'failed' -and $job.error -eq 'rolled_back'); minutes = [math]::Round(((Get-Date) - $start).TotalMinutes, 1); job = $job }
    $v = [string](& (Join-Path $ProgDir 'winfleet-agent.exe') version)
    $a = Wait-AgentVersion '0.10.90' 3
    $c.old_version_runs = [ordered]@{ ok = ($a -and $a.version -eq '0.10.90' -and $v -like '0.10.90 *'); agent = $a; file = $v }
    $n = Wait-Symbol 120 $s.pid
    $c.symbol_back = [ordered]@{ ok = ($n -and $n.path -eq $SymbolExe); symbol = $n }
    Save-Result 'a3-rollback' $c
}

# Agent-Update bei laufendem Symbol und offenem Fenster: alte Kopie weg, neue Version laeuft.
function Invoke-A3Update {
    $c = [ordered]@{}
    $id = (Get-State).agent
    $s = Wait-Symbol 60
    $before = Get-Sha $SymbolExe
    $w = Start-Watch 'update' 900 @('Version: 0\.10\.92')
    $start = Get-Date
    $job = Wait-Job (Send-AgentUpdate $id '0.10.92') 15
    $a = Wait-AgentVersion '0.10.92' 5
    $c.updated = [ordered]@{ ok = ($job.status -eq 'done' -and $a -and $a.version -eq '0.10.92'); job = $job; agent = $a; minutes = [math]::Round(((Get-Date) - $start).TotalMinutes, 1) }
    $n = Wait-Symbol 120 $s.pid
    $c.new_symbol = [ordered]@{ ok = ($n -and (Get-Sha $SymbolExe) -ne $before -and (Get-Sha $SymbolExe) -eq (Get-Sha (Join-Path $ProgDir 'winfleet-agent.exe'))); symbol = $n }
    $seen = Complete-Watch $w 600
    $c.version_shown = [ordered]@{ ok = (@($seen | Where-Object { (Get-Row $_ '^Version') -eq '0.10.92' }).Count -gt 0); titles = @($seen | ForEach-Object { $_.title }); tasks = @($seen | ForEach-Object { Get-Row $_ '^Laufende' } | Select-Object -Unique) }
    $files = @(Get-ChildItem $SymbolDir | ForEach-Object Name)
    $c.folder_clean = [ordered]@{ ok = ($files.Count -eq 1); files = $files }
    Save-Result 'a3-update' $c
}

function Invoke-Crash {
    $c = [ordered]@{}
    # Der Nutzer beendet das Symbol: Der Agent arbeitet weiter und startet ein neues.
    $s = Wait-Symbol 60
    $svc = [int](Get-CimInstance Win32_Service -Filter "Name='$AgentService'").ProcessId
    Stop-Process -Id $s.pid -Force
    $n = Wait-Symbol 60 $s.pid
    $c.symbol_killed = [ordered]@{ ok = ($n -and [int](Get-CimInstance Win32_Service -Filter "Name='$AgentService'").ProcessId -eq $svc); symbol = $n }
    # Die Taskleiste startet neu: Das Symbol legt sich wieder an.
    $mine = (Get-Process -Id $PID).SessionId
    Get-Process explorer | Where-Object { $_.SessionId -eq $mine } | Stop-Process -Force
    Start-Sleep -Seconds 10
    if (-not (Get-Process explorer -ErrorAction SilentlyContinue | Where-Object { $_.SessionId -eq $mine })) { Start-Process explorer.exe }
    $r = Wait-Look 'taskleiste' { param($x) $x.icon } 60
    $c.taskbar_restarted = [ordered]@{ ok = ($r.icon -and $r.pid -eq $n.pid); pid = $r.pid }
    # Der Dienst stirbt: Das Symbol endet von selbst; nach dem Wiederanlauf (60 s) kommt es zurueck.
    Stop-Process -Id $svc -Force
    $c.service_killed = [ordered]@{ ok = (Wait-NoSymbol 10) }
    $n = Wait-Symbol 300
    $c.service_restarted = [ordered]@{ ok = [bool]$n; symbol = $n }
    # Dienst anhalten geht schnell, auch mit Symbol.
    $start = Get-Date
    Stop-Service $AgentService
    $sec = [math]::Round(((Get-Date) - $start).TotalSeconds, 1)
    $c.stop_is_quick = [ordered]@{ ok = ($sec -le 15 -and (Wait-NoSymbol 5)); seconds = $sec }
    Start-Service $AgentService
    $c.back = [ordered]@{ ok = [bool](Wait-Symbol 180) }
    Save-Result 'a3-crash' $c
}

function Invoke-Boot {
    if (Get-UserSid $Anna) { throw "Konto $Anna gibt es schon; erst Snapshot zuruecksetzen oder -Cleanup" }
    # Hoechstens 14 Zeichen, sonst fragt net user nach.
    $pw = 'Aa1!' + [guid]::NewGuid().ToString('N').Substring(0, 10)
    & net.exe user $Anna $pw /add | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'net user fehlgeschlagen' }
    New-Item -ItemType Directory -Path $Share -Force | Out-Null
    Copy-Item (Join-Path $Here 'trayprobe.exe') $Share -Force
    & icacls.exe $Share /grant '*S-1-5-32-545:(OI)(CI)M' | Out-Null
    $old = [ordered]@{}
    $k = Get-Item $Winlogon
    foreach ($n in $LogonValues) { if ($k.GetValueNames() -contains $n) { $old[$n] = [string]$k.GetValue($n) } }
    [ordered]@{ at = (Get-Date).ToString('o'); logon = $old } | ConvertTo-Json | Set-Content $BootFile -Encoding UTF8
    foreach ($p in @{ AutoAdminLogon = '1'; DefaultUserName = $Anna; DefaultPassword = $pw; DefaultDomainName = $env:COMPUTERNAME }.GetEnumerator()) {
        Set-ItemProperty $Winlogon -Name $p.Key -Value $p.Value -Type String
    }
    # Ohne die Fragen zum Datenschutz bei der ersten Anmeldung.
    New-Item $OobeKey -Force | Out-Null
    Set-ItemProperty $OobeKey -Name DisablePrivacyExperience -Value 1 -Type DWord
    Write-Host ''
    Write-Host "Nutzer $Anna angelegt, Kennwort (nur fuer diese VM): $pw"
    Write-Host 'JETZT die VM neu starten. Danach ist a3anna von selbst angemeldet (sonst mit dem Kennwort anmelden):'
    Write-Host '  1. Symbol ansehen (neben der Uhr, zuerst hinter dem Pfeil ^), Maus darueber, anklicken, schliessen.'
    Write-Host '  2. Strg+Alt+Entf > Benutzer wechseln (nicht abmelden), als Administrator anmelden.'
    Write-Host '  3. .\Test-A3.ps1 -Step afterboot'
}

function Restore-Logon {
    $b = Read-Json $BootFile
    if (-not $b) { return }
    foreach ($n in $LogonValues) {
        $v = Get-Field $b.logon $n
        if ($null -eq $v) { Remove-ItemProperty $Winlogon -Name $n -ErrorAction SilentlyContinue } else { Set-ItemProperty $Winlogon -Name $n -Value $v -Type String }
    }
    Remove-ItemProperty $OobeKey -Name DisablePrivacyExperience -ErrorAction SilentlyContinue
}

function Invoke-AfterBoot {
    $b = Read-Json $BootFile
    if (-not $b) { throw 'Erst -Phase boot, dann neu starten' }
    Restore-Logon
    $c = [ordered]@{}
    $boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
    $c.rebooted = [ordered]@{ ok = ($boot -gt [datetime]$b.at); boot = $boot.ToString('s') }
    $mine = Wait-Symbol 60
    $all = @(Get-Symbols)
    $hers = @($all | Where-Object { $_.user -eq $Anna })
    $c.two_users = [ordered]@{ ok = ($mine -and $hers.Count -eq 1 -and $all.Count -eq 2); symbols = $all }
    if ($hers.Count -ne 1) { Save-Result 'a3-afterboot' $c; return }
    # Wie lange nach der Anmeldung kam es? Der Dienst startet verzoegert.
    $shell = Get-CimInstance Win32_Process -Filter "Name='explorer.exe'" | Where-Object { $_.SessionId -eq $hers[0].session } | Select-Object -First 1
    $wait = if ($shell) { [int]([datetime]$hers[0].started - $shell.CreationDate).TotalSeconds } else { -1 }
    $c.after_power_on = [ordered]@{ ok = ($shell -and $wait -le 300); seconds_after_logon = $wait }
    $admins = (New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-544').Translate([Security.Principal.NTAccount]).Value.Split('\')[1]
    $c.no_admin = [ordered]@{ ok = (@(& net.exe localgroup $admins) -notcontains $Anna) }

    # In ihrer Sitzung lesen, mit ihren Rechten.
    $f = Join-Path $Share 'anna.json'
    Remove-Item $f, (Join-Path $Share 'anna.png') -ErrorAction SilentlyContinue
    $line = "read -out `"$f`" -png `"$(Join-Path $Share 'anna.png')`" -try `"$SymbolDir`" -try `"$Store`" -try `"$ProgDir`""
    $act = New-ScheduledTaskAction -Execute (Join-Path $Share 'trayprobe.exe') -Argument $line
    $who = New-ScheduledTaskPrincipal -UserId "$env:COMPUTERNAME\$Anna" -LogonType Interactive
    $set = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    Register-ScheduledTask -TaskName 'WinFleet-A3-Probe' -Action $act -Principal $who -Settings $set -Force | Out-Null
    try {
        Start-ScheduledTask 'WinFleet-A3-Probe'
        $deadline = (Get-Date).AddSeconds(60)
        while (-not (Test-Path $f) -and (Get-Date) -lt $deadline) { Start-Sleep -Seconds 1 }
        Start-Sleep -Seconds 1
    } finally { Unregister-ScheduledTask 'WinFleet-A3-Probe' -Confirm:$false }
    $r = Read-Utf8Json $f
    Copy-Item (Join-Path $Share 'anna.*') $OutDir -ErrorAction SilentlyContinue
    $c.her_window = [ordered]@{ ok = ($r -and $r.windows -eq 1 -and $r.icon -and (Get-Row $r '^Version') -eq '0.10.92'); title = $(if ($r) { $r.title }); rows = $(if ($r) { $r.rows }) }
    $c.her_rights = [ordered]@{ ok = ($r -and $r.me -like "*\$Anna" -and $r.user -eq $r.me -and $r.integrity -eq $Normal); user = $(if ($r) { $r.user }); integrity = $(if ($r) { $r.integrity }) }
    $w = @(if ($r) { $r.access | Where-Object { $_.writable } })
    $wus = if ($r) { $r.access | Where-Object { $_.dir -eq $Store } }
    $c.her_access = [ordered]@{ ok = ($r -and $w.Count -eq 0 -and $wus -and -not $wus.readable); access = $(if ($r) { $r.access }) }
    $log = Read-Raw (Join-Path $Store 'log\agent.log')
    $c.no_warnings = [ordered]@{ ok = ($log -notmatch 'Symbol im Infobereich (nicht bereit|antwortet nicht)|Kopie des Symbols nicht'); lines = @($log -split "`n" | Where-Object { $_ -match 'Symbol' } | Select-Object -Last 20) }
    Save-Result 'a3-afterboot' $c
}

# Zuletzt: Das installierte MSI ist 0.10.2, die Datei darin inzwischen 0.10.92.
function Invoke-Uninstall {
    $c = [ordered]@{}
    $before = @(Get-Symbols)
    $c.symbols_before = [ordered]@{ ok = ($before.Count -ge 1); symbols = $before; note = 'am besten zwei: nach afterboot, ohne a3anna abzumelden' }
    Copy-Item (Join-Path $Store 'log\agent.log') (Join-Path $OutDir "a3-vor-uninstall-$Stamp-agent.log")
    $start = Get-Date
    $p = Start-Process msiexec.exe -ArgumentList @('/x', "`"$Msi`"", '/qn', '/norestart', '/l*v', "`"$OutDir\msi-a3-uninstall-$Stamp.log`"") -Wait -PassThru
    $c.exit_code = [ordered]@{ ok = ($p.ExitCode -eq 0); code = $p.ExitCode; seconds = [int]((Get-Date) - $start).TotalSeconds; note = '3010 hiesse: Neustart noetig, weil etwas offen war' }
    $left = @(Get-Symbols)
    $rest = @(if (Test-Path $ProgDir) { Get-ChildItem $ProgDir | ForEach-Object Name })
    $c.nothing_left = [ordered]@{ ok = ($left.Count -eq 0 -and -not (Test-Path $SymbolDir) -and -not (Test-Path $Store) -and -not (Test-Path (Join-Path $ProgDir 'winfleet-agent.exe')) -and -not (Get-Service $AgentService -ErrorAction SilentlyContinue)); symbols = $left; program_folder = $rest; note = 'winfleet-server.exe gehoert dem Testserver' }
    Save-Result 'a3-uninstall' $c
}

if ($CleanupA3) {
    Restore-Logon
    # Noch angemeldet? Sonst bliebe ihr Profil liegen.
    foreach ($e in Get-CimInstance Win32_Process -Filter "Name='explorer.exe'") {
        if ((Invoke-CimMethod -InputObject $e -MethodName GetOwner).User -eq $Anna) { & logoff.exe $e.SessionId; Start-Sleep -Seconds 10 }
    }
    Remove-ProbeUser $Anna
    foreach ($p in $Share, $BootFile) { if (Test-Path $p) { Remove-Item $p -Recurse -Force } }
    Write-Host 'Nutzer und Einstellungen von A3 entfernt. Rest: .\Test-B2Lauf.ps1 -Cleanup oder Snapshot zuruecksetzen.'
    return
}

$steps = $Step
if ($steps -contains 'all') { $steps = @('install', 'old', 'symbol', 'states', 'rollback', 'update', 'crash') }
foreach ($ph in $steps) {
    Write-Host "--- $ph"
    switch ($ph) {
        'install' { Invoke-Install }
        'old' { Invoke-Old }
        'symbol' { Invoke-Symbol }
        'states' { Invoke-States }
        'rollback' { Invoke-Rollback }
        'update' { Invoke-A3Update }
        'crash' { Invoke-Crash }
        'boot' { Invoke-Boot }
        'afterboot' { Invoke-AfterBoot }
        'uninstall' { Invoke-Uninstall }
    }
}
