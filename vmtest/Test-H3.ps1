# Probe von H3 (Server-Update) und H1 (Schluesselwechsel) auf der Test-VM.
# Als Administrator in PowerShell 7 oder Windows PowerShell 5.1 ausfuehren, vorher Snapshot. Die VM
# muss frei von frueheren Proben sein (kein Dienst winfleet-server oder winfleet-agent).
# Alles im Paket ist ein Test-Build mit eigenen Testschluesseln (vmtest\Build-H3.ps1). Der Server
# laeuft als Dienst wie beim Anwender, ohne Webinterface; eine Firewall-Regel sperrt ihm den Weg ins
# Internet, die Updates kommen aus einem Ordner.
#
#   .\Test-H3.ps1 -Phase install      Server 0.9.90 als Dienst, Quelle .\quelle, Agent 0.9.90 per MSI
#   .\Test-H3.ps1 -Phase update       Suche findet 0.9.91, Installation, Tausch, Audit-Log
#   .\Test-H3.ps1 -Phase revert       paket zurueck auf 0.9.90 (Datenbank bleibt), danach wieder 0.9.91
#   .\Test-H3.ps1 -Phase broken       0.9.92 taeuscht eine Migration vor und meldet sich nie: Ruecksprung samt Datenbank
#   .\Test-H3.ps1 -Phase reject       fremd signiertes Paket, aelteres Paket, fremde und aeltere Kanaldatei
#   .\Test-H3.ps1 -Phase keychange    H1: Paket 0.9.94 mit Wechsel K1 -> K2, Agent wechselt mit, K1 danach abgelehnt
#   .\Test-H3.ps1 -Phase all          die sechs Phasen oben nacheinander (etwa 40 Minuten)
#   .\Test-H3.ps1 -Phase afterreboot  nach einem Neustart der VM: Schluessel bleibt, Ruecksprung des Agents, K2 gilt
#   .\Test-H3.ps1 -Cleanup            alles entfernen (besser: Snapshot zuruecksetzen)
# Ergebnis je Phase: ergebnis\h3-<phase>-<Zeit>.json, dazu Server-, Update- und Agent-Log.
param(
    [ValidateSet('install', 'update', 'revert', 'broken', 'reject', 'keychange', 'all', 'afterreboot')]
    [string]$Phase = 'all',
    [switch]$Cleanup
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3.0
[Console]::OutputEncoding = [Text.Encoding]::UTF8

$Here = Split-Path -Parent $MyInvocation.MyCommand.Path
$Msi = Join-Path $Here 'winfleet-agent-0.9.90.msi'
$ProgDir = Join-Path $env:ProgramFiles 'WinFleet'
$ServerExe = Join-Path $ProgDir 'winfleet-server.exe'
$Data = Join-Path $env:ProgramData 'WinFleet-H3'
$Upd = Join-Path $Data 'updates'
$Store = Join-Path $env:ProgramData 'wus'
$OutDir = Join-Path $Here 'ergebnis'
$AgentService = 'winfleet-agent'
$ServerService = 'winfleet-server'
$FirewallRule = 'WinFleet H3-Probe: Server ohne Internet'
$Keys = Get-Content (Join-Path $Here 'schluessel.json') -Raw | ConvertFrom-Json
$Stamp = Get-Date -Format 'yyyyMMdd-HHmmss'

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Bitte als Administrator ausfuehren.' }
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null

# Ruft den installierten Server auf: Unterbefehl, -data, dann Flags und Argumente.
function Invoke-Server([string[]]$Sub, [string[]]$Rest = @(), [switch]$AllowFail) {
    $ErrorActionPreference = 'Continue'
    $out = & $ServerExe @Sub -data $Data @Rest 2>&1 | ForEach-Object { "$_" }
    $code = $LASTEXITCODE
    if ($code -ne 0 -and -not $AllowFail) { throw "winfleet-server $($Sub -join ' ') $($Rest -join ' ') fehlgeschlagen: $($out -join ' | ')" }
    return [pscustomobject]@{ code = $code; out = @($out); text = ($out -join "`n") }
}

function Get-ServerVersion { return ([string](& $ServerExe version)).Trim() }

function Read-Json([string]$Path) {
    if (-not (Test-Path $Path)) { return $null }
    return Get-Content $Path -Raw | ConvertFrom-Json
}
function Read-Raw([string]$Path) { if (Test-Path $Path) { return [string](Get-Content $Path -Raw) } return '' }

# Wartet, bis swap.json sich gegenueber $Before geaendert hat und der Tausch beendet ist.
function Wait-Swap([string]$Before, [int]$Minutes) {
    $p = Join-Path $Upd 'swap.json'
    $deadline = (Get-Date).AddMinutes($Minutes)
    do {
        Start-Sleep -Seconds 3
        $raw = Read-Raw $p
        $s = $null
        if ($raw -and $raw -ne $Before) { try { $s = $raw | ConvertFrom-Json } catch { $s = $null } }
        if ($s -and $s.phase -ne 'laeuft') { return $s }
    } while ((Get-Date) -lt $deadline)
    if ($raw) { return ($raw | ConvertFrom-Json) }
    return $null
}

function Wait-Ready([string]$Version, [int]$Minutes) {
    $deadline = (Get-Date).AddMinutes($Minutes)
    do {
        $r = Read-Json (Join-Path $Upd 'ready.json')
        if ($r -and $r.version -eq $Version) { return $r }
        Start-Sleep -Seconds 3
    } while ((Get-Date) -lt $deadline)
    return $r
}

function Test-Audit([string]$Action) {
    $a = Invoke-Server @('audit') @('-n', '200')
    return [bool]($a.out | Where-Object { $_ -match "\s$([regex]::Escape($Action))\s" })
}

function Set-UpdateSetting([string]$Key, $Value) {
    $f = Join-Path $OutDir 'setting.json'
    ($Value | ConvertTo-Json -Compress) | Set-Content $f -Encoding ascii
    [void](Invoke-Server @('setting') @('-key', $Key, '-value-file', $f))
    Remove-Item $f
}

function Get-AgentRow {
    $rows = (Invoke-Server @('agents')).out
    $row = $rows | Select-Object -Skip 1 | Where-Object { $_ -match $env:COMPUTERNAME } | Select-Object -First 1
    if (-not $row) { return $null }
    $f = $row -split '\s+'
    return [ordered]@{ id = $f[0]; version = $f[4] }
}

function Wait-AgentVersion([string]$Version, [int]$Minutes) {
    $deadline = (Get-Date).AddMinutes($Minutes)
    do {
        $a = Get-AgentRow
        if ($a -and $a.version -eq $Version) { return $a }
        Start-Sleep -Seconds 5
    } while ((Get-Date) -lt $deadline)
    return $a
}

function Get-AgentId {
    $a = Get-AgentRow
    if (-not $a) { throw 'Agent nicht gefunden; erst -Phase install' }
    return $a.id
}

function Send-Update([string]$AgentId, [string]$Version) {
    $r = Invoke-Server @('update') @($Version, $AgentId)
    return (([string]($r.out | Select-Object -Last 1)) -split '\s+')[1]
}

function Wait-Job([string]$JobId, [int]$Minutes) {
    $deadline = (Get-Date).AddMinutes($Minutes)
    do {
        Start-Sleep -Seconds 3
        $line = [string]((Invoke-Server @('job') @($JobId)).out | Select-Object -Last 1)
    } while ($line -notmatch 'status=(failed|done|rejected|expired)' -and (Get-Date) -lt $deadline)
    $r = [ordered]@{ line = $line; status = ''; error = '' }
    if ($line -match 'status=(\S+)') { $r.status = $Matches[1] }
    if ($line -match 'fehler=(\S*)') { $r.error = $Matches[1] }
    return $r
}

function Get-KeyState { return Read-Json (Join-Path $Store 'state\release-key.json') }

function Save-Result([string]$Name, $Checks) {
    $file = Join-Path $OutDir "h3-$Name-$Stamp.json"
    $report = [ordered]@{ phase = $Name; computer = $env:COMPUTERNAME; finished = (Get-Date).ToString('s'); all_ok = -not @($Checks.Values | Where-Object { -not $_.ok }); checks = $Checks }
    $report | ConvertTo-Json -Depth 6 | Set-Content $file -Encoding UTF8
    foreach ($l in 'server.log', 'update.log') {
        $p = Join-Path $Data "log\$l"
        if (Test-Path $p) { Copy-Item $p (Join-Path $OutDir "h3-$Name-$Stamp-$l") }
    }
    $p = Join-Path $Store 'log\agent.log'
    if (Test-Path $p) { Copy-Item $p (Join-Path $OutDir "h3-$Name-$Stamp-agent.log") }
    foreach ($k in $Checks.Keys) {
        $mark = if ($Checks[$k].ok) { 'OK    ' } else { 'FEHLER' }
        Write-Host "$mark $k"
    }
    Write-Host "Ergebnis: $file"
}

if ($Cleanup) {
    if (Get-Service $AgentService -ErrorAction SilentlyContinue) {
        Start-Process msiexec.exe -ArgumentList @('/x', "`"$Msi`"", '/qn', '/l*v', "`"$OutDir\msi-cleanup-$Stamp.log`"") -Wait
    }
    if (Get-Service $ServerService -ErrorAction SilentlyContinue) { & $ServerExe uninstall }
    Get-NetFirewallRule -DisplayName $FirewallRule -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    foreach ($p in $Data, $ServerExe, "$ServerExe.alt") { if (Test-Path $p) { Remove-Item $p -Recurse -Force } }
    Write-Host 'Aufgeraeumt. Der Agent-Speicher und C:\Program Files\WinFleet gehen mit dem MSI; Reste zeigt Test-M8.ps1 -Cleanup.'
    return
}

function Invoke-Install {
    $c = [ordered]@{}
    $left = @()
    if (Get-Service $ServerService -ErrorAction SilentlyContinue) { $left += "Dienst $ServerService" }
    if (Get-Service $AgentService -ErrorAction SilentlyContinue) { $left += "Dienst $AgentService" }
    foreach ($p in $Data, $Store) { if (Test-Path $p) { $left += $p } }
    if ($left) { throw "VM nicht sauber: $($left -join ', '). Erst Snapshot zuruecksetzen oder .\Test-H3.ps1 -Cleanup." }

    New-Item -ItemType Directory -Path $ProgDir -Force | Out-Null
    Copy-Item (Join-Path $Here 'winfleet-server.exe') $ServerExe -Force
    # Kein Weg ins Internet: Die Updates kommen nur aus dem Ordner. Loopback (Agent) bleibt frei.
    New-NetFirewallRule -DisplayName $FirewallRule -Direction Outbound -Program $ServerExe -Action Block | Out-Null
    $c.firewall_blocks_internet = [ordered]@{ ok = [bool](Get-NetFirewallRule -DisplayName $FirewallRule -ErrorAction SilentlyContinue) }

    $r = Invoke-Server @('install') @('-agent-addr', '127.0.0.1:8443', '-web-addr=', '-names', 'localhost,127.0.0.1')
    $svc = Get-CimInstance Win32_Service -Filter "Name='$ServerService'"
    $c.server_service = [ordered]@{ ok = ($svc -and $svc.State -eq 'Running' -and $svc.StartName -eq 'LocalSystem'); output = $r.out; path = $svc.PathName }
    $ready = Wait-Ready '0.9.90' 2
    $c.server_ready = [ordered]@{ ok = ($ready -and $ready.version -eq '0.9.90'); ready = $ready }
    $log = Read-Raw (Join-Path $Data 'log\server.log')
    $c.test_build = [ordered]@{ ok = ($log -match 'TEST-BUILD'); note = 'Server prueft nur gegen den Testschluessel' }

    Set-UpdateSetting 'update.source' (Join-Path $Here 'quelle')
    Set-UpdateSetting 'update.channel' 'vorschau'
    $f = Join-Path $OutDir 'setting.json'
    '"http://example.com/"' | Set-Content $f -Encoding ascii
    $bad = Invoke-Server @('setting') @('-key', 'update.source', '-value-file', $f) -AllowFail
    Remove-Item $f
    $c.setting_rejects_http = [ordered]@{ ok = ($bad.code -ne 0); output = $bad.out }

    $fp = [string](@((Invoke-Server @('fingerprint')).out | ForEach-Object { $_.Trim() } | Where-Object { $_ -match '^[0-9a-f]{64}$' }) | Select-Object -Last 1)
    if (-not $fp) { throw 'Kein CA-Fingerabdruck' }
    $token = [string](@((Invoke-Server @('token') @('-note', 'h3-probe')).out | ForEach-Object { $_.Trim() } | Where-Object { $_ -match '^[A-Z2-7]{52}$' }) | Select-Object -Last 1)
    if (-not $token) { throw 'Kein Token in der Ausgabe' }
    $msiLog = Join-Path $OutDir "msi-install-$Stamp.log"
    $p = Start-Process msiexec.exe -ArgumentList @('/i', "`"$Msi`"", 'SERVER=https://localhost:8443', "CAFP=$fp", "TOKEN=$token", '/qn', '/l*v', "`"$msiLog`"") -Wait -PassThru
    $c.msi_install = [ordered]@{ ok = ($p.ExitCode -eq 0); exit_code = $p.ExitCode; log = $msiLog }
    $a = Wait-AgentVersion '0.9.90' 5
    $c.agent_enrolled = [ordered]@{ ok = ($a -and $a.version -eq '0.9.90'); agent = $a }
    Save-Result 'install' $c
}

function Invoke-Update {
    $c = [ordered]@{}
    $v = Get-ServerVersion
    if ($v -ne '0.9.90') { throw "Erwartet Server 0.9.90, installiert ist $v" }
    # Der neue Dienst holt einen fehlenden Eintrag im Startmenue nach.
    $lnk = Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'WinFleet-Verwaltung.lnk'
    if (Test-Path $lnk) { Remove-Item $lnk }
    $s = Invoke-Server @('paket', 'suchen') -AllowFail
    $c.search_finds_091 = [ordered]@{ ok = ($s.code -eq 0 -and $s.text -match 'Verf\S*gbar: WinFleet 0\.9\.91' -and $s.text -match 'Agent 0\.9\.91'); output = $s.out }
    $before = Read-Raw (Join-Path $Upd 'swap.json')
    $start = Get-Date
    $i = Invoke-Server @('paket', 'install') @('-yes') -AllowFail
    $c.install_started = [ordered]@{ ok = ($i.code -eq 0 -and $i.text -match 'getauscht'); output = $i.out }
    $sw = Wait-Swap $before 6
    $c.swap_done = [ordered]@{ ok = ($sw -and $sw.phase -eq 'fertig' -and $sw.to -eq '0.9.91'); minutes = [math]::Round(((Get-Date) - $start).TotalMinutes, 1); swap = $sw }
    $ready = Wait-Ready '0.9.91' 2
    $c.new_server_ready = [ordered]@{ ok = ($ready -and $ready.version -eq '0.9.91' -and (Get-ServerVersion) -eq '0.9.91'); ready = $ready; file = (Get-ServerVersion) }
    Start-Sleep -Seconds 5
    $c.audit_install_done = [ordered]@{ ok = ((Test-Audit 'update.install') -and (Test-Audit 'update.done')) }
    $until = (Get-Date).AddMinutes(1)
    while (-not (Test-Path $lnk) -and (Get-Date) -lt $until) { Start-Sleep -Seconds 2 }
    $target = if (Test-Path $lnk) { $sc = (New-Object -ComObject WScript.Shell).CreateShortcut($lnk); "$($sc.TargetPath) $($sc.Arguments)" } else { '' }
    $c.start_menu_entry = [ordered]@{ ok = ($target -eq "$ServerExe menu"); target = $target }
    $prev = Read-Json (Join-Path $Upd 'prev\info.json')
    $c.prev_kept = [ordered]@{ ok = ($prev -and $prev.version -eq '0.9.90' -and (Test-Path (Join-Path $Upd 'prev\winfleet-server.exe'))); prev = $prev }
    $rel = Invoke-Server @('releases')
    $c.agent_imported = [ordered]@{ ok = ($rel.text -match '(?m)^0\.9\.91\s'); releases = $rel.out }
    $a = Wait-AgentVersion '0.9.90' 3
    $c.agent_still_connected = [ordered]@{ ok = ($a -and $a.version -eq '0.9.90'); agent = $a }
    Save-Result 'update' $c
}

function Invoke-Revert {
    $c = [ordered]@{}
    $v = Get-ServerVersion
    if ($v -ne '0.9.91') { throw "Erwartet Server 0.9.91, installiert ist $v; erst -Phase update" }
    $r = Invoke-Server @('paket', 'zurueck') @('-yes') -AllowFail
    $c.revert_ran = [ordered]@{ ok = ($r.code -eq 0 -and $r.text -match 'Datenbank bleibt'); output = $r.out }
    $ready = Wait-Ready '0.9.90' 2
    $c.old_server_runs = [ordered]@{ ok = ($ready -and $ready.version -eq '0.9.90' -and (Get-ServerVersion) -eq '0.9.90'); ready = $ready }
    $c.audit_revert = [ordered]@{ ok = (Test-Audit 'update.revert') }
    $c.prev_removed = [ordered]@{ ok = (-not (Test-Path (Join-Path $Upd 'prev'))) }
    # Wieder auf 0.9.91 fuer die folgenden Phasen.
    [void](Invoke-Server @('paket', 'suchen') -AllowFail)
    $before = Read-Raw (Join-Path $Upd 'swap.json')
    $i = Invoke-Server @('paket', 'install') @('-yes') -AllowFail
    $sw = Wait-Swap $before 6
    $ready = Wait-Ready '0.9.91' 2
    $c.reinstalled_091 = [ordered]@{ ok = ($sw -and $sw.phase -eq 'fertig' -and $ready -and $ready.version -eq '0.9.91'); output = $i.out; swap = $sw }
    Save-Result 'revert' $c
}

function Invoke-Broken {
    $c = [ordered]@{}
    $v = Get-ServerVersion
    if ($v -ne '0.9.91') { throw "Erwartet Server 0.9.91, installiert ist $v" }
    $before = Read-Raw (Join-Path $Upd 'swap.json')
    $start = Get-Date
    $i = Invoke-Server @('paket', 'install') @('-yes', (Join-Path $Here 'pakete\winfleet-0.9.92.zip')) -AllowFail
    $c.install_started = [ordered]@{ ok = ($i.code -eq 0 -and $i.text -match 'getauscht'); output = $i.out }
    $sw = Wait-Swap $before 8
    $c.rolled_back = [ordered]@{ ok = ($sw -and $sw.phase -eq 'zurueck' -and $sw.reason -match 'Bereitmeldung'); minutes = [math]::Round(((Get-Date) - $start).TotalMinutes, 1); swap = $sw }
    # 0.9.91 startet nur, wenn die Datenbank zurueck ist: Die von 0.9.92 erhoehte Schema-Version
    # lehnt ein aelterer Server ab ("Datenbank hat Version ...").
    $ready = Wait-Ready '0.9.91' 3
    $c.old_server_with_old_db = [ordered]@{ ok = ($ready -and $ready.version -eq '0.9.91' -and (Get-ServerVersion) -eq '0.9.91'); ready = $ready }
    $log = Read-Raw (Join-Path $Data 'log\server.log')
    $c.broken_server_bumped_schema = [ordered]@{ ok = ($log -match 'absichtlich defekt'); note = 'Zeile des defekten Servers im server.log' }
    Start-Sleep -Seconds 5
    $c.audit_rollback = [ordered]@{ ok = (Test-Audit 'update.rollback') }
    $a = Wait-AgentVersion '0.9.90' 3
    $c.agent_still_connected = [ordered]@{ ok = ($a -and $a.version -eq '0.9.90'); agent = $a }
    Save-Result 'broken' $c
}

function Invoke-Reject {
    $c = [ordered]@{}
    $v = Get-ServerVersion
    $swapBefore = Read-Raw (Join-Path $Upd 'swap.json')
    $r = Invoke-Server @('paket', 'install') @('-yes', (Join-Path $Here 'pakete\winfleet-0.9.93.zip')) -AllowFail
    $c.foreign_package_rejected = [ordered]@{ ok = ($r.code -ne 0 -and $r.text -match 'Signatur|signature'); output = $r.out }
    $r = Invoke-Server @('paket', 'install') @('-yes', (Join-Path $Here 'pakete\winfleet-0.9.89.zip')) -AllowFail
    $c.older_package_not_swapped = [ordered]@{ ok = ($r.text -match 'nicht neuer'); output = $r.out; note = 'Der Agent 0.9.89 darf importiert werden; die Agents lehnen aeltere Versionen selbst ab' }
    Start-Sleep -Seconds 3
    $c.server_unchanged = [ordered]@{ ok = ((Get-ServerVersion) -eq $v -and (Read-Raw (Join-Path $Upd 'swap.json')) -eq $swapBefore); version = (Get-ServerVersion) }

    Set-UpdateSetting 'update.source' (Join-Path $Here 'quelle-fremd')
    $s = Invoke-Server @('paket', 'suchen') -AllowFail
    $c.foreign_channel_rejected = [ordered]@{ ok = ($s.code -ne 0 -and $s.text -match 'Signatur' -and $s.text -match 'Kein neueres Paket'); output = $s.out }
    Set-UpdateSetting 'update.source' (Join-Path $Here 'quelle-alt')
    $s = Invoke-Server @('paket', 'suchen') -AllowFail
    $c.older_channel_warned = [ordered]@{ ok = ($s.text -match 'Warnung' -and $s.text -match 'zuletzt gesehene' -and $s.text -match 'Kein neueres Paket'); output = $s.out }
    Set-UpdateSetting 'update.source' (Join-Path $Here 'quelle')
    Save-Result 'reject' $c
}

function Invoke-KeyChange {
    $c = [ordered]@{}
    $v = Get-ServerVersion
    if ($v -ne '0.9.91') { throw "Erwartet Server 0.9.91, installiert ist $v" }
    $id = Get-AgentId
    $c.agent_key_before = [ordered]@{ ok = ($null -eq (Get-KeyState)); note = 'vor dem Wechsel gilt der eingebaute Schluessel K1' }

    $before = Read-Raw (Join-Path $Upd 'swap.json')
    $i = Invoke-Server @('paket', 'install') @('-yes', (Join-Path $Here 'pakete\winfleet-0.9.94.zip')) -AllowFail
    $c.server_takes_keychange = [ordered]@{ ok = ($i.code -eq 0 -and $i.text -match 'Schl\S*sselwechsel \S*bernommen'); output = $i.out }
    $c.runtime_resigned = [ordered]@{ ok = ($i.text -match 'Laufzeitpaket 1\.0\.0: Manifest mit dem geltenden Schl\S*ssel neu signiert'); note = 'abgelegtes Manifest unter K1 durch K2 ersetzt' }
    $sw = Wait-Swap $before 6
    $ready = Wait-Ready '0.9.94' 2
    $c.server_094 = [ordered]@{ ok = ($sw -and $sw.phase -eq 'fertig' -and $ready -and $ready.version -eq '0.9.94'); swap = $sw }
    Start-Sleep -Seconds 5
    $c.audit_keychange = [ordered]@{ ok = ((Test-Audit 'release.keychange') -and (Test-Audit 'release.resign')) }

    $job = Wait-Job (Send-Update $id '0.9.94') 15
    $a = Wait-AgentVersion '0.9.94' 3
    $c.agent_update_with_new_key = [ordered]@{ ok = ($job.status -eq 'done' -and $a.version -eq '0.9.94'); job = $job; agent = $a }
    $ks = Get-KeyState
    $c.agent_key_switched = [ordered]@{ ok = ($ks -and $ks.key -eq $Keys.K2 -and $ks.seq -eq 1); state = $ks }

    $imp = Invoke-Server @('release', 'import') @((Join-Path $Here 'releases\0.9.95')) -AllowFail
    $c.server_rejects_old_key = [ordered]@{ ok = ($imp.code -ne 0); output = $imp.out }
    [void](Invoke-Server @('release', 'import') @('-skip-verify', (Join-Path $Here 'releases\0.9.95')))
    $job = Wait-Job (Send-Update $id '0.9.95') 10
    $c.agent_rejects_old_key = [ordered]@{ ok = ($job.status -eq 'failed' -and $job.error -eq 'signature'); job = $job }
    foreach ($rv in '0.9.96', '0.9.97') { [void](Invoke-Server @('release', 'import') @((Join-Path $Here "releases\$rv"))) }
    $rel = Invoke-Server @('releases')
    $c.k2_releases_imported = [ordered]@{ ok = ($rel.text -match '(?m)^0\.9\.96\s' -and $rel.text -match '(?m)^0\.9\.97\s'); releases = $rel.out }

    $boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
    [ordered]@{ agent = $id; boot = $boot.ToString('o') } | ConvertTo-Json | Set-Content (Join-Path $OutDir 'h3-reboot-pending.json') -Encoding UTF8
    Save-Result 'keychange' $c
    Write-Host ''
    Write-Host 'Jetzt die VM normal neu starten, anmelden und .\Test-H3.ps1 -Phase afterreboot ausfuehren.'
}

function Invoke-AfterReboot {
    $c = [ordered]@{}
    $pending = Read-Json (Join-Path $OutDir 'h3-reboot-pending.json')
    if (-not $pending) { throw 'Kein offener Neustart; erst -Phase keychange' }
    $boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
    $c.rebooted = [ordered]@{ ok = ($boot -gt [datetime]$pending.boot); boot = $boot.ToString('s') }
    $ready = Wait-Ready '0.9.94' 3
    $c.server_after_reboot = [ordered]@{ ok = ($ready -and $ready.version -eq '0.9.94' -and (Get-Service $ServerService).Status -eq 'Running'); ready = $ready }
    $a = Wait-AgentVersion '0.9.94' 5
    $c.agent_after_reboot = [ordered]@{ ok = ($a -and $a.version -eq '0.9.94'); agent = $a }
    $ks = Get-KeyState
    $c.key_survives_reboot = [ordered]@{ ok = ($ks -and $ks.key -eq $Keys.K2); state = $ks }
    $id = $pending.agent

    $job = Wait-Job (Send-Update $id '0.9.96') 20
    $c.agent_rolled_back = [ordered]@{ ok = ($job.status -eq 'failed' -and $job.error -eq 'rolled_back'); job = $job }
    $a = Wait-AgentVersion '0.9.94' 3
    $c.old_agent_runs = [ordered]@{ ok = ($a -and $a.version -eq '0.9.94'); agent = $a }
    $ks = Get-KeyState
    $c.key_survives_rollback = [ordered]@{ ok = ($ks -and $ks.key -eq $Keys.K2); state = $ks }
    $job = Wait-Job (Send-Update $id '0.9.95') 10
    $c.old_key_still_rejected = [ordered]@{ ok = ($job.status -eq 'failed' -and $job.error -eq 'signature'); job = $job }
    $job = Wait-Job (Send-Update $id '0.9.97') 15
    $a = Wait-AgentVersion '0.9.97' 3
    $c.new_key_accepted = [ordered]@{ ok = ($job.status -eq 'done' -and $a.version -eq '0.9.97'); job = $job; agent = $a }
    Remove-Item (Join-Path $OutDir 'h3-reboot-pending.json')
    Save-Result 'afterreboot' $c
}

switch ($Phase) {
    'install' { Invoke-Install }
    'update' { Invoke-Update }
    'revert' { Invoke-Revert }
    'broken' { Invoke-Broken }
    'reject' { Invoke-Reject }
    'keychange' { Invoke-KeyChange }
    'all' { Invoke-Install; Invoke-Update; Invoke-Revert; Invoke-Broken; Invoke-Reject; Invoke-KeyChange }
    'afterreboot' { Invoke-AfterReboot }
}
