# M8-Probe auf der Test-VM: Setup, signierte Updates, Ablehnungen, Ruecksprung, Stromausfall.
# Als Administrator in Windows PowerShell 5.1 oder 7 ausfuehren, vorher Snapshot. Die VM muss
# frei von frueheren Proben sein (.\Test-M2.ps1 -Cleanup bzw. Snapshot vor M2).
# Alles im Paket ist ein Test-Build mit eigenem Testschluessel (vmtest\Build-M8.ps1).
#
#   .\Test-M8.ps1 -Phase install     MSI mit Token installieren, Beitritt, Releases importieren
#   .\Test-M8.ps1 -Phase reject      falsch signiert, veraenderte Datei, fremdes Laufzeitpaket, aeltere Version
#   .\Test-M8.ps1 -Phase update      0.8.1 samt Laufzeitpaket 1.0.1, danach aeltere Version abgelehnt
#   .\Test-M8.ps1 -Phase tamper      veraenderte DLL im Laufzeitpaket wird nicht genutzt
#   .\Test-M8.ps1 -Phase rollback    0.8.2 startet nicht: Ruecksprung auf 0.8.1 samt Laufzeitpaket
#   .\Test-M8.ps1 -Phase all         die fuenf Phasen oben nacheinander (etwa 30 Minuten)
#   .\Test-M8.ps1 -Phase powerloss   0.8.6 starten; in der Probezeit die VM hart ausschalten
#   .\Test-M8.ps1 -Phase afterpower  nach dem Wiedereinschalten: Ruecksprung pruefen
#   .\Test-M8.ps1 -Phase uninstall   MSI entfernen: Dienst, Ablage, Waechter, Registry
#   .\Test-M8.ps1 -Cleanup           alles entfernen, auch den Testserver
# Ergebnis je Phase: ergebnis\m8-<phase>-<Zeit>.json, dazu Agent-, Waechter- und Serverlog.
param(
    [ValidateSet('install', 'reject', 'update', 'tamper', 'rollback', 'all', 'powerloss', 'afterpower', 'uninstall')]
    [string]$Phase = 'all',
    [switch]$Cleanup
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3.0
# winfleet-server schreibt UTF-8; ohne das liest PowerShell die Ausgabe in der Konsolen-Codepage.
[Console]::OutputEncoding = [Text.Encoding]::UTF8

$Here = Split-Path -Parent $MyInvocation.MyCommand.Path
$Msi = Join-Path $Here 'winfleet-agent-0.8.0.msi'
$Releases = Join-Path $Here 'releases'
$InstallDir = Join-Path $env:ProgramFiles 'WinFleet'
$Store = Join-Path $env:ProgramData 'wus'
$ServerData = Join-Path $Here 'server-data'
$ServerExe = Join-Path $Here 'winfleet-server.exe'
$OutDir = Join-Path $Here 'ergebnis'
$ServiceName = 'winfleet-agent'
$TaskName = 'winupd-update-guard'
$EnrollKey = 'HKLM:\SOFTWARE\WinFleet\Enroll'
$Stamp = Get-Date -Format 'yyyyMMdd-HHmmss'

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Bitte als Administrator ausfuehren.' }
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null

function Stop-TestServer {
    Get-Process winfleet-server -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $ServerExe } | Stop-Process -Force
}

function Start-TestServer {
    if (Get-Process winfleet-server -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $ServerExe }) { return }
    # Ein Testserver aus einer frueheren Probe (anderer Ordner) belegt Port 8443.
    $foreign = @(Get-Process winfleet-server -ErrorAction SilentlyContinue | Where-Object { $_.Path -ne $ServerExe })
    if ($foreign.Count) {
        throw "Ein anderer Testserver laeuft ($($foreign[0].Path)). Erst in dessen Ordner .\Test-M2.ps1 -Cleanup ausfuehren oder den Snapshot vor M2 zuruecksetzen."
    }
    New-Item -ItemType Directory -Path $ServerData -Force | Out-Null
    $log = Join-Path $ServerData "server-$Stamp.log"
    Start-Process -FilePath $ServerExe -ArgumentList @('serve', '-data', "`"$ServerData`"", '-agent-addr', '127.0.0.1:8443', '-web-addr=', '-names', 'localhost,127.0.0.1') `
        -RedirectStandardError $log -RedirectStandardOutput (Join-Path $ServerData "server-$Stamp.out") -WindowStyle Hidden | Out-Null
    $deadline = (Get-Date).AddSeconds(30)
    while (-not (Select-String -Path $log -Pattern 'Agent-Port bereit' -Quiet -ErrorAction SilentlyContinue)) {
        if ((Get-Date) -gt $deadline) { throw "Server startet nicht, siehe $log" }
        Start-Sleep -Milliseconds 500
    }
}

function Invoke-Server([string[]]$Arguments, [switch]$AllowFail) {
    # Go-Flags muessen vor den Positionsargumenten stehen. Unter 5.1 wird umgeleitetes
    # stderr sonst zu einem Fehler, der mit Stop das Skript abbricht.
    $ErrorActionPreference = 'Continue'
    $first = @($Arguments | Select-Object -First 2)
    $rest = @($Arguments | Select-Object -Skip 2)
    if ($Arguments[0] -ne 'release') { $first = @($Arguments[0]); $rest = @($Arguments | Select-Object -Skip 1) }
    $out = & $ServerExe @first -data $ServerData @rest 2>&1 | ForEach-Object { "$_" }
    if ($LASTEXITCODE -ne 0 -and -not $AllowFail) { throw "winfleet-server $($Arguments -join ' ') fehlgeschlagen: $($out -join ' ')" }
    return , @($out)
}

function Get-AgentRow {
    $rows = Invoke-Server @('agents')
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

# Letzte Ausgabezeile des Servers als Text. Invoke-Server gibt sein Ergebnis als ein
# Array-Objekt in die Pipeline (return , @()); direkt weitergeleitet kaeme bei
# Select-Object -Last 1 das ganze Array an, nicht die letzte Zeile.
function Get-ServerLine([string[]]$Arguments) {
    $out = Invoke-Server $Arguments
    return [string](@($out) | Select-Object -Last 1)
}

function Send-Update([string]$AgentId, [string]$Version) {
    $out = Invoke-Server @('update', $Version, $AgentId)
    return (($out | Select-Object -Last 1) -split '\s+')[1]
}

function Wait-Job([string]$JobId, [int]$Minutes) {
    $deadline = (Get-Date).AddMinutes($Minutes)
    do {
        Start-Sleep -Seconds 3
        $line = (Get-ServerLine @('job', $JobId))
    } while ($line -notmatch 'status=(failed|done|rejected|expired)' -and (Get-Date) -lt $deadline)
    $r = [ordered]@{ line = $line; status = ''; error = '' }
    if ($line -match 'status=(\S+)') { $r.status = $Matches[1] }
    if ($line -match 'fehler=(\S*)') { $r.error = $Matches[1] }
    return $r
}

function Read-Json([string]$Path) {
    if (-not (Test-Path $Path)) { return $null }
    return Get-Content $Path -Raw | ConvertFrom-Json
}

function Save-Result([string]$Name, $Checks) {
    $file = Join-Path $OutDir "m8-$Name-$Stamp.json"
    $report = [ordered]@{ phase = $Name; computer = $env:COMPUTERNAME; finished = (Get-Date).ToString('s'); all_ok = -not @($Checks.Values | Where-Object { -not $_.ok }); checks = $Checks }
    $report | ConvertTo-Json -Depth 6 | Set-Content $file -Encoding UTF8
    foreach ($l in 'agent.log', 'guard.log') {
        $p = Join-Path $Store "log\$l"
        if (Test-Path $p) { Copy-Item $p (Join-Path $OutDir "m8-$Name-$Stamp-$l") }
    }
    Get-ChildItem $ServerData -Filter 'server-*.log' -ErrorAction SilentlyContinue | Copy-Item -Destination $OutDir
    foreach ($k in $Checks.Keys) {
        $mark = if ($Checks[$k].ok) { 'OK    ' } else { 'FEHLER' }
        Write-Host "$mark $k"
    }
    Write-Host "Ergebnis: $file"
}

# Gibt es die Waechter-Aufgabe? Ohne schtasks.exe: Unter Windows PowerShell 5.1 bricht
# dessen Fehlerausgabe bei ErrorActionPreference Stop das Skript ab, auch mit 2>$null.
function Test-GuardTask {
    return [bool](Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue)
}

function Test-Clean {
    $left = @()
    if (Get-Service $ServiceName -ErrorAction SilentlyContinue) { $left += 'Dienst' }
    if (Test-Path $Store) { $left += $Store }
    if (Test-Path $InstallDir) { $left += $InstallDir }
    if (Test-Path $EnrollKey) { $left += $EnrollKey }
    if (Test-GuardTask) { $left += "Aufgabe $TaskName" }
    return $left
}

function Read-MsiTable([string]$Path, [string]$Sql) {
    $wi = New-Object -ComObject WindowsInstaller.Installer
    $db = $wi.GetType().InvokeMember('OpenDatabase', 'InvokeMethod', $null, $wi, @($Path, [int]0))
    $v = $db.GetType().InvokeMember('OpenView', 'InvokeMethod', $null, $db, @($Sql))
    [void]$v.GetType().InvokeMember('Execute', 'InvokeMethod', $null, $v, $null)
    $rows = @()
    while ($true) {
        $r = $v.GetType().InvokeMember('Fetch', 'InvokeMethod', $null, $v, $null)
        if (-not $r) { break }
        $n = $r.GetType().InvokeMember('FieldCount', 'GetProperty', $null, $r, $null)
        $rows += ((1..$n | ForEach-Object { $r.GetType().InvokeMember('StringData', 'GetProperty', $null, $r, [object[]]@([int]$_)) }) -join ' | ')
    }
    [void]$v.GetType().InvokeMember('Close', 'InvokeMethod', $null, $v, $null)
    [void][Runtime.InteropServices.Marshal]::ReleaseComObject($db)
    return $rows
}

if ($Cleanup) {
    if (Get-Service $ServiceName -ErrorAction SilentlyContinue) {
        Start-Process msiexec.exe -ArgumentList @('/x', "`"$Msi`"", '/qn', '/l*v', "`"$OutDir\msi-cleanup-$Stamp.log`"") -Wait
    }
    Stop-TestServer
    if (Test-Path $ServerData) { Remove-Item $ServerData -Recurse -Force }
    $left = Test-Clean
    if ($left) { Write-Host "Noch vorhanden: $($left -join ', ')" } else { Write-Host 'Aufgeraeumt.' }
    return
}

function Invoke-Install {
    $c = [ordered]@{}
    $left = Test-Clean
    if ($left) { throw "VM nicht sauber: $($left -join ', '). Erst Snapshot zuruecksetzen; Reste von M2 bis M7 entfernt .\Test-M2.ps1 -Cleanup in deren Ordner, Reste einer frueheren M8-Probe .\Test-M8.ps1 -Cleanup." }

    # Startbedingungen und Rechte stehen im MSI; pruefbar ist auf Windows 11 nur, dass sie da sind.
    $cond = Read-MsiTable $Msi 'SELECT `Condition` FROM `LaunchCondition`'
    $c.msi_launch_conditions = [ordered]@{ ok = (($cond -join ' ') -match 'WINBUILD >= 22000' -and ($cond -join ' ') -match 'AMD64'); conditions = $cond }
    # Das Token geht nicht ueber die Registry-Tabelle (deren Werte stehen im Log), sondern
    # ueber die Aktion WriteEnrollData mit HideTarget (0x2000) und versteckter CustomActionData.
    $hidden = Read-MsiTable $Msi "SELECT ``Value`` FROM ``Property`` WHERE ``Property``='MsiHiddenProperties'"
    $regNames = @()
    if (Read-MsiTable $Msi "SELECT ``Name`` FROM ``_Tables`` WHERE ``Name``='Registry'") { $regNames = Read-MsiTable $Msi 'SELECT `Name` FROM `Registry`' }
    $caType = [int](@(Read-MsiTable $Msi "SELECT ``Type`` FROM ``CustomAction`` WHERE ``Action``='WriteEnrollData'") | Select-Object -First 1)
    $hiddenText = ($hidden -join ';')
    $c.msi_token_secret = [ordered]@{ ok = ($hiddenText -match 'TOKEN' -and $hiddenText -match 'WriteEnrollData' -and ($caType -band 0x2000) -and -not ($regNames -contains 'Token'))
        hidden = $hidden; custom_action_type = $caType; registry_values = $regNames }

    Stop-TestServer
    if (Test-Path $ServerData) { Remove-Item $ServerData -Recurse -Force }
    Start-TestServer

    # Releases importieren. Ein falsch signiertes Release lehnt schon der Server ab; fuer die
    # Ablehnung im Agent kommen 0.8.3 bis 0.8.5 ohne Pruefung hinein.
    $badImport = Invoke-Server @('release', 'import', (Join-Path $Releases '0.8.3')) -AllowFail
    $c.server_rejects_bad_signature = [ordered]@{ ok = (($badImport -join ' ') -match 'Signatur'); output = $badImport }
    $imports = @()
    foreach ($v in '0.8.0', '0.8.1', '0.8.2', '0.8.6') { $imports += Invoke-Server @('release', 'import', (Join-Path $Releases $v)) }
    foreach ($v in '0.8.3', '0.8.4', '0.8.5') { $imports += Invoke-Server @('release', 'import', '-skip-verify', (Join-Path $Releases $v)) }
    $list = Invoke-Server @('releases')
    $c.releases_imported = [ordered]@{ ok = (($list -join "`n") -match '0\.8\.6' -and ($list -join "`n") -match '1\.0\.2'); releases = $list }

    # Fingerabdruck und Token streng pruefen: Ein Leerzeichen oder Anfuehrungszeichen in einem
    # Wert macht die msiexec-Kommandozeile ungueltig, dann zeigt msiexec nur seine Hilfe an.
    $fpOut = Invoke-Server @('fingerprint')
    $fp = [string](@($fpOut | ForEach-Object { "$_".Trim() } | Where-Object { $_ -match '^[0-9a-f]{64}$' }) | Select-Object -Last 1)
    if (-not $fp) { throw "Kein CA-Fingerabdruck in der Ausgabe: $($fpOut -join ' | ')" }
    $tokenOut = Invoke-Server @('token', '-note', 'm8-probe')
    $token = [string](@($tokenOut | ForEach-Object { "$_".Trim() } | Where-Object { $_ -match '^[A-Z2-7]{52}$' }) | Select-Object -Last 1)
    if (-not $token) { throw "Kein Token in der Ausgabe (Token selbst nicht angezeigt), Zeilen: $(@($tokenOut).Count)" }
    $msiLog = Join-Path $OutDir "msi-install-$Stamp.log"
    $msiArgs = @('/i', "`"$Msi`"", 'SERVER=https://localhost:8443', "CAFP=$fp", "TOKEN=$token", '/qn', '/l*v', "`"$msiLog`"")
    $shown = ($msiArgs -join ' ').Replace($token, '<token>')
    Write-Host "msiexec $shown"
    $p = Start-Process msiexec.exe -ArgumentList $msiArgs -Wait -PassThru
    $c.msi_install = [ordered]@{ ok = ($p.ExitCode -eq 0); exit_code = $p.ExitCode; log = $msiLog; args = $shown }
    # Das Log kann ANSI oder UTF-16 sein; beides durchsuchen.
    $raw = [IO.File]::ReadAllBytes($msiLog)
    $logText = [Text.Encoding]::Default.GetString($raw) + [Text.Encoding]::Unicode.GetString($raw)
    $c.token_not_in_log = [ordered]@{ ok = (-not $logText.Contains($token)); log = $msiLog }
    $c.enroll_action = [ordered]@{ ok = ($logText -match 'WinFleet: Beitrittsdaten hinterlegt'); note = 'Meldung der Aktion WriteEnrollData im Installationslog' }
    $c.prerequisite_check = [ordered]@{ ok = ($logText -match 'Voraussetzungen erf'); note = 'Ausgabe von winfleet-agent msi-check im Installationslog' }

    $svc = Get-CimInstance Win32_Service -Filter "Name='$ServiceName'"
    $delayed = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName" -ErrorAction SilentlyContinue).DelayedAutostart
    $c.service = [ordered]@{ ok = ($svc -and $svc.StartName -eq 'LocalSystem' -and $svc.StartMode -eq 'Auto'); account = $svc.StartName; start = $svc.StartMode; delayed = $delayed }

    $a = Wait-AgentVersion '0.8.0' 5
    $c.enrolled = [ordered]@{ ok = ($a -and $a.version -eq '0.8.0'); agent = $a }
    $deadline = (Get-Date).AddSeconds(60)
    while ((Test-Path $EnrollKey) -and (Get-Date) -lt $deadline) { Start-Sleep -Seconds 2 }
    $c.enroll_data_removed = [ordered]@{ ok = (-not (Test-Path $EnrollKey)) }
    # Nach dem ersten Start setzt der Dienst den verzoegerten Start selbst.
    Start-Sleep -Seconds 5
    $delayed = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName" -ErrorAction SilentlyContinue).DelayedAutostart
    $c.service_delayed_start = [ordered]@{ ok = ($delayed -eq 1); value = $delayed }
    Save-Result 'install' $c
}

function Get-AgentId {
    $a = Get-AgentRow
    if (-not $a) { throw 'Agent nicht gefunden; erst -Phase install' }
    return $a.id
}

function Invoke-Reject {
    $c = [ordered]@{}
    Start-TestServer
    $id = Get-AgentId
    $before = (Get-AgentRow).version
    foreach ($case in @(
            @{ name = 'wrong_signature'; version = '0.8.3'; code = 'signature' },
            @{ name = 'modified_file'; version = '0.8.4'; code = 'integrity' },
            @{ name = 'foreign_runtime'; version = '0.8.5'; code = 'runtime_mismatch' },
            @{ name = 'older_version'; version = '0.8.0'; code = 'not_newer' })) {
        if ($case.version -eq '0.8.0' -and $before -eq '0.8.0') { continue }
        $job = Wait-Job (Send-Update $id $case.version) 10
        $c[$case.name] = [ordered]@{ ok = ($job.status -eq 'failed' -and $job.error -eq $case.code); expected = $case.code; job = $job }
    }
    $after = Get-AgentRow
    $c.version_unchanged = [ordered]@{ ok = ($after.version -eq $before); before = $before; after = $after.version }
    $c.no_update_state = [ordered]@{ ok = (-not (Test-Path (Join-Path $Store 'state\update.json'))) }
    Save-Result 'reject' $c
}

function Invoke-Update {
    $c = [ordered]@{}
    Start-TestServer
    $id = Get-AgentId
    $v = (Get-AgentRow).version
    if ($v -ne '0.8.0') { throw "Erwartet Agent 0.8.0, laeuft $v; das Update lief schon. Neu installieren (-Phase uninstall, -Phase install) oder VM zuruecksetzen." }
    $job = Wait-Job (Send-Update $id '0.8.1') 15
    $c.update_done = [ordered]@{ ok = ($job.status -eq 'done'); job = $job }
    $a = Wait-AgentVersion '0.8.1' 3
    $c.version = [ordered]@{ ok = ($a.version -eq '0.8.1'); agent = $a }
    $rt = @(Get-ChildItem (Join-Path $Store 'rt') -Directory | ForEach-Object Name)
    $c.runtime_switched = [ordered]@{ ok = ($rt -contains '1.0.1' -and $rt -notcontains '1.0.0'); folders = $rt }
    # Der Agent raeumt nach dem Abschluss auf; Reste aus einem noch laufenden Waechter erst nach etwa einer Minute.
    $deadline = (Get-Date).AddMinutes(3)
    do {
        $task = Test-GuardTask
        $updDir = Join-Path $Store 'upd'
        $upd = @(if (Test-Path $updDir) { Get-ChildItem $updDir -Recurse -Force | ForEach-Object { $_.FullName.Substring($updDir.Length) } })
        $state = Test-Path (Join-Path $Store 'state\update.json')
        $ok = (-not $task -and -not (Test-Path $updDir) -and -not $state)
        if (-not $ok) { Start-Sleep -Seconds 10 }
    } while (-not $ok -and (Get-Date) -lt $deadline)
    $c.guard_removed = [ordered]@{ ok = $ok; task = $task; upd_dir = (Test-Path $updDir); upd_files = $upd; update_json = $state }
    $job = Wait-Job (Send-Update $id '0.8.0') 5
    $c.older_signed_rejected = [ordered]@{ ok = ($job.status -eq 'failed' -and $job.error -eq 'not_newer'); job = $job }
    $job = Wait-Job (Get-ServerLine @('send', $id, 'inventory.scan')) 10
    $c.worker_after_update = [ordered]@{ ok = ($job.status -eq 'done'); job = $job }
    Save-Result 'update' $c
}

function Invoke-Tamper {
    $c = [ordered]@{}
    Start-TestServer
    $id = Get-AgentId
    $dll = Join-Path $Store 'rt\1.0.1\pwsh\System.Management.Automation.dll'
    if (-not (Test-Path $dll)) { throw "$dll fehlt; erst -Phase update" }
    $backup = Join-Path $OutDir 'sma.dll.bak'
    Copy-Item $dll $backup -Force
    try {
        $fs = [IO.File]::Open($dll, 'Open', 'ReadWrite')
        $fs.Seek(1024, 'Begin') | Out-Null
        $b = $fs.ReadByte(); $fs.Seek(1024, 'Begin') | Out-Null; $fs.WriteByte(($b + 1) % 256); $fs.Close()
        $job = Wait-Job (Get-ServerLine @('send', $id, 'inventory.scan')) 10
        $c.modified_dll_not_used = [ordered]@{ ok = ($job.status -eq 'failed' -and $job.error -eq 'integrity'); job = $job }
    } finally {
        Copy-Item $backup $dll -Force
        Remove-Item $backup
    }
    $job = Wait-Job (Get-ServerLine @('send', $id, 'inventory.scan')) 10
    $c.restored_dll_used = [ordered]@{ ok = ($job.status -eq 'done'); job = $job }
    Save-Result 'tamper' $c
}

function Invoke-Rollback {
    $c = [ordered]@{}
    Start-TestServer
    $id = Get-AgentId
    $start = Get-Date
    $job = Wait-Job (Send-Update $id '0.8.2') 20
    $c.rolled_back = [ordered]@{ ok = ($job.status -eq 'failed' -and $job.error -eq 'rolled_back'); minutes = [math]::Round(((Get-Date) - $start).TotalMinutes, 1); job = $job }
    $a = Wait-AgentVersion '0.8.1' 3
    $c.old_version_runs = [ordered]@{ ok = ($a.version -eq '0.8.1'); agent = $a }
    $rt = @(Get-ChildItem (Join-Path $Store 'rt') -Directory | ForEach-Object Name)
    $c.runtime_restored = [ordered]@{ ok = ($rt -contains '1.0.1' -and $rt -notcontains '1.0.2'); folders = $rt }
    # Als Text pruefen: Windows PowerShell 5.1 gibt JSON-Arrays aus ConvertFrom-Json als ein
    # Objekt weiter, Eigenschaftszugriffe darauf scheitern unter StrictMode.
    $failedPath = Join-Path $Store 'state\update-failed.json'
    # [string]: Get-Content haengt unter 5.1 PSPath und PSProvider an, daran scheitert ConvertTo-Json.
    $failedRaw = if (Test-Path $failedPath) { [string](Get-Content $failedPath -Raw) } else { '' }
    $c.version_remembered = [ordered]@{ ok = ($failedRaw -match '"version"\s*:\s*"0\.8\.2"'); failed = $failedRaw }
    $job = Wait-Job (Send-Update $id '0.8.2') 5
    $c.not_retried = [ordered]@{ ok = ($job.status -eq 'failed' -and $job.error -eq 'previously_failed'); job = $job }
    $job = Wait-Job (Get-ServerLine @('send', $id, 'inventory.scan')) 10
    $c.worker_after_rollback = [ordered]@{ ok = ($job.status -eq 'done'); job = $job }
    Save-Result 'rollback' $c
}

function Invoke-PowerLoss {
    Start-TestServer
    $id = Get-AgentId
    if ((Get-AgentRow).version -ne '0.8.1') { throw 'Erwartet Agent 0.8.1; erst -Phase update' }
    $jobId = Send-Update $id '0.8.6'
    $state = $null
    $deadline = (Get-Date).AddMinutes(10)
    while ((Get-Date) -lt $deadline) {
        $state = Read-Json (Join-Path $Store 'state\update.json')
        if ($state -and $state.phase -eq 'trial') { break }
        Start-Sleep -Seconds 2
    }
    if (-not $state -or $state.phase -ne 'trial') { throw "Probezeit nicht erreicht: $($state | ConvertTo-Json -Compress)" }
    [ordered]@{ job = $jobId; agent = $id; swapped_at = $state.swapped_at } | ConvertTo-Json | Set-Content (Join-Path $OutDir 'm8-powerloss-pending.json') -Encoding UTF8
    Write-Host ''
    Write-Host 'Die neue Version 0.8.6 laeuft in der Probezeit (sie erreicht den Server absichtlich nie).'
    Write-Host 'JETZT die VM hart ausschalten (Hyper-V: Aktion > Ausschalten; nicht herunterfahren),'
    Write-Host 'wieder einschalten, anmelden und .\Test-M8.ps1 -Phase afterpower ausfuehren.'
}

function Invoke-AfterPower {
    $c = [ordered]@{}
    $pending = Read-Json (Join-Path $OutDir 'm8-powerloss-pending.json')
    if (-not $pending) { throw 'Kein offener Stromausfall-Test; erst -Phase powerloss' }
    Start-TestServer
    $boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
    $c.rebooted = [ordered]@{ ok = ($boot -gt [datetime]$pending.swapped_at); boot = $boot.ToString('s') }
    $job = Wait-Job $pending.job 20
    # Zur Diagnose, falls der Waechter nicht lief: Gibt es die Aufgabe noch, und wo steht das Update?
    $statePath = Join-Path $Store 'state\update.json'
    $stateRaw = if (Test-Path $statePath) { [string](Get-Content $statePath -Raw) } else { '' }
    $c.rolled_back_after_power_loss = [ordered]@{ ok = ($job.status -eq 'failed' -and $job.error -eq 'rolled_back'); job = $job
        guard_task = (Test-GuardTask); update_state = $stateRaw }
    # Der Server kennt nur die letzte gemeldete Version; 0.8.6 meldet sich nie. Deshalb auch
    # Dienst und installierte Datei pruefen.
    $a = Wait-AgentVersion '0.8.1' 3
    $svc = [string](Get-Service $ServiceName).Status
    $fileVersion = [string](& (Join-Path $InstallDir 'winfleet-agent.exe') version)
    $c.startable_agent = [ordered]@{ ok = ($a -and $a.version -eq '0.8.1' -and $svc -eq 'Running' -and $fileVersion -like '0.8.1 *')
        agent = $a; service = $svc; file_version = $fileVersion }
    $job = Wait-Job (Get-ServerLine @('send', $a.id, 'inventory.scan')) 10
    $c.worker_after_power_loss = [ordered]@{ ok = ($job.status -eq 'done'); job = $job }
    Remove-Item (Join-Path $OutDir 'm8-powerloss-pending.json')
    Save-Result 'afterpower' $c
}

function Invoke-Uninstall {
    $c = [ordered]@{}
    if (Test-Path (Join-Path $Store 'state\update.json')) {
        throw 'Ein Agent-Update laeuft noch (state\update.json vorhanden, etwa Probezeit nach -Phase rollback). Abwarten, bis es abgeschlossen ist, dann erneut deinstallieren.'
    }
    $msiLog = Join-Path $OutDir "msi-uninstall-$Stamp.log"
    $p = Start-Process msiexec.exe -ArgumentList @('/x', "`"$Msi`"", '/qn', '/l*v', "`"$msiLog`"") -Wait -PassThru
    $c.msi_uninstall = [ordered]@{ ok = ($p.ExitCode -eq 0); exit_code = $p.ExitCode; log = $msiLog }
    $left = @(Test-Clean)
    $c.everything_removed = [ordered]@{ ok = ($left.Count -eq 0); left = $left }
    Save-Result 'uninstall' $c
}

switch ($Phase) {
    'install' { Invoke-Install }
    'reject' { Invoke-Reject }
    'update' { Invoke-Update }
    'tamper' { Invoke-Tamper }
    'rollback' { Invoke-Rollback }
    'all' { Invoke-Install; Invoke-Reject; Invoke-Update; Invoke-Tamper; Invoke-Rollback }
    'powerloss' { Invoke-PowerLoss }
    'afterpower' { Invoke-AfterPower }
    'uninstall' { Invoke-Uninstall }
}
