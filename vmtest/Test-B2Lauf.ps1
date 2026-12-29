# Grosse Probe von B2 auf der Test-VM: Sicherungslauf mit Server und Agent-Dienst.
# Als Administrator in PowerShell 7 oder Windows PowerShell 5.1 ausfuehren, vorher Snapshot. Die VM
# muss frei von frueheren Proben sein (kein Dienst winfleet-server oder winfleet-agent) und ein
# zweites festes Volume fuer das Repository haben (Standard E:).
# Alles im Paket ist ein Test-Build mit eigenem Testschluessel (vmtest\Build-B2Lauf.ps1).
#
#   .\Test-B2Lauf.ps1 -Phase install   Server 0.10.90 als Dienst, Repository, Agent 0.10.90 per MSI
#   .\Test-B2Lauf.ps1 -Phase off       ohne Sicherungs-Policy: keine Policy, kein Lauf, backup.run abgelehnt
#   .\Test-B2Lauf.ps1 -Phase first     Sicherung an, Lauf, Abbruch mitten im Upload (Dienst neu gestartet),
#                                      zweiter Lauf laedt nur den Rest; WOF, gesperrte Datei, Markierung wartet
#   .\Test-B2Lauf.ps1 -Phase second    Markierung bestaetigt: Ordner fehlt; geaenderte und neue Datei;
#                                      Markierung geaendert: Ordner wieder gesichert
#   .\Test-B2Lauf.ps1 -Phase update    Agent-Update waehrend der Sicherung (I7): Abbruch, Update, Fortsetzen
#   .\Test-B2Lauf.ps1 -Phase window    Sicherungsfenster in 2 Minuten: Lauf nach Zeitplan
#   .\Test-B2Lauf.ps1 -Phase restore   B5: restore-allow (Besitzer, Skriptlauf, Audit-Log, -off),
#                                      backup.restore in den Modi ordner und original und
#                                      winfleet-restore.exe gegen das Repository (nach first)
#   .\Test-B2Lauf.ps1 -Phase newpc     B5: Neuaufsetzen nachgebildet: Agent und Profile weg, neuer
#                                      Beitritt, alten PC zuordnen, Profile und Ordner zurueck
#   .\Test-B2Lauf.ps1 -Phase handover  B5, echter Durchgang mit einer zweiten, frisch installierten VM:
#                                      sichert Testdaten im eigenen Profil, sperrt den alten PC, macht
#                                      den Server im Netz erreichbar, legt ergebnis\neuerpc an
#   .\Test-B2Lauf.ps1 -Phase giveback  wartet auf die neue VM (dort Test-B5NeuerPC.ps1), ordnet den
#                                      alten PC zu, schreibt zurueck, sichert den neuen PC
#   .\Test-B2Lauf.ps1 -Phase install,newpc,handover,giveback   alles, was von B5 noch fehlt
#   .\Test-B2Lauf.ps1 -Phase install,progress   A1: erste Sicherung im Webinterface verfolgen (Prozent,
#                                      Tempo, Restzeit), Seite des Laufs, Zustand der Automatik von
#                                      Windows; statt first, denn es braucht einen PC ohne Stand
#   .\Test-B2Lauf.ps1 -Phase cancel    A2 (E38): Sicherung aus dem Browser abbrechen, waehrend winget
#                                      installiert; im selben Fenster kein Neubeginn, auch nach
#                                      Neustart des Dienstes. Braucht einen PC ohne Stand, laedt Git
#   .\Test-B2Lauf.ps1 -Phase software  A2 (E39, E40): Groessen, Messen, Entfernen von MSI und anderem
#                                      Programm, feste Sperren, haengender Deinstaller. Laedt 7-Zip
#                                      Fuer A2 zusammen: -Phase install,off,cancel,software
#   .\Test-B2Lauf.ps1 -Phase oldserver  A1: neuer Agent gegen einen Server mit dem Stand von 0.10.0;
#                                      richtet selbst ein und braucht eine saubere VM. Ohne Snapshot: danach -Cleanup
#                                      aus demselben Paket, dann install,progress
#   .\Test-B2Lauf.ps1 -Phase all       alle Phasen auf einer VM (etwa eine Stunde), ohne handover/giveback
#   .\Test-B2Lauf.ps1 -Phase first,second,update,window   mehrere Phasen in dieser Reihenfolge
#   .\Test-B2Lauf.ps1 -Cleanup         alles entfernen (besser: Snapshot zuruecksetzen)
# -Phase lib laedt nur die Hilfen (Test-B6.ps1 bindet die Datei so ein).
# Optional: -ServerAddress <IP> fuer handover, wenn die VM mehrere Netze hat.
# Optional: -OneDrive <Ordner> prueft in first Platzhalter (bleiben in der Cloud) und lokale Dateien.
# Ergebnis je Phase: ergebnis\b2lauf-<phase>-<Zeit>.json, dazu Logs und Berichte der Laeufe.
param(
    [ValidateSet('install', 'off', 'first', 'second', 'update', 'window', 'restore', 'newpc', 'handover', 'giveback', 'progress', 'cancel', 'software', 'oldserver', 'all', 'lib')]
    [string[]]$Phase = @('all'),
    [string]$RepoPath = 'E:\WinFleet-B2\repo',
    [string]$OneDrive = '',
    [string]$ServerAddress = '',
    [switch]$Cleanup
)

$ErrorActionPreference = 'Stop'
# Nur Version 1: Berichte lassen Felder mit omitempty weg, und fehlende Laeufe sind $null.
# Eine Pruefung soll dann FEHLER zeigen, nicht die ganze Probe abbrechen.
Set-StrictMode -Version 1
[Console]::OutputEncoding = [Text.Encoding]::UTF8

$Here = Split-Path -Parent $MyInvocation.MyCommand.Path
$Msi = Join-Path $Here 'winfleet-agent-0.10.90.msi'
# Version im MSI und Releases fuer den Import; Test-A3.ps1 setzt andere.
$FirstAgent = '0.10.90'
$Imports = @('0.10.90', '0.10.91')
$ProgDir = Join-Path $env:ProgramFiles 'WinFleet'
$ServerExe = Join-Path $ProgDir 'winfleet-server.exe'
$Data = Join-Path $env:ProgramData 'WinFleet-B2'
$Upd = Join-Path $Data 'updates'
$Store = Join-Path $env:ProgramData 'wus'
$Probe = Join-Path $env:SystemDrive 'B2Probe'
$OutDir = Join-Path $Here 'ergebnis'
$StateFile = Join-Path $OutDir 'b2lauf-state.json'
$AgentService = 'winfleet-agent'
$ServerService = 'winfleet-server'
$Stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$MB = 1024 * 1024

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Bitte als Administrator ausfuehren.' }
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null

Add-Type -Namespace B2 -Name Native -MemberDefinition @'
[DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
public static extern uint GetCompressedFileSizeW(string name, out uint high);
'@
Add-Type -Namespace B2 -Name Profile -MemberDefinition @'
[DllImport("userenv.dll", CharSet = CharSet.Unicode)]
public static extern int CreateProfile(string sid, string name, System.Text.StringBuilder path, uint size);
[DllImport("userenv.dll", CharSet = CharSet.Unicode, SetLastError = true, EntryPoint = "DeleteProfileW")]
public static extern bool DeleteProfile(string sid, string path, string computer);
'@

# --- Hilfen -------------------------------------------------------------------------------------

function Invoke-Server([string[]]$Sub, [string[]]$Rest = @(), [switch]$AllowFail) {
    $ErrorActionPreference = 'Continue'
    $out = & $ServerExe @Sub -data $Data @Rest 2>&1 | ForEach-Object { "$_" }
    $code = $LASTEXITCODE
    if ($code -ne 0 -and -not $AllowFail) { throw "winfleet-server $($Sub -join ' ') $($Rest -join ' ') fehlgeschlagen: $($out -join ' | ')" }
    return [pscustomobject]@{ code = $code; out = @($out); text = ($out -join "`n") }
}

function Read-Json([string]$Path) {
    if (-not (Test-Path $Path)) { return $null }
    return Get-Content $Path -Raw | ConvertFrom-Json
}
function Read-Raw([string]$Path) { if (Test-Path $Path) { return [string](Get-Content $Path -Raw) } return '' }

# Windows PowerShell 5.1 gibt ein JSON-Array als ein Objekt weiter; @() packt es dann
# nur ein. Diese Funktion liefert die Elemente als flaches Array.
function ConvertFrom-JsonList([string]$Text) {
    $v = $Text | ConvertFrom-Json
    $out = @()
    foreach ($x in $v) { $out += $x }
    return ,$out
}
# Felder mit omitempty fehlen im JSON; StrictMode verbietet den Zugriff darauf.
function Get-Field($Obj, [string]$Name) {
    if ($null -eq $Obj) { return $null }
    $prop = $Obj.PSObject.Properties[$Name]
    if ($prop) { return $prop.Value }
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

function Set-Setting([string]$Key, $Value, [string]$Scope) {
    $f = Join-Path $OutDir 'setting.json'
    (ConvertTo-Json -InputObject $Value -Compress -Depth 5) | Set-Content $f -Encoding ascii
    [void](Invoke-Server @('setting') @('-key', $Key, '-value-file', $f, '-scope', $Scope))
    Remove-Item $f
}

# Der aktive Agent dieser VM; $Except laesst den alten aus.
function Get-AgentRow([string]$Except = '') {
    $rows = (Invoke-Server @('agents')).out
    $row = $rows | Select-Object -Skip 1 | Where-Object { $f = $_ -split '\s+'; $f[1] -eq $env:COMPUTERNAME -and $f[2] -eq 'active' -and $f[0] -ne $Except } | Select-Object -First 1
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

function Get-State {
    $s = Read-Json $StateFile
    if (-not $s) { throw 'Kein Stand der Probe; erst -Phase install' }
    return $s
}
function Save-State($S) { $S | ConvertTo-Json -Depth 5 | Set-Content $StateFile -Encoding UTF8 }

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

function Get-Runs([string]$AgentId) {
    $r = Invoke-Server @('backup-runs') @('-agent', $AgentId, '-n', '50', '-json')
    $list = ConvertFrom-JsonList $r.text
    return $list
}

function Get-Report([string]$RunId) {
    $r = Invoke-Server @('backup-runs') @('-report', $RunId)
    $file = Join-Path $OutDir "b2lauf-bericht-$RunId.json"
    $r.text | Set-Content $file -Encoding UTF8
    return ($r.text | ConvertFrom-Json)
}

# Wartet auf einen neuen Lauf (nicht in $Known), der $Until erfuellt.
function Wait-Run([string]$AgentId, [string[]]$Known, [scriptblock]$Until, [int]$Minutes) {
    $deadline = (Get-Date).AddMinutes($Minutes)
    do {
        $runs = @(Get-Runs $AgentId)
        foreach ($r in $runs) {
            if ($Known -contains $r.ID) { continue }
            if (& $Until $r) { return $r }
        }
        Start-Sleep -Seconds 3
    } while ((Get-Date) -lt $deadline)
    return $null
}

function Get-RunIds([string]$AgentId) { return @(Get-Runs $AgentId | ForEach-Object { $_.ID }) }

function Send-BackupRun([string]$AgentId) {
    $r = Invoke-Server @('send') @($AgentId, 'backup.run') -AllowFail
    return $r
}

# backup-repo ls; wartet, solange das Repository gesperrt ist. Der Dienst haelt es nach jedem Lauf
# und jedem Restore noch 2 Minuten offen.
function Invoke-RepoList([string[]]$Rest) {
    $deadline = (Get-Date).AddMinutes(5)
    do {
        $r = Invoke-Server @('backup-repo', 'ls') $Rest -AllowFail
        if ($r.code -eq 0) { return $r }
        Start-Sleep -Seconds 10
    } while ((Get-Date) -lt $deadline)
    throw "backup-repo ls: $($r.text)"
}

# Eintraege eines Stands unter einem Pfad.
function Get-Listing([string]$Snapshot, [string]$Prefix, [switch]$Sum) {
    $rest = @('-path', $Prefix)
    if ($Sum) { $rest += '-sha256' }
    $rest += $Snapshot
    $r = Invoke-RepoList $rest
    $items = @()
    foreach ($l in ($r.out | Select-Object -Skip 1)) {
        $p = $l.Trim() -split '\s+', 4
        if ($p.Count -eq 4) { $items += [pscustomobject]@{ kind = $p[0]; size = [int64]$p[1]; sha = $p[2]; path = $p[3] } }
    }
    return $items
}

function Find-Item($Items, [string]$Path) { return $Items | Where-Object { $_.path -eq $Path } | Select-Object -First 1 }
function Get-Sha([string]$Path) { return (Get-FileHash $Path -Algorithm SHA256).Hash.ToLower() }

function Write-Random([string]$Path, [int64]$Bytes) {
    New-Item -ItemType Directory -Path (Split-Path -Parent $Path) -Force | Out-Null
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    $buf = New-Object byte[] (4 * $MB)
    $fs = [IO.File]::Create($Path)
    try {
        $left = $Bytes
        while ($left -gt 0) {
            $rng.GetBytes($buf)
            $n = [int][math]::Min($buf.Length, $left)
            $fs.Write($buf, 0, $n)
            $left -= $n
        }
    } finally { $fs.Dispose(); $rng.Dispose() }
}

function Save-Result([string]$Name, $Checks) {
    $file = Join-Path $OutDir "b2lauf-$Name-$Stamp.json"
    $report = [ordered]@{ phase = $Name; computer = $env:COMPUTERNAME; finished = (Get-Date).ToString('s'); all_ok = -not @($Checks.Values | Where-Object { -not $_.ok }); checks = $Checks }
    $report | ConvertTo-Json -Depth 8 | Set-Content $file -Encoding UTF8
    $p = Join-Path $Data 'log\server.log'
    if (Test-Path $p) { Copy-Item $p (Join-Path $OutDir "b2lauf-$Name-$Stamp-server.log") }
    foreach ($l in 'agent.log', 'backup.log') {
        $p = Join-Path $Store "log\$l"
        if (Test-Path $p) { Copy-Item $p (Join-Path $OutDir "b2lauf-$Name-$Stamp-$l") }
    }
    foreach ($k in $Checks.Keys) {
        $mark = if ($Checks[$k].ok) { 'OK    ' } else { 'FEHLER' }
        Write-Host "$mark $k"
    }
    Write-Host "Ergebnis: $file"
}

function Get-UserSid([string]$Name) {
    try { return (New-Object Security.Principal.NTAccount($env:COMPUTERNAME, $Name)).Translate([Security.Principal.SecurityIdentifier]).Value } catch { return '' }
}

function Remove-ProbeUser([string]$Name) {
    $sid = Get-UserSid $Name
    if (-not $sid) { return }
    # [NullString]::Value: Aus $null macht PowerShell fuer einen string-Parameter einen Leerstring,
    # und DeleteProfile sucht dann ein Profil ohne Pfad. Mehrere Versuche, falls das Profil noch offen ist.
    $err = 0
    for ($i = 0; $i -lt 6; $i++) {
        if ([B2.Profile]::DeleteProfile($sid, [NullString]::Value, [NullString]::Value)) { $err = 0; break }
        $err = [Runtime.InteropServices.Marshal]::GetLastWin32Error()
        if ($err -eq 2) { break }
        Start-Sleep -Seconds 5
    }
    if ($err -ne 0) { Write-Warning "Profil von $Name nicht geloescht: Windows-Fehler $err" }
    $ErrorActionPreference = 'Continue'
    & net.exe user $Name /delete 2>&1 | Out-Null
    $ErrorActionPreference = 'Stop'
}

$UninstallRoot = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
$ProgProbe = Join-Path $env:ProgramFiles 'WinFleet-Probe'

# Eintrag unter Uninstall (64 und 32 Bit) nach dem Anzeigenamen; * ist erlaubt.
function Get-UninstallEntry([string]$Name) {
    return Get-ItemProperty "$UninstallRoot\*", 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue |
        Where-Object { $_.PSObject.Properties['DisplayName'] -and $_.DisplayName -like $Name } | Select-Object -First 1
}

# Das Programm-MSI der Probe, auch unter dem Namen der ersten Fassung.
function Remove-ProbeMsi {
    foreach ($n in 'WF-Probe MSI', 'WinFleet-Probe MSI') {
        $e = Get-UninstallEntry $n
        if ($e) { Start-Process msiexec.exe -ArgumentList @('/x', $e.PSChildName, '/qn') -Wait }
    }
}

if ($Cleanup) {
    if (Get-Service $AgentService -ErrorAction SilentlyContinue) {
        Start-Process msiexec.exe -ArgumentList @('/x', "`"$Msi`"", '/qn', '/l*v', "`"$OutDir\msi-cleanup-$Stamp.log`"") -Wait
    }
    if (Get-Service $ServerService -ErrorAction SilentlyContinue) { & $ServerExe uninstall }
    Remove-Item (Join-Path $OutDir 'web.json') -ErrorAction SilentlyContinue
    foreach ($n in 'b2anna', 'b2neu', 'b2bernd') { Remove-ProbeUser $n }
    Get-NetFirewallRule -DisplayName 'WinFleet B5-Probe' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    Remove-ProbeMsi
    Get-ChildItem $UninstallRoot | Where-Object { $_.PSChildName -like 'WFProbe*' } | Remove-Item -Recurse
    foreach ($p in $ProgProbe, $Data, $ServerExe, $Probe, (Join-Path $env:SystemDrive 'B2Daten'), (Join-Path $env:SystemDrive 'B2Opfer'), (Join-Path $env:SystemDrive 'B5Daten'), (Join-Path $env:USERPROFILE 'Documents\B5Probe'), (Split-Path -Parent $RepoPath), $StateFile) { if ($p -and (Test-Path $p)) { Remove-Item $p -Recurse -Force } }
    Write-Host 'Aufgeraeumt. Der Agent-Speicher geht mit dem MSI.'
    return
}

# --- Phasen -------------------------------------------------------------------------------------

# Fingerabdruck der CA und ein neues Token.
function New-JoinData {
    $fp = [string](@((Invoke-Server @('fingerprint')).out | ForEach-Object { $_.Trim() } | Where-Object { $_ -match '^[0-9a-f]{64}$' }) | Select-Object -Last 1)
    $token = [string](@((Invoke-Server @('token') @('-note', 'b2-probe')).out | ForEach-Object { $_.Trim() } | Where-Object { $_ -match '^[A-Z2-7]{52}$' }) | Select-Object -Last 1)
    if (-not $fp -or -not $token) { throw 'Kein Fingerabdruck oder Token' }
    return [pscustomobject]@{ fp = $fp; token = $token }
}

# Beitritt mit neuem Token ueber das MSI; liefert den Exitcode.
function Install-ProbeAgent([string]$Name) {
    $j = New-JoinData
    $msiLog = Join-Path $OutDir "msi-$Name-$Stamp.log"
    $p = Start-Process msiexec.exe -ArgumentList @('/i', "`"$Msi`"", 'SERVER=https://localhost:8443', "CAFP=$($j.fp)", "TOKEN=$($j.token)", '/qn', '/l*v', "`"$msiLog`"") -Wait -PassThru
    return $p.ExitCode
}

# $OldServer: Stand 0.10.0 statt des neuen Servers (Phase oldserver).
function Invoke-Install([switch]$OldServer) {
    $srv = if ($OldServer) { 'winfleet-server-alt.exe' } else { 'winfleet-server.exe' }
    $srvVersion = if ($OldServer) { '0.10.89' } else { '0.10.90' }
    $c = [ordered]@{}
    $left = @()
    if (Get-Service $ServerService -ErrorAction SilentlyContinue) { $left += "Dienst $ServerService" }
    if (Get-Service $AgentService -ErrorAction SilentlyContinue) { $left += "Dienst $AgentService" }
    foreach ($p in $Data, $Store, $RepoPath) { if (Test-Path $p) { $left += $p } }
    if ($left) { throw "VM nicht sauber: $($left -join ', '). Erst Snapshot zuruecksetzen oder .\Test-B2Lauf.ps1 -Cleanup." }
    $repoDrive = Split-Path -Qualifier $RepoPath
    if (-not (Test-Path "$repoDrive\")) { throw "Laufwerk $repoDrive fuer das Repository fehlt; -RepoPath angeben" }
    if ($repoDrive -eq $env:SystemDrive) { throw 'Das Repository braucht ein anderes Volume als das System (Druckblatt liegt auf dem Systemlaufwerk).' }

    New-Item -ItemType Directory -Path $ProgDir -Force | Out-Null
    Copy-Item (Join-Path $Here $srv) $ServerExe -Force
    $r = Invoke-Server @('install') @('-agent-addr', '127.0.0.1:8443', '-web-addr', '127.0.0.1:8444', '-names', 'localhost,127.0.0.1')
    $ready = Wait-Ready $srvVersion 2
    $c.server_ready = [ordered]@{ ok = ($ready -and $ready.version -eq $srvVersion); output = $r.out }

    # Repository einrichten, waehrend der Dienst steht; der Code geht ueber die Standardeingabe.
    Stop-Service $ServerService
    $sheet = Join-Path $OutDir "druckblatt-$Stamp.html"
    New-Item -ItemType Directory -Path (Split-Path -Parent $RepoPath) -Force | Out-Null
    $ErrorActionPreference = 'Continue'
    $init = @('' | & $ServerExe backup-repo init -data $Data -path $RepoPath -sheet $sheet 2>&1 | ForEach-Object { "$_" })
    $ErrorActionPreference = 'Stop'
    $code = ''
    if (($init -join "`n") -match '([0-9A-Z]{4}(-[0-9A-Z]{1,4}){7})') { $code = $Matches[1] }
    $ErrorActionPreference = 'Continue'
    $verify = @($code | & $ServerExe backup-repo verify-code -data $Data 2>&1 | ForEach-Object { "$_" })
    $verifyCode = $LASTEXITCODE
    $ErrorActionPreference = 'Stop'
    $c.repo_init = [ordered]@{ ok = ($code -ne '' -and $verifyCode -eq 0 -and (Test-Path (Join-Path $RepoPath 'winfleet-repo.json'))); verify = $verify; path = $RepoPath }
    Remove-Item (Join-Path $Upd 'ready.json') -ErrorAction SilentlyContinue
    Start-Service $ServerService
    $ready = Wait-Ready $srvVersion 2
    $c.server_restarted = [ordered]@{ ok = ($ready -and $ready.version -eq $srvVersion) }

    $own = Invoke-Server @('backup-marker', 'list') @('-json')
    $ownList = ConvertFrom-JsonList $own.text
    $c.server_own_markers = [ordered]@{ ok = ($ownList.Count -ge 2); markers = $ownList; note = 'Datenordner und Repository, bestaetigt fuer alle PCs' }

    foreach ($v in $Imports) { [void](Invoke-Server @('release', 'import') @((Join-Path $Here "releases\$v"))) }
    $rel = Invoke-Server @('releases')
    $c.releases_imported = [ordered]@{ ok = ($rel.text -match ('(?m)^' + [regex]::Escape($Imports[-1]) + '\s')); releases = $rel.out }

    $code = Install-ProbeAgent 'install'
    $c.msi_install = [ordered]@{ ok = ($code -eq 0); exit_code = $code }
    $a = Wait-AgentVersion $FirstAgent 5
    $c.agent_enrolled = [ordered]@{ ok = ($a -and $a.version -eq $FirstAgent); agent = $a }
    if ($a) { Save-State ([ordered]@{ agent = $a.id; installed = (Get-Date).ToString('o') }) }
    Save-Result 'install' $c
}

function Invoke-Off {
    $c = [ordered]@{}
    $s = Get-State
    Write-Host 'Warte 3 Minuten ohne Sicherungs-Policy ...'
    Start-Sleep -Seconds 180
    $c.no_backup_policy = [ordered]@{ ok = (-not (Test-Path (Join-Path $Store 'state\backup-policy.json'))) }
    $runs = @(Get-Runs $s.agent)
    $c.no_runs = [ordered]@{ ok = ($runs.Count -eq 0); runs = $runs.Count }
    $send = Send-BackupRun $s.agent
    $c.backup_run_refused = [ordered]@{ ok = ($send.code -ne 0 -and $send.text -match 'nicht eingeschaltet'); output = $send.out }
    $log = Read-Raw (Join-Path $Store 'log\backup.log')
    $c.no_run_in_log = [ordered]@{ ok = ($log -notmatch 'Sicherung beginnt') }
    Save-Result 'off' $c
}

# --- A1: Fortschritt der Sicherung, Zustand der Automatik von Windows ---------------------------

function Invoke-Web([string[]]$Arguments) {
    $ErrorActionPreference = 'Continue'
    $out = @(& (Join-Path $Here 'webprobe.exe') @Arguments 2>&1 | ForEach-Object { "$_" })
    return [pscustomobject]@{ code = $LASTEXITCODE; text = ($out -join "`n") }
}

# Probe-Konto anlegen und anmelden; die Sitzung steht danach in $State. Jede Phase legt ein eigenes
# Konto an, darum traegt der Name die Zeit.
function Connect-Web([string]$State) {
    $link = [string]((Invoke-Server @('invite') @('-url', 'https://localhost:8444')).out | Where-Object { $_ -match '/setup\?t=' } | Select-Object -Last 1)
    return Invoke-Web @('login', '-link', $link.Trim(), '-state', $State, '-name', ('probe' + (Get-Date -Format 'HHmmss')))
}

# Seite so lange lesen, bis sie $Pattern enthaelt.
function Wait-Web([string]$State, [string]$Path, [string]$Section, [string]$Pattern, [int]$Minutes) {
    $deadline = (Get-Date).AddMinutes($Minutes)
    do {
        $w = Invoke-Web @('get', '-state', $State, '-path', $Path, '-section', $Section)
        if ($w.code -eq 0 -and $w.text -match $Pattern) { return $w }
        Start-Sleep -Seconds 5
    } while ((Get-Date) -lt $deadline)
    return $w
}

# Prozess-Ausnahme des Agents bei Defender (E37), aus Sicht des Administrators.
function Test-DefenderExclusion {
    return @((Get-MpPreference).ExclusionProcess) -contains (Join-Path $ProgDir 'winfleet-agent.exe')
}

function Wait-DefenderExclusion([bool]$Want, [int]$Seconds) {
    $deadline = (Get-Date).AddSeconds($Seconds)
    while ((Test-DefenderExclusion) -ne $Want -and (Get-Date) -lt $deadline) { Start-Sleep -Seconds 2 }
    return ((Test-DefenderExclusion) -eq $Want)
}

# Den Vermerk loescht der Agent erst, wenn sein Skript zurueck ist, also kurz nach der Ausnahme.
function Wait-DefenderNoteGone([int]$Seconds) {
    $note = Join-Path $Store 'state\backup\defender.json'
    $deadline = (Get-Date).AddSeconds($Seconds)
    while ((Test-Path $note) -and (Get-Date) -lt $deadline) { Start-Sleep -Seconds 1 }
    return (-not (Test-Path $note))
}

# Nach einem Update der Definitionen startet Defender neu und meldet so lange "Not running".
function Wait-DefenderRealtime([int]$Seconds) {
    $deadline = (Get-Date).AddSeconds($Seconds)
    $seen = @()
    do {
        $mp = $null
        try { $mp = Get-MpComputerStatus -ErrorAction Stop } catch { $seen += "Fehler: $($_.Exception.Message)" }
        if ($mp) {
            $seen += [string]$mp.AMRunningMode
            if ($mp.RealTimeProtectionEnabled) { return [pscustomobject]@{ on = $true; modes = @($seen | Select-Object -Unique) } }
        }
        Start-Sleep -Seconds 3
    } while ((Get-Date) -lt $deadline)
    return [pscustomobject]@{ on = $false; modes = @($seen | Select-Object -Unique) }
}

# Dateien, die der laufende Lauf fertig hat: Zeilen im unfertigen Manifest, das der Agent offen haelt.
function Get-FinishedFiles {
    $p = Join-Path $Store 'state\backup\manifest\manifest.tmp'
    if (-not (Test-Path $p)) { return 0 }
    try {
        $f = New-Object IO.FileStream($p, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
        try { $text = (New-Object IO.StreamReader($f)).ReadToEnd() } finally { $f.Dispose() }
    } catch { return 0 }
    return [regex]::Matches($text, '"kind":"file"').Count
}

# Laengste Zeit ohne Bewegung in den Proben der Uebersicht: Prozent, Dateien und hochgeladene Menge
# bleiben gleich. webprobe schreibt nur Aenderungen mit, daher zaehlt auch die Zeit bis zum Ende.
function Get-LongestStall($Samples, $End) {
    $prev = ''
    $since = $null
    $longest = 0
    $where = ''
    foreach ($x in @($Samples)) {
        if ($x.text -notmatch '(\d+) % .*?(\d+) von \d+ Dateien') { continue }
        $k = "$($Matches[1]) % $($Matches[2]) Dateien"
        if ($x.text -match '([\d,]+ [KMG]?B(yte)?) hochgeladen') { $k += " $($Matches[1])" }
        if ($k -eq $prev) { continue }
        $at = ([datetime]$x.at).ToUniversalTime()
        if ($since -and ($at - $since).TotalSeconds -gt $longest) { $longest = ($at - $since).TotalSeconds; $where = $prev }
        $prev = $k
        $since = $at
    }
    if ($since -and $End) {
        $rest = (([datetime]$End).ToUniversalTime() - $since).TotalSeconds
        if ($rest -gt $longest) { $longest = $rest; $where = $prev }
    }
    return [pscustomobject]@{ measured = ($null -ne $since); seconds = [int]$longest; at = $where }
}

function Enable-ProbeBackup([string]$Id, [int]$Kbps) {
    Set-Setting 'backup_enabled' $true "pc:$Id"
    Set-Setting 'backup_bandwidth_kbps' $Kbps "pc:$Id"
    $deadline = (Get-Date).AddMinutes(4)
    while (-not (Test-Path (Join-Path $Store 'state\backup-policy.json')) -and (Get-Date) -lt $deadline) { Start-Sleep -Seconds 5 }
    return (Test-Path (Join-Path $Store 'state\backup-policy.json'))
}

function Invoke-Progress {
    $c = [ordered]@{}
    $s = Get-State
    $id = $s.agent
    if (@(Get-Runs $id | Where-Object { $_.Status -eq 'done' }).Count -gt 0) { throw 'Der PC hat schon einen Stand; progress braucht die erste Sicherung (frische VM, install)' }
    New-ProbeData
    $web = Join-Path $OutDir 'web.json'
    $l = Connect-Web $web
    $c.web_login = [ordered]@{ ok = ($l.code -eq 0); output = $l.text }
    if ($l.code -ne 0) { Save-Result 'progress' $c; return }

    # Automatik von Windows: beim Beitritt abgeschaltet, dann von Hand wieder eingeschaltet.
    $au = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'
    $w = Wait-Web $web "/pcs/$id" 'windows-update' 'Automatische Installation durch Windows: abgeschaltet' 3
    $c.auto_update_off = [ordered]@{ ok = ($w.text -match 'durch Windows: abgeschaltet' -and $w.text -notmatch 'wieder eingeschaltet' -and (Get-ItemProperty $au).AUOptions -eq 2); page = $w.text }
    Stop-Service $AgentService
    Set-ItemProperty $au -Name AUOptions -Value 4 -Type DWord
    Start-Service $AgentService
    $w = Wait-Web $web "/pcs/$id" 'windows-update' 'wieder eingeschaltet, WinFleet hat sie abgeschaltet' 3
    $c.auto_update_reset = [ordered]@{ ok = ($w.text -match 'wieder eingeschaltet, WinFleet' -and (Get-ItemProperty $au).AUOptions -eq 2); page = $w.text }

    # Gedrosselt, damit Tempo und Restzeit (erst nach 2 Minuten) sicher zu sehen sind.
    $mp = Wait-DefenderRealtime 300
    $c.defender_active = [ordered]@{ ok = ($mp.on -and -not (Test-DefenderExclusion)); modes = $mp.modes; note = 'Voraussetzung: Echtzeitschutz an, Agent nicht ausgenommen' }
    $c.policy_arrives = [ordered]@{ ok = (Enable-ProbeBackup $id 12000) }
    $seen = Join-Path $OutDir "b2lauf-progress-$Stamp-uebersicht.json"
    $err = Join-Path $OutDir "b2lauf-progress-$Stamp-webprobe.txt"
    $known = Get-RunIds $id
    $watch = Start-Process (Join-Path $Here 'webprobe.exe') -ArgumentList @('watch', '-state', "`"$web`"", '-section', 'sicherungen', '-out', "`"$seen`"", '-minutes', '45') -PassThru -WindowStyle Hidden -RedirectStandardError $err
    $null = $watch.Handle # sonst fehlt spaeter der Exitcode
    $send = Send-BackupRun $id
    # E37: Die erste Sicherung laeuft immer mit Ausnahme (Abbruch mittendrin: Phase first).
    $c.defender_excluded = [ordered]@{ ok = (Wait-DefenderExclusion $true 180); noted = (Test-Path (Join-Path $Store 'state\backup\defender.json')) }
    $run = Wait-Run $id $known { param($r) $r.Status -ne 'running' } 40
    $c.defender_restored = [ordered]@{ ok = ((Wait-DefenderExclusion $false 60) -and (Wait-DefenderNoteGone 30)) }
    $c.first_run_done = [ordered]@{ ok = ($send.code -eq 0 -and $run -and $run.Status -eq 'done'); run = $run }
    [void]$watch.WaitForExit(60000)
    if (-not $watch.HasExited) { $watch.Kill() }
    $c.box_disappears = [ordered]@{ ok = ($watch.ExitCode -eq 0); output = (Read-Raw $err); note = 'der Kasten verschwindet nach dem Lauf' }
    $samples = @()
    if (Test-Path $seen) { $samples = @(ConvertFrom-JsonList ([IO.File]::ReadAllText($seen)) | ForEach-Object { $_ }) }
    $texts = @($samples | ForEach-Object { $_.text })
    # Bis 0.10.0 stand der Lauf hier bis zu 3 Minuten, solange er C:\Windows zaehlte.
    if ($run) {
        $stall = Get-LongestStall $samples $run.EndedAt
        $c.no_stall = [ordered]@{ ok = ($stall.measured -and $stall.seconds -le 40); seconds = $stall.seconds; at = $stall.at }
    }
    $pct = @($texts | ForEach-Object { if ($_ -match '(\d+) % ') { [int]$Matches[1] } })
    $c.percent_grows = [ordered]@{ ok = ($pct.Count -ge 5 -and $pct[-1] -gt $pct[0] -and -not @(for ($i = 1; $i -lt $pct.Count; $i++) { if ($pct[$i] -lt $pct[$i - 1]) { $i } })); percent = $pct }
    $c.first_backup_named = [ordered]@{ ok = (@($texts | Where-Object { $_ -match 'erste Sicherung' }).Count -gt 0); samples = $texts.Count; last = ($texts | Select-Object -Last 1) }
    $c.files_shown = [ordered]@{ ok = (@($texts | Where-Object { $_ -match '\d+ von \d+ Dateien' }).Count -gt 0) }
    $c.no_wrong_hint = [ordered]@{ ok = ($texts.Count -gt 0 -and @($texts | Where-Object { $_ -match 'erst ab Agent' }).Count -eq 0) }
    $c.defender_shown = [ordered]@{ ok = (@($texts | Where-Object { $_ -match 'von Defender ausgenommen' }).Count -gt 0) }
    $c.speed_shown = [ordered]@{ ok = (@($texts | Where-Object { $_ -match 'liest [\d,]+ [KMG]B/s' }).Count -gt 0 -and @($texts | Where-Object { $_ -match 'dt [\d,]+ [KMG]B/s hoch' }).Count -gt 0) }
    $c.remaining_shown = [ordered]@{ ok = (@($texts | Where-Object { $_ -match 'noch etwa' }).Count -gt 0) }
    $log = Read-Raw (Join-Path $Store 'log\backup.log')
    $n = 0
    if ($log -match 'meldungen=(\d+)') { $n = [int]$Matches[1] }
    $c.agent_reported = [ordered]@{ ok = ($n -gt 5); messages = $n }
    if ($run) {
        $rep = Get-Report $run.ID
        $cb = 0
        if ($log -match 'vor dem ersten Stand gez.*? bytes=(\d+)') { $cb = [int64]$Matches[1] }
        $miss = 0
        foreach ($x in @($rep.skipped)) { if ($x -and $x.size) { $miss += $x.size } }
        $c.count_matches = [ordered]@{ ok = ($cb -gt 0 -and [math]::Abs($cb - $rep.saved.bytes) -le 0.01 * $cb + $miss); counted = $cb; saved = $rep.saved.bytes; skipped = $rep.skipped_total }
        $p = Invoke-Web @('get', '-state', $web, '-path', "/pcs/$id/sicherung/lauf/$($run.ID)", '-section', 'sicherungslauf')
        $c.defender_reported = [ordered]@{ ok = ([bool]$rep.defender_exclusion) }
        $c.windows_not_counted = [ordered]@{ ok = ($p.text -match 'C:\\Windows fest nicht gez') }
        $c.run_page = [ordered]@{ ok = ($p.code -eq 0 -and $p.text -match 'Lesen im Mittel [\d,]+ [KMG]B/s'); page = $p.text }
    }
    $o = Invoke-Web @('get', '-state', $web, '-path', '/offene-updates', '-section', 'windows')
    $c.open_updates_page = [ordered]@{ ok = ($o.code -eq 0); page = $o.text }
    Set-Setting 'backup_bandwidth_kbps' 0 "pc:$id"
    Save-Result 'progress' $c
}

# --- A2: Sicherung abbrechen, Groesse, nicht verwaltete Programme entfernen --------------------

function Send-Job([string]$AgentId, [string]$Command, $Params) {
    $rest = @()
    if ($null -ne $Params) {
        $f = Join-Path $OutDir 'params.json'
        (ConvertTo-Json -InputObject $Params -Compress) | Set-Content $f -Encoding ascii
        $rest += @('-params-file', $f)
    }
    $rest += @($AgentId, $Command)
    return ([string]((Invoke-Server @('send') $rest).out | Select-Object -Last 1)).Trim()
}

function Get-JobStatus([string]$JobId) {
    $line = [string]((Invoke-Server @('job') @($JobId)).out | Select-Object -Last 1)
    if ($line -match 'status=(\S+)') { return $Matches[1] }
    return ''
}

# Juengster Auftrag eines Befehls laut PC-Seite gibt es nicht als Befehl; das Audit-Log nennt die ID.
function Get-LastJobId([string]$AgentId, [string]$Command) {
    $line = (Invoke-Server @('audit') @('-n', '50')).out | Where-Object { $_ -match 'job\.create' -and $_ -match $AgentId -and $_ -match "\b$([regex]::Escape($Command))\b" }
    foreach ($l in $line) { if ($l -match "([0-9a-f]{32}) $([regex]::Escape($Command))") { return $Matches[1] } }
    return ''
}

function Invoke-Cancel {
    $c = [ordered]@{}
    $id = (Get-State).agent
    if (@(Get-Runs $id | Where-Object { $_.Status -eq 'done' }).Count -gt 0) { throw 'Der PC hat schon einen Stand; cancel braucht die erste Sicherung (frische VM, install)' }
    New-ProbeData
    $web = Join-Path $OutDir 'web.json'
    $l = Connect-Web $web
    $c.web_login = [ordered]@{ ok = ($l.code -eq 0); output = $l.text }
    if ($l.code -ne 0) { Save-Result 'cancel' $c; return }

    # Fenster in 3 Minuten, 60 Minuten offen; so langsam, dass der Lauf sicher nicht von selbst endet.
    $c.policy_arrives = [ordered]@{ ok = (Enable-ProbeBackup $id 4000) }
    $start = (Get-Date).AddMinutes(3)
    $win = @(@{ days = @(0, 1, 2, 3, 4, 5, 6); start = $start.ToString('HH:mm'); minutes = 60 })
    $known = Get-RunIds $id
    Set-Setting 'backup_windows' $win "pc:$id"
    $run = Wait-Run $id $known { param($r) $r.Status -ne 'running' -or $r.Uploaded -ge 5 * $MB } 15
    $c.window_run = [ordered]@{ ok = ($run -and $run.Status -eq 'running' -and $run.Trigger -eq 'schedule'); run = $run; window = $win }
    if (-not $c.window_run.ok) { Save-Result 'cancel' $c; return }

    # Daneben installiert winget etwas; der Abbruch darf darauf nicht warten und es nicht stoeren.
    $job = Send-Job $id 'winget.install' @{ id = 'Git.Git' }
    $deadline = (Get-Date).AddMinutes(2)
    while ((Get-JobStatus $job) -ne 'accepted' -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 500 }
    $link = "/pcs/$id/sicherung/lauf/$($run.ID)/abbrechen"
    $ask = Invoke-Web @('get', '-state', $web, '-path', $link)
    $c.confirm_page = [ordered]@{ ok = ($ask.text -match 'Sicherung abbrechen\?' -and $ask.text -match 'noch keinen Stand'); page = $ask.text }
    $clicked = Get-Date
    $p = Invoke-Web @('post', '-state', $web, '-path', $link)
    $c.cancel_accepted = [ordered]@{ ok = ($p.code -eq 0 -and $p.text -match 'sicherung-abbrechen'); output = $p.text }
    $ab = Wait-Run $id $known { param($r) $r.Status -ne 'running' } 4
    $during = Get-JobStatus $job
    $sec = [int]((Get-Date) - $clicked).TotalSeconds
    $c.run_aborted = [ordered]@{ ok = ($ab -and $ab.ID -eq $run.ID -and $ab.Status -eq 'aborted' -and $ab.Reason -eq 'cancelled' -and $sec -le 150); run = $ab; seconds = $sec }
    $c.beside_winget = [ordered]@{ ok = ($during -eq 'accepted'); status = $during; note = 'winget lief beim Ende der Sicherung noch; done heisst nur: war schneller, dann wiederholen' }
    $j = Wait-Job $job 20
    $c.winget_undisturbed = [ordered]@{ ok = ($j.status -eq 'done'); job = $j }
    $c.defender_restored = [ordered]@{ ok = ((Wait-DefenderExclusion $false 60) -and (Wait-DefenderNoteGone 30)) }

    Write-Host 'Warte 4 Minuten im offenen Fenster ...'
    Start-Sleep -Seconds 240
    $seen = @(Get-RunIds $id)
    Restart-Service $AgentService
    Start-Sleep -Seconds 120
    $new = @(Get-RunIds $id | Where-Object { $known -notcontains $_ -and $_ -ne $run.ID })
    $c.no_new_run_in_window = [ordered]@{ ok = ($new.Count -eq 0); runs_before_restart = $seen.Count; new = $new; note = 'auch nach Neustart des Dienstes' }

    # Jetzt sichern beginnt trotzdem, auch dieser Lauf laesst sich abbrechen.
    $known2 = Get-RunIds $id
    $send = Send-BackupRun $id
    $now = Wait-Run $id $known2 { param($r) $r.Status -ne 'running' -or $r.Uploaded -ge 1 * $MB } 6
    $c.backup_now_starts = [ordered]@{ ok = ($send.code -eq 0 -and $now -and $now.Status -eq 'running' -and $now.Trigger -eq 'now'); run = $now }
    if ($c.backup_now_starts.ok) {
        $p = Invoke-Web @('post', '-state', $web, '-path', "/pcs/$id/sicherung/lauf/$($now.ID)/abbrechen")
        $ab = Wait-Run $id $known2 { param($r) $r.Status -ne 'running' } 4
        $c.backup_now_cancelled = [ordered]@{ ok = ($p.code -eq 0 -and $ab -and $ab.Status -eq 'aborted' -and $ab.Reason -eq 'cancelled'); run = $ab }
        $page = Invoke-Web @('get', '-state', $web, '-path', "/pcs/$id/sicherung/lauf/$($now.ID)")
        $c.reason_shown = [ordered]@{ ok = ($page.text -match 'im Webinterface abgebrochen') }
    }
    $c.no_snapshot = [ordered]@{ ok = (@(Get-Runs $id | Where-Object { $_.Status -eq 'done' }).Count -eq 0) }
    [void](Invoke-Server @('setting') @('-key', 'backup_windows', '-clear', '-scope', "pc:$id"))
    Set-Setting 'backup_bandwidth_kbps' 0 "pc:$id"
    Save-Result 'cancel' $c
}

# Ein Programm der Probe: Ordner mit deinstaller.exe und 20 MB Inhalt, dazu der Eintrag in HKLM.
# Der Name darf nicht mit WinFleet beginnen: Der Agent haelt das Programm sonst fuer sich selbst.
function New-ProbeProgram([string]$Name, $Values, [string]$Folder = '') {
    if (-not $Folder) { $Folder = Join-Path $ProgProbe $Name }
    New-Item -ItemType Directory -Path $Folder -Force | Out-Null
    Copy-Item (Join-Path $Here 'deinstaller.exe') $Folder -Force
    if (-not (Test-Path (Join-Path $Folder 'inhalt.bin'))) { Write-Random (Join-Path $Folder 'inhalt.bin') (20 * $MB) }
    $key = Join-Path $UninstallRoot "WFProbe$Name"
    New-Item $key -Force | Out-Null
    $exe = Join-Path $Folder 'deinstaller.exe'
    $all = @{ DisplayName = "WF-Probe $Name"; DisplayVersion = '1.0'; Publisher = 'WF-Probe'; UninstallString = "`"$exe`""; InstallLocation = $Folder }
    foreach ($k in $Values.Keys) { $all[$k] = $Values[$k] }
    foreach ($k in $all.Keys) {
        $type = if ($all[$k] -is [int]) { 'DWord' } else { 'String' }
        New-ItemProperty $key -Name $k -Value $all[$k] -PropertyType $type -Force | Out-Null
    }
    return $Folder
}

function Get-ProbeQuiet([string]$Name, [string]$Mode) { return "`"$(Join-Path $ProgProbe "$Name\deinstaller.exe")`" -mode $Mode -key WFProbe$Name" }

# Das Inventar, wie der Agent es zuletzt erhoben hat.
function Get-LocalInventory {
    $j = [IO.File]::ReadAllText((Join-Path $Store 'state\inventory.json')) | ConvertFrom-Json
    return $j.inventory.packages
}
function Find-Package($Inv, [string]$PackageId) { return $Inv | Where-Object { $_.id -eq $PackageId } | Select-Object -First 1 }

function Invoke-Software {
    $c = [ordered]@{}
    $id = (Get-State).agent
    $web = Join-Path $OutDir 'web.json'
    $l = Connect-Web $web
    $c.web_login = [ordered]@{ ok = ($l.code -eq 0); output = $l.text }
    if ($l.code -ne 0) { Save-Result 'software' $c; return }

    $quiet = 'QuietUninstallString'
    $still = New-ProbeProgram 'Still' @{ $quiet = (Get-ProbeQuiet 'Still' 'still') }
    [void](New-ProbeProgram 'Haengt' @{ $quiet = (Get-ProbeQuiet 'Haengt' 'haengt'); EstimatedSize = 20480 })
    [void](New-ProbeProgram 'NoRemove' @{ $quiet = (Get-ProbeQuiet 'NoRemove' 'still'); NoRemove = 1 })
    [void](New-ProbeProgram 'System' @{ $quiet = (Get-ProbeQuiet 'System' 'still'); SystemComponent = 1 })
    [void](New-ProbeProgram 'Ohne' @{})
    $open = New-ProbeProgram 'Offen' @{ $quiet = (Get-ProbeQuiet 'Offen' 'still') }
    & icacls.exe $open /grant '*S-1-5-32-545:(OI)(CI)M' | Out-Null
    # Zwei Programme im selben Ordner: keine Groesse.
    [void](New-ProbeProgram 'Paar1' @{} (Join-Path $ProgProbe 'Paar'))
    [void](New-ProbeProgram 'Paar2' @{} (Join-Path $ProgProbe 'Paar'))
    Remove-ProbeMsi
    $p = Start-Process msiexec.exe -ArgumentList @('/i', "`"$(Join-Path $Here 'probe.msi')`"", '/qn') -Wait -PassThru
    $msiEntry = Get-UninstallEntry 'WF-Probe MSI'
    $c.probe_programs = [ordered]@{ ok = ($p.ExitCode -eq 0 -and $msiEntry); msi_exit = $p.ExitCode }
    $agentEntry = Get-UninstallEntry 'WinFleet Agent'
    $j = Wait-Job (Send-Job $id 'winget.install' @{ id = '7zip.7zip' }) 15
    $c.winget_program = [ordered]@{ ok = ($j.status -eq 'done'); job = $j }
    $j = Wait-Job (Send-Job $id 'inventory.scan') 5
    $c.inventory = [ordered]@{ ok = ($j.status -eq 'done'); job = $j }
    $inv = @(Get-LocalInventory)

    # Groesse und Entfernbarkeit im Inventar, erhoben als SYSTEM.
    $arp = 'ARP\Machine\X64\'
    $zip = Find-Package $inv '7zip.7zip'
    $zipReg = Get-UninstallEntry '7-Zip*'
    $want = 0
    if ($zipReg -and $zipReg.PSObject.Properties['EstimatedSize']) { $want = [int64]$zipReg.EstimatedSize * 1024 }
    $c.winget_size = [ordered]@{ ok = ($zip -and $want -gt 0 -and $zip.size -eq $want -and $zip.size_from -eq 'installer'); package = $zip; registry = $want }
    $managed = @($inv | Where-Object { $_.source -eq 'winget' })
    $c.winget_sizes_all = [ordered]@{ ok = $true; count = $managed.Count; with_size = @($managed | Where-Object { $_.size }).Count
        list = @($managed | ForEach-Object { "$($_.id) | $($_.name) | $([math]::Round($_.size / 1MB)) MB" }); note = 'zum Ansehen: Groesse beim richtigen Programm?' }
    $got = [ordered]@{}
    $bad = @()
    $expect = [ordered]@{ "$($arp)WFProbeStill" = 'ok'; "$($arp)WFProbeHaengt" = 'ok'; "$($arp)WFProbeNoRemove" = 'no_remove'; "$($arp)WFProbeOhne" = 'no_quiet'; "$($arp)WFProbeOffen" = 'unsafe' }
    if ($msiEntry) { $expect["$arp$($msiEntry.PSChildName)"] = 'ok' }
    if ($agentEntry) { $expect["$arp$($agentEntry.PSChildName)"] = 'agent' }
    foreach ($k in $expect.Keys) {
        $x = Find-Package $inv $k
        $got[$k] = if ($x) { [string]$x.removal } else { 'fehlt' }
        if ($got[$k] -ne $expect[$k]) { $bad += $k }
    }
    $c.removal_states = [ordered]@{ ok = ($bad.Count -eq 0 -and $agentEntry -and $msiEntry); states = $got; wrong = $bad }
    $page = Wait-Web $web "/pcs/$id" 'pc-inventar' 'WF-Probe Still' 2
    $c.page = [ordered]@{ ok = ($page.text -match 'laut Installer' -and $page.text -match 'en messen' -and $page.text -match 'Entfernen' -and $page.text -match 'WinFleet selbst') }

    # Messen.
    $p = Invoke-Web @('post', '-state', $web, '-from', "/pcs/$id", '-path', "/pcs/$id/messen")
    $job = Get-LastJobId $id 'inventory.measure'
    $j = if ($job) { Wait-Job $job 16 } else { [ordered]@{ status = 'kein Auftrag'; line = '' } }
    $inv = @(Get-LocalInventory)
    $sum = [int64](Get-ChildItem $still -Recurse -File | Measure-Object Length -Sum).Sum
    $m = Find-Package $inv "$($arp)WFProbeStill"
    $c.measured = [ordered]@{ ok = ($p.code -eq 0 -and $j.status -eq 'done' -and $m.size -eq $sum -and $m.size_from -eq 'measured' -and $m.measured_at); package = $m; folder = $sum; job = $j }
    $pair = @('Paar1', 'Paar2' | ForEach-Object { Find-Package $inv "$($arp)WFProbe$_" })
    $c.shared_folder_skipped = [ordered]@{ ok = ($pair.Count -eq 2 -and -not @($pair | Where-Object { $_.size })); packages = $pair }
    $page = Wait-Web $web "/pcs/$id" 'pc-inventar' 'gemessen \d' 2
    $c.measured_shown = [ordered]@{ ok = ($page.text -match 'gemessen \d') }

    # Entfernen aus dem Browser: falscher Name, dann anderes Programm und MSI.
    $url = { param($entry) "/pcs/$id/entfernen?eintrag=" + [uri]::EscapeDataString($entry) }
    $p = Invoke-Web @('post', '-state', $web, '-path', (& $url "$($arp)WFProbeStill"), '-field', 'bestaetigung=Falsch')
    $c.wrong_name = [ordered]@{ ok = ($p.code -ne 0 -and $p.text -match ' 400 ' -and (Test-Path $still)); output = $p.text }
    $targets = @(@{ name = 'remove_other'; entry = "$($arp)WFProbeStill"; title = 'WF-Probe Still'; dir = $still })
    if ($msiEntry) { $targets += @{ name = 'remove_msi'; entry = "$arp$($msiEntry.PSChildName)"; title = 'WF-Probe MSI'; dir = (Join-Path $ProgProbe 'Msi') } }
    foreach ($t in $targets) {
        $before = Test-Path $t.dir
        $p = Invoke-Web @('post', '-state', $web, '-path', (& $url $t.entry), '-field', "bestaetigung=$($t.title)")
        $job = Get-LastJobId $id 'software.remove'
        $j = if ($p.code -eq 0 -and $job) { Wait-Job $job 6 } else { [ordered]@{ status = 'kein Auftrag'; line = $p.text } }
        $c[$t.name] = [ordered]@{ ok = ($before -and $j.status -eq 'done' -and -not (Get-UninstallEntry $t.title) -and -not (Test-Path $t.dir) -and -not (Find-Package @(Get-LocalInventory) $t.entry)); job = $j }
    }
    $audit = @((Invoke-Server @('audit') @('-n', '100')).out | Where-Object { $_ -match 'software\.remove' -and $_ -match 'WF-Probe' -and $_ -notmatch 'job\.create' })
    $c.audit = [ordered]@{ ok = ($audit.Count -ge 2); lines = $audit }

    # Feste Sperren im Agent: Befehle am Webinterface vorbei, wie von einem uebernommenen Server.
    $refused = [ordered]@{}
    $ok = $true
    # Jede Ablehnung muss den richtigen Grund nennen (Texte aus internal/agent/arp/remove.go).
    $list = [ordered]@{ WFProbeNoRemove = 'Hersteller hat das Entfernen gesperrt'; WFProbeSystem = 'Teil des Systems'; WFProbeOhne = 'keinen stillen Deinstaller'; WFProbeOffen = 'Normale Nutzer' }
    if ($agentEntry) { $list[$agentEntry.PSChildName] = 'entfernt sich nicht selbst' }
    foreach ($k in $list.Keys) {
        $j = Wait-Job (Send-Job $id 'software.remove' @{ entry = "$arp$k" }) 3
        $refused[$k] = $j.line
        if ($j.status -ne 'failed' -or $j.error -ne 'not_removable' -or $j.line -notmatch $list[$k] -or -not (Test-Path (Join-Path $UninstallRoot $k))) { $ok = $false }
    }
    $svc = Get-Service $AgentService -ErrorAction SilentlyContinue
    $c.locked_entries_refused = [ordered]@{ ok = ($ok -and $agentEntry -and $svc -and $svc.Status -eq 'Running'); jobs = $refused }

    # Haengender Deinstaller: im Test-Build nach 2 Minuten beendet, samt Kindprozess.
    $start = Get-Date
    $job = Send-Job $id 'software.remove' @{ entry = "$($arp)WFProbeHaengt" }
    Start-Sleep -Seconds 30
    $running = @(Get-Process -Name deinstaller -ErrorAction SilentlyContinue).Count
    $j = Wait-Job $job 6
    Start-Sleep -Seconds 3
    $left = @(Get-Process -Name deinstaller -ErrorAction SilentlyContinue).Count
    $c.hanging = [ordered]@{ ok = ($running -eq 2 -and $j.status -eq 'failed' -and $j.error -eq 'timeout' -and $left -eq 0 -and (Test-Path (Join-Path $UninstallRoot 'WFProbeHaengt')))
        running = $running; left = $left; seconds = [int]((Get-Date) - $start).TotalSeconds; job = $j }
    $j = Wait-Job (Send-Job $id 'inventory.scan') 5
    $c.agent_free_again = [ordered]@{ ok = ($j.status -eq 'done'); job = $j }
    Save-Result 'software' $c
}

function Invoke-OldServer {
    Invoke-Install -OldServer
    $c = [ordered]@{}
    $id = (Get-State).agent
    New-ProbeData
    # Langsam genug, dass mindestens eine Meldung faellig wird (alle 10 Sekunden).
    $c.policy_arrives = [ordered]@{ ok = (Enable-ProbeBackup $id 20000) }
    $r = Invoke-OneRun $id 40
    $c.run_done = [ordered]@{ ok = ($r.run -and $r.run.Status -eq 'done'); run = $r.run }
    $log = Read-Raw (Join-Path $Store 'log\backup.log')
    $c.no_exclusion = [ordered]@{ ok = ($log -notmatch 'Defender-Ausnahme' -and -not (Test-DefenderExclusion)); note = 'der alte Server kennt die Einstellung nicht' }
    $c.asked_once = [ordered]@{ ok = ([regex]::Matches($log, 'nimmt keinen Fortschritt an').Count -eq 1) }
    # A2: Der alte Server kennt Groesse und Entfernbarkeit nicht; das Inventar kommt trotzdem an.
    $job = Invoke-ScriptJob $id
    Start-Sleep -Seconds 10
    $al = Read-Raw (Join-Path $Store 'log\agent.log')
    $list = Invoke-Server @('inventory') @($id) -AllowFail
    $c.inventory_without_sizes = [ordered]@{ ok = ($job.status -eq 'done' -and $al -match 'neuer Versuch ohne' -and $al -match 'Inventar geliefert' -and $list.text -match 'Stand \d'); job = $job; first_line = ($list.out | Select-Object -First 1) }
    $a = Get-AgentRow
    $c.agent_still_connected = [ordered]@{ ok = ($a -and $a.id -eq $id); agent = $a }
    $bad = @((Read-Raw (Join-Path $Store 'log\agent.log')) -split "`n" | Where-Object { $_ -match 'level=(WARN|ERROR)' -and $_ -notmatch 'TEST-BUILD' })
    $c.agent_log = [ordered]@{ ok = $true; warnings = $bad; note = 'zum Ansehen' }
    Set-Setting 'backup_bandwidth_kbps' 0 "pc:$id"
    Save-Result 'oldserver' $c
}

function New-ProbeData {
    if (Test-Path $Probe) { Remove-Item $Probe -Recurse -Force }
    Write-Host "Testdaten unter $Probe ..."
    for ($i = 1; $i -le 4; $i++) { Write-Random (Join-Path $Probe "gross\teil$i.bin") (200 * $MB) }
    $wof = Join-Path $Probe 'wof\buch.txt'
    New-Item -ItemType Directory -Path (Split-Path -Parent $wof) -Force | Out-Null
    $w = New-Object IO.StreamWriter($wof, $false, [Text.Encoding]::ASCII)
    try { for ($i = 0; $i -lt 1000000; $i++) { $w.WriteLine("Zeile $i der VM-Probe B2, gut komprimierbar") } } finally { $w.Dispose() }
    & compact.exe /c /exe:lzx $wof | Out-Null
    New-Item -ItemType Directory -Path (Join-Path $Probe 'markiert') -Force | Out-Null
    [IO.File]::WriteAllText((Join-Path $Probe 'markiert\.winfleet-nobackup'), "VM-Probe B2: nicht sichern`r`n")
    Write-Random (Join-Path $Probe 'markiert\inhalt.bin') (10 * $MB)
    Write-Random (Join-Path $Probe 'gesperrt\offen.bin') (5 * $MB)
    New-Item -ItemType Directory -Path (Join-Path $Probe 'geaendert') -Force | Out-Null
    [IO.File]::WriteAllText((Join-Path $Probe 'geaendert\notiz.txt'), 'erste Fassung')
}

function Get-CloudState([string]$Dir) {
    $out = @()
    foreach ($f in Get-ChildItem $Dir -Recurse -File -Force -ErrorAction SilentlyContinue) {
        $a = [int64]$f.Attributes
        $out += [pscustomobject]@{ path = $f.FullName; cloud = (($a -band 0x400000) -ne 0 -or ($a -band 0x1000) -ne 0); attr = $a }
    }
    return $out
}

function Invoke-First {
    $c = [ordered]@{}
    $s = Get-State
    $id = $s.agent
    New-ProbeData
    $wof = Join-Path $Probe 'wof\buch.txt'
    $high = [uint32]0
    $low = [B2.Native]::GetCompressedFileSizeW($wof, [ref]$high)
    $onDisk = [int64]$high * 4294967296 + $low
    $c.wof_compressed = [ordered]@{ ok = ($onDisk -lt (Get-Item $wof).Length / 2); length = (Get-Item $wof).Length; on_disk = $onDisk }
    $sums = @{}
    foreach ($rel in 'wof\buch.txt', 'gesperrt\offen.bin', 'markiert\inhalt.bin', 'gross\teil1.bin', 'geaendert\notiz.txt') { $sums[$rel] = Get-Sha (Join-Path $Probe $rel) }
    $cloudBefore = @()
    if ($OneDrive) { $cloudBefore = @(Get-CloudState $OneDrive) }

    # Die Datei bleibt waehrend der Laeufe exklusiv geoeffnet; lesbar nur aus dem Snapshot.
    $lock = [IO.File]::Open((Join-Path $Probe 'gesperrt\offen.bin'), 'Open', 'ReadWrite', 'None')
    try {
        Set-Setting 'backup_enabled' $true "pc:$id"
        Set-Setting 'backup_bandwidth_kbps' 20000 "pc:$id"
        $deadline = (Get-Date).AddMinutes(4)
        while (-not (Test-Path (Join-Path $Store 'state\backup-policy.json')) -and (Get-Date) -lt $deadline) { Start-Sleep -Seconds 5 }
        $c.policy_arrives = [ordered]@{ ok = (Test-Path (Join-Path $Store 'state\backup-policy.json')) }

        $known = Get-RunIds $id
        $send = Send-BackupRun $id
        $cmd = ([string]($send.out | Select-Object -Last 1)).Trim()
        $job = Wait-Job $cmd 3
        $c.backup_run_accepted = [ordered]@{ ok = ($send.code -eq 0 -and $job.status -eq 'done'); job = $job }

        # Erst abbrechen, wenn viele Dateien fertig sind: Vorn liegen grosse (Winre.wim, Testdaten), und
        # nach 300 MB waren es am 25.12.2026 erst 2 Dateien.
        $first = Wait-Run $id $known { param($r) $r.Status -ne 'running' -or ($r.Uploaded -ge 300 * $MB -and (Get-FinishedFiles) -ge 500) } 20
        $awake = ((& powercfg.exe /requests) -join "`n") -match 'winfleet-agent'
        $c.keeps_awake = [ordered]@{ ok = $awake; note = 'powercfg /requests nennt den Agent waehrend des Laufs' }
        $c.first_run_uploading = [ordered]@{ ok = ($first -and $first.Status -eq 'running' -and $first.CommandID -eq $cmd); finished_files = (Get-FinishedFiles); run = $first }
        if (-not $first -or $first.Status -ne 'running') { Save-Result 'first' $c; return }

        # Abbruch mitten im Upload: Dienst beenden (S9), danach ohne Bandbreitengrenze weiter.
        $c.defender_excluded = [ordered]@{ ok = (Wait-DefenderExclusion $true 60) }
        Stop-Service $AgentService
        $c.defender_restored_on_stop = [ordered]@{ ok = (-not (Test-DefenderExclusion)) }
        Set-Setting 'backup_bandwidth_kbps' 0 "pc:$id"
        $runs = @(Get-Runs $id)
        $ab = $runs | Where-Object { $_.ID -eq $first.ID }
        $abRep = Get-Report $first.ID
        $c.aborted_on_shutdown = [ordered]@{ ok = ($ab.Status -eq 'aborted' -and $ab.Reason -eq 'shutdown' -and $null -ne $abRep); run = $ab }
        Start-Service $AgentService

        $second = Wait-Run $id (@($known) + $first.ID) { param($r) $r.Status -ne 'running' } 30
        $rep = $null
        if ($second) { $rep = Get-Report $second.ID }
        $c.second_run_done = [ordered]@{ ok = ($second -and $second.Status -eq 'done' -and $second.CommandID -eq $cmd); run = $second; note = 'setzt den angeforderten Lauf nach dem Neustart selbst fort' }
        if (-not $second -or $second.Status -ne 'done') { Save-Result 'first' $c; return }
        $c.defender_restored = [ordered]@{ ok = ([bool]$rep.defender_exclusion -and (Wait-DefenderExclusion $false 60)); note = 'auch der fortgesetzte Lauf war ausgenommen, danach nicht mehr' }
        # Was der abgebrochene Lauf schon erledigt hat, liest der zweite nicht
        # noch einmal (I22); dauerhaft offene Dateien wie VHDX schon.
        $c.resumed_without_reread = [ordered]@{ ok = ($abRep.saved.files -ge 500 -and $rep.reused.files -ge 0.8 * $abRep.saved.files); first_saved = $abRep.saved; second_reused = $rep.reused; second_read = $rep.read }
        $rest = $rep.saved.bytes - 0.8 * $ab.Stored
        $c.only_rest_uploaded = [ordered]@{ ok = ($ab.Stored -gt 200 * $MB -and $second.Uploaded -lt $rest); first_stored = $ab.Stored; second_uploaded = $second.Uploaded; read = $rep.read.bytes }
        $bad = @($rep.writers | Where-Object { Get-Field $_ 'failure' })
        $c.writers_clean = [ordered]@{ ok = ($bad.Count -eq 0 -and @($rep.writers).Count -gt 0); writers = $rep.writers }

        $items = @(Get-Listing $second.Snapshot "$env:SystemDrive\B2Probe" -Sum)
        $p = "$env:SystemDrive\B2Probe"
        $wi = Find-Item $items "$p\wof\buch.txt"
        $c.wof_readable = [ordered]@{ ok = ($wi -and $wi.sha -eq $sums['wof\buch.txt']); item = $wi }
        $li = Find-Item $items "$p\gesperrt\offen.bin"
        $c.locked_file_from_snapshot = [ordered]@{ ok = ($li -and $li.sha -eq $sums['gesperrt\offen.bin']); item = $li }
        $mi = Find-Item $items "$p\markiert\inhalt.bin"
        $c.pending_marker_folder_saved = [ordered]@{ ok = ($null -ne $mi -and $mi.sha -eq $sums['markiert\inhalt.bin']); item = $mi }
        $gi = Find-Item $items "$p\gross\teil1.bin"
        $c.big_file_complete = [ordered]@{ ok = ($gi -and $gi.sha -eq $sums['gross\teil1.bin']) }
        $pm = @($rep.markers | Where-Object { $_.path -eq '\B2Probe\markiert' })
        $c.marker_reported_pending = [ordered]@{ ok = ($pm.Count -eq 1 -and $pm[0].state -eq 'pending'); markers = $rep.markers }
        $ml = ConvertFrom-JsonList (Invoke-Server @('backup-marker', 'list') @('-agent', $id, '-json')).text
        $c.marker_waits_at_server = [ordered]@{ ok = (@($ml | Where-Object { $_.Marker.path -eq '\B2Probe\markiert' -and $_.State -eq 'pending' }).Count -eq 1); list = $ml }

        $excluded = [ordered]@{}
        foreach ($dir in $Data, $Store, $RepoPath) {
            $files = @(Get-Listing $second.Snapshot $dir | Where-Object { $_.kind -eq 'file' })
            $excluded[$dir] = $files.Count
        }
        $c.server_and_agent_dirs_excluded = [ordered]@{ ok = (@($excluded.Values | Where-Object { $_ -ne 0 }).Count -eq 0); files = $excluded }

        if ($OneDrive) {
            $after = @(Get-CloudState $OneDrive)
            $stillCloud = @($cloudBefore | Where-Object { $_.cloud } | Where-Object { $b = $_; @($after | Where-Object { $_.path -eq $b.path -and $_.cloud }).Count -eq 1 })
            $cloudCount = @($cloudBefore | Where-Object { $_.cloud }).Count
            $odItems = @(Get-Listing $second.Snapshot $OneDrive | Where-Object { $_.kind -eq 'file' })
            $localCount = @($cloudBefore | Where-Object { -not $_.cloud }).Count
            $c.onedrive_placeholders_stay = [ordered]@{ ok = ($cloudCount -gt 0 -and $stillCloud.Count -eq $cloudCount); placeholders = $cloudCount; still_cloud = $stillCloud.Count; note = 'kein Download durch die Sicherung' }
            $odSkipped = @($rep.skipped | Where-Object { $_.path -like "$OneDrive\*" })
            $c.onedrive_reported_cloud = [ordered]@{ ok = ($rep.cloud.files -ge $cloudCount -and $odSkipped.Count -eq 0); report_cloud = $rep.cloud; skipped = $odSkipped.Count }
            $c.onedrive_local_saved = [ordered]@{ ok = ($odItems.Count -ge $localCount); local = $localCount; saved = $odItems.Count }
        } else {
            $c.onedrive_not_checked = [ordered]@{ ok = $true; note = 'ohne -OneDrive nicht geprueft' }
        }
        $s | Add-Member -NotePropertyName snapshot -NotePropertyValue $second.Snapshot -Force
        Save-State $s
    } finally { $lock.Dispose() }
    Save-Result 'first' $c
}

function Invoke-OneRun([string]$Id, [int]$Minutes = 15) {
    $known = Get-RunIds $Id
    $send = Send-BackupRun $Id
    if ($send.code -ne 0) { throw "backup.run abgelehnt: $($send.text)" }
    $run = Wait-Run $Id $known { param($r) $r.Status -ne 'running' } $Minutes
    $rep = $null
    if ($run) { $rep = Get-Report $run.ID }
    return [pscustomobject]@{ run = $run; report = $rep }
}

function Invoke-Second {
    $c = [ordered]@{}
    $s = Get-State
    $id = $s.agent
    $p = "$env:SystemDrive\B2Probe"
    $ml = ConvertFrom-JsonList (Invoke-Server @('backup-marker', 'list') @('-agent', $id, '-json')).text
    $m = $ml | Where-Object { $_.Marker.path -eq '\B2Probe\markiert' -and $_.State -eq 'pending' } | Select-Object -First 1
    if (-not $m) { throw 'Keine wartende Markierung; erst -Phase first' }
    $conf = Invoke-Server @('backup-marker', 'confirm') @('-agent', $id, '-volume', $m.Marker.volume, '-path', $m.Marker.path, '-sha256', $m.Marker.sha256) -AllowFail
    $c.marker_confirmed = [ordered]@{ ok = ($conf.code -eq 0); output = $conf.out }
    [IO.File]::WriteAllText((Join-Path $Probe 'geaendert\notiz.txt'), 'zweite Fassung, laenger als die erste')
    Write-Random (Join-Path $Probe 'neu\neu.bin') (20 * $MB)
    $sumNote = Get-Sha (Join-Path $Probe 'geaendert\notiz.txt')
    $sumNew = Get-Sha (Join-Path $Probe 'neu\neu.bin')
    # Der Agent holt die neue Sicherungs-Policy mit dem naechsten Kontakt; ein Lauf mit der
    # alten lehnt der Server ab (policy_changed), der Agent versucht es nach 1 Minute erneut.
    $r = Invoke-OneRun $id
    $c.run_done = [ordered]@{ ok = ($r.run -and $r.run.Status -eq 'done'); run = $r.run }
    if (-not $r.run -or $r.run.Status -ne 'done') { Save-Result 'second' $c; return }
    $c.defender_off_by_default = [ordered]@{ ok = (-not $r.report.defender_exclusion); note = 'nach der ersten Sicherung ohne Ausnahme, solange die Einstellung aus ist' }
    $pm = @($r.report.markers | Where-Object { $_.path -eq '\B2Probe\markiert' })
    $c.marker_reported_confirmed = [ordered]@{ ok = ($pm.Count -eq 1 -and $pm[0].state -eq 'confirmed'); markers = $r.report.markers }
    $items = @(Get-Listing $r.run.Snapshot $p -Sum)
    $c.confirmed_folder_skipped = [ordered]@{ ok = ($null -eq (Find-Item $items "$p\markiert\inhalt.bin")) }
    $ni = Find-Item $items "$p\neu\neu.bin"
    $gi = Find-Item $items "$p\geaendert\notiz.txt"
    $c.new_and_changed_saved = [ordered]@{ ok = ($ni -and $ni.sha -eq $sumNew -and $gi -and $gi.sha -eq $sumNote); new = $ni; changed = $gi }
    # Windows selbst aendert zwischen zwei Laeufen einiges (StateRepository, Protokolle, Defender), im
    # Lauf vom 23.12.2026 rund 50 MB. Zaehlen soll, dass von den Testdaten nur Neues hochgeladen wird.
    $again = @($r.report.top | Where-Object { $_.path -like "$p\*" -and $_.path -ne "$p\neu\neu.bin" -and $_.uploaded -gt $MB })
    $c.small_upload = [ordered]@{ ok = ($again.Count -eq 0 -and $r.run.Uploaded -lt 0.1 * $r.report.saved.bytes); uploaded = $r.run.Uploaded; saved = $r.report.saved.bytes; again = $again }
    $c.unchanged_reused = [ordered]@{ ok = ($r.report.reused.files -gt 0.5 * $r.report.saved.files); reused = $r.report.reused; read = $r.report.read }

    # Geaenderte Markierung: wartet wieder, der Ordner wird wieder gesichert.
    # Derselbe Lauf mit Ausnahme bei jeder Sicherung (E37).
    [IO.File]::WriteAllText((Join-Path $Probe 'markiert\.winfleet-nobackup'), "VM-Probe B2: geaendert`r`n")
    Set-Setting 'backup_defender_always' $true "pc:$id"
    $r = Invoke-OneRun $id
    $c.defender_every_run = [ordered]@{ ok = ($r.report -and [bool]$r.report.defender_exclusion -and (Wait-DefenderExclusion $false 60)) }
    $ok = $r.run -and $r.run.Status -eq 'done'
    $pm = @()
    $mi = $null
    if ($ok) {
        $pm = @($r.report.markers | Where-Object { $_.path -eq '\B2Probe\markiert' -and $_.state -ne 'missing' })
        $gone = @($r.report.markers | Where-Object { $_.path -eq '\B2Probe\markiert' -and $_.state -eq 'missing' })
        $mi = Find-Item @(Get-Listing $r.run.Snapshot "$p\markiert") "$p\markiert\inhalt.bin"
    }
    $c.changed_marker_waits = [ordered]@{ ok = ($ok -and $pm.Count -eq 1 -and $pm[0].state -eq 'pending' -and $null -ne $mi); markers = $pm; run = $r.run }
    $c.old_marker_missing = [ordered]@{ ok = ($ok -and $gone.Count -eq 1); markers = $gone; note = 'die bestaetigte alte Fassung meldet der Agent als missing' }

    # Wie nach einem Stromausfall: Ausnahme und Vermerk noch da. Der naechste Start entfernt sie.
    Set-Setting 'backup_defender_always' $false "pc:$id"
    Stop-Service $AgentService
    $exe = Join-Path $ProgDir 'winfleet-agent.exe'
    Add-MpPreference -ExclusionProcess $exe
    $left = Test-DefenderExclusion
    [IO.File]::WriteAllText((Join-Path $Store 'state\backup\defender.json'), (@{ process = $exe; since = '2026-12-25T00:00:00Z' } | ConvertTo-Json -Compress))
    Start-Service $AgentService
    $c.defender_tidied_on_start = [ordered]@{ ok = ($left -and (Wait-DefenderExclusion $false 180)) }
    # Von Hand gesetzt, ohne Vermerk: bleibt auch nach einem Lauf stehen.
    Add-MpPreference -ExclusionProcess $exe
    Set-Setting 'backup_defender_always' $true "pc:$id"
    $r = Invoke-OneRun $id
    $c.defender_foreign_stays = [ordered]@{ ok = ($r.run -and $r.run.Status -eq 'done' -and -not $r.report.defender_exclusion -and (Test-DefenderExclusion)) }
    Remove-MpPreference -ExclusionProcess $exe
    Set-Setting 'backup_defender_always' $false "pc:$id"
    Save-Result 'second' $c
}

function Invoke-Update {
    $c = [ordered]@{}
    $s = Get-State
    $id = $s.agent
    Write-Random (Join-Path $Probe 'gross2\teil.bin') (400 * $MB)
    Set-Setting 'backup_bandwidth_kbps' 2000 "pc:$id"
    Start-Sleep -Seconds 90 # neue Policy beim Agent
    $known = Get-RunIds $id
    $send = Send-BackupRun $id
    $run = Wait-Run $id $known { param($r) $r.Status -ne 'running' -or $r.Uploaded -ge 20 * $MB } 10
    $c.run_uploading = [ordered]@{ ok = ($run -and $run.Status -eq 'running'); run = $run }
    if (-not $run -or $run.Status -ne 'running') { Save-Result 'update' $c; return }
    $u = Invoke-Server @('update') @('0.10.91', $id)
    $jobId = (([string]($u.out | Select-Object -Last 1)) -split '\s+')[1]
    $start = Get-Date
    $ab = Wait-Run $id $known { param($r) $r.Status -ne 'running' } 8
    $c.aborted_for_update = [ordered]@{ ok = ($ab -and $ab.ID -eq $run.ID -and $ab.Status -eq 'aborted' -and $ab.Reason -eq 'agent_update'); run = $ab; minutes = [math]::Round(((Get-Date) - $start).TotalMinutes, 1); note = 'Test-Build wartet 1 Minute statt 30' }
    Set-Setting 'backup_bandwidth_kbps' 0 "pc:$id"
    $job = Wait-Job $jobId 15
    $a = Wait-AgentVersion '0.10.91' 5
    $c.agent_updated = [ordered]@{ ok = ($job.status -eq 'done' -and $a -and $a.version -eq '0.10.91'); job = $job; agent = $a }
    $res = Wait-Run $id (@($known) + $run.ID) { param($r) $r.Status -ne 'running' } 20
    $rep = $null
    if ($res) { $rep = Get-Report $res.ID }
    $c.resumed_after_update = [ordered]@{ ok = ($res -and $res.Status -eq 'done' -and $rep.kind -eq 'resume' -and $res.Trigger -eq 'now' -and $res.CommandID -eq $run.CommandID); run = $res; kind = $(if ($rep) { $rep.kind } else { '' }); note = 'als Jetzt sichern mit demselben Auftrag' }
    Save-Result 'update' $c
}

function Invoke-Window {
    $c = [ordered]@{}
    $s = Get-State
    $id = $s.agent
    $start = (Get-Date).AddMinutes(3)
    $start = $start.AddSeconds(-$start.Second).AddMilliseconds(-$start.Millisecond)
    $win = @(@{ days = @(0, 1, 2, 3, 4, 5, 6); start = $start.ToString('HH:mm'); minutes = 60 })
    Set-Setting 'backup_windows' $win "pc:$id"
    $known = Get-RunIds $id
    $run = Wait-Run $id $known { param($r) $r.Status -ne 'running' } 12
    $rep = $null
    if ($run) { $rep = Get-Report $run.ID }
    $c.window_run = [ordered]@{ ok = ($run -and $run.Status -eq 'done' -and $run.Trigger -eq 'schedule' -and $rep.kind -eq 'window' -and ([datetimeoffset]$run.StartedAt).UtcDateTime -ge $start.ToUniversalTime().AddSeconds(-5)); run = $run; window = $win }
    Start-Sleep -Seconds 60
    $again = @(Get-Runs $id | Where-Object { $known -notcontains $_.ID }).Count
    $c.window_only_once = [ordered]@{ ok = ($again -eq 1); runs = $again }
    [void](Invoke-Server @('setting') @('-key', 'backup_windows', '-clear', '-scope', "pc:$id"))
    Save-Result 'window' $c
}

# --- B5: restore-allow und winfleet-restore ------------------------------------------------------

# Der Code steht im Druckblatt, das install in ergebnis abgelegt hat (nur auf der Test-VM).
function Get-SheetCode {
    $sheet = Get-ChildItem $OutDir -Filter 'druckblatt-*.html' | Sort-Object LastWriteTime | Select-Object -Last 1
    if (-not $sheet) { throw 'Kein Druckblatt in ergebnis; erst -Phase install' }
    $html = [IO.File]::ReadAllText($sheet.FullName)
    if ($html -notmatch '<div class="code">(.*?)</div>') { throw 'Kein Code im Druckblatt' }
    return ($Matches[1] -replace '<[^>]+>', '')
}

function Get-AuditLines([string]$Pattern) {
    $r = Invoke-Server @('audit') @('-n', '500')
    return @($r.out | Where-Object { $_ -match 'backup\.restore-allow' -and $_ -match $Pattern })
}

# Wartet, bis eine weitere Zeile im Audit-Log passt (der Dienst meldet nach dem Heartbeat).
function Wait-Audit([string]$Pattern, [int]$Before, [int]$Minutes) {
    $deadline = (Get-Date).AddMinutes($Minutes)
    do {
        $lines = Get-AuditLines $Pattern
        if ($lines.Count -gt $Before) { return $lines }
        Start-Sleep -Seconds 5
    } while ((Get-Date) -lt $deadline)
    return $lines
}

function Invoke-AgentCli([string[]]$Arguments) {
    $exe = Join-Path $ProgDir 'winfleet-agent.exe'
    $ErrorActionPreference = 'Continue'
    $out = @(& $exe @Arguments 2>&1 | ForEach-Object { "$_" })
    $code = $LASTEXITCODE
    $ErrorActionPreference = 'Stop'
    return [pscustomobject]@{ code = $code; out = $out; text = ($out -join "`n") }
}

function Get-AllowRecord {
    $file = Join-Path $Store 'state\restore-allow.json'
    $r = [ordered]@{ exists = (Test-Path $file); owner = ''; until = ''; off = $false; reported = $false; by = '' }
    if ($r.exists) {
        $r.owner = (Get-Acl $file).GetOwner([Security.Principal.SecurityIdentifier]).Value
        $j = Read-Json $file
        $u = Get-Field $j 'until'
        $r.until = [string]$u
        # PowerShell 7 macht aus dem Datum ein DateTime, 5.1 laesst den Text.
        $r.off = (($u -is [datetime]) -and $u.Year -eq 1) -or ([string]$u -like '0001-01-01*')
        $r.reported = [bool](Get-Field $j 'reported')
        $r.by = [string](Get-Field $j 'by')
    }
    return $r
}

# Ein Skriptlauf: CheckTree prueft dabei die ganze Ablage samt restore-allow.json.
function Invoke-ScriptJob([string]$AgentId) {
    $cmd = [string]((Invoke-Server @('send') @($AgentId, 'inventory.scan')).out | Select-Object -Last 1)
    return Wait-Job $cmd.Trim() 5
}

# Eintrags-ID eines Pfads.
function Get-EntryId([string]$Snapshot, [string]$Path) {
    $r = Invoke-RepoList @('-id', '-path', $Path, $Snapshot)
    foreach ($l in ($r.out | Select-Object -Skip 1)) {
        $p = $l.Trim() -split '\s+', 5
        if ($p.Count -eq 5 -and $p[4] -eq $Path) { return [uint64]$p[0] }
    }
    throw "Kein Eintrag $Path im Stand $Snapshot"
}

# Schickt backup.restore und wartet auf das Ergebnis; refused heisst: der Server legt ihn nicht an.
function Send-Restore([string]$AgentId, [string]$Snapshot, [uint64]$Entry, [string]$Mode) {
    $f = Join-Path $OutDir 'restore-params.json'
    ([ordered]@{ snapshot = $Snapshot; entry = $Entry; mode = $Mode } | ConvertTo-Json -Compress) | Set-Content $f -Encoding ascii
    $r = Invoke-Server @('send') @('-params-file', $f, $AgentId, 'backup.restore') -AllowFail
    Remove-Item $f
    if ($r.code -ne 0) { return [ordered]@{ line = $r.text; status = 'refused'; error = '' } }
    return Wait-Job ([string]($r.out | Select-Object -Last 1)).Trim() 15
}

function Invoke-Restore {
    $c = [ordered]@{}
    $s = Get-State
    $id = $s.agent

    # Vermerk setzen: Besitzer Administratoren, sonst hielte CheckTree jeden Skriptlauf an.
    $beforeSet = (Get-AuditLines 'gesetzt von').Count
    $set = Invoke-AgentCli @('restore-allow')
    $rec = Get-AllowRecord
    $c.allow_set = [ordered]@{ ok = ($set.code -eq 0 -and $rec.exists -and -not $rec.off -and $rec.until -ne ''); output = $set.out; record = $rec }
    $c.allow_owner_admins = [ordered]@{ ok = ($rec.owner -eq 'S-1-5-32-544'); owner = $rec.owner }
    $job = Invoke-ScriptJob $id
    $c.script_runs_after_set = [ordered]@{ ok = ($job.status -eq 'done'); job = $job }
    $lines = Wait-Audit 'gesetzt von' $beforeSet 5
    $rec = Get-AllowRecord
    $c.allow_in_audit = [ordered]@{ ok = ($lines.Count -gt $beforeSet -and $rec.reported); lines = $lines; record = $rec }

    # Aufheben, ebenso mit Skriptlauf und Audit-Log.
    $beforeOff = (Get-AuditLines 'aufgehoben').Count
    $off = Invoke-AgentCli @('restore-allow', '-off')
    $rec = Get-AllowRecord
    $c.allow_off = [ordered]@{ ok = ($off.code -eq 0 -and $rec.off -and $rec.owner -eq 'S-1-5-32-544'); output = $off.out; record = $rec }
    $job = Invoke-ScriptJob $id
    $c.script_runs_after_off = [ordered]@{ ok = ($job.status -eq 'done'); job = $job }
    $lines = Wait-Audit 'aufgehoben' $beforeOff 5
    $c.off_in_audit = [ordered]@{ ok = ($lines.Count -gt $beforeOff); lines = $lines }
    $again = Invoke-AgentCli @('restore-allow', '-off')
    $c.off_without_allow = [ordered]@{ ok = ($again.code -eq 0 -and $again.text -match 'keinen'); output = $again.out }

    # backup.restore im Modus ordner: ein vorbereiteter Ordner wird abgelehnt, danach kommt der
    # Ordner als SYSTEM zurueck, geschuetzt und mit gleichen Pruefsummen.
    $snap = [string](Get-Field $s 'snapshot')
    if (-not $snap) { throw 'Kein Stand der Probe; erst -Phase first' }
    $wof = Join-Path $Probe 'wof'
    $destRoot = Join-Path $env:SystemDrive 'WinFleet-Wiederherstellung'
    if (Test-Path $destRoot) { throw "$destRoot gibt es schon; bitte ansehen und selbst entfernen" }
    $wofItems = @(Get-Listing $snap $wof -Sum | Where-Object { $_.kind -eq 'file' -and $_.path -like "$wof\*" })
    $entry = Get-EntryId $snap $wof
    New-Item -ItemType Directory -Path $destRoot | Out-Null
    $r = Send-Restore $id $snap $entry 'ordner'
    $c.job_foreign_folder = [ordered]@{ ok = ($r.status -eq 'failed' -and $r.error -eq 'integrity' -and @(Get-ChildItem $destRoot -Force).Count -eq 0); job = $r }
    Remove-Item $destRoot
    $r = Send-Restore $id $snap $entry 'ordner'
    $jobDiff = @()
    foreach ($i in $wofItems) {
        $f = Join-Path (Join-Path $destRoot $snap) ($i.path -replace '^([A-Za-z]):', '$1')
        if (-not (Test-Path -LiteralPath $f)) { $jobDiff += "fehlt: $f" } elseif ((Get-Sha $f) -ne $i.sha) { $jobDiff += "anders: $f" }
    }
    $sddl = if (Test-Path $destRoot) { (Get-Acl $destRoot).Sddl } else { '' }
    $c.job_folder = [ordered]@{ ok = ($r.status -eq 'done' -and $wofItems.Count -gt 0 -and $jobDiff.Count -eq 0); job = $r; files = $wofItems.Count; diff = $jobDiff }
    $c.job_folder_acl = [ordered]@{ ok = ($sddl -match '^O:BA' -and $sddl -match 'D:P' -and $sddl -notmatch ';;;(BU|AU|WD|IU)\)'); sddl = $sddl }
    $r = Send-Restore $id $snap $entry 'ordner'
    $c.job_again = [ordered]@{ ok = ($r.status -eq 'done' -and $r.line -match '\b0 Dateien nach'); job = $r }
    $r = Send-Restore $id $snap $entry 'original'
    $c.job_original_refused = [ordered]@{ ok = ($r.status -eq 'refused' -and $r.line -match 'restore-allow'); job = $r }

    # Mit Vermerk an den alten Ort: Eine geaenderte Datei bleibt, die gesicherte Fassung kommt
    # daneben; eine geloeschte kommt an ihren Platz zurueck.
    if (Test-Path $destRoot) { Remove-Item -LiteralPath $destRoot -Recurse -Force }
    $buch = @($wofItems | Where-Object { $_.path -like '*\buch.txt' })[0]
    $before = (Get-AuditLines 'gesetzt von').Count
    $null = Invoke-AgentCli @('restore-allow')
    $null = Wait-Audit 'gesetzt von' $before 5
    Set-Content -LiteralPath $buch.path -Value 'geaendert nach der Sicherung' -Encoding ascii
    $changed = Get-Sha $buch.path
    $r = Send-Restore $id $snap $entry 'original'
    $aside = Join-Path (Join-Path $destRoot $snap) ($buch.path -replace '^([A-Za-z]):', '$1')
    $asideSha = if (Test-Path -LiteralPath $aside) { Get-Sha $aside } else { '' }
    $c.job_original_keeps = [ordered]@{ ok = ($r.status -eq 'done' -and (Get-Sha $buch.path) -eq $changed -and $asideSha -eq $buch.sha); job = $r; aside = $aside }
    Remove-Item -LiteralPath $buch.path
    $r = Send-Restore $id $snap $entry 'original'
    $backSha = if (Test-Path -LiteralPath $buch.path) { Get-Sha $buch.path } else { '' }
    $rest = @(Get-ChildItem $wof -Force -Recurse | Where-Object { $_.Name -like '.winfleet-*' })
    $c.job_original_back = [ordered]@{ ok = ($r.status -eq 'done' -and $backSha -eq $buch.sha -and $rest.Count -eq 0); job = $r }
    $null = Invoke-AgentCli @('restore-allow', '-off')
    # Oben geprueft: Den Ordner gab es vor der Probe nicht, er enthaelt nur ihre Dateien.
    if (Test-Path $destRoot) { Remove-Item -LiteralPath $destRoot -Recurse -Force }

    # winfleet-restore.exe: Repository direkt lesen, nur mit dem Code, ohne Server.
    $exe = Join-Path $Here 'winfleet-restore.exe'
    $code = Get-SheetCode
    $ErrorActionPreference = 'Continue'
    $list = @($code | & $exe list -repo $RepoPath 2>&1 | ForEach-Object { "$_" }); $listCode = $LASTEXITCODE
    $bad = @('falsch' | & $exe list -repo $RepoPath 2>&1 | ForEach-Object { "$_" }); $badCode = $LASTEXITCODE
    $ErrorActionPreference = 'Stop'
    $c.restore_list = [ordered]@{ ok = ($listCode -eq 0 -and ($list -join "`n") -match $snap); output = $list }
    $c.restore_wrong_code = [ordered]@{ ok = ($badCode -ne 0); output = $bad }

    $src = "$Probe\wof"
    $target = Join-Path $OutDir "wiederhergestellt-$Stamp"
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $ErrorActionPreference = 'Continue'
    $out = @($code | & $exe restore -repo $RepoPath -to $target $snap $src 2>&1 | ForEach-Object { "$_" }); $outCode = $LASTEXITCODE
    $ErrorActionPreference = 'Stop'
    $sw.Stop()
    $items = @(Get-Listing $snap $src -Sum | Where-Object { $_.kind -eq 'file' })
    $diff = @()
    foreach ($it in $items) {
        $rel = $it.path.Substring($src.Length).TrimStart('\')
        $p = Join-Path $target $rel
        if (-not (Test-Path $p)) { $diff += "fehlt: $rel"; continue }
        if ((Get-Sha $p) -ne $it.sha) { $diff += "anders: $rel" }
    }
    $c.restore_folder = [ordered]@{ ok = ($outCode -eq 0 -and $items.Count -gt 0 -and $diff.Count -eq 0); output = $out; files = $items.Count; diff = $diff; seconds = [math]::Round($sw.Elapsed.TotalSeconds, 1) }
    $ErrorActionPreference = 'Continue'
    $twice = @($code | & $exe restore -repo $RepoPath -to $target $snap $src 2>&1 | ForEach-Object { "$_" }); $twiceCode = $LASTEXITCODE
    $ErrorActionPreference = 'Stop'
    $c.restore_target_not_empty = [ordered]@{ ok = ($twiceCode -ne 0); output = $twice }
    Save-Result 'restore' $c
}

# --- B5: neu aufgesetzter PC -----------------------------------------------------------------------
# Bildet das Neuaufsetzen auf einer VM nach: Agent samt Identitaet entfernen, Profile loeschen, neu
# beitreten. Der Server bleibt dabei stehen. Die Konten sind deaktiviert, ihre Profile legt
# CreateProfile an wie Windows bei der ersten Anmeldung.

$ProbeDaten = Join-Path $env:SystemDrive 'B2Daten'
$ProbeOpfer = Join-Path $env:SystemDrive 'B2Opfer'

function New-ProbeUser([string]$Name) {
    if (Get-UserSid $Name) { throw "Konto $Name gibt es schon; erst Snapshot zuruecksetzen oder -Cleanup" }
    # Hoechstens 14 Zeichen, sonst fragt net user nach.
    $pw = 'Aa1!' + [guid]::NewGuid().ToString('N').Substring(0, 10)
    $ErrorActionPreference = 'Continue'
    $out = @(& net.exe user $Name $pw /add /active:no 2>&1 | ForEach-Object { "$_" })
    $code = $LASTEXITCODE
    $ErrorActionPreference = 'Stop'
    if ($code -ne 0) { throw "net user $Name fehlgeschlagen: $($out -join ' ')" }
    $dir = New-Object Text.StringBuilder 260
    $hr = [B2.Profile]::CreateProfile((Get-UserSid $Name), $Name, $dir, 260)
    if ($hr -ne 0) { throw ('CreateProfile {0}: 0x{1:x8}' -f $Name, $hr) }
    return $dir.ToString()
}

# Dateien eines Ordners als Tabelle: relativer Pfad, SHA-256. Junctions werden nicht verfolgt.
function Get-Sums([string]$Dir) {
    $t = [ordered]@{}
    foreach ($f in Get-ChildItem -LiteralPath $Dir -Recurse -File -Force) { $t[$f.FullName.Substring($Dir.Length).TrimStart('\')] = Get-Sha $f.FullName }
    return $t
}
function Compare-Sums($Want, [string]$Dir) {
    $diff = @()
    foreach ($rel in $Want.Keys) {
        $p = Join-Path $Dir $rel
        if (-not (Test-Path -LiteralPath $p)) { $diff += "fehlt: $rel" } elseif ((Get-Sha $p) -ne $Want[$rel]) { $diff += "anders: $rel" }
    }
    return ,$diff
}

function Wait-BackupPolicy {
    $deadline = (Get-Date).AddMinutes(4)
    $f = Join-Path $Store 'state\backup-policy.json'
    while (-not (Test-Path $f) -and (Get-Date) -lt $deadline) { Start-Sleep -Seconds 5 }
    return (Test-Path $f)
}

function Invoke-NewPC {
    $c = [ordered]@{}
    $s = Get-State
    $old = $s.agent
    $destRoot = Join-Path $env:SystemDrive 'WinFleet-Wiederherstellung'
    foreach ($p in $destRoot, $ProbeDaten, $ProbeOpfer) { if (Test-Path $p) { throw "$p gibt es schon; bitte ansehen und selbst entfernen" } }

    # Der alte PC: zwei Nutzer und ein Ordner auf dem Systemlaufwerk, einmal gesichert.
    $anna = New-ProbeUser 'b2anna'
    $bernd = New-ProbeUser 'b2bernd'
    # Eigene Ordner: Documents enthaelt gesperrte Junctions, an denen Get-ChildItem 5.1 scheitert.
    $docs = Join-Path $anna 'Documents\B2'
    Write-Random (Join-Path $docs 'Projekt\daten.bin') (30 * $MB)
    [IO.File]::WriteAllText((Join-Path $docs ('Gr' + [char]0xFC + 'sse.txt')), 'Hallo')
    [IO.File]::WriteAllText((Join-Path $docs 'versteckt.txt'), 'versteckt')
    (Get-Item (Join-Path $docs 'versteckt.txt')).Attributes = 'Hidden'
    New-Item -ItemType Directory -Path (Join-Path $anna 'Falle'), (Join-Path $anna 'AppData\Roaming\B2') -Force | Out-Null
    [IO.File]::WriteAllText((Join-Path $anna 'Falle\boese.txt'), 'darf nie im fremden Ordner landen')
    [IO.File]::WriteAllText((Join-Path $anna 'AppData\Roaming\B2\einst.txt'), 'Einstellung')
    Write-Random (Join-Path $bernd 'Documents\B2\bernd.bin') (2 * $MB)
    Write-Random (Join-Path $ProbeDaten 'tief\tiefer\plan.bin') (3 * $MB)
    $wantDocs = Get-Sums $docs
    $wantBernd = Get-Sums (Join-Path $bernd 'Documents\B2')
    $wantDaten = Get-Sums $ProbeDaten
    Set-Setting 'backup_enabled' $true "pc:$old"
    Set-Setting 'backup_bandwidth_kbps' 0 "pc:$old"
    if (-not (Wait-BackupPolicy)) { throw 'Sicherungs-Policy kommt nicht an' }
    $r = Invoke-OneRun $old 30
    $c.old_pc_saved = [ordered]@{ ok = ($r.run -and $r.run.Status -eq 'done'); run = $r.run }
    if (-not $c.old_pc_saved.ok) { Save-Result 'newpc' $c; return }
    $snap = $r.run.Snapshot
    [void](Get-Listing $snap $ProbeDaten)
    $eAnna = Get-EntryId $snap $anna
    $eBernd = Get-EntryId $snap $bernd
    $eDaten = Get-EntryId $snap $ProbeDaten

    # Neu aufsetzen: Agent mit Identitaet weg, Profile und Daten weg, neuer Beitritt.
    $p = Start-Process msiexec.exe -ArgumentList @('/x', "`"$Msi`"", '/qn', '/l*v', "`"$OutDir\msi-newpc-$Stamp.log`"") -Wait -PassThru
    $c.agent_removed = [ordered]@{ ok = ($p.ExitCode -eq 0 -and -not (Test-Path (Join-Path $Store 'id'))); exit_code = $p.ExitCode }
    Remove-ProbeUser 'b2anna'
    Remove-ProbeUser 'b2bernd'
    Remove-Item -LiteralPath $ProbeDaten -Recurse -Force
    $c.old_profiles_gone = [ordered]@{ ok = (-not (Test-Path $anna) -and -not (Test-Path $bernd)) }
    # Mit einem Rest des alten Profils pruefte alles Weitere etwas anderes als einen neuen PC.
    if (-not $c.old_profiles_gone.ok) { Save-Result 'newpc' $c; return }
    $code = Install-ProbeAgent 'newpc'
    $deadline = (Get-Date).AddMinutes(5)
    do { Start-Sleep -Seconds 5; $a = Get-AgentRow $old } while (-not $a -and (Get-Date) -lt $deadline)
    $c.new_id = [ordered]@{ ok = ($code -eq 0 -and $a -and $a.id -ne $old); exit_code = $code; old = $old; agent = $a }
    if (-not $c.new_id.ok) { Save-Result 'newpc' $c; return }
    $id = $a.id
    $s | Add-Member -NotePropertyName old_agent -NotePropertyValue $old -Force
    $s.agent = $id
    Save-State $s
    Set-Setting 'backup_enabled' $true "pc:$id"
    $c.policy_new_pc = [ordered]@{ ok = (Wait-BackupPolicy) }

    # Zuordnung erst nach dem Sperren, Lesen erst mit Zuordnung und Vermerk.
    $set = Invoke-Server @('backup-source', 'set') @('-agent', $id, '-from', $old) -AllowFail
    $c.source_active_refused = [ordered]@{ ok = ($set.code -ne 0 -and $set.text -match 'gesperrt'); output = $set.out }
    [void](Invoke-Server @('revoke') @($old, 'neu aufgesetzt'))
    $r = Send-Restore $id $snap $eDaten 'ordner'
    $c.foreign_without_source = [ordered]@{ ok = ($r.status -eq 'failed' -and $r.error -eq 'snapshot_gone'); job = $r }
    $set = Invoke-Server @('backup-source', 'set') @('-agent', $id, '-from', $old) -AllowFail
    $c.source_set = [ordered]@{ ok = ($set.code -eq 0); output = $set.out }
    $r = Send-Restore $id $snap $eDaten 'ordner'
    $c.foreign_without_allow = [ordered]@{ ok = ($r.status -eq 'failed' -and $r.error -eq 'restore_not_allowed'); job = $r }

    # Anna heisst jetzt b2neu, Bernd hat sich noch nicht angemeldet.
    $neu = New-ProbeUser 'b2neu'
    $bad = Invoke-AgentCli @('restore-allow', '-user', 'b2anna=gibtesnicht')
    $c.allow_unknown_profile = [ordered]@{ ok = ($bad.code -ne 0); output = $bad.out }
    $before = (Get-AuditLines 'gesetzt von').Count
    $allow = Invoke-AgentCli @('restore-allow', '-user', 'b2anna=b2neu')
    $lines = Wait-Audit 'gesetzt von' $before 5
    $c.allow_with_user = [ordered]@{ ok = ($allow.code -eq 0 -and $lines.Count -gt $before); output = $allow.out }

    # Ein untergeschobener Verweis im neuen Profil darf SYSTEM nicht in einen fremden Ordner fuehren.
    New-Item -ItemType Directory -Path $ProbeOpfer | Out-Null
    New-Item -ItemType Junction -Path (Join-Path $neu 'Falle') -Target $ProbeOpfer | Out-Null
    $r = Send-Restore $id $snap $eAnna 'original'
    $diff = Compare-Sums $wantDocs (Join-Path $neu 'Documents\B2')
    $c.profile_back = [ordered]@{ ok = ($r.status -eq 'done' -and $wantDocs.Count -eq 3 -and $diff.Count -eq 0); job = $r; files = $wantDocs.Count; diff = $diff }
    $aside = Join-Path $destRoot "$snap\C\Users\$(Split-Path -Leaf $anna)\Falle\boese.txt"
    $c.junction_not_followed = [ordered]@{ ok = (@(Get-ChildItem $ProbeOpfer -Force).Count -eq 0 -and (Test-Path -LiteralPath $aside)); aside = $aside }
    $c.appdata_left_out = [ordered]@{ ok = (-not (Test-Path (Join-Path $neu 'AppData\Roaming\B2')) -and $r.line -match 'ausgelassen') }
    $c.old_folder_not_created = [ordered]@{ ok = (-not (Test-Path $anna)) }
    $hid = Get-Item -LiteralPath (Join-Path $neu 'Documents\B2\versteckt.txt') -Force -ErrorAction SilentlyContinue
    $c.hidden_kept = [ordered]@{ ok = ($hid -and ($hid.Attributes -band [IO.FileAttributes]::Hidden) -ne 0) }
    # Der Nutzer selbst muss an seine Dateien kommen: Rechte vom Profil geerbt.
    $acl = Get-Acl -LiteralPath (Join-Path $neu 'Documents\B2\Projekt\daten.bin')
    $sid = Get-UserSid 'b2neu'
    $rules = @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | Where-Object { $_.IdentityReference.Value -eq $sid -and $_.AccessControlType -eq 'Allow' -and ($_.FileSystemRights -band [Security.AccessControl.FileSystemRights]::Modify) -eq [Security.AccessControl.FileSystemRights]::Modify })
    $c.user_may_write = [ordered]@{ ok = ($rules.Count -gt 0); sddl = $acl.Sddl }

    # Ohne Profil nichts schreiben; nach der ersten Anmeldung holt ein neuer Auftrag alles.
    $r = Send-Restore $id $snap $eBernd 'original'
    $c.missing_profile_reported = [ordered]@{ ok = ($r.status -eq 'failed' -and $r.error -eq 'restore_incomplete' -and -not (Test-Path $bernd)); job = $r }
    $bernd2 = New-ProbeUser 'b2bernd'
    $r = Send-Restore $id $snap $eBernd 'original'
    $diff = Compare-Sums $wantBernd (Join-Path $bernd2 'Documents\B2')
    $c.profile_back_after_logon = [ordered]@{ ok = ($r.status -eq 'done' -and $wantBernd.Count -eq 1 -and $diff.Count -eq 0); job = $r; diff = $diff }
    $r = Send-Restore $id $snap $eDaten 'original'
    $diff = if (Test-Path $ProbeDaten) { Compare-Sums $wantDaten $ProbeDaten } else { @('Ordner fehlt') }
    $c.folder_back = [ordered]@{ ok = ($r.status -eq 'done' -and $wantDaten.Count -eq 1 -and @($diff).Count -eq 0); job = $r; diff = $diff }

    # Nach dem Aufheben ist der alte Stand wieder zu; er gehoert weiter dem alten PC.
    $before = (Get-AuditLines 'aufgehoben').Count
    [void](Invoke-AgentCli @('restore-allow', '-off'))
    [void](Wait-Audit 'aufgehoben' $before 5)
    $r = Send-Restore $id $snap $eDaten 'ordner'
    $c.closed_after_off = [ordered]@{ ok = ($r.status -eq 'failed' -and $r.error -eq 'restore_not_allowed'); job = $r }
    $clear = Invoke-Server @('backup-source', 'clear') @('-agent', $id) -AllowFail
    $c.source_cleared = [ordered]@{ ok = ($clear.code -eq 0); output = $clear.out }
    # Oben geprueft: Diese Ordner gab es vor der Probe nicht.
    foreach ($p in $destRoot, $ProbeOpfer) { if (Test-Path $p) { Remove-Item -LiteralPath $p -Recurse -Force } }
    Save-Result 'newpc' $c
}

# --- B5: echter Durchgang mit einer frisch installierten VM --------------------------------------
# Diese VM ist erst der alte PC und bleibt danach nur noch Server; die zweite VM ist der neue PC.

$ProbeNeu = Join-Path $env:SystemDrive 'B5Daten'
$HandDir = Join-Path $OutDir 'neuerpc'

function Get-LanAddress {
    if ($ServerAddress) { return $ServerAddress }
    $a = @(Get-NetIPConfiguration | Where-Object { $_.IPv4DefaultGateway -and $_.NetAdapter.Status -eq 'Up' } | ForEach-Object { $_.IPv4Address } | ForEach-Object { $_.IPAddress })
    if ($a.Count -ne 1) { throw "Adresse dieser VM nicht eindeutig ($($a -join ', ')); bitte -ServerAddress <IP> angeben" }
    return $a[0]
}

function Invoke-Handover {
    $c = [ordered]@{}
    $s = Get-State
    $id = $s.agent
    $addr = Get-LanAddress
    $docs = Join-Path $env:USERPROFILE 'Documents\B5Probe'
    foreach ($p in $HandDir, $ProbeNeu, $docs) { if (Test-Path $p) { throw "$p gibt es schon; bitte ansehen und selbst entfernen" } }

    # Testdaten im Profil des angemeldeten Kontos und auf C:.
    Write-Random (Join-Path $docs 'Projekt\daten.bin') (40 * $MB)
    [IO.File]::WriteAllText((Join-Path $docs ('Gr' + [char]0xFC + 'sse.txt')), 'Hallo')
    [IO.File]::WriteAllText((Join-Path $docs 'leer.txt'), '')
    [IO.File]::WriteAllText((Join-Path $docs 'versteckt.txt'), 'versteckt')
    (Get-Item (Join-Path $docs 'versteckt.txt')).Attributes = 'Hidden'
    New-Item -ItemType Directory -Path (Join-Path $docs 'viele') | Out-Null
    for ($i = 1; $i -le 300; $i++) { [IO.File]::WriteAllText((Join-Path $docs "viele\notiz-$i.txt"), "Notiz $i") }
    Write-Random (Join-Path $ProbeNeu 'tief\tiefer\plan.bin') (3 * $MB)
    $sums = [ordered]@{ profil = (Get-Sums $docs); daten = (Get-Sums $ProbeNeu) }

    Set-Setting 'backup_enabled' $true "pc:$id"
    Set-Setting 'backup_bandwidth_kbps' 0 "pc:$id"
    if (-not (Wait-BackupPolicy)) { throw 'Sicherungs-Policy kommt nicht an' }
    $r = Invoke-OneRun $id 30
    $c.old_pc_saved = [ordered]@{ ok = ($r.run -and $r.run.Status -eq 'done'); run = $r.run }
    if (-not $c.old_pc_saved.ok) { Save-Result 'handover' $c; return }

    # Der alte PC ist weg: gesperrt, Agent entfernt.
    [void](Invoke-Server @('revoke') @($id, 'neu aufgesetzt'))
    $p = Start-Process msiexec.exe -ArgumentList @('/x', "`"$Msi`"", '/qn', '/l*v', "`"$OutDir\msi-handover-$Stamp.log`"") -Wait -PassThru
    $c.old_pc_gone = [ordered]@{ ok = ($p.ExitCode -eq 0 -and -not (Test-Path (Join-Path $Store 'id'))); exit_code = $p.ExitCode }

    # Bisher nur localhost: Dienst mit der Adresse im Netz neu einrichten, Datenordner und CA bleiben.
    [void](Invoke-Server @('uninstall'))
    $deadline = (Get-Date).AddMinutes(1)
    while ((Get-Service $ServerService -ErrorAction SilentlyContinue) -and (Get-Date) -lt $deadline) { Start-Sleep -Seconds 1 }
    Remove-Item (Join-Path $Upd 'ready.json') -ErrorAction SilentlyContinue
    $r2 = Invoke-Server @('install') @('-agent-addr', ':8443', '-web-addr=', '-names', "$addr,$env:COMPUTERNAME,localhost,127.0.0.1")
    if (-not (Get-NetFirewallRule -DisplayName 'WinFleet B5-Probe' -ErrorAction SilentlyContinue)) {
        New-NetFirewallRule -DisplayName 'WinFleet B5-Probe' -Direction Inbound -Action Allow -Protocol TCP -LocalPort 8443 | Out-Null
    }
    $ready = Wait-Ready '0.10.90' 2
    $c.server_in_lan = [ordered]@{ ok = ($ready -and $ready.version -eq '0.10.90'); address = $addr; output = $r2.out }

    $j = New-JoinData
    New-Item -ItemType Directory -Path $HandDir | Out-Null
    Copy-Item $Msi, (Join-Path $Here 'Test-B5NeuerPC.ps1') $HandDir
    $hand = [ordered]@{ server = "https://${addr}:8443"; address = $addr; cafp = $j.fp; token = $j.token; old_profile = (Split-Path -Leaf $env:USERPROFILE); sums = $sums }
    # Mit BOM, sonst liest Windows PowerShell 5.1 die Umlaute falsch.
    [IO.File]::WriteAllText((Join-Path $HandDir 'uebergabe.json'), ($hand | ConvertTo-Json -Depth 5), (New-Object Text.UTF8Encoding $true))
    $s | Add-Member -NotePropertyName b5 -NotePropertyValue ([ordered]@{ old = $id; snapshot = $r.run.Snapshot; profile = $env:USERPROFILE; docs = $docs }) -Force
    Save-State $s
    $c.handed_over = [ordered]@{ ok = ($sums.profil.Count -eq 304 -and $sums.daten.Count -eq 1); files = $sums.profil.Count + $sums.daten.Count }
    Save-Result 'handover' $c
    Write-Host ''
    Write-Host '=== Jetzt die NEUE VM ===' -ForegroundColor Cyan
    Write-Host "1. Den Ordner $HandDir auf die neue VM kopieren."
    Write-Host '2. Dort in einer PowerShell als Administrator in diesem Ordner:'
    Write-Host '     powershell -ExecutionPolicy Bypass -File .\Test-B5NeuerPC.ps1'
    Write-Host 'Das Token darin gilt 24 Stunden.'
}

function Get-NewAgent([string]$Old) {
    foreach ($row in ((Invoke-Server @('agents')).out | Select-Object -Skip 1)) {
        $f = $row -split '\s+'
        if ($f.Count -ge 5 -and $f[2] -eq 'active' -and $f[0] -ne $Old) { return [ordered]@{ id = $f[0]; host = $f[1]; version = $f[4] } }
    }
    return $null
}

function Invoke-Giveback {
    $c = [ordered]@{}
    $s = Get-State
    $b = Get-Field $s 'b5'
    if (-not $b) { throw 'Keine Uebergabe; erst -Phase handover' }
    $hand = [IO.File]::ReadAllText((Join-Path $HandDir 'uebergabe.json')) | ConvertFrom-Json

    Write-Host 'Warte bis zu 2 Stunden auf die neue VM ...'
    $deadline = (Get-Date).AddHours(2)
    do { Start-Sleep -Seconds 5; $a = Get-NewAgent $b.old } while (-not $a -and (Get-Date) -lt $deadline)
    $c.new_pc_joined = [ordered]@{ ok = [bool]$a; agent = $a }
    if (-not $a) { Save-Result 'giveback' $c; return }
    $id = $a.id
    Write-Host "Neuer PC: $($a.host) $id"
    Set-Setting 'backup_enabled' $true "pc:$id"
    Set-Setting 'backup_bandwidth_kbps' 0 "pc:$id"
    $set = Invoke-Server @('backup-source', 'set') @('-agent', $id, '-from', $b.old) -AllowFail
    $c.source_set = [ordered]@{ ok = ($set.code -eq 0); output = $set.out }

    Write-Host 'Warte auf die Meldung von restore-allow (kommt mit dem naechsten Heartbeat) ...'
    $lines = Wait-Audit "agent:$id .*gesetzt von" 0 20
    $c.allow_reported = [ordered]@{ ok = ($lines.Count -gt 0); lines = $lines }
    if (-not $c.allow_reported.ok) { Save-Result 'giveback' $c; return }

    # Beide IDs vor dem ersten Restore, danach haelt der Dienst das Repository offen.
    $targets = @(
        @{ name = 'folder_back'; path = $ProbeNeu; entry = (Get-EntryId $b.snapshot $ProbeNeu) }
        @{ name = 'profile_back'; path = $b.profile; entry = (Get-EntryId $b.snapshot $b.profile) }
    )
    foreach ($t in $targets) {
        # Direkt nach dem Beitritt kann die Sicherungs-Policy noch fehlen.
        for ($i = 0; $i -lt 5; $i++) {
            $r = Send-Restore $id $b.snapshot $t.entry 'original'
            if ($r.error -ne 'backup_off') { break }
            Start-Sleep -Seconds 60
        }
        $c[$t.name] = [ordered]@{ ok = ($r.status -eq 'done'); path = $t.path; job = $r }
    }

    # Dasselbe ohne Server, nur mit dem Code vom Druckblatt.
    $code = Get-SheetCode
    $target = Join-Path $OutDir "ohne-server-$Stamp"
    $ErrorActionPreference = 'Continue'
    $out = @($code | & (Join-Path $Here 'winfleet-restore.exe') restore -repo $RepoPath -to $target $b.snapshot $b.docs 2>&1 | ForEach-Object { "$_" }); $outCode = $LASTEXITCODE
    $ErrorActionPreference = 'Stop'
    $want = [ordered]@{}
    foreach ($p in $hand.sums.profil.PSObject.Properties) { $want[$p.Name] = $p.Value }
    $diff = Compare-Sums $want $target
    $c.restore_exe = [ordered]@{ ok = ($outCode -eq 0 -and $want.Count -eq 304 -and $diff.Count -eq 0); output = $out; files = $want.Count; diff = $diff }
    if ($c.restore_exe.ok) { Remove-Item -LiteralPath $target -Recurse -Force }

    Write-Host 'Erste Sicherung des neuen PCs ...'
    $r = Invoke-OneRun $id 45
    $c.new_pc_saved = [ordered]@{ ok = ($r.run -and $r.run.Status -eq 'done'); run = $r.run }
    Save-Result 'giveback' $c
}

foreach ($ph in $Phase) {
    switch ($ph) {
        'install' { Invoke-Install }
        'off' { Invoke-Off }
        'first' { Invoke-First }
        'second' { Invoke-Second }
        'update' { Invoke-Update }
        'window' { Invoke-Window }
        'restore' { Invoke-Restore }
        'newpc' { Invoke-NewPC }
        'handover' { Invoke-Handover }
        'giveback' { Invoke-Giveback }
        'progress' { Invoke-Progress }
        'cancel' { Invoke-Cancel }
        'software' { Invoke-Software }
        'oldserver' { Invoke-OldServer }
        'all' { Invoke-Install; Invoke-Off; Invoke-First; Invoke-Second; Invoke-Update; Invoke-Window; Invoke-Restore; Invoke-NewPC }
    }
}
