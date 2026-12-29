# B5, echter Durchgang: laeuft auf der frisch installierten zweiten VM, dem "neuen PC". Kommt mit
# MSI und uebergabe.json aus ergebnis\neuerpc der ersten VM (Test-B2Lauf.ps1 -Phase handover).
# Als Administrator starten, mit dem Konto, in dessen Profil die Daten zurueck sollen:
#
#   powershell -ExecutionPolicy Bypass -File .\Test-B5NeuerPC.ps1
#
# Tritt dem Server bei, setzt restore-allow mit der Zuordnung des Profils und wartet, bis die erste
# VM (-Phase giveback) die Daten zurueckgeschrieben hat; dann Pruefsummen, Rechte und Attribute.
# Ergebnis: b5-neuerpc-<Zeit>.json und die Logs des Agents in diesem Ordner. Alles darin ist ein
# Test-Build und gehoert nur auf Test-VMs. Nach einem Abbruch einfach noch einmal starten.
param([int]$WaitMinutes = 60)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 1
[Console]::OutputEncoding = [Text.Encoding]::UTF8

$Here = Split-Path -Parent $MyInvocation.MyCommand.Path
$Msi = Join-Path $Here 'winfleet-agent-0.10.90.msi'
$AgentExe = Join-Path $env:ProgramFiles 'WinFleet\winfleet-agent.exe'
$Store = Join-Path $env:ProgramData 'wus'
$Stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$Me = [Security.Principal.WindowsIdentity]::GetCurrent()

if (-not (New-Object Security.Principal.WindowsPrincipal($Me)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Bitte als Administrator ausfuehren.' }
$hand = [IO.File]::ReadAllText((Join-Path $Here 'uebergabe.json')) | ConvertFrom-Json
$docs = Join-Path $env:USERPROFILE 'Documents\B5Probe'
$daten = Join-Path $env:SystemDrive 'B5Daten'
$c = [ordered]@{}

function Save-Result {
    foreach ($l in 'agent.log', 'backup.log') {
        $p = Join-Path $Store "log\$l"
        if (Test-Path $p) { Copy-Item $p (Join-Path $Here "b5-neuerpc-$Stamp-$l") }
    }
    $file = Join-Path $Here "b5-neuerpc-$Stamp.json"
    $os = Get-CimInstance Win32_OperatingSystem
    $report = [ordered]@{ computer = $env:COMPUTERNAME; build = $os.BuildNumber; windows_installed = $os.InstallDate.ToString('s'); finished = (Get-Date).ToString('s'); all_ok = -not @($c.Values | Where-Object { -not $_.ok }); checks = $c }
    [IO.File]::WriteAllText($file, ($report | ConvertTo-Json -Depth 6), (New-Object Text.UTF8Encoding $true))
    foreach ($k in $c.Keys) { Write-Host "$(if ($c[$k].ok) { 'OK    ' } else { 'FEHLER' }) $k" }
    Write-Host "Ergebnis: $file"
}

# Vergleicht eine Tabelle aus uebergabe.json (relativer Pfad, SHA-256) mit einem Ordner.
function Compare-Sums($Want, [string]$Dir) {
    $diff = @()
    foreach ($p in $Want.PSObject.Properties) {
        $f = Join-Path $Dir $p.Name
        if (-not (Test-Path -LiteralPath $f)) { $diff += "fehlt: $($p.Name)" }
        elseif ((Get-FileHash -LiteralPath $f -Algorithm SHA256).Hash.ToLower() -ne $p.Value) { $diff += "anders: $($p.Name)" }
    }
    return ,$diff
}

# 1. Beitritt, wie auf einem echten neuen PC.
if (-not (Get-Service winfleet-agent -ErrorAction SilentlyContinue)) {
    foreach ($p in $docs, $daten) { if (Test-Path $p) { throw "$p gibt es schon; das ist nicht die neue VM?" } }
    if (-not (Test-NetConnection $hand.address -Port 8443 -InformationLevel Quiet -WarningAction SilentlyContinue)) {
        throw "Der Server $($hand.address):8443 ist von hier nicht erreichbar. Haengen beide VMs am selben virtuellen Switch?"
    }
    Write-Host 'Installiere den Agent ...'
    $log = Join-Path $Here "b5-msi-$Stamp.log"
    $p = Start-Process msiexec.exe -ArgumentList @('/i', "`"$Msi`"", "SERVER=$($hand.server)", "CAFP=$($hand.cafp)", "TOKEN=$($hand.token)", '/qn', '/l*v', "`"$log`"") -Wait -PassThru
    $c.msi_install = [ordered]@{ ok = ($p.ExitCode -eq 0); exit_code = $p.ExitCode }
    if ($p.ExitCode -ne 0) { Save-Result; return }
}
$deadline = (Get-Date).AddMinutes(5)
$logText = ''
do {
    Start-Sleep -Seconds 3
    $f = Join-Path $Store 'log\agent.log'
    if (Test-Path $f) { $logText = [string](Get-Content $f -Raw -Encoding UTF8) }
} while ($logText -notmatch 'level=INFO msg="Agent l' -and (Get-Date) -lt $deadline)
$c.agent_running = [ordered]@{ ok = ($logText -match 'level=INFO msg="Agent l') }
if (-not $c.agent_running.ok) { Save-Result; return }

# 2. Vermerk am PC; heisst der Profilordner jetzt anders, mit Zuordnung.
$new = Split-Path -Leaf $env:USERPROFILE
$arguments = @('restore-allow')
if ($new -ne $hand.old_profile) { $arguments += @('-user', "$($hand.old_profile)=$new") }
$ErrorActionPreference = 'Continue'
$out = @(& $AgentExe @arguments 2>&1 | ForEach-Object { "$_" })
$code = $LASTEXITCODE
$ErrorActionPreference = 'Stop'
$c.allow_set = [ordered]@{ ok = ($code -eq 0); arguments = $arguments; output = $out }
if ($code -ne 0) { Save-Result; return }

# 3. Warten, bis die erste VM zurueckgeschrieben hat.
Write-Host "Beigetreten. Warte bis zu $WaitMinutes Minuten auf die Daten; auf der ersten VM muss -Phase giveback laufen ..."
$deadline = (Get-Date).AddMinutes($WaitMinutes)
do {
    Start-Sleep -Seconds 10
    $d1 = Compare-Sums $hand.sums.profil $docs
    $d2 = Compare-Sums $hand.sums.daten $daten
} while (($d1.Count -gt 0 -or $d2.Count -gt 0) -and (Get-Date) -lt $deadline)
$c.profile_sums = [ordered]@{ ok = ($d1.Count -eq 0); files = @($hand.sums.profil.PSObject.Properties).Count; diff = @($d1 | Select-Object -First 20) }
$c.folder_sums = [ordered]@{ ok = ($d2.Count -eq 0); files = @($hand.sums.daten.PSObject.Properties).Count; diff = $d2 }

if ($d1.Count -eq 0) {
    # 4. Der Nutzer selbst kommt an seine Dateien, Attribute sind da, keine Arbeitsdateien uebrig.
    $acl = Get-Acl -LiteralPath (Join-Path $docs 'Projekt\daten.bin')
    $modify = [Security.AccessControl.FileSystemRights]::Modify
    $rules = @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | Where-Object { $_.IdentityReference.Value -eq $Me.User.Value -and $_.AccessControlType -eq 'Allow' -and ($_.FileSystemRights -band $modify) -eq $modify })
    $c.user_may_write = [ordered]@{ ok = ($rules.Count -gt 0); sddl = $acl.Sddl }
    $hid = Get-Item -LiteralPath (Join-Path $docs 'versteckt.txt') -Force
    $c.hidden_kept = [ordered]@{ ok = (($hid.Attributes -band [IO.FileAttributes]::Hidden) -ne 0) }
    $rest = @(Get-ChildItem -LiteralPath $docs, $daten -Recurse -Force | Where-Object { $_.Name -like '.winfleet-*' })
    $c.no_leftovers = [ordered]@{ ok = ($rest.Count -eq 0) }
}
Save-Result
Write-Host 'Die VM noch anlassen, bis die erste VM fertig ist: Sie sichert den neuen PC jetzt noch einmal.'
