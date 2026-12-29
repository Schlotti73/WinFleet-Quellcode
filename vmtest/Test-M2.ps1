# M2-Probe auf der Test-VM, als Administrator in Windows PowerShell 5.1 oder 7 ausfuehren.
# Startet einen Server nur auf 127.0.0.1, laesst den Agent beitreten, richtet den Dienst
# unter LocalSystem ein und prueft:
#   1. Selbsttest des Workers als SYSTEM mit geladenem Modul aus net8 (Frage net48)
#   2. Rechte von %ProgramData%\wus: nur SYSTEM und Administratoren, ohne Vererbung
#   3. Auftrag hin und zurueck: wu.scan kommt als done an (seit M6, vorher failed/not_implemented)
# Ergebnis: ergebnis\m2-<Zeit>.json und Kopie des Agent-Logs neben diesem Skript.
#
#   .\Test-M2.ps1            Probe ausfuehren (Server laeuft danach weiter, Dienst bleibt)
#   .\Test-M2.ps1 -Cleanup   Dienst, Ablage, Programmordner und Testserver entfernen
param([switch]$Cleanup)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3.0
# winfleet-server schreibt UTF-8; ohne das liest PowerShell die Ausgabe in der Konsolen-Codepage.
[Console]::OutputEncoding = [Text.Encoding]::UTF8

$Here = Split-Path -Parent $MyInvocation.MyCommand.Path
$InstallDir = Join-Path $env:ProgramFiles 'WinFleet'
$Store = Join-Path $env:ProgramData 'wus'
$AgentLog = Join-Path $Store 'log\agent.log'
$ServerData = Join-Path $Here 'server-data'
$ServerExe = Join-Path $Here 'winfleet-server.exe'
$ServiceName = 'winfleet-agent'
$Addr = '127.0.0.1:8443'

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Bitte als Administrator ausfuehren.' }

# icacls schreibt in der OEM-Codepage, nicht in UTF-8 wie winfleet-server.
function Invoke-Oem([scriptblock]$Block) {
    $enc = [Console]::OutputEncoding
    [Console]::OutputEncoding = [Text.Encoding]::GetEncoding([Globalization.CultureInfo]::CurrentCulture.TextInfo.OEMCodePage)
    try { & $Block } finally { [Console]::OutputEncoding = $enc }
}

function Stop-TestServer {
    Get-Process winfleet-server -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $ServerExe } | Stop-Process -Force
}

function Invoke-Server([string[]]$Arguments) {
    # Go-Flags muessen vor den Positionsargumenten stehen. Unter 5.1 wird umgeleitetes
    # stderr sonst zu einem Fehler, der mit Stop das Skript abbricht.
    $ErrorActionPreference = 'Continue'
    $rest = @($Arguments | Select-Object -Skip 1)
    $out = & $ServerExe $Arguments[0] -data $ServerData @rest 2>$null
    if ($LASTEXITCODE -ne 0) { throw "winfleet-server $($Arguments -join ' ') fehlgeschlagen" }
    return $out
}

if ($Cleanup) {
    if (Get-Service $ServiceName -ErrorAction SilentlyContinue) {
        & sc.exe stop $ServiceName | Out-Null
        Start-Sleep -Seconds 3
        & (Join-Path $InstallDir 'winfleet-agent.exe') uninstall
    }
    # Wie die Deinstallation des MSI: Ablage und Identitaet weg, automatische
    # Installation von Windows wie vor WinFleet (E19).
    $exe = Join-Path $InstallDir 'winfleet-agent.exe'
    if (Test-Path $exe) { & $exe purge }
    Stop-TestServer
    foreach ($d in $Store, $InstallDir, $ServerData) { if (Test-Path $d) { Remove-Item $d -Recurse -Force } }
    Write-Host 'Aufgeraeumt.'
    return
}

if (Get-Service $ServiceName -ErrorAction SilentlyContinue) { throw "Dienst $ServiceName existiert schon. Erst .\Test-M2.ps1 -Cleanup." }
if (Test-Path $Store) { throw "$Store existiert schon. Erst .\Test-M2.ps1 -Cleanup." }

$checks = [ordered]@{}
$report = [ordered]@{ started = (Get-Date).ToString('s'); computer = $env:COMPUTERNAME; os = [Environment]::OSVersion.VersionString; checks = $checks }

# Programmordner wie spaeter beim Setup: Agent und Laufzeitpaket nebeneinander.
New-Item -ItemType Directory -Path (Join-Path $InstallDir 'runtime') -Force | Out-Null
Copy-Item (Join-Path $Here 'winfleet-agent.exe') $InstallDir -Force
Copy-Item (Join-Path $Here 'runtime\*.zip') (Join-Path $InstallDir 'runtime') -Force
$Agent = Join-Path $InstallDir 'winfleet-agent.exe'
$report.agent_version = (& $Agent version)

# Testserver nur auf der Loopback-Adresse.
Stop-TestServer
New-Item -ItemType Directory -Path $ServerData -Force | Out-Null
$serverLog = Join-Path $ServerData 'server.log'
Start-Process -FilePath $ServerExe -ArgumentList @('serve', '-data', "`"$ServerData`"", '-agent-addr', $Addr, '-names', 'localhost,127.0.0.1') `
    -RedirectStandardError $serverLog -RedirectStandardOutput (Join-Path $ServerData 'server.out') -WindowStyle Hidden | Out-Null
$deadline = (Get-Date).AddSeconds(30)
while (-not (Select-String -Path $serverLog -Pattern 'Agent-Port bereit' -Quiet -ErrorAction SilentlyContinue)) {
    if ((Get-Date) -gt $deadline) { throw "Server startet nicht, siehe $serverLog" }
    Start-Sleep -Milliseconds 500
}

$fp = (Invoke-Server @('fingerprint') | Select-Object -Last 1).Trim()
$env:WINFLEET_TOKEN = (Invoke-Server @('token', '-note', 'm2-probe') | Select-Object -Last 1).Trim()
try {
    & $Agent enroll -server "https://localhost:8443" -fingerprint $fp
    if ($LASTEXITCODE -ne 0) { throw 'Beitritt fehlgeschlagen' }
} finally { Remove-Item Env:\WINFLEET_TOKEN }

& $Agent install
if ($LASTEXITCODE -ne 0) { throw 'Dienst einrichten fehlgeschlagen' }
& sc.exe start $ServiceName | Out-Null
$svc = Get-CimInstance Win32_Service -Filter "Name='$ServiceName'"
$checks.service_account = [ordered]@{ ok = ($svc.StartName -eq 'LocalSystem'); value = $svc.StartName }

# 1. Selbsttest als SYSTEM. Das erste Entpacken des Laufzeitpakets dauert etwas.
Write-Host 'Warte auf den Selbsttest des Workers (bis 5 Minuten) ...'
$line = $null
$deadline = (Get-Date).AddMinutes(5)
while (-not $line -and (Get-Date) -lt $deadline) {
    Start-Sleep -Seconds 3
    if (Test-Path $AgentLog) {
        $line = Get-Content $AgentLog -Encoding UTF8 | Where-Object { $_ -match 'Selbsttest des Workers' } | Select-Object -First 1
    }
}
# Get-Content haengt PSPath und weitere Angaben an jede Zeile; als reiner String bleibt das JSON klein.
if ($line) { $line = [string]$line }
$selftest = [ordered]@{ ok = $false; line = $line }
if ($line) {
    $selftest.passed = ($line -match 'bestanden')
    $selftest.is_system = ($line -match 'is_system\W+true')
    $selftest.net8 = ($line -match 'framework\W+net8')
    $selftest.ok = $selftest.passed -and $selftest.is_system -and $selftest.net8
}
$checks.selftest_system_net8 = $selftest

# 2. Rechte der Ablage, Wurzel und alle Unterordner und Dateien.
$allowed = @('S-1-5-18', 'S-1-5-32-544')
$bad = New-Object System.Collections.Generic.List[string]
$items = @(Get-Item $Store) + @(Get-ChildItem $Store -Recurse -Force)
foreach ($it in $items) {
    $acl = Get-Acl $it.FullName
    foreach ($r in $acl.Access) {
        $sid = $r.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value
        if ($allowed -notcontains $sid) { $bad.Add("$($it.FullName): $($r.IdentityReference)") }
    }
}
$rootAcl = Get-Acl $Store
$checks.store_acl = [ordered]@{
    ok              = ($rootAcl.AreAccessRulesProtected -and $bad.Count -eq 0)
    root_protected  = $rootAcl.AreAccessRulesProtected
    foreign_entries = @($bad | Select-Object -First 20)
    icacls          = @(Invoke-Oem { & icacls.exe $Store })
}

# 3. Auftrag hin und zurueck.
$agentId = $null
$deadline = (Get-Date).AddSeconds(60)
while (-not $agentId -and (Get-Date) -lt $deadline) {
    $row = Invoke-Server @('agents') | Select-Object -Skip 1 | Where-Object { $_ -match $env:COMPUTERNAME } | Select-Object -First 1
    if ($row) { $agentId = ($row -split '\s+')[0] } else { Start-Sleep -Seconds 2 }
}
$roundtrip = [ordered]@{ ok = $false; agent_id = $agentId }
if ($agentId) {
    $jobId = (Invoke-Server @('send', $agentId, 'wu.scan') | Select-Object -Last 1).Trim()
    # Bis 5 Minuten: Sind die Defender-Definitionen alt, laedt der Agent sie nach dem Start
    # zuerst nach (E20, auf der VM 2 Minuten), und wu.scan wartet in der Warteschlange.
    $deadline = (Get-Date).AddMinutes(5)
    do {
        Start-Sleep -Seconds 2
        $job = (Invoke-Server @('job', $jobId) | Select-Object -Last 1)
    } while ($job -notmatch 'status=(failed|done|rejected)' -and (Get-Date) -lt $deadline)
    $roundtrip.job = $job
    $roundtrip.ok = ($job -match 'status=done')
}
$checks.job_roundtrip = $roundtrip

# Ergebnis ablegen.
$outDir = Join-Path $Here 'ergebnis'
New-Item -ItemType Directory -Path $outDir -Force | Out-Null
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$report.finished = (Get-Date).ToString('s')
$report.all_ok = -not @($checks.Values | Where-Object { -not $_.ok })
$report | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $outDir "m2-$stamp.json") -Encoding UTF8
if (Test-Path $AgentLog) { Copy-Item $AgentLog (Join-Path $outDir "agent-$stamp.log") }
Copy-Item $serverLog (Join-Path $outDir "server-$stamp.log")

foreach ($k in $checks.Keys) {
    $mark = if ($checks[$k].ok) { 'OK    ' } else { 'FEHLER' }
    Write-Host "$mark $k"
}
Write-Host "Ergebnis: $outDir\m2-$stamp.json"
Write-Host 'Testserver und Dienst laufen weiter (Grundlage fuer .\Test-M3.ps1). Aufraeumen: .\Test-M2.ps1 -Cleanup'
