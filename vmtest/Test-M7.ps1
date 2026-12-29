# M7-Probe auf der Test-VM, als Administrator in Windows PowerShell 5.1 oder 7 ausfuehren.
# Braucht Agent ab 0.7.0 (Test-M2.ps1 aus diesem Paket). Vorher Snapshot. Laeuft der
# Testserver nicht, etwa nach einem Neustart, startet ihn die Probe selbst.
#
# Ablauf:
#   1. winget.search "7-Zip": Treffer mit 7zip.7zip
#   2. winget.uninstall (falls installiert), winget.install, zweites winget.install
#      meldet already_installed
#   3. winget.reinstall: reinstalled
#   4. Gescheitertes Uninstall-Install: Download-Adressen von 7-Zip in der hosts-Datei
#      gesperrt (nie Microsoft). Entfernen gelingt, Neuinstallation und
#      Wiederherstellung scheitern: missing_after_failure, Hinweis beim Server.
#   5. Sperre aufgehoben, winget.install: Programm wieder da, Hinweis durch das
#      Inventar erledigt
#   6. Unterbrochenes Uninstall-Install: gesperrt, Dienst in der Pause zwischen zwei
#      Installationsversuchen beenden. Ergebnis interrupted mit Schritt install,
#      Hinweis "interrupted". Danach wieder installieren.
#   7. Ausgeschalteter PC: Dienst gestoppt, winget.uninstall angelegt, wartet;
#      nach dem Start fuehrt der Agent ihn aus
#   8. Abgelaufener Auftrag: Dienst gestoppt, winget.install mit 2 Minuten Laufzeit,
#      nach 3 Minuten Dienst starten: Auftrag verfallen, 7-Zip nicht installiert
#   9. Zum Schluss 7-Zip wieder installieren
# Ergebnis: ergebnis\m7-<Zeit>.json mit Agent- und Serverlog. Dauer etwa 45 Minuten.
#
#   .\Test-M7.ps1             Probe ausfuehren
#   .\Test-M7.ps1 -Cleanup    hosts-Eintraege entfernen und .\Test-M2.ps1 -Cleanup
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
$HostsMark = '# winfleet-m7'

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

function Wait-WinFleetJob([string]$JobId, [int]$Minutes) {
    $deadline = (Get-Date).AddMinutes($Minutes)
    do {
        Start-Sleep -Seconds 5
        $out = @(Invoke-Server @('job', '-result', $JobId))
        $line = [string]$out[0]
    } while ($line -notmatch 'status=(failed|done|rejected|expired|cancelled)' -and (Get-Date) -lt $deadline)
    $data = $null
    if ($out.Count -gt 1) { $data = ($out[1..($out.Count - 1)] -join "`n") | ConvertFrom-Json }
    return [pscustomobject]@{ line = $line; data = $data; finished = ($line -match 'status=(failed|done|rejected|expired|cancelled)') }
}

function Get-JobLine([string]$JobId) { return [string](@(Invoke-Server @('job', $JobId))[0]) }

# Parameter gehen ueber eine Datei (PowerShell 5.1 entfernt sonst die Anfuehrungszeichen).
function Send-Command([string]$Name, [string]$Params, [string]$Expires = '') {
    $a = @('send')
    if ($Params) {
        $file = Join-Path $env:TEMP 'winfleet-m7-params.json'
        [IO.File]::WriteAllText($file, $Params, (New-Object Text.UTF8Encoding($false)))
        $a += @('-params-file', $file)
    }
    if ($Expires) { $a += @('-expires', $Expires) }
    $a += @($script:AgentId, $Name)
    return ([string](Invoke-Server $a | Select-Object -Last 1)).Trim()
}

function Send-Package([string]$Name, [string]$Expires = '') { return Send-Command $Name ('{"id":"' + $PackageId + '"}') $Expires }

function Get-Field($Object, [string]$Name) {
    if ($null -ne $Object -and $Object.PSObject.Properties[$Name]) { return $Object.$Name }
    return $null
}

function Get-Package($Job) {
    if ($Job.data -and $Job.data.PSObject.Properties['package']) { return $Job.data.package }
    return $null
}

function Get-SevenZipEntry {
    $keys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
    return @(Get-ItemProperty $keys -ErrorAction SilentlyContinue |
        Where-Object { $_.PSObject.Properties['DisplayName'] -and $_.DisplayName -like '7-Zip*' })
}

function Get-Alerts { return @(Invoke-Server @('alerts') | Select-Object -Skip 1 | Where-Object { $_ -match $PackageId }) }

function Stop-Agent {
    & sc.exe stop $ServiceName | Out-Null
    $w = [Diagnostics.Stopwatch]::StartNew()
    while ((Get-Service $ServiceName).Status -ne 'Stopped' -and $w.Elapsed.TotalSeconds -lt 90) { Start-Sleep -Seconds 1 }
}

function Start-Agent { & sc.exe start $ServiceName | Out-Null }

function Add-HostsBlock {
    $ErrorActionPreference = 'Continue'
    $hosts = @()
    foreach ($l in @(& winget.exe show --id $PackageId -e --source winget --accept-source-agreements 2>$null)) {
        foreach ($m in [regex]::Matches([string]$l, 'https?://([A-Za-z0-9.-]+)')) { $hosts += $m.Groups[1].Value.ToLowerInvariant() }
    }
    foreach ($type in 'msi', 'wix', 'exe') {
        foreach ($l in @(& winget.exe show --id $PackageId -e --installer-type $type --source winget --accept-source-agreements 2>$null)) {
            foreach ($m in [regex]::Matches([string]$l, 'https?://([A-Za-z0-9.-]+)')) { $hosts += $m.Groups[1].Value.ToLowerInvariant() }
        }
    }
    $ErrorActionPreference = 'Stop'
    $hosts = @($hosts | Where-Object { $_ -notmatch '(^|\.)(microsoft|windows|azureedge|msft)\.' } | Sort-Object -Unique)
    if (-not $hosts.Count) { throw "Keine Download-Adressen fuer $PackageId gefunden." }
    Remove-HostsBlock
    $add = foreach ($h in $hosts) { "0.0.0.0 $h $HostsMark"; ":: $h $HostsMark" }
    [IO.File]::AppendAllText($HostsFile, "`r`n" + ($add -join "`r`n") + "`r`n")
    & ipconfig.exe /flushdns | Out-Null
    return $hosts
}

# Vorbereitung
if (-not (Get-Service $ServiceName -ErrorAction SilentlyContinue)) {
    Write-Host 'Dienst fehlt, fuehre zuerst .\Test-M2.ps1 aus ...'
    & (Join-Path $Here 'Test-M2.ps1')
}
# Nach einem Neustart der VM laeuft der Testserver nicht mehr; dann hier starten wie in Test-M6.
$serverLog = $null
if (-not (Get-Process winfleet-server -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $ServerExe })) {
    $serverLog = Join-Path $ServerData ("server-m7-" + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.log')
    Start-Process -FilePath $ServerExe -ArgumentList @('serve', '-data', "`"$ServerData`"", '-agent-addr', '127.0.0.1:8443', '-web-addr', '127.0.0.1:8444', '-names', 'localhost,127.0.0.1') `
        -RedirectStandardError $serverLog -RedirectStandardOutput "$serverLog.out" -WindowStyle Hidden | Out-Null
    $deadline = (Get-Date).AddSeconds(30)
    while (-not (Select-String -Path $serverLog -Pattern 'Agent-Port bereit' -Quiet -ErrorAction SilentlyContinue)) {
        if ((Get-Date) -gt $deadline) { throw "Testserver startet nicht, siehe $serverLog" }
        Start-Sleep -Milliseconds 500
    }
    Write-Host '  Testserver gestartet'
}
$started = Get-Date
$row = Invoke-Server @('agents') | Select-Object -Skip 1 | Where-Object { $_ -match $env:COMPUTERNAME } | Select-Object -First 1
if (-not $row) { throw 'Agent nicht beim Testserver bekannt.' }
$script:AgentId = ($row -split '\s+')[0]
$agentVersion = [string](& (Join-Path $env:ProgramFiles 'WinFleet\winfleet-agent.exe') version)
if ($agentVersion -notmatch '^0\.([7-9]|[1-9][0-9])\.') { throw "Agent $agentVersion installiert, M7 braucht 0.7.0. Erst .\Test-M7.ps1 -Cleanup, dann .\Test-M2.ps1." }

$checks = [ordered]@{}
$report = [ordered]@{ started = (Get-Date).ToString('s'); computer = $env:COMPUTERNAME; agent_id = $script:AgentId
    agent_version = $agentVersion; checks = $checks }

try {
# 1. Suche
Write-Host '1. winget.search 7-Zip ...'
$j = Wait-WinFleetJob (Send-Command 'winget.search' '{"query":"7-Zip"}') 5
$hits = @()
if ($j.data -and $j.data.PSObject.Properties['hits']) { $hits = @($j.data.hits) }
$checks.search = [ordered]@{
    ok   = ($j.line -match 'status=done' -and @($hits | Where-Object { (Get-Field $_ 'id') -eq $PackageId }).Count -eq 1)
    job  = $j.line
    hits = @($hits | Select-Object -First 8 | ForEach-Object { '{0} | {1} | {2}' -f (Get-Field $_ 'id'), (Get-Field $_ 'name'), (Get-Field $_ 'version') })
}

# 2. Entfernen und Installieren
Write-Host '2. winget.uninstall und winget.install ...'
$wasThere = [bool]@(Get-SevenZipEntry).Count
$ju = Wait-WinFleetJob (Send-Package 'winget.uninstall') 20
$pu = Get-Package $ju
$goneAfter = -not @(Get-SevenZipEntry).Count
$ji = Wait-WinFleetJob (Send-Package 'winget.install') 30
$pi = Get-Package $ji
$thereAfter = [bool]@(Get-SevenZipEntry).Count
$ja = Wait-WinFleetJob (Send-Package 'winget.install') 10
$pa = Get-Package $ja
$checks.uninstall_install = [ordered]@{
    ok          = ($ju.line -match 'status=done' -and $goneAfter -and $ji.line -match 'status=done' -and (Get-Field $pi 'outcome') -eq 'installed' -and
                   $thereAfter -and $ja.line -match 'status=done' -and (Get-Field $pa 'outcome') -eq 'already_installed')
    was_there   = $wasThere
    uninstall   = $ju.line
    uninstall_outcome = Get-Field $pu 'outcome'
    gone_after  = $goneAfter
    install     = $ji.line
    install_pkg = $pi
    there_after = $thereAfter
    again       = $ja.line
    again_outcome = Get-Field $pa 'outcome'
}

# 3. Uninstall-Install, gelungen
Write-Host '3. winget.reinstall ...'
$j = Wait-WinFleetJob (Send-Package 'winget.reinstall') 40
$p = Get-Package $j
$checks.reinstall = [ordered]@{
    ok      = ($j.line -match 'status=done' -and (Get-Field $p 'outcome') -eq 'reinstalled' -and [bool]@(Get-SevenZipEntry).Count)
    job     = $j.line
    package = $p
}

try {
    # 4. Uninstall-Install, gescheitert
    Write-Host '4. winget.reinstall bei gesperrtem Download (bis 20 Minuten) ...'
    $blocked = Add-HostsBlock
    Write-Host "  gesperrt: $($blocked -join ', ')"
    $j = Wait-WinFleetJob (Send-Package 'winget.reinstall') 30
    $p = Get-Package $j
    Start-Sleep -Seconds 5
    $alerts = @(Get-Alerts)
    $checks.reinstall_failed = [ordered]@{
        ok        = ($j.line -match 'status=failed' -and (Get-Field $p 'outcome') -eq 'missing_after_failure' -and
                     (Get-Field $p 'step') -eq 'restore' -and -not @(Get-SevenZipEntry).Count -and @($alerts | Where-Object { $_ -match '\smissing\s' }).Count -ge 1)
        blocked   = $blocked
        job       = $j.line
        package   = $p
        alerts    = $alerts
        still_there = [bool]@(Get-SevenZipEntry).Count
    }

    # 5. Wieder installieren, Hinweis erledigt sich
    Write-Host '5. Sperre aufheben, winget.install ...'
    Remove-HostsBlock
    $j = Wait-WinFleetJob (Send-Package 'winget.install') 30
    Start-Sleep -Seconds 15
    $alerts = @(Get-Alerts)
    $checks.restored_by_install = [ordered]@{
        ok     = ($j.line -match 'status=done' -and [bool]@(Get-SevenZipEntry).Count -and $alerts.Count -eq 0)
        job    = $j.line
        alerts = $alerts
    }

    # 6. Unterbrechung waehrend der Neuinstallation
    Write-Host '6. Uninstall-Install unterbrechen ...'
    [void](Add-HostsBlock)
    $mark = @(Get-Content $AgentLog -Encoding UTF8).Count
    $jobId = Send-Package 'winget.reinstall'
    $deadline = (Get-Date).AddMinutes(15)
    $retry = $null
    while (-not $retry -and (Get-Date) -lt $deadline) {
        Start-Sleep -Seconds 3
        $retry = @(Get-Content $AgentLog -Encoding UTF8 | Select-Object -Skip $mark |
            Where-Object { $_ -match 'Versuch wird wiederholt' -and $_ -match [regex]::Escape($PackageId) }) | Select-Object -First 1
    }
    # Die erste Wiederholung im Ablauf gehoert zur Neuinstallation: Entfernen klappt
    # beim ersten Versuch, weil es nichts herunterlaedt.
    Start-Sleep -Seconds 10
    Stop-Agent
    $journal = Join-Path $Store 'state\reinstall.json'
    $journalStep = $null
    if (Test-Path $journal) { $journalStep = (Get-Content $journal -Raw | ConvertFrom-Json).step }
    Start-Agent
    $j = Wait-WinFleetJob $jobId 5
    $p = Get-Package $j
    Start-Sleep -Seconds 5
    $alerts = @(Get-Alerts)
    $checks.reinstall_interrupted = [ordered]@{
        ok           = ([bool]$retry -and $journalStep -eq 'install' -and $j.line -match 'status=failed' -and $j.line -match 'fehler=interrupted' -and
                        (Get-Field $p 'step') -eq 'install' -and @($alerts | Where-Object { $_ -match '\sinterrupted\s' }).Count -ge 1)
        retry_seen   = [bool]$retry
        journal_step = $journalStep
        job          = $j.line
        package      = $p
        alerts       = $alerts
    }
} finally {
    Remove-HostsBlock
}
Write-Host '  wieder installieren ...'
$j = Wait-WinFleetJob (Send-Package 'winget.install') 30
Start-Sleep -Seconds 15
$checks.reinstall_interrupted.reinstalled_after = $j.line
$checks.reinstall_interrupted.alerts_after = @(Get-Alerts)

# 7. Ausgeschalteter PC
Write-Host '7. Auftrag fuer ausgeschalteten PC ...'
Stop-Agent
$jobId = Send-Package 'winget.uninstall' '168h'
Start-Sleep -Seconds 30
$waiting = Get-JobLine $jobId
Start-Agent
$j = Wait-WinFleetJob $jobId 20
$checks.offline_job = [ordered]@{
    ok      = ($waiting -match 'status=pending' -and $j.line -match 'status=done' -and -not @(Get-SevenZipEntry).Count)
    waiting = $waiting
    job     = $j.line
}

# 8. Abgelaufener Auftrag
Write-Host '8. Abgelaufener Auftrag (etwa 5 Minuten) ...'
Stop-Agent
$jobId = Send-Package 'winget.install' '2m'
Start-Sleep -Seconds 180
Start-Agent
Start-Sleep -Seconds 90
$line = Get-JobLine $jobId
$checks.expired_job = [ordered]@{
    ok   = ($line -match 'status=expired' -and $line -match 'zustellungen=0' -and -not @(Get-SevenZipEntry).Count)
    job  = $line
    seven_installed = [bool]@(Get-SevenZipEntry).Count
}

# 9. Aufraeumen: 7-Zip wieder installieren
Write-Host '9. 7-Zip wieder installieren ...'
$j = Wait-WinFleetJob (Send-Package 'winget.install') 30
$report.final_install = $j.line
} catch {
    $report.error = "$($_.Exception.Message) (Zeile $($_.InvocationInfo.ScriptLineNumber))"
    Write-Host "Abbruch: $($report.error)"
    Remove-HostsBlock
    if ((Get-Service $ServiceName).Status -ne 'Running') { Start-Agent }
}

$outDir = Join-Path $Here 'ergebnis'
New-Item -ItemType Directory -Path $outDir -Force | Out-Null
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$report.finished = (Get-Date).ToString('s')
$report.all_ok = -not $report.Contains('error') -and -not @($checks.Values | Where-Object { -not $_.ok })
$report | ConvertTo-Json -Depth 6 | Set-Content (Join-Path $outDir "m7-$stamp.json") -Encoding UTF8
if (Test-Path $AgentLog) { Copy-Item $AgentLog (Join-Path $outDir "agent-m7-$stamp.log") }
# Das Log des laufenden Servers: server.log aus Test-M2 oder server-m6-/server-m7-* aus einem
# spaeteren Start. Mitgenommen wird jedes, in das waehrend der Probe geschrieben wurde.
Get-ChildItem $ServerData -Filter 'server*.log' -ErrorAction SilentlyContinue |
    Where-Object { $_.LastWriteTime -ge $started } |
    ForEach-Object { Copy-Item $_.FullName (Join-Path $outDir "server-m7-$stamp-$($_.Name)") }

foreach ($k in $checks.Keys) {
    $m = if ($checks[$k].ok) { 'OK    ' } else { 'FEHLER' }
    Write-Host "$m $k"
}
Write-Host "Ergebnis: $outDir\m7-$stamp.json"
Write-Host 'Aufraeumen: .\Test-M7.ps1 -Cleanup'
