# VSS-Probe von B2 auf der Test-VM, als Administrator ausfuehren.
# Startet vss.test.exe als SYSTEM (geplante Aufgabe) und prueft:
#   1. Snapshot aller festen NTFS-Volumes mit Writern, alle Writer ohne Fehler
#   2. SAM (im laufenden System gesperrt) aus dem Snapshot lesbar
#   3. Nach dem Ende kein Snapshot uebrig (vssadmin list shadows)
# Ergebnis: ergebnis\b2-vss-<Zeit>.txt neben diesem Skript.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3.0

$Here = Split-Path -Parent $MyInvocation.MyCommand.Path
$Exe = Join-Path $Here 'vss.test.exe'
$OutDir = Join-Path $Here 'ergebnis'
$Stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$Out = Join-Path $OutDir "b2-vss-$Stamp.txt"
$Task = 'winfleet-b2-vss'

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Bitte als Administrator ausfuehren.' }
if (-not (Test-Path $Exe)) { throw "vss.test.exe fehlt neben dem Skript." }
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

function Get-ShadowCount {
    $text = (& vssadmin.exe list shadows 2>$null) -join "`n"
    return ([regex]::Matches($text, 'HarddiskVolumeShadowCopy')).Count
}

$before = Get-ShadowCount
Write-Host "Snapshots vorher: $before"

$cmd = "set WINFLEET_VSS_TEST=1&& `"$Exe`" -test.v -test.count=1 > `"$Out`" 2>&1"
$action = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument "/c `"$cmd`"" -WorkingDirectory $Here
$sysPrincipal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
Unregister-ScheduledTask -TaskName $Task -Confirm:$false -ErrorAction SilentlyContinue
Register-ScheduledTask -TaskName $Task -Action $action -Principal $sysPrincipal | Out-Null
try {
    Start-ScheduledTask -TaskName $Task
    $deadline = (Get-Date).AddMinutes(10)
    Start-Sleep -Seconds 2
    while ((Get-ScheduledTask -TaskName $Task).State -eq 'Running') {
        if ((Get-Date) -gt $deadline) { throw 'Zeitlimit: vss.test.exe laeuft noch nach 10 Minuten.' }
        Start-Sleep -Seconds 2
    }
} finally {
    Unregister-ScheduledTask -TaskName $Task -Confirm:$false -ErrorAction SilentlyContinue
}

$after = Get-ShadowCount
$text = Get-Content $Out -Raw -Encoding UTF8
Write-Host $text
Add-Content -Path $Out -Value "Snapshots vorher: $before, nachher: $after"
Write-Host "Snapshots nachher: $after"

$ok = ($text -match '--- PASS: TestLiveSnapshot') -and ($text -notmatch '--- FAIL') -and ($after -eq $before)
if ($ok) { Write-Host 'B2 VSS: bestanden' -ForegroundColor Green } else { Write-Host 'B2 VSS: NICHT bestanden' -ForegroundColor Red }
Write-Host "Ergebnis: $Out"
if (-not $ok) { exit 1 }
