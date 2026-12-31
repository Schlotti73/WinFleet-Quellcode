<#
.SYNOPSIS
    Probe für A6: Lässt sich ein angebotener Treiber als SYSTEM ohne Sitzung
    still installieren, obwohl er "kann eine Eingabe verlangen" meldet?

.DESCRIPTION
    Ohne -Install nur Anzeige: das Update, seine Merkmale, ob ForceQuiet da ist.
    Mit -Install (Konsole als Administrator) läuft dasselbe als geplante Aufgabe
    unter SYSTEM: laden, still installieren, Ergebnis als JSON. Es installiert
    genau ein Update und startet den PC nie neu. Hängt die Installation, beendet
    die Aufgabe sich nach -Minuten.
    Nur auf Anweisung des Nutzers und nach einer frischen Sicherung.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$')][string]$UpdateId,
    [switch]$Install,
    [ValidateRange(1, 60)][int]$Minuten = 10,
    [string]$Out,
    [switch]$AlsAufgabe
)
$ErrorActionPreference = 'Stop'

function Invoke-Probe([bool]$Installieren) {
    $r = [ordered]@{ zeit = (Get-Date).ToString('s'); konto = [Security.Principal.WindowsIdentity]::GetCurrent().Name
        sitzung = [Diagnostics.Process]::GetCurrentProcess().SessionId; schritt = 'suche' }
    try {
        $session = New-Object -ComObject Microsoft.Update.Session
        $session.ClientApplicationID = 'WinFleet'
        $found = $session.CreateUpdateSearcher().Search("IsInstalled=0 and IsHidden=0 and Type='Driver'")
        $u = @($found.Updates) | Where-Object { $_.Identity.UpdateID -eq $UpdateId } | Select-Object -First 1
        if (-not $u) { throw "Update $UpdateId wird nicht angeboten" }
        $r.titel = [string]$u.Title; $r.modell = [string]$u.DriverModel; $r.eingabe = [bool]$u.InstallationBehavior.CanRequestUserInput
        $coll = New-Object -ComObject Microsoft.Update.UpdateColl
        $installer = $session.CreateUpdateInstaller()
        # Ohne stillen Modus wird ein Treiber nie installiert.
        $installer.ForceQuiet = $true
        $installer.AllowSourcePrompts = $false
        $r.still = [bool]$installer.ForceQuiet
        if ($Installieren) {
            if (-not $u.EulaAccepted) { $u.AcceptEula() }
            [void]$coll.Add($u)
            $r.schritt = 'laden'
            $dl = $session.CreateUpdateDownloader(); $dl.Updates = $coll
            $d = $dl.Download()
            $r.laden = [int]$d.ResultCode; $r.laden_hresult = '0x{0:X8}' -f [int]$d.HResult
            if (-not $u.IsDownloaded) { throw 'nicht geladen' }
            $r.schritt = 'installieren'
            $installer.Updates = $coll
            $uhr = [Diagnostics.Stopwatch]::StartNew()
            $i = $installer.Install()
            $x = $i.GetUpdateResult(0)
            $r.sekunden = [int]$uhr.Elapsed.TotalSeconds
            $r.ergebnis = [int]$x.ResultCode; $r.hresult = '0x{0:X8}' -f [int]$x.HResult; $r.neustart = [bool]$x.RebootRequired
        }
        $r.schritt = 'fertig'
    } catch { $r.fehler = $_.Exception.Message; $r.fehler_hresult = '0x{0:X8}' -f $_.Exception.HResult }
    $r
}

if ($AlsAufgabe) {
    Invoke-Probe $true | ConvertTo-Json | Set-Content -LiteralPath $Out -Encoding utf8
    return
}
if (-not $Install) { Invoke-Probe $false | ConvertTo-Json; return }

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { throw 'Bitte in einer Konsole als Administrator starten.' }
# Was als SYSTEM läuft, liegt in einem Ordner, den nur Administratoren ändern.
$dir = Join-Path $env:ProgramData "WinFleet-Probe-$([guid]::NewGuid().ToString('N').Substring(0,8))"
New-Item -ItemType Directory $dir | Out-Null
icacls $dir /inheritance:r /grant '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
$name = 'WinFleet-Probe-Treiber'
try {
    $skript = Join-Path $dir 'probe.ps1'; $json = Join-Path $dir 'ergebnis.json'
    Copy-Item -LiteralPath $PSCommandPath $skript
    $a = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" `
        -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$skript`" -UpdateId $UpdateId -AlsAufgabe -Out `"$json`""
    $s = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes $Minuten) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    $p = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
    Register-ScheduledTask $name -Action $a -Settings $s -Principal $p -Force | Out-Null
    Start-ScheduledTask $name
    $ende = (Get-Date).AddMinutes($Minuten + 1)
    do { Start-Sleep 2 } while ([string](Get-ScheduledTask $name).State -in 'Running', 'Queued' -and (Get-Date) -lt $ende)
    if (Test-Path $json) { $text = Get-Content $json -Raw } else {
        $text = '{ "fehler": "kein Ergebnis nach ' + $Minuten + ' Minuten, Aufgabe: ' + (Get-ScheduledTaskInfo $name).LastTaskResult + '" }' }
    $text
    if ($Out) { $text | Set-Content -LiteralPath $Out -Encoding utf8 }
} finally {
    Unregister-ScheduledTask $name -Confirm:$false -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
}
