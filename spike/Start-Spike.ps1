# Auf der Test-VM als Administrator starten. Legt die Dateien in einen geschuetzten Ordner,
# erfasst die Sicht des Administrators und plant den eigentlichen Lauf als Aufgabe unter SYSTEM.
# Danach abmelden, denn der Lauf soll ohne angemeldeten Nutzer stattfinden.
param(
    [int]$DelayMinutes = 5,
    [string]$PowerShellPath = (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'),
    [string[]]$Cases = @('1', '2', '3', '4', '5', '6', '7', '8'),
    [string]$TestPackageId = '7zip.7zip',
    # Stufe 2: das mitgelieferte portable PowerShell 7 aus dem Ordner pwsh verwenden.
    [switch]$UsePwsh
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3.0

$TaskName = 'WinUpdSpike'
$Target = 'C:\ProgramData\wus'
$Source = Split-Path -Parent $MyInvocation.MyCommand.Path

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not (New-Object Security.Principal.WindowsPrincipal($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Bitte als Administrator starten.'
}
if ((Get-CimInstance Win32_ComputerSystem).Model -notmatch 'Virtual|VMware|KVM|QEMU|HVM|Parallels') {
    throw 'Dieser Rechner ist keine VM. Der Test veraendert installierte Programme, Abbruch.'
}
if ([int](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').CurrentBuild -lt 22000 -or $env:PROCESSOR_ARCHITECTURE -ne 'AMD64') {
    throw 'Der Test braucht Windows 11 x64.'
}
if (-not $UsePwsh -and -not $PSBoundParameters.ContainsKey('PowerShellPath') -and (Test-Path (Join-Path $Source 'pwsh\pwsh.exe'))) {
    throw 'Das Paket enthaelt PowerShell 7. Bitte ausdruecklich waehlen: -UsePwsh fuer Stufe 2 oder -PowerShellPath fuer eine andere PowerShell.'
}
if ($UsePwsh) {
    if (-not (Test-Path (Join-Path $Source 'pwsh\pwsh.exe'))) { throw 'Ordner pwsh fehlt im Paket: mit Build-SpikeBundle.ps1 -WithPwsh bauen.' }
    $PowerShellPath = Join-Path $Target 'pwsh\pwsh.exe'
} elseif (-not (Test-Path $PowerShellPath)) {
    throw "PowerShell nicht gefunden: $PowerShellPath"
}

# Kurzer Pfad, weil die Modulordner sonst unter 5.1 die Grenze von 260 Zeichen reissen.
if (Test-Path $Target) { Remove-Item $Target -Recurse -Force }
New-Item -ItemType Directory -Path $Target | Out-Null
& "$env:SystemRoot\System32\icacls.exe" $Target /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
if ($LASTEXITCODE -ne 0) { throw "icacls fehlgeschlagen: $LASTEXITCODE" }
Copy-Item (Join-Path $Source '*') $Target -Recurse -Force
Get-ChildItem $Target -Recurse -File | Unblock-File
if (-not (Test-Path $PowerShellPath)) { throw "PowerShell nicht gefunden: $PowerShellPath" }
Write-Host "PowerShell: $PowerShellPath"

$manifest = Join-Path $Target 'module\Microsoft.WinGet.Client.psd1'
$matrix = Join-Path $Target 'Invoke-SpikeMatrix.ps1'
$outDir = Join-Path $Target 'out'
New-Item -ItemType Directory -Path $outDir | Out-Null

Write-Host 'Erfasse die Sicht des Administrators (Fall 2) ...'
& $PowerShellPath -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $matrix -ModuleManifest $manifest -OutDir $outDir -Cases 2 -Label admin
if ($LASTEXITCODE -ne 0) { Write-Warning "Administrator-Lauf endete mit Code $LASTEXITCODE" }

$caseList = $Cases -join ','
$inner = "`"$PowerShellPath`" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$matrix`" -ModuleManifest `"$manifest`" -OutDir `"$outDir`" -Label system -TestPackageId $TestPackageId -AllowChanges -Cases $caseList"
$arguments = "/d /s /c `"$inner > `"$outDir\stdout.txt`" 2> `"$outDir\stderr.txt`"`""

$action = New-ScheduledTaskAction -Execute (Join-Path $env:SystemRoot 'System32\cmd.exe') -Argument $arguments -WorkingDirectory $Target
$start = (Get-Date).AddMinutes($DelayMinutes)
$trigger = New-ScheduledTaskTrigger -Once -At $start
$principal = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Hours 3)
Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null

Write-Host "Aufgabe startet um $($start.ToString('HH:mm:ss')) unter SYSTEM."
Write-Host 'Jetzt abmelden (nicht nur sperren). Nach etwa 30 Minuten wieder anmelden und Collect-SpikeResults.ps1 aus diesem Ordner als Administrator starten:'
Write-Host "  $Target\Collect-SpikeResults.ps1"
