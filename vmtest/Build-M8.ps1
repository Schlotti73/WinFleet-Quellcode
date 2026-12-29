# Baut auf dem Entwicklungsrechner das Paket fuer die M8-Probe: dist/vmtest-m8/winfleet-m8.zip.
# Alles darin ist ein Test-Build mit eigenem Testschluessel (Build-Tag releasetestkey). Der
# Offline-Schluessel wird dafuer nie gebraucht, und nichts davon gehoert auf echte PCs.
#
# Inhalt:
#   winfleet-agent-0.8.0.msi    Agent 0.8.0 mit Laufzeitpaket 1.0.0 (Erstinstallation)
#   winfleet-server.exe         Testserver, prueft Importe gegen den Testschluessel
#   releases\0.8.0            gueltig, Laufzeitpaket 1.0.0 (aeltere Version fuer die Ablehnung)
#   releases\0.8.1            gueltig, Laufzeitpaket 1.0.1 (Wechsel samt Laufzeitpaket)
#   releases\0.8.2            gueltig signiert, startet aber nicht, Laufzeitpaket 1.0.2 (Ruecksprung)
#   releases\0.8.3            mit fremdem Schluessel signiert
#   releases\0.8.4            gueltiges Manifest, Datei danach veraendert
#   releases\0.8.5            nennt Laufzeitpaket 1.0.2 mit dem Inhalt von 1.0.1 (fremdes Paket)
#   releases\0.8.6            startet nicht, Laufzeitpaket 1.0.1 (Stromausfall in der Probezeit)
#   Test-M8.ps1
# Die Laufzeitpakete 1.0.1 und 1.0.2 haben den Inhalt von 1.0.0 und nur eine andere Version.
#Requires -Version 7.0
# PowerShell 7: Windows PowerShell 5.1 laesst leere Argumente fuer Programme (-pin '') weg.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3.0

$VmTest = Split-Path -Parent $MyInvocation.MyCommand.Path
$Repo = Split-Path -Parent $VmTest
$Dist = Join-Path $Repo 'dist\vmtest-m8'
$Bundle = Join-Path $Dist 'bundle'
$Rel = Join-Path $Bundle 'releases'
$Keys = Join-Path $env:TEMP 'winfleet-m8-testkeys'

foreach ($name in 'Test-M8.ps1', 'Build-M8.ps1') {
    $bytes = [IO.File]::ReadAllBytes((Join-Path $VmTest $name))
    if (@($bytes | Where-Object { $_ -gt 127 }).Count -gt 0) { throw "$name enthaelt Nicht-ASCII-Zeichen." }
}

function Invoke-Go([string[]]$Arguments) {
    & go @Arguments | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "go $($Arguments -join ' ') fehlgeschlagen" }
}

# Die Probe baut immer auf Laufzeitpaket 1.0.0 (PowerShell 7.6.10, Modul 1.29.380), unabhaengig vom
# Pin in runtime.json: Jeder Build bekommt sein Paket mit -runtime-zip, und Test-M8.ps1 erwartet 1.0.x.
$rt100 = Join-Path $Repo 'dist\runtime\winfleet-runtime-1.0.0.zip'
if (-not (Test-Path $rt100)) {
    throw "Laufzeitpaket fehlt: $rt100 (tools\runtime\Fetch-Runtime.ps1 -Version 1.0.0 -PwshVersion 7.6.10 -ModuleVersion 1.29.380 -NoPin)"
}

if (Test-Path $Dist) { Remove-Item $Dist -Recurse -Force }
if (Test-Path $Keys) { Remove-Item $Keys -Recurse -Force }
New-Item -ItemType Directory -Path $Rel, $Keys | Out-Null
$rtDir = Join-Path $Dist 'runtime'

Push-Location $Repo
try {
    Write-Host 'Tests ...'
    Invoke-Go @('test', './...')

    # Testschluessel ausserhalb des Repositorys (tools/release verweigert sonst).
    Invoke-Go @('run', './tools/release', 'keygen', '-private', "$Keys\test.key", '-public', "$Keys\test.pub")
    Invoke-Go @('run', './tools/release', 'keygen', '-private', "$Keys\other.key", '-public', "$Keys\other.pub")
    $pub = (Get-Content "$Keys\test.pub").Trim()
    $otherPub = (Get-Content "$Keys\other.pub").Trim()

    # Laufzeitpakete 1.0.1 und 1.0.2 aus dem Inhalt von 1.0.0.
    $src = Join-Path $Dist 'rt-src'
    Expand-Archive -Path $rt100 -DestinationPath $src
    foreach ($v in '1.0.1', '1.0.2') {
        Invoke-Go @('run', './tools/runtime', '-pwsh', "$src\pwsh", '-module', "$src\module\Microsoft.WinGet.Client", '-version', $v,
            '-pin', '', '-out', $rtDir, '-pwsh-version', '7.6.10', '-module-version', '1.29.380')
    }
    Remove-Item $src -Recurse -Force
    Copy-Item $rt100 $rtDir
    Set-Content (Join-Path $rtDir 'winfleet-runtime-1.0.0.info.json') '{"pwsh_version":"7.6.10","module_version":"1.29.380"}'

    function Build-Release([string]$Version, [string]$Runtime, [string[]]$Extra = @()) {
        $out = Join-Path $Rel $Version
        Invoke-Go (@('run', './tools/release', 'build', '-version', $Version, '-min-version', '0.7.0', '-skip-tests', '-test-key', $pub,
            '-runtime-zip', (Join-Path $rtDir "winfleet-runtime-$Runtime.zip"), '-out', $out, '-notes', "VM-Probe M8") + $Extra)
        # Die Server-Dateien braucht nur das Paket selbst, einmal.
        if ($Version -eq '0.8.0') { Copy-Item (Join-Path $out 'winfleet-server.exe') $Bundle }
        Remove-Item (Join-Path $out 'winfleet-server*'), (Join-Path $out 'SHA256SUMS.txt') -Force
        return $out
    }
    function Sign-Release([string]$Dir, [string]$Key, [string]$Pub) {
        Invoke-Go @('run', './tools/release', 'sign', '-key', $Key, '-pub', $Pub, '-yes', $Dir)
    }

    $d = Build-Release '0.8.0' '1.0.0'; Sign-Release $d "$Keys\test.key" $pub
    $d = Build-Release '0.8.1' '1.0.1'; Sign-Release $d "$Keys\test.key" $pub
    $d = Build-Release '0.8.2' '1.0.2' @('-broken-for-test'); Sign-Release $d "$Keys\test.key" $pub
    $d = Build-Release '0.8.3' '1.0.1' @('-no-runtime-package'); Sign-Release $d "$Keys\other.key" $otherPub
    $d = Build-Release '0.8.4' '1.0.1' @('-no-runtime-package'); Sign-Release $d "$Keys\test.key" $pub
    # Gleiche Groesse, anderer Inhalt: Die Groessenpruefung beim Laden greift nicht, erst die Pruefsumme.
    $exe = Join-Path $d 'winfleet-agent.exe'
    $bytes = [IO.File]::ReadAllBytes($exe)
    $bytes[$bytes.Length - 1] = $bytes[$bytes.Length - 1] -bxor 0xFF
    [IO.File]::WriteAllBytes($exe, $bytes)
    # 0.8.5 nennt Version 1.0.2, aber die Pruefsummen von 1.0.1.
    $rt101 = Get-Content (Join-Path $Rel '0.8.1\runtime-1.0.1.json') -Raw | ConvertFrom-Json
    $pinFile = Join-Path $Dist 'pin-0.8.5.json'
    Set-Content $pinFile ('{"version":"1.0.2","zip_sha256":"' + $rt101.sha256 + '","manifest_sha256":"' + $rt101.manifest_sha256 + '"}') -NoNewline
    $d = Build-Release '0.8.5' '1.0.1' @('-no-runtime-package', '-pin-file', $pinFile); Sign-Release $d "$Keys\test.key" $pub
    $d = Build-Release '0.8.6' '1.0.1' @('-no-runtime-package', '-broken-for-test'); Sign-Release $d "$Keys\test.key" $pub
} finally { Pop-Location }

& (Join-Path $Repo 'installer\Build-Msi.ps1') -Release (Join-Path $Rel '0.8.0') -Out (Join-Path $Bundle 'winfleet-agent-0.8.0.msi')
Copy-Item (Join-Path $VmTest 'Test-M8.ps1') $Bundle
Remove-Item $Keys -Recurse -Force

$zip = Join-Path $Dist 'winfleet-m8.zip'
Compress-Archive -Path (Join-Path $Bundle '*') -DestinationPath $zip -CompressionLevel Fastest
Write-Host "Paket: $zip"
Write-Host "SHA256: $((Get-FileHash $zip -Algorithm SHA256).Hash)"
