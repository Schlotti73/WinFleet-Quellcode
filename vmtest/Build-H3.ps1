# Baut auf dem Entwicklungsrechner das Paket fuer die Proben von H3 (Server-Update) und H1
# (Schluesselwechsel): dist/vmtest-h3/winfleet-h3.zip. Alles darin ist ein Test-Build mit eigenen
# Testschluesseln (Build-Tag releasetestkey); der echte Release-Schluessel wird nie gebraucht, und
# nichts davon gehoert auf echte PCs oder den Pilot-Server.
#
# Schluessel (nur im Temp-Ordner, nach dem Bau geloescht):
#   K1  Hauptschluessel, eingebaut in alle Test-Builds
#   K2  neuer Hauptschluessel nach dem Wechsel
#   R   Notfallschluessel, eingebaut in alle Test-Builds; signiert den Wechsel K1 -> K2
#   F   fremder Schluessel
#
# Inhalt:
#   winfleet-server.exe          Server 0.9.90 (Erstinstallation als Dienst)
#   winfleet-agent-0.9.90.msi    Agent 0.9.90
#   quelle\                      Kanal vorschau mit 0.9.91 (K1), Update-Quelle als Ordner
#   quelle-alt\                  Kanal vorschau mit 0.9.89 (K1), aelter als die zuletzt gesehene
#   quelle-fremd\                Kanal vorschau mit 0.9.93, mit F signiert
#   pakete\winfleet-0.9.89.zip   aelteres Paket (K1)
#   pakete\winfleet-0.9.92.zip   Server taeuscht eine Migration vor und meldet sich nie bereit (K1)
#   pakete\winfleet-0.9.93.zip   mit F signiert
#   pakete\winfleet-0.9.94.zip   Schluesselwechsel K1 -> K2 (mit R), alles mit K2 signiert, mit Laufzeitpaket
#   releases\0.9.95              mit K1 signiert (nach dem Wechsel abzulehnen)
#   releases\0.9.96              Agent startet nicht, K2 (Ruecksprung des Agents)
#   releases\0.9.97              gueltig, K2
#   schluessel.json              oeffentliche Testschluessel (Hex)
#   Test-H3.ps1
#Requires -Version 7.0
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3.0

$VmTest = Split-Path -Parent $MyInvocation.MyCommand.Path
$Repo = Split-Path -Parent $VmTest
$Dist = Join-Path $Repo 'dist\vmtest-h3'
$Bundle = Join-Path $Dist 'bundle'
$Rel = Join-Path $Dist 'releases'
$Pub = Join-Path $Dist 'pub'
$Keys = Join-Path ([IO.Path]::GetTempPath()) 'winfleet-h3-testkeys'

foreach ($name in 'Test-H3.ps1', 'Build-H3.ps1') {
    $bytes = [IO.File]::ReadAllBytes((Join-Path $VmTest $name))
    if (@($bytes | Where-Object { $_ -gt 127 }).Count -gt 0) { throw "$name enthaelt Nicht-ASCII-Zeichen." }
}

function Invoke-Go([string[]]$Arguments) {
    & go @Arguments | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "go $($Arguments -join ' ') fehlgeschlagen" }
}

# Wie M8: Laufzeitpaket 1.0.0, unabhaengig vom Pin in runtime.json.
$rt100 = Join-Path $Repo 'dist\runtime\winfleet-runtime-1.0.0.zip'
if (-not (Test-Path $rt100)) {
    throw "Laufzeitpaket fehlt: $rt100 (tools\runtime\Fetch-Runtime.ps1 -Version 1.0.0 -PwshVersion 7.6.10 -ModuleVersion 1.29.380 -NoPin)"
}

if (Test-Path $Dist) { Remove-Item $Dist -Recurse -Force }
if (Test-Path $Keys) { Remove-Item $Keys -Recurse -Force }
New-Item -ItemType Directory -Path $Bundle, $Rel, $Pub, $Keys, (Join-Path $Bundle 'pakete'), (Join-Path $Bundle 'releases') | Out-Null
$rtDir = Join-Path $Dist 'runtime'
New-Item -ItemType Directory -Path $rtDir | Out-Null
Copy-Item $rt100 $rtDir
Set-Content (Join-Path $rtDir 'winfleet-runtime-1.0.0.info.json') '{"pwsh_version":"7.6.10","module_version":"1.29.380"}'

# Testschluessel ohne Passworteingabe: tools/release nimmt das Passwort aus der Umgebung, aber nur
# fuer Schluesseldateien im Temp-Ordner und nie fuer den eingebauten Haupt- oder Notfallschluessel.
$history = Join-Path $Keys 'veroeffentlicht.json'

Push-Location $Repo
try {
    Write-Host 'Tests ...'
    Invoke-Go @('test', './...')
    # Erst nach den Tests: Diese legen eigene Schluessel im Temp-Ordner an.
    $env:WINFLEET_TEST_KEY_PASS = 'h3-probe-' + [guid]::NewGuid().ToString('N')

    $hex = @{}
    foreach ($k in 'K1', 'K2', 'R', 'F') {
        $extra = @(); if ($k -eq 'R') { $extra = @('-reserve') }
        Invoke-Go (@('run', './tools/release', 'keygen') + $extra + @('-private', "$Keys\$k.wfkey", '-public', "$Keys\$k.pub"))
        $hex[$k] = (Get-Content "$Keys\$k.pub").Trim()
    }

    function Build-Release([string]$Version, [string[]]$Extra = @()) {
        $out = Join-Path $Rel $Version
        Invoke-Go (@('run', './tools/release', 'build', '-version', $Version, '-min-version', '0.9.0', '-skip-tests',
                '-test-key', $hex.K1, '-test-reserve', $hex.R,
                '-runtime-zip', (Join-Path $rtDir 'winfleet-runtime-1.0.0.zip'), '-out', $out, '-notes', 'VM-Probe H3') + $Extra)
        return $out
    }
    function Publish-Release([string]$Dir, [string]$Key) {
        $v = Split-Path -Leaf $Dir
        $out = Join-Path $Pub $v
        Invoke-Go @('run', './tools/release', 'publish', '-key', "$Keys\$Key.wfkey", '-pub', $hex[$Key], '-channel', 'vorschau',
            '-out', $out, '-history', $history, '-base-url', 'https://vmprobe.invalid/%s/', '-yes', $Dir)
        return $out
    }
    function Sign-Release([string]$Dir, [string]$Key) {
        Invoke-Go @('run', './tools/release', 'sign', '-key', "$Keys\$Key.wfkey", '-pub', $hex[$Key], '-yes', $Dir)
    }

    # Reihenfolge nach Version: Der Verlauf von publish geht nie rueckwaerts, und die Kanaldatei
    # von 0.9.89 muss die aelteste sein (Warnung "aelter als die zuletzt gesehene").
    $d = Build-Release '0.9.89'; $p = Publish-Release $d 'K1'
    Copy-Item $p (Join-Path $Bundle 'quelle-alt') -Recurse
    Copy-Item (Join-Path $p 'winfleet-0.9.89.zip') (Join-Path $Bundle 'pakete')

    $d = Build-Release '0.9.90'; Sign-Release $d 'K1'
    Copy-Item (Join-Path $d 'winfleet-server.exe') $Bundle

    $d = Build-Release '0.9.91'; $p = Publish-Release $d 'K1'
    Copy-Item $p (Join-Path $Bundle 'quelle') -Recurse

    $d = Build-Release '0.9.92' @('-no-runtime-package', '-broken-server-for-test'); $p = Publish-Release $d 'K1'
    Copy-Item (Join-Path $p 'winfleet-0.9.92.zip') (Join-Path $Bundle 'pakete')

    $d = Build-Release '0.9.93' @('-no-runtime-package'); $p = Publish-Release $d 'F'
    Copy-Item $p (Join-Path $Bundle 'quelle-fremd') -Recurse
    Copy-Item (Join-Path $p 'winfleet-0.9.93.zip') (Join-Path $Bundle 'pakete')

    # Schluesselwechsel K1 -> K2, signiert mit R, im Paket 0.9.94; dieses ist mit K2 signiert.
    # Das Laufzeitpaket kommt mit: Sein abgelegtes Manifest ist mit K1 signiert und gilt nach dem
    # Wechsel nicht mehr; publish signiert es mit K2 neu, der Server ersetzt das alte.
    $d = Build-Release '0.9.94'
    'ja' | & go run ./tools/release keychange -reserve-key "$Keys\R.wfkey" -reserve-pub $hex.R -old-pub $hex.K1 -new-pub $hex.K2 `
        -seq 1 -notes 'VM-Probe H1' -out $d | Out-Host
    if ($LASTEXITCODE -ne 0) { throw 'keychange fehlgeschlagen' }
    $p = Publish-Release $d 'K2'
    Copy-Item (Join-Path $p 'winfleet-0.9.94.zip') (Join-Path $Bundle 'pakete')

    $d = Build-Release '0.9.95' @('-no-runtime-package'); Sign-Release $d 'K1'
    $d = Build-Release '0.9.96' @('-no-runtime-package', '-broken-for-test'); Sign-Release $d 'K2'
    $d = Build-Release '0.9.97' @('-no-runtime-package'); Sign-Release $d 'K2'
    foreach ($v in '0.9.95', '0.9.96', '0.9.97') {
        $dst = Join-Path $Bundle "releases\$v"
        New-Item -ItemType Directory -Path $dst | Out-Null
        Get-ChildItem (Join-Path $Rel $v) -File | Where-Object { $_.Name -notlike 'winfleet-server*' -and $_.Name -notin 'winfleet-release.exe', 'winfleet-restore.exe' } |
            Copy-Item -Destination $dst
    }
    [ordered]@{ K1 = $hex.K1; K2 = $hex.K2; R = $hex.R; F = $hex.F } | ConvertTo-Json | Set-Content (Join-Path $Bundle 'schluessel.json') -Encoding ascii
} finally {
    Pop-Location
    Remove-Item Env:\WINFLEET_TEST_KEY_PASS -ErrorAction SilentlyContinue
    if (Test-Path $Keys) { Remove-Item $Keys -Recurse -Force }
}

& (Join-Path $Repo 'installer\Build-Msi.ps1') -Release (Join-Path $Rel '0.9.90') -Out (Join-Path $Bundle 'winfleet-agent-0.9.90.msi')
Copy-Item (Join-Path $VmTest 'Test-H3.ps1') $Bundle

$zip = Join-Path $Dist 'winfleet-h3.zip'
Compress-Archive -Path (Join-Path $Bundle '*') -DestinationPath $zip -CompressionLevel Fastest
Write-Host "Paket: $zip"
Write-Host "SHA256: $((Get-FileHash $zip -Algorithm SHA256).Hash)"
