# Baut auf dem Entwicklungsrechner das Paket fuer die grosse Probe von B2 (Sicherungslauf mit
# Server und Agent-Dienst): dist/vmtest-b2lauf/winfleet-b2lauf.zip. Alles darin ist ein Test-Build
# mit eigenem Testschluessel (Build-Tag releasetestkey); der echte Release-Schluessel wird nie
# gebraucht, und nichts davon gehoert auf echte PCs oder den Pilot-Server.
#
# Inhalt:
#   winfleet-server.exe          Server 0.10.90
#   winfleet-server-alt.exe      Server mit dem Stand von 0.10.0 als 0.10.89 (Phase oldserver)
#   webprobe.exe                 liest und bedient das Webinterface (Phasen progress, cancel, software)
#   deinstaller.exe, probe.msi   Programme zum Entfernen (Phase software)
#   winfleet-agent-0.10.90.msi   Agent 0.10.90; ein Agent-Update wartet nur 1 Minute auf die Sicherung (I7),
#                                ein Deinstaller hoechstens 2 Minuten (E40)
#   releases\0.10.90             Agent 0.10.90 mit Laufzeitpaket (fuer den Import)
#   releases\0.10.91             Agent 0.10.91 (Agent-Update waehrend einer Sicherung)
#   winfleet-restore.exe         liest das Repository ohne Server (Phase restore, B5)
#   Test-B2Lauf.ps1, Test-B5NeuerPC.ps1 (zweite VM, kommt mit -Phase handover dorthin)
#   Test-B6.ps1                  VMs sichern und auf einem anderen Hyper-V-Host starten
#
# -SkipTests nur, wenn alle Tests unmittelbar vorher mit demselben Code liefen.
#Requires -Version 7.0
param([switch]$SkipTests)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3.0

$VmTest = Split-Path -Parent $MyInvocation.MyCommand.Path
$Repo = Split-Path -Parent $VmTest
$Dist = Join-Path $Repo 'dist\vmtest-b2lauf'
$Bundle = Join-Path $Dist 'bundle'
$Rel = Join-Path $Dist 'releases'
$Keys = Join-Path ([IO.Path]::GetTempPath()) 'winfleet-b2lauf-testkeys'
$Old = Join-Path ([IO.Path]::GetTempPath()) 'winfleet-b2lauf-0.10.0'

foreach ($name in 'Test-B6.ps1', 'Test-B2Lauf.ps1', 'Test-B5NeuerPC.ps1', 'Build-B2Lauf.ps1') {
    $bytes = [IO.File]::ReadAllBytes((Join-Path $VmTest $name))
    if (@($bytes | Where-Object { $_ -gt 127 }).Count -gt 0) { throw "$name enthaelt Nicht-ASCII-Zeichen." }
}

function Invoke-Go([string[]]$Arguments) {
    & go @Arguments | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "go $($Arguments -join ' ') fehlgeschlagen" }
}

# Nur Eigenes entfernen; anderes im Ordner bleibt liegen.
foreach ($p in $Bundle, $Rel, (Join-Path $Dist 'winfleet-b2lauf.zip')) { if (Test-Path $p) { Remove-Item $p -Recurse -Force } }
if (Test-Path $Keys) { Remove-Item $Keys -Recurse -Force }
New-Item -ItemType Directory -Path $Bundle, $Rel, $Keys, (Join-Path $Bundle 'releases') | Out-Null

Push-Location $Repo
try {
    if (-not $SkipTests) {
        Write-Host 'Tests ...'
        Invoke-Go @('test', './...')
    }
    # Erst nach den Tests: Diese legen eigene Schluessel im Temp-Ordner an. tools/release nimmt
    # das Passwort aus der Umgebung nur fuer Schluesseldateien im Temp-Ordner.
    $env:WINFLEET_TEST_KEY_PASS = 'b2-probe-' + [guid]::NewGuid().ToString('N')
    $hex = @{}
    foreach ($k in 'K1', 'R') {
        $extra = @(); if ($k -eq 'R') { $extra = @('-reserve') }
        Invoke-Go (@('run', './tools/release', 'keygen') + $extra + @('-private', "$Keys\$k.wfkey", '-public', "$Keys\$k.pub"))
        $hex[$k] = (Get-Content "$Keys\$k.pub").Trim()
    }
    foreach ($v in '0.10.90', '0.10.91') {
        $out = Join-Path $Rel $v
        $extra = @()
        if ($v -eq '0.10.91') { $extra = @('-no-runtime-package') }
        Invoke-Go (@('run', './tools/release', 'build', '-version', $v, '-min-version', '0.9.0', '-skip-tests',
                '-test-key', $hex.K1, '-test-reserve', $hex.R, '-backup-grace-for-test', '1m', '-remove-limit-for-test', '2m',
                '-out', $out, '-notes', 'VM-Probe B2') + $extra)
        Invoke-Go @('run', './tools/release', 'sign', '-key', "$Keys\K1.wfkey", '-pub', $hex.K1, '-yes', $out)
        $dst = Join-Path $Bundle "releases\$v"
        New-Item -ItemType Directory -Path $dst | Out-Null
        Get-ChildItem $out -File | Where-Object { $_.Name -notlike 'winfleet-server*' -and $_.Name -notin 'winfleet-release.exe', 'winfleet-restore.exe' -and $_.Name -notlike '*.msi' } |
            Copy-Item -Destination $dst
    }
    Copy-Item (Join-Path $Rel '0.10.90\winfleet-server.exe') $Bundle
    $env:CGO_ENABLED = '0'
    # Der Server von 0.10.0, aus einem eigenen Arbeitsordner; der Arbeitsstand hier bleibt unberuehrt.
    & git worktree add --detach $Old 4dca1c9 | Out-Host
    if ($LASTEXITCODE -ne 0) { throw 'git worktree add fehlgeschlagen' }
    $ld = "-s -w -X main.Version=0.10.89 -X github.com/Schlotti73/WinFleet/internal/agent/trust.TestKey=$($hex.K1) -X github.com/Schlotti73/WinFleet/internal/agent/trust.TestReserveKey=$($hex.R)"
    Invoke-Go @('-C', $Old, 'build', '-trimpath', '-tags', 'releasetestkey', '-ldflags', $ld, '-o', (Join-Path $Bundle 'winfleet-server-alt.exe'), './cmd/winfleet-server')
    Invoke-Go @('build', '-trimpath', '-o', (Join-Path $Bundle 'webprobe.exe'), './vmtest/webprobe')
    Invoke-Go @('build', '-trimpath', '-o', (Join-Path $Bundle 'winfleet-restore.exe'), './cmd/winfleet-restore')
    Invoke-Go @('build', '-trimpath', '-o', (Join-Path $Bundle 'deinstaller.exe'), './vmtest/deinstaller')
    & dotnet tool restore | Out-Null
    & dotnet wix build vmtest\deinstaller\probe.wxs -arch x64 -d "File=$(Join-Path $Bundle 'deinstaller.exe')" -pdbtype none -o (Join-Path $Bundle 'probe.msi')
    if ($LASTEXITCODE -ne 0) { throw 'probe.msi nicht gebaut' }
} finally {
    if (Test-Path $Old) { & git worktree remove --force $Old | Out-Host }
    Pop-Location
    Remove-Item Env:\WINFLEET_TEST_KEY_PASS -ErrorAction SilentlyContinue
    if (Test-Path $Keys) { Remove-Item $Keys -Recurse -Force }
}

& (Join-Path $Repo 'installer\Build-Msi.ps1') -Release (Join-Path $Rel '0.10.90') -Out (Join-Path $Bundle 'winfleet-agent-0.10.90.msi')
Copy-Item (Join-Path $VmTest 'Test-B6.ps1'), (Join-Path $VmTest 'Test-B2Lauf.ps1'), (Join-Path $VmTest 'Test-B5NeuerPC.ps1') $Bundle

$zip = Join-Path $Dist 'winfleet-b2lauf.zip'
Compress-Archive -Path (Join-Path $Bundle '*') -DestinationPath $zip -CompressionLevel Fastest
Write-Host "Paket: $zip"
Write-Host "SHA256: $((Get-FileHash $zip -Algorithm SHA256).Hash)"
