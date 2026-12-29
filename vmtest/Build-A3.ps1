# Baut auf dem Entwicklungsrechner das Paket fuer die Probe von A3 (Symbol im Infobereich):
# dist/vmtest-a3/winfleet-a3.zip. Alles darin ist ein Test-Build mit eigenem Testschluessel
# (Build-Tag releasetestkey); der echte Release-Schluessel wird nie gebraucht, und nichts davon
# gehoert auf echte PCs oder den Pilot-Server.
#
# Inhalt:
#   winfleet-server.exe        Server 0.10.90
#   winfleet-agent-0.10.2.msi  Agent mit dem Stand von 0.10.2: Das Update auf 0.10.90 laeuft mit
#                              dessen Waechter, wie spaeter auf den echten PCs
#   releases\0.10.2, 0.10.90   alter und neuer Agent
#   releases\0.10.91           Agent, der nie den Server erreicht (Ruecksprung)
#   releases\0.10.92           noch ein guter Agent (Update bei laufendem Symbol)
#   trayprobe.exe              liest das Fenster des Symbols
#   Test-A3.ps1, Test-B2Lauf.ps1 (dessen Hilfen)
#
# -SkipTests nur, wenn alle Tests unmittelbar vorher mit demselben Code liefen.
#Requires -Version 7.0
param([switch]$SkipTests)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3.0

$VmTest = Split-Path -Parent $MyInvocation.MyCommand.Path
$Repo = Split-Path -Parent $VmTest
$Dist = Join-Path $Repo 'dist\vmtest-a3'
$Bundle = Join-Path $Dist 'bundle'
$Rel = Join-Path $Dist 'releases'
$Keys = Join-Path ([IO.Path]::GetTempPath()) 'winfleet-a3-testkeys'
$Old = Join-Path ([IO.Path]::GetTempPath()) 'winfleet-a3-0.10.2'
$OldCommit = '4fe4e36' # Release 0.10.2

foreach ($name in 'Test-A3.ps1', 'Test-B2Lauf.ps1', 'Build-A3.ps1') {
    $bytes = [IO.File]::ReadAllBytes((Join-Path $VmTest $name))
    if (@($bytes | Where-Object { $_ -gt 127 }).Count -gt 0) { throw "$name enthaelt Nicht-ASCII-Zeichen." }
}

function Invoke-Go([string[]]$Arguments) {
    & go @Arguments | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "go $($Arguments -join ' ') fehlgeschlagen" }
}

# Nur Eigenes entfernen; anderes im Ordner bleibt liegen.
foreach ($p in $Bundle, $Rel, (Join-Path $Dist 'winfleet-a3.zip')) { if (Test-Path $p) { Remove-Item $p -Recurse -Force } }
if (Test-Path $Keys) { Remove-Item $Keys -Recurse -Force }
New-Item -ItemType Directory -Path $Bundle, $Rel, $Keys, (Join-Path $Bundle 'releases') | Out-Null
$pin = Get-Content (Join-Path $Repo 'internal\agent\runtimepin\runtime.json') -Raw | ConvertFrom-Json
$zipRuntime = Join-Path $Repo "dist\runtime\winfleet-runtime-$($pin.version).zip"

Push-Location $Repo
try {
    if (-not $SkipTests) {
        Write-Host 'Tests ...'
        Invoke-Go @('test', './...')
    }
    # Erst nach den Tests: Diese legen eigene Schluessel im Temp-Ordner an. tools/release nimmt
    # das Passwort aus der Umgebung nur fuer Schluesseldateien im Temp-Ordner.
    $env:WINFLEET_TEST_KEY_PASS = 'a3-probe-' + [guid]::NewGuid().ToString('N')
    $hex = @{}
    foreach ($k in 'K1', 'R') {
        $extra = @(); if ($k -eq 'R') { $extra = @('-reserve') }
        Invoke-Go (@('run', './tools/release', 'keygen') + $extra + @('-private', "$Keys\$k.wfkey", '-public', "$Keys\$k.pub"))
        $hex[$k] = (Get-Content "$Keys\$k.pub").Trim()
    }
    # Der Agent von 0.10.2 kommt aus einem eigenen Arbeitsordner; der Arbeitsstand hier bleibt unberuehrt.
    & git worktree add --detach $Old $OldCommit | Out-Host
    if ($LASTEXITCODE -ne 0) { throw 'git worktree add fehlgeschlagen' }
    foreach ($v in '0.10.2', '0.10.90', '0.10.91', '0.10.92') {
        $out = Join-Path $Rel $v
        $from = @(); if ($v -eq '0.10.2') { $from = @('-C', $Old) }
        $extra = @('-no-runtime-package')
        if ($v -eq '0.10.2') { $extra = @() }
        if ($v -eq '0.10.91') { $extra += '-broken-for-test' }
        Invoke-Go ($from + @('run', './tools/release', 'build', '-version', $v, '-min-version', '0.9.0', '-skip-tests', '-runtime-zip', $zipRuntime,
                '-test-key', $hex.K1, '-test-reserve', $hex.R, '-out', $out, '-notes', 'VM-Probe A3') + $extra)
        Invoke-Go @('run', './tools/release', 'sign', '-key', "$Keys\K1.wfkey", '-pub', $hex.K1, '-yes', $out)
        $dst = Join-Path $Bundle "releases\$v"
        New-Item -ItemType Directory -Path $dst | Out-Null
        Get-ChildItem $out -File | Where-Object { $_.Name -notlike 'winfleet-server*' -and $_.Name -notin 'winfleet-release.exe', 'winfleet-restore.exe' -and $_.Name -notlike '*.msi' } |
            Copy-Item -Destination $dst
    }
    Copy-Item (Join-Path $Rel '0.10.90\winfleet-server.exe') $Bundle
    $env:CGO_ENABLED = '0'
    Invoke-Go @('build', '-trimpath', '-o', (Join-Path $Bundle 'trayprobe.exe'), './vmtest/trayprobe')
} finally {
    if (Test-Path $Old) { & git worktree remove --force $Old | Out-Host }
    Pop-Location
    Remove-Item Env:\WINFLEET_TEST_KEY_PASS -ErrorAction SilentlyContinue
    if (Test-Path $Keys) { Remove-Item $Keys -Recurse -Force }
}

& (Join-Path $Repo 'installer\Build-Msi.ps1') -Release (Join-Path $Rel '0.10.2') -Out (Join-Path $Bundle 'winfleet-agent-0.10.2.msi')
Copy-Item (Join-Path $VmTest 'Test-A3.ps1'), (Join-Path $VmTest 'Test-B2Lauf.ps1') $Bundle

$zip = Join-Path $Dist 'winfleet-a3.zip'
Compress-Archive -Path (Join-Path $Bundle '*') -DestinationPath $zip -CompressionLevel Fastest
Write-Host "Paket: $zip"
Write-Host "SHA256: $((Get-FileHash $zip -Algorithm SHA256).Hash)"
