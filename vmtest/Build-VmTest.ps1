# Baut auf dem Entwicklungsrechner das Paket fuer die Test-VM: dist/vmtest/winfleet-vmtest.zip.
# Inhalt: winfleet-agent.exe, winfleet-server.exe, runtime\winfleet-runtime-<Version>.zip, Test-M2.ps1, Test-M3.ps1.
# Das Laufzeitpaket muss vorher mit tools/runtime gebaut sein (dist/runtime).
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3.0

$VmTest = Split-Path -Parent $MyInvocation.MyCommand.Path
$Repo = Split-Path -Parent $VmTest
$Dist = Join-Path $Repo 'dist\vmtest'
$Bundle = Join-Path $Dist 'bundle'
$Scripts = @('Test-M2.ps1', 'Test-M3.ps1', 'Test-M5.ps1', 'Test-M6.ps1', 'Test-M7.ps1')

# PowerShell 5.1 liest Dateien ohne BOM als ANSI, also duerfen die Skripte nur ASCII enthalten.
foreach ($name in $Scripts + 'Build-VmTest.ps1') {
    $bytes = [IO.File]::ReadAllBytes((Join-Path $VmTest $name))
    if (@($bytes | Where-Object { $_ -gt 127 }).Count -gt 0) { throw "$name enthaelt Nicht-ASCII-Zeichen." }
}

$pin = Get-Content (Join-Path $Repo 'internal\agent\runtimepin\runtime.json') -Raw | ConvertFrom-Json
$runtimeZip = Join-Path $Repo "dist\runtime\winfleet-runtime-$($pin.version).zip"
if (-not (Test-Path $runtimeZip)) { throw "Laufzeitpaket fehlt: $runtimeZip (erst go run ./tools/runtime)" }

if (Test-Path $Dist) { Remove-Item $Dist -Recurse -Force }
New-Item -ItemType Directory -Path (Join-Path $Bundle 'runtime') | Out-Null

$goCommand = Get-Command go -ErrorAction SilentlyContinue
$go = if ($goCommand) { $goCommand.Source } else { 'C:\Program Files\Go\bin\go.exe' }
$env:GOOS = 'windows'; $env:GOARCH = 'amd64'; $env:CGO_ENABLED = '0'
Push-Location $Repo
try {
    foreach ($p in 'winfleet-agent', 'winfleet-server') {
        & $go build -trimpath -o (Join-Path $Bundle "$p.exe") "./cmd/$p"
        if ($LASTEXITCODE -ne 0) { throw "go build $p fehlgeschlagen" }
    }
} finally { Pop-Location }

Copy-Item $runtimeZip (Join-Path $Bundle 'runtime')
foreach ($name in $Scripts) { Copy-Item (Join-Path $VmTest $name) $Bundle }

$zip = Join-Path $Dist 'winfleet-vmtest.zip'
Compress-Archive -Path (Join-Path $Bundle '*') -DestinationPath $zip
Write-Host "Paket: $zip"
Write-Host "SHA256: $((Get-FileHash $zip -Algorithm SHA256).Hash)"
