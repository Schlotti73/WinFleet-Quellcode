# Baut auf dem Entwicklungsrechner das Paket fuer die VSS-Probe von B2:
# dist/vmtest-b2/winfleet-b2.zip mit vss.test.exe und Test-B2.ps1.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3.0

$VmTest = Split-Path -Parent $MyInvocation.MyCommand.Path
$Repo = Split-Path -Parent $VmTest
$Dist = Join-Path $Repo 'dist\vmtest-b2'
$Bundle = Join-Path $Dist 'bundle'

foreach ($name in 'Test-B2.ps1', 'Build-B2.ps1') {
    $bytes = [IO.File]::ReadAllBytes((Join-Path $VmTest $name))
    if (@($bytes | Where-Object { $_ -gt 127 }).Count -gt 0) { throw "$name enthaelt Nicht-ASCII-Zeichen." }
}

if (Test-Path $Dist) { Remove-Item $Dist -Recurse -Force }
New-Item -ItemType Directory -Path $Bundle | Out-Null

$goCommand = Get-Command go -ErrorAction SilentlyContinue
$go = if ($goCommand) { $goCommand.Source } else { 'C:\Program Files\Go\bin\go.exe' }
$env:GOOS = 'windows'; $env:GOARCH = 'amd64'; $env:CGO_ENABLED = '0'
Push-Location $Repo
try {
    & $go test -c -trimpath -o (Join-Path $Bundle 'vss.test.exe') ./internal/agent/vss
    if ($LASTEXITCODE -ne 0) { throw 'go test -c fehlgeschlagen' }
} finally { Pop-Location }
Copy-Item (Join-Path $VmTest 'Test-B2.ps1') $Bundle

$zip = Join-Path $Dist 'winfleet-b2.zip'
Compress-Archive -Path (Join-Path $Bundle '*') -DestinationPath $zip
Write-Host "Paket: $zip"
Write-Host "SHA256: $((Get-FileHash $zip -Algorithm SHA256).Hash)"
