# Baut auf dem Entwicklungsrechner das Paket fuer die Test-VM: spike/dist/winupd-spike.zip.
# Veraendert auf diesem Rechner nichts ausser dem Ordner spike/dist.
param(
    [string]$ModuleVersion = '1.29.380',
    # Stufe 2: portables PowerShell 7 (LTS) mitliefern, Pruefsumme und Signatur werden geprueft.
    [switch]$WithPwsh,
    [string]$PwshVersion = '7.6.10'
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3.0

$Spike = Split-Path -Parent $MyInvocation.MyCommand.Path
$Dist = Join-Path $Spike 'dist'
$Bundle = Join-Path $Dist 'bundle'
$Scripts = 'Invoke-SpikeMatrix.ps1', 'Json-Probe.ps1', 'Start-Spike.ps1', 'Collect-SpikeResults.ps1'

# PowerShell 5.1 liest Dateien ohne BOM als ANSI, also duerfen die Skripte nur ASCII enthalten.
foreach ($name in $Scripts + 'Build-SpikeBundle.ps1') {
    $bytes = [IO.File]::ReadAllBytes((Join-Path $Spike $name))
    if (@($bytes | Where-Object { $_ -gt 127 }).Count -gt 0) { throw "$name enthaelt Nicht-ASCII-Zeichen." }
}

if (Test-Path $Dist) { Remove-Item $Dist -Recurse -Force }
New-Item -ItemType Directory -Path $Bundle | Out-Null

$goCommand = Get-Command go -ErrorAction SilentlyContinue
$go = if ($goCommand) { $goCommand.Source } else { 'C:\Program Files\Go\bin\go.exe' }
$env:GOOS = 'windows'; $env:GOARCH = 'amd64'; $env:CGO_ENABLED = '0'
& $go build -trimpath -o (Join-Path $Bundle 'testsvc.exe') ./spike/testsvc
if ($LASTEXITCODE -ne 0) { throw 'go build fehlgeschlagen' }

foreach ($name in $Scripts) { Copy-Item (Join-Path $Spike $name) $Bundle }

$saved = Join-Path $Dist 'saved'
New-Item -ItemType Directory -Path $saved | Out-Null
Save-Module -Name Microsoft.WinGet.Client -RequiredVersion $ModuleVersion -Repository PSGallery -Path $saved -Force
Move-Item (Join-Path $saved "Microsoft.WinGet.Client\$ModuleVersion") (Join-Path $Bundle 'module')
Remove-Item $saved -Recurse -Force

if ($WithPwsh) {
    if ($PwshVersion -notmatch '^\d+\.\d+\.\d+$') { throw "Ungueltige Version: $PwshVersion" }
    $download = Join-Path $Dist 'download'
    New-Item -ItemType Directory -Path $download | Out-Null
    $base = "https://github.com/PowerShell/PowerShell/releases/download/v$PwshVersion"
    $zipName = "PowerShell-$PwshVersion-win-x64.zip"
    $pwshZip = Join-Path $download $zipName
    $hashFile = Join-Path $download 'hashes.sha256'
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    Invoke-WebRequest -UseBasicParsing -Uri "$base/$zipName" -OutFile $pwshZip
    Invoke-WebRequest -UseBasicParsing -Uri "$base/hashes.sha256" -OutFile $hashFile
    $line = @(Get-Content $hashFile | Where-Object { $_ -match [regex]::Escape($zipName) + '$' })
    if ($line.Count -ne 1) { throw "Pruefsumme fuer $zipName nicht eindeutig in hashes.sha256" }
    $expected = ($line[0] -split '\s+')[0].Trim('*').ToUpperInvariant()
    $actual = (Get-FileHash $pwshZip -Algorithm SHA256).Hash
    if ($actual -ne $expected) { throw "Pruefsumme falsch: $actual statt $expected" }
    $pwshDir = Join-Path $Bundle 'pwsh'
    Expand-Archive -Path $pwshZip -DestinationPath $pwshDir
    $sig = Get-AuthenticodeSignature (Join-Path $pwshDir 'pwsh.exe')
    if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') { throw "pwsh.exe nicht gueltig von Microsoft signiert: $($sig.Status)" }
    Remove-Item $download -Recurse -Force
    Write-Host "PowerShell $PwshVersion geprueft (SHA256 $actual)"
}

$zip = Join-Path $Dist 'winupd-spike.zip'
Compress-Archive -Path (Join-Path $Bundle '*') -DestinationPath $zip
Write-Host "Paket: $zip"
Write-Host "SHA256: $((Get-FileHash $zip -Algorithm SHA256).Hash)"
