# Baut das MSI des Agents aus einem Release-Ordner von tools/release (M8).
#
#   .\installer\Build-Msi.ps1 -Release dist\release\0.8.0
#
# Das MSI enthaelt die Agent-Datei des Releases und das Laufzeitpaket, das sie nennt, damit
# ein PC auch vor dem ersten Serverkontakt arbeiten kann. Ergebnis: <Release>\winfleet-agent-<Version>.msi.
# WiX 5.0.2 kommt als lokales dotnet-Werkzeug (dotnet-tools.json), die Util-Erweiterung in .wix.
param(
    [Parameter(Mandatory)][string]$Release,
    [string]$Out = ''
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3.0

$Repo = Split-Path -Parent $PSScriptRoot
$Release = (Resolve-Path $Release).Path
$agent = Join-Path $Release 'winfleet-agent.exe'
if (-not (Test-Path $agent)) { throw "winfleet-agent.exe fehlt in $Release" }

# Version und Laufzeitpaket meldet die Datei selbst.
$sc = & $agent selfcheck | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw 'selfcheck fehlgeschlagen' }
$version = $sc.version
$rtName = "winfleet-runtime-$($sc.runtime.version).zip"
$rtZip = Join-Path $Release $rtName
if (-not (Test-Path $rtZip)) { $rtZip = Join-Path $Repo "dist\runtime\$rtName" }
if (-not (Test-Path $rtZip)) { throw "Laufzeitpaket $rtName weder im Release-Ordner noch in dist\runtime" }
$sum = (Get-FileHash $rtZip -Algorithm SHA256).Hash.ToLowerInvariant()
if ($sum -ne $sc.runtime.zip_sha256) { throw "$rtName passt nicht zum Pin der Agent-Datei ($sum statt $($sc.runtime.zip_sha256))" }
if ($sc.test_build) { Write-Warning 'Test-Build: dieses MSI gehoert nie auf echte PCs.' }

if (-not $Out) { $Out = Join-Path $Release "winfleet-agent-$version.msi" }
$caOut = $null
Push-Location $Repo
try {
    & dotnet tool restore | Out-Null
    if (-not (Test-Path '.wix\extensions\WixToolset.Util.wixext\5.0.2')) {
        & dotnet wix extension add WixToolset.Util.wixext/5.0.2
        if ($LASTEXITCODE -ne 0) { throw 'WiX-Erweiterung nicht geladen' }
    }
    # Aktion fuer die Beitrittsdaten (C#, WiX DTF). Eigener Ausgabeordner je Build.
    $caOut = Join-Path ([IO.Path]::GetTempPath()) "winfleet-enrollaction-$PID"
    & dotnet build installer\EnrollAction\EnrollAction.csproj -c Release -p:Platform=x64 -o $caOut --nologo -v q | Out-Host
    if ($LASTEXITCODE -ne 0) { throw 'EnrollAction nicht gebaut' }
    $enrollCa = Join-Path $caOut 'WinFleet.EnrollAction.CA.dll'
    & dotnet wix build installer\winfleet-agent.wxs -arch x64 -ext WixToolset.Util.wixext `
        -d "Version=$version" -d "AgentExe=$agent" -d "RuntimeZip=$rtZip" -d "RuntimeName=$rtName" -d "EnrollAction=$enrollCa" -o $Out
    if ($LASTEXITCODE -ne 0) { throw 'wix build fehlgeschlagen' }
} finally {
    Pop-Location
    if ($caOut) { Remove-Item $caOut -Recurse -Force -ErrorAction SilentlyContinue }
}
Remove-Item ([IO.Path]::ChangeExtension($Out, '.wixpdb')) -ErrorAction SilentlyContinue
Write-Host "MSI: $Out"
Write-Host "SHA256: $((Get-FileHash $Out -Algorithm SHA256).Hash)"
