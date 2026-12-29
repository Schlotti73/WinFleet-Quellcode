# Baut ein Laufzeitpaket aus geprueften Quellen (M8, E3, E4):
#   1. PowerShell als portables ZIP in fester Version von GitHub laden, gegen hashes.sha256
#      des Releases pruefen, entpacken und die Microsoft-Signatur von pwsh.exe pruefen.
#   2. Microsoft.WinGet.Client in fester Version aus der PowerShell Gallery speichern und jede
#      signierbare Datei pruefen (Microsoft; Newtonsoft.Json.dll auch .NET Foundation), wie
#      Import-WinFleetModule im Agent.
#   3. go run ./tools/runtime: Pruefsummen-Manifest und reproduzierbares ZIP, Pin fuer den Agent.
# Signiert wird danach mit tools/release (build, dann sign auf dem Offline-Rechner).
#
#   .\tools\runtime\Fetch-Runtime.ps1 -Version 1.0.1 [-PwshVersion 7.6.10] [-ModuleVersion 1.29.380] [-NoPin]
param(
    [Parameter(Mandatory)][string]$Version,
    [string]$PwshVersion = '7.6.10',
    [string]$ModuleVersion = '1.29.380',
    # Pin in internal/agent/runtimepin/runtime.json nicht ueberschreiben (Testpakete).
    [switch]$NoPin
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3.0

foreach ($v in $Version, $PwshVersion, $ModuleVersion) {
    if ($v -notmatch '^\d+\.\d+\.\d+$') { throw "Ungueltige Version: $v" }
}
$Repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$Work = Join-Path $Repo "dist\runtime-src\$Version"
if (Test-Path $Work) { Remove-Item $Work -Recurse -Force }
New-Item -ItemType Directory -Path $Work | Out-Null

function Get-Org($Certificate) {
    $o = $Certificate.SubjectName.Format($true) -split "`r?`n" | Where-Object { $_ -like 'O=*' } | Select-Object -First 1
    if (-not $o) { return '' }
    return $o.Substring(2)
}

# 1. PowerShell
$base = "https://github.com/PowerShell/PowerShell/releases/download/v$PwshVersion"
$zipName = "PowerShell-$PwshVersion-win-x64.zip"
$pwshZip = Join-Path $Work $zipName
$hashFile = Join-Path $Work 'hashes.sha256'
Invoke-WebRequest -UseBasicParsing -Uri "$base/$zipName" -OutFile $pwshZip
Invoke-WebRequest -UseBasicParsing -Uri "$base/hashes.sha256" -OutFile $hashFile
$line = @(Get-Content $hashFile | Where-Object { $_ -match [regex]::Escape($zipName) + '$' })
if ($line.Count -ne 1) { throw "Pruefsumme fuer $zipName nicht eindeutig in hashes.sha256" }
$expected = ($line[0] -split '\s+')[0].Trim('*').ToUpperInvariant()
$actual = (Get-FileHash $pwshZip -Algorithm SHA256).Hash
if ($actual -ne $expected) { throw "Pruefsumme von $zipName falsch: $actual statt $expected" }
$pwshDir = Join-Path $Work 'pwsh'
Expand-Archive -Path $pwshZip -DestinationPath $pwshDir
$sig = Get-AuthenticodeSignature (Join-Path $pwshDir 'pwsh.exe')
if ($sig.Status -ne 'Valid' -or (Get-Org $sig.SignerCertificate) -ne 'Microsoft Corporation') {
    throw "pwsh.exe nicht gueltig von Microsoft signiert: $($sig.Status)"
}
Write-Host "PowerShell $PwshVersion geprueft (SHA256 $actual, pwsh.exe signiert von Microsoft)"

# 2. Modul
$saved = Join-Path $Work 'saved'
New-Item -ItemType Directory -Path $saved | Out-Null
Save-Module -Name Microsoft.WinGet.Client -RequiredVersion $ModuleVersion -Repository PSGallery -Path $saved -Force
$moduleDir = Join-Path $saved "Microsoft.WinGet.Client\$ModuleVersion"
$allowed = @{ '*' = @('Microsoft Corporation'); 'Newtonsoft.Json.dll' = @('Microsoft Corporation', 'Json.NET (.NET Foundation)') }
$files = @(Get-ChildItem -LiteralPath $moduleDir -Recurse -File |
    Where-Object { $_.Extension -notin '.xml', '.txt' -and $_.FullName -notmatch '\\net48\\' })
if ($files.Count -eq 0) { throw 'Keine Moduldateien gefunden' }
foreach ($f in $files) {
    $s = Get-AuthenticodeSignature -LiteralPath $f.FullName
    $ok = $allowed['*']
    if ($allowed.ContainsKey($f.Name)) { $ok = $allowed[$f.Name] }
    if ($s.Status -ne 'Valid' -or (Get-Org $s.SignerCertificate) -notin $ok) {
        throw "Moduldatei nicht gueltig signiert: $($f.FullName.Substring($moduleDir.Length)) [$($s.Status)]"
    }
}
Write-Host "Modul $ModuleVersion geprueft ($($files.Count) signierte Dateien)"

# 3. Paket bauen
$pin = if ($NoPin) { '' } else { 'internal/agent/runtimepin/runtime.json' }
Push-Location $Repo
try {
    & go run ./tools/runtime -pwsh $pwshDir -module $moduleDir -version $Version -pin $pin `
        -pwsh-version $PwshVersion -module-version $ModuleVersion
    if ($LASTEXITCODE -ne 0) { throw 'tools/runtime fehlgeschlagen' }
} finally { Pop-Location }
Remove-Item $Work -Recurse -Force
