# Prueft den JSON-Vertrag ueber stdin und stdout mit Nicht-ASCII-Zeichen.
# Variante "contract": Konsolen-Encoding setzen, wie im Skill winupd-powershell beschrieben.
# Variante "raw": Bytes direkt lesen und schreiben, unabhaengig von einer Konsole.
# Die Datei bleibt reines ASCII, weil PowerShell 5.1 Dateien ohne BOM als ANSI liest.
param(
    [ValidateSet('contract', 'raw')]
    [string]$Variant = 'contract'
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3.0

$utf8 = New-Object System.Text.UTF8Encoding($false)

function Write-Result($Data) {
    $json = $Data | ConvertTo-Json -Depth 8 -Compress
    if ($Variant -eq 'raw') {
        $bytes = $utf8.GetBytes($json)
        $out = [Console]::OpenStandardOutput()
        $out.Write($bytes, 0, $bytes.Length)
        $out.Flush()
    } else {
        Write-Output $json
    }
}

try {
    if ($Variant -eq 'raw') {
        $reader = New-Object System.IO.StreamReader([Console]::OpenStandardInput(), $utf8)
        $text = $reader.ReadToEnd()
    } else {
        $OutputEncoding = [Console]::OutputEncoding = $utf8
        $text = [Console]::In.ReadToEnd()
    }
    $params = $text | ConvertFrom-Json
    Write-Result @{ ok = $true; variant = $Variant; echo = $params.text; user = [Security.Principal.WindowsIdentity]::GetCurrent().Name }
    exit 0
} catch {
    Write-Result @{ ok = $false; variant = $Variant; error = @{ message = $_.Exception.Message; type = $_.Exception.GetType().FullName } }
    exit 1
}
