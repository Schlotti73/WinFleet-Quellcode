# Liest Produktversion und eingebettete Dateien eines MSI, nur lesend (keine Installation).
#
#   .\installer\Read-MsiInfo.ps1 -Msi dist\release\0.9.0\winfleet-agent-0.9.0.msi
#
# Ausgabe als JSON: product_version und je Datei Name, Groesse und MD5 aus der Tabelle
# MsiFileHash. tools/release vergleicht das mit Agent-Datei und Laufzeitpaket des Releases,
# bevor es ein Setup-Manifest schreibt. MD5 dient nur dieser Abgleichpruefung; die
# Sicherheit liegt im signierten SHA-256 des ganzen MSI.
param([Parameter(Mandatory)][string]$Msi)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3.0

$path = (Resolve-Path $Msi).Path
$installer = New-Object -ComObject WindowsInstaller.Installer
$db = $installer.GetType().InvokeMember('OpenDatabase', 'InvokeMethod', $null, $installer, @($path, 0)) # 0 = nur lesen

function Get-Rows([string]$Sql) {
    $view = $db.GetType().InvokeMember('OpenView', 'InvokeMethod', $null, $db, @($Sql))
    $view.GetType().InvokeMember('Execute', 'InvokeMethod', $null, $view, $null) | Out-Null
    $rows = @()
    while ($true) {
        $rec = $view.GetType().InvokeMember('Fetch', 'InvokeMethod', $null, $view, $null)
        if ($null -eq $rec) { break }
        $n = $rec.GetType().InvokeMember('FieldCount', 'GetProperty', $null, $rec, $null)
        $row = @()
        for ($k = 1; $k -le $n; $k++) { $row += , $rec.GetType().InvokeMember('StringData', 'GetProperty', $null, $rec, @($k)) }
        $rows += , $row
    }
    $view.GetType().InvokeMember('Close', 'InvokeMethod', $null, $view, $null) | Out-Null
    return , $rows
}

$version = (Get-Rows "SELECT Value FROM Property WHERE Property='ProductVersion'") | ForEach-Object { $_[0] } | Select-Object -First 1
$hashes = @{}
foreach ($h in (Get-Rows 'SELECT File_, HashPart1, HashPart2, HashPart3, HashPart4 FROM MsiFileHash')) {
    $bytes = @()
    foreach ($part in $h[1..4]) { $bytes += [BitConverter]::GetBytes([int32]$part) }
    $hashes[$h[0]] = -join ($bytes | ForEach-Object { $_.ToString('x2') })
}
$files = @()
foreach ($f in (Get-Rows 'SELECT File, FileName, FileSize FROM File')) {
    $name = ($f[1] -split '\|')[-1]
    $md5 = ''
    if ($hashes.ContainsKey($f[0])) { $md5 = $hashes[$f[0]] }
    $files += [ordered]@{ name = $name; size = [int64]$f[2]; md5 = $md5 }
}
[System.Runtime.InteropServices.Marshal]::ReleaseComObject($db) | Out-Null
[System.Runtime.InteropServices.Marshal]::ReleaseComObject($installer) | Out-Null
[ordered]@{ product_version = $version; files = $files } | ConvertTo-Json -Depth 4 -Compress
