# Inventar: alle Pakete, die winget unter SYSTEM sieht.
#
# Eingabe:  { "module": "<absoluter Pfad zur psd1>", "params": {} }
# Ausgabe:  { "ok": true, "data": { "packages": [ { "id", "name", "source",
#             "installed_version", "available_version", "update_available",
#             "installer_type", "installed_id" } ] } }
#
# Get-WinGetPackage liefert auch Einträge ohne Quelle (ARP, MSIX) mit leerer
# Source und oft Version "Unknown". Sie bleiben im Inventar; welche Pakete
# aktualisiert werden, entscheidet der Agent nach der Source.

. (Join-Path $PSScriptRoot 'lib\Common.ps1')

Invoke-Main {
    param($Request)
    [void](Import-WinFleetModule $Request.module)
    $list = [Collections.Generic.List[object]]::new()
    foreach ($p in @(Get-WinGetPackage)) {
        $list.Add((ConvertTo-WinFleetPackage $p))
    }
    [ordered]@{ packages = $list.ToArray() }
}
