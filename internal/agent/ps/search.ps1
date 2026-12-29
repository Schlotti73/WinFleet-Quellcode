# Suche in der Quelle winget (winget.search).
#
# Eingabe:  { "module": "<psd1>", "params": { "query": "<Suchbegriff>", "count": <Zahl> } }
# Ausgabe:  { "ok": true, "data": { "hits": [ { "id", "name", "version" } ] } }
#
# Nur Quelle winget. Das Skript liefert höchstens count Treffer; ob es mehr
# gibt, erkennt der Agent daran, dass er einen Treffer mehr anfordert.

. (Join-Path $PSScriptRoot 'lib\Common.ps1')

Invoke-Main {
    param($Request)
    $query = Assert-WinFleetQuery $Request.params.query
    $count = [int]$Request.params.count
    if ($count -lt 1 -or $count -gt 100) { throw 'Ungültige Trefferzahl' }
    [void](Import-WinFleetModule $Request.module)

    $hits = [Collections.Generic.List[object]]::new()
    foreach ($p in @(Find-WinGetPackage -Query $query -Source winget -Count $count)) {
        $hits.Add([ordered]@{
            id      = [string]$p.Id
            name    = [string]$p.Name
            version = [string]$p.Version
        })
    }
    [ordered]@{ hits = $hits.ToArray() }
}
