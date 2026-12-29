# Stand eines Pakets vor Uninstall-Install (winget.reinstall).
#
# Eingabe:  { "module": "<psd1>", "params": { "id": "<Paket-ID>" } }
# Ausgabe:  { "ok": true, "data": {
#             "matches": <Zahl installierter Einträge mit genau dieser ID>,
#             "before": <Paket> | null,
#             "found": <Zahl der Katalogeinträge mit genau dieser ID>,
#             "available": [ "<Version>", ... ] } }   # neueste zuerst
#
# Das Skript verändert nichts. Ob Uninstall-Install beginnen darf, entscheidet
# der Agent: Ohne Installer für die alte oder die neue Version gäbe es keinen
# Rückweg.

. (Join-Path $PSScriptRoot 'lib\Common.ps1')

Invoke-Main {
    param($Request)
    $id = Assert-WinFleetPackageId $Request.params.id
    [void](Import-WinFleetModule $Request.module)

    $result = [ordered]@{ matches = 0; before = $null; found = 0; available = @() }
    $before = @(Get-WinFleetInstalled $id)
    $result.matches = $before.Count
    if ($before.Count -eq 1) { $result.before = ConvertTo-WinFleetPackage $before[0] }

    $found = @(Find-WinGetPackage -Id $id -MatchOption Equals -Source winget | Where-Object { $_.Id -ceq $id })
    $result.found = $found.Count
    if ($found.Count -eq 1) {
        $result.available = @(@($found[0].AvailableVersions) | Where-Object { $null -ne $_ } |
            Select-Object -First 300 | ForEach-Object { [string]$_ })
    }
    $result
}
