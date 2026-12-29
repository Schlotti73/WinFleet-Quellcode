# Ein Versuch, genau ein Paket aus der Quelle winget zu entfernen
# (winget.uninstall und der erste Schritt von winget.reinstall).
#
# Eingabe:  { "module": "<psd1>", "params": { "id": "<Paket-ID>", "attempt": 1 } }
# Ausgabe:  wie install.ps1; "install" enthält das Ergebnis von
#           Uninstall-WinGetPackage, mit UninstallerErrorCode als
#           installer_error_code.
#
# Entfernt wird nur ein einzelner Eintrag aus der Quelle winget. Ohne
# passendes Paket bricht Uninstall-WinGetPackage mit einer Ausnahme ab,
# deshalb prüft das Skript vorher selbst (Spike).

. (Join-Path $PSScriptRoot 'lib\Common.ps1')

Invoke-Main {
    param($Request)
    $id = Assert-WinFleetPackageId $Request.params.id
    [void](Import-WinFleetModule $Request.module)

    $result = [ordered]@{
        matches = 0; before = $null; attempted = $false; install = $null
        exception = $null; after_matches = 0; after = $null
    }
    $before = @(Get-WinFleetInstalled $id)
    $result.matches = $before.Count
    if ($before.Count -ne 1) { return $result }
    $result.before = ConvertTo-WinFleetPackage $before[0]
    if ($result.before.source -ne 'winget') { return $result }

    $result.attempted = $true
    Write-Log "Entfernen $id $($result.before.installed_version), Versuch $($Request.params.attempt)"
    try {
        # Uninstall-WinGetPackage kennt kein -Scope (Spike).
        $r = Uninstall-WinGetPackage -Id $id -MatchOption Equals -Source winget -Mode Silent
        $result.install = ConvertTo-WinFleetInstallResult $r $r.UninstallerErrorCode
    } catch {
        $result.exception = ConvertTo-WinFleetException $_
    }

    $after = @(Get-WinFleetInstalled $id)
    $result.after_matches = $after.Count
    if ($after.Count -eq 1) { $result.after = ConvertTo-WinFleetPackage $after[0] }
    $result
}
