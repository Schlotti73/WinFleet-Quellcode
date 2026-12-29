# Ein Installationsversuch für genau ein Paket aus der Quelle winget
# (winget.install und die Schritte Neuinstallation und Wiederherstellung von
# winget.reinstall).
#
# Eingabe:  { "module": "<psd1>", "params": { "id": "<Paket-ID>", "version": "<Version>" | "", "attempt": 1 } }
# Ausgabe:  { "ok": true, "data": {
#             "matches": <Zahl installierter Einträge vorher>,
#             "before": <Paket> | null, "attempted": true|false,
#             "install": { "status", "installer_error_code", "reboot_required",
#                          "extended_hresult", "extended_message" } | null,
#             "exception": { "hresult", "type", "message" } | null,
#             "after_matches": <Zahl>, "after": <Paket> | null } }
#
# Installiert wird nur, wenn das Paket noch nicht installiert ist. Das Skript
# bewertet nichts; das macht der Agent aus before und after.

. (Join-Path $PSScriptRoot 'lib\Common.ps1')

Invoke-Main {
    param($Request)
    $id = Assert-WinFleetPackageId $Request.params.id
    $version = ''
    if ($Request.params.PSObject.Properties['version'] -and $Request.params.version) {
        $version = Assert-WinFleetVersion $Request.params.version
    }
    [void](Import-WinFleetModule $Request.module)

    $result = [ordered]@{
        matches = 0; before = $null; attempted = $false; install = $null
        exception = $null; after_matches = 0; after = $null
    }
    $before = @(Get-WinFleetInstalled $id)
    $result.matches = $before.Count
    if ($before.Count -gt 0) {
        $result.before = ConvertTo-WinFleetPackage $before[0]
        return $result
    }

    $result.attempted = $true
    Write-Log "Installation $id $version, Versuch $($Request.params.attempt)"
    try {
        # Nur Quelle winget, exakte ID, maschinenweit und still (winfleet-winget).
        $options = @{ Id = $id; MatchOption = 'Equals'; Source = 'winget'; Scope = 'System'; Mode = 'Silent' }
        if ($version) { $options.Version = $version }
        $r = Install-WinGetPackage @options
        $result.install = ConvertTo-WinFleetInstallResult $r $r.InstallerErrorCode
    } catch {
        $result.exception = ConvertTo-WinFleetException $_
    }

    $after = @(Get-WinFleetInstalled $id)
    $result.after_matches = $after.Count
    if ($after.Count -eq 1) { $result.after = ConvertTo-WinFleetPackage $after[0] }
    $result
}
