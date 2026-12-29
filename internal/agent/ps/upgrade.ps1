# Ein Upgrade-Versuch für genau ein Paket aus der Quelle winget.
#
# Eingabe:  { "module": "<psd1>", "params": { "id": "<Paket-ID>", "attempt": 1 } }
# Ausgabe:  { "ok": true, "data": {
#             "matches": <Zahl installierter Einträge mit genau dieser ID>,
#             "before": <Paket> | null, "attempted": true|false (nie bei MSIX),
#             "install": { "status", "installer_error_code", "reboot_required",
#                          "extended_hresult", "extended_message" } | null,
#             "exception": { "hresult", "type", "message" } | null,
#             "after_matches": <Zahl>, "after": <Paket> | null } }
#
# Das Skript bewertet nichts. Ob der Versuch gelungen ist, entscheidet der
# Agent aus before und after, nicht aus dem Status des Installers allein.
# Wiederholungen macht der Agent, jede in einem eigenen Prozess mit Zeitlimit.

. (Join-Path $PSScriptRoot 'lib\Common.ps1')

Invoke-Main {
    param($Request)
    $id = Assert-WinFleetPackageId $Request.params.id
    [void](Import-WinFleetModule $Request.module)

    $result = [ordered]@{
        matches       = 0
        before        = $null
        attempted     = $false
        install       = $null
        exception     = $null
        after_matches = 0
        after         = $null
    }

    $before = @(Get-WinFleetInstalled $id)
    $result.matches = $before.Count
    if ($before.Count -ne 1) { return $result }
    $result.before = ConvertTo-WinFleetPackage $before[0]
    if ($result.before.source -ne 'winget' -or -not $result.before.update_available) { return $result }
    # MSIX-Pakete kann winget als SYSTEM nicht aktualisieren (VM-Probe M3).
    if ($result.before.installer_type -eq 'msix') { return $result }

    $result.attempted = $true
    Write-Log "Upgrade $id, Versuch $($Request.params.attempt), installiert $($result.before.installed_version)"
    try {
        # Nur Quelle winget, exakte ID, maschinenweit und still (winfleet-winget).
        $r = Update-WinGetPackage -Id $id -MatchOption Equals -Source winget -Scope System -Mode Silent
        $ext = $null
        if ($r.ExtendedErrorCode) { $ext = $r.ExtendedErrorCode }
        $result.install = [ordered]@{
            status               = [string]$r.Status
            installer_error_code = [uint32]$r.InstallerErrorCode
            reboot_required      = [bool]$r.RebootRequired
            extended_hresult     = if ($ext) { [int32]$ext.HResult } else { 0 }
            extended_message     = if ($ext) { [string]$ext.Message } else { '' }
        }
    } catch {
        $result.exception = [ordered]@{
            hresult = [int32]$_.Exception.HResult
            type    = $_.Exception.GetType().FullName
            message = $_.Exception.Message
        }
    }

    $after = @(Get-WinFleetInstalled $id)
    $result.after_matches = $after.Count
    if ($after.Count -eq 1) { $result.after = ConvertTo-WinFleetPackage $after[0] }
    $result
}
