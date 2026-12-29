# Hilfsfunktionen für Windows Update (M6), über die COM-API von Windows.
# Kein Fremdmodul: Es liefe als SYSTEM auf allen PCs (Skill winfleet-windows-update).

# Kategorien, die nie installiert werden: Funktionsupdates (Upgrades) und
# Treiber. Das Installationsskript prüft sie zusätzlich zum Filter im Agent.
$script:WinFleetForbiddenCategories = @(
    '3689bdc8-b205-4af4-8d4a-a63924c5e9d5', # Upgrades
    'ebfc1fc5-71a4-4f7b-9aca-3b9a503104a0'  # Drivers
)

# Macht aus einem IUpdate ein schlichtes Objekt für das JSON.
function ConvertTo-WinFleetUpdate($Update) {
    $categories = @(foreach ($c in @($Update.Categories)) {
        [ordered]@{ id = ([string]$c.CategoryID).ToLowerInvariant(); name = [string]$c.Name; type = [string]$c.Type }
    })
    $kbs = @(foreach ($k in @($Update.KBArticleIDs)) { 'KB' + [string]$k })
    [ordered]@{
        update_id              = ([string]$Update.Identity.UpdateID).ToLowerInvariant()
        revision               = [int]$Update.Identity.RevisionNumber
        title                  = [string]$Update.Title
        kbs                    = $kbs
        categories             = $categories
        msrc_severity          = [string]$Update.MsrcSeverity
        is_downloaded          = [bool]$Update.IsDownloaded
        eula_accepted          = [bool]$Update.EulaAccepted
        can_request_user_input = [bool]$Update.InstallationBehavior.CanRequestUserInput
        reboot_behavior        = [int]$Update.InstallationBehavior.RebootBehavior
        browse_only            = [bool]$Update.BrowseOnly
        max_download_size      = [double]$Update.MaxDownloadSize
    }
}

# Sucht nicht installierte, nicht ausgeblendete Software-Updates. Treiber
# schließt die Suche schon aus (Type='Software').
function Search-WinFleetUpdates($Session) {
    $searcher = $Session.CreateUpdateSearcher()
    return $searcher.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
}

function Get-WinFleetRebootPending {
    return [bool](New-Object -ComObject Microsoft.Update.SystemInfo).RebootRequired
}

function Get-WinFleetHResult($ErrorRecord) {
    return [int32]$ErrorRecord.Exception.HResult
}

function New-WinFleetSession {
    $session = New-Object -ComObject Microsoft.Update.Session
    $session.ClientApplicationID = 'WinFleet'
    return $session
}
