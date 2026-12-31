# Hilfsfunktionen für Windows Update (M6), über die COM-API von Windows.
# Kein Fremdmodul: Es liefe als SYSTEM auf allen PCs (Skill winfleet-windows-update).

# Kategorien, die nie installiert werden: Funktionsupdates (Upgrades) und
# Treiber. Das Installationsskript prüft sie zusätzlich zum Filter im Agent.
$script:WinFleetDriverCategory = 'ebfc1fc5-71a4-4f7b-9aca-3b9a503104a0'
$script:WinFleetForbiddenCategories = @(
    '3689bdc8-b205-4af4-8d4a-a63924c5e9d5', # Upgrades
    $script:WinFleetDriverCategory           # Drivers
)

# Macht aus einem IUpdate ein schlichtes Objekt für das JSON.
function ConvertTo-WinFleetUpdate($Update) {
    $categories = @(foreach ($c in @($Update.Categories)) {
        [ordered]@{ id = ([string]$c.CategoryID).ToLowerInvariant(); name = [string]$c.Name; type = [string]$c.Type }
    })
    $kbs = @(foreach ($k in @($Update.KBArticleIDs)) { 'KB' + [string]$k })
    $o = [ordered]@{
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
        type                   = [int]$Update.Type             # 1 Software, 2 Treiber
        deployment_action      = [int]$Update.DeploymentAction # 4 optional
    }
    if ($o.type -eq 2) {
        $o.driver_maker = [string]$Update.DriverManufacturer
        $o.driver_model = [string]$Update.DriverModel
        try { $o.driver_date = ([datetime]$Update.DriverVerDate).ToString('yyyy-MM-dd') } catch { $o.driver_date = '' }
    }
    $o
}

$script:WinFleetSearch = "IsInstalled=0 and IsHidden=0 and Type='Software'"

# Sucht nicht installierte, nicht ausgeblendete Software-Updates. Treiber
# schließt die Suche schon aus (Type='Software'), optionale Updates wie die
# monatliche Vorschau liefert Windows hier nicht.
function Search-WinFleetUpdates($Session) {
    $searcher = $Session.CreateUpdateSearcher()
    return $searcher.Search($script:WinFleetSearch)
}

# Sucht zusätzlich Treiber und optionale Updates (E48), nur zum Anzeigen und
# für ausdrücklich Angehaktes.
function Search-WinFleetAllUpdates($Session) {
    $searcher = $Session.CreateUpdateSearcher()
    return $searcher.Search("($script:WinFleetSearch) or (IsInstalled=0 and IsHidden=0 and Type='Driver') or (IsInstalled=0 and IsHidden=0 and DeploymentAction='OptionalInstallation')")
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
