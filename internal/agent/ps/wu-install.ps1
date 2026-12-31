# Windows Update: Download und Installation der Updates, die der Agent nach
# seinem Filter ausgewählt hat. COM-Objekte überleben den Prozess nicht,
# deshalb sucht das Skript erneut und nimmt nur Updates mit den genannten IDs.
#
# Eingabe:  { "params": { "update_ids": [ "<UpdateID>" ], "chosen": false } }
# Ausgabe:  { "ok": true, "data": { "search_hresult": <int>,
#             "results": [ { "update_id", "title", "kbs", "skipped",
#               "download_code", "download_hresult", "install_code",
#               "install_hresult", "reboot_required" } ],
#             "reboot_required": bool, "reboot_pending": bool } }
#
# Ergebniscodes (OperationResultCode): 2 erfolgreich, 3 mit Fehlern,
# 4 fehlgeschlagen, 5 abgebrochen. Zusätzlich zum Agent prüft das Skript:
# keine Treiber, keine Funktionsupdates, keine Updates mit Benutzereingabe,
# keine optionalen. Es sucht darum bewusst nur mit der einfachen Suche.
#
# Mit "chosen": true hat ein Admin genau diese Updates angehakt (E48). Dann
# sucht es auch nach Treibern und optionalen Updates und nimmt alle Arten.
# Gesperrt bleibt, was eine Eingabe verlangen kann, außer bei Treibern: Sie
# melden das fast immer und laufen trotzdem still. Ohne stillen Modus
# (ForceQuiet) installiert es hier nichts.
# Lizenzbedingungen nimmt es nur für Updates an, die alle Prüfungen bestehen.

. (Join-Path $PSScriptRoot 'lib\Common.ps1')
. (Join-Path $PSScriptRoot 'lib\WU.ps1')

Invoke-Main {
    param($Request)
    $wanted = @{}
    foreach ($id in @($Request.params.update_ids)) {
        $s = ([string]$id).ToLowerInvariant()
        if ($s -notmatch '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$') { throw "Ungültige UpdateID: $s" }
        $wanted[$s] = $true
    }
    $chosen = $Request.params.PSObject.Properties['chosen'] -and $Request.params.chosen -eq $true
    $out = [ordered]@{ search_hresult = 0; results = @(); reboot_required = $false; reboot_pending = $false }
    $session = New-WinFleetSession
    try {
        $search = if ($chosen) { Search-WinFleetAllUpdates $session } else { Search-WinFleetUpdates $session }
    } catch {
        $out.search_hresult = Get-WinFleetHResult $_
        $out.reboot_pending = Get-WinFleetRebootPending
        return $out
    }

    # Je ausgewähltem Update ein Eintrag; $updates[i] gehört zu $entries[i].
    $entries = [Collections.Generic.List[object]]::new()
    $updates = [Collections.Generic.List[object]]::new()
    foreach ($u in @($search.Updates)) {
        $id = ([string]$u.Identity.UpdateID).ToLowerInvariant()
        if (-not $wanted.ContainsKey($id)) { continue }
        $e = [ordered]@{ update_id = $id; title = [string]$u.Title; kbs = @(foreach ($k in @($u.KBArticleIDs)) { 'KB' + [string]$k })
            skipped = ''; download_code = 0; download_hresult = 0; install_code = 0; install_hresult = 0; reboot_required = $false }
        $cats = @(foreach ($c in @($u.Categories)) { ([string]$c.CategoryID).ToLowerInvariant() })
        if ($chosen) {
            $driver = [int]$u.Type -eq 2 -or $cats -contains $script:WinFleetDriverCategory
            if ($u.InstallationBehavior.CanRequestUserInput -and -not $driver) { $e.skipped = 'user_input' }
        } elseif (@($cats | Where-Object { $script:WinFleetForbiddenCategories -contains $_ }).Count -gt 0) {
            $e.skipped = 'forbidden_category'
        } elseif ($u.InstallationBehavior.CanRequestUserInput) {
            $e.skipped = 'user_input'
        } elseif ($u.BrowseOnly -or [int]$u.DeploymentAction -eq 4) {
            $e.skipped = 'optional'
        }
        $entries.Add($e)
        $updates.Add($u)
    }

    # Herunterladen.
    $dl = New-Object -ComObject Microsoft.Update.UpdateColl
    $dlIndex = [Collections.Generic.List[int]]::new()
    for ($i = 0; $i -lt $entries.Count; $i++) {
        if ($entries[$i].skipped) { continue }
        if (-not $updates[$i].EulaAccepted) { $updates[$i].AcceptEula() }
        [void]$dl.Add($updates[$i])
        $dlIndex.Add($i)
    }
    if ($dl.Count -gt 0) {
        $downloader = $session.CreateUpdateDownloader()
        $downloader.Updates = $dl
        try {
            $dres = $downloader.Download()
            for ($k = 0; $k -lt $dlIndex.Count; $k++) {
                $r = $dres.GetUpdateResult($k)
                $entries[$dlIndex[$k]].download_code = [int]$r.ResultCode
                $entries[$dlIndex[$k]].download_hresult = [int32]$r.HResult
            }
        } catch {
            $h = Get-WinFleetHResult $_
            foreach ($i in $dlIndex) { $entries[$i].download_code = 4; $entries[$i].download_hresult = $h }
        }
    }

    # Installieren, was heruntergeladen ist.
    $inst = New-Object -ComObject Microsoft.Update.UpdateColl
    $instIndex = [Collections.Generic.List[int]]::new()
    foreach ($i in $dlIndex) {
        if ($updates[$i].IsDownloaded) { [void]$inst.Add($updates[$i]); $instIndex.Add($i) }
    }
    if ($inst.Count -gt 0) {
        $installer = $session.CreateUpdateInstaller()
        $installer.Updates = $inst
        try { $installer.ForceQuiet = $true } catch {
            if ($chosen) { throw 'stiller Modus (ForceQuiet) nicht verfügbar' }
            Write-Log 'ForceQuiet nicht verfügbar'
        }
        $installer.AllowSourcePrompts = $false
        try {
            $ires = $installer.Install()
            $out.reboot_required = [bool]$ires.RebootRequired
            for ($k = 0; $k -lt $instIndex.Count; $k++) {
                $r = $ires.GetUpdateResult($k)
                $e = $entries[$instIndex[$k]]
                $e.install_code = [int]$r.ResultCode
                $e.install_hresult = [int32]$r.HResult
                $e.reboot_required = [bool]$r.RebootRequired
            }
        } catch {
            $h = Get-WinFleetHResult $_
            foreach ($i in $instIndex) { $entries[$i].install_code = 4; $entries[$i].install_hresult = $h }
        }
    }

    $out.results = $entries.ToArray()
    $out.reboot_pending = Get-WinFleetRebootPending
    $out
}
