# Microsoft Defender (E20): Stand lesen und Definitionen aktualisieren, über
# CIM (root/Microsoft/Windows/Defender) statt über das Defender-Modul, das
# nicht im erlaubten Modulpfad liegt.
#
# Eingabe:  { "params": { "action": "status" | "update" } }
#           { "params": { "action": "excluded" | "exclude" | "unexclude",
#                         "process": "<Pfad>\\winfleet-agent.exe" } }
# Ausgabe:  { "ok": true, "data": { "status": <Status>, "update": <Update>,
#                                   "exclusion": <Exclusion> } }
#   Status: { present, unreadable, mode, antivirus_enabled, realtime,
#             signature_version, signature_updated, product_version }
#   Update: nur bei "update": { "hresult": <int>, "message": <string> };
#           hresult 0 heißt erfolgreich. Danach steht der neue Stand in status.
#   Exclusion: nur bei den drei Aktionen für die Prozess-Ausnahme während
#           einer Sicherung (E37): { "present": <bool> }, gelesen nach der Änderung.
#           Ausnehmen lässt sich nur die Datei des Agents.
#
# Fehlt Defender (Namespace oder Klasse nicht vorhanden), ist present falsch;
# das ist kein Fehler des Skripts. Antwortet Defender nur gerade nicht, etwa weil
# er nach einem Update neu startet, versucht es das Skript mehrmals; bleibt es
# dabei, ist zusätzlich unreadable wahr.

. (Join-Path $PSScriptRoot 'lib\Common.ps1')

$script:Namespace = 'root/Microsoft/Windows/Defender'

# Nur diese beiden Antworten heißen, dass es Defender hier nicht gibt.
function Test-WinFleetMissing($Exception) {
    $code = $Exception.PSObject.Properties['NativeErrorCode']
    return [bool]($code -and [string]$code.Value -in @('InvalidNamespace', 'InvalidClass'))
}

function Get-WinFleetDefenderStatus([int]$Tries = 3, [int]$Pause = 3) {
    $status = [ordered]@{
        present = $false; unreadable = $false; mode = ''; antivirus_enabled = $false; realtime = $false
        signature_version = ''; signature_updated = ''; product_version = ''
    }
    $s = $null
    foreach ($try in 1..$Tries) {
        if ($try -gt 1) { Start-Sleep -Seconds $Pause }
        try {
            $s = Get-CimInstance -Namespace $script:Namespace -ClassName MSFT_MpComputerStatus -ErrorAction Stop
            if ($s) { break }
            Write-Log "Defender nennt keinen Stand (Versuch $try von $Tries)"
        } catch {
            Write-Log "Defender nicht abfragbar (Versuch $try von $Tries): $($_.Exception.Message)"
            if (Test-WinFleetMissing $_.Exception) { return $status }
        }
    }
    if (-not $s) {
        $status.unreadable = $true
        return $status
    }
    $status.present = $true
    $status.mode = [string]$s.AMRunningMode
    $status.antivirus_enabled = [bool]$s.AntivirusEnabled
    $status.realtime = [bool]$s.RealTimeProtectionEnabled
    $status.signature_version = [string]$s.AntivirusSignatureVersion
    $status.product_version = [string]$s.AMProductVersion
    if ($s.AntivirusSignatureLastUpdated -is [datetime]) {
        # Mit Zeitzone, damit der Agent den Zeitpunkt eindeutig liest.
        $status.signature_updated = ([datetimeoffset]$s.AntivirusSignatureLastUpdated).ToString('o')
    }
    return $status
}

# Liest die Prozess-Ausnahmen. Ohne Recht dazu steht dort ein Hinweis, der mit
# "N/A" beginnt, statt eines Fehlers.
function Get-WinFleetExclusion {
    $p = Get-CimInstance -Namespace $script:Namespace -ClassName MSFT_MpPreference -ErrorAction Stop
    $list = @(if ($p) { $p.ExclusionProcess } ) | Where-Object { $_ }
    if (@($list | Where-Object { $_ -like 'N/A*' }).Count -gt 0) { throw 'Die Ausnahmen von Defender sind nicht lesbar' }
    return $list
}

# Add und Remove von MSFT_MpPreference, wie Add-MpPreference und
# Remove-MpPreference. Defender übernimmt die Änderung nicht immer sofort.
function Set-WinFleetExclusion([string]$Method, [string]$Process) {
    $r = Invoke-CimMethod -Namespace $script:Namespace -ClassName MSFT_MpPreference -MethodName $Method -Arguments @{ ExclusionProcess = [string[]]@($Process) } -ErrorAction Stop
    if ($r -and $r.PSObject.Properties['ReturnValue'] -and [int64]$r.ReturnValue -ne 0) { throw "Defender lehnt $Method ab: ReturnValue $($r.ReturnValue)" }
    $want = $Method -eq 'Add'
    foreach ($try in 1..5) {
        if ((@(Get-WinFleetExclusion) -contains $Process) -eq $want) { return }
        Start-Sleep -Milliseconds 500
    }
    throw "Defender hat $Method angenommen, aber nicht übernommen"
}

Invoke-Main {
    param($Request)
    $action = [string]$Request.params.action
    if ($action -notin @('status', 'update', 'excluded', 'exclude', 'unexclude')) { throw "Unbekannte Aktion: $action" }
    $result = [ordered]@{}
    if ($action -in @('excluded', 'exclude', 'unexclude')) {
        $process = [string]$Request.params.process
        if ($process -notmatch '^[A-Za-z]:\\([^\\/:*?"<>|%]+\\)+winfleet-agent\.exe$') { throw 'Ausnehmen lässt sich nur die Datei des Agents' }
        if ($action -eq 'exclude') { Set-WinFleetExclusion 'Add' $process }
        if ($action -eq 'unexclude') { Set-WinFleetExclusion 'Remove' $process }
        $result.exclusion = [ordered]@{ present = $false }
        $result.status = Get-WinFleetDefenderStatus
        # Ohne Defender gibt es nichts zu lesen; status sagt das schon.
        if ($action -ne 'excluded' -or $result.status.present) {
            $result.exclusion.present = @(Get-WinFleetExclusion) -contains $process
        }
        return $result
    }
    if ($action -eq 'update') {
        $update = [ordered]@{ hresult = 0; message = '' }
        try {
            $r = Invoke-CimMethod -Namespace $script:Namespace -ClassName MSFT_MpSignature -MethodName Update -ErrorAction Stop
            if ($r -and $r.PSObject.Properties['ReturnValue'] -and [int64]$r.ReturnValue -ne 0) {
                $update.hresult = [int64]$r.ReturnValue
                $update.message = "ReturnValue $($r.ReturnValue)"
            }
        } catch {
            $update.hresult = [int64]$_.Exception.HResult
            $update.message = $_.Exception.Message
            Write-Log "Update der Definitionen gescheitert: $($_.Exception.Message)"
        }
        $result.update = $update
        # Mit neuen Definitionen kommt manchmal ein neues Defender; dann startet
        # sein Dienst neu und antwortet eine Weile nicht.
        $result.status = Get-WinFleetDefenderStatus -Tries 13 -Pause 5
        return $result
    }
    $result.status = Get-WinFleetDefenderStatus
    $result
}
