# Windows Update: Suche über die COM-API (E14). Bewertet nichts; welche
# Updates installiert werden, entscheidet der Agent (internal/agent/wu).
#
# Eingabe:  { "params": {} }
# Ausgabe:  { "ok": true, "data": { "result_code": <OperationResultCode>,
#             "hresult": <int>, "extras_hresult": <int>, "updates": [ <Update> ],
#             "reboot_pending": bool } }
#
# Schlägt die Suche fehl (etwa keine Verbindung, Richtlinie), steht der
# HRESULT unverändert in "hresult" und "updates" ist leer. Gesucht wird auch
# nach Treibern und optionalen Updates (E48). Scheitert nur diese erweiterte
# Suche, gilt die einfache, und "extras_hresult" nennt den Grund: Der geplante
# Lauf darf daran nicht hängen.

. (Join-Path $PSScriptRoot 'lib\Common.ps1')
. (Join-Path $PSScriptRoot 'lib\WU.ps1')

Invoke-Main {
    param($Request)
    $session = New-WinFleetSession
    $result = [ordered]@{ result_code = 0; hresult = 0; extras_hresult = 0; updates = @(); reboot_pending = $false }
    try {
        try {
            $search = Search-WinFleetAllUpdates $session
        } catch {
            $result.extras_hresult = Get-WinFleetHResult $_
            Write-Log "Erweiterte Suche gescheitert: $($_.Exception.Message)"
            $search = Search-WinFleetUpdates $session
        }
        $result.result_code = [int]$search.ResultCode
        $list = [Collections.Generic.List[object]]::new()
        foreach ($u in @($search.Updates)) { $list.Add((ConvertTo-WinFleetUpdate $u)) }
        $result.updates = $list.ToArray()
    } catch {
        $result.hresult = Get-WinFleetHResult $_
        Write-Log "Suche gescheitert: $($_.Exception.Message)"
    }
    $result.reboot_pending = Get-WinFleetRebootPending
    $result
}
