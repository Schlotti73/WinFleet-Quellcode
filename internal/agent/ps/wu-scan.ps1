# Windows Update: Suche über die COM-API (E14). Bewertet nichts; welche
# Updates installiert werden, entscheidet der Agent (internal/agent/wu).
#
# Eingabe:  { "params": {} }
# Ausgabe:  { "ok": true, "data": { "result_code": <OperationResultCode>,
#             "hresult": <int>, "updates": [ <Update> ], "reboot_pending": bool } }
#
# Schlägt die Suche fehl (etwa keine Verbindung, Richtlinie), steht der
# HRESULT unverändert in "hresult" und "updates" ist leer.

. (Join-Path $PSScriptRoot 'lib\Common.ps1')
. (Join-Path $PSScriptRoot 'lib\WU.ps1')

Invoke-Main {
    param($Request)
    $session = New-WinFleetSession
    $result = [ordered]@{ result_code = 0; hresult = 0; updates = @(); reboot_pending = $false }
    try {
        $search = Search-WinFleetUpdates $session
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
