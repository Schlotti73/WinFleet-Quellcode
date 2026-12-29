# Ersetzt lib\Checkpoint.ps1 in TestScript und TestScriptCheckpoint: Die erste
# VM bekommt einen Prüfpunkt, den Get-VMSnapshot danach zeigt, die zweite nicht.
$script:CheckpointUnsure = $false
function New-RecoveryCheckpoint([string]$VmId) {
    $script:CheckpointUnsure = -not $VmId.EndsWith('1')
    if ($script:CheckpointUnsure) { throw 'Gast antwortet nicht' }
    $env:WF_RECOVERY = '0a1b2c3d-0000-4000-8000-0000000000bb'
    return $env:WF_RECOVERY
}
function Remove-RecoveryCheckpoint([string]$VmId, [string]$Id, [int64]$From, [int64]$To) {
    if ($Id) { return 1 }
    if ($To - $From -ne 3600000) { throw 'Zeiten falsch' }
    throw 'belegt'
}
