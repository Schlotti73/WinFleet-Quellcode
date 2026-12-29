# Wiederherstellungsprüfpunkte für die Sicherung (B6, S6), über WMI: Die
# Cmdlets von Hyper-V legen diese Art nicht an. Sie ändert keine Einstellung der
# VM, enthält nie Arbeitsspeicher und ist an ihrem Typ zu erkennen. Bestanden
# mit vmtest\Test-B6.ps1 -Step checkpoint; Microsoft nennt den Wert 32768 nicht
# auf der Seite von CreateSnapshot.
#
# TestScript ersetzt diese Datei durch eine nachgebildete, TestCheckpointLib
# nur die Zugriffe auf WMI.

$script:HyperVNamespace = '\\.\root\virtualization\v2'
$script:RecoveryType = 'Microsoft:Hyper-V:Snapshot:Recovery'
# Offen, ob Hyper-V den zuletzt verlangten Prüfpunkt noch anlegt.
$script:CheckpointUnsure = $false

function Find-WmiObjects([string]$Query) {
    $search = [Management.ManagementObjectSearcher]::new($script:HyperVNamespace, $Query)
    try { foreach ($o in $search.Get()) { $o } } finally { $search.Dispose() }
}

function New-WmiInstance([string]$Class) {
    return [Management.ManagementClass]::new("$($script:HyperVNamespace):$Class").CreateInstance()
}

function Get-RecoverySnapshots([string]$VmId) {
    # Die Kennung hat Assert-VMId geprüft.
    return @(Find-WmiObjects "SELECT * FROM Msvm_VirtualSystemSettingData WHERE VirtualSystemIdentifier='$VmId'" |
            Where-Object { [string]$_['VirtualSystemType'] -eq $script:RecoveryType })
}

function Get-SnapshotService {
    $s = @(Find-WmiObjects 'SELECT * FROM Msvm_VirtualSystemSnapshotService')
    if ($s.Count -ne 1) { throw 'Der Dienst für Prüfpunkte antwortet nicht' }
    return $s[0]
}

# Wartet auf einen Auftrag von Hyper-V. Liefert '' bei Erfolg, sonst den
# Fehler; nach dem Zeitlimit bricht es mit einem Fehler ab.
function Wait-HyperVJob($Out, [int]$Seconds) {
    $rc = [int64]$Out['ReturnValue']
    if ($rc -eq 0) { return '' }
    if ($rc -ne 4096) { return "Rückgabe $rc" }
    $job = [Management.ManagementObject]::new([string]$Out['Job'])
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $job.Get()
    # 2 neu, 3 startet, 4 läuft, 5 angehalten, 6 endet gerade, 7 fertig
    while ([int]$job['JobState'] -in 2, 3, 4, 5, 6) {
        if ($watch.Elapsed.TotalSeconds -gt $Seconds) { throw "Hyper-V braucht länger als $Seconds Sekunden" }
        Start-Sleep -Milliseconds 250
        $job.Get()
    }
    if ([int]$job['JobState'] -eq 7) { return '' }
    return ('{0} (Code {1}, Zustand {2})' -f [string]$job['ErrorDescription'], $job['ErrorCode'], $job['JobState']).Trim()
}

# Legt den Prüfpunkt an und liefert seine Kennung.
function New-RecoveryCheckpoint([string]$VmId) {
    $script:CheckpointUnsure = $false
    $svc = Get-SnapshotService
    $sys = @(Find-WmiObjects "SELECT * FROM Msvm_ComputerSystem WHERE Name='$VmId'")
    if ($sys.Count -ne 1) { throw 'VM nicht gefunden' }
    $old = @(Get-RecoverySnapshots $VmId | ForEach-Object { [string]$_['ConfigurationID'] })

    $set = New-WmiInstance 'Msvm_VirtualSystemSnapshotSettingData'
    $set['ConsistencyLevel'] = 1 # wie nach einem ordentlichen Schreibende
    $set['IgnoreNonSnapshottableDisks'] = $true
    if (@($set.Properties | Where-Object { $_.Name -eq 'GuestBackupType' }).Count -gt 0) {
        $set['GuestBackupType'] = 2 # Kopie: Programme im Gast kürzen ihre Logs nicht
    }
    $in = $svc.GetMethodParameters('CreateSnapshot')
    $in['AffectedSystem'] = $sys[0].Path.Path
    $in['SnapshotSettings'] = $set.GetText([Management.TextFormat]::WmiDtd20)
    $in['SnapshotType'] = 32768
    $script:CheckpointUnsure = $true
    $err = Wait-HyperVJob ($svc.InvokeMethod('CreateSnapshot', $in, $null)) 180
    if ($err) { $script:CheckpointUnsure = $false; throw $err }
    $new = @(Get-RecoverySnapshots $VmId | ForEach-Object { [string]$_['ConfigurationID'] } | Where-Object { $old -notcontains $_ })
    if ($new.Count -ne 1) { throw "Neuer Prüfpunkt nicht eindeutig: $($new.Count)" }
    $script:CheckpointUnsure = $false
    return $new[0].ToLowerInvariant()
}

# Löscht den Prüfpunkt $Id oder, ohne Kennung, alle dieser Art aus der Zeit
# von $From bis $To. Nie einen anderer Art: Die gehören dem Nutzer. Liefert die
# Anzahl; fehlt er schon, ist sie 0. Das Zusammenführen läuft danach in Hyper-V
# weiter.
function Remove-RecoveryCheckpoint([string]$VmId, [string]$Id, [int64]$From, [int64]$To) {
    $hit = @(Get-RecoverySnapshots $VmId | Where-Object {
            if ($Id) { return ([string]$_['ConfigurationID']) -eq $Id }
            $at = [DateTimeOffset]::new([Management.ManagementDateTimeConverter]::ToDateTime([string]$_['CreationTime'])).ToUnixTimeMilliseconds()
            return ($at -ge $From -and $at -le $To)
        })
    if ($hit.Count -eq 0) { return 0 }
    $svc = Get-SnapshotService
    foreach ($s in $hit) {
        $in = $svc.GetMethodParameters('DestroySnapshot')
        $in['AffectedSnapshot'] = $s.Path.Path
        $err = Wait-HyperVJob ($svc.InvokeMethod('DestroySnapshot', $in, $null)) 120
        if ($err) { throw $err }
    }
    return $hit.Count
}
