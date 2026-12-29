# Führt lib\Checkpoint.ps1 mit nachgebildetem WMI aus (TestCheckpointLib).
# Objekte sind Hashtables: Zugriff über ['Name'] wie bei ManagementObject.
param([string]$Lib)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3.0
. $Lib

$vm = '0a1b2c3d-0000-4000-8000-000000000001'
$t0 = [datetime]::new(2026, 12, 24, 10, 0, 0, [DateTimeKind]::Utc)
$script:snaps = [Collections.Generic.List[object]]::new()
$script:calls = [Collections.Generic.List[string]]::new()
$script:rc = 0
$script:adds = $true
function Add-Snap([string]$Id, [string]$Type, [datetime]$At) {
    $script:snaps.Add(@{ ConfigurationID = $Id.ToUpperInvariant(); VirtualSystemType = "Microsoft:Hyper-V:Snapshot:$Type"
            CreationTime = [Management.ManagementDateTimeConverter]::ToDmtfDateTime($At); Path = @{ Path = "snap:$Id" } })
}
function New-WmiInstance([string]$Class) {
    $h = @{ Properties = @(@{ Name = 'ConsistencyLevel' }, @{ Name = 'GuestBackupType' }) }
    $h | Add-Member -MemberType ScriptMethod -Name GetText -Value { param($f) "level=$($this['ConsistencyLevel']) backup=$($this['GuestBackupType']) format=$f" }
    return $h
}
function Find-WmiObjects([string]$Query) {
    if ($Query -like '*Msvm_VirtualSystemSettingData*') { if ($Query -notlike "*'$vm'*") { throw $Query }; return $script:snaps.ToArray() }
    if ($Query -like '*Msvm_ComputerSystem*') { return @{ Path = @{ Path = 'vm' } } }
    $svc = [pscustomobject]@{}
    $svc | Add-Member -MemberType ScriptMethod -Name GetMethodParameters -Value { param($m) @{} }
    $svc | Add-Member -MemberType ScriptMethod -Name InvokeMethod -Value {
        param($m, $in, $opt)
        if ($m -eq 'CreateSnapshot') {
            $script:calls.Add("create $($in['AffectedSystem']) $($in['SnapshotType']) $($in['SnapshotSettings'])")
            if ($script:rc -eq 0 -and $script:adds) { Add-Snap 'bb' 'Recovery' $t0 }
        } else {
            $script:calls.Add("destroy $($in['AffectedSnapshot'])")
            $keep = @($script:snaps | Where-Object { $_.Path.Path -ne $in['AffectedSnapshot'] })
            $script:snaps.Clear(); foreach ($k in $keep) { $script:snaps.Add($k) }
        }
        return @{ ReturnValue = [uint32]$script:rc; Job = $null }
    }
    return $svc
}
function Assert([bool]$Ok, [string]$What) { if (-not $Ok) { throw "$What`: $($script:calls -join ' | ') / $(@($script:snaps | ForEach-Object { $_.ConfigurationID }) -join ',')" } }

Add-Snap 'aa' 'Realized' $t0.AddMinutes(1)
Add-Snap 'cc' 'Recovery' $t0.AddHours(-5) # von einem anderen Programm
Assert ((New-RecoveryCheckpoint $vm) -ceq 'bb') 'Kennung'
Assert ($script:calls[0] -eq 'create vm 32768 level=1 backup=2 format=WmiDtd20') 'Aufruf'
Assert (-not $script:CheckpointUnsure) 'sicher angelegt'

# Nie einen Prüfpunkt des Nutzers, auch nicht mit seiner Kennung.
Assert ((Remove-RecoveryCheckpoint $vm 'aa' 0 0) -eq 0) 'Prüfpunkt des Nutzers'
$from = [DateTimeOffset]::new($t0).ToUnixTimeMilliseconds()
Assert ((Remove-RecoveryCheckpoint $vm '' ($from + 1000) ($from + 120000)) -eq 0) 'außerhalb der Zeit'
Assert ((Remove-RecoveryCheckpoint $vm '' ($from - 1000) ($from + 120000)) -eq 1 -and $script:snaps.Count -eq 2) 'nach Zeit'
Add-Snap 'bb' 'Recovery' $t0
Assert ((Remove-RecoveryCheckpoint $vm 'bb' 0 0) -eq 1 -and $script:snaps.Count -eq 2) 'nach Kennung'
Assert ((Remove-RecoveryCheckpoint $vm 'bb' 0 0) -eq 0) 'schon weg'

$script:rc = 32775
try { [void](New-RecoveryCheckpoint $vm); throw 'kein Fehler' } catch { Assert ($_.Exception.Message -eq 'Rückgabe 32775' -and -not $script:CheckpointUnsure) "Ablehnung: $_" }
$script:rc = 0; $script:adds = $false
try { [void](New-RecoveryCheckpoint $vm); throw 'kein Fehler' } catch { Assert ($_.Exception.Message -like '*nicht eindeutig: 0' -and $script:CheckpointUnsure) "nichts angelegt: $_" }
[Console]::Out.WriteLine('ok')
