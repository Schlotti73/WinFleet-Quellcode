# Hyper-V-Teil von winfleet-restore (B6, S6): prüfen, VM importieren oder aus
# ihrer Beschreibung neu aufbauen, Festplatten schreibgeschützt einhängen.
#
# Läuft in Windows PowerShell 5.1 des Zielhosts. Eingabe als JSON über stdin,
# Ergebnis als ein JSON-Dokument auf stdout, Hinweise auf stderr. Zustände
# kommen aus Aufzählungen und Kennungen, nie aus übersetzten Texten.

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
Set-StrictMode -Version 3.0
$script:Utf8 = New-Object Text.UTF8Encoding $false
$script:Notes = New-Object 'Collections.Generic.List[string]'
$script:CertStore = 'Shielded VM Local Certificates'

function Write-Out([IO.Stream]$Stream, [string]$Text) {
    $b = $script:Utf8.GetBytes($Text)
    $Stream.Write($b, 0, $b.Length); $Stream.Flush()
}
function Write-Log([string]$Text) { Write-Out ([Console]::OpenStandardError()) "$Text`n" }
function Add-Note([string]$Text) { $script:Notes.Add($Text) }

function Get-Prop($Object, [string]$Name, $Default = $null) {
    if ($null -eq $Object) { return $Default }
    $p = $Object.PSObject.Properties[$Name]
    if ($null -eq $p -or $null -eq $p.Value) { return $Default }
    return $p.Value
}
# Liste ohne $null; eine leere Eigenschaft ergäbe sonst einen Eintrag.
function Get-Items($Value) { return @(@($Value) | Where-Object { $null -ne $_ }) }

function Get-HyperVManifest {
    $base = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\Modules\Hyper-V'
    if (-not (Test-Path -LiteralPath $base)) { return $null }
    return Get-ChildItem -LiteralPath $base -Directory | Where-Object { $_.Name -match '^\d+(\.\d+)+$' } |
        Sort-Object { [version]$_.Name } -Descending | ForEach-Object { Join-Path $_.FullName 'Hyper-V.psd1' } |
        Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
}
function Import-HyperV {
    $m = Get-HyperVManifest
    if (-not $m) { throw 'Auf diesem PC ist Hyper-V samt PowerShell-Modul nicht eingerichtet. Unter „Windows-Features aktivieren oder deaktivieren“ das Feature Hyper-V einschalten und neu starten.' }
    Import-Module -Name $m -Force
}

function Get-MissingThumbprints($Wanted) {
    $list = @(Get-Items $Wanted)
    if ($list.Count -eq 0) { return @() }
    $have = @()
    $store = New-Object Security.Cryptography.X509Certificates.X509Store $script:CertStore, 'LocalMachine'
    try {
        $store.Open('ReadOnly, OpenExistingOnly')
        $have = @($store.Certificates | Where-Object { $_.HasPrivateKey } | ForEach-Object { $_.Thumbprint })
    } catch [Security.Cryptography.CryptographicException] { $have = @() } finally { $store.Close() }
    return @($list | Where-Object { $have -notcontains $_ })
}

# Eigenschaften des Zielhosts, vor dem Kopieren der Dateien.
function Invoke-Check($P) {
    Import-HyperV
    $versions = @(Get-VMHostSupportedVersion)
    $default = @($versions | Where-Object { Get-Prop $_ 'IsDefault' $false } | ForEach-Object { [string]$_.Version })
    $cpu = @(Get-CimInstance -ClassName Win32_Processor)
    return [ordered]@{
        versions  = @($versions | ForEach-Object { [string]$_.Version })
        default   = if ($default.Count -gt 0) { $default[0] } else { '' }
        processor = if ($cpu.Count -gt 0) { ([string]$cpu[0].Name).Trim() } else { '' }
        exists    = (@(Get-VM | Where-Object { ([string]$_.Id) -eq $P.id }).Count -gt 0)
        missing_certificates = @(Get-MissingThumbprints $P.thumbprints)
    }
}

# Guardian-Zertifikate in den Speicher, aus dem Hyper-V sie liest. Der
# Schlüssel bleibt exportierbar, damit die nächste Sicherung dieses Hosts ihn
# wieder mitnimmt.
function Import-Guardian($P) {
    if (-not (Get-Prop $P 'pfx' '')) { return }
    $missing = @(Get-MissingThumbprints $P.thumbprints)
    if ($missing.Count -eq 0) { return }
    $all = New-Object Security.Cryptography.X509Certificates.X509Certificate2Collection
    $all.Import([Convert]::FromBase64String($P.pfx), $P.pfx_password, 'MachineKeySet, PersistKeySet, Exportable')
    $store = New-Object Security.Cryptography.X509Certificates.X509Store $script:CertStore, 'LocalMachine'
    $store.Open('ReadWrite')
    try {
        foreach ($c in $all) { if ($missing -contains $c.Thumbprint) { $store.Add($c); Add-Note "Guardian-Zertifikat eingespielt: $($c.Subject)" } }
    } finally { $store.Close() }
}

# Kette von der Basis nach oben prüfen. Den Vorgänger trägt eine AVHDX mit
# relativem und vollem Pfad; passt beides nicht zum neuen Ort, neu eintragen.
function Repair-Chain($Chain) {
    $c = @(Get-Items $Chain)
    for ($i = $c.Count - 2; $i -ge 0; $i--) {
        $now = ''
        try { $now = [string](Get-Prop (Get-VHD -Path $c[$i]) 'ParentPath' '') } catch { $now = '' }
        if ($now -ne $c[$i + 1]) { Set-VHD -Path $c[$i] -ParentPath $c[$i + 1] }
    }
}

# Hyper-V greift auf die Dateien einer VM mit deren eigener Kennung zu.
function Grant-VMAccess([string]$Dir, [guid]$Id) {
    $b = $Id.ToByteArray()
    $sid = 'S-1-5-83-1-{0}-{1}-{2}-{3}' -f [BitConverter]::ToUInt32($b, 0), [BitConverter]::ToUInt32($b, 4), [BitConverter]::ToUInt32($b, 8), [BitConverter]::ToUInt32($b, 12)
    # Nicht icacls: Es lehnt eine Kennung ab, zu der es noch keinen Namen gibt.
    $acl = [IO.Directory]::GetAccessControl($Dir, 'Access')
    $who = New-Object Security.Principal.SecurityIdentifier $sid
    $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule $who, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow'))
    [IO.Directory]::SetAccessControl($Dir, $acl)
}

function Find-Disk($Disks, $Drive) {
    foreach ($d in (Get-Items $Disks)) {
        if ($d.controller -eq ([string]$Drive.ControllerType).ToUpperInvariant() -and $d.number -eq [int]$Drive.ControllerNumber -and $d.location -eq [int]$Drive.ControllerLocation) { return $d }
    }
    return $null
}

# Neue Pfade in die geplante VM eintragen. Mit Prüfpunkt der Sicherung sind
# die aktiven Festplatten die darüber. Der Hyper-V-Writer legt für die
# Sicherung im Betrieb eine zusätzliche AVHDX an, die in der Konfiguration im
# Snapshot steht; der Stand der Festplatte ist die Datei aus der Beschreibung.
function Set-PlannedDisks($P, $Vm) {
    $disks = if ($P.recovery) { $P.active_disks } else { $P.disks }
    foreach ($d in @(Get-VMHardDiskDrive -VM $Vm)) {
        $want = $null
        $m = @(Get-Items $P.paths | Where-Object { $_.old -eq [string]$d.Path })
        $s = Find-Disk $disks $d
        if ($s) { $want = [string]$s.path } elseif ($m.Count -gt 0) { $want = [string]$m[0].new }
        if (-not $want) {
            Remove-VMHardDiskDrive -VMHardDiskDrive $d
            Add-Note "Festplatte an $($d.ControllerType) $($d.ControllerNumber):$($d.ControllerLocation) entfernt, sie ist nicht im Stand: $($d.Path)"
        } elseif ([string]$d.Path -ne $want) { Set-VMHardDiskDrive -VMHardDiskDrive $d -Path $want }
    }
    foreach ($snap in @(Get-VMSnapshot -VM $Vm)) {
        foreach ($d in @(Get-VMHardDiskDrive -VMSnapshot $snap)) {
            $m = @(Get-Items $P.paths | Where-Object { $_.old -eq [string]$d.Path })
            if ($m.Count -gt 0 -and [string]$d.Path -ne [string]$m[0].new) { Set-VMHardDiskDrive -VMHardDiskDrive $d -Path ([string]$m[0].new) }
        }
    }
}

function Remove-Planned($Report) {
    if ($null -eq $Report) { return }
    try { Remove-VM -VM $Report.VM -Force } catch { Write-Log "Geplante VM bleibt stehen: $($_.Exception.Message)" }
}

# Mit dem gleichnamigen Switch verbinden, sonst ohne Netz.
function Connect-Adapter($Adapter, [string]$Switch) {
    $sw = @(if ($Switch) { Get-VMSwitch | Where-Object { $_.Name -eq $Switch } })
    if ($sw.Count -gt 0) { Connect-VMNetworkAdapter -VMNetworkAdapter $Adapter -SwitchName $sw[0].Name }
    elseif (Get-Prop $Adapter 'Connected' $true) { Disconnect-VMNetworkAdapter -VMNetworkAdapter $Adapter }
}

$script:HyperVNamespace = 'root\virtualization\v2'

function Wait-HyperVJob($Out, [string]$What) {
    $rc = [int64]$Out['ReturnValue']
    if ($rc -eq 0) { return }
    if ($rc -ne 4096) { throw "${What}: Rückgabe $rc" }
    $job = [wmi]([string]$Out['Job'])
    $deadline = (Get-Date).AddMinutes(10)
    while ([int]$job.JobState -in 2, 3, 4, 5, 6) {
        if ((Get-Date) -gt $deadline) { throw "${What}: dauert länger als 10 Minuten" }
        Start-Sleep -Milliseconds 300
        $job.Get()
    }
    if ([int]$job.JobState -ne 7) { throw "${What}: $($job.ErrorDescription) (Code $($job.ErrorCode))" }
}

function Invoke-SnapshotMethod([string]$Method, [string]$Parameter, $Snapshot) {
    $svc = Get-WmiObject -Namespace $script:HyperVNamespace -Class Msvm_VirtualSystemSnapshotService
    $in = $svc.GetMethodParameters($Method)
    $in[$Parameter] = $Snapshot.Path.Path
    Wait-HyperVJob ($svc.InvokeMethod($Method, $in, $null)) $Method
}

# Prüfpunkt der Sicherung anwenden und löschen: Die aktiven Festplatten im
# Stand enthalten, was die VM nach dem Prüfpunkt schrieb, und sind nicht
# sauber. Danach läuft die VM auf den Festplatten aus der Beschreibung.
function Use-Recovery($P, $Vm) {
    $id = [string]$Vm.Id
    $snap = @(Get-WmiObject -Namespace $script:HyperVNamespace -Class Msvm_VirtualSystemSettingData -Filter "VirtualSystemIdentifier='$id'" |
            Where-Object { $_.VirtualSystemType -like 'Microsoft:Hyper-V:Snapshot:*' -and [string]$_.ConfigurationID -eq $P.recovery })
    if ($snap.Count -ne 1) { throw 'der Prüfpunkt fehlt nach dem Import' }
    Invoke-SnapshotMethod 'ApplySnapshot' 'Snapshot' $snap[0]
    Invoke-SnapshotMethod 'DestroySnapshot' 'AffectedSnapshot' $snap[0]
    # Hyper-V führt danach zusammen; vorher darf die VM nicht starten.
    $deadline = (Get-Date).AddMinutes(10)
    do {
        $open = @(foreach ($d in @(Get-VMHardDiskDrive -VM (Get-VM -Id $Vm.Id))) {
                $want = Find-Disk $P.disks $d
                if ($want -and [string]$d.Path -ne [string]$want.path) { [string]$d.Path }
            })
        if ($open.Count -eq 0) { break }
        if ((Get-Date) -gt $deadline) { throw "die Festplatten sind noch nicht zusammengeführt: $($open -join ', ')" }
        Start-Sleep -Milliseconds 500
    } while ($true)

    # Die Einstellungen kommen jetzt aus dem Prüfpunkt; Compare-VM hat nur die
    # aktiven an diesen Host angepasst.
    $now = @(Get-VMNetworkAdapter -VM (Get-VM -Id $Vm.Id))
    $old = @(Get-Items $P.vm.adapters)
    for ($i = 0; $i -lt $now.Count; $i++) {
        $from = @($old | Where-Object { $_.name -eq $now[$i].Name })
        if ($now.Count -eq $old.Count -and $old[$i].name -eq $now[$i].Name) { $from = @($old[$i]) }
        Connect-Adapter $now[$i] $(if ($from.Count -gt 0) { Get-Prop $from[0] 'switch' '' } else { '' })
    }
    foreach ($d in @(Get-VMDvdDrive -VM (Get-VM -Id $Vm.Id))) {
        $path = [string](Get-Prop $d 'Path' '')
        if ($path -and -not (Test-Path -LiteralPath $path)) { Set-VMDvdDrive -VMDvdDrive $d -Path $null }
    }
}

function Import-Planned($P) {
    $report = Compare-VM -Path $P.vmcx -Register
    try {
        $vm = $report.VM
        # Ein gespeicherter Zustand passt nur zu Festplatten aus demselben
        # Moment und zur selben CPU.
        if ([string]$vm.State -eq 'Saved' -and -not $P.keep_state) { Remove-VMSavedState -VM $vm }
        Set-PlannedDisks $P $vm
        $report = Compare-VM -CompatibilityReport $report
        for ($round = 0; $round -lt 4; $round++) {
            $list = @(Get-Items $report.Incompatibilities)
            if ($list.Count -eq 0) { break }
            foreach ($i in $list) {
                $src = $i.Source
                Write-Log "Hyper-V: $($i.Message) ($($i.MessageId))"
                switch ([string]$i.MessageId) {
                    '33012' {
                        # Switch fehlt: gleichnamigen nehmen, sonst ohne Netz.
                        $old = @(Get-Items $P.vm.adapters | Where-Object { $_.name -eq $src.Name -and (Get-Prop $_ 'switch' '') } | Select-Object -First 1)
                        Connect-Adapter $src $(if ($old.Count -gt 0) { $old[0].switch } else { '' })
                    }
                    default {
                        $kind = if ($null -eq $src) { '' } else { $src.GetType().Name }
                        if ($kind -eq 'DvdDrive') { Set-VMDvdDrive -VMDvdDrive $src -Path $null; Add-Note "DVD-Laufwerk geleert, das Medium fehlt hier." }
                        elseif ([string]$vm.State -eq 'Saved') { Remove-VMSavedState -VM $vm; Add-Note 'Der gespeicherte Zustand passt nicht zu diesem Host; die VM startet frisch.' }
                        else { throw "Hyper-V lehnt den Import ab: $($i.Message) ($($i.MessageId))" }
                    }
                }
            }
            $report = Compare-VM -CompatibilityReport $report
        }
        $rest = @(Get-Items $report.Incompatibilities)
        if ($rest.Count -gt 0) { throw "Hyper-V lehnt den Import ab: $($rest[0].Message) ($($rest[0].MessageId))" }
        return Import-VM -CompatibilityReport $report
    } catch { Remove-Planned $report; throw }
}

# Neuaufbau aus der Beschreibung: neue Kennung, ohne Prüfpunkte und ohne den
# Inhalt des vTPM.
function New-FromDescription($P) {
    $d = $P.vm
    $a = @{ Name = $d.name; Generation = [int]$d.generation; MemoryStartupBytes = [int64]$d.memory.startup; NoVHD = $true; Path = $P.dir }
    if (@(Get-VMHostSupportedVersion | ForEach-Object { [string]$_.Version }) -contains $d.version) { $a.Version = $d.version }
    $vm = New-VM @a
    try {
        Set-VMProcessor -VM $vm -Count ([Math]::Min([int]$d.processors, [Environment]::ProcessorCount)) -CompatibilityForMigrationEnabled ([bool](Get-Prop $d 'compat_cpu' $false))
        if ([int]$d.processors -gt [Environment]::ProcessorCount) { Add-Note "Prozessoren von $($d.processors) auf $([Environment]::ProcessorCount) verringert, mehr hat dieser Host nicht." }
        if (Get-Prop $d 'nested_virt' $false) { try { Set-VMProcessor -VM $vm -ExposeVirtualizationExtensions $true } catch { Add-Note 'Verschachtelte Virtualisierung geht auf diesem Host nicht.' } }
        if ($d.memory.dynamic) { Set-VMMemory -VM $vm -DynamicMemoryEnabled $true -MinimumBytes ([int64]$d.memory.minimum) -StartupBytes ([int64]$d.memory.startup) -MaximumBytes ([int64]$d.memory.maximum) }
        else { Set-VMMemory -VM $vm -DynamicMemoryEnabled $false }
        foreach ($x in @(Get-VMDvdDrive -VM $vm)) { Remove-VMDvdDrive -VMDvdDrive $x }
        foreach ($x in @(Get-VMNetworkAdapter -VM $vm)) { Remove-VMNetworkAdapter -VMNetworkAdapter $x }

        $slots = @(@(Get-Items $P.disks) + @(Get-Items $d.dvds) | Where-Object { $_.controller -eq 'SCSI' } | ForEach-Object { [int]$_.number })
        $need = if ($slots.Count -gt 0) { ($slots | Measure-Object -Maximum).Maximum + 1 } else { 0 }
        while (@(Get-VMScsiController -VM $vm).Count -lt $need) { Add-VMScsiController -VM $vm }
        foreach ($x in (Get-Items $P.disks)) {
            Add-VMHardDiskDrive -VM $vm -ControllerType $x.controller -ControllerNumber $x.number -ControllerLocation $x.location -Path $x.path
        }
        foreach ($x in (Get-Items $d.dvds)) { Add-VMDvdDrive -VM $vm -ControllerNumber $x.number -ControllerLocation $x.location }

        foreach ($n in (Get-Items $d.adapters)) {
            $x = @{ VM = $vm; Name = $n.name; Passthru = $true }
            if (Get-Prop $n 'legacy' $false) { $x.IsLegacy = $true }
            if (-not $n.dynamic_mac -and $n.mac) { $x.StaticMacAddress = $n.mac }
            $new = Add-VMNetworkAdapter @x
            $name = [string](Get-Prop $n 'switch' '')
            if ($name -and @(Get-VMSwitch | Where-Object { $_.Name -eq $name }).Count -gt 0) { Connect-VMNetworkAdapter -VMNetworkAdapter $new -SwitchName $name }
            if ((Get-Prop $n 'vlan_mode' '') -eq 'Access') { Set-VMNetworkAdapterVlan -VMNetworkAdapter $new -Access -VlanId $n.vlan }
            if (Get-Prop $n 'spoofing' $false) { Set-VMNetworkAdapter -VMNetworkAdapter $new -MacAddressSpoofing On }
        }

        if ([int]$d.generation -eq 2) {
            if ($d.secure_boot) {
                $t = [string](Get-Prop $d 'secure_boot_template' '')
                if ($t) { Set-VMFirmware -VM $vm -EnableSecureBoot On -SecureBootTemplate $t } else { Set-VMFirmware -VM $vm -EnableSecureBoot On }
            } else { Set-VMFirmware -VM $vm -EnableSecureBoot Off }
            $first = @(Get-VMHardDiskDrive -VM $vm | Sort-Object ControllerNumber, ControllerLocation | Select-Object -First 1)
            if ($first.Count -gt 0) { Set-VMFirmware -VM $vm -FirstBootDevice $first[0] }
            if ($d.tpm) {
                try { Set-VMKeyProtector -VM $vm -NewLocalKeyProtector; Enable-VMTPM -VM $vm; Add-Note 'Das vTPM ist neu und leer. Ist im Gast BitLocker an, fragt er einmal nach dem Wiederherstellungsschlüssel.' }
                catch { Add-Note "vTPM nicht eingerichtet: $($_.Exception.Message)" }
            }
        }
        $set = @{ VM = $vm; AutomaticStartDelay = [int]$d.start_delay }
        if ($d.start_action) { $set.AutomaticStartAction = $d.start_action }
        if ($d.stop_action) { $set.AutomaticStopAction = $d.stop_action }
        if ($d.checkpoint_type) { $set.CheckpointType = $d.checkpoint_type }
        if (Get-Prop $d 'notes' '') { $set.Notes = $d.notes }
        try { Set-VM @set } catch { Add-Note "Start- und Stoppaktion nicht übernommen: $($_.Exception.Message)" }
        if (@(Get-Items $d.checkpoints).Count -gt 0) { Add-Note 'Die Prüfpunkte der VM kommen beim Neuaufbau nicht mit; die Festplatten haben den Stand vom Lauf.' }
        return $vm
    } catch {
        try { Remove-VM -VM $vm -Force } catch { Write-Log $_.Exception.Message }
        throw
    }
}

function Invoke-Import($P) {
    Import-HyperV
    Import-Guardian $P
    foreach ($d in (Get-Items $P.disks)) { Repair-Chain $d.chain }
    foreach ($c in (Get-Items $P.checkpoint_chains)) { Repair-Chain $c.chain }
    $method = 'rebuild'; $vm = $null
    if (-not $P.rebuild) {
        Grant-VMAccess $P.dir ([guid]$P.vm.id)
        if ($P.recovery) { foreach ($d in (Get-Items $P.active_disks)) { Repair-Chain $d.chain } }
        try { $vm = Import-Planned $P; $method = 'import' }
        catch { Add-Note "Import nicht möglich, VM aus der Beschreibung neu aufgebaut. Grund: $($_.Exception.Message)" }
        if ($null -ne $vm -and $P.recovery) {
            # Nicht entfernen und neu aufbauen: Hyper-V führt beim Entfernen die
            # Prüfpunkte zusammen, der saubere Stand wäre in diesem Ordner weg.
            try { Use-Recovery $P $vm }
            catch { throw "Die VM ist importiert, aber der Prüfpunkt der Sicherung ließ sich nicht anwenden: $($_.Exception.Message). Vor dem ersten Start im Hyper-V-Manager den Wiederherstellungsprüfpunkt anwenden und löschen, oder die VM dort entfernen und mit -rebuild in einen neuen Ordner holen" }
        }
    }
    if ($null -eq $vm) { $vm = New-FromDescription $P; Grant-VMAccess $P.dir ([guid]$vm.Id) }
    $vm = Get-VM -Id $vm.Id
    foreach ($a in @(Get-VMNetworkAdapter -VM $vm)) {
        if (-not (Get-Prop $a 'SwitchName' '')) { Add-Note ('Netzwerkadapter „{0}“ ist ohne Netz. In den Einstellungen der VM einen virtuellen Switch wählen.' -f $a.Name) }
        else { Add-Note ('Netzwerkadapter „{0}“ hängt am Switch „{1}“. Läuft die alte VM noch, nicht beide zugleich starten.' -f $a.Name, $a.SwitchName) }
    }
    return [ordered]@{
        id = ([string]$vm.Id).ToLowerInvariant(); name = [string]$vm.Name; method = $method; saved = ([string]$vm.State -eq 'Saved')
        disks = @(Get-VMHardDiskDrive -VM $vm | ForEach-Object { [string]$_.Path })
        checkpoints = @(Get-VMSnapshot -VM $vm).Count
    }
}

# .avhdx kennt Windows beim Einhängen nur mit genanntem Format.
function Get-ImageType([string]$Path) { if ($Path -match '\.a?vhd$') { 'VHD' } else { 'VHDX' } }

# Festplatten schreibgeschützt einhängen; das kann Windows auch ohne Hyper-V.
function Invoke-Mount($P) {
    $out = @()
    foreach ($path in (Get-Items $P.images)) {
        $type = Get-ImageType $path
        $null = Mount-DiskImage -ImagePath $path -StorageType $type -Access ReadOnly -PassThru
        $n = (Get-DiskImage -ImagePath $path -StorageType $type).Number
        $vols = @(foreach ($part in @(Get-Partition -DiskNumber $n -ErrorAction SilentlyContinue)) {
                $v = Get-Volume -Partition $part -ErrorAction SilentlyContinue
                $letter = [string]$part.DriveLetter
                if ($letter -notmatch '^[A-Z]$') {
                    if (-not $v -or [string]$part.GptType -ne '{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}') { continue }
                    try { $part | Add-PartitionAccessPath -AssignDriveLetter; $letter = [string](Get-Partition -DiskNumber $n -PartitionNumber $part.PartitionNumber).DriveLetter } catch { Write-Log $_.Exception.Message }
                }
                if ($letter -match '^[A-Z]$') {
                    [ordered]@{ letter = $letter; label = [string](Get-Prop $v 'FileSystemLabel' ''); fs = [string](Get-Prop $v 'FileSystem' ''); size = [int64]$part.Size }
                }
            })
        $out += [ordered]@{ image = $path; disk = [int]$n; volumes = $vols }
    }
    return [ordered]@{ images = $out }
}

function Invoke-Dismount($P) {
    foreach ($path in (Get-Items $P.images)) {
        try { $null = Dismount-DiskImage -ImagePath $path -StorageType (Get-ImageType $path) } catch { Add-Note "$path nicht ausgehängt: $($_.Exception.Message)" }
    }
    return [ordered]@{}
}

$code = 0
try {
    $reader = New-Object IO.StreamReader ([Console]::OpenStandardInput()), $script:Utf8
    $p = $reader.ReadToEnd() | ConvertFrom-Json
    $data = switch ($p.action) {
        'check' { Invoke-Check $p }
        'import' { Invoke-Import $p }
        'mount' { Invoke-Mount $p }
        'dismount' { Invoke-Dismount $p }
        default { throw 'unbekannte Aktion' }
    }
    $res = @{ ok = $true; data = $data; notes = $script:Notes.ToArray() }
} catch {
    $res = @{ ok = $false; error = $_.Exception.Message; notes = $script:Notes.ToArray() }
    $code = 1
}
Write-Out ([Console]::OpenStandardOutput()) (ConvertTo-Json -InputObject $res -Depth 8 -Compress)
exit $code
