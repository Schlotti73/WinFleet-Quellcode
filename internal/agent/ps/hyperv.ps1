# Hyper-V-Host beschreiben (B6, S6): alle VMs mit allem, was ein Restore auf
# einem anderen Host braucht, dazu die Guardian-Zertifikate (I24). Legt für den
# Snapshot Prüfpunkte an und löscht genau diese wieder.
#
# Eingabe:  { "params": { "action": "checkpoint", "vms": [<ID>] } }
# Ausgabe:  { "results": [{ "vm", "checkpoint", "unsure", "error" }],
#             "vms": [...], "errors": [...] }
#   Legt je VM einen Wiederherstellungsprüfpunkt an (lib\Checkpoint.ps1) und
#   beschreibt danach die VMs, bei denen es ging. unsure: Ob er noch entsteht,
#   ist offen.
#
# Eingabe:  { "params": { "action": "remove", "items": [{ "vm", "checkpoint",
#             "from", "to" }] } }
# Ausgabe:  { "results": [{ "vm", "checkpoint", "removed", "error" }] }
#   Ohne checkpoint: alle Wiederherstellungsprüfpunkte der VM, die zwischen
#   from und to (Unix-Millisekunden) entstanden.
#
# Eingabe:  { "params": { "action": "describe", "pfx_password": <string> } }
#   Mit pfx_password kommen bei VMs mit vTPM die Guardian-Zertifikate als PFX
#   mit; leer: ohne sie. Der Agent verschlüsselt sie sofort und schreibt weder
#   PFX noch Passwort auf die Platte oder ins Log.
# Ausgabe:  { "ok": true, "data": { "host": {...}, "vms": [...],
#             "certificates": [...], "pfx": <base64>, "errors": [...] } }
#   Felder von host und vms wie hyperv.Host und hyperv.VM im Agent.
#   errors nennt VMs und Zertifikate, die sich nicht lesen ließen.
#
# Zustände kommen aus Aufzählungen, nie aus übersetzten Texten.

. (Join-Path $PSScriptRoot 'lib\Common.ps1')
. (Join-Path $PSScriptRoot 'lib\Checkpoint.ps1')

# Kennung des Integrationsdienstes „Sicherung (Volumemomentaufnahme)“.
$script:BackupService = '5CED1297-4598-4915-A5FC-AD21BB4D02A4'
$script:CertStore = 'Shielded VM Local Certificates'
$script:Errors = [Collections.Generic.List[string]]::new()

# Das Modul gehört zu Windows und liegt nicht im erlaubten Modulpfad, darum
# mit absolutem Pfad. Gebraucht wird die Fassung, die PowerShell 7 lädt (2.x).
function Import-HyperV {
    $base = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\Modules\Hyper-V'
    $manifest = Get-ChildItem -LiteralPath $base -Directory -ErrorAction Stop |
        Where-Object { $_.Name -match '^\d+(\.\d+)+$' } |
        Sort-Object { [version]$_.Name } -Descending |
        ForEach-Object { Join-Path $_.FullName 'Hyper-V.psd1' } |
        Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
    if (-not $manifest) { throw "Kein Hyper-V-Modul in $base" }
    Import-Module -Name $manifest -Force
}

# Eigenschaft lesen, die es je nach Windows-Version nicht gibt.
function Get-Prop($Object, [string]$Name, $Default = $null) {
    if ($null -eq $Object) { return $Default }
    $p = $Object.PSObject.Properties[$Name]
    if ($null -eq $p -or $null -eq $p.Value) { return $Default }
    return $p.Value
}

function Get-VMState($Vm) {
    switch ([string]$Vm.State) {
        'Running' { 'running' }
        'Off' { 'off' }
        'Saved' { 'saved' }
        'Paused' { 'paused' }
        default { 'other' }
    }
}

function Get-ImageChain([string]$Path) {
    $chain = @()
    $next = $Path
    while ($next -and $chain.Count -lt 256) {
        $v = Get-VHD -Path $next -ErrorAction Stop
        $parent = [string](Get-Prop $v 'ParentPath' '')
        $chain += [ordered]@{ path = [string]$v.Path; parent = $parent; type = [string]$v.VhdType; size = [int64]$v.Size }
        $next = $parent
    }
    return , $chain
}

function Get-Slot($Drive) {
    return [ordered]@{
        controller = ([string]$Drive.ControllerType).ToUpperInvariant()
        number     = [int]$Drive.ControllerNumber
        location   = [int]$Drive.ControllerLocation
    }
}

function Get-FilesOf([string]$Folder, [string]$Id) {
    if (-not $Folder -or -not (Test-Path -LiteralPath $Folder)) { return @() }
    # Konfiguration, Zustand und Gastzustand heißen wie die VM; ältere
    # Versionen legen den Zustand in einen Ordner dieses Namens.
    return @(Get-ChildItem -LiteralPath $Folder -Force | Where-Object { $_.Name -like "$Id*" } | ForEach-Object {
            if ($_.PSIsContainer) { Get-ChildItem -LiteralPath $_.FullName -Recurse -File -Force | ForEach-Object { $_.FullName } }
            else { $_.FullName }
        })
}

# Auch Wiederherstellungsprüfpunkte; ohne Typ zeigt sie nicht jede Version.
function Get-Checkpoints($Vm) {
    $seen = [Collections.Generic.HashSet[string]]::new()
    foreach ($s in @(@(Get-VMSnapshot -VM $Vm) + @(Get-VMSnapshot -VM $Vm -SnapshotType Recovery -ErrorAction SilentlyContinue))) {
        if ($null -ne $s -and $seen.Add([string]$s.Id)) { $s }
    }
}

function Get-Description($Vm) {
    $id = ([string]$Vm.Id).ToLowerInvariant()
    $files = [Collections.Generic.List[string]]::new()
    $out = [ordered]@{
        id = $id; name = [string]$Vm.Name; generation = [int]$Vm.Generation; version = [string]$Vm.Version
        state = Get-VMState $Vm; processors = [int]$Vm.ProcessorCount
        memory = [ordered]@{ startup = [int64]$Vm.MemoryStartup; dynamic = [bool]$Vm.DynamicMemoryEnabled; minimum = [int64]$Vm.MemoryMinimum; maximum = [int64]$Vm.MemoryMaximum }
        config_path = [string]$Vm.ConfigurationLocation; snapshot_path = [string]$Vm.SnapshotFileLocation
        start_action = [string]$Vm.AutomaticStartAction; start_delay = [int]$Vm.AutomaticStartDelay
        stop_action = [string]$Vm.AutomaticStopAction; checkpoint_type = [string](Get-Prop $Vm 'CheckpointType' '')
        notes = [string](Get-Prop $Vm 'Notes' '')
    }
    $cpu = Get-VMProcessor -VM $Vm
    $out.nested_virt = [bool](Get-Prop $cpu 'ExposeVirtualizationExtensions' $false)
    $out.compat_cpu = [bool](Get-Prop $cpu 'CompatibilityForMigrationEnabled' $false)

    $out.secure_boot = $false; $out.secure_boot_template = ''; $out.tpm = $false; $out.shielded = $false
    if ($Vm.Generation -eq 2) {
        $fw = Get-VMFirmware -VM $Vm
        $out.secure_boot = ([string]$fw.SecureBoot -eq 'On')
        $out.secure_boot_template = [string](Get-Prop $fw 'SecureBootTemplate' '')
        $sec = Get-VMSecurity -VM $Vm
        $out.tpm = [bool](Get-Prop $sec 'TpmEnabled' $false)
        $out.shielded = [bool](Get-Prop $sec 'Shielded' $false)
    }

    $disks = @(foreach ($d in @(Get-VMHardDiskDrive -VM $Vm)) {
            $x = Get-Slot $d
            $x.path = [string]$d.Path
            $x.pass_through = ($null -ne (Get-Prop $d 'DiskNumber'))
            $x.chain = @()
            if ($x.path -and -not $x.pass_through) {
                try { $x.chain = Get-ImageChain $x.path }
                catch {
                    $script:Errors.Add("$($Vm.Name): Festplatte $($x.path): $($_.Exception.Message)")
                    $x.chain = @([ordered]@{ path = $x.path; parent = ''; type = ''; size = [int64]0 })
                }
                foreach ($i in $x.chain) { $files.Add($i.path) }
            }
            $x
        })
    $out.disks = $disks
    $out.dvds = @(foreach ($d in @(Get-VMDvdDrive -VM $Vm)) { $x = Get-Slot $d; $x.path = [string](Get-Prop $d 'Path' ''); $x })
    $out.adapters = @(foreach ($a in @(Get-VMNetworkAdapter -VM $Vm)) {
            $vlan = Get-Prop $a 'VlanSetting'
            [ordered]@{
                name = [string]$a.Name; switch = [string](Get-Prop $a 'SwitchName' ''); mac = [string](Get-Prop $a 'MacAddress' '')
                dynamic_mac = [bool]$a.DynamicMacAddressEnabled; legacy = [bool](Get-Prop $a 'IsLegacy' $false)
                spoofing = ([string](Get-Prop $a 'MacAddressSpoofing' 'Off') -eq 'On')
                vlan_mode = [string](Get-Prop $vlan 'OperationMode' ''); vlan = [int](Get-Prop $vlan 'AccessVlanId' 0)
            }
        })
    foreach ($f in (Get-FilesOf (Join-Path $Vm.ConfigurationLocation 'Virtual Machines') $id)) { $files.Add($f) }

    $out.checkpoints = @(foreach ($s in @(Get-Checkpoints $Vm)) {
            $sid = ([string]$s.Id).ToLowerInvariant()
            $paths = @(foreach ($d in @(Get-VMHardDiskDrive -VMSnapshot $s)) { if ($null -eq (Get-Prop $d 'DiskNumber') -and $d.Path) { [string]$d.Path } })
            foreach ($p in $paths) {
                try { foreach ($i in (Get-ImageChain $p)) { $files.Add($i.path) } }
                catch { $files.Add($p); $script:Errors.Add("$($Vm.Name): Prüfpunkt $($s.Name): $($_.Exception.Message)") }
            }
            foreach ($f in (Get-FilesOf (Join-Path $Vm.SnapshotFileLocation 'Snapshots') $sid)) { $files.Add($f) }
            $parent = Get-Prop $s 'ParentSnapshotId'
            [ordered]@{
                id = $sid; name = [string]$s.Name; parent = if ($parent) { ([string]$parent).ToLowerInvariant() } else { '' }
                type = [string]$s.SnapshotType; created = $s.CreationTime.ToUniversalTime().ToString('o'); disks = $paths
            }
        })

    $devices = [Collections.Generic.List[string]]::new()
    foreach ($cmd in 'Get-VMAssignableDevice', 'Get-VMGpuPartitionAdapter', 'Get-VMRemoteFx3dVideoAdapter') {
        if (-not (Get-Command -Name $cmd -Module 'Hyper-V' -ErrorAction Ignore)) { continue }
        try {
            foreach ($d in @(& $cmd -VMName $Vm.Name -ErrorAction Stop | Where-Object { ([string]$_.VMId).ToLowerInvariant() -eq $id })) {
                $what = Get-Prop $d 'InstanceID' (Get-Prop $d 'InstancePath' (Get-Prop $d 'Name' ''))
                $devices.Add("$($cmd.Substring(6)) $what".Trim())
            }
        } catch { Write-Log "$cmd für $($Vm.Name): $($_.Exception.Message)" }
    }
    $out.devices = $devices.ToArray()

    $svc = @(Get-VMIntegrationService -VM $Vm | Where-Object { ([string]$_.Id).ToUpperInvariant().EndsWith($script:BackupService) })
    $out.guest_backup = ($svc.Count -gt 0 -and [bool]$svc[0].Enabled -and [string](Get-Prop $svc[0] 'PrimaryOperationalStatus' '') -eq 'Ok')

    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $out.files = @($files | Where-Object { $_ -and $seen.Add($_) })
    return $out
}

# Alle Zertifikate des Speichers mit privatem Schlüssel in einer PFX.
function Export-Guardian([string]$Password) {
    $store = [Security.Cryptography.X509Certificates.X509Store]::new($script:CertStore, 'LocalMachine')
    $store.Open('ReadOnly, OpenExistingOnly')
    try {
        $use = [Security.Cryptography.X509Certificates.X509Certificate2Collection]::new()
        foreach ($c in $store.Certificates) {
            if (-not $c.HasPrivateKey) { continue }
            # Einzeln prüfen: Ein nicht ausführbarer Schlüssel verhinderte sonst alle.
            try { [void]$c.Export('Pfx', $Password); [void]$use.Add($c) }
            catch { $script:Errors.Add("Guardian-Zertifikat $($c.Thumbprint): $($_.Exception.Message)") }
        }
        if ($use.Count -eq 0) { return $null }
        return @{
            pfx   = [Convert]::ToBase64String($use.Export('Pfx', $Password))
            certs = @($use | ForEach-Object { [ordered]@{ thumbprint = $_.Thumbprint; subject = $_.Subject; not_after = $_.NotAfter.ToUniversalTime().ToString('o') } })
        }
    } finally { $store.Close() }
}

function Assert-VMId($Id) {
    if ($Id -isnot [string] -or $Id -cnotmatch '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$') { throw 'Ungültige Kennung' }
    return $Id
}

function Invoke-Checkpoint($P) {
    Import-HyperV
    $results = @(foreach ($id in @($P.vms)) {
            $id = Assert-VMId $id
            $r = [ordered]@{ vm = $id; checkpoint = ''; unsure = $false; error = '' }
            try { $r.checkpoint = New-RecoveryCheckpoint $id } catch { $r.error = $_.Exception.Message; $r.unsure = $script:CheckpointUnsure }
            $r
        })
    $vms = @(foreach ($vm in @(Get-VM)) {
            $id = ([string]$vm.Id).ToLowerInvariant()
            if (@($results | Where-Object { $_.vm -eq $id -and $_.checkpoint }).Count -eq 0) { continue }
            try { Get-Description $vm } catch { $script:Errors.Add("$($vm.Name): $($_.Exception.Message)") }
        })
    return [ordered]@{ results = $results; vms = $vms; errors = $script:Errors.ToArray() }
}

function Invoke-Remove($P) {
    return [ordered]@{ results = @(foreach ($i in @($P.items)) {
                $id = Assert-VMId $i.vm
                $cp = if ($i.checkpoint) { Assert-VMId $i.checkpoint } else { '' }
                $r = [ordered]@{ vm = $id; checkpoint = $cp; removed = 0; error = '' }
                try { $r.removed = [int](Remove-RecoveryCheckpoint $id $cp ([int64]$i.from) ([int64]$i.to)) } catch { $r.error = $_.Exception.Message }
                $r
            }) }
}

function Invoke-Describe($P) {
    $password = [string]$P.pfx_password
    Import-HyperV
    $versions = @(Get-VMHostSupportedVersion | ForEach-Object { [version]([string]$_.Version) } | Sort-Object -Descending)
    $cpu = @(Get-CimInstance -ClassName Win32_Processor)
    $result = [ordered]@{
        host = [ordered]@{
            name = [Environment]::MachineName; build = [string][Environment]::OSVersion.Version.Build
            processor = if ($cpu.Count -gt 0) { ([string]$cpu[0].Name).Trim() } else { '' }
            version = if ($versions.Count -gt 0) { [string]$versions[0] } else { '' }
        }
        vms = @(); certificates = @(); pfx = ''; errors = @()
    }
    $result.vms = @(foreach ($vm in @(Get-VM)) {
            try { Get-Description $vm } catch { $script:Errors.Add("$($vm.Name): $($_.Exception.Message)") }
        })
    if ($password -and @($result.vms | Where-Object { $_.tpm }).Count -gt 0) {
        try {
            $g = Export-Guardian $password
            if ($g) { $result.pfx = $g.pfx; $result.certificates = $g.certs }
        } catch { $script:Errors.Add("Guardian-Zertifikate: $($_.Exception.Message)") }
    }
    $result.errors = $script:Errors.ToArray()
    return $result
}

Invoke-Main {
    param($Request)
    $p = $Request.params
    switch ([string]$p.action) {
        'describe' { Invoke-Describe $p }
        'checkpoint' { Invoke-Checkpoint $p }
        'remove' { Invoke-Remove $p }
        default { throw 'unbekannte Aktion' }
    }
}
