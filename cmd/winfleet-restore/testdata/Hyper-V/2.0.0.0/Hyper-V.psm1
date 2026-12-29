# Nachgebildete Cmdlets für TestVMScript. Jeder ändernde Aufruf steht als
# Zeile in der Datei WF_LOG; WF_MODE steuert die Antworten.
$mode = $env:WF_MODE
$old = 'D:\VMs'
$dir = $env:WF_DIR
$script:vm = [pscustomobject]@{ Id = [guid]'0a1b2c3d-0000-4000-8000-000000000001'; Name = 'Büro 1'; State = 'Saved' }
$script:drives = @(
    [pscustomobject]@{ ControllerType = 'SCSI'; ControllerNumber = 0; ControllerLocation = 0; Path = "$old\a-AutoRecovery.avhdx" }
    [pscustomobject]@{ ControllerType = 'SCSI'; ControllerNumber = 0; ControllerLocation = 1; Path = 'Disk 3' }
)
$script:adapter = [pscustomobject]@{ Name = 'Netzwerkkarte'; SwitchName = '' }
$script:connected = $false
function Log($t) { [IO.File]::AppendAllText($env:WF_LOG, "$t`n") }

# WMI für den Prüfpunkt der Sicherung. Nach dem Löschen steht die Festplatte
# erst bei der zweiten Abfrage wieder auf der Datei aus der Beschreibung.
$script:merge = -1
function Get-WmiObject($Namespace, $Class, $Filter) {
    if ($Class -eq 'Msvm_VirtualSystemSettingData') {
        if ($mode -eq 'norecovery') { return }
        $id = '0a1b2c3d-0000-4000-8000-0000000000bb'
        return [pscustomobject]@{ ConfigurationID = $id.ToUpperInvariant(); VirtualSystemType = 'Microsoft:Hyper-V:Snapshot:Recovery'; Path = [pscustomobject]@{ Path = "snap:$id" } }
    }
    $svc = New-Object psobject
    $svc | Add-Member -MemberType ScriptMethod -Name GetMethodParameters -Value { param($m) @{} }
    $svc | Add-Member -MemberType ScriptMethod -Name InvokeMethod -Value {
        param($m, $in, $opt)
        Log "$m $(@($in.Keys | ForEach-Object { "$_=$($in[$_])" }) -join ' ')"
        if ($m -eq 'DestroySnapshot') { $script:merge = 2 }
        @{ ReturnValue = 0 }
    }
    return $svc
}

function Get-VMHostSupportedVersion { foreach ($v in '9.0', '12.0') { [pscustomobject]@{ Version = [version]$v; IsDefault = ($v -eq '12.0') } } }
function Get-VM($Id) { if ($Id) { $script:vm } elseif ($mode -eq 'exists') { $script:vm } }
function Get-VHD($Path) {
    if ($Path -like '*b.avhdx') { throw 'Vorgänger nicht gefunden' }
    [pscustomobject]@{ Path = $Path; ParentPath = $(if ($Path -like '*.avhdx') { "$dir\Virtual Hard Disks\a.vhdx" } else { '' }) }
}
function Set-VHD($Path, $ParentPath) { Log "Set-VHD $Path $ParentPath" }
function Compare-VM {
    param($Path, [switch]$Register, $CompatibilityReport)
    if ($mode -eq 'reject') { throw 'Konfiguration unlesbar' }
    if ($Path) { Log "Compare-VM $Path $Register" }
    $i = $null
    if (-not $script:connected) { $i = @([pscustomobject]@{ MessageId = 33012; Message = 'Switch fehlt'; Source = $script:adapter }) }
    [pscustomobject]@{ VM = $script:vm; Incompatibilities = $i }
}
function Import-VM($CompatibilityReport) { Log 'Import-VM'; $CompatibilityReport.VM }
function Remove-VMSavedState($VM) { Log 'Remove-VMSavedState'; $script:vm.State = 'Off' }
function Remove-VM { param($VM, [switch]$Force) Log 'Remove-VM' }
function Get-VMHardDiskDrive($VM, $VMSnapshot) {
    if ($VMSnapshot) { return }
    if ($script:merge -gt 0 -and --$script:merge -eq 0) { $script:drives[0].Path = "$dir\Virtual Hard Disks\b.avhdx" }
    $script:drives
}
function Set-VMHardDiskDrive($VMHardDiskDrive, $Path) { Log "Set-Disk $($VMHardDiskDrive.ControllerLocation) $Path"; $VMHardDiskDrive.Path = $Path }
function Remove-VMHardDiskDrive($VMHardDiskDrive) { Log "Remove-Disk $($VMHardDiskDrive.ControllerLocation)"; $script:drives = @($script:drives | Where-Object { $_ -ne $VMHardDiskDrive }) }
function Add-VMHardDiskDrive($VM, $ControllerType, $ControllerNumber, $ControllerLocation, $Path) {
    Log "Add-Disk $ControllerType $ControllerNumber $ControllerLocation $Path"
    $script:drives += [pscustomobject]@{ ControllerType = $ControllerType; ControllerNumber = $ControllerNumber; ControllerLocation = $ControllerLocation; Path = $Path }
}
function Get-VMSnapshot($VM) { }
function Get-VMSwitch { if ($mode -eq 'switch') { [pscustomobject]@{ Name = 'Extern' } } }
function Connect-VMNetworkAdapter($VMNetworkAdapter, $SwitchName) { Log "Connect $SwitchName"; $VMNetworkAdapter.SwitchName = $SwitchName; $script:connected = $true }
function Disconnect-VMNetworkAdapter($VMNetworkAdapter) { Log 'Disconnect'; $script:connected = $true }
function Get-VMNetworkAdapter($VM) { $script:adapter }
function Remove-VMNetworkAdapter($VMNetworkAdapter) { Log 'Remove-Adapter' }
function Add-VMNetworkAdapter { param($VM, $Name, [switch]$Passthru, [switch]$IsLegacy, $StaticMacAddress) Log "Add-Adapter $Name $StaticMacAddress"; $script:adapter = [pscustomobject]@{ Name = $Name; SwitchName = '' }; $script:adapter }
function Set-VMNetworkAdapterVlan { param($VMNetworkAdapter, [switch]$Access, $VlanId) Log "Vlan $VlanId" }
function Set-VMNetworkAdapter($VMNetworkAdapter, $MacAddressSpoofing) { Log "Spoofing $MacAddressSpoofing" }
function New-VM {
    param($Name, $Generation, $MemoryStartupBytes, [switch]$NoVHD, $Path, $Version)
    Log "New-VM $Name $Generation $MemoryStartupBytes $Path $Version"
    $script:drives = @()
    $script:vm = [pscustomobject]@{ Id = [guid]'0a1b2c3d-0000-4000-8000-000000000009'; Name = $Name; State = 'Off' }
    $script:vm
}
function Set-VMProcessor($VM, $Count, $CompatibilityForMigrationEnabled, $ExposeVirtualizationExtensions) { Log "Processor $Count" }
function Set-VMMemory($VM, $DynamicMemoryEnabled, $MinimumBytes, $StartupBytes, $MaximumBytes) { Log "Memory $DynamicMemoryEnabled $MinimumBytes $MaximumBytes" }
function Get-VMDvdDrive($VM) { }
function Set-VMDvdDrive($VMDvdDrive, $Path) { }
function Remove-VMDvdDrive($VMDvdDrive) { }
function Add-VMDvdDrive($VM, $ControllerNumber, $ControllerLocation) { Log "Add-DVD $ControllerNumber $ControllerLocation" }
$script:scsi = 1
function Get-VMScsiController($VM) { 1..$script:scsi }
function Add-VMScsiController($VM) { $script:scsi++; Log 'Add-SCSI' }
function Set-VMFirmware($VM, $EnableSecureBoot, $SecureBootTemplate, $FirstBootDevice) { Log "Firmware $EnableSecureBoot $SecureBootTemplate $(if ($FirstBootDevice) { $FirstBootDevice.Path })" }
function Set-VMKeyProtector { param($VM, [switch]$NewLocalKeyProtector) Log 'KeyProtector' }
function Enable-VMTPM($VM) { Log 'TPM' }
function Set-VM($VM, $AutomaticStartDelay, $AutomaticStartAction, $AutomaticStopAction, $CheckpointType, $Notes) { Log "Set-VM $AutomaticStartAction $AutomaticStartDelay $AutomaticStopAction $CheckpointType $Notes" }
