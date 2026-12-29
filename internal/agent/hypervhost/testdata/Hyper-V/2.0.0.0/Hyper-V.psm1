# Nachgebildete Cmdlets für TestScript. Die Umgebungsvariable WF_VMS nennt den
# Ordner mit den Dateien der VMs.
$root = $env:WF_VMS
$one = '0A1B2C3D-0000-4000-8000-000000000001'
$two = '0A1B2C3D-0000-4000-8000-000000000002'
$three = '0A1B2C3D-0000-4000-8000-000000000003'
$snap = '0A1B2C3D-0000-4000-8000-0000000000AA'

function New-TestVM($Id, $Name, $Gen, $State) {
    [pscustomobject]@{
        Id = [guid]$Id; Name = $Name; Generation = $Gen; Version = '12.0'; State = $State; ProcessorCount = 4
        MemoryStartup = 2GB; DynamicMemoryEnabled = $true; MemoryMinimum = 512MB; MemoryMaximum = 1TB
        ConfigurationLocation = $root; SnapshotFileLocation = $root
        AutomaticStartAction = 'StartIfRunning'; AutomaticStartDelay = 30; AutomaticStopAction = 'Save'; CheckpointType = 'Production'; Notes = "Zeile 1`nZeile 2"
    }
}
function Get-VM { New-TestVM $one 'Büro 1' 2 'Running'; New-TestVM $two 'leer' 1 'Off'; New-TestVM $three 'kaputt' 2 'Running' }
function Get-VMHostSupportedVersion { foreach ($v in '9.0', '12.0', '10.5') { [pscustomobject]@{ Version = [version]$v } } }
function Get-VMProcessor($VM) {
    if ($VM.Name -eq 'kaputt') { throw 'nicht lesbar' }
    [pscustomobject]@{ ExposeVirtualizationExtensions = $true; CompatibilityForMigrationEnabled = $false }
}
function Get-VMFirmware($VM) { [pscustomobject]@{ SecureBoot = 'On'; SecureBootTemplate = 'MicrosoftWindows' } }
function Get-VMSecurity($VM) { [pscustomobject]@{ TpmEnabled = $true; Shielded = $false } }
function Get-VMHardDiskDrive($VM, $VMSnapshot) {
    if ($VMSnapshot) { [pscustomobject]@{ ControllerType = 'SCSI'; ControllerNumber = 0; ControllerLocation = 0; Path = "$root\a.vhdx"; DiskNumber = $null }; return }
    if ($VM.Id -ne [guid]$one) { return }
    [pscustomobject]@{ ControllerType = 'SCSI'; ControllerNumber = 0; ControllerLocation = 0; Path = "$root\a_1.avhdx"; DiskNumber = $null }
    [pscustomobject]@{ ControllerType = 'SCSI'; ControllerNumber = 0; ControllerLocation = 2; Path = 'Disk 3 1.00 GB'; DiskNumber = 3 }
}
function Get-VHD($Path, [Parameter(ValueFromRemainingArguments)]$Rest) {
    if ($Path -like '*.avhdx') { [pscustomobject]@{ Path = $Path; ParentPath = "$root\a.vhdx"; VhdType = 'Differencing'; Size = 60GB } }
    else { [pscustomobject]@{ Path = $Path; ParentPath = ''; VhdType = 'Dynamic'; Size = 60GB } }
}
function Get-VMDvdDrive($VM) { if ($VM.Id -eq [guid]$one) { [pscustomobject]@{ ControllerType = 'SCSI'; ControllerNumber = 0; ControllerLocation = 1; Path = $null } } }
function Get-VMNetworkAdapter($VM) {
    if ($VM.Id -ne [guid]$one) { return }
    [pscustomobject]@{ Name = 'Netzwerkkarte'; SwitchName = 'Default Switch'; MacAddress = '00155D010203'; DynamicMacAddressEnabled = $false; MacAddressSpoofing = 'On'; VlanSetting = [pscustomobject]@{ OperationMode = 'Access'; AccessVlanId = 12 } }
}
function Get-VMSnapshot($VM, $SnapshotType) {
    if ($VM.Id -ne [guid]$one) { return }
    if ($SnapshotType -eq 'Recovery') {
        if ($env:WF_RECOVERY) { [pscustomobject]@{ Id = [guid]$env:WF_RECOVERY; Name = 'Büro 1 - (24.12.2026)'; ParentSnapshotId = [guid]$snap; SnapshotType = 'Recovery'; CreationTime = [datetime]::Now } }
        return
    }
    [pscustomobject]@{ Id = [guid]$snap; Name = 'vor Update'; ParentSnapshotId = $null; SnapshotType = 'Production'; CreationTime = [datetime]::new(2026, 12, 1, 8, 0, 0) }
}
function Get-VMAssignableDevice { [CmdletBinding()] param($VMName) }
function Get-VMGpuPartitionAdapter {
    [CmdletBinding()] param($VMName)
    if ($VMName -eq 'Büro 1') { [pscustomobject]@{ VMId = [guid]$one; InstancePath = '\\?\PCI#VEN_10DE' } }
}
function Get-VMIntegrationService($VM) {
    if ($VM.Id -ne [guid]$one) { return }
    [pscustomobject]@{ Id = "Microsoft:$one\2A34B1C2-FD73-4043-8A5B-DD2159BC743F"; Enabled = $true; PrimaryOperationalStatus = 'Ok' }
    [pscustomobject]@{ Id = "Microsoft:$one\5CED1297-4598-4915-A5FC-AD21BB4D02A4"; Enabled = $true; PrimaryOperationalStatus = 'Ok' }
}
