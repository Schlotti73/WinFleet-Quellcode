# Probe von B6 auf der Test-VM: virtuelle Maschinen sichern und auf einem anderen Hyper-V-Host
# starten. Braucht verschachtelte Virtualisierung. Als Administrator ausfuehren, vorher Snapshot.
#
# Vorher auf dem echten Host, bei ausgeschalteter Test-VM:
#   Set-VMProcessor -VMName <Test-VM> -ExposeVirtualizationExtensions $true
#   Set-VMMemory -VMName <Test-VM> -DynamicMemoryEnabled $false -StartupBytes 8GB
# In der Test-VM, falls dort trotz eingeschaltetem Hyper-V keine VM startet (danach neu starten):
#   bcdedit /set hypervisorlaunchtype auto
# In der Test-VM: Windows 11 Pro oder Enterprise, C: mit 50 GB frei, zweites Volume (E:) mit 30 GB
# frei, eine ISO von Windows 11 im DVD-Laufwerk oder als Datei auf E: (-Iso <Datei>).
#
#   .\Test-B6.ps1 -Step prepare   schaltet Hyper-V ein (danach neu starten und erneut aufrufen) und
#                                 legt drei VMs an: eine mit Pruefpunkt, eine mit vTPM, eine aus
#   .\Test-B6.ps1 -Step checkpoint   nach prepare: prueft, ob Produktionspruefpunkte gehen und sich
#                                 daraus eine VM zurueckholen laesst (ohne Server und Agent)
#   .\Test-B6.ps1 -Step backup    richtet Server und Agent ein (Test-B2Lauf.ps1 -Phase install), sichert
#                                 zweimal, prueft Bericht, Konsistenz und dass keine VM pausiert; bricht
#                                 dann den Agent mitten im Pruefpunkt ab, er muss danach selbst aufraeumen
#   .\Test-B6.ps1 -Step restore   entfernt die VMs, ihre Dateien, den Switch und die Guardian-Zertifikate
#                                 dieses Hosts und holt alles mit winfleet-restore.exe zurueck
#   .\Test-B6.ps1 -Step backup,restore
#
# Zweiter Host: Den ganzen Ordner samt ergebnis und das Repository auf eine andere Test-VM mit
# Hyper-V kopieren und dort nur -Step restore -RepoPath <Ordner> ausfuehren.
# Ergebnis: ergebnis\b2lauf-b6-<Schritt>-<Zeit>.json und Logs. Nur fuer Test-VMs.
param(
    [ValidateSet('prepare', 'checkpoint', 'backup', 'restore')][string[]]$Step = @('prepare'),
    [string]$Iso = '',
    [string]$RepoPath = 'E:\WinFleet-B2\repo'
)
$ErrorActionPreference = 'Stop'
. (Join-Path (Split-Path -Parent $MyInvocation.MyCommand.Path) 'Test-B2Lauf.ps1') -Phase lib -RepoPath $RepoPath

$VmRoot = Join-Path $env:SystemDrive 'B6VMs'
$BackRoot = Join-Path $env:SystemDrive 'B6Zurueck'
$B6State = Join-Path $OutDir 'b6-state.json'
$SwitchName = 'B6-Netz'
$CertPath = 'Cert:\LocalMachine\Shielded VM Local Certificates'
# Umlaut im Namen: prueft die Zeichensaetze auf dem ganzen Weg.
$NamePlain = 'B6-B' + [char]0xFC + 'ro'
$NameTpm = 'B6-TPM'
$NameOff = 'B6-Aus'

function Get-B6State {
    $s = Read-Json $B6State
    if (-not $s) { throw 'Kein Stand der Probe; erst -Step prepare' }
    return $s
}
function Get-GuestCred($S) {
    return New-Object Management.Automation.PSCredential 'b6admin', (ConvertTo-SecureString $S.password -AsPlainText -Force)
}

# Fuehrt einen Block im Gast aus (PowerShell Direct); wartet, bis Windows dort bereit ist.
function Invoke-Guest([string]$Id, $Cred, [scriptblock]$Block, [int]$Minutes = 10) {
    $deadline = (Get-Date).AddMinutes($Minutes)
    $last = ''
    do {
        try {
            $ready = Invoke-Command -VMId $Id -Credential $Cred -ErrorAction Stop -ScriptBlock {
                $p = Get-ItemProperty 'HKLM:\SYSTEM\Setup'
                ($p.SystemSetupInProgress -eq 0) -and ($p.OOBEInProgress -eq 0)
            }
            if ($ready) { return Invoke-Command -VMId $Id -Credential $Cred -ErrorAction Stop -ScriptBlock $Block }
            $last = 'Setup laeuft noch'
        } catch { $last = $_.Exception.Message }
        Start-Sleep -Seconds 10
    } while ((Get-Date) -lt $deadline)
    throw "Gast nicht erreichbar: $last"
}

function Stop-Guest([string]$Name) {
    Stop-VM -Name $Name -Force
    while ((Get-VM -Name $Name).State -ne 'Off') { Start-Sleep -Seconds 2 }
}

# --- prepare ------------------------------------------------------------------------------------

function New-BaseDisk([string]$Path, [string]$Password) {
    $mounted = $false
    $image = ''
    if ($Iso) {
        $d = Mount-DiskImage -ImagePath (Resolve-Path $Iso).Path -PassThru | Get-Volume
        $mounted = $true
        $roots = @("$($d.DriveLetter):\")
    } else { $roots = @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=5' | ForEach-Object { "$($_.DeviceID)\" }) }
    foreach ($r in $roots) { foreach ($f in 'install.wim', 'install.esd') { $p = Join-Path $r "sources\$f"; if (-not $image -and (Test-Path $p)) { $image = $p } } }
    if (-not $image) { throw 'Keine ISO von Windows 11 gefunden; ins DVD-Laufwerk legen oder -Iso <Datei> angeben.' }
    $all = @(Get-WindowsImage -ImagePath $image)
    $pick = @($all | Where-Object { $_.ImageName -match ' (Pro|Enterprise)$' } | Select-Object -First 1)
    if ($pick.Count -eq 0) { $pick = @($all[0]) }
    $info = Get-WindowsImage -ImagePath $image -Index $pick[0].ImageIndex
    $lang = [string](@($info.Languages)[0])
    if (-not $lang) { $lang = 'en-US' }
    Write-Host "Gast: $($pick[0].ImageName), $lang. Das Entpacken dauert einige Minuten ..."
    [void](New-VHD -Path $Path -SizeBytes 64GB -Dynamic)
    $disk = Mount-VHD -Path $Path -Passthru | Get-Disk
    try {
        Initialize-Disk -Number $disk.Number -PartitionStyle GPT
        $efi = New-Partition -DiskNumber $disk.Number -Size 260MB -AssignDriveLetter
        [void]($efi | Format-Volume -FileSystem FAT32 -Confirm:$false)
        $win = New-Partition -DiskNumber $disk.Number -UseMaximumSize -AssignDriveLetter
        [void]($win | Format-Volume -FileSystem NTFS -Confirm:$false)
        $w = "$($win.DriveLetter):"
        [void](Expand-WindowsImage -ImagePath $image -Index $pick[0].ImageIndex -ApplyPath "$w\" -Compact)
        & "$env:SystemRoot\System32\bcdboot.exe" "$w\Windows" /s "$($efi.DriveLetter):" /f UEFI | Out-Host
        if ($LASTEXITCODE -ne 0) { throw 'bcdboot fehlgeschlagen' }
        $c = 'processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS"'
        $xml = @"
<?xml version="1.0" encoding="utf-8"?>
<unattend xmlns="urn:schemas-microsoft-com:unattend" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State">
  <settings pass="specialize">
    <component name="Microsoft-Windows-Shell-Setup" $c><ComputerName>B6GAST</ComputerName></component>
    <component name="Microsoft-Windows-SecureStartup-FilterDriver" $c><PreventDeviceEncryption>true</PreventDeviceEncryption></component>
    <component name="Microsoft-Windows-Deployment" $c><RunSynchronous>
      <RunSynchronousCommand wcm:action="add"><Order>1</Order><Path>reg.exe add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System /v LocalAccountTokenFilterPolicy /t REG_DWORD /d 1 /f</Path></RunSynchronousCommand>
    </RunSynchronous></component>
  </settings>
  <settings pass="oobeSystem">
    <component name="Microsoft-Windows-International-Core" $c><InputLocale>$lang</InputLocale><SystemLocale>$lang</SystemLocale><UILanguage>$lang</UILanguage><UserLocale>$lang</UserLocale></component>
    <component name="Microsoft-Windows-Shell-Setup" $c>
      <OOBE><HideEULAPage>true</HideEULAPage><HideOnlineAccountScreens>true</HideOnlineAccountScreens><HideWirelessSetupInOOBE>true</HideWirelessSetupInOOBE><ProtectYourPC>3</ProtectYourPC></OOBE>
      <UserAccounts><LocalAccounts><LocalAccount wcm:action="add"><Name>b6admin</Name><Group>Administrators</Group><Password><Value>$Password</Value><PlainText>true</PlainText></Password></LocalAccount></LocalAccounts></UserAccounts>
    </component>
  </settings>
</unattend>
"@
        New-Item -ItemType Directory -Path "$w\Windows\Panther" -Force | Out-Null
        [IO.File]::WriteAllText("$w\Windows\Panther\unattend.xml", $xml)
        Set-Partition -DiskNumber $disk.Number -PartitionNumber $efi.PartitionNumber -GptType '{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}'
    } finally {
        Dismount-VHD -Path $Path
        if ($mounted) { [void](Dismount-DiskImage -ImagePath (Resolve-Path $Iso).Path) }
    }
}

function New-ProbeVM([string]$Name, [string]$Parent, [int]$Generation, [int64]$Memory) {
    $dir = Join-Path $VmRoot $Name
    $disk = Join-Path $dir 'Virtual Hard Disks\platte.vhdx'
    New-Item -ItemType Directory -Path (Split-Path -Parent $disk) -Force | Out-Null
    [void](New-VHD -Path $disk -ParentPath $Parent -Differencing)
    $vm = New-VM -Name $Name -Generation $Generation -MemoryStartupBytes $Memory -VHDPath $disk -Path $VmRoot -SwitchName $SwitchName
    Set-VM -VM $vm -SnapshotFileLocation $dir -AutomaticCheckpointsEnabled $false -AutomaticStartAction Nothing -AutomaticStopAction ShutDown
    Set-VMProcessor -VM $vm -Count 2
    return Get-VM -Id $vm.Id
}

# Startet eine leere VM. Nur das belegt, dass der Hypervisor hier wirklich laeuft: In einer VM meldet
# Win32_ComputerSystem.HypervisorPresent immer True, auch ohne verschachtelte Virtualisierung.
function Assert-NestedStart {
    $name = 'B6-Starttest'
    Get-VM -Name $name -ErrorAction SilentlyContinue | Where-Object State -eq 'Off' | Remove-VM -Force
    $vm = New-VM -Name $name -Generation 2 -MemoryStartupBytes 256MB -NoVHD
    try {
        Start-VM -VM $vm
        Stop-VM -VM $vm -TurnOff -Force
    } catch {
        $launch = (& "$env:SystemRoot\System32\bcdedit.exe" /enum '{current}' | Select-String 'hypervisorlaunchtype') -join ''
        $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Hyper-V-Hypervisor' } -MaxEvents 3 -ErrorAction SilentlyContinue |
                ForEach-Object { "  $($_.TimeCreated) Ereignis $($_.Id): $($_.Message)" }) -join "`n"
        throw @"
In dieser VM startet keine weitere VM: $($_.Exception.Message)
Meist reicht der echte Host die Virtualisierung nicht durch. Diese VM herunterfahren (nicht neu starten), dann auf dem Host:
  Set-VMProcessor -VMName <Test-VM> -ExposeVirtualizationExtensions `$true
  Get-VMProcessor -VMName <Test-VM> | Format-List ExposeVirtualizationExtensions
Ein zurueckgesetzter Snapshot setzt auch diese Einstellung zurueck.
Startart des Hypervisors: $(if ($launch) { $launch } else { 'nicht gesetzt' })
$ev
"@
    } finally {
        Remove-VM -Name $name -Force -ErrorAction SilentlyContinue
    }
}

# Raeumt einen abgebrochenen prepare weg: nur, wenn es noch keinen Stand der Probe gibt.
function Remove-HalfPrepared {
    if (-not (Test-Path $VmRoot) -or (Test-Path $B6State)) { return }
    Write-Host "Raeume den abgebrochenen Versuch weg ($VmRoot) ..."
    foreach ($n in 'B6-Einrichten', $NamePlain, $NameTpm, $NameOff) {
        $vm = Get-VM -Name $n -ErrorAction SilentlyContinue
        if (-not $vm) { continue }
        if ($vm.State -ne 'Off') { Stop-VM -VM $vm -TurnOff -Force }
        Remove-VM -VM $vm -Force
    }
    Get-ChildItem $VmRoot -Recurse -Include '*.vhdx', '*.avhdx' -File | ForEach-Object { Dismount-DiskImage -ImagePath $_.FullName -ErrorAction SilentlyContinue | Out-Null }
    Remove-Item $VmRoot -Recurse -Force
}

function Invoke-Prepare {
    $c = [ordered]@{}
    if (-not (Get-Service vmms -ErrorAction SilentlyContinue)) {
        Write-Host 'Schalte Hyper-V ein ...'
        [void](Enable-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V-All -All -NoRestart)
        Write-Host 'Fertig. Jetzt neu starten und denselben Befehl noch einmal ausfuehren.' -ForegroundColor Yellow
        return
    }
    if ((Get-Service vmms).Status -ne 'Running') { throw 'Der Dienst vmms laeuft nicht. Neu starten und erneut versuchen.' }
    Assert-NestedStart
    Remove-HalfPrepared
    if (Test-Path $VmRoot) { throw "$VmRoot gibt es schon; Snapshot zuruecksetzen." }
    $free = (Get-PSDrive ($env:SystemDrive[0])).Free
    if ($free -lt 45GB) { throw "Auf $env:SystemDrive sind nur $([math]::Round($free / 1GB)) GB frei, noetig sind 45 GB." }
    $basis = Join-Path $VmRoot 'Basis'
    New-Item -ItemType Directory -Path $basis -Force | Out-Null
    if (-not (Get-VMSwitch -Name $SwitchName -ErrorAction SilentlyContinue)) { [void](New-VMSwitch -Name $SwitchName -SwitchType Private) }
    $s = [ordered]@{ password = 'B6-' + [guid]::NewGuid().ToString('N').Substring(0, 20) }
    $cred = Get-GuestCred ([pscustomobject]$s)

    # Windows einmal fertig einrichten, dann als gemeinsame Basis zweier VMs nutzen. Die Basis liegt
    # in einem anderen Ordner als die Festplatten der VMs.
    $base = Join-Path $basis 'windows.vhdx'
    New-BaseDisk $base $s.password
    $setup = New-VM -Name 'B6-Einrichten' -Generation 2 -MemoryStartupBytes 3GB -VHDPath $base -Path $VmRoot
    Set-VM -VM $setup -AutomaticCheckpointsEnabled $false
    Set-VMProcessor -VM $setup -Count 2
    Start-VM -VM $setup
    Write-Host 'Windows im Gast richtet sich ein, das kann 10 bis 30 Minuten dauern ...'
    $ver = Invoke-Guest $setup.Id $cred { [Environment]::OSVersion.Version.ToString() } 60
    $c.guest_installed = [ordered]@{ ok = [bool]$ver; version = $ver }
    Stop-Guest 'B6-Einrichten'
    Remove-VM -Name 'B6-Einrichten' -Force

    $plain = New-ProbeVM $NamePlain $base 2 2GB
    $tpm = New-ProbeVM $NameTpm $base 2 2GB
    Set-VMKeyProtector -VM $tpm -NewLocalKeyProtector
    Enable-VMTPM -VM $tpm

    # Die dritte VM bleibt aus: Generation 1, kleine Datenplatte mit Vorgaenger in einem anderen
    # Ordner, feste MAC, VLAN und Pruefpunkt.
    $small = Join-Path $basis 'daten.vhdx'
    [void](New-VHD -Path $small -SizeBytes 1GB -Dynamic)
    $part = Mount-VHD -Path $small -Passthru | Initialize-Disk -PartitionStyle MBR -PassThru | New-Partition -UseMaximumSize -AssignDriveLetter
    [void]($part | Format-Volume -FileSystem NTFS -NewFileSystemLabel 'B6DATEN' -Confirm:$false)
    Write-Random "$($part.DriveLetter):\inhalt\zufall.bin" (50 * $MB)
    $s.off_sha = Get-Sha "$($part.DriveLetter):\inhalt\zufall.bin"
    Dismount-VHD -Path $small
    $off = New-ProbeVM $NameOff $small 1 512MB
    Set-VMNetworkAdapter -VM $off -StaticMacAddress '00155DB60001'
    Set-VMNetworkAdapterVlan -VM $off -Access -VlanId 12
    Checkpoint-VM -VM $off -SnapshotName 'vorher'

    Start-VM -VM $plain
    Start-VM -VM $tpm
    $block = {
        New-Item -ItemType Directory -Path C:\B6 -Force | Out-Null
        $b = New-Object byte[] (20MB)
        $r = [Security.Cryptography.RandomNumberGenerator]::Create(); $r.GetBytes($b)
        [IO.File]::WriteAllBytes('C:\B6\daten.bin', $b)
        (Get-FileHash C:\B6\daten.bin -Algorithm SHA256).Hash.ToLower()
    }
    $s.plain_sha = [string](Invoke-Guest $plain.Id $cred $block 20)
    $s.tpm_sha = [string](Invoke-Guest $tpm.Id $cred $block 20)
    # Ein Schluessel, der nur mit genau diesem vTPM nutzbar ist: belegt nach dem Restore, dass der
    # Inhalt des vTPM mitgekommen ist und nicht nur ein neues da ist.
    $s.tpm_cert = [string](Invoke-Guest $tpm.Id $cred {
            (New-SelfSignedCertificate -Subject 'CN=B6 vTPM' -Provider 'Microsoft Platform Crypto Provider' -CertStoreLocation Cert:\LocalMachine\My -KeyExportPolicy NonExportable).Thumbprint
        })
    $c.guests_ready = [ordered]@{ ok = ($s.plain_sha.Length -eq 64 -and $s.tpm_sha.Length -eq 64) }
    $c.tpm_key = [ordered]@{ ok = ($s.tpm_cert.Length -eq 40); thumbprint = $s.tpm_cert }
    Checkpoint-VM -VM $plain -SnapshotName 'im Betrieb'
    $s.plain = [string]$plain.Id; $s.tpm = [string]$tpm.Id; $s.off = [string]$off.Id
    $svc = @(Get-VM | Get-VMIntegrationService | ForEach-Object { [ordered]@{ vm = $_.VMName; id = $_.Id; enabled = $_.Enabled; status = [string]$_.PrimaryOperationalStatus } })
    $c.integration = [ordered]@{ ok = $true; services = $svc }
    $c.guardian_certs = [ordered]@{ ok = (@(Get-ChildItem $CertPath).Count -gt 0); thumbprints = @(Get-ChildItem $CertPath | ForEach-Object { $_.Thumbprint }) }
    $s | ConvertTo-Json | Set-Content $B6State -Encoding UTF8
    Save-Result 'b6-prepare' $c
}

# --- checkpoint ---------------------------------------------------------------------------------
#
# Klaert vor dem Bauen, ob Windows 11 laufende VMs ueber einen Produktionspruefpunkt sauber sichert
# (S6): Windows 11 meldet keinen Hyper-V-Writer an. Verglichen werden zwei Wege:
#   cmdlet    Checkpoint-VM mit CheckpointType ProductionOnly (weicht nie auf einen Standardpruefpunkt aus)
#   recovery  Wiederherstellungspruefpunkt ueber WMI, laesst die Einstellungen der VM unveraendert
# Jeder Weg laeuft einmal ganz durch: Pruefpunkt, Kopie der Dateien aus einem Snapshot des Laufwerks,
# Pruefpunkt weg, VM entfernen, aus der Kopie importieren, Pruefpunkt anwenden, starten.

function Get-Prop0($Object, [string]$Name) {
    if ($null -eq $Object) { return $null }
    $p = $Object.PSObject.Properties[$Name]
    if ($p) { return $p.Value }
    return $null
}

function Get-HostEvents([datetime]$Since) {
    $out = @()
    foreach ($log in 'Microsoft-Windows-Hyper-V-VMMS-Admin', 'Microsoft-Windows-Hyper-V-Worker-Admin') {
        $out += @(Get-WinEvent -FilterHashtable @{ LogName = $log; Level = 1, 2, 3; StartTime = $Since } -MaxEvents 25 -ErrorAction SilentlyContinue |
                ForEach-Object { "$($_.TimeCreated.ToString('HH:mm:ss')) $($_.Id) $($_.Message)" })
    }
    return $out
}

$GuestEvents = {
    param($since)
    $out = @()
    foreach ($f in @{ LogName = 'Application'; ProviderName = 'VSS' }, @{ LogName = 'System'; ProviderName = 'volsnap' }, @{ LogName = 'Application'; Level = 1, 2 }) {
        $f.StartTime = $since
        $out += @(Get-WinEvent -FilterHashtable $f -MaxEvents 15 -ErrorAction SilentlyContinue | ForEach-Object { "$($_.TimeCreated.ToString('HH:mm:ss')) $($_.ProviderName) $($_.Id) $($_.Message)" })
    }
    $out
}
function Get-GuestEvents([string]$Id, $Cred, [datetime]$Since) {
    # Die Uhr im Gast kann abweichen, darum mit Vorlauf.
    try { return @(Invoke-Command -VMId $Id -Credential $Cred -ScriptBlock $GuestEvents -ArgumentList $Since.AddMinutes(-2) -ErrorAction Stop | ForEach-Object { [string]$_ }) }
    catch { return @("nicht lesbar: $($_.Exception.Message)") }
}

$Ns = 'root\virtualization\v2'
function Wait-WmiJob($Out, [string]$What) {
    $rc = [int]$Out['ReturnValue']
    if ($rc -eq 0) { return }
    if ($rc -ne 4096) { throw "${What}: Rueckgabe $rc" }
    $job = [wmi]([string]$Out['Job'])
    $deadline = (Get-Date).AddMinutes(10)
    while ([int]$job.JobState -in 2, 3, 4) {
        if ((Get-Date) -gt $deadline) { throw "${What}: dauert laenger als 10 Minuten" }
        Start-Sleep -Milliseconds 300
        $job.Get()
    }
    if ([int]$job.JobState -ne 7) { throw "${What}: $($job.ErrorDescription) (Code $($job.ErrorCode), Zustand $($job.JobState))" }
}

# Pruefpunkte einer VM, auch solche, die Get-VMSnapshot ohne Typ nicht zeigt.
function Get-AllSnapshots([string]$Id) {
    $vm = Get-VM -Id $Id
    $seen = @{}
    foreach ($s in @(@(Get-VMSnapshot -VM $vm) + @(Get-VMSnapshot -VM $vm -SnapshotType Recovery -ErrorAction SilentlyContinue))) {
        if ($s -and -not $seen["$($s.Id)"]) { $seen["$($s.Id)"] = $true; $s }
    }
}
function Get-WmiSnapshots([string]$Id) {
    return @(Get-WmiObject -Namespace $Ns -Class Msvm_VirtualSystemSettingData -Filter "VirtualSystemIdentifier='$Id'" |
            Where-Object { $_.VirtualSystemType -like 'Microsoft:Hyper-V:Snapshot:*' })
}

# Legt einen Pruefpunkt an und liefert seine Kennung.
function New-ProbeCheckpoint([string]$Id, [string]$Method, [string]$Name) {
    $old = @(Get-WmiSnapshots $Id | ForEach-Object { $_.ConfigurationID })
    if ($Method -eq 'cmdlet') {
        $vm = Get-VM -Id $Id
        $type = $vm.CheckpointType
        Set-VM -VM $vm -CheckpointType ProductionOnly
        try { Checkpoint-VM -VM $vm -SnapshotName $Name } finally { Set-VM -VM (Get-VM -Id $Id) -CheckpointType $type }
    } else {
        $svc = Get-WmiObject -Namespace $Ns -Class Msvm_VirtualSystemSnapshotService
        $sys = Get-WmiObject -Namespace $Ns -Class Msvm_ComputerSystem -Filter "Name='$Id'"
        $set = ([wmiclass]"\\.\${Ns}:Msvm_VirtualSystemSnapshotSettingData").CreateInstance()
        $set.ConsistencyLevel = 1
        $set.IgnoreNonSnapshottableDisks = $true
        if ($set.PSObject.Properties['GuestBackupType']) { $set.GuestBackupType = 2 }
        $in = $svc.GetMethodParameters('CreateSnapshot')
        $in['AffectedSystem'] = $sys.Path.Path
        $in['SnapshotSettings'] = $set.GetText([Management.TextFormat]::WmiDtd20)
        $in['SnapshotType'] = [uint16]32768
        Wait-WmiJob ($svc.InvokeMethod('CreateSnapshot', $in, $null)) 'CreateSnapshot'
    }
    $new = @(Get-WmiSnapshots $Id | Where-Object { $old -notcontains $_.ConfigurationID })
    if ($new.Count -ne 1) { throw "neuer Pruefpunkt nicht eindeutig: $($new.Count)" }
    return $new[0]
}

function Remove-ProbeCheckpoint([string]$Id, [string]$SnapId) {
    $s = @(Get-WmiSnapshots $Id | Where-Object { $_.ConfigurationID -eq $SnapId })
    if ($s.Count -eq 0) { throw 'Pruefpunkt nicht gefunden' }
    $svc = Get-WmiObject -Namespace $Ns -Class Msvm_VirtualSystemSnapshotService
    $in = $svc.GetMethodParameters('DestroySnapshot')
    $in['AffectedSnapshot'] = $s[0].Path.Path
    Wait-WmiJob ($svc.InvokeMethod('DestroySnapshot', $in, $null)) 'DestroySnapshot'
}

# Wartet, bis die aktive Festplatte wieder die von vorher ist, also alles zusammengefuehrt ist.
function Wait-Merged([string]$Id, [string]$Disk, [int]$Minutes = 10) {
    $deadline = (Get-Date).AddMinutes($Minutes)
    do {
        $now = [string]@(Get-VMHardDiskDrive -VM (Get-VM -Id $Id))[0].Path
        if ($now -eq $Disk) { return $now }
        Start-Sleep -Milliseconds 500
    } while ((Get-Date) -lt $deadline)
    return $now
}

function Get-Chain([string]$Path) {
    $out = @()
    while ($Path) { $out += $Path; $Path = [string](Get-VHD -Path $Path).ParentPath }
    return $out
}

function Add-VMRights([string]$Dir, [string]$Id) {
    $b = ([guid]$Id).ToByteArray()
    $sid = 'S-1-5-83-1-{0}-{1}-{2}-{3}' -f [BitConverter]::ToUInt32($b, 0), [BitConverter]::ToUInt32($b, 4), [BitConverter]::ToUInt32($b, 8), [BitConverter]::ToUInt32($b, 12)
    $acl = [IO.Directory]::GetAccessControl($Dir, 'Access')
    $who = New-Object Security.Principal.SecurityIdentifier $sid
    $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule $who, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow'))
    [IO.Directory]::SetAccessControl($Dir, $acl)
}

# Dateien der VM aus dem Snapshot des Laufwerks kopieren. Die gemeinsame Basis bleibt liegen, sie
# aendert sich nie. Liefert die neuen Pfade zu den alten.
function Copy-FromShadow([string]$Shadow, [string[]]$Files, [string]$Dir, [string]$Basis) {
    $link = Join-Path $env:SystemDrive ('B6Schatten-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
    & "$env:SystemRoot\System32\cmd.exe" /c mklink /d $link "$Shadow\" | Out-Null
    $map = @{}
    try {
        foreach ($f in $Files) {
            if ($f -like "$Basis\*") { continue }
            $sub = 'Virtual Hard Disks'
            if ($f -match '\\(Virtual Machines|Snapshots)\\') { $sub = $Matches[1] }
            $to = Join-Path (Join-Path $Dir $sub) (Split-Path -Leaf $f)
            New-Item -ItemType Directory -Path (Split-Path -Parent $to) -Force | Out-Null
            Copy-Item -LiteralPath (Join-Path $link $f.Substring(3)) -Destination $to
            $map[$f] = $to
        }
    } finally { [IO.Directory]::Delete($link) }
    return $map
}

function Test-Roundtrip([string]$Id, [string]$Method, $Cred, [string]$Dir) {
    $r = [ordered]@{ ok = $false; method = $Method; vm = (Get-VM -Id $Id).Name; step = 'start' }
    $t0 = Get-Date
    $basis = Join-Path $VmRoot 'Basis'
    $snapId = ''; $shadow = $null; $removed = $false; $disk = ''
    $write = {
        param($name)
        $b = New-Object byte[] (5MB)
        $x = [Security.Cryptography.RandomNumberGenerator]::Create(); $x.GetBytes($b)
        # Ohne Flush: Nur ein sauberer Pruefpunkt bringt die Datei sicher auf die Platte.
        [IO.File]::WriteAllBytes("C:\B6\$name.bin", $b)
        $h = [Security.Cryptography.SHA256]::Create()
        ([BitConverter]::ToString($h.ComputeHash($b)) -replace '-', '').ToLower()
    }
    try {
        $vm = Get-VM -Id $Id
        $r.checkpoint_type = [string]$vm.CheckpointType
        $disk = [string]@(Get-VMHardDiskDrive -VM $vm)[0].Path
        $r.disk_before = $disk
        $up = $vm.Uptime.TotalSeconds; $upAt = Get-Date
        $tag = $Method + '-' + [guid]::NewGuid().ToString('N').Substring(0, 6)

        $r.step = 'checkpoint'
        $before = [string](Invoke-Command -VMId $Id -Credential $Cred -ScriptBlock $write -ArgumentList "vorher-$tag")
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $cp = New-ProbeCheckpoint $Id $Method "WinFleet-$tag"
        $r.create_seconds = [math]::Round($sw.Elapsed.TotalSeconds, 1)
        $snapId = [string]$cp.ConfigurationID
        $r.snapshot = [ordered]@{ id = $snapId; type = [string]$cp.VirtualSystemType; subtype = [string](Get-Prop0 $cp 'VirtualSystemSubType'); consistency = [string](Get-Prop0 $cp 'ConsistencyLevel'); user_type = [string](Get-Prop0 $cp 'UserSnapshotType') }
        $all = @(Get-AllSnapshots $Id)
        $r.visible = @($all | ForEach-Object { "$($_.Id) $($_.SnapshotType) $($_.Name)" })
        $after = [string](Invoke-Command -VMId $Id -Credential $Cred -ScriptBlock $write -ArgumentList "nachher-$tag")
        $vm = Get-VM -Id $Id
        $active = [string]@(Get-VMHardDiskDrive -VM $vm)[0].Path
        $r.disk_during = $active
        $r.uptime_gap = [math]::Round(((Get-Date) - $upAt).TotalSeconds - ($vm.Uptime.TotalSeconds - $up), 1)

        $r.step = 'shadow'
        $files = @(Get-Chain $active)
        $files += @(Get-ChildItem -LiteralPath (Join-Path $vm.ConfigurationLocation 'Virtual Machines') -File | Where-Object { $_.Name -like "$Id*" } | ForEach-Object { $_.FullName })
        foreach ($x in @($all | ForEach-Object { [string]$_.Id }) + $snapId | Sort-Object -Unique) {
            # Nach einem Import liegen aeltere Pruefpunkte woanders als neue.
            $files += @($VmRoot, (Split-Path -Parent $Dir) | Where-Object { Test-Path $_ } | ForEach-Object { Get-ChildItem -LiteralPath $_ -Recurse -File } |
                    Where-Object { $_.Name -like "$x*" -and $_.FullName -match '\\Snapshots\\' } | ForEach-Object { $_.FullName })
        }
        $r.files = @($files | ForEach-Object { "$((Get-Item -LiteralPath $_).Length) $_" })
        $o = ([wmiclass]'\\.\root\cimv2:Win32_ShadowCopy').Create("$env:SystemDrive\", 'ClientAccessible')
        if ($o.ReturnValue -ne 0) { throw "Win32_ShadowCopy.Create: $($o.ReturnValue)" }
        $shadow = Get-WmiObject Win32_ShadowCopy | Where-Object { $_.ID -eq $o.ShadowID }

        $r.step = 'delete checkpoint'
        $sw.Restart()
        Remove-ProbeCheckpoint $Id $snapId
        $r.delete_seconds = [math]::Round($sw.Elapsed.TotalSeconds, 1)
        $r.disk_after = Wait-Merged $Id $disk
        $r.merge_seconds = [math]::Round($sw.Elapsed.TotalSeconds, 1)
        $r.merged = ($r.disk_after -eq $disk -and -not (Test-Path -LiteralPath $active))
        $r.checkpoint_type_after = [string](Get-VM -Id $Id).CheckpointType
        $r.running_after = [string](Get-VM -Id $Id).State

        $r.step = 'copy'
        $sw.Restart()
        $map = Copy-FromShadow $shadow.DeviceObject $files $Dir $basis
        $r.copy_seconds = [math]::Round($sw.Elapsed.TotalSeconds)
        $shadow.Delete(); $shadow = $null

        # Ab hier gibt es die VM nur noch als Kopie.
        $r.step = 'import'
        Stop-VM -VM (Get-VM -Id $Id) -TurnOff -Force
        Remove-VM -VM (Get-VM -Id $Id) -Force
        $removed = $true
        Add-VMRights $Dir $Id
        Add-VMRights $basis $Id
        $chain = @(Get-Chain0 $files $map $basis)
        for ($i = $chain.Count - 2; $i -ge 0; $i--) {
            $p = ''
            try { $p = [string](Get-VHD -Path $chain[$i]).ParentPath } catch { $p = '' }
            if ($p -ne $chain[$i + 1]) { Set-VHD -Path $chain[$i] -ParentPath $chain[$i + 1] }
        }
        $rep = Compare-VM -Path $map[@($files | Where-Object { $_ -like "*\Virtual Machines\$Id.vmcx" })[0]] -Register
        $r.incompatible_first = @($rep.Incompatibilities | ForEach-Object { "$($_.MessageId) $($_.Message)" })
        $r.imported_state = [string]$rep.VM.State
        if ($r.imported_state -eq 'Saved') { Remove-VMSavedState -VM $rep.VM }
        $drives = @(Get-VMHardDiskDrive -VM $rep.VM)
        foreach ($s in @(Get-VMSnapshot -VM $rep.VM)) { $drives += @(Get-VMHardDiskDrive -VMSnapshot $s) }
        $r.imported_disks = @($drives | ForEach-Object { [string]$_.Path })
        foreach ($d in $drives) { if ($map[[string]$d.Path]) { Set-VMHardDiskDrive -VMHardDiskDrive $d -Path $map[[string]$d.Path] } }
        $rep = Compare-VM -CompatibilityReport $rep
        $r.incompatible = @($rep.Incompatibilities | ForEach-Object { "$($_.MessageId) $($_.Message)" })
        $vm = Import-VM -CompatibilityReport $rep

        $r.step = 'apply'
        $r.snapshots_imported = @(Get-WmiSnapshots $Id | ForEach-Object { "$($_.ConfigurationID) $($_.VirtualSystemType) $($_.ElementName)" })
        $s = @(Get-WmiSnapshots $Id | Where-Object { $_.ConfigurationID -eq $snapId })
        if ($s.Count -eq 0) { throw 'Der Pruefpunkt fehlt nach dem Import' }
        $svc = Get-WmiObject -Namespace $Ns -Class Msvm_VirtualSystemSnapshotService
        $in = $svc.GetMethodParameters('ApplySnapshot')
        $in['Snapshot'] = $s[0].Path.Path
        Wait-WmiJob ($svc.InvokeMethod('ApplySnapshot', $in, $null)) 'ApplySnapshot'
        $r.applied_state = [string](Get-VM -Id $Id).State
        $r.disk_applied = [string]@(Get-VMHardDiskDrive -VM (Get-VM -Id $Id))[0].Path
        Remove-ProbeCheckpoint $Id $snapId
        $r.disk_final = Wait-Merged $Id $map[$disk]
        $r.final_clean = ($r.disk_final -eq $map[$disk])
        $r.checkpoints_final = @(Get-WmiSnapshots $Id).Count

        $r.step = 'boot'
        Start-VM -VM (Get-VM -Id $Id)
        $got = Invoke-Guest $Id $Cred { Get-ChildItem C:\B6\*.bin | ForEach-Object { "$($_.BaseName)=$((Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLower())" } } 15
        $got = @($got | ForEach-Object { [string]$_ })
        $r.content = $got
        $r.before_kept = ($got -contains "vorher-$tag=$before")
        $r.after_absent = (@($got | Where-Object { $_ -like "nachher-$tag=*" }).Count -eq 0)
        $r.step = 'done'
        $r.ok = ($r.merged -and $r.final_clean -and $r.before_kept -and $r.after_absent -and $after)
    } catch {
        $r.error = "$($_.Exception.Message) (Zeile $($_.InvocationInfo.ScriptLineNumber))"
    }
    $r.seconds = [math]::Round(((Get-Date) - $t0).TotalSeconds)
    $r.host_events = @(Get-HostEvents $t0)
    if ((Get-VM -Id $Id -ErrorAction SilentlyContinue | Where-Object State -eq 'Running')) { $r.guest_events = @(Get-GuestEvents $Id $Cred $t0) }
    # Aufraeumen, soweit die VM noch das Original ist.
    if ($shadow) { try { $shadow.Delete() } catch { } }
    if (-not $removed -and $snapId -and $disk -and $r.step -in 'checkpoint', 'shadow') {
        try { Remove-ProbeCheckpoint $Id $snapId; [void](Wait-Merged $Id $disk) } catch { $r.cleanup = $_.Exception.Message }
    }
    $r.vm_lost = ($removed -and $r.step -ne 'done')
    Write-Host "$($r.vm) $Method`: $(if ($r.ok) { 'OK' } else { "FEHLER bei $($r.step): $($r.error)" })"
    return $r
}

# Kette der Festplatten nach dem Kopieren: neue Pfade, die Basis am alten Ort.
function Get-Chain0([string[]]$Files, $Map, [string]$Basis) {
    foreach ($f in $Files) {
        if ($f -notmatch '\.a?vhdx$') { continue }
        if ($Map[$f]) { $Map[$f] } elseif ($f -like "$Basis\*") { $f }
    }
}

function Invoke-Checkpoint {
    $c = [ordered]@{}
    if ($PSVersionTable.PSVersion.Major -ne 5) { throw 'Bitte in Windows PowerShell 5.1 ausfuehren (powershell.exe).' }
    $s = Get-B6State
    foreach ($v in $s.plain, $s.tpm) {
        if (-not (Get-VM -Id $v -ErrorAction SilentlyContinue)) { throw 'Die Probe-VMs fehlen (restore entfernt sie). Erst .\Test-B6.ps1 -Step prepare ausfuehren.' }
    }
    $need = 25GB
    $free = (Get-PSDrive ($env:SystemDrive[0])).Free
    if ($free -lt $need) { throw "Auf $env:SystemDrive sind nur $([math]::Round($free / 1GB)) GB frei, noetig sind 25 GB." }
    $cred = Get-GuestCred $s
    $os = Get-CimInstance Win32_OperatingSystem
    $c.host = [ordered]@{ ok = $true; caption = $os.Caption; version = $os.Version; writer = [bool](& "$env:SystemRoot\System32\vssadmin.exe" list writers | Select-String 'Hyper-V'); events_before = @(Get-HostEvents (Get-Date).AddHours(-2)) }
    foreach ($v in $s.plain, $s.tpm) { if ((Get-VM -Id $v).State -ne 'Running') { Start-VM -VM (Get-VM -Id $v) } }
    Write-Host 'Warte, bis Windows in beiden VMs ruhig ist ...'
    $guest = [ordered]@{ ok = $true }
    foreach ($v in $s.plain, $s.tpm) {
        $guest[(Get-VM -Id $v).Name] = @(Invoke-Guest $v $cred {
                "Windows: $([Environment]::OSVersion.Version)"
                Get-Service vmicvss, VSS, swprv | ForEach-Object { "Dienst $($_.Name): $($_.Status) $($_.StartType)" }
                "Volumes: " + (@(Get-Volume | ForEach-Object { "$($_.DriveLetter) $($_.FileSystemType) frei $($_.SizeRemaining)" }) -join '; ')
                & "$env:SystemRoot\System32\vssadmin.exe" list writers | Where-Object { $_.Trim() }
            } 15 | ForEach-Object { [string]$_ })
    }
    $c.guests = $guest
    Start-Sleep -Seconds 60

    $root = Join-Path $env:SystemDrive 'B6Pruefpunkt'
    if (Test-Path $root) { throw "$root gibt es schon; Rest eines abgebrochenen Laufs, bitte nach Durchsicht loeschen." }
    $c.plain_cmdlet = Test-Roundtrip $s.plain 'cmdlet' $cred (Join-Path $root '1')
    if ($c.plain_cmdlet.vm_lost) { $c.plain_recovery = [ordered]@{ ok = $false; error = 'nicht geprueft, die VM fehlt nach dem ersten Weg' } }
    else { $c.plain_recovery = Test-Roundtrip $s.plain 'recovery' $cred (Join-Path $root '2') }
    # Mit vTPM nur ein Durchgang, mit dem Weg, der eben ging.
    $m = 'cmdlet'
    if ($c.plain_recovery.ok) { $m = 'recovery' }
    $c.tpm = Test-Roundtrip $s.tpm $m $cred (Join-Path $root '3')
    if ($c.tpm.ok) {
        try {
            $sig = Invoke-Command -VMId $s.tpm -Credential $cred -ArgumentList $s.tpm_cert -ScriptBlock {
                param($t)
                $k = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey((Get-Item "Cert:\LocalMachine\My\$t"))
                $k.SignData([byte[]](1, 2, 3), 'SHA256', [Security.Cryptography.RSASignaturePadding]::Pkcs1).Length
            }
            $c.tpm_key_works = [ordered]@{ ok = ([int]$sig -ge 256) }
        } catch { $c.tpm_key_works = [ordered]@{ ok = $false; error = $_.Exception.Message } }
    }
    Save-Result 'b6-checkpoint' $c
}

# --- backup -------------------------------------------------------------------------------------

# Pruefpunkte der Sicherung an den Probe-VMs, die gerade da sind.
function Get-Recovery($S) {
    return @(foreach ($v in $S.plain, $S.tpm) { Get-WmiSnapshots $v | Where-Object { $_.VirtualSystemType -like '*:Snapshot:Recovery' } | ForEach-Object { "$v $($_.ConfigurationID)" } })
}

# Beendet den Agent hart, sobald der erste Pruefpunkt der Sicherung da ist. Nach dem Start muss er ihn
# loeschen und den angeforderten Lauf neu beginnen.
function Test-Abort($S, [string]$AgentId) {
    $r = [ordered]@{ ok = $false }
    $file = Join-Path $Store 'state\backup\checkpoints.json'
    $known = Get-RunIds $AgentId
    $send = Send-BackupRun $AgentId
    if ($send.code -ne 0) { $r.error = "backup.run abgelehnt: $($send.text)"; return $r }
    $deadline = (Get-Date).AddMinutes(10)
    while (@(Get-Recovery $S).Count -eq 0) {
        if ((Get-Date) -gt $deadline) { $r.error = 'kein Pruefpunkt gesehen'; return $r }
        Start-Sleep -Milliseconds 300
    }
    $p = (Get-CimInstance Win32_Service -Filter "Name='$AgentService'").ProcessId
    if ($p) { Stop-Process -Id $p -Force }
    Start-Sleep -Seconds 3
    $r.left_after_kill = @(Get-Recovery $S)
    $r.noted = Read-Raw $file
    $t = Get-Date
    if ((Get-Service $AgentService).Status -ne 'Running') { Start-Service $AgentService }
    # Die Pruefpunkte des naechsten Laufs zaehlen nicht, nur die von eben.
    $deadline = $t.AddMinutes(12)
    do {
        Start-Sleep -Seconds 2
        $now = @(Get-Recovery $S)
        $still = @($r.left_after_kill | Where-Object { $now -contains $_ })
    } while ($still.Count -gt 0 -and (Get-Date) -lt $deadline)
    $r.cleaned_seconds = [math]::Round(((Get-Date) - $t).TotalSeconds)
    $r.still = $still
    $run = Wait-Run $AgentId $known { param($x) $x.Status -eq 'done' } 90
    $r.next_run = $run
    if ($run) { $r.consistency = @((Get-Report $run.ID).hyperv.vms | ForEach-Object { "$($_.name): $($_.consistency) $($_.reason)" }) }
    # Ein Pruefpunkt, dessen Kennung der Agent nicht kannte, kann noch etwas spaeter weg sein.
    $deadline = (Get-Date).AddMinutes(12)
    while (@(Get-Recovery $S).Count -gt 0 -and (Get-Date) -lt $deadline) { Start-Sleep -Seconds 5 }
    $r.end = @(Get-Recovery $S)
    $r.noted_end = Read-Raw $file
    $r.ok = ($r.left_after_kill.Count -gt 0 -and $r.noted -and $still.Count -eq 0 -and $run -and $r.end.Count -eq 0)
    return $r
}

function Invoke-Backup {
    $c = [ordered]@{}
    $s = Get-B6State
    if (-not (Get-Service $AgentService -ErrorAction SilentlyContinue)) { Invoke-Install }
    $id = (Get-State).agent
    foreach ($n in $NamePlain, $NameTpm) { if ((Get-VM -Name $n).State -ne 'Running') { Start-VM -Name $n } }
    $cred = Get-GuestCred $s
    foreach ($v in $s.plain, $s.tpm) { [void](Invoke-Guest $v $cred { 1 } 15) }
    Start-Sleep -Seconds 30
    Set-Setting 'backup_enabled' $true "pc:$id"
    Set-Setting 'backup_hyperv' $true "pc:$id"
    $deadline = (Get-Date).AddMinutes(4)
    do {
        Start-Sleep -Seconds 5
        $pol = Read-Raw (Join-Path $Store 'state\backup-policy.json')
    } while ($pol -notmatch '"hyperv":\s*true' -and (Get-Date) -lt $deadline)
    $c.policy_arrives = [ordered]@{ ok = ($pol -match '"hyperv":\s*true' -and $pol -match '"guardian_key"') }

    # Schreibt in den Gast, sobald sein Pruefpunkt da ist. Nach dem Restore darf die Datei nicht da sein.
    $late = Start-Job -ArgumentList $s.plain, $cred -ScriptBlock {
        param($id, $cred)
        $seen = { @(Get-WmiObject -Namespace root\virtualization\v2 -Class Msvm_VirtualSystemSettingData -Filter "VirtualSystemIdentifier='$id'" | Where-Object { $_.VirtualSystemType -like '*:Snapshot:Recovery' }).Count }
        $end = (Get-Date).AddMinutes(60)
        while ((& $seen) -eq 0 -and (Get-Date) -lt $end) { Start-Sleep -Milliseconds 200 }
        Invoke-Command -VMId $id -Credential $cred -ScriptBlock { [IO.File]::WriteAllText('C:\B6\nachher.txt', 'zu spaet'); Write-VolumeCache C }
        "geschrieben $((Get-Date).ToUniversalTime().ToString('o')), Pruefpunkt noch da: $((& $seen) -gt 0)"
    }
    # Waehrend des Laufs jede Sekunde den Zustand der VMs festhalten: Keine darf anhalten.
    $states = Join-Path $OutDir "b6-zustaende-$Stamp.txt"
    $watch = Start-Job -ArgumentList $states -ScriptBlock {
        param($file)
        while ($true) {
            $t = Get-Date -Format 'HH:mm:ss'
            foreach ($v in Get-VM) { [IO.File]::AppendAllText($file, "$t;$($v.Id);$($v.State);$($v.Uptime.TotalSeconds)`r`n") }
            Start-Sleep -Seconds 1
        }
    }
    try {
        Write-Host 'Erster Lauf, das kann bis zu einer Stunde dauern ...'
        $r = Invoke-OneRun $id 90
    } finally {
        Stop-Job $watch; Remove-Job $watch -Force
        $wrote = [string](Microsoft.PowerShell.Core\Wait-Job -Job $late -Timeout 5 | Receive-Job -ErrorAction SilentlyContinue)
        Stop-Job $late; Remove-Job $late -Force
    }
    $c.wrote_after_checkpoint = [ordered]@{ ok = ($wrote -match 'noch da: True'); note = $wrote }
    $c.run = [ordered]@{ ok = ($r.run -and $r.run.Status -eq 'done'); run = $r.run; seconds = $r.report.seconds; uploaded = $r.report.uploaded }
    $h = $r.report.hyperv
    $by = @{}
    foreach ($v in $h.vms) { $by[$v.id] = $v }
    $c.vms_reported = [ordered]@{ ok = ($by.Count -eq 3 -and -not $h.error -and -not $h.notes); hyperv = $h }
    foreach ($x in @(@('plain', 'checkpoint'), @('tpm', 'checkpoint'), @('off', 'off'))) {
        $v = $by[$s.($x[0])]
        $c["consistency_$($x[0])"] = [ordered]@{ ok = ($v -and $v.consistency -eq $x[1]); consistency = $v.consistency; reason = $v.reason }
        $c["files_$($x[0])"] = [ordered]@{ ok = ($v -and $v.files -ge 4 -and -not $v.missing_total); files = $v.files; bytes = $v.bytes; missing = $v.missing }
    }
    $c.guardian_sealed = [ordered]@{ ok = ($h.guardian -eq 'sealed'); guardian = $h.guardian }
    $seen = @([IO.File]::ReadAllLines($states) | ForEach-Object { $f = $_ -split ';'; if ($f[1] -in $s.plain, $s.tpm) { $f[2] } } | Sort-Object -Unique)
    $c.no_pause = [ordered]@{ ok = ($seen.Count -eq 1 -and $seen[0] -eq 'Running'); states = $seen }
    $writers = @($r.report.writers | Where-Object { $_.id -eq '66841cd4-6ded-4f4b-8f17-fd23f8ddc3de' })
    # Nur zur Kenntnis: Windows 11 hat keinen Hyper-V-Writer.
    $c.writer = [ordered]@{ ok = $true; writer = $writers }

    if ($r.run) {
        $snap = $r.run.Snapshot
        $s | Add-Member -NotePropertyName snapshot -NotePropertyValue $snap -Force
        $s | ConvertTo-Json | Set-Content $B6State -Encoding UTF8
        # Zur Diagnose: was im Stand wirklich unter den VMs liegt, auch AVHDX des Pruefpunkts.
        $c.in_snapshot = [ordered]@{ ok = $true; files = @(Get-Listing $snap $VmRoot | ForEach-Object { "$($_.size) $($_.path)" }); descriptions = @(Get-Listing $snap 'Hyper-V' | ForEach-Object { $_.path }) }
    }
    $r2 = Invoke-OneRun $id 90
    $c.second_run = [ordered]@{ ok = ($r2.run -and $r2.run.Status -eq 'done'); seconds = $r2.report.seconds; uploaded = $r2.report.uploaded; read = $r2.report.read; consistency = @($r2.report.hyperv.vms | ForEach-Object { "$($_.name): $($_.consistency) $($_.reason)" }) }
    Write-Host 'Abbruch mitten im Pruefpunkt ...'
    $c.abort = Test-Abort $s $id
    $left = @(Get-VM | Get-VMSnapshot | ForEach-Object { "$($_.VMName): $($_.Name) $($_.SnapshotType)" })
    $c.no_left_checkpoints = [ordered]@{ ok = ($left.Count -eq 2 -and @(Get-Recovery $s).Count -eq 0); checkpoints = $left }
    Save-Result 'b6-backup' $c
}

# --- restore ------------------------------------------------------------------------------------

function Invoke-RestoreExe([string[]]$Arguments) {
    $exe = Join-Path $Here 'winfleet-restore.exe'
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $ErrorActionPreference = 'Continue'
    $out = @(Get-SheetCode | & $exe @Arguments 2>&1 | ForEach-Object { "$_" })
    $code = $LASTEXITCODE
    $ErrorActionPreference = 'Stop'
    return [pscustomobject]@{ code = $code; out = $out; text = ($out -join "`n"); seconds = [math]::Round($sw.Elapsed.TotalSeconds) }
}

function Remove-Restored([string]$Dir) {
    foreach ($v in @(Get-VM | Where-Object { $_.Path -like "$Dir*" -or $_.ConfigurationLocation -like "$Dir*" })) {
        if ($v.State -ne 'Off') { Stop-VM -VM $v -TurnOff -Force }
        Remove-VM -VM $v -Force
    }
    for ($i = 0; $i -lt 30 -and (Test-Path $Dir); $i++) {
        try { Remove-Item -LiteralPath $Dir -Recurse -Force } catch { Start-Sleep -Seconds 4 }
    }
}

# Was vom Host in der VM steht, zum Vergleich nach dem Restore.
function Get-VMFacts([string]$Id) {
    $v = Get-VM -Id $Id
    $a = @(Get-VMNetworkAdapter -VM $v)
    return [ordered]@{
        generation = $v.Generation; processors = $v.ProcessorCount; memory = $v.MemoryStartup; checkpoints = @(Get-VMSnapshot -VM $v).Count
        disks = @(Get-VMHardDiskDrive -VM $v | ForEach-Object { "$($_.ControllerType) $($_.ControllerNumber):$($_.ControllerLocation) $($_.Path)" })
        mac = if ($a.Count) { $a[0].MacAddress } else { '' }; vlan = if ($a.Count) { [int]$a[0].VlanSetting.AccessVlanId } else { 0 }
        switch = if ($a.Count) { [string]$a[0].SwitchName } else { '' }
    }
}

function Test-Boot([string]$Id, $Cred, [string]$Sha) {
    try {
        Start-VM -VM (Get-VM -Id $Id)
        $got = [string](Invoke-Guest $Id $Cred { "$((Get-FileHash C:\B6\daten.bin -Algorithm SHA256).Hash.ToLower()) $(Test-Path C:\B6\nachher.txt)" } 15)
        # Der zweite Teil: Was nach dem Pruefpunkt geschrieben wurde, darf nicht da sein.
        return [ordered]@{ ok = ($got -eq "$Sha False"); sha_and_late_file = $got }
    } catch { return [ordered]@{ ok = $false; error = $_.Exception.Message } }
}

function Invoke-B6Restore {
    $c = [ordered]@{}
    $s = Get-B6State
    if (-not $s.snapshot) { throw 'Kein Stand; erst -Step backup' }
    $cred = Get-GuestCred $s
    if (Test-Path $BackRoot) { Remove-Restored $BackRoot }

    # Diesen Host zum "anderen" machen: VMs, Dateien, Switch und Guardian-Zertifikate weg. Entfernt
    # wird nur, was prepare angelegt hat.
    foreach ($v in @(Get-VM | Where-Object { ([string]$_.Id) -in $s.plain, $s.tpm, $s.off })) {
        if ($v.State -ne 'Off') { Stop-VM -VM $v -TurnOff -Force }
        Remove-VM -VM $v -Force
    }
    Remove-Restored $VmRoot
    if (Get-VMSwitch -Name $SwitchName -ErrorAction SilentlyContinue) { Remove-VMSwitch -Name $SwitchName -Force }
    if (Test-Path $CertPath) { Get-ChildItem $CertPath | Remove-Item }
    $c.host_clean = [ordered]@{ ok = (-not (Test-Path $VmRoot) -and @(Get-ChildItem $CertPath -ErrorAction SilentlyContinue).Count -eq 0); cpu = (Get-CimInstance Win32_Processor | Select-Object -First 1).Name; computer = $env:COMPUTERNAME }

    $r = Invoke-RestoreExe @('vms', '-repo', $RepoPath, $s.snapshot)
    $c.list = [ordered]@{ ok = ($r.code -eq 0 -and $r.text -match $NameTpm -and $r.text -match $s.off); output = $r.out }

    # Einzelne Dateien: haengt die Platte ein und wartet auf die Eingabetaste.
    $dir = Join-Path $BackRoot 'dateien'
    $p = New-Object Diagnostics.ProcessStartInfo (Join-Path $Here 'winfleet-restore.exe')
    $p.Arguments = "vm-files -repo `"$RepoPath`" -to `"$dir`" $($s.snapshot) $($s.off)"
    $p.UseShellExecute = $false; $p.RedirectStandardInput = $true; $p.RedirectStandardOutput = $true
    $proc = [Diagnostics.Process]::Start($p)
    $proc.StandardInput.WriteLine((Get-SheetCode))
    $lines = @(); $letter = ''
    while ($null -ne ($l = $proc.StandardOutput.ReadLine())) {
        $lines += $l
        if ($l -match '^\s+([A-Z]):\\') { $letter = $Matches[1] }
        if ($l -match 'Eingabetaste') { break }
    }
    $sha = ''; $readonly = $false
    if ($letter) {
        $f = "${letter}:\inhalt\zufall.bin"
        if (Test-Path $f) { $sha = Get-Sha $f }
        try { [IO.File]::WriteAllText("${letter}:\neu.txt", 'x') } catch { $readonly = $true }
    }
    if (-not $proc.HasExited) { $proc.StandardInput.WriteLine('') }
    $lines += $proc.StandardOutput.ReadToEnd()
    $proc.WaitForExit()
    $c.vm_files = [ordered]@{ ok = ($proc.ExitCode -eq 0 -and $sha -eq $s.off_sha -and $readonly); output = $lines; readonly = $readonly }
    $c.vm_files_unmounted = [ordered]@{ ok = ($letter -and -not (Test-Path "${letter}:\inhalt")) }
    Remove-Restored $dir

    # Die ausgeschaltete VM: importieren, dann neu aufbauen; Einstellungen vergleichen.
    $dir = Join-Path $BackRoot 'aus'
    $r = Invoke-RestoreExe @('vm', '-repo', $RepoPath, '-to', $dir, $s.snapshot, $NameOff)
    $f = $null; if ($r.code -eq 0) { $f = Get-VMFacts $s.off }
    $c.off_imported = [ordered]@{ ok = ($f -and $r.text -match 'importiert' -and $f.generation -eq 1 -and $f.mac -eq '00155DB60001' -and $f.vlan -eq 12 -and $f.checkpoints -eq 1 -and -not $f.switch -and @($f.disks | Where-Object { $_ -notlike "*$dir*" }).Count -eq 0); output = $r.out; vm = $f }
    $r = Invoke-RestoreExe @('vm', '-repo', $RepoPath, '-to', (Join-Path $BackRoot 'doppelt'), $s.snapshot, $s.off)
    $c.off_twice_refused = [ordered]@{ ok = ($r.code -ne 0 -and $r.text -match 'schon' -and -not (Test-Path (Join-Path $BackRoot 'doppelt'))); output = $r.out }
    Remove-Restored $dir
    $r = Invoke-RestoreExe @('vm', '-rebuild', '-repo', $RepoPath, '-to', $dir, $s.snapshot, $s.off)
    $f = $null; if ($r.code -eq 0) { $f = Get-VMFacts ([string](Get-VM -Name $NameOff).Id) }
    $c.off_rebuilt = [ordered]@{ ok = ($f -and $r.text -match 'neu aufgebaut' -and $f.generation -eq 1 -and $f.mac -eq '00155DB60001' -and $f.vlan -eq 12 -and $f.disks.Count -eq 1); output = $r.out; vm = $f }
    Remove-Restored $dir

    # Mit vTPM: startet nur mit den Zertifikaten aus dem Stand; der Schluessel im vTPM ist noch da.
    $dir = Join-Path $BackRoot 'tpm'
    $r = Invoke-RestoreExe @('vm', '-repo', $RepoPath, '-to', $dir, $s.snapshot, $s.tpm)
    $certs = @(Get-ChildItem $CertPath -ErrorAction SilentlyContinue).Count
    $c.tpm_imported = [ordered]@{ ok = ($r.code -eq 0 -and $r.text -match 'importiert' -and $certs -gt 0); seconds = $r.seconds; certificates = $certs; output = $r.out }
    if ($r.code -eq 0) {
        $c.tpm_disks = Get-VMFacts $s.tpm
        $c.tpm_disks.ok = (@($c.tpm_disks.disks | Where-Object { $_ -notlike "*$dir*" }).Count -eq 0)
        $c.tpm_boots = Test-Boot $s.tpm $cred $s.tpm_sha
        try {
            $sig = Invoke-Command -VMId $s.tpm -Credential $cred -ArgumentList $s.tpm_cert -ScriptBlock {
                param($t)
                $k = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey((Get-Item "Cert:\LocalMachine\My\$t"))
                $k.SignData([byte[]](1, 2, 3), 'SHA256', [Security.Cryptography.RSASignaturePadding]::Pkcs1).Length
            }
            $c.tpm_key_works = [ordered]@{ ok = ($sig -ge 256); length = $sig }
        } catch { $c.tpm_key_works = [ordered]@{ ok = $false; error = $_.Exception.Message } }
    }
    Remove-Restored $dir

    # Ohne vTPM, mit Pruefpunkt und Umlaut im Namen: importieren und neu aufbauen, beides starten.
    $dir = Join-Path $BackRoot 'plain'
    $r = Invoke-RestoreExe @('vm', '-repo', $RepoPath, '-to', $dir, $s.snapshot, $NamePlain)
    $c.plain_imported = [ordered]@{ ok = ($r.code -eq 0 -and $r.text -match 'importiert' -and $r.text -notmatch 'Stromausfall'); seconds = $r.seconds; output = $r.out }
    if ($r.code -eq 0) {
        $c.plain_facts = Get-VMFacts $s.plain
        $c.plain_facts.ok = ($c.plain_facts.checkpoints -eq 1 -and @($c.plain_facts.disks | Where-Object { $_ -notlike "*$dir*" }).Count -eq 0)
        $c.plain_name = [ordered]@{ ok = ((Get-VM -Id $s.plain).Name -eq $NamePlain) }
        $c.plain_boots = Test-Boot $s.plain $cred $s.plain_sha
    }
    Remove-Restored $dir
    $r = Invoke-RestoreExe @('vm', '-rebuild', '-repo', $RepoPath, '-to', $dir, $s.snapshot, $s.plain)
    $c.plain_rebuilt = [ordered]@{ ok = ($r.code -eq 0 -and $r.text -match 'neu aufgebaut'); output = $r.out }
    if ($r.code -eq 0) { $c.plain_rebuilt_boots = Test-Boot ([string](Get-VM -Name $NamePlain).Id) $cred $s.plain_sha }
    Remove-Restored $BackRoot
    Save-Result 'b6-restore' $c
}

foreach ($st in $Step) {
    switch ($st) {
        'prepare' { Invoke-Prepare }
        'checkpoint' { Invoke-Checkpoint }
        'backup' { Invoke-Backup }
        'restore' { Invoke-B6Restore }
    }
}
