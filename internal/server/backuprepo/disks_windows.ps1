$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'
$utf8 = New-Object Text.UTF8Encoding $false
$in = $utf8.GetString([Convert]::FromBase64String([Console]::In.ReadToEnd().Trim())) | ConvertFrom-Json
$epoch = New-Object DateTime 1970, 1, 1, 0, 0, 0, ([DateTimeKind]::Utc)
$since = $epoch.AddMilliseconds($in.since).ToLocalTime()
function Get-Millis([datetime]$t) { [long]($t.ToUniversalTime() - $epoch).TotalMilliseconds }
# Rohwert der CIM-Klasse; die Eigenschaft selbst liefert je nach System einen Text.
function Get-Raw($o, [string]$name) { $p = $o.CimInstanceProperties[$name]; if ($p) { $p.Value } }
function Get-Events([hashtable]$filter) {
    try { Get-WinEvent -FilterHashtable $filter }
    catch { if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw } }
}
$disks = @(foreach ($path in $in.paths) {
    $r = @{ path = $path }
    try {
        $d = Get-Volume -FilePath $path | Get-Partition | Get-Disk | Select-Object -First 1
        if (-not $d) { throw 'keine Festplatte gefunden' }
        $r.number = [int]$d.Number; $r.name = "$($d.FriendlyName)"; $r.serial = "$($d.SerialNumber)".Trim()
        $r.size = [long]$d.Size; $r.bus = [int](Get-Raw $d 'BusType'); $r.health = @([int](Get-Raw $d 'HealthStatus'))
        # Hinter Speicherplätzen stecken mehrere Platten; dann zählt nur der Zustand.
        $ph = @(try { $d | Get-PhysicalDisk } catch { })
        $r.health += @($ph | ForEach-Object { [int](Get-Raw $_ 'HealthStatus') })
        if ($ph.Count -eq 1) {
            $c = try { $ph[0] | Get-StorageReliabilityCounter } catch { }
            if ($c) {
                $r.temp = $c.Temperature; $r.hours = $c.PowerOnHours; $r.wear = $c.Wear
                $r.read_errors = $c.ReadErrorsUncorrected; $r.write_errors = $c.WriteErrorsUncorrected
            }
        }
    } catch { $r.error = "$($_.Exception.Message)" }
    $r
})
# 7 defekter Block, 11 Controller, 51 Auslagerung, 52 Ausfall vorhergesagt,
# 153 Zugriff wiederholt, 154 Zugriff an der Hardware gescheitert.
$events = @(Get-Events @{ LogName = 'System'; ProviderName = 'disk'; Id = 7, 11, 51, 52, 153, 154; StartTime = $since } | ForEach-Object {
    if ("$($_.Properties[0].Value)" -match 'Harddisk(\d+)') { @{ at = Get-Millis $_.TimeCreated; id = [int]$_.Id; number = [int]$Matches[1] } }
})
# Wann welche Platte welche Nummer bekam. Fehlt das Protokoll, gilt die heutige Nummer.
$arrivals = @(if ($events.Count) {
    try {
        Get-Events @{ LogName = 'Microsoft-Windows-Partition/Diagnostic'; Id = 1006 } | ForEach-Object {
            $h = @{}; foreach ($n in ([xml]$_.ToXml()).Event.EventData.Data) { $h[$n.Name] = $n.'#text' }
            @{ at = Get-Millis $_.TimeCreated; number = [int]$h.DiskNumber; serial = "$($h.SerialNumber)".Trim(); size = [long]$h.Capacity }
        }
    } catch { }
})
[Convert]::ToBase64String($utf8.GetBytes((@{ disks = $disks; events = $events; arrivals = $arrivals } | ConvertTo-Json -Depth 4 -Compress)))
