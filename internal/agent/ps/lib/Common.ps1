# Gemeinsame Funktionen aller winfleet-Skripte.
# Wird per Punkt-Aufruf aus $PSScriptRoot geladen. Der Runner hat die Prüfsumme
# dieser Datei unmittelbar vor dem Start geprüft.

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
Set-StrictMode -Version 3.0
if (Get-Variable -Name PSStyle -ErrorAction SilentlyContinue) { $PSStyle.OutputRendering = 'PlainText' }
$script:Utf8 = [Text.UTF8Encoding]::new($false)

# Fortschritt und Hinweise gehen nach stderr, stdout gehört allein dem Ergebnis.
function Write-Log([string]$Message) {
    [Console]::Error.WriteLine($Message)
}

# Rohe Bytes statt [Console]::In und Write-Output: Nur so bleiben Umlaute ohne
# Konsole unverfälscht (Spike, Fall 6 und 8).
function Write-Result($Data) {
    $bytes = $script:Utf8.GetBytes((ConvertTo-Json -InputObject $Data -Depth 10 -Compress))
    $out = [Console]::OpenStandardOutput()
    $out.Write($bytes, 0, $bytes.Length)
    $out.Flush()
}

function Read-Request {
    $reader = [IO.StreamReader]::new([Console]::OpenStandardInput(), $script:Utf8)
    $raw = $reader.ReadToEnd()
    if ([string]::IsNullOrWhiteSpace($raw)) { throw 'Keine Eingabe auf stdin' }
    return (ConvertFrom-Json -InputObject $raw -Depth 10)
}

# Führt den Rumpf eines Skripts aus und schreibt genau ein JSON-Dokument.
# Warnungen, Verbose-, Debug- und Info-Ausgaben (auch Write-Host) werden nach
# stderr umgeleitet, damit sie das JSON nicht zerstören.
function Invoke-Main([scriptblock]$Body) {
    try {
        $request = Read-Request
        # pwsh ergänzt PSModulePath beim Start um Nutzer- und Programmordner.
        # Erlaubt sind nur die Module der mitgelieferten Kopie und das
        # Winget-Modul aus dem Laufzeitpaket; beides prüft der Runner.
        $modules = @(Join-Path $PSHOME 'Modules')
        if ($request.PSObject.Properties['module'] -and $request.module) {
            $modules += Split-Path -Parent (Split-Path -Parent $request.module)
        }
        $env:PSModulePath = $modules -join ';'
        $items = [Collections.Generic.List[object]]::new()
        & $Body $request 3>&1 4>&1 5>&1 6>&1 | ForEach-Object {
            if ($_ -is [Management.Automation.WarningRecord] -or
                $_ -is [Management.Automation.VerboseRecord] -or
                $_ -is [Management.Automation.DebugRecord] -or
                $_ -is [Management.Automation.InformationRecord]) {
                Write-Log ([string]$_)
            } else {
                $items.Add($_)
            }
        }
        $data = switch ($items.Count) { 0 { $null } 1 { $items[0] } default { $items.ToArray() } }
        Write-Result @{ ok = $true; data = $data }
        exit 0
    } catch {
        Write-Result @{ ok = $false; error = @{ message = $_.Exception.Message; type = $_.Exception.GetType().FullName } }
        exit 1
    }
}

# Erlaubte Aussteller. Fast alles ist von Microsoft signiert; nur die
# net8-Variante von Newtonsoft.Json trägt die Signatur der .NET Foundation.
# Die Ausnahme gilt nur für diesen Dateinamen.
$script:AllowedSigners = @{
    '*'                   = @('Microsoft Corporation')
    'Newtonsoft.Json.dll' = @('Microsoft Corporation', 'Json.NET (.NET Foundation)')
}

function Get-SignerOrganization($Certificate) {
    $o = $Certificate.SubjectName.Format($true) -split "`r?`n" | Where-Object { $_ -like 'O=*' } | Select-Object -First 1
    if (-not $o) { return '' }
    return $o.Substring(2)
}

# Lädt das Winget-Modul per absolutem Pfad, aber erst, wenn jede signierbare
# Datei gültig von einem erlaubten Aussteller signiert ist. Hilfe-XML und
# Textdateien sind nicht signierbar und nur über die Prüfsumme des Runners
# gesichert.
function Import-WinFleetModule([string]$Manifest) {
    if (-not [IO.Path]::IsPathRooted($Manifest)) { throw "Modulpfad muss absolut sein: $Manifest" }
    $root = Split-Path -Parent $Manifest
    $files = @(Get-ChildItem -LiteralPath $root -Recurse -File |
        Where-Object { $_.Extension -notin '.xml', '.txt' })
    if ($files.Count -eq 0) { throw "Keine Moduldateien in $root" }
    foreach ($f in $files) {
        $sig = Get-AuthenticodeSignature -LiteralPath $f.FullName
        if ($sig.Status -ne 'Valid') {
            throw "Signatur ungültig: $($f.FullName.Substring($root.Length)) [$($sig.Status)]"
        }
        $allowed = $script:AllowedSigners['*']
        if ($script:AllowedSigners.ContainsKey($f.Name)) { $allowed = $script:AllowedSigners[$f.Name] }
        $org = Get-SignerOrganization $sig.SignerCertificate
        if ($org -notin $allowed) {
            throw "Falscher Aussteller: $($f.FullName.Substring($root.Length)) [$org]"
        }
    }
    Import-Module -Name $Manifest -Force
    return $files.Count
}

# Prüft die Paket-ID erneut, obwohl der Agent sie schon geprüft hat: Das
# Skript verlässt sich nicht auf seinen Aufrufer. Gleiche Regel wie
# protocol.ValidPackageID.
function Assert-WinFleetPackageId($Id) {
    if ($Id -isnot [string] -or $Id -cnotmatch '^[A-Za-z0-9][A-Za-z0-9.+_-]{0,127}$' -or $Id.Contains('..')) {
        throw 'Ungültige Paket-ID'
    }
    return $Id
}

# Prüft einen Suchbegriff erneut, gleiche Regel wie protocol.SearchParams:
# Buchstaben, Ziffern, Leerzeichen und .+_-#, höchstens 100 Zeichen.
function Assert-WinFleetQuery($Query) {
    if ($Query -isnot [string] -or $Query.Trim() -eq '' -or $Query -cnotmatch '^[\p{L}\p{Nd} .+_#-]{1,100}$') {
        throw 'Ungültiger Suchbegriff'
    }
    return $Query
}

# Prüft eine Version, die an Install-WinGetPackage geht. Gleiche Regel wie
# winget.ValidVersionArg im Agent.
function Assert-WinFleetVersion($Version) {
    if ($Version -isnot [string] -or $Version -cnotmatch '^[A-Za-z0-9][A-Za-z0-9.+_-]{0,63}$' -or $Version.Contains('..')) {
        throw 'Ungültige Version'
    }
    return $Version
}

# Ergebnis von Install-, Update- oder Uninstall-WinGetPackage für das JSON.
# Der Fehlercode des Installers heißt je nach Cmdlet anders und kommt daher
# als eigener Wert.
function ConvertTo-WinFleetInstallResult($Result, $Code) {
    $ext = $null
    if ($Result.ExtendedErrorCode) { $ext = $Result.ExtendedErrorCode }
    return [ordered]@{
        status               = [string]$Result.Status
        installer_error_code = [uint32]$Code
        reboot_required      = [bool]$Result.RebootRequired
        extended_hresult     = if ($ext) { [int32]$ext.HResult } else { 0 }
        extended_message     = if ($ext) { [string]$ext.Message } else { '' }
    }
}

function ConvertTo-WinFleetException($ErrorRecord) {
    return [ordered]@{
        hresult = [int32]$ErrorRecord.Exception.HResult
        type    = $ErrorRecord.Exception.GetType().FullName
        message = $ErrorRecord.Exception.Message
    }
}

# Installierte Einträge mit genau dieser ID, Groß- und Kleinschreibung
# beachtet. Kein Filter auf die Quelle: Get-WinGetPackage liefert mit -Source
# trotzdem Einträge ohne Quelle, die Quelle prüft der Aufrufer selbst.
function Get-WinFleetInstalled([string]$Id) {
    return @(Get-WinGetPackage -Id $Id -MatchOption Equals | Where-Object { $_.Id -ceq $Id })
}

# Installationstyp des installierten Pakets (msi, exe, msix, ...), klein
# geschrieben, leer wenn unbekannt. Das Modul zeigt ihn nur über das interne
# COM-Objekt (CatalogPackageCOM.InstalledVersion, Metadatum InstallerType);
# geprüft mit 1.29.380. Fehlt das in einer anderen Modulversion, bleibt der
# Typ leer und der Agent verhält sich wie vor M4.
function Get-WinFleetInstallerType($Package) {
    try {
        $prop = $Package.GetType().GetProperty('CatalogPackageCOM', [Reflection.BindingFlags]'NonPublic,Public,Instance')
        if ($null -eq $prop) { return '' }
        $installed = $prop.GetValue($Package).InstalledVersion
        if ($null -eq $installed) { return '' }
        $method = $installed.GetType().GetMethod('GetMetadata')
        $field = [Enum]::Parse($method.GetParameters()[0].ParameterType, 'InstallerType')
        $value = [string]$installed.GetMetadata($field)
        if ($value -notmatch '^[A-Za-z0-9]{1,32}$') { return '' }
        return $value.ToLowerInvariant()
    } catch {
        return ''
    }
}

# Kennung des installierten Eintrags, etwa ARP\Machine\X64\Git_is1, auch für
# Pakete, die winget unter ihrer eigenen ID führt. Darüber ordnet der Agent
# den Registry-Eintrag eindeutig zu (E39). Weg und Vorbehalt wie beim
# Installationstyp; geprüft mit 1.29.380. Leer: keine Größe, keine Folge.
function Get-WinFleetInstalledId($Package) {
    try {
        $prop = $Package.GetType().GetProperty('CatalogPackageCOM', [Reflection.BindingFlags]'NonPublic,Public,Instance')
        if ($null -eq $prop) { return '' }
        $installed = $prop.GetValue($Package).InstalledVersion
        if ($null -eq $installed) { return '' }
        return [string]$installed.Id
    } catch {
        return ''
    }
}

# Macht aus PSInstalledCatalogPackage ein schlichtes Objekt für das JSON.
# AvailableVersions ist neueste zuerst und kann fehlen.
function ConvertTo-WinFleetPackage($Package) {
    $available = $null
    $versions = @($Package.AvailableVersions)
    if ($versions.Count -gt 0 -and $null -ne $versions[0]) { $available = [string]$versions[0] }
    return [ordered]@{
        id                = [string]$Package.Id
        name              = [string]$Package.Name
        source            = if ($Package.Source) { [string]$Package.Source } else { '' }
        installed_version = [string]$Package.InstalledVersion
        available_version = $available
        update_available  = [bool]$Package.IsUpdateAvailable
        installer_type    = Get-WinFleetInstallerType $Package
        installed_id      = Get-WinFleetInstalledId $Package
    }
}
