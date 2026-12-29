# Selbsttest des Workers: Version von PowerShell, Kontext, optional das
# Winget-Modul mit Signaturprüfung.
#
# Eingabe:  { "module": "<absoluter Pfad zur psd1>", "params": { "load_module": true } }
# Ausgabe:  { "ok": true, "data": { ... } }

. (Join-Path $PSScriptRoot 'lib\Common.ps1')

Invoke-Main {
    param($Request)
    $loadModule = $false
    if ($Request.params -and $Request.params.PSObject.Properties['load_module']) {
        $loadModule = [bool]$Request.params.load_module
    }
    $result = [ordered]@{
        ps_version = $PSVersionTable.PSVersion.ToString()
        user       = [Security.Principal.WindowsIdentity]::GetCurrent().Name
        is_system  = [Security.Principal.WindowsIdentity]::GetCurrent().IsSystem
        language   = (Get-Culture).Name
        module     = $null
    }
    if ($loadModule) {
        $signed = Import-WinFleetModule $Request.module
        $m = Get-Module Microsoft.WinGet.Client
        $result.module = [ordered]@{
            version      = $m.Version.ToString()
            signed_files = $signed
            framework    = (Split-Path -Leaf (Split-Path -Parent $m.ImplementingAssembly.Location))
            cmdlets      = @($m.ExportedCmdlets.Keys).Count
        }
    }
    $result
}
