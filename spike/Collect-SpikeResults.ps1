# Auf der Test-VM als Administrator starten, nachdem der SYSTEM-Lauf fertig ist.
# Zeigt die Ergebnisse, gleicht die Inventare ab und packt alles fuer die Auswertung zusammen.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3.0

$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$OutDir = Join-Path $Root 'out'
$Utf8 = New-Object System.Text.UTF8Encoding($false)

function Read-Json([string]$Path) {
    return [IO.File]::ReadAllText($Path, $Utf8) | ConvertFrom-Json
}

$task = Get-ScheduledTask -TaskName 'WinUpdSpike' -ErrorAction SilentlyContinue
if ($task) {
    $info = $task | Get-ScheduledTaskInfo
    Write-Host "Aufgabe: Zustand $($task.State), letzter Lauf $($info.LastRunTime), Ergebnis $($info.LastTaskResult)"
    if ($task.State -eq 'Running') { throw 'Der Lauf ist noch aktiv, bitte spaeter erneut starten.' }
}
if (-not (Test-Path (Join-Path $OutDir 'done-system.txt'))) {
    Write-Warning 'done-system.txt fehlt: Der SYSTEM-Lauf wurde nicht zu Ende gefuehrt.'
}

$system = Read-Json (Join-Path $OutDir 'results-system.json')
$context = $system.environment
Write-Host "Kontext: $($context.user), IsSystem=$($context.isSystem), Build $($context.windowsBuild), PS $($context.psVersion)"
if (@($context.interactiveUsers).Count -gt 0) {
    Write-Warning "Beim Start war jemand angemeldet ($($context.interactiveUsers -join ', ')). Der Lauf gilt nicht als Nachweis, bitte wiederholen."
}
$system.results | Format-Table case, status, durationMs, error -AutoSize -Wrap | Out-String | Write-Host

$adminFile = Join-Path $OutDir 'admin-inventory.json'
$systemFile = Join-Path $OutDir 'system-inventory.json'
if ((Test-Path $adminFile) -and (Test-Path $systemFile)) {
    $adminIds = @((Read-Json $adminFile) | ForEach-Object { $_.id })
    $systemIds = @((Read-Json $systemFile) | ForEach-Object { $_.id })
    $diff = [ordered]@{
        adminCount  = $adminIds.Count
        systemCount = $systemIds.Count
        onlyAdmin   = @($adminIds | Where-Object { $systemIds -notcontains $_ })
        onlySystem  = @($systemIds | Where-Object { $adminIds -notcontains $_ })
    }
    [IO.File]::WriteAllText((Join-Path $OutDir 'inventory-diff.json'), (ConvertTo-Json -InputObject $diff -Depth 4), $Utf8)
    Write-Host "Inventar: Administrator $($diff.adminCount), SYSTEM $($diff.systemCount), nur Administrator $($diff.onlyAdmin.Count), nur SYSTEM $($diff.onlySystem.Count)"
}

$archive = Join-Path ([Environment]::GetFolderPath('Desktop')) 'winupd-spike-ergebnis.zip'
Compress-Archive -Path (Join-Path $OutDir '*') -DestinationPath $archive -Force
Unregister-ScheduledTask -TaskName 'WinUpdSpike' -Confirm:$false -ErrorAction SilentlyContinue
Write-Host "Ergebnisse gepackt: $archive"
