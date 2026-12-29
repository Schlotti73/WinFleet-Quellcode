# Machbarkeitstest (M0)

Prüft, ob `Microsoft.WinGet.Client` unter PowerShell 5.1 als SYSTEM ohne angemeldeten Nutzer funktioniert. Die Fälle 4, 5 und 8 verändern das System und verweigern den Lauf außerhalb einer VM.

## Ablauf

1. Auf dem Entwicklungsrechner im Repository-Wurzelordner das Paket bauen:
   `powershell -NoProfile -ExecutionPolicy Bypass -File spike\Build-SpikeBundle.ps1`
2. VM vorbereiten: Windows 11 x64, einmal mit einem Administratorkonto anmelden, Netzwerk an, **Snapshot erstellen**.
3. `spike\dist\winupd-spike.zip` in die VM kopieren und entpacken.
4. In einer Administrator-Konsole im entpackten Ordner:
   `powershell -NoProfile -ExecutionPolicy Bypass -File .\Start-Spike.ps1`
5. Innerhalb von 5 Minuten **abmelden**, nicht nur sperren.
6. Nach etwa 30 Minuten wieder anmelden und als Administrator ausführen:
   `powershell -NoProfile -ExecutionPolicy Bypass -File C:\ProgramData\wus\Collect-SpikeResults.ps1`
7. `winupd-spike-ergebnis.zip` vom Desktop zurückkopieren. Daraus entsteht `.docs/Spike-Ergebnis.md`.

## Testfälle

| Fall | Inhalt | Verändert das System |
|---|---|---|
| 1a–1c | Modulsignatur, Erkennung einer Manipulation, Laden per absolutem Pfad | nein |
| 2 | Installierte Pakete und Upgrades, Abgleich mit der Administrator-Sicht | nein |
| 3 | Suche in der Quelle `winget` | nein |
| 4 | Ältere Version des Testpakets mit Scope System installieren | ja |
| 5a, 5b | Upgrade und Entfernen | ja |
| 6a, 6b | JSON mit Umlauten über stdin und stdout, Varianten `contract` und `raw` | nein |
| 7 | Windows-Update-Suche über die COM-API | nein |
| 8 | Unsignierter Testdienst, Reaktion von Defender, JSON-Vertrag aus dem Dienst heraus | ja |

Für Fall 6 genügt es, wenn eine der beiden Varianten besteht. `contract` scheiterte im Vorabtest ohne Konsole, `raw` ist der Kandidat für die Skripte.

## Ausweichstufe PowerShell 7

Scheitern die Fälle 1 bis 6 unter 5.1, das Paket mit portablem PowerShell 7 (LTS) bauen. Das Skript lädt es von GitHub und prüft Prüfsumme und Microsoft-Signatur:
`powershell -NoProfile -ExecutionPolicy Bypass -File spike\Build-SpikeBundle.ps1 -WithPwsh`

In der VM den Snapshot zurücksetzen und mit dem mitgelieferten `pwsh` starten:
`powershell -NoProfile -ExecutionPolicy Bypass -File .\Start-Spike.ps1 -UsePwsh`

Der JSON-Test (Fall 6) und der Testdienst (Fall 8) nutzen dann ebenfalls PowerShell 7.
