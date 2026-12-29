# WinFleet: Quellcode

WinFleet hält die Windows-PCs im eigenen Netz aktuell: Windows Update, Programme über winget und Defender, dazu eine Datensicherung der PCs. Ein eigener Server im LAN verwaltet die PCs, auf jedem PC läuft ein kleiner Agent als Dienst.

**Zum Benutzen** bitte die fertigen, signierten Pakete aus [WinFleet-Releases](https://github.com/Schlotti73/WinFleet-Releases) nehmen; dort stehen auch die Kurzanleitung und der Platz für Fehlermeldungen. Dieses Repository enthält zu jeder Version nach 0.10.10 den passenden Quellcode unter dem Tag `v<version>`, ohne den Verlauf der Entwicklung.

*English:* Source code of WinFleet, a LAN server and agent that keep Windows PCs up to date. Licensed under the EUPL 1.2. Program and documentation are in German only.

## Aufbau

| Ordner | Inhalt |
|---|---|
| `cmd/` | Programme: Server, Agent, Wiederherstellung ohne Server |
| `internal/` | Pakete von Agent, Server, Protokoll, Datensicherung und Release-Prüfung |
| `installer/` | Setup (MSI) mit WiX |
| `tools/` | Bauen, Signieren, Laufzeitpaket, Programmsymbole |
| `spike/`, `vmtest/` | Machbarkeitstest und Proben auf Test-VMs |

Verweise in Kommentaren auf Dateien unter `.docs` und Kürzel wie E32 oder B4 meinen die interne Planung, die hier nicht enthalten ist.

## Bauen und testen

Nötig ist Go in der Version aus `go.mod`; ein C-Compiler wird nicht gebraucht.

```bash
go test ./...
go build ./cmd/winfleet-server
GOOS=windows go build ./cmd/winfleet-agent
```

Agent und Server vertrauen nur Paketen, die mit dem Schlüssel des Herausgebers signiert sind. Wer eine geänderte Fassung verteilen will, erzeugt mit `go run ./tools/release keygen` einen eigenen Schlüssel und baut dessen öffentlichen Teil unter `internal/agent/trust` ein. Geänderte Fassungen bitte unter einem anderen Namen herausgeben.

## Lizenz

Copyright (c) 2026 Schlotti73. Lizenziert unter der EUPL, Version 1.2, Text in [LICENSE.txt](LICENSE.txt).

WinFleet ist ein privates Projekt, das eine Privatperson kostenlos, ohne Gewinnabsicht und außerhalb einer Geschäftstätigkeit herausgibt. Die Nutzung erfolgt auf eigene Gefahr; bitte die [Hinweise zur Nutzung](internal/about/hinweise.txt) lesen. Bestandteile anderer stehen unter ihren eigenen Lizenzen, siehe `DRITTANBIETER.txt` in jedem Paket.
