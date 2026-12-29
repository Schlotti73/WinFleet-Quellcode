# WinFleet-Logo (A2k „Leitschiff, kantig“)

Entschieden am 2026-12-13. Entwürfe: https://claude.ai/artifact/J2sWWGmNwKuw2MAn3FYjVa

| Datei | Verwendung |
|---|---|
| `winfleet-mark.svg` | Zeichen auf hellem Grund |
| `winfleet-mark-dark.svg` | Zeichen auf dunklem Grund |
| `winfleet-icon.svg` | App-Icon, MSI, Kopfzeile (ab 32 px) |
| `winfleet-favicon-16.svg` | Favicon, vereinfacht auf zwei Pfeile |
| `winfleet-agent-icon.svg` | Programm-Icon von `winfleet-agent.exe`: ein weißer Winkel auf Petrol, das Folgeschiff (A1) |
| `winfleet-release-icon.svg` | Programm-Icon von `winfleet-release.exe`: Haken in Bernstein auf Dunkelgrund für „signiert“ (R1) |
| `winfleet-restore-icon.svg` | Programm-Icon von `winfleet-restore.exe`: Leitpfeil nach unten in eine weiße Ablage auf Petrol, die Daten kommen zurück (W2) |

Farben: Leitpfeil Bernstein `#D97706` (dunkel: `#FBBF24`), Folgepfeile und Fläche Petrol `#0F766E` (dunkel: `#5EEAD4`), Dunkelgrund `#0B1F1E`.
Schriftzug: „Win“ + „Fleet“ in Space Grotesk 600, „Fleet“ in Petrol (auf Petrol-Fläche ganz in Weiß).

Programm-Icons (entschieden am 2026-12-20, Entwürfe: https://claude.ai/artifact/PoYfCCUxGBzfpFAMgxecb1; Wiederherstellung am 2026-12-26, Entwürfe: https://claude.ai/artifact/Cb8VTL6wJSLLoFRuxiBmjK): Server, Agent, Signier-Werkzeug und Wiederherstellung entstehen mit `go run ./tools/winicon` als `.syso`. Die Quellen müssen in der einfachen Form bleiben, die der Generator versteht (eine Fläche, Winkel als Linienzüge mit drei Punkten).
