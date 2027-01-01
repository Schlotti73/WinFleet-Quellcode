package web

// Hilfe im seitlichen Panel (layout.html, static/ui.js). Die Texte stehen
// hier an einer Stelle, je Seitenvorlage; eine Vorlage, die je nach Menüpunkt
// zwei Seiten ist (overview.html), hat dazu einen Eintrag „Vorlage#Menü“.
// Ein Test verlangt Hilfe für jede Seite nach der Anmeldung.

type helpText struct {
	Title    string
	Intro    string
	Sections []helpSection
}

type helpSection struct {
	Title string
	Text  []string
	Terms []helpTerm
}

type helpTerm struct{ Term, Text string }

// inheritHelp erklärt auf beiden Einstellungsseiten das Häkchen „erben“.
var inheritHelp = helpTerm{"Erben, Standard", "Angekreuzt gilt der Wert des allgemeineren Bereichs; das Feld ist dann gesperrt und zeigt diesen Wert. Zum Ändern zuerst das Häkchen wegnehmen. Wer es wieder setzt, bekommt den geerbten Wert zurück. Gespeichert wird alles erst mit „Speichern“. „Abweichend“ nennt Gruppen und PCs, für die etwas anderes gilt: Dort wirkt eine Änderung hier nicht."}

// Seiten ohne Hilfe: vor der Anmeldung oder ohne eigenen Inhalt.
var helpNone = map[string]bool{"login.html": true, "setup.html": true, "error.html": true}

// helpFor liefert die Hilfe zu einer Seite, oder nil.
func helpFor(name, nav string) *helpText {
	if h, ok := helpTexts[name+"#"+nav]; ok {
		return &h
	}
	if h, ok := helpTexts[name]; ok {
		return &h
	}
	return nil
}

// helpSelectAll: Häkchen im Kopf der PC-Tabellen (ui.js, data-select-all).
const helpSelectAll = "Das Häkchen im Tabellenkopf markiert alle angezeigten PCs auf einmal oder hebt die Markierung auf; mit Filter nur die gefilterten. Ein Strich darin heißt: Nur ein Teil ist markiert."

// Wiederkehrende Abschnitte.
var (
	helpRunStates = helpSection{Title: "Ergebnisse je Paket", Terms: []helpTerm{
		{"aktualisiert", "Die neue Version ist installiert."},
		{"nach Neustart wirksam", "Installiert, wirkt aber erst nach einem Neustart des PCs."},
		{"inzwischen aktuell", "Bis zum Lauf war das Update schon anders eingespielt worden."},
		{"unklar", "winget meldet Erfolg, aber die Versionen lassen sich nicht sicher vergleichen. Beim nächsten Inventar prüfen."},
		{"fehlgeschlagen", "Auch nach den Wiederholungen nicht installiert; der Fehlercode steht dabei."},
		{"ausgenommen", "Eine Ausnahme sperrt das Update. Zählt nicht als offen."},
		{"nicht aktualisierbar", "MSIX-Pakete (etwa App Installer) kann winget als SYSTEM nicht einspielen. Kein Fehler des Laufs."},
		{"danach nicht mehr installiert", "Das Programm fehlt nach dem Upgrade. Erscheint oben in der Übersicht, bis jemand es erledigt."},
		{"offen", "Steht im laufenden Lauf noch an (ab Agent 0.9.4)."},
	}}
	helpPCStates = helpSection{Title: "Zustand eines PCs", Terms: []helpTerm{
		{"Online", "Der Agent hat sich in den letzten Minuten gemeldet."},
		{"Sicherung läuft", "Der PC sichert gerade; den Fortschritt zeigt die Übersicht und der Bereich Sicherung auf der PC-Seite."},
		{"Offline / Lange offline", "Kein Kontakt; „lange“ heißt über 7 Tage. Aufträge warten, bis sich der PC meldet, und verfallen nach ihrer Laufzeit."},
		{"Lauf läuft", "Ein Auftrag wird gerade abgearbeitet; der Fortschritt steht auf der PC-Seite."},
		{"Lauf fehlgeschlagen", "Der letzte Lauf endete mit einem Fehler; der Bericht nennt ihn."},
		{"Neustart ausstehend", "Windows wartet auf einen Neustart, um Updates abzuschließen."},
		{"Agent veraltet", "Auf dem PC läuft nicht die neueste freigegebene Agent-Version."},
		{"Programm fehlt", "Ein Programm fehlt nach einem Upgrade oder Uninstall-Install."},
		{"Gesperrt", "Das Zertifikat des PCs ist gesperrt; er erreicht den Server nicht mehr."},
	}}
	helpActions = helpSection{Title: "Aktionen", Text: []string{
		"Aktionen sind Aufträge an einen oder mehrere PCs: Läufe, Defender, Agent-Updates sowie Installieren, Entfernen und Uninstall-Install von Software. Laufende stehen mit Balken da; aufklappen zeigt eine Zeile je PC.",
		"Ohne Fehler beendete Aktionen bleiben den ganzen Tag stehen; kürzer geht es unter Einstellungen → Webinterface. Aktionen mit Fehlern bleiben, bis jemand sie mit dem Schließen-Icon schließt; das gilt für alle Konten und steht im Audit-Log.",
	}}
	helpConfirm = helpSection{Title: "Vor dem Ausführen", Text: []string{
		"Riskante Aktionen zeigen vorher, was passiert und wie viele PCs betroffen sind. Erst der Knopf unten löst sie aus; „Abbrechen“ oder „Zurück“ ändert nichts.",
		"Ein Knopf ist gesperrt, solange sein Auftrag wartet oder läuft. Holt ein ausgeschalteter PC ihn nicht ab, verfällt er nach 1 bis 2 Stunden, und der Knopf ist wieder frei.",
	}}
)

var helpTexts = map[string]helpText{
	"overview.html": {Title: "Übersicht", Intro: "Zeigt zuerst, was Aufmerksamkeit braucht, dann laufende Aktionen und alle PCs. Die Seite aktualisiert sich selbst; markierte PCs bleiben dabei stehen, die übrigen Zeilen ziehen nach.",
		Sections: []helpSection{
			{Title: "Offene Updates", Text: []string{
				"Die PCs suchen täglich von selbst nach Windows-Updates und Programm-Updates (winget), installiert wird dabei nichts. Gezählt wird, was ein Lauf einspielen würde, ohne Ausnahmen. Ein Klick auf die Kachel zeigt, welche Updates auf welchen PCs offen sind. „Ohne aktuelle Suche“ sind PCs, deren letzte Suche über 3 Tage her ist oder noch fehlt. Windows-Updates melden die PCs ab Agent 0.10.0.",
			}},
			{Title: "Laufende Sicherungen", Text: []string{
				"Nur da, solange ein PC sichert. Geprüft heißt gelesen oder unverändert übernommen. Bei der ersten Sicherung zählt der PC vorher; später dient die Größe des letzten Stands als Schätzung, dann steht „etwa“ dabei. Reicht ein Fenster für die erste Sicherung nicht, beginnt der Balken im nächsten wieder vorn; schon Hochgeladenes wird nicht noch einmal übertragen.",
				"„Abbrechen …“ hält den Lauf nach einer Rückfrage an, spätestens nach 2 Minuten (ab Agent 0.10.2). Hochgeladenes bleibt; der PC sichert erst im nächsten Fenster wieder oder mit „Jetzt sichern“.",
				"Agents vor 0.10.1 melden keinen Fortschritt; dort stehen nur Menge und Tempo des Hochladens.",
			}},
			{Title: "Braucht Aufmerksamkeit", Text: []string{
				"Fehlende Programme, fehlgeschlagene Läufe, ausstehende Neustarts, verschobene Läufe, lange offline, Windows Update seit 14 Tagen ohne Erfolg, Defender aus oder mit Definitionen älter als 3 Tage, veraltete Agents. Der Link je Zeile führt zur passenden Stelle.",
			}},
			helpActions,
			{Title: "Knöpfe", Terms: []helpTerm{
				{"Windows Update auf allen PCs …", "Startet einen Lauf nur mit dem Windows-Update-Teil auf allen PCs; die nächste Seite fragt nach."},
				{"Defender auf allen PCs aktualisieren …", "Lädt neue Definitionen, auch außerhalb des Wartungsfensters."},
				{"Markierte jetzt ausführen …", "Startet sofort einen Lauf auf den markierten PCs, ohne Verschieben für angemeldete Nutzer."},
			}},
			helpPCStates,
		}},
	"overview.html#pcs": {Title: "PCs", Intro: "Alle PCs mit Zustand, offenen Updates, letztem Lauf und Agent-Version.",
		Sections: []helpSection{
			{Title: "Arbeiten mit der Liste", Text: []string{
				"Filtern grenzt nach Name, ID oder Gruppe ein, auf Wunsch nur PCs mit Hinweisen oder mit offenen Updates. Markierte PCs lassen sich einer Gruppe zuweisen oder sofort ausführen.",
				helpSelectAll,
				"Neue PCs kommen über Beitritts-Tokens dazu.",
			}},
			helpPCStates,
		}},
	"pc.html": {Title: "PC", Intro: "Alles zu einem PC: laufender Auftrag, Hinweise, Gruppe, Defender, Einstellungen, Ausnahmen, Inventar und letzte Läufe.",
		Sections: []helpSection{
			{Title: "Knöpfe", Terms: []helpTerm{
				{"Fehlende Größen messen", "Misst auf dem PC die Installationsordner der Programme, für die der Installer keine Größe angibt. Ab Agent 0.10.2."},
				{"Entfernen … (im Inventar)", "Entfernt ein nicht verwaltetes Programm still mit seinem eigenen Deinstaller, nach Eingabe des Namens. Ein Versuch, höchstens 30 Minuten, kein Neustart. Ab Agent 0.10.2."},
				{"Inventar aktualisieren", "Der PC liest seine Programme neu ein; sonst geschieht das täglich im Leerlauf und nach jedem Lauf."},
				{"Ausgewählte installieren …", "Installiert genau die angehakten Windows-Updates, nach einer Bestätigung. Offene sind vorgewählt, Treiber, optionale und Funktionsupdates nicht. Ab Agent 0.11.0."},
				{"Ausnehmen …", "Öffnet das Formular der Ausnahmen mit diesem Update und diesem PC. Ausgenommene Updates lassen sich nicht auswählen."},
				{"Jetzt suchen", "Sucht sofort nach Windows-Updates, ohne etwas zu installieren; sonst geschieht das täglich im Leerlauf und bei jedem Lauf."},
				{"Jetzt ausführen …", "Startet einen Lauf mit den gewählten Teilen (winget, Windows Update, Neustart-Entscheidung). Wird nicht für angemeldete Nutzer verschoben."},
				{"Neustart …", "Startet den PC neu, angemeldete Nutzer werden 15 Minuten vorher gewarnt. Wirkt auch außerhalb des Wartungsfensters."},
				{"Einstellungen …", "Wartungsfenster und Regeln nur für diesen PC; leere Felder erben von Gruppe oder global."},
				{"Zertifikat sperren …", "Der PC erreicht den Server ab sofort nicht mehr. Für einen neuen Beitritt braucht er ein neues Token."},
				{"PC löschen …", "Nur bei gesperrten PCs: entfernt den PC mit Aufträgen, Läufen, Inventar und eigenen Einstellungen. Das Audit-Log und Sicherungen bleiben. Tritt der PC neu bei, ist er ein neuer Eintrag."},
			}},
			{Title: "Sicherung", Terms: []helpTerm{
				{"Jetzt sichern", "Der PC beginnt einen Sicherungslauf, sobald er den Auftrag abholt, auch außerhalb des Fensters. Nur bei eingeschalteter Sicherung."},
				{"Abbrechen …", "Hält die laufende Sicherung sofort an, auch neben einem anderen Auftrag, spätestens nach 2 Minuten. Aus dem Lauf entsteht kein Stand, Hochgeladenes bleibt. Das Fenster gilt als erledigt: Der PC sichert erst im nächsten wieder oder mit „Jetzt sichern“. Dauerhaft aus geht nur über „Einstellen“. Ab Agent 0.10.2."},
				{"Freigeben (Lauf)", "Ein angehaltener Lauf hat die Höchstmenge erreicht. Nach der Freigabe sichert der PC bis zum nächsten Stand ohne Höchstmenge."},
				{"Behalten …", "Behält den Stand eines abgeschlossenen Laufs dauerhaft, mit freiwilligem Grund. Das Aufräumen lässt ihn dann stehen, gleich was die Aufbewahrung sagt."},
				{"Freigeben (Stand)", "Für einen dauerhaft behaltenen Stand gilt wieder die Aufbewahrung; das nächste Aufräumen kann ihn löschen. Braucht Ihr Passwort."},
				{"Markierungsdateien", "Liegt in einem Ordner die Datei .winfleet-nobackup, soll er mit allen Unterordnern nicht gesichert werden. Das gilt erst, wenn Sie es hier bestätigen. Bestätigen und Ablehnen brauchen Ihr Passwort."},
				{"Zurücknehmen", "Der Ordner wird ab dem nächsten Lauf wieder gesichert. Ändert sich der Inhalt der Markierungsdatei, gilt die Bestätigung auch nicht mehr, und sie wartet erneut."},
			}},
			{Title: "Fortschritt", Text: []string{
				"Während eines Laufs zeigt der Kasten oben je Teil einen Balken und je Paket eine Zeile: offen, läuft, Ergebnis. Die Seite aktualisiert sich selbst, auch Inventar, Läufe und Aufträge; was gerade markiert oder eingegeben ist, bleibt stehen.",
			}},
			{Title: "Inventar", Text: []string{
				"Verwaltet werden nur maschinenweit installierte Programme aus winget. „Nicht verwaltet“ sind Einträge, die nicht aus der Quelle winget stammen, etwa aus der Systemsteuerung; WinFleet aktualisiert sie nicht, sie lassen sich ausblenden.",
				"Die Größe stammt vom Installer und kann von der Belegung auf der Platte abweichen. Steht darunter „gemessen“, hat der PC den Installationsordner selbst gemessen; der Wert gilt bis zur nächsten Version. „–“ heißt: keine Angabe, etwa weil sich mehrere Programme einen Ordner teilen.",
				"„Nur am PC entfernbar“ steht bei Programmen, die sich nicht nachweislich still entfernen lassen oder bei denen WinFleet es sperrt: ohne stillen Deinstaller, MSIX, nur für einen Nutzer installiert, vom Hersteller oder als Systemkomponente gesperrt, oder wenn normale Nutzer den Deinstaller verändern könnten.",
				"Entfernt gilt ein Programm erst, wenn es aus der Liste der installierten Programme verschwunden ist. still_there heißt: Der Deinstaller ist beendet, das Programm steht aber noch da. timeout heißt: Er lief nach 30 Minuten noch und wurde beendet, oft wegen eines Fensters, das niemand sieht.",
				"Ein durchgestrichenes Update ist ausgenommen; die Herkunft der Ausnahme steht unter „Ausnahmen für diesen PC“.",
			}},
			helpRunStates,
		}},
	"backup_run.html": {Title: "Sicherungslauf", Intro: "Was ein einzelner Lauf gesichert, gelesen und hochgeladen hat, aus dem Bericht des PCs.",
		Sections: []helpSection{{Terms: []helpTerm{
			{"Gelesen / unverändert übernommen", "Dateien mit gleicher Größe und Änderungszeit übernimmt der PC aus dem letzten Stand, ohne sie zu lesen. In größeren Abständen liest er trotzdem alles einmal ganz."},
			{"Hochgeladen / neu gespeichert", "Hochgeladen wird nur, was dieser PC noch nicht im Repository hat. Hatte es schon ein anderer PC, wird es nicht noch einmal gespeichert."},
			{"Tempo", "Mittel über den ganzen Lauf. Eine eingestellte Bandbreite, die Platte des PCs und die Platte des Repositorys begrenzen es."},
			{"Nicht gesichert", "Einzeln übersprungene Dateien mit Grund und die Treffer der Ausschlüsse. Windows und Program Files zählt der Agent nicht, das würde jede Sicherung aufhalten. Ist etwas Wichtiges dabei, den Ausschluss unter Einstellungen → Sicherungsvorgaben prüfen."},
		}}}},
	"open_updates.html": {Title: "Offene Updates", Intro: "Alle offenen Updates über alle PCs, getrennt nach Windows und Programmen.",
		Sections: []helpSection{
			{Text: []string{
				"Als offen zählt, was ein Lauf von selbst einspielen würde: ohne Ausnahmen, ohne Treiber, optionale und Funktionsupdates und ohne Pakete, die winget als SYSTEM nicht einspielen kann.",
				"Die PCs suchen täglich von selbst. Windows-Updates melden sie ab Agent 0.10.0.",
			}},
			{Title: "Windows-Updates auswählen", Text: []string{
				"„Ausgewählte installieren …“ öffnet die Bestätigung mit den angehakten Updates je PC. Installiert werden genau diese; was Sie abwählen, holt der nächste geplante Lauf nach, wenn es ein offenes Update ist. Dauerhaft verhindert es nur eine Ausnahme.",
				"Der Block „Optional“ zeigt Treiber, optionale Updates, Funktionsupdates (eine neue Windows-Version) und Sonstiges mit der Bezeichnung von Microsoft. Davon installiert WinFleet nie etwas von selbst.",
				"Auswählen geht ab Agent 0.11.0.",
			}},
			{Title: "Programme", Text: []string{"Der Knopf öffnet die Bestätigung mit den betroffenen PCs. Der Lauf spielt dort alle offenen Programm-Updates ein, nicht nur ein einzelnes."}},
			{Title: "Automatik von Windows", Text: []string{"WinFleet schaltet die automatische Installation durch Windows ab, damit Wartungsfenster und Ausnahmen gelten. Ob das auf einem PC wirkt, steht dort unter „Windows Update“."}},
		}},
	"confirm.html": {Title: "Bestätigen", Sections: []helpSection{helpConfirm}},
	"run.html": {Title: "Lauf starten", Intro: "Letzte Prüfung vor dem Start auf den gewählten PCs.",
		Sections: []helpSection{
			helpConfirm,
			{Text: []string{
				"Offline-PCs bekommen den Auftrag, sobald sie sich melden; nach der genannten Laufzeit verfällt er. Ein Lauf auf einem PC, der schon arbeitet, wartet in dessen Warteschlange.",
			}},
		}},
	"wu_choice.html": {Title: "Ausgewählte Updates installieren", Intro: "Letzte Prüfung vor dem Start: welche Updates auf welchen PCs.",
		Sections: []helpSection{
			{Text: []string{
				"Jeder PC bekommt genau die Updates, die in seiner Zeile stehen. PCs ohne Häkchen lässt WinFleet aus.",
				"Offline-PCs bekommen den Auftrag, sobald sie sich melden; nach 2 Stunden verfällt er.",
				"Bietet Windows Update ein gewähltes Update nicht mehr an, steht das im Bericht des Laufs.",
			}},
			{Title: "Funktionsupdate", Text: []string{
				"Es installiert eine neue Windows-Version. WinFleet zeigt je PC die letzte Sicherung und warnt, wenn sie älter als 2 Tage ist oder fehlt.",
				"Es kommt immer zuletzt und nie, solange ein Neustart aussteht. Darf der PC selbst neu starten, geht es danach im selben Lauf weiter; sonst bleibt es übersprungen. Dann neu starten und erneut auswählen.",
			}},
		}},
	"groups.html": {Title: "Gruppen", Intro: "Gruppen fassen PCs für gemeinsame Einstellungen und Ausnahmen zusammen.",
		Sections: []helpSection{
			{Text: []string{
				"Ein PC gehört zu höchstens einer Gruppe; zugewiesen wird auf der Seite PCs oder auf der PC-Seite.",
				"Es gilt die spezifischste Regel: PC vor Gruppe vor global. Wer eine Gruppe löscht, löst ihre PCs; sie erben dann global.",
			}},
		}},
	"settings.html": {Title: "Zeitpläne", Intro: "Wann und wie die PCs ihre Updates einspielen: je Bereich global, Gruppe oder PC.",
		Sections: []helpSection{
			{Title: "Vererbung", Text: []string{
				"Leere Felder erben: PC vor Gruppe vor global. Die PCs übernehmen Änderungen bei der nächsten Verbindung und arbeiten danach auch ohne Server.",
			}},
		}},
	"settings_backup_list.html": {Title: "Sicherungsvorgaben", Intro: "Was die PCs wann sichern und wie lange Stände bleiben: je Bereich global, Gruppe oder PC.",
		Sections: []helpSection{
			{Terms: []helpTerm{
				{"Vererbung", "PC vor Gruppe vor global. Bei global steht „Standard“, solange nichts eingestellt ist. Eigene Ausschlüsse gelten zusätzlich zu denen der anderen Bereiche."},
				{"Global einschalten", "Dann sichern alle PCs ab Agent 0.10.0 ohne eigenen Wert. Ausschlüsse für einzelne PCs, etwa ein Laufwerk mit VMs oder das Laufwerk des Repositorys, vorher eintragen."},
				{"Liste", "Gruppen stehen immer da, PCs nur mit eigenen Werten. Den Zustand der Sicherungen zeigt die Seite Sicherung."},
			}},
		}},
	"settings_web.html": {Title: "Webinterface", Intro: "Einstellungen, die nur diese Oberfläche betreffen.",
		Sections: []helpSection{{Text: []string{
			"Wie lange ohne Fehler beendete Aktionen in der Übersicht und bei den Verteilungen stehen bleiben: den ganzen Tag (bis Mitternacht) oder nur einige Minuten. Gilt für alle Konten und geht nicht an die PCs.",
		}}}},
	"settings_edit.html": {Title: "Einstellungen bearbeiten", Intro: "Regeln für einen Bereich; daneben steht, was ohne eigenen Wert gelten würde.",
		Sections: []helpSection{{Terms: []helpTerm{
			inheritHelp,
			{"Wartungsfenster", "Lokale Zeit des PCs. Nur hier startet der geplante Lauf und nur hier gibt es automatische Neustarts. War der PC aus, holt er den Lauf nach dem Start nach."},
			{"Teile", "Was ein geplanter Lauf tut: winget-Programme, Windows Update, Neustart-Entscheidung."},
			{"Angemeldete Nutzer", "Ist jemand angemeldet, verschiebt der PC den Lauf ins nächste Fenster, höchstens so oft wie eingestellt; dann läuft er trotzdem."},
			{"Neustart", "Ob und wie nach Updates neu gestartet wird. Ein Klick auf „Neustart …“ auf der PC-Seite wirkt immer."},
			{"Defender-Definitionen", "Abstand, in dem der Agent Definitionen lädt, auch außerhalb des Fensters; nur wenn Defender der aktive Virenschutz ist."},
			{"Symbol im Infobereich", "Zeigt angemeldeten Nutzern neben der Uhr, was WinFleet tut. Ab Werk aus. Technische Einzelheiten sieht jeder Nutzer des PCs, auch fehlende Updates und Logzeilen. Ab Agent 0.10.3."},
		}}}},
	"settings_backup.html": {Title: "Sicherung einstellen", Intro: "Datensicherung für einen Bereich; daneben steht, was ohne eigenen Wert gelten würde.",
		Sections: []helpSection{{Terms: []helpTerm{
			inheritHelp,
			{"Sicherung", "Ohne eingeschaltete Sicherung sichert ein PC nichts. Sie wirkt ab Agent 0.10.0; ältere Agents zeigen „Agent zu alt“. Abschalten braucht das Passwort."},
			{"Sicherungsfenster", "Lokale Zeit des PCs, unabhängig vom Wartungsfenster. Ohne Fenster nur „Jetzt sichern“. Eine erste Sicherung darf mehrere Fenster brauchen."},
			{"Ausschlüsse", "Nehmen nur aus und gelten über alle Bereiche zusammen. Ein neuer Ausschluss für ein ganzes Laufwerk, alle Profile oder \\Users braucht das Passwort. Ein ganzes Laufwerk (D:\\) wirkt erst ab Agent 0.10.2; ältere Agents sichern es trotzdem."},
			{"Alles neu lesen", "Dazwischen übernimmt der PC unveränderte Dateien aus dem letzten Stand; einmal im Abstand liest er alles."},
			{"Agent bei Defender ausnehmen", "Bei der ersten Sicherung immer, bei späteren nur auf Wunsch. Der Agent trägt sich selbst als Prozess-Ausnahme ein, solange er sichert, und entfernt sie danach, nach einem Absturz beim nächsten Start. Eine von Hand gesetzte Ausnahme lässt er stehen. Ab Agent 0.10.1; das Einschalten für jede Sicherung braucht das Passwort."},
			{"Überfällig", "Ohne gültigen Stand nach so vielen Tagen erscheint der PC unter „Braucht Aufmerksamkeit“ und in der Mail."},
		}}}},
	"storage_delete.html": {Title: "Sicherungen löschen", Intro: "Stände eines gesperrten oder gelöschten PCs entfernen (I19).",
		Sections: []helpSection{{Text: []string{
			"Bestätigt wird mit dem Namen des PCs, bei einem schon gelöschten PC mit seiner ID, und mit dem Passwort. Die Stände kommen in die Karenz und lassen sich bis zum Aufräumen danach zurückholen. Chunks, die andere PCs auch nutzen, bleiben.",
		}}}},
	"settings_backup_preview.html": {Title: "Vorschau der Ausschlüsse", Intro: "Was die eingetragenen Ausschlüsse im letzten Stand jedes PCs des Bereichs träfen, bevor Sie sie speichern.",
		Sections: []helpSection{{Text: []string{
			"Gezählt wird mit denselben Regeln wie im Sicherungslauf, aber im Manifest des letzten Stands. Ein Ausschluss, der schon gespeichert ist, findet dort nur, was beim letzten Lauf noch nicht ausgenommen war; seine Treffer stehen auf der Einstellungsseite.",
			"Der Agent kennt die Profile aus der Registry, die Vorschau nimmt die Ordner unter \\Users außer Public und Default. Hardlinks zählen als Datei ohne Größe. Bei vielen PCs mit großen Ständen dauert die Vorschau einige Sekunden.",
		}}}},
	"pc_snapshots.html": {Title: "Stände eines PCs", Intro: "Alle Stände dieses PCs im Repository, neueste zuerst, auch ältere als die letzten Läufe im PC-Detail.",
		Sections: []helpSection{{Text: []string{
			"Von hier aus lässt sich jeder Stand durchsuchen und dauerhaft behalten. Stände in der Karenz stehen auf der Seite Speicher.",
		}}}},
	"pc_snapshot.html": {Title: "Stand durchsuchen", Intro: "Dateien und Ordner eines Stands, wie sie zum Zeitpunkt der Sicherung waren. Links der Baum, rechts der Inhalt des gewählten Ordners.",
		Sections: []helpSection{
			{Title: "Stand wechseln", Text: []string{
				"„älter“ und „neuer“ blättern zum Stand davor und danach, das Datum öffnet den letzten Stand bis zum Ende dieses Tages. Der Ordner bleibt derselbe; gibt es ihn dort nicht, erscheint der nächste darüber.",
				"Die Suche oben geht über alle Stände dieses PCs, auf Wunsch nur im gezeigten Ordner.",
				"„n Fass.“ zeigt alle Fassungen einer Datei über alle Stände, ähnlich den Vorgängerversionen von Windows.",
			}},
			{Title: "Herunterladen", Text: []string{
				"Eine Datei kommt direkt, ein Ordner, ein Volume oder mehrere markierte Einträge als ein ZIP. Das braucht Ihr Passwort, und das Audit-Log vermerkt es, bevor die Daten den Server verlassen. Markieren lassen sich bis zu 50 Einträge des gezeigten Ordners. Verknüpfungen werden nicht verfolgt; das ZIP nennt sie in WinFleet-Hinweise.txt.",
			}},
			{Title: "Zurückschreiben", Text: []string{
				`Legt den Eintrag auf dem PC unter C:\WinFleet-Wiederherstellung ab, mit dem Pfad aus dem Stand und lesbar nur für Administratoren. Vorhandenes wird nie überschrieben; nach einem Abbruch setzt ein erneutes Zurückschreiben fort. Jeder markierte Eintrag wird ein eigener Auftrag. Solange sie laufen, warten Updates auf diesem PC.`,
				`„An den alten Ort …“ gibt es nur, solange am PC der Vermerk gilt („winfleet-agent restore-allow“, höchstens 24 Stunden), und braucht Ihr Passwort. Liegt dort schon etwas anderes, bleibt es, und die gesicherte Fassung kommt nach C:\WinFleet-Wiederherstellung. AppData kommt nur mit, wenn Sie einen Ordner darin wählen.`,
			}},
			{Title: "Entfernen", Text: []string{
				"Der Papierkorb öffnet „Pfad entfernen“ mit diesem Pfad: Er verschwindet dann aus allen Ständen des PCs.",
			}},
		}},
	"pc_search.html": {Title: "Suche", Intro: "Sucht Datei- und Ordnernamen in allen Ständen dieses PCs auf einmal, nicht in den Inhalten.",
		Sections: []helpSection{
			{Terms: []helpTerm{
				{"Suchtext", "Ein Teil des Namens genügt, Groß- und Kleinschreibung zählen nicht. Mehrere Wörter müssen alle vorkommen, in beliebiger Reihenfolge."},
				{"* und ?", "Mit * (beliebig viele Zeichen) oder ? (genau eines) gilt der Text als Muster für den ganzen Namen: *.docx findet alle Word-Dateien, Rechnung*2025* alles, was so beginnt und 2025 enthält."},
				{"Zeitraum", "„gesichert“ meint den Tag eines Stands, „geändert“ die Zeit an der Datei. Beide Tage zählen mit."},
				{"Nur gelöschte", "Was im neuesten Stand fehlt, also am PC gelöscht, verschoben, umbenannt oder inzwischen ausgenommen ist."},
			}},
			{Title: "Treffer", Text: []string{
				"Je Datei eine Zeile mit der neuesten passenden Fassung. Der Name führt in ihren Ordner in diesem Stand, „n Fass.“ zeigt alle Fassungen. Mehr als 500 Treffer zeigt die Seite nicht; dann hilft ein Ordner oder ein längerer Text.",
			}},
		}},
	"pc_versions.html": {Title: "Fassungen", Intro: "Alle gesicherten Fassungen einer Datei, wie bei den Vorgängerversionen von Windows.",
		Sections: []helpSection{{Text: []string{
			"Eine Fassung steht nur dann da, wenn sich der Inhalt geändert hat. „Gesichert“ nennt den ersten und den letzten Stand, der sie enthält. Herunterladen und Zurückschreiben nehmen den letzten davon; „Ordner“ öffnet ihn.",
			"Was zwischen zwei Sicherungen überschrieben wurde, ist nicht dabei.",
		}}}},
	"pc_snapshot_vms.html": {Title: "Virtuelle Maschinen im Stand", Intro: "Die VMs eines Hyper-V-Hosts in diesem Stand, mit Namen. Ein Klick zeigt alle Dateien einer VM und ihre übrigen Stände.",
		Sections: []helpSection{vmStatusHelp}},
	"pc_vm.html": {Title: "Virtuelle Maschine", Intro: "Eine VM in einem Stand: alle ihre Dateien gebündelt, dazu ihre übrigen Stände und die Einrichtung der Maschine.",
		Sections: []helpSection{vmStatusHelp, {Title: "Dateien", Terms: []helpTerm{
			{"Festplatten", "Die VHDX und AVHDX, daneben der Platz am Controller. Eine AVHDX hält nur, was sich seit einem Prüfpunkt geändert hat, und braucht ihre Vorgänger."},
			{"Konfiguration und Zustand", "Einstellungen der VM (.vmcx), Firmware mit vTPM (.vmgs) und Laufzeitzustand (.vmrs)."},
			{"Prüfpunkt der Sicherung", "Laufende VMs sichert WinFleet über einen kurzen Prüfpunkt und löscht ihn danach. In der gesicherten Konfiguration steht er noch, deshalb gehören seine Dateien dazu."},
		}}, {Title: "Herunterladen und Zurückschreiben", Text: []string{
			"„Alle Dateien herunterladen“ liefert ein ZIP mit den Ordnern des Hosts. Das braucht Ihr Passwort und steht im Audit-Log. Bei großen VMs dauert es lange.",
			`„Alle auf den Host zurückschreiben“ legt die Dateien unter C:\WinFleet-Wiederherstellung ab, je Datei ein Auftrag. Die vorhandene VM bleibt unberührt.`,
		}}, {Title: "Auf einem anderen Host starten", Text: []string{
			"Das geht mit winfleet-restore.exe und dem Wiederherstellungscode, direkt vom Repository oder einer Kopie davon. „vms“ zeigt die VMs eines Stands, „vm“ holt eine VM und importiert sie in Hyper-V, „vm-files“ hängt ihre Festplatten schreibgeschützt ein, um einzelne Dateien herauszukopieren.",
			"VMs mit vTPM starten nur mit den Guardian-Zertifikaten des alten Hosts. Sie liegen im Stand und lassen sich nur mit dem Wiederherstellungscode öffnen, auch nicht vom Server.",
		}}}},
	"pc_old.html": {Title: "Alter PC", Intro: "Nach dem Neuaufsetzen von Windows: die Stände des alten PCs auf den neuen zurückschreiben.",
		Sections: []helpSection{{Title: "Ablauf", Text: []string{
			"Windows neu installieren und den PC mit einem neuen Token beitreten lassen, Sicherung für ihn einschalten, den alten Eintrag sperren und hier zuordnen. Das braucht Ihr Passwort und steht im Audit-Log.",
			"Jeder Nutzer meldet sich einmal am neuen PC an, damit sein Profil da ist. Dann am PC als Administrator „winfleet-agent restore-allow“ ausführen. Heißt ein Profilordner jetzt anders, gehört die Zuordnung dazu, etwa -user anna=anna.schmidt.",
			"Danach die gewünschten Ordner mit „An den alten Ort …“ zurückschreiben. Nach 24 Stunden endet der Vermerk, und der PC liest nichts mehr aus den alten Ständen.",
		}}}},
	"pc_remove_path.html": {Title: "Pfad entfernen", Intro: "Eine Datei oder einen Ordner aus allen Ständen eines PCs entfernen (I20), etwa nach DSGVO Art. 17 oder für versehentlich gesicherte Schlüssel.",
		Sections: []helpSection{{Text: []string{
			"Nur für diesen PC, ohne Platzhalter. Bestätigt wird mit dem Passwort; das Audit-Log nennt Pfad, Zahl der Stände und Größe. Danach nimmt ein Ausschluss für diesen PC den Pfad aus künftigen Sicherungen. Die Daten verschwinden von F: beim Aufräumen nach der Karenz, soweit kein anderer PC sie auch gesichert hat.",
		}}}},
	"reauth.html": {Title: "Passwort bestätigen", Intro: "Heikle Aktionen der Datensicherung fragen das Passwort erneut ab, auch in einer laufenden Sitzung.",
		Sections: []helpSection{{Text: []string{
			"Nach der Bestätigung fragt WinFleet 5 Minuten lang nicht erneut. Ein falsches Passwort zählt wie ein Fehlversuch bei der Anmeldung. Das Audit-Log vermerkt jede Bestätigung.",
		}}}},
	"exclusions.html": {Title: "Ausnahmen", Intro: "Pakete und Windows-Updates, die nicht installiert werden sollen, oder Freigaben, die eine Ausnahme aufheben.",
		Sections: []helpSection{
			{Title: "Neue Regel", Terms: []helpTerm{
				{"Art und Ziel", "Paket mit winget-ID (etwa Mozilla.Firefox) oder Windows-Update mit KB-Nummer. Beim Tippen schlägt das Feld die Pakete aus dem Inventar vor. Treiber und andere Updates ohne KB-Nummer nimmt „Ausnehmen …“ an der Zeile des Updates aus; das gilt nur für genau diese Fassung, eine neuere hat eine andere Kennung."},
				{"Wirkung", "„ausnehmen“ sperrt das Update; „freigeben“ hebt eine allgemeinere Ausnahme für diesen Bereich auf."},
				{"Bereich", "Global, eine Gruppe oder ein PC. Die spezifischere Regel gewinnt."},
				{"gilt bis", "Optional. Danach zählt die Regel nicht mehr und der PC spielt das Update beim nächsten Lauf ein."},
			}},
			{Text: []string{"Ausgenommene Updates gelten nicht als offen und werden auch bei Wiederholungen nicht installiert."}},
		}},
	"exclusion_edit.html": {Title: "Ausnahme bearbeiten", Intro: "Ändert eine vorhandene Regel; jede Änderung steht im Audit-Log.",
		Sections: []helpSection{{Text: []string{"Felder wie beim Anlegen. Die PCs übernehmen die Änderung bei der nächsten Verbindung."}}}},
	"software.html": {Title: "Software", Intro: "Suchen, installieren, entfernen und Uninstall-Install, nur mit Paketen aus winget.",
		Sections: []helpSection{
			{Terms: []helpTerm{
				{"Programme, die fehlen", "Nach einem Upgrade oder Uninstall-Install verschwundene Programme. „Erledigt“ nimmt den Hinweis weg, ändert aber nichts am PC."},
				{"In winget suchen", "Die Suche läuft live über einen eingeschalteten PC und dauert meist 10 bis 30 Sekunden."},
				{"Freigegeben für Uninstall-Install", "Scheitert ein Upgrade dieser Pakete auch nach den Wiederholungen, entfernt der Agent das Programm und installiert es neu."},
				{"Installiert auf den PCs", "Alle winget-Pakete aus dem Inventar, mit Zahl der PCs und offenen Updates. Ein Klick öffnet das Paket."},
			}},
		}},
	"software_search.html": {Title: "Suchergebnis", Intro: "Treffer aus winget, mit den PCs, auf denen das Paket schon ist.",
		Sections: []helpSection{{Text: []string{"„Auswählen“ öffnet das Paket; dort markierst du die PCs und wählst Installieren, Entfernen oder Uninstall-Install."}}}},
	"software_package.html": {Title: "Paket", Intro: "Ein Paket auf allen PCs: wo es installiert ist, was offen ist, welche Aufträge es gab.",
		Sections: []helpSection{
			{Terms: []helpTerm{
				{"Installieren …", "Nur auf markierten PCs, auf denen das Paket fehlt."},
				{"Entfernen …", "Nur auf PCs, auf denen es aus winget installiert ist. Verlangt eine eigene Bestätigung."},
				{"Uninstall-Install …", "Entfernt und installiert neu, etwa wenn ein Upgrade hängt. Scheitert es, stellt der Agent die alte Version wieder her. Einstellungen oder Lizenzen können verloren gehen."},
				{"Freigeben", "Erlaubt Uninstall-Install automatisch, wenn ein Upgrade dieses Pakets scheitert."},
			}},
			{Text: []string{helpSelectAll}},
			helpConfirm,
		}},
	"software_confirm.html": {Title: "Software-Auftrag bestätigen", Sections: []helpSection{helpConfirm,
		{Text: []string{"Software-Aufträge warten 7 Tage, bis der PC sie abholt, und verfallen dann."}}}},
	"software_jobs.html": {Title: "Software-Aufträge", Intro: "Installieren, Entfernen und Uninstall-Install, neueste zuerst.",
		Sections: []helpSection{{Text: []string{
			"Abbrechen geht, solange der PC den Auftrag noch nicht abgeholt hat. Nach 7 Tagen verfällt ein Auftrag, den niemand abgeholt hat.",
		}}}},
	"runs.html": {Title: "Läufe und Berichte", Intro: "Alle Läufe der PCs, neueste zuerst; Läufe bleiben 90 Tage.",
		Sections: []helpSection{{Text: []string{
			"„Ausgelöst“ nennt, ob ein Zeitplan oder ein Konto den Lauf gestartet hat. Ein Klick öffnet den Bericht mit allen Paketen und dem Verlauf.",
		}}}},
	"report.html": {Title: "Bericht", Intro: "Ergebnis eines Laufs: Teile, Pakete, Windows-Updates und Verlauf.",
		Sections: []helpSection{
			{Text: []string{"„Als HTML herunterladen“ liefert eine einzelne Datei, die auch offline lesbar ist, etwa zum Weitergeben."}},
			helpRunStates,
		}},
	"about.html": {Title: "Über WinFleet", Intro: "Version, Lizenz, Quellcode und Drittanbieter.",
		Sections: []helpSection{{Text: []string{
			"Die Version steht auch unten im Menü. Vor dem Melden eines Fehlers bitte das Diagnosepaket aus dem Menü des Servers erstellen; es enthält keine Datenbank und keine Geheimnisse.",
		}}}},
	"update.html": {Title: "WinFleet-Updates", Intro: "Neue Versionen von WinFleet finden, den Server aktualisieren und danach die Agents auf den PCs. Oben steht der nächste Schritt.",
		Sections: []helpSection{
			{Title: "Server", Terms: []helpTerm{
				{"Suche", "Einmal am Tag lädt der Server die Kanaldatei und das Paket und prüft Signatur und Prüfsummen. Installiert wird nie von allein."},
				{"Installieren", "Agent und Setup werden importiert und stehen danach unter „Agents“. Der Server sichert vorher Datenbank und Programm, tauscht sich und springt zurück, wenn der neue Server nicht binnen 2 Minuten antwortet. Das läuft im Hintergrund weiter, auch wenn Sie die Seite verlassen; ein Fehler bleibt dort stehen."},
				{"Zurück", "Die vorige Version bleibt liegen. Zurück geht es an der Konsole mit „winfleet-server paket zurueck“."},
			}},
			{Title: "Agents", Terms: []helpTerm{
				{"Freigeben", "Ändert nichts auf den PCs. Es legt fest, ab wann ein Agent als veraltet gilt und welches Setup neue PCs bekommen."},
				{"Verteilen", "Markiert sind alle PCs mit einem älteren Agent als der gewählten Version. Für die erste Stufe nur einen oder zwei PCs markiert lassen, dann alle. Ein PC nimmt nur höhere Versionen an und setzt eine Version zurück, die den Server nicht innerhalb von 5 Minuten erreicht."},
				{"Alte Versionen", "Täglich und nach jedem Import löscht der Server alte Versionen samt Setup. Es bleiben die 3 neuesten, die letzten 2 freigegebenen und was für ein offenes Update oder als Zwischenschritt für einen älteren PC nötig ist. Wer bewusst eine ältere Version importiert, behält sie 7 Tage. Was außer den neuesten noch da ist, steht mit Grund unter „Ältere Versionen“. Auf den PCs ändert das nichts."},
			}},
			{Text: []string{helpSelectAll}},
			helpActions,
			{Title: "Weitere Einzelheiten", Terms: []helpTerm{
				{"Laufzeitpaket", "PowerShell und das winget-Modul, die zu einer Agent-Version gehören; sie wechseln nur, wenn die Version es nennt."},
				{"Kanal", "„stabil“ für alle Anwender, „vorschau“ für Vorabversionen im Pilot. Eine ältere Version als die schon gesehene gilt als Warnung."},
				{"Quelle", "Ohne Internet ein Ordner oder eine Freigabe, in die das Paket und die Kanaldatei kopiert werden."},
			}},
		}},
	"releases_confirm.html": {Title: "Verteilen bestätigen", Sections: []helpSection{helpConfirm,
		{Text: []string{"Der PC spielt das Update nicht während eines laufenden Laufs ein, sondern danach."}}}},
	"tokens.html": {Title: "Beitritts-Tokens", Intro: "Neue PCs aufnehmen: Setup herunterladen, Token erstellen, auf dem PC installieren.",
		Sections: []helpSection{
			{Terms: []helpTerm{
				{"Setup", "Das MSI der freigegebenen Version. Vor der ersten Installation den SHA-256 mit dem Wert in der Beschreibung der Version auf GitHub (WinFleet-Releases) vergleichen."},
				{"Token", "Gilt für genau einen PC und standardmäßig 24 Stunden. Sichtbar nur direkt nach dem Erstellen; der Server speichert nur einen Hash."},
				{"Befehl für den PC", "Der Aufruf von msiexec mit Adresse, Fingerabdruck und Platzhalter für das Token, in PowerShell als Administrator. Er sucht das Setup im aktuellen Ordner und in Downloads."},
				{"Zurückziehen", "Macht ein noch nicht benutztes Token ungültig, etwa wenn es verloren ging."},
			}},
		}},
	"audit.html": {Title: "Audit-Log", Intro: "Wer wann was getan hat: Anmeldungen, Aufträge, Ausnahmen, Freigaben, Sperren, Tokens und Downloads.",
		Sections: []helpSection{{Text: []string{
			"Einträge lassen sich über die Oberfläche nicht ändern oder löschen. Das Aufräumen alter Läufe nach 90 Tagen lässt das Audit-Log aus.",
			"Bei PCs steht der heutige Name, darunter klein die Kennung aus dem Eintrag. Eindeutig ist nur die Kennung: Den Namen meldet der PC selbst, und er kann sich ändern. Ist sie abgeschnitten, zeigt sie sich ganz beim Darüberfahren mit der Maus.",
		}}}},
	"backup.html": {Title: "Sicherung", Intro: "Datensicherung aller PCs auf einen Blick.",
		Sections: []helpSection{{Terms: []helpTerm{
			{"Sicherung", "Ein heißt: eingeschaltet in den Einstellungen, global, je Gruppe oder je PC. „Agent zu alt“: eingeschaltet, aber der Agent ist älter als 0.10.0."},
			{"Neu hochgeladen", "Was der letzte abgeschlossene Lauf übertragen hat; was schon im Repository lag, zählt nicht."},
			{"Nur dieser PC / gemeinsam", "Gespeichert nach Deduplizierung und Kompression. „Nur dieser PC“ würde frei, wenn er wegfällt."},
			{"Virtuelle Maschinen", "Alle VMs der Hyper-V-Hosts mit ihrem letzten Stand. „Stände“ zählt, wie oft es die VM gibt; „vollständig“ sind Stände mit allen ihren Dateien."},
			{"Status", "Ergebnis des letzten Laufs; Vorrang haben „angehalten“ (Freigabe auf der PC-Seite), beschädigte Stände und „überfällig“."},
		}}}},
	"storage.html": {Title: "Speicher", Intro: "Repository der Datensicherung: Belegung, Befunde, Verlauf und Stände je PC.",
		Sections: []helpSection{
			{Title: "Die Zahlen", Terms: []helpTerm{
				{"Daten in allen Ständen", "Was alle Stände zusammen enthalten, jeder für sich gerechnet. Täglich gesicherte, unveränderte Dateien zählen jeden Tag mit."},
				{"Deduplizierung", "Gleiche Daten liegen nur einmal im Repository, auch wenn mehrere Stände oder PCs sie haben. 5,0× heißt: Fünfmal so viele Daten in den Ständen wie wirklich verschiedene."},
				{"Gespeichert", "Was davon nach der Kompression auf der Platte liegt."},
				{"Nur dieser PC", "Daten, die kein anderer PC hat, nach der Kompression. So viel würde frei, wenn der PC mit allen Ständen wegfällt."},
				{"Gemeinsam", "Daten, die auch andere PCs haben. Der Anteil ist klein, solange Windows und Programme nicht gesichert werden."},
			}},
			{Title: "Festplatten", Text: []string{
				"Einmal am Tag liest der Server, was Windows über die Festplatten von Server, .wfbak, Repository und zweiter Kopie weiß. Eine Warnung kommt, wenn Windows eine Platte für schadhaft hält, nicht behebbare Fehler dazukommen, Zugriffe scheitern oder sich in 7 Tagen mindestens 5-mal wiederholen, bei Hitze (ab 60 °C, NVMe ab 80 °C) und bei einer fast verbrauchten SSD.",
				"Wiederholte Zugriffe liegen bei USB oft an Kabel, Stromversorgung, Hub oder Dockingstation; am besten steckt die Platte direkt am Server. Netzlaufwerke prüft WinFleet nicht. Ersetzte Sektoren zeigt Windows nicht an.",
			}},
			{Title: "Analyse", Text: []string{
				"Der Knopf oben zeigt genauer, was PCs gemeinsam haben und woraus der letzte Stand eines PCs besteht. Nützlich, wenn eine Sicherung größer ist als erwartet, wenn Sie Ausschlüsse suchen oder den Platz für weitere PCs hochrechnen. Mit zwei PCs kommt der Vergleich gleicher Pfade dazu.",
			}},
			{Title: "Ändern", Text: []string{
				"Ort und Verschlüsselung ändert nur die Kommandozeile am Server. Gelöschte Stände bleiben 7 Tage zurückholbar.",
			}},
		}},
	"analysis.html": {Title: "Analyse", Intro: "Was die gesicherten PCs gemeinsam haben und woraus ihre letzten Stände bestehen.",
		Sections: []helpSection{
			{Terms: []helpTerm{
				{"Auswahl", "Alle PCs: nur eigener und gemeinsamer Anteil. Ein PC: dazu Ordner, Dateiarten und Ausschlüsse seines letzten Stands. Zwei PCs: dazu der Vergleich gleicher Pfade."},
				{"Nur dieser PC, gemeinsam", "Jedes Stück Daten zählt einmal, in den Tabellen bei der ersten Datei, in der es vorkommt. Deshalb ist die Summe kleiner als die Größe der Dateien, wenn sich Daten im PC wiederholen."},
				{"Gleiche Pfade", "Viel „gleiche Größe, anderer Inhalt“ wäre auffällig: Dann fände die Deduplizierung gleiche Daten nicht."},
				{"Ordner", "Zusammengefasst auf eine Ebene, auf der sich PCs vergleichen lassen. Namen von Profilen stehen als * da."},
			}},
			{Text: []string{
				"Die Auswertung läuft im Hintergrund, auch neben Sicherungen, bei großen Ständen einige Minuten. Sie ändert nichts. Je Auswahl bleibt das letzte Ergebnis gespeichert, höchstens 10. Die CSV enthält auch die Zeilen, die hier fehlen.",
			}},
		}},
}

// vmStatusHelp erklärt den Zustand einer VM in einem Stand.
var vmStatusHelp = helpSection{Title: "Zustand", Text: []string{
	"„Im Betrieb gesichert“: Windows im Gast hat vor dem Snapshot alles geschrieben, wie bei einem ordentlichen Herunterfahren. Die VM lief dabei weiter.",
	"„Wie nach einem Stromausfall“: Windows startet daraus in aller Regel, eine Datenbank im Gast braucht vielleicht eine Reparatur. Der Grund steht daneben. WinFleet hält eine VM nie an, um sie besser zu sichern.",
	"„Unvollständig“: Dateien der VM fehlen im Stand, sie lässt sich daraus nicht vollständig wiederherstellen. „Nur Beschreibung“: Keine ihrer Dateien ist im Stand, meist weil ein Ausschluss ihren Ordner ausnimmt.",
}}
