package hyperv

import "fmt"

// Texte für Webinterface und winfleet-restore, damit beide dasselbe sagen.

// ConsistencyText nennt den Zustand der Festplatten einer VM im Stand.
func ConsistencyText(c string) string {
	switch c {
	case ConsistencyWriter, ConsistencyCheckpoint:
		return "im Betrieb gesichert"
	case ConsistencyOff:
		return "war aus"
	case ConsistencySaved:
		return "war angehalten (Zustand gespeichert)"
	case ConsistencyCrash:
		return "wie nach einem Stromausfall"
	}
	return c
}

// ReasonText erklärt ConsistencyCrash und was hilft.
func ReasonText(r string) string {
	switch r {
	case ReasonNoGuest:
		return "Der Integrationsdienst „Sicherung (Volumemomentaufnahme)“ antwortet nicht. Er muss in den Einstellungen der VM eingeschaltet sein und im Gast laufen."
	case ReasonSnapVolume:
		return "Der Ordner für Prüfpunkte liegt auf einem anderen Laufwerk als die Festplatten der VM. Beide gehören auf dasselbe Laufwerk."
	case ReasonNotOffered:
		return "Der Hyper-V-Writer hat diese VM nicht zur Sicherung angeboten."
	case ReasonNoWriter:
		return "Der Hyper-V-Writer fehlte. Er gehört zum Dienst „Hyper-V-Verwaltung für virtuelle Computer“ (vmms)."
	case ReasonWriterFailed:
		return "Der Hyper-V-Writer meldete beim Snapshot einen Fehler."
	case ReasonCheckpoint:
		return "Der Prüfpunkt für die Sicherung ließ sich nicht anlegen. Die Hinweise im Bericht des Laufs nennen den Grund."
	case ReasonState:
		return "Die VM wechselte gerade ihren Zustand oder war pausiert."
	}
	return r
}

// StateText nennt den Zustand der VM beim Lauf.
func StateText(s string) string {
	switch s {
	case StateRunning:
		return "läuft"
	case StateOff:
		return "aus"
	case StateSaved:
		return "angehalten"
	case StatePaused:
		return "pausiert"
	case StateOther:
		return "im Übergang"
	}
	return s
}

// Text nennt den Arbeitsspeicher.
func (m Memory) Text() string {
	if !m.Dynamic {
		return gib(m.Startup) + " fest"
	}
	return fmt.Sprintf("%s, dynamisch von %s bis %s", gib(m.Startup), gib(m.Minimum), gib(m.Maximum))
}

func gib(n int64) string {
	if n%(1<<30) == 0 {
		return fmt.Sprintf("%d GB", n>>30)
	}
	return fmt.Sprintf("%d MB", n>>20)
}
