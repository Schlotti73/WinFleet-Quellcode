package backuprepo

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"
)

// Aufräumen und Prüfung per Knopf (B4). Das Webinterface führt sie nicht
// selbst aus, sondern legt eine Anforderung in den Datenordner; die Wartung
// des Dienstes führt sie beim nächsten Blick aus, unter derselben Sperre
// und mit denselben Einträgen im Audit-Log wie im täglichen Lauf.
const RequestFile = "backup/maint-request.json"

// Request ist eine Anforderung einer Aufgabe.
type Request struct {
	At time.Time `json:"at"`
	By string    `json:"by"`
}

// Requestable sind die Aufgaben, die sich anfordern lassen.
var Requestable = []string{TaskCleanup, TaskSample, TaskStructure, TaskDisks}

// requestMu schützt die Datei im Dienst, wo Webinterface und Wartung sie
// beide schreiben.
var requestMu sync.Mutex

// Requests liest die offenen Anforderungen, ohne Datei keine.
func Requests(data string) (map[string]Request, error) {
	requestMu.Lock()
	defer requestMu.Unlock()
	return readRequests(data)
}

func readRequests(data string) (map[string]Request, error) {
	out := map[string]Request{}
	b, err := os.ReadFile(p(data, RequestFile))
	if errors.Is(err, os.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	if err := json.Unmarshal(b, &out); err != nil {
		return map[string]Request{}, fmt.Errorf("%s: %w", RequestFile, err)
	}
	return out, nil
}

func writeRequests(data string, r map[string]Request) error {
	if len(r) == 0 {
		err := os.Remove(p(data, RequestFile))
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(p(data, RequestFile), append(b, '\n'))
}

// RequestTask fordert eine Aufgabe an. Eine schon offene Anforderung
// bleibt mit ihrem Zeitpunkt; ok ist dann false.
func RequestTask(data, task, by string, now time.Time) (ok bool, err error) {
	known := false
	for _, t := range Requestable {
		known = known || t == task
	}
	if !known {
		return false, fmt.Errorf("Aufgabe %q lässt sich nicht anfordern", task)
	}
	requestMu.Lock()
	defer requestMu.Unlock()
	r, err := readRequests(data)
	if err != nil {
		return false, err
	}
	if _, open := r[task]; open {
		return false, nil
	}
	r[task] = Request{At: now.UTC(), By: by}
	return true, writeRequests(data, r)
}

// ClearRequest entfernt die Anforderung, wenn sie nicht neuer als upTo
// ist: Eine während des Laufs gestellte bleibt für den nächsten Blick.
func ClearRequest(data, task string, upTo time.Time) error {
	requestMu.Lock()
	defer requestMu.Unlock()
	r, err := readRequests(data)
	if err != nil {
		return err
	}
	if q, ok := r[task]; !ok || q.At.After(upTo) {
		return nil
	}
	delete(r, task)
	return writeRequests(data, r)
}
