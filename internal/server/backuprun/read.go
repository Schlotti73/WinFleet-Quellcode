package backuprun

import (
	"context"

	"github.com/Schlotti73/WinFleet/internal/backup/repo"
)

// Read gibt fn das Repository zum Lesen, etwa für Stände durchsuchen und
// herunterladen (B5). Ist es für Läufe schon offen, nutzt fn dasselbe;
// sonst öffnet Read es unter der Sperre der Wartung, und Sweep schließt es
// nach Hold wie nach einem Lauf. fn darf nichts ändern: Stände und Packs
// ändert nur die Wartung unter ihrer eigenen Sperre.
func (s *Service) Read(ctx context.Context, fn func(*repo.Store) error) error {
	s.mu.Lock()
	if s.closing {
		s.mu.Unlock()
		return busy("Server wird beendet")
	}
	if err := s.openLocked(ctx); err != nil {
		s.mu.Unlock()
		return err
	}
	s.active++
	rs := s.rs
	s.mu.Unlock()
	defer s.leave()
	return fn(rs)
}

// Write gibt fn das Repository für eine Änderung an Ständen aus dem
// Webinterface: zurückholen, Stände eines PCs löschen, Pfade entfernen.
// Läuft eine Sicherung, ist es belegt; solange fn läuft, beginnt keine.
// So stört das noch offene Repository nach einem Lauf oder nach dem
// Durchsuchen nicht, und die Wartung des Dienstes nimmt weiter die Sperre.
func (s *Service) Write(ctx context.Context, fn func(*repo.Store) error) error {
	s.mu.Lock()
	switch {
	case s.closing:
		s.mu.Unlock()
		return busy("Server wird beendet")
	case len(s.runs) > 0:
		s.mu.Unlock()
		return busy("eine Sicherung läuft")
	case s.writing:
		s.mu.Unlock()
		return busy("eine andere Änderung läuft")
	}
	if err := s.openLocked(ctx); err != nil {
		s.mu.Unlock()
		return err
	}
	s.writing = true
	// Entfernte Pfade und Stände gehen auch an laufende Restores nicht mehr:
	// Der nächste Chunk baut die Liste neu auf.
	clear(s.restores)
	s.active++
	rs := s.rs
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.writing = false
		s.active--
		s.mu.Unlock()
		s.wakeFiles()
	}()
	return fn(rs)
}
