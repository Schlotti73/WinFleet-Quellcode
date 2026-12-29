package tasks

import (
	"context"

	"github.com/Schlotti73/WinFleet/internal/agent/jobs"
	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// Backup ist die Sicherung im Dienst (backupsvc.Service).
type Backup interface {
	// Request merkt einen Lauf vor; ohne Sicherungs-Policy ein Fehler.
	Request(commandID string) (string, error)
	// Cancel hält den Lauf run an, falls er gerade läuft, und kehrt sofort
	// zurück.
	Cancel(run string) string
}

// RegisterBackup verbindet backup.run mit der Sicherung. Der Auftrag merkt
// den Lauf nur vor und endet sofort; den Lauf selbst meldet der Agent über
// den Upload-Weg mit der Auftrags-ID (S8). Ohne Sicherungs-Policy scheitert
// er mit backup_off (E21).
func RegisterBackup(d *Dispatcher, b Backup) {
	d.Handle(protocol.CmdBackupRun, func(_ context.Context, c protocol.Command, _ any) jobs.Outcome {
		detail, err := b.Request(c.ID)
		if err != nil {
			return jobs.Outcome{Status: protocol.AckFailed, Error: protocol.ErrCodeBackupOff, Detail: err.Error()}
		}
		return jobs.Outcome{Status: protocol.AckDone, Detail: detail}
	})
}

// BackupCancel ist jobs.Queue.Direct für backup.cancel (E38): Der Abbruch
// gilt sofort, auch wenn gerade ein anderer Auftrag läuft oder ein
// Agent-Update auf die Sicherung wartet.
func BackupCancel(b Backup) func(protocol.Command, any) (jobs.Outcome, bool) {
	return func(c protocol.Command, params any) (jobs.Outcome, bool) {
		p, ok := params.(*protocol.BackupCancelParams)
		if c.Name != protocol.CmdBackupCancel || !ok {
			return jobs.Outcome{}, false
		}
		return jobs.Outcome{Status: protocol.AckDone, Detail: b.Cancel(p.Run)}, true
	}
}
