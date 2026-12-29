package tasks

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/Schlotti73/WinFleet/internal/agent/jobs"
	"github.com/Schlotti73/WinFleet/internal/agent/restorejob"
	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// Restore schreibt einen Eintrag zurück (restorejob.Runner).
type Restore interface {
	Run(ctx context.Context, job string, p protocol.BackupRestoreParams) (protocol.RestoreData, error)
}

// RegisterRestore verbindet backup.restore mit seiner Ausführung. enabled
// meldet eine gültige Sicherungs-Policy (E21). Der Auftrag läuft in der
// Warteschlange, also nie neben Updates, und hält den PC wach (I14).
func RegisterRestore(d *Dispatcher, r Restore, enabled func() bool, awake func() (func(), error), log *slog.Logger) {
	d.Handle(protocol.CmdBackupRestore, func(ctx context.Context, c protocol.Command, params any) jobs.Outcome {
		failed := func(code, detail string) jobs.Outcome {
			return jobs.Outcome{Status: protocol.AckFailed, Error: code, Detail: detail}
		}
		p, ok := params.(*protocol.BackupRestoreParams)
		if !ok {
			return failed(protocol.ErrCodeInvalidParams, "Parameter fehlen")
		}
		if !enabled() {
			return failed(protocol.ErrCodeBackupOff, "Sicherung für diesen PC nicht eingeschaltet")
		}
		if release, err := awake(); err != nil {
			log.Warn("PC wird während des Restores nicht wach gehalten", "err", err)
		} else {
			defer release()
		}
		data, err := r.Run(ctx, c.ID, *p)
		detail := restoreText(data)
		if err != nil {
			code := "internal"
			var re *restorejob.Error
			if errors.As(err, &re) {
				code = re.Code
			}
			out := failed(code, err.Error()+" | "+detail)
			out.Data = data.JSON()
			return out
		}
		return jobs.Outcome{Status: protocol.AckDone, Detail: detail, Data: data.JSON()}
	})
}

func restoreText(d protocol.RestoreData) string {
	s := fmt.Sprintf("%d Dateien nach %s geschrieben", d.Files, d.Folder)
	if d.Original {
		s = fmt.Sprintf("%d Dateien zurückgeschrieben", d.Files)
	}
	if d.Existing > 0 {
		s += fmt.Sprintf(", %d waren schon da", d.Existing)
	}
	if d.SkippedCount > 0 {
		s += fmt.Sprintf(", %d Verknüpfungen nicht angelegt", d.SkippedCount)
	}
	if d.RenamedCount > 0 {
		s += fmt.Sprintf(", %d Namen angepasst", d.RenamedCount)
	}
	if d.AsideCount > 0 {
		s += fmt.Sprintf(", %d Dateien oder Ordner stattdessen nach %s, etwa %s", d.AsideCount, d.Folder, d.Aside[0])
	}
	if d.OmittedCount > 0 {
		s += fmt.Sprintf(", %d absichtlich ausgelassen, etwa %s", d.OmittedCount, d.Omitted[0])
	}
	return s
}
