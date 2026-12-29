package tasks

import (
	"context"
	"errors"
	"testing"

	"github.com/Schlotti73/WinFleet/internal/protocol"
)

type fakeBackup struct {
	on      bool
	ids     []string
	cancels []string
}

func (b *fakeBackup) Request(id string) (string, error) {
	if !b.on {
		return "", errors.New("Sicherung für diesen PC nicht eingeschaltet")
	}
	b.ids = append(b.ids, id)
	return "Sicherung angefordert", nil
}

func (b *fakeBackup) Cancel(run string) string {
	b.cancels = append(b.cancels, run)
	return "Sicherung wird angehalten"
}

func TestBackupCancel(t *testing.T) {
	b := &fakeBackup{}
	f := BackupCancel(b)
	run := "0123456789abcdef0123456789abcdef"
	if _, ok := f(protocol.Command{Name: protocol.CmdBackupRun}, &protocol.NoParams{}); ok || len(b.cancels) != 0 {
		t.Fatal("fremder Befehl an der Warteschlange vorbei")
	}
	out, ok := f(protocol.Command{Name: protocol.CmdBackupCancel}, &protocol.BackupCancelParams{Run: run})
	if !ok || out.Status != protocol.AckDone || len(b.cancels) != 1 || b.cancels[0] != run {
		t.Fatalf("%+v %v %v", out, ok, b.cancels)
	}
}

func TestBackupRun(t *testing.T) {
	b := &fakeBackup{}
	d := New()
	RegisterBackup(d, b)
	c := protocol.Command{ID: protocol.NewID(), Name: protocol.CmdBackupRun}
	if out := d.Execute(context.Background(), c, &protocol.NoParams{}); out.Status != protocol.AckFailed || out.Error != protocol.ErrCodeBackupOff {
		t.Fatalf("ohne Policy: %+v", out)
	}
	b.on = true
	if out := d.Execute(context.Background(), c, &protocol.NoParams{}); out.Status != protocol.AckDone || len(b.ids) != 1 || b.ids[0] != c.ID {
		t.Fatalf("mit Policy: %+v %v", out, b.ids)
	}
}
