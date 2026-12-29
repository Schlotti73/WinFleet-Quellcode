package tasks

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/Schlotti73/WinFleet/internal/agent/defender"
	"github.com/Schlotti73/WinFleet/internal/agent/runner"
	"github.com/Schlotti73/WinFleet/internal/protocol"
)

// defenderScripts antwortet wie defender.ps1 mit festen Werten.
type defenderScripts struct {
	present bool
	hresult int64
	silent  bool
}

func (s defenderScripts) Run(_ context.Context, _ string, params any, _ time.Duration) (runner.Result, error) {
	action := params.(map[string]string)["action"]
	version := "1.467.1.0"
	out := map[string]any{}
	if action == "update" {
		out["update"] = map[string]any{"hresult": s.hresult, "message": "Fehler"}
		if s.hresult == 0 {
			version = "1.467.9.0"
		}
	}
	st := map[string]any{"present": s.present}
	if s.present {
		st = map[string]any{"present": true, "mode": "Normal", "antivirus_enabled": true, "realtime": true,
			"signature_version": version, "signature_updated": "2026-12-15T05:00:00+01:00"}
	}
	if s.silent {
		st = map[string]any{"present": false, "unreadable": true}
	}
	out["status"] = st
	b, _ := json.Marshal(out)
	return runner.Result{Data: b}, nil
}

func TestDefenderUpdateCommand(t *testing.T) {
	for _, tc := range []struct {
		name    string
		sc      defenderScripts
		status  protocol.AckStatus
		code    string
		version string
	}{
		{"erfolgreich", defenderScripts{present: true}, protocol.AckDone, "", "1.467.9.0"},
		{"Update gescheitert", defenderScripts{present: true, hresult: -2145124296}, protocol.AckFailed, protocol.ErrCodeDefenderUpdateFailed, "1.467.1.0"},
		{"antwortet nicht", defenderScripts{silent: true}, protocol.AckFailed, protocol.ErrCodeDefenderMissing, ""},
		{"kein Defender", defenderScripts{}, protocol.AckFailed, protocol.ErrCodeDefenderMissing, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := New()
			RegisterDefender(d, defender.New(tc.sc, filepath.Join(t.TempDir(), "defender.json"), quiet))
			c, err := protocol.NewCommand(protocol.NewID(), protocol.CmdDefenderUpdate, nil, time.Now(), time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			out := d.Execute(context.Background(), c, &protocol.NoParams{})
			var data protocol.DefenderUpdateData
			json.Unmarshal(out.Data, &data)
			if out.Status != tc.status || out.Error != tc.code || data.After.SignatureVersion != tc.version {
				t.Fatalf("%+v, Daten %+v", out, data)
			}
		})
	}
}
