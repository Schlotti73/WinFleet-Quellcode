package web

import (
	"net/http"
	"slices"

	"github.com/Schlotti73/WinFleet/internal/backup/hyperv"
	"github.com/Schlotti73/WinFleet/internal/backup/repo"
	"github.com/Schlotti73/WinFleet/internal/server/backuprepo"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

// VMs eines Stands mit Namen (B6, S6, E47); Einzelheiten und Dateien zeigt
// die Seite je VM. Die Guardian-Zertifikate nennt die Seite nur; öffnen kann
// sie der Server nicht (I24).

type snapshotVMsPage struct {
	PC      store.Agent
	Foreign string
	backuprepo.VMs
	Base string // /pcs/<id>/stand/<stand>
	Rows []snapshotVM
}

type snapshotVM struct {
	*hyperv.Description
	Report *vmPoint // aus dem Bericht des Laufs, nil ohne Bericht
}

func (s *Server) getSnapshotVMs(w http.ResponseWriter, r *http.Request) {
	t, ok := s.snapshotTarget(w, r)
	if !ok {
		return
	}
	p := snapshotVMsPage{PC: t.Agent, Foreign: t.Foreign, Base: "/pcs/" + t.ID + "/stand/" + t.Snap.String()}
	err := s.readRepo(r.Context(), func(rs *repo.Store) error {
		var err error
		p.VMs, err = backuprepo.ReadVMs(r.Context(), rs, t.Owner, t.Snap)
		return err
	})
	if s.repoError(w, r, err) {
		return
	}
	points, err := s.vmsOf(r.Context(), t)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	for _, d := range p.List {
		row := snapshotVM{Description: d}
		if i := slices.IndexFunc(points, func(v vmPoint) bool { return v.ID == d.VM.ID }); i >= 0 {
			row.Report = &points[i]
		}
		p.Rows = append(p.Rows, row)
	}
	s.render(w, r, http.StatusOK, "pc_snapshot_vms.html", page{Title: "VMs von " + t.Hostname, Nav: "pcs", Data: p})
}
