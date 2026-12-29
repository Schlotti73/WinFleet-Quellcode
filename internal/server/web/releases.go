package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/release"
	"github.com/Schlotti73/WinFleet/internal/server/releases"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

// defaultReleaseLifetime gilt, wenn der Server nichts anderes setzt.
const defaultReleaseLifetime = 24 * time.Hour

type releaseRow struct {
	store.AgentRelease
	OnVersion int // PCs auf genau dieser Version
	Approved  bool
	// ServerSigned: am Server signiert (E28), dauerhaft markiert.
	ServerSigned bool
	// Reason sagt bei den älteren Versionen, warum sie noch da ist.
	Reason string
}

type updatePC struct {
	ID, Hostname, Group string
	Version, Runtime    string
	Offline             bool
	Outdated            bool // älter als die freigegebene oder neueste Version
	Older               bool // älter als die vorgewählte Version, vormarkiert
}

type updateJobRow struct {
	store.Job
	Hostname string
	Version  string
	Data     protocol.AgentUpdateData
}

type releasesData struct {
	Releases []releaseRow // neueste und freigegebene
	Older    []releaseRow // was sonst noch bleibt, zum Aufklappen
	Choices  []releaseRow // zum Verteilen, neueste zuerst
	Runtimes []store.RuntimeRelease
	PCs      []updatePC
	Jobs     []updateJobRow
	Batches  []batch // Verteilungen der letzten 7 Tage
	Approved string
	Lifetime string

	// Hinweis auf den nächsten Schritt
	ToApprove    string // neueste Version, noch nicht freigegeben
	Behind       int    // PCs mit einem älteren Agent als dem freigegebenen
	Distributing bool   // eine Verteilung läuft
}

func (s *Server) releaseLifetime() time.Duration {
	if s.ReleaseLifetime > 0 {
		return s.ReleaseLifetime
	}
	return defaultReleaseLifetime
}

// getReleases leitet die frühere Seite Agent-Versionen weiter (E46).
// Vorübergehend (302), damit nach einem Rücksprung des Servers kein Browser
// die Weiterleitung behält.
func (s *Server) getReleases(w http.ResponseWriter, r *http.Request) {
	u := pathUpdates
	if r.URL.RawQuery != "" {
		u += "?" + r.URL.RawQuery
	}
	http.Redirect(w, r, u+"#releases", http.StatusFound)
}

// loadReleases sammelt den Teil der Seite WinFleet-Updates für die Agents.
func (s *Server) loadReleases(ctx context.Context) (*releasesData, error) {
	list, err := s.Store.AgentReleases(ctx)
	if err != nil {
		return nil, err
	}
	rts, err := s.Store.RuntimeReleases(ctx)
	if err != nil {
		return nil, err
	}
	f, err := s.loadFleet(ctx)
	if err != nil {
		return nil, err
	}
	d := &releasesData{Runtimes: rts, Approved: f.Approved, Lifetime: hoursText(s.releaseLifetime())}
	names := map[string]string{}
	count := map[string]int{}
	var versions []string // der aktiven PCs
	newest := ""          // im Formular vorgewählt
	for _, rel := range list {
		if rel.Verified {
			newest = rel.Version
			break
		}
	}
	for _, p := range f.PCs {
		names[p.ID] = p.Hostname
		if p.Status != store.StatusActive {
			continue
		}
		count[p.AgentVersion]++
		versions = append(versions, p.AgentVersion)
		d.PCs = append(d.PCs, updatePC{ID: p.ID, Hostname: p.Hostname, Group: p.Group, Version: p.AgentVersion, Runtime: p.RuntimeVersion,
			Offline: p.LastSeen.IsZero() || s.Now().Sub(p.LastSeen) > offlineAfter, Outdated: p.Outdated,
			Older: release.Compare(p.AgentVersion, newest) < 0})
	}
	signed := map[string]bool{}
	if s.Releases != nil {
		ss, err := s.Releases.ServerSignedList()
		if err != nil {
			s.Log.Warn("Markierung am Server signiert", "err", err)
		}
		for _, x := range ss {
			signed[x.Version] = true
		}
	}
	open, err := s.Store.OpenUpdateVersions(ctx, s.Now())
	if err != nil {
		return nil, err
	}
	keep := releases.Keep(list, versions, open, s.Now())
	for _, rel := range list {
		row := releaseRow{AgentRelease: rel, OnVersion: count[rel.Version], Approved: !rel.ApprovedAt.IsZero(), ServerSigned: signed[rel.Version], Reason: keep[rel.Version]}
		if row.Reason == "" {
			row.Reason = "wird beim nächsten Aufräumen gelöscht"
		}
		if rel.Verified {
			d.Choices = append(d.Choices, row)
		}
		// Offen stehen die neuesten, die freigegebene und, was ohne Prüfung
		// kam: Das soll niemand übersehen.
		if !rel.Verified || len(d.Choices) <= releases.KeepNewest || rel.Version == f.Approved {
			d.Releases = append(d.Releases, row)
		} else {
			d.Older = append(d.Older, row)
		}
	}
	if d.Batches, err = s.loadBatches(ctx, f, []protocol.Name{protocol.CmdAgentUpdate}); err != nil {
		return nil, err
	}
	jobs, err := s.Store.JobsByName(ctx, protocol.CmdAgentUpdate, 30)
	if err != nil {
		return nil, err
	}
	for _, j := range jobs {
		row := updateJobRow{Job: j, Hostname: names[j.AgentID]}
		var p protocol.AgentUpdateParams
		if json.Unmarshal(j.Command.Params, &p) == nil {
			row.Version = p.Version
		}
		if j.Result != "" {
			var res protocol.Result
			if json.Unmarshal([]byte(j.Result), &res) == nil {
				json.Unmarshal(res.Data, &row.Data)
			}
		}
		d.Jobs = append(d.Jobs, row)
	}
	d.next(newest)
	return d, nil
}

// next stellt fest, was für die Agents als Nächstes zu tun ist: die neueste
// Version freigeben oder die freigegebene verteilen.
func (d *releasesData) next(newest string) {
	if newest != "" && (d.Approved == "" || release.Compare(newest, d.Approved) > 0) {
		d.ToApprove = newest
	}
	if d.Approved == "" {
		return
	}
	for _, p := range d.PCs {
		if release.Compare(p.Version, d.Approved) < 0 {
			d.Behind++
		}
	}
	for _, b := range d.Batches {
		d.Distributing = d.Distributing || b.Active
	}
}

func releaseFlash(r *http.Request) string {
	code := r.URL.Query().Get("ok")
	switch code {
	case "freigegeben":
		return "Version freigegeben. Ältere Agents gelten jetzt als veraltet; verteilt wird nur, was Sie unten auswählen."
	case "freigabe-zurueck":
		return "Freigabe zurückgezogen."
	}
	var n, skipped int
	if _, err := fmt.Sscanf(strings.TrimPrefix(code, "verteilt-"), "%d-%d", &n, &skipped); err == nil && strings.HasPrefix(code, "verteilt-") {
		msg := fmt.Sprintf("Update an %s geschickt.", plural(n, "PC", "PCs"))
		if skipped > 0 {
			msg += fmt.Sprintf(" %s übersprungen.", plural(skipped, "PC", "PCs"))
		}
		return msg + " Jeder PC prüft die Signatur selbst und meldet das Ergebnis nach dem Wechsel."
	}
	return ""
}

func (s *Server) postReleaseApproval(w http.ResponseWriter, r *http.Request) {
	version := r.PathValue("version")
	on := r.PostFormValue("an") == "1"
	if on {
		rel, err := s.Store.GetAgentRelease(r.Context(), version)
		if errors.Is(err, store.ErrNotFound) {
			s.renderError(w, r, http.StatusNotFound, "Diese Version ist nicht importiert.")
			return
		} else if err != nil {
			s.fail(w, r, err)
			return
		}
		if !rel.Verified {
			s.renderError(w, r, http.StatusBadRequest, "Diese Version wurde ohne Signaturprüfung importiert (nur für VM-Proben) und lässt sich nicht freigeben.")
			return
		}
	}
	err := s.Store.SetReleaseApproval(r.Context(), actor(r), version, on, s.Now())
	if errors.Is(err, store.ErrNotFound) {
		s.renderError(w, r, http.StatusNotFound, "Diese Version ist nicht importiert.")
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	ok := "freigegeben"
	if !on {
		ok = "freigabe-zurueck"
	}
	http.Redirect(w, r, pathUpdates+"?ok="+ok, http.StatusSeeOther)
}

type updateTarget struct {
	ID, Hostname, Version string
	Offline               bool
}

type updateConfirm struct {
	Release  store.AgentRelease
	Targets  []updateTarget
	Skipped  []string
	Offline  int
	Lifetime string
}

// collectUpdate prüft die gewählten PCs gegen das Release: nur aktive PCs
// mit älterer Version, die die Mindestversion erfüllen und kein offenes
// Update haben.
func (s *Server) collectUpdate(r *http.Request) (updateConfirm, error) {
	d := updateConfirm{Lifetime: hoursText(s.releaseLifetime())}
	rel, err := s.Store.GetAgentRelease(r.Context(), r.PostFormValue("version"))
	if err != nil {
		return d, err
	}
	d.Release = rel
	ids := r.PostForm["id"]
	if len(ids) > 5000 {
		return d, errors.New("zu viele PCs")
	}
	now := s.Now()
	seen := map[string]bool{}
	for _, id := range ids {
		if seen[id] {
			continue
		}
		seen[id] = true
		a, err := s.Store.GetAgent(r.Context(), id)
		if errors.Is(err, store.ErrNotFound) {
			d.Skipped = append(d.Skipped, id+" (unbekannt)")
			continue
		} else if err != nil {
			return d, err
		}
		switch {
		case a.Status != store.StatusActive:
			d.Skipped = append(d.Skipped, a.Hostname+" (gesperrt)")
			continue
		case release.Compare(a.AgentVersion, rel.Version) >= 0:
			d.Skipped = append(d.Skipped, fmt.Sprintf("%s (hat schon %s)", a.Hostname, a.AgentVersion))
			continue
		case release.Compare(a.AgentVersion, rel.MinVersion) < 0:
			d.Skipped = append(d.Skipped, fmt.Sprintf("%s (Agent %s unter der Mindestversion %s)", a.Hostname, a.AgentVersion, rel.MinVersion))
			continue
		}
		open, err := s.Store.ActiveJob(r.Context(), id, protocol.CmdAgentUpdate, now)
		if err != nil {
			return d, err
		}
		if open {
			d.Skipped = append(d.Skipped, a.Hostname+" (Update schon offen)")
			continue
		}
		t := updateTarget{ID: id, Hostname: a.Hostname, Version: a.AgentVersion, Offline: a.LastSeen.IsZero() || now.Sub(a.LastSeen) > offlineAfter}
		if t.Offline {
			d.Offline++
		}
		d.Targets = append(d.Targets, t)
	}
	return d, nil
}

func (s *Server) postUpdateConfirm(w http.ResponseWriter, r *http.Request) {
	d, err := s.collectUpdate(r)
	if errors.Is(err, store.ErrNotFound) {
		s.renderError(w, r, http.StatusBadRequest, "Keine importierte Version gewählt.")
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	if !d.Release.Verified {
		s.renderError(w, r, http.StatusBadRequest, "Diese Version wurde ohne Signaturprüfung importiert und lässt sich hier nicht verteilen.")
		return
	}
	if len(d.Targets) == 0 && len(d.Skipped) == 0 {
		s.renderError(w, r, http.StatusBadRequest, "Kein PC markiert.")
		return
	}
	s.render(w, r, http.StatusOK, "releases_confirm.html", page{Title: "Update verteilen", Nav: "update", Data: d})
}

func (s *Server) postUpdateStart(w http.ResponseWriter, r *http.Request) {
	if s.Agents == nil {
		s.fail(w, r, errors.New("Agent-Port nicht verbunden"))
		return
	}
	d, err := s.collectUpdate(r)
	if errors.Is(err, store.ErrNotFound) {
		s.renderError(w, r, http.StatusBadRequest, "Keine importierte Version gewählt.")
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	if !d.Release.Verified {
		s.renderError(w, r, http.StatusBadRequest, "Diese Version wurde ohne Signaturprüfung importiert und lässt sich hier nicht verteilen.")
		return
	}
	started := 0
	for _, t := range d.Targets {
		if _, err := s.Agents.Enqueue(r.Context(), actor(r), t.ID, protocol.CmdAgentUpdate, protocol.AgentUpdateParams{Version: d.Release.Version}, s.releaseLifetime()); err != nil {
			s.fail(w, r, err)
			return
		}
		started++
	}
	s.Log.Info("Agent-Update verteilt", "von", actor(r).User, "version", d.Release.Version, "pcs", started, "übersprungen", len(d.Skipped))
	http.Redirect(w, r, fmt.Sprintf(pathUpdates+"?ok=verteilt-%d-%d", started, len(d.Skipped)), http.StatusSeeOther)
}

func hoursText(d time.Duration) string {
	h := int(d.Hours())
	if h == 1 {
		return "1 Stunde"
	}
	return fmt.Sprintf("%d Stunden", h)
}

// updateErrorText erklärt die Fehlercodes von agent.update; der Code bleibt
// daneben im Original lesbar.
func updateErrorText(code string) string {
	switch code {
	case protocol.ErrCodeSignature:
		return "Signatur ungültig"
	case protocol.ErrCodeManifest:
		return "Manifest unzulässig"
	case protocol.ErrCodeNotNewer:
		return "nicht neuer als die laufende Version"
	case protocol.ErrCodeBelowMinVersion:
		return "laufende Version unter der Mindestversion"
	case protocol.ErrCodePreviouslyFailed:
		return "auf diesem PC schon gescheitert"
	case protocol.ErrCodeUpdateInProgress:
		return "anderes Update offen"
	case protocol.ErrCodeRuntimeMismatch:
		return "Laufzeitpaket passt nicht"
	case protocol.ErrCodeIntegrity:
		return "Datei weicht vom Manifest ab"
	case protocol.ErrCodeDownload:
		return "Laden gescheitert"
	case protocol.ErrCodeSelfCheck:
		return "Selbsttest der neuen Datei gescheitert"
	case protocol.ErrCodeGuardFailed:
		return "Tausch nicht durchgeführt"
	case protocol.ErrCodeRolledBack:
		return "zurückgesetzt"
	case protocol.ErrCodeReleaseNotFound:
		return "Release fehlt auf dem Server"
	case protocol.ErrCodeNoReleaseKey:
		return "Agent ohne Release-Schlüssel"
	}
	return ""
}
