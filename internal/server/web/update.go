package web

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Schlotti73/WinFleet/internal/release"
	"github.com/Schlotti73/WinFleet/internal/server/store"
	"github.com/Schlotti73/WinFleet/internal/server/update"
)

// Hooks für das Update des Servers (E30); main setzt sie. Ohne
// InstallUpdate zeigt die Seite nur den Stand.
type UpdateHooks struct {
	Check   func(ctx context.Context) error
	Install func(ctx context.Context, a store.Actor, out io.Writer) error
	// SelfSwap: Dieser Server tauscht sich selbst (nur Windows).
	SelfSwap bool
}

var checking sync.Mutex

// pathUpdates ist die Seite WinFleet-Updates für Server und Agents (E46).
const pathUpdates = "/update"

// updatesPage sind die Daten dieser Seite; Server fehlt ohne Datenordner.
type updatesPage struct {
	Server *updateView
	Agents *releasesData
}

// renderUpdates zeigt die Seite; output ist die Ausgabe einer Installation.
func (s *Server) renderUpdates(w http.ResponseWriter, r *http.Request, p page, output string) {
	v, err := s.loadUpdate(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if v != nil {
		v.Output = output
	}
	d, err := s.loadReleases(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	p.Title, p.Nav, p.Data = "WinFleet-Updates", "update", updatesPage{Server: v, Agents: d}
	s.render(w, r, http.StatusOK, "update.html", p)
}

// updateView ist der Stand des Servers für Übersicht und Seite.
type updateView struct {
	Status   update.Status
	Config   update.Config
	Contents string
	Running  string
	Swap     *update.Swap
	SelfSwap bool
	Busy     bool
	Output   string
	Notes    []string
}

func (s *Server) updateConfig(ctx context.Context) (update.Config, error) {
	list, err := s.Store.Settings(ctx)
	if err != nil {
		return update.Config{}, err
	}
	vals := map[string]json.RawMessage{}
	for _, st := range list {
		if st.Scope == store.ScopeGlobal {
			vals[st.Key] = st.Value
		}
	}
	return update.ParseSettings(vals, s.Version), nil
}

func (s *Server) loadUpdate(ctx context.Context) (*updateView, error) {
	if s.Data == "" {
		return nil, nil
	}
	cfg, err := s.updateConfig(ctx)
	if err != nil {
		return nil, err
	}
	st, err := update.LoadStatus(s.Data)
	if err != nil {
		return nil, err
	}
	v := &updateView{Status: st, Config: cfg, Running: s.Version, SelfSwap: s.Update.SelfSwap}
	if st.Available != nil && release.Compare(st.Available.Version, s.Version) <= 0 {
		v.Status.Available = nil
	}
	if st.Contents != nil {
		v.Contents = contentsLabel(*st.Contents)
	}
	if v.Status.Available != nil {
		for _, l := range strings.Split(v.Status.Available.Notes, "\n") {
			if l = strings.TrimSpace(l); l != "" {
				v.Notes = append(v.Notes, l)
			}
		}
	}
	v.Swap, _ = update.LoadSwap(s.Data)
	if !checking.TryLock() {
		v.Busy = true
	} else {
		checking.Unlock()
	}
	return v, nil
}

func contentsLabel(c update.Contents) string {
	var parts []string
	if c.Server {
		parts = append(parts, "Server "+c.Version)
	}
	if c.Agent != "" {
		p := "Agent " + c.Agent
		if c.Setup {
			p += " mit Setup"
		}
		parts = append(parts, p)
	}
	if c.KeyChanges > 0 {
		parts = append(parts, "Schlüsselwechsel")
	}
	return strings.Join(parts, ", ")
}

func (s *Server) getUpdate(w http.ResponseWriter, r *http.Request) {
	msg := releaseFlash(r)
	switch r.URL.Query().Get("ok") {
	case "suche":
		msg = "Suche gestartet. Ein Paket wird gleich heruntergeladen und geprüft; das Ergebnis erscheint hier von selbst."
	case "update":
		msg = "Gespeichert."
	}
	s.renderUpdates(w, r, page{Message: msg}, "")
}

// postUpdateCheck sucht sofort; Laden und Prüfen laufen im Hintergrund.
func (s *Server) postUpdateCheck(w http.ResponseWriter, r *http.Request) {
	if s.Update.Check == nil {
		s.renderError(w, r, http.StatusNotFound, "Update-Suche nicht verfügbar.")
		return
	}
	if checking.TryLock() {
		go func() {
			defer checking.Unlock()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Hour)
			defer cancel()
			if err := s.Update.Check(ctx); err != nil {
				s.Log.Warn("Update-Suche", "err", err)
			}
			if s.Live != nil {
				s.Live.PublishAll() // offene Seite WinFleet-Updates zeigt das Ergebnis
			}
		}()
	}
	http.Redirect(w, r, pathUpdates+"?ok=suche", http.StatusSeeOther)
}

// postUpdateInstall installiert das geprüfte Paket, nur per Klick (E30).
func (s *Server) postUpdateInstall(w http.ResponseWriter, r *http.Request) {
	if s.Update.Install == nil {
		s.renderError(w, r, http.StatusNotFound, "Installation nicht verfügbar.")
		return
	}
	var out bytes.Buffer
	err := s.Update.Install(r.Context(), actor(r), &out)
	p := page{Refresh: pathUpdates}
	if err != nil {
		p.Error = "Installation gescheitert: " + err.Error()
	} else {
		p.Message = "Installation gestartet. Tauscht sich der Server, ist das Webinterface etwa eine Minute nicht erreichbar; danach zeigt diese Seite das Ergebnis von selbst."
	}
	s.renderUpdates(w, r, p, out.String())
}

// postUpdateSettings speichert Suche, Kanal und Quelle.
func (s *Server) postUpdateSettings(w http.ResponseWriter, r *http.Request) {
	enabled := r.PostFormValue("enabled") == "1"
	channel := r.PostFormValue("channel")
	source := strings.TrimSpace(r.PostFormValue("source"))
	if channel != release.ChannelStable && channel != release.ChannelPreview {
		s.renderError(w, r, http.StatusBadRequest, "Diesen Kanal gibt es nicht.")
		return
	}
	if source == "" {
		source = update.DefaultSource
	}
	if err := update.ValidSource(source); err != nil {
		s.renderError(w, r, http.StatusBadRequest, "Quelle: "+err.Error())
		return
	}
	vals := map[string]json.RawMessage{}
	for k, v := range map[string]any{update.SettingEnabled: enabled, update.SettingChannel: channel, update.SettingSource: source} {
		vals[k], _ = json.Marshal(v)
	}
	if _, err := s.Store.SetSettings(r.Context(), actor(r), store.ScopeGlobal, "", vals, s.Now()); err != nil {
		s.fail(w, r, err)
		return
	}
	http.Redirect(w, r, pathUpdates+"?ok=update", http.StatusSeeOther)
}
