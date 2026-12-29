package web

import (
	"net/http"

	"github.com/Schlotti73/WinFleet/internal/about"
)

type aboutData struct {
	Version  string
	Channel  string
	Tagline  string
	License  string
	Notices  string
	Hints    string
	Full     string
	Source   string
	Releases string
}

// getAbout zeigt Version, Kanal, Lizenz mit Hinweisen, Quellcode und
// Drittanbieter (E32).
func (s *Server) getAbout(w http.ResponseWriter, r *http.Request) {
	d := aboutData{Version: s.Version, Tagline: about.Tagline, License: about.License, Notices: about.Notices,
		Hints: about.Hints(), Full: about.EUPL(), Source: about.Source, Releases: about.Releases}
	if cfg, err := s.updateConfig(r.Context()); err == nil {
		d.Channel = cfg.Channel
	}
	s.render(w, r, http.StatusOK, "about.html", page{Title: "Über WinFleet", Nav: "about", Data: d})
}
