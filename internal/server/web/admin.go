package web

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Schlotti73/WinFleet/internal/server/store"
)

// Gruppen

func (s *Server) getGroups(w http.ResponseWriter, r *http.Request) {
	groups, err := s.Store.ListGroups(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.render(w, r, http.StatusOK, "groups.html", page{Title: "Gruppen", Nav: "groups", Message: flash(r), Data: groups})
}

func (s *Server) postGroup(w http.ResponseWriter, r *http.Request) {
	_, err := s.Store.CreateGroup(r.Context(), actor(r), r.PostFormValue("name"), s.Now())
	if err != nil && !errors.Is(err, store.ErrGroupTaken) {
		if _, cerr := store.CleanGroupName(r.PostFormValue("name")); cerr == nil {
			s.fail(w, r, err)
			return
		}
	}
	if err != nil {
		groups, lerr := s.Store.ListGroups(r.Context())
		if lerr != nil {
			s.fail(w, r, lerr)
			return
		}
		s.render(w, r, http.StatusUnprocessableEntity, "groups.html", page{Title: "Gruppen", Nav: "groups", Refresh: "/gruppen", Error: err.Error(), Data: groups})
		return
	}
	http.Redirect(w, r, "/gruppen?ok=angelegt", http.StatusSeeOther)
}

func (s *Server) findGroup(w http.ResponseWriter, r *http.Request) (store.Group, bool) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	groups, err := s.Store.ListGroups(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return store.Group{}, false
	}
	for _, g := range groups {
		if g.ID == id {
			return g, true
		}
	}
	s.renderError(w, r, http.StatusNotFound, "Diese Gruppe gibt es nicht.")
	return store.Group{}, false
}

func (s *Server) getGroupDelete(w http.ResponseWriter, r *http.Request) {
	g, ok := s.findGroup(w, r)
	if !ok {
		return
	}
	s.render(w, r, http.StatusOK, "confirm.html", page{Title: "Gruppe löschen", Nav: "groups", Data: confirmData{
		Heading: fmt.Sprintf("Gruppe „%s“ löschen?", g.Name),
		Text:    fmt.Sprintf("%s danach ohne Gruppe. Die PCs selbst bleiben unverändert.", plural(g.Members, "PC ist", "PCs sind")),
		Targets: []string{g.Name},
		Action:  fmt.Sprintf("/gruppen/%d/loeschen", g.ID), Button: "Gruppe löschen", Cancel: "/gruppen",
	}})
}

func (s *Server) postGroupDelete(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if _, err := s.Store.DeleteGroup(r.Context(), actor(r), id, s.Now()); errors.Is(err, store.ErrNotFound) {
		s.renderError(w, r, http.StatusNotFound, "Diese Gruppe gibt es nicht.")
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	http.Redirect(w, r, "/gruppen?ok=geloescht", http.StatusSeeOther)
}

// Beitritts-Tokens

type tokensData struct {
	Tokens      []tokenRow
	New         string // gerade erzeugtes Token, nur einmal sichtbar
	NewExpires  time.Time
	AgentURL    string
	Fingerprint string
	Setup       setupOffer
}

// enrollCmd füllt die Teilvorlage enrollCmds.
type enrollCmd struct {
	Token, File, AgentURL, Fingerprint string
}

// Cmd liefert die Beitrittsbefehle für token: das frische Token oder den
// Platzhalter der Vorlage.
func (d tokensData) Cmd(token string) enrollCmd {
	return enrollCmd{Token: token, File: d.Setup.File, AgentURL: d.AgentURL, Fingerprint: d.Fingerprint}
}

type tokenRow struct {
	store.EnrollmentToken
	State string
	Tone  string
	Open  bool
}

var tokenTTLs = map[string]time.Duration{"1h": time.Hour, "24h": 24 * time.Hour, "7d": 7 * 24 * time.Hour}

func (s *Server) tokensPage(w http.ResponseWriter, r *http.Request, status int, d tokensData, msg, errMsg string) {
	list, err := s.Store.ListEnrollmentTokens(r.Context(), 100)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	now := s.Now()
	for _, t := range list {
		row := tokenRow{EnrollmentToken: t}
		switch {
		case !t.UsedAt.IsZero():
			row.State, row.Tone = "benutzt", "t-ok"
		case !t.ExpiresAt.After(now):
			row.State, row.Tone = "abgelaufen", "t-off"
		default:
			row.State, row.Tone, row.Open = "offen", "t-run", true
		}
		d.Tokens = append(d.Tokens, row)
	}
	d.AgentURL, d.Fingerprint = s.AgentURL, s.CAFingerprint
	d.Setup = s.setupOffer(r.Context())
	s.render(w, r, status, "tokens.html", page{Title: "Beitritts-Tokens", Nav: "tokens", Refresh: "/tokens", Message: msg, Error: errMsg, Data: d})
}

func (s *Server) getTokens(w http.ResponseWriter, r *http.Request) {
	s.tokensPage(w, r, http.StatusOK, tokensData{}, flash(r), "")
}

func (s *Server) postToken(w http.ResponseWriter, r *http.Request) {
	ttl, ok := tokenTTLs[r.PostFormValue("laufzeit")]
	if !ok {
		s.tokensPage(w, r, http.StatusUnprocessableEntity, tokensData{}, "", "Unbekannte Laufzeit.")
		return
	}
	note := clipText(r.PostFormValue("notiz"), 200)
	tok, exp, err := s.Store.CreateEnrollmentToken(r.Context(), actor(r), note, ttl, s.Now())
	if err != nil {
		s.tokensPage(w, r, http.StatusUnprocessableEntity, tokensData{}, "", err.Error())
		return
	}
	// Kein Redirect: Das Token erscheint nur in dieser einen Antwort.
	s.tokensPage(w, r, http.StatusOK, tokensData{New: tok, NewExpires: exp}, "", "")
}

func (s *Server) postTokenWithdraw(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err := s.Store.WithdrawToken(r.Context(), actor(r), id, s.Now()); errors.Is(err, store.ErrTokenInvalid) {
		s.tokensPage(w, r, http.StatusConflict, tokensData{}, "", "Dieses Token ist schon benutzt oder abgelaufen.")
		return
	} else if err != nil {
		s.fail(w, r, err)
		return
	}
	http.Redirect(w, r, "/tokens?ok=zurueckgezogen", http.StatusSeeOther)
}

// Audit-Log

func (s *Server) getAudit(w http.ResponseWriter, r *http.Request) {
	list, err := s.Store.Audit(r.Context(), 300)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	names, _, err := s.oldPCNames(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	rows := make([]auditRow, len(list))
	for i, e := range list {
		rows[i] = auditRow{AuditEntry: e,
			ActorPC:  names[strings.TrimPrefix(e.Actor, "agent:")],
			TargetPC: names[strings.TrimPrefix(e.Target, store.ScopePC+":")]}
	}
	s.render(w, r, http.StatusOK, "audit.html", page{Title: "Audit-Log", Nav: "audit", Data: rows})
}

// auditRow ergänzt einen Eintrag um die Namen der PCs, auch gelöschter. Den
// Namen meldet der PC selbst; die Seite zeigt deshalb immer auch den Eintrag,
// wie er im Log steht, sonst könnte ein PC wie ein Konto aussehen.
type auditRow struct {
	store.AuditEntry
	ActorPC, TargetPC string
}
