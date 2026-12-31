// Package web ist das Webinterface des Servers (E9, E10): serverseitig
// gerendertes HTML mit html/template, alles per go:embed, ohne CDN.
//
// Sicherheit:
//   - Anmeldung nur mit Passwort und TOTP (oder Wiederherstellungscode).
//   - Sitzungs-Cookie __Host-winfleet mit Secure, HttpOnly, SameSite=Strict.
//   - Jede ändernde Anfrage braucht dieselbe Herkunft und, sobald
//     angemeldet, das CSRF-Token der Sitzung.
//   - Strenge Content-Security-Policy, kein Caching, kein Referrer.
package web

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"embed"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/Schlotti73/WinFleet/internal/backup/hyperv"
	"github.com/Schlotti73/WinFleet/internal/backup/repo"
	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/server/auth"
	"github.com/Schlotti73/WinFleet/internal/server/backuprepo"
	"github.com/Schlotti73/WinFleet/internal/server/backuprun"
	"github.com/Schlotti73/WinFleet/internal/server/fileindex"
	"github.com/Schlotti73/WinFleet/internal/server/live"
	"github.com/Schlotti73/WinFleet/internal/server/releases"
	"github.com/Schlotti73/WinFleet/internal/server/store"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:embed static
var staticFS embed.FS

// CookieName: Das Präfix __Host- zwingt den Browser zu Secure, Path=/ und
// keiner Domain.
const CookieName = "__Host-winfleet"

const maxForm = 16 << 10

// maxSessionForm gilt nach der Anmeldung: Listen über alle PCs nennen je PC
// und Update eine Kennung.
const maxSessionForm = 1 << 20

// Server ist das Webinterface.
type Server struct {
	mux *http.ServeMux // für backTo

	Store  *store.Store
	Box    *auth.Box
	Log    *slog.Logger
	Now    func() time.Time
	Issuer string // Name in der Authenticator-App

	// Agents führt Sperren über den Agent-Port aus.
	Agents AgentControl
	// AgentURL und CAFingerprint stehen im Beitrittsbefehl auf der
	// Token-Seite.
	AgentURL      string
	CAFingerprint string
	// Live liefert Fortschritt und Benachrichtigungen für die Live-Ansicht.
	Live *live.Broker
	// ReleaseLifetime ist die Laufzeit von agent.update (Standard 24 h).
	ReleaseLifetime time.Duration
	// Releases liefert Setups zum Download (Token-Seite); nil heißt: keine.
	Releases *releases.Repo
	// Version des Servers; steht nach der Anmeldung unten im Menü.
	Version string
	// Data ist der Datenordner; die Seite Speicher liest daraus den Stand
	// der Datensicherung. Leer heißt: keine Datensicherung.
	Data string
	// Update sind die Hooks für das Update des Servers (E30).
	Update  UpdateHooks
	install installRun
	// Maintenance ist die laufende Wartung des Repositorys für die
	// Übersicht und die Seite Speicher; nil: keine Anzeige.
	Maintenance *backuprepo.Tracker
	// MaintenanceWake weckt die Wartung des Dienstes nach einer
	// Anforderung per Knopf auf der Seite Speicher; nil: Sie kommt beim
	// nächsten Blick (höchstens 5 Minuten).
	MaintenanceWake func()
	// Background endet mit dem Dienst; Arbeiten ohne Anfrage, etwa eine
	// Auswertung (E45), laufen darunter. nil: ohne Ende.
	Background context.Context
	analysis   analysisRun
	// BackupRead gibt das Repository zum Lesen, geteilt mit den laufenden
	// Sicherungen (backuprun.Service.Read); nil: unter der Sperre der
	// Wartung öffnen.
	BackupRead func(ctx context.Context, fn func(*repo.Store) error) error
	// BackupWrite gibt es für Änderungen an Ständen (backuprun.Service.Write).
	BackupWrite func(ctx context.Context, fn func(*repo.Store) error) error

	// Files öffnet den Index der Dateinamen (I25), FilesMissing weckt sein
	// Einlesen. Ohne ihn liest das Durchsuchen die Manifeste.
	Files        func(ctx context.Context) (*fileindex.Index, error)
	FilesMissing func()
	// BackupActive liefert die laufenden Sicherungen mit Fortschritt (E35,
	// backuprun.Service.Active); nil: keine Anzeige.
	BackupActive func() []backuprun.ActiveRun

	problems problemCache // Befunde der Datensicherung für die Übersicht
	space    spaceCache   // Platz im Repository für die Seite Speicher
	vmRuns   vmReports    // VMs je Lauf (E47)
	reauth   reauthMap    // Bestätigung mit dem Passwort (I16)

	pages      map[string]*template.Template
	reportFile *template.Template // Bericht als eigenständige Datei
	reportCSS  template.CSS
}

// New lädt die Vorlagen. Dateien mit _ am Anfang sind Teilvorlagen und
// stehen jeder Seite zur Verfügung; report_file.html ist der Bericht als
// Datei, ohne Layout.
func New(st *store.Store, box *auth.Box, log *slog.Logger) (*Server, error) {
	if log == nil {
		log = slog.Default()
	}
	s := &Server{Store: st, Box: box, Log: log, Now: time.Now, Issuer: "WinFleet", pages: map[string]*template.Template{}}
	fm := template.FuncMap{"ago": func(t time.Time) string { return ago(s.Now(), t) }}
	maps.Copy(fm, funcs)
	names, err := fs.Glob(templateFS, "templates/*.html")
	if err != nil {
		return nil, err
	}
	partials, err := fs.Glob(templateFS, "templates/_*.html")
	if err != nil {
		return nil, err
	}
	for _, n := range names {
		base := n[len("templates/"):]
		if base == "layout.html" || base == "report_file.html" || strings.HasPrefix(base, "_") {
			continue
		}
		files := append([]string{"templates/layout.html", n}, partials...)
		t, err := template.New("layout.html").Funcs(fm).ParseFS(templateFS, files...)
		if err != nil {
			return nil, err
		}
		s.pages[base] = t
	}
	s.reportFile, err = template.New("report_file.html").Funcs(fm).ParseFS(templateFS, append([]string{"templates/report_file.html"}, partials...)...)
	if err != nil {
		return nil, err
	}
	css, err := staticFS.ReadFile("static/report.css")
	if err != nil {
		return nil, err
	}
	s.reportCSS = template.CSS(css)
	return s, nil
}

// HTTPServer liefert einen http.Server mit passenden Zeitlimits.
func (s *Server) HTTPServer(addr string, tlsConf *tls.Config) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           s.Handler(),
		TLSConfig:         tlsConf,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          slog.NewLogLogger(s.Log.Handler(), slog.LevelWarn),
	}
}

// TLSConfig für den Web-Port: ohne Client-Zertifikate.
func TLSConfig(chain [][]byte, key any) *tls.Config {
	return &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{{Certificate: chain, PrivateKey: key}},
	}
}

// Handler liefert die Routen.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	static, _ := fs.Sub(staticFS, "static")
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServerFS(static)))
	mux.HandleFunc("GET /login", s.getLogin)
	mux.HandleFunc("POST /login", s.postLogin)
	mux.HandleFunc("GET /setup", s.getSetup)
	mux.HandleFunc("POST /setup", s.postSetup)
	mux.HandleFunc("POST /setup/confirm", s.postSetupConfirm)
	mux.Handle("POST /logout", s.requireSession(s.postLogout))
	mux.Handle("GET /sitzung", s.requireSession(s.getSessionLeft))
	mux.Handle("POST /aktionen/{id}/schliessen", s.requireSession(s.postDismissAction))
	mux.Handle("POST /einstellungen/webinterface", s.requireSession(s.postWebSettings))
	mux.Handle("GET /{$}", s.requireSession(s.getOverview))
	mux.Handle("GET /pcs", s.requireSession(s.getPCs))
	mux.Handle("GET /offene-updates", s.requireSession(s.getOpenUpdates))
	mux.Handle("POST /pcs/gruppe", s.requireSession(s.postGroupAssign))
	mux.Handle("GET /pcs/{id}", s.requireSession(s.getPC))
	mux.Handle("POST /pcs/{id}/gruppe", s.requireSession(s.postGroupAssign))
	mux.Handle("POST /pcs/ausfuehren", s.requireSession(s.postRunConfirm))
	mux.Handle("POST /pcs/ausfuehren/start", s.requireSession(s.postRunStart))
	mux.Handle("POST /pcs/updates", s.requireSession(s.postUpdateChoice))
	mux.Handle("POST /pcs/updates/start", s.requireSession(s.postChoiceStart))
	mux.Handle("GET /pcs/{id}/ausfuehren", s.requireSession(s.getRunConfirm))
	mux.Handle("GET /pcs/alle/windows-update", s.requireSession(s.getWUAll))
	mux.Handle("GET /pcs/alle/defender", s.requireSession(s.getDefenderAll))
	mux.Handle("POST /pcs/alle/defender", s.requireSession(s.postDefenderStart))
	mux.Handle("POST /pcs/{id}/inventar", s.requireSession(s.postInventory))
	mux.Handle("POST /pcs/{id}/messen", s.requireSession(s.postMeasure))
	mux.Handle("GET /pcs/{id}/entfernen", s.requireSession(s.getSoftwareRemove))
	mux.Handle("POST /pcs/{id}/entfernen", s.requireSession(s.postSoftwareRemove))
	mux.Handle("POST /pcs/{id}/windows-suche", s.requireSession(s.postWindowsSearch))
	mux.Handle("POST /pcs/{id}/defender", s.requireSession(s.postDefender))
	mux.Handle("POST /pcs/{id}/sichern", s.requireSession(s.postBackupNow))
	mux.Handle("GET /pcs/{id}/sicherung/lauf/{run}", s.requireSession(s.getBackupRunPage))
	mux.Handle("GET /pcs/{id}/sicherung/lauf/{run}/abbrechen", s.requireSession(s.getBackupCancel))
	mux.Handle("POST /pcs/{id}/sicherung/lauf/{run}/abbrechen", s.requireSession(s.postBackupCancel))
	mux.Handle("POST /pcs/{id}/sicherung/freigeben", s.requireSession(s.postBackupRelease))
	mux.Handle("POST /pcs/{id}/sicherung/behalten", s.requireSession(s.postBackupKeep))
	mux.Handle("POST /pcs/{id}/sicherung/markierung", s.requireSession(s.postBackupMarker))
	mux.Handle("GET /pcs/{id}/sicherung/pfad-entfernen", s.requireSession(s.getRemovePath))
	mux.Handle("GET /pcs/{id}/alter-pc", s.requireSession(s.getOldPC))
	mux.Handle("POST /pcs/{id}/alter-pc", s.requireSession(s.postOldPC))
	mux.Handle("POST /pcs/{id}/alter-pc/aufheben", s.requireSession(s.postOldPCClear))
	mux.Handle("GET /pcs/{id}/staende", s.requireSession(s.getSnapshots))
	mux.Handle("GET /pcs/{id}/stand", s.requireSession(s.getSnapshotByDate))
	mux.Handle("GET /pcs/{id}/stand/{snap}", s.requireSession(s.getSnapshot))
	mux.Handle("GET /pcs/{id}/stand/{snap}/baum", s.requireSession(s.getSnapshotTree))
	mux.Handle("GET /pcs/{id}/stand/{snap}/suche", s.requireSession(s.getFileSearch))
	mux.Handle("GET /pcs/{id}/stand/{snap}/fassungen", s.requireSession(s.getVersions))
	mux.Handle("GET /pcs/{id}/stand/{snap}/vms", s.requireSession(s.getSnapshotVMs))
	mux.Handle("GET /pcs/{id}/stand/{snap}/vms/{vm}", s.requireSession(s.getVM))
	mux.Handle("POST /pcs/{id}/stand/{snap}/vms/{vm}/herunterladen", s.requireSession(s.postVMDownload))
	mux.Handle("POST /pcs/{id}/stand/{snap}/vms/{vm}/zurueckschreiben", s.requireSession(s.postVMRestore))
	mux.Handle("POST /pcs/{id}/stand/{snap}/herunterladen", s.requireSession(s.postSnapshotDownload))
	mux.Handle("POST /pcs/{id}/stand/{snap}/zurueckschreiben", s.requireSession(s.postSnapshotRestore))
	mux.Handle("POST /pcs/{id}/sicherung/pfad-entfernen", s.requireSession(s.postRemovePath))
	mux.Handle("POST /pcs/{id}/sicherung/nicht-behalten", s.requireSession(s.postBackupUnkeep))
	mux.Handle("GET /pcs/{id}/live", s.requireSession(s.getLive))
	mux.Handle("GET /live", s.requireSession(s.getLiveAll))
	mux.Handle("GET /pcs/{id}/sperren", s.requireSession(s.getRevoke))
	mux.Handle("POST /pcs/{id}/sperren", s.requireSession(s.postRevoke))
	mux.Handle("GET /pcs/{id}/loeschen", s.requireSession(s.getDelete))
	mux.Handle("POST /pcs/{id}/loeschen", s.requireSession(s.postDelete))
	mux.Handle("GET /gruppen", s.requireSession(s.getGroups))
	mux.Handle("POST /gruppen", s.requireSession(s.postGroup))
	mux.Handle("GET /gruppen/{id}/loeschen", s.requireSession(s.getGroupDelete))
	mux.Handle("POST /gruppen/{id}/loeschen", s.requireSession(s.postGroupDelete))
	mux.Handle("GET /tokens", s.requireSession(s.getTokens))
	mux.Handle("POST /tokens", s.requireSession(s.postToken))
	mux.Handle("POST /tokens/{id}/zurueckziehen", s.requireSession(s.postTokenWithdraw))
	mux.Handle("GET /tokens/setup/{version}", s.requireSession(s.getSetupDownload))
	mux.Handle("GET /audit", s.requireSession(s.getAudit))
	mux.Handle("GET /sicherung", s.requireSession(s.getBackupPage))
	mux.Handle("GET /speicher", s.requireSession(s.getStorage))
	mux.Handle("POST /speicher/zurueckholen", s.requireSession(s.postUndelete))
	mux.Handle("POST /speicher/aufgabe", s.requireSession(s.postStorageTask))
	mux.Handle("GET /speicher/pc/{pc}/loeschen", s.requireSession(s.getStorageDelete))
	mux.Handle("POST /speicher/pc/{pc}/loeschen", s.requireSession(s.postStorageDelete))
	mux.Handle("GET /speicher/analyse", s.requireSession(s.getAnalysis))
	mux.Handle("POST /speicher/analyse", s.requireSession(s.postAnalysis))
	mux.Handle("GET /speicher/analyse.csv", s.requireSession(s.getAnalysisCSV))
	mux.Handle("GET /speicher/verlauf.csv", s.requireSession(s.getHistoryCSV))
	mux.Handle("GET /einstellungen", s.requireSession(s.getSettings))
	mux.Handle("GET /einstellungen/sicherung", s.requireSession(s.getBackupDefaults))
	mux.Handle("GET /einstellungen/webinterface", s.requireSession(s.getWebSettings))
	mux.Handle("GET /einstellungen/{scope}", s.requireSession(s.getSettingsEdit))
	mux.Handle("POST /einstellungen/{scope}", s.requireSession(s.postSettingsEdit))
	mux.Handle("GET /einstellungen/{scope}/sicherung", s.requireSession(s.getBackupSettings))
	mux.Handle("POST /einstellungen/{scope}/sicherung", s.requireSession(s.postBackupSettings))
	mux.Handle("GET /einstellungen/{scope}/{id}/sicherung", s.requireSession(s.getBackupSettings))
	mux.Handle("POST /einstellungen/{scope}/sicherung/vorschau", s.requireSession(s.postBackupPreview))
	mux.Handle("POST /einstellungen/{scope}/{id}/sicherung/vorschau", s.requireSession(s.postBackupPreview))
	mux.Handle("POST /einstellungen/{scope}/{id}/sicherung", s.requireSession(s.postBackupSettings))
	mux.Handle("GET /einstellungen/{scope}/{id}", s.requireSession(s.getSettingsEdit))
	mux.Handle("POST /einstellungen/{scope}/{id}", s.requireSession(s.postSettingsEdit))
	mux.Handle("GET /ausnahmen", s.requireSession(s.getExclusions))
	mux.Handle("POST /ausnahmen", s.requireSession(s.postExclusion))
	mux.Handle("GET /ausnahmen/{id}/bearbeiten", s.requireSession(s.getExclusionEdit))
	mux.Handle("POST /ausnahmen/{id}/bearbeiten", s.requireSession(s.postExclusionEdit))
	mux.Handle("GET /ausnahmen/{id}/loeschen", s.requireSession(s.getExclusionDelete))
	mux.Handle("POST /ausnahmen/{id}/loeschen", s.requireSession(s.postExclusionDelete))
	mux.Handle("GET /pcs/{id}/neustart", s.requireSession(s.getReboot))
	mux.Handle("POST /pcs/{id}/neustart", s.requireSession(s.postReboot))
	mux.Handle("GET /laeufe", s.requireSession(s.getRuns))
	mux.Handle("GET /laeufe/{id}", s.requireSession(s.getReport))
	mux.Handle("GET /laeufe/{id}/bericht.html", s.requireSession(s.getReportFile))
	mux.Handle("GET /software", s.requireSession(s.getSoftware))
	mux.Handle("POST /software/suche", s.requireSession(s.postSearch))
	mux.Handle("GET /software/suche/{id}", s.requireSession(s.getSearch))
	mux.Handle("GET /software/paket/{id}", s.requireSession(s.getPackage))
	mux.Handle("POST /software/paket/{id}/freigabe", s.requireSession(s.postReinstallFlag))
	mux.Handle("POST /software/auftrag", s.requireSession(s.postSoftwareConfirm))
	mux.Handle("POST /software/auftrag/start", s.requireSession(s.postSoftwareStart))
	mux.Handle("GET /software/auftraege", s.requireSession(s.getSoftwareJobs))
	mux.Handle("POST /software/auftraege/{id}/abbrechen", s.requireSession(s.postCancelJob))
	mux.Handle("POST /software/hinweise/{id}/erledigt", s.requireSession(s.postResolveAlert))
	mux.Handle("GET /ueber", s.requireSession(s.getAbout))
	mux.Handle("GET /update", s.requireSession(s.getUpdate))
	mux.Handle("POST /update/suchen", s.requireSession(s.postUpdateCheck))
	mux.Handle("POST /update/installieren", s.requireSession(s.postUpdateInstall))
	mux.Handle("POST /einstellungen/update", s.requireSession(s.postUpdateSettings))
	mux.Handle("GET /agent-versionen", s.requireSession(s.getReleases))
	mux.Handle("POST /agent-versionen/{version}/freigabe", s.requireSession(s.postReleaseApproval))
	mux.Handle("POST /agent-versionen/verteilen", s.requireSession(s.postUpdateConfirm))
	mux.Handle("POST /agent-versionen/verteilen/start", s.requireSession(s.postUpdateStart))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		s.renderError(w, r, http.StatusNotFound, textNotFound)
	})
	s.mux = mux
	return securityHeaders(sameOrigin(mux))
}

// securityHeaders setzt die Kopfzeilen für jede Antwort.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		// same-origin statt no-referrer: Unter no-referrer schicken Browser bei
		// Formularen "Origin: null", und sameOrigin könnte eigene Formulare
		// nicht mehr von fremden unterscheiden. Nach außen geht weiterhin
		// kein Referrer, also auch kein Einrichtungslink aus der Adresszeile.
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

// sameOrigin weist ändernde Anfragen von fremden Seiten ab. Das schützt auch
// Anmeldung und Einrichtung, die noch kein CSRF-Token haben.
func sameOrigin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			site := r.Header.Get("Sec-Fetch-Site")
			if site != "" && site != "same-origin" {
				http.Error(w, "Anfrage von fremder Seite abgewiesen", http.StatusForbidden)
				return
			}
			// "Origin: null" senden Browser etwa bei einer Seite, die noch mit
			// Referrer-Policy no-referrer geladen wurde. Dann entscheidet
			// Sec-Fetch-Site, das der Browser selbst setzt; fehlt es, ist die
			// Herkunft unbekannt.
			if o := r.Header.Get("Origin"); o == "null" {
				if site != "same-origin" {
					http.Error(w, "Anfrage von fremder Seite abgewiesen", http.StatusForbidden)
					return
				}
			} else if o != "" {
				u, err := url.Parse(o)
				if err != nil || u.Host != r.Host {
					http.Error(w, "Anfrage von fremder Seite abgewiesen", http.StatusForbidden)
					return
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

type ctxKey struct{}

type sessionCtx struct {
	store.Session
	token string
}

// requireSession leitet ohne gültige Sitzung zur Anmeldung um und prüft bei
// ändernden Anfragen das CSRF-Token.
func (s *Server) requireSession(next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(CookieName)
		if err != nil || c.Value == "" {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		lookup := s.Store.SessionByToken
		if background(r) {
			lookup = s.Store.PeekSession
		}
		sess, err := lookup(r.Context(), c.Value, s.Now())
		if errors.Is(err, store.ErrNotFound) {
			clearCookie(w)
			http.Redirect(w, r, "/login?abgelaufen=1", http.StatusSeeOther)
			return
		}
		if err != nil {
			s.fail(w, r, err)
			return
		}
		ctx := context.WithValue(r.Context(), ctxKey{}, sessionCtx{Session: sess, token: c.Value})
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			r.Body = http.MaxBytesReader(w, r.Body, maxSessionForm)
			if err := r.ParseForm(); err != nil ||
				subtle.ConstantTimeCompare([]byte(r.PostFormValue("csrf")), []byte(sess.CSRF)) != 1 {
				s.renderStale(w, r.WithContext(ctx))
				return
			}
		}
		next(w, r.WithContext(ctx))
		// Jede Änderung im Webinterface (Gruppe zuweisen, Auftrag abbrechen,
		// Aktion schließen …) weckt die offenen Seiten, auch in anderen Tabs
		// und bei anderen Admins; sonst sähen sie es erst nach einer Minute.
		if r.Method == http.MethodPost && s.Live != nil {
			s.Live.PublishAll()
		}
	})
}

// background meldet Anfragen, die eine offene Seite von selbst stellt: der
// Live-Strom und das Nachladen von Abschnitten (static/refresh.js). Sie
// zählen nicht als Aktivität. Der Kopf mindert nur Rechte, missbrauchen lässt
// er sich also nicht.
func background(r *http.Request) bool {
	if r.Method != http.MethodGet {
		return false
	}
	return r.Header.Get(RefreshHeader) == "1" || r.Header.Get("Accept") == "text/event-stream"
}

// RefreshHeader setzt static/refresh.js beim Nachladen.
const RefreshHeader = "X-WinFleet-Refresh"

func sessionFrom(r *http.Request) (sessionCtx, bool) {
	s, ok := r.Context().Value(ctxKey{}).(sessionCtx)
	return s, ok
}

func setCookie(w http.ResponseWriter, token string) {
	http.SetCookie(w, &http.Cookie{Name: CookieName, Value: token, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
}

func clearCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: CookieName, Value: "", Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: -1})
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func actor(r *http.Request) store.Actor {
	a := store.Actor{IP: clientIP(r)}
	if s, ok := sessionFrom(r); ok {
		a.User = s.UserName
	}
	return a
}

// page sind die Daten jeder Seite.
type page struct {
	Title   string
	User    string
	CSRF    string
	Nav     string
	Message string
	// MessageLink steht hinter der Meldung, etwa der Weg zurück zum PC.
	MessageLink *pageLink
	Error       string
	Data        any
	// Refresh ist die Adresse, die static/refresh.js nachlädt, wenn die Seite
	// auf ein Formular antwortet (die eigene kennt dann nur POST).
	Refresh string
	Version string // nur nach der Anmeldung gesetzt
	// Restzeit der Sitzung beim Rendern, für den Countdown im Kopf
	// (static/session.js); nur nach der Anmeldung gesetzt.
	SessionLeft int    // Sekunden
	SessionEnds string // Uhrzeit, etwa „15:50“, für Seiten ohne Skript
	// Darstellung (ui_prefs.go): Farbschema "", "light" oder "dark"; Hilfe
	// zur Seite (help.go) nur nach der Anmeldung, offen laut Cookie.
	Theme    string
	Help     *helpText
	HelpOpen bool
}

// pageLink ist ein Verweis in der Meldung einer Seite.
type pageLink struct{ Href, Text string }

// durationText schreibt Minuten als „2 h“, „1 h 30 min“ oder „45 min“.
func durationText(min int) string {
	switch {
	case min%60 == 0 && min >= 60:
		return fmt.Sprintf("%d h", min/60)
	case min > 60:
		return fmt.Sprintf("%d h %d min", min/60, min%60)
	}
	return fmt.Sprintf("%d min", min)
}

func (s *Server) render(w http.ResponseWriter, r *http.Request, status int, name string, p page) {
	t, ok := s.pages[name]
	if !ok {
		s.fail(w, r, errors.New("Vorlage "+name+" fehlt"))
		return
	}
	p.Theme = themeFrom(r)
	if sess, ok := sessionFrom(r); ok {
		p.User, p.CSRF, p.Version = sess.UserName, sess.CSRF, s.Version
		p.SessionLeft, p.SessionEnds = sessionLeft(sess.Expires, s.Now()), sess.Expires.Local().Format("15:04")
		p.Help, p.HelpOpen = helpFor(name, p.Nav), helpOpenFrom(r)
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := t.ExecuteTemplate(w, "layout.html", p); err != nil {
		s.Log.Error("Vorlage", "name", name, "err", err)
	}
}

func (s *Server) renderError(w http.ResponseWriter, r *http.Request, status int, msg string) {
	s.render(w, r, status, "error.html", page{Title: textErrorTitle, Error: msg})
}

// renderStale weist ein Formular aus einer früheren Anmeldung ab, mit dem Weg
// zurück zur Seite, von der es stammt.
func (s *Server) renderStale(w http.ResponseWriter, r *http.Request) {
	s.render(w, r, http.StatusForbidden, "error.html", page{Title: textErrorTitle, Error: textCSRF, MessageLink: &pageLink{Href: s.backTo(r.URL.Path), Text: "Seite öffnen"}})
}

// backTo sucht zur Adresse eines Formulars die Seite: sie selbst oder die
// nächste darüber, die sich lesen lässt. Unter /pcs stehen auch Adressen
// ohne PC („/pcs/ausfuehren“), sie führen zur Liste.
func (s *Server) backTo(path string) string {
	switch path { // Formulare, die auf einer anderen Seite stehen
	case "/einstellungen/update":
		return "/update"
	}
	if rest, ok := strings.CutPrefix(path, "/pcs/"); ok {
		if id, _, _ := strings.Cut(rest, "/"); len(id) < 16 {
			return "/pcs"
		}
	}
	for ; len(path) > 1; path = path[:strings.LastIndexByte(path, '/')] {
		u := url.URL{Path: path}
		if _, pattern := s.mux.Handler(&http.Request{Method: http.MethodGet, URL: &u, Host: "winfleet"}); strings.HasPrefix(pattern, "GET ") {
			return path
		}
	}
	return "/"
}

func (s *Server) fail(w http.ResponseWriter, r *http.Request, err error) {
	s.Log.Error("Webinterface", "pfad", r.URL.Path, "err", err)
	s.renderError(w, r, http.StatusInternalServerError, textInternal)
}

// localTime zeigt einen Zeitpunkt in Ortszeit auf die Minute.
func localTime(t time.Time) string {
	if t.IsZero() {
		return "–"
	}
	return t.Local().Format("02.01.2006 15:04")
}

var funcs = template.FuncMap{
	// batchArgs gibt der Teilvorlage "batches" CSRF-Token und Rücksprung
	// für das Schließen mit.
	"batchArgs": func(list []batch, csrf, back string) batchesArgs {
		return batchesArgs{List: list, CSRF: csrf, Back: back}
	},
	"releaseArgs": func(csrf string, row releaseRow, older bool) map[string]any {
		return map[string]any{"CSRF": csrf, "Row": row, "Older": older}
	},
	// inSettings: Diese Seite steht im Untermenü „Einstellungen“ (E46).
	"inSettings": func(nav string) bool {
		return slices.Contains([]string{"settings", "settings-backup", "exclusions", "groups", "tokens", "webui"}, nav)
	},
	"wuRow": func(row any, pc string, checked bool) map[string]any {
		return map[string]any{"Row": row, "PC": pc, "Checked": checked}
	},
	"matchRows": func(m *backuprepo.PathMatch) []matchRow { return matchRows(*m) },
	"windowsArgs": func(key string, ws []windowRow, order []int, names []string, durations []int) windowsArgs {
		return windowsArgs{key, ws, order, names, durations}
	},
	"localTime": localTime,
	"localSeconds": func(t time.Time) string {
		if t.IsZero() {
			return "–"
		}
		return t.Local().Format("02.01.2006 15:04:05")
	},
	"jobState": jobState,
	"add":      func(a, b int) int { return a + b },
	"duration": durationText,
	"localDate": func(t time.Time) string {
		if t.IsZero() {
			return "–"
		}
		// Ausnahmen gelten bis einschließlich des Tages vor dem gespeicherten
		// Ende (Mitternacht).
		return t.Local().Add(-time.Second).Format("02.01.2006")
	},
	"jobTone":       jobTone,
	"updateError":   updateErrorText,
	"mb":            func(n int64) string { return fmt.Sprintf("%.1f MB", float64(n)/(1<<20)) },
	"size":          size,
	"vmState":       hyperv.StateText,
	"vmConsistency": hyperv.ConsistencyText,
	"vmStatus":      func(v protocol.BackupVM) vmStatus { return vmStatus{v} },
	"vmReason":      hyperv.ReasonText,
	"vmTone": func(c string) string {
		if c == hyperv.ConsistencyCrash {
			return "t-warn"
		}
		return "t-ok"
	},
	"skipText":   textOr(skipTexts),
	"sourceText": textOr(excludeSources),
	"len64":      func(l []protocol.BackupSkipped) int64 { return int64(len(l)) },
	"meanSpeed":  meanSpeed,
	"seconds":    secondsText,
	"sizeU":      func(n uint64) string { return size(int64(n)) },
	"sub":        func(a, b uint64) uint64 { return a - b },
	"jobsTable": func(csrf string, rows []softwareJobRow, back string) map[string]any {
		return map[string]any{"CSRF": csrf, "Rows": rows, "Back": back}
	},
}

// jobState übersetzt den Status eines Auftrags; der Code bleibt daneben im
// Original lesbar.
func jobState(s string) string {
	switch s {
	case "pending":
		return "wartet auf Abholung"
	case "delivered":
		return "zugestellt"
	case "accepted":
		return "läuft"
	case "done":
		return "erledigt"
	case "failed":
		return "fehlgeschlagen"
	case "rejected":
		return "abgelehnt"
	case "expired":
		return "verfallen"
	case "cancelled":
		return "abgebrochen"
	}
	return s
}

func jobTone(s string) string {
	switch s {
	case "done":
		return "t-ok"
	case "failed", "rejected":
		return "t-err"
	case "accepted":
		return "t-run"
	}
	return "t-off"
}
