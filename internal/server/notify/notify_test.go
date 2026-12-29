package notify

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"strings"
	"sync"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 20, 3, 0, 0, 0, time.UTC)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestValidate(t *testing.T) {
	ok := Config{Server: "smtp.example.de:587", Security: SecStartTLS, From: "winfleet@example.de", To: []string{"admin@example.de"}}
	must(t, ok.Validate())
	bad := []Config{
		{Server: "smtp.example.de", Security: SecStartTLS, From: ok.From, To: ok.To},
		{Server: ok.Server, Security: "ssl", From: ok.From, To: ok.To},
		{Server: ok.Server, Security: SecNone, User: "x", From: ok.From, To: ok.To},
		{Server: ok.Server, Security: SecStartTLS, From: "kein", To: ok.To},
		{Server: ok.Server, Security: SecStartTLS, From: ok.From},
		{Server: ok.Server, Security: SecStartTLS, From: ok.From, To: ok.To, Link: "http://x"},
	}
	for i, c := range bad {
		if c.Validate() == nil {
			t.Errorf("%d angenommen: %+v", i, c)
		}
	}
	local := Config{Server: "localhost:25", Security: SecNone, User: "x", From: ok.From, To: ok.To}
	must(t, local.Validate())
	if DefaultSecurity("smtp.example.de:465") != SecTLS || DefaultSecurity("smtp.example.de:587") != SecStartTLS {
		t.Fatal("DefaultSecurity")
	}
}

func TestConfigFiles(t *testing.T) {
	data := t.TempDir()
	if _, err := LoadConfig(data); !errors.Is(err, ErrNotConfigured) {
		t.Fatal(err)
	}
	c := Config{Server: "smtp.example.de:587", Security: SecStartTLS, User: "u", From: "a@example.de", To: []string{"b@example.de"}}
	must(t, SaveConfig(data, c, []byte("geheim")))
	got, err := LoadConfig(data)
	must(t, err)
	pass, err := LoadPass(data, got)
	must(t, err)
	if got.User != "u" || string(pass) != "geheim" {
		t.Fatalf("%+v %q", got, pass)
	}
	must(t, SaveConfig(data, c, nil)) // Passwort bleibt
	if pass, _ := LoadPass(data, c); string(pass) != "geheim" {
		t.Fatal("Passwort verloren")
	}
	c.User = ""
	must(t, SaveConfig(data, c, nil)) // ohne Anmeldung weg
	c.User = "u"
	if _, err := LoadPass(data, c); err == nil {
		t.Fatal("altes Passwort liegt noch")
	}
	must(t, Remove(data))
	if _, err := LoadConfig(data); !errors.Is(err, ErrNotConfigured) {
		t.Fatal(err)
	}
}

// TestRun: eine Mail je neuem Problem, keine Wiederholung, eine Mail beim
// Beheben; was vor der ersten Mail verschwindet, löst keine aus; nach
// einem Fehler beim Senden eine Stunde Pause.
func TestRun(t *testing.T) {
	ctx := context.Background()
	data := t.TempDir()
	var got []Mail
	fail := false
	send := func(m Mail) error {
		if fail {
			return errors.New("Mailserver weg")
		}
		got = append(got, m)
		return nil
	}
	run := func(now time.Time, ps ...Problem) []Mail {
		t.Helper()
		got = nil
		_, err := Run(ctx, data, ps, "https://server:8444", now, send)
		if err != nil && !fail {
			t.Fatal(err)
		}
		return got
	}
	full := Problem{Key: "repo.space.low", Text: "Wenig Platz"}
	dmg := Problem{Key: "damaged:01", Text: "Beschädigte Stände", PC: "PC-01"}

	if m := run(t0, full); len(m) != 1 || !strings.Contains(m[0].Subject, "Wenig Platz") || strings.Contains(m[0].Subject, "behoben") {
		t.Fatalf("erste Mail: %+v", m)
	}
	if m := run(t0.Add(5*time.Minute), full); len(m) != 0 {
		t.Fatalf("wiederholt: %+v", m)
	}
	m := run(t0.Add(10*time.Minute), full, dmg)
	if len(m) != 1 || !strings.Contains(m[0].Subject, "(PC-01)") || !strings.Contains(m[0].Body, "PC: PC-01") || !strings.Contains(m[0].Body, "https://server:8444") {
		t.Fatalf("zweites Problem: %+v", m)
	}
	if m := run(t0.Add(15*time.Minute), dmg); len(m) != 1 || !strings.Contains(m[0].Subject, "behoben: Wenig Platz") {
		t.Fatalf("behoben: %+v", m)
	}
	if m := run(t0.Add(20*time.Minute), dmg); len(m) != 0 {
		t.Fatalf("behoben wiederholt: %+v", m)
	}

	// Mailserver weg: Ein neues Problem bleibt ausstehend.
	fail = true
	run(t0.Add(25*time.Minute), dmg, full)
	st, err := LoadState(data)
	must(t, err)
	if st.Failed.IsZero() || st.Problems["repo.space.low"].Sent {
		t.Fatalf("Fehler nicht vermerkt: %+v", st)
	}
	fail = false
	if m := run(t0.Add(30*time.Minute), dmg, full); len(m) != 0 {
		t.Fatalf("vor Ablauf der Pause gesendet: %+v", m)
	}
	// Verschwindet es vor der ersten Mail, kommt nichts.
	if m := run(t0.Add(90*time.Minute), dmg); len(m) != 0 {
		t.Fatalf("Mail über verschwundenes Problem: %+v", m)
	}
	st, _ = LoadState(data)
	if _, ok := st.Problems["repo.space.low"]; ok || !st.Failed.IsZero() {
		t.Fatalf("Stand %+v", st)
	}

	// Behoben, Mail darüber scheitert, Problem kommt zurück: keine Mail.
	fail = true
	run(t0.Add(100 * time.Minute))
	fail = false
	if m := run(t0.Add(170*time.Minute), dmg); len(m) != 0 {
		t.Fatalf("zurückgekehrtes Problem: %+v", m)
	}
}

func TestMessage(t *testing.T) {
	c := Config{From: "WinFleet <winfleet@example.de>", To: []string{"a@example.de", "b@example.de"}}
	m := mailFor(Entry{Text: "Prüfung: Schäden", PC: "PC-Müller", Since: t0}, false, "https://server:8444")
	raw := message(c, m, t0)
	msg, err := mail.ReadMessage(strings.NewReader(string(raw)))
	must(t, err)
	subj, err := new(mime.WordDecoder).DecodeHeader(msg.Header.Get("Subject"))
	must(t, err)
	if subj != "WinFleet: Prüfung: Schäden (PC-Müller)" {
		t.Fatalf("Betreff %q", subj)
	}
	body, err := io.ReadAll(quotedprintable.NewReader(msg.Body))
	must(t, err)
	if !strings.Contains(string(body), "PC: PC-Müller\r\n") || msg.Header.Get("To") != "a@example.de, b@example.de" {
		t.Fatalf("Text %q", body)
	}
}

// fakeSMTP nimmt eine Mail ohne TLS an, mit AUTH PLAIN.
type fakeSMTP struct {
	mu   sync.Mutex
	auth string
	rcpt []string
	data string
}

func (f *fakeSMTP) serve(t *testing.T, ln net.Listener) {
	conn, err := ln.Accept()
	if err != nil {
		return
	}
	defer conn.Close()
	r := bufio.NewReader(conn)
	say := func(s string) { io.WriteString(conn, s+"\r\n") }
	say("220 fake")
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		cmd := strings.ToUpper(strings.SplitN(line, " ", 2)[0])
		f.mu.Lock()
		switch cmd {
		case "EHLO":
			say("250-fake")
			say("250 AUTH PLAIN")
		case "AUTH":
			parts := strings.Fields(line)
			b, _ := base64.StdEncoding.DecodeString(parts[len(parts)-1])
			f.auth = string(b)
			say("235 ok")
		case "MAIL":
			say("250 ok")
		case "RCPT":
			f.rcpt = append(f.rcpt, line)
			say("250 ok")
		case "DATA":
			say("354 los")
			var b strings.Builder
			for {
				l, err := r.ReadString('\n')
				if err != nil || l == ".\r\n" {
					break
				}
				b.WriteString(l)
			}
			f.data = b.String()
			say("250 angenommen")
		case "QUIT":
			say("221 tschüss")
			f.mu.Unlock()
			return
		default:
			say("502 ?")
		}
		f.mu.Unlock()
	}
}

func TestSend(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	must(t, err)
	defer ln.Close()
	f := &fakeSMTP{}
	done := make(chan struct{})
	go func() { f.serve(t, ln); close(done) }()
	c := Config{Server: ln.Addr().String(), Security: SecNone, User: "winfleet", From: "winfleet@example.de", To: []string{"a@example.de", "b@example.de"}}
	must(t, c.Validate())
	must(t, Send(context.Background(), c, []byte("geheim"), Mail{Subject: "Probe", Body: "Hallo\n"}, t0))
	<-done
	if f.auth != "\x00winfleet\x00geheim" || len(f.rcpt) != 2 || !strings.Contains(f.data, "Subject: Probe") {
		t.Fatalf("auth %q rcpt %v data %q", f.auth, f.rcpt, f.data)
	}

	// STARTTLS verlangt, der Server bietet es nicht an.
	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	must(t, err)
	defer ln2.Close()
	go (&fakeSMTP{}).serve(t, ln2)
	c.Server, c.Security = ln2.Addr().String(), SecStartTLS
	if err := Send(context.Background(), c, []byte("geheim"), Mail{Subject: "x"}, t0); err == nil || !strings.Contains(err.Error(), "STARTTLS") {
		t.Fatalf("ohne STARTTLS gesendet: %v", err)
	}
}
