// Package runner führt die eingebetteten PowerShell-Skripte mit dem
// mitgelieferten PowerShell 7 aus.
//
// Vor jedem Lauf prüft er Rechte und Prüfsummen von Laufzeitpaket und
// Skripten. Parameter gehen als JSON über stdin, das Ergebnis kommt als genau
// ein JSON-Dokument über stdout. Der Prozess läuft in einem Job Object; bei
// Zeitüberschreitung endet der ganze Prozessbaum.
package runner

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// ErrTimeout heißt: Das Zeitlimit ist abgelaufen, der Prozessbaum wurde
// beendet.
var ErrTimeout = errors.New("Zeitlimit überschritten")

// ScriptError ist ein Fehler, den das Skript selbst gemeldet hat, oder eine
// unlesbare Ausgabe.
type ScriptError struct {
	Message  string
	Type     string
	ExitCode int
	Stderr   string
}

func (e *ScriptError) Error() string {
	if e.Type != "" {
		return fmt.Sprintf("Skriptfehler (%s): %s", e.Type, e.Message)
	}
	return "Skriptfehler: " + e.Message
}

// Runner hält alles, was ein Lauf braucht.
type Runner struct {
	Runtime *Runtime
	Scripts *Scripts
	// Checker prüft die Rechte; Protected sind die Ordner, die vor jedem Lauf
	// geprüft werden (Laufzeitpaket und Skripte).
	Checker   TreeChecker
	Protected []string
	// TempDir wird TEMP und TMP der Skripte. Er wird vor jedem Lauf geleert
	// (clearTemp), denn Installer lassen dort Dateien liegen.
	TempDir string
	Log     *slog.Logger

	// mu hält Läufe nacheinander. Die Warteschlange tut das schon; ohne
	// Sperre könnte das Leeren von TempDir einem laufenden Skript die
	// Dateien nehmen.
	mu sync.Mutex

	MaxStdout int64
	MaxStderr int64
}

// Result ist das Ergebnis eines erfolgreichen Laufs.
type Result struct {
	Data     json.RawMessage
	Stderr   string
	Duration time.Duration
}

type request struct {
	Module string `json:"module"`
	Params any    `json:"params"`
}

type response struct {
	OK    bool            `json:"ok"`
	Data  json.RawMessage `json:"data"`
	Error *struct {
		Message string `json:"message"`
		Type    string `json:"type"`
	} `json:"error"`
}

// ErrBusy: Ein anderes Skript läuft noch, etwa ein langes Windows-Update.
var ErrBusy = errors.New("ein anderes Skript läuft noch")

// Run führt script mit params aus. timeout gilt für den gesamten
// Prozessbaum.
func (r *Runner) Run(ctx context.Context, script string, params any, timeout time.Duration) (Result, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.run(ctx, script, params, timeout)
}

// Reserved hält den Runner für mehrere Skripte nacheinander. Andere Läufe
// warten bis Release.
type Reserved struct {
	r    *Runner
	once sync.Once
}

// TryReserve reserviert den Runner, wenn gerade kein Skript läuft, sonst
// ErrBusy. Die Sicherung wartet so nicht stundenlang auf eine Installation,
// und zwischen Anlegen und Löschen eines Prüfpunkts kommt keine dazwischen.
func (r *Runner) TryReserve() (*Reserved, error) {
	if !r.mu.TryLock() {
		return nil, ErrBusy
	}
	return &Reserved{r: r}, nil
}

// Run führt script aus; nur vor Release und nie zugleich.
func (x *Reserved) Run(ctx context.Context, script string, params any, timeout time.Duration) (Result, error) {
	return x.r.run(ctx, script, params, timeout)
}

// Release gibt den Runner frei, auch mehrfach.
func (x *Reserved) Release() { x.once.Do(x.r.mu.Unlock) }

func (r *Runner) run(ctx context.Context, script string, params any, timeout time.Duration) (Result, error) {
	start := time.Now()
	path, err := r.Scripts.Path(script)
	if err != nil {
		return Result{}, err
	}
	// Reste früherer Läufe weg, dann prüfen, unmittelbar vor dem Start,
	// damit das Zeitfenster für Manipulationen klein bleibt.
	r.clearTemp()
	for _, dir := range r.Protected {
		if err := r.Checker.CheckTree(dir); err != nil {
			return Result{}, fmt.Errorf("%w: %v", ErrIntegrity, err)
		}
	}
	if err := r.Scripts.Verify(); err != nil {
		return Result{}, err
	}
	if err := r.Runtime.Verify(); err != nil {
		return Result{}, err
	}
	stdin, err := json.Marshal(request{Module: r.Runtime.ModuleManifest(), Params: params})
	if err != nil {
		return Result{}, err
	}

	cmd := exec.Command(r.Runtime.Pwsh(),
		"-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", path)
	cmd.Dir = r.Scripts.Dir
	cmd.Env = r.env()
	cmd.Stdin = bytes.NewReader(stdin)
	stdout := &capped{max: r.limit(r.MaxStdout, 16<<20)}
	stderr := &capped{max: r.limit(r.MaxStderr, 1<<20), keepTail: true}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	cmd.WaitDelay = 5 * time.Second

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	exitCode, runErr := runInJob(ctx, cmd)
	res := Result{Stderr: stderr.String(), Duration: time.Since(start)}
	if errors.Is(runErr, context.DeadlineExceeded) {
		return res, fmt.Errorf("%w nach %s (%s)", ErrTimeout, timeout, script)
	}
	if runErr != nil && ctx.Err() != nil {
		return res, ctx.Err()
	}
	if runErr != nil {
		return res, runErr
	}
	if stdout.overflow {
		return res, &ScriptError{Message: "Ausgabe größer als erlaubt", ExitCode: exitCode, Stderr: res.Stderr}
	}
	var resp response
	if err := decodeOne(stdout.Bytes(), &resp); err != nil {
		return res, &ScriptError{Message: "Ausgabe ist kein einzelnes JSON-Dokument: " + err.Error(), ExitCode: exitCode, Stderr: res.Stderr}
	}
	if !resp.OK {
		se := &ScriptError{Message: "ohne Meldung", ExitCode: exitCode, Stderr: res.Stderr}
		if resp.Error != nil {
			se.Message, se.Type = resp.Error.Message, resp.Error.Type
		}
		return res, se
	}
	if exitCode != 0 {
		return res, &ScriptError{Message: fmt.Sprintf("ok gemeldet, aber Exit-Code %d", exitCode), ExitCode: exitCode, Stderr: res.Stderr}
	}
	res.Data = resp.Data
	return res, nil
}

func (r *Runner) limit(v, def int64) int64 {
	if v > 0 {
		return v
	}
	return def
}

func decodeOne(b []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("weitere Daten nach dem JSON-Dokument")
	}
	var extra json.RawMessage
	if err := dec.Decode(&extra); err == nil {
		return errors.New("weitere Daten nach dem JSON-Dokument")
	}
	return nil
}

// Umgebungsvariablen, die aus dem Dienst übernommen werden. Alles andere,
// vor allem PATH und PSModulePath, setzt der Runner selbst.
var passEnv = []string{
	"SystemRoot", "windir", "SystemDrive", "ProgramData", "ALLUSERSPROFILE",
	"ProgramFiles", "ProgramFiles(x86)", "ProgramW6432",
	"CommonProgramFiles", "CommonProgramFiles(x86)", "CommonProgramW6432",
	"USERPROFILE", "APPDATA", "LOCALAPPDATA", "PUBLIC",
	"COMPUTERNAME", "USERNAME", "USERDOMAIN",
	"NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE", "OS", "PATHEXT", "ComSpec",
}

func (r *Runner) env() []string {
	return append(r.programEnv(),
		"PSModulePath="+r.Runtime.ModulePath(),
		"POWERSHELL_TELEMETRY_OPTOUT=1",
		"POWERSHELL_UPDATECHECK=Off",
		"POWERSHELL_CLI_TELEMETRY_OPTOUT=1",
		"DOTNET_CLI_TELEMETRY_OPTOUT=1",
	)
}

// programEnv ist die Umgebung ohne die Teile für PowerShell.
func (r *Runner) programEnv() []string {
	var env []string
	for _, k := range passEnv {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	sysRoot := os.Getenv("SystemRoot")
	if sysRoot == "" {
		sysRoot = `C:\Windows`
	}
	sys32 := filepath.Join(sysRoot, "System32")
	env = append(env, "PATH="+strings.Join([]string{sys32, sysRoot, filepath.Join(sys32, "Wbem")}, ";"))
	if r.TempDir != "" {
		env = append(env, "TEMP="+r.TempDir, "TMP="+r.TempDir)
	}
	return env
}

// capped sammelt Ausgaben bis zu einer Grenze. Mit keepTail bleibt das Ende
// erhalten (für stderr, wo die letzte Meldung zählt).
type capped struct {
	buf      bytes.Buffer
	max      int64
	keepTail bool
	overflow bool
}

func (c *capped) Write(p []byte) (int, error) {
	n := len(p)
	if int64(c.buf.Len()+len(p)) <= c.max {
		c.buf.Write(p)
		return n, nil
	}
	c.overflow = true
	if c.keepTail {
		c.buf.Write(p)
		b := c.buf.Bytes()
		tail := append([]byte(nil), b[int64(len(b))-c.max:]...)
		c.buf.Reset()
		c.buf.Write(tail)
	}
	return n, nil
}

func (c *capped) Bytes() []byte  { return c.buf.Bytes() }
func (c *capped) String() string { return c.buf.String() }
