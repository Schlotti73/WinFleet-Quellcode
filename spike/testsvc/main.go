// testsvc ist der unsignierte Testdienst aus M0 (Fall 8). Er prüft, ob Defender
// einen solchen Dienst zulässt und ob er PowerShell (5.1 oder per "-ps <Pfad>"
// eine andere) ohne Konsole mit dem JSON-Vertrag starten kann. Das Ergebnis
// landet in testsvc-result.json.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows/svc"
)

const (
	serviceName = "WinUpdSpikeSvc"
	probeText   = "Prüfung äöüß ÄÖÜ € 日本語"
)

type probeResult struct {
	Variant    string `json:"variant"`
	ExitCode   int    `json:"exitCode"`
	Stdout     string `json:"stdout"`
	Stderr     string `json:"stderr"`
	EchoMatch  bool   `json:"echoMatch"`
	DurationMs int64  `json:"durationMs"`
	Error      string `json:"error,omitempty"`
}

type report struct {
	StartedAt  time.Time     `json:"startedAt"`
	PowerShell string        `json:"powershell"`
	Probes     []probeResult `json:"probes"`
}

// powershellPath liefert den Pfad aus "-ps <Pfad>" oder Windows PowerShell 5.1.
// Der Dienst bekommt die Argumente über den Binärpfad, also über os.Args.
func powershellPath() string {
	for i := 1; i+1 < len(os.Args); i++ {
		if os.Args[i] == "-ps" && filepath.IsAbs(os.Args[i+1]) {
			return os.Args[i+1]
		}
	}
	return filepath.Join(os.Getenv("SystemRoot"), `System32\WindowsPowerShell\v1.0\powershell.exe`)
}

func runProbe(dir, powershell, variant string) probeResult {
	res := probeResult{Variant: variant}
	input, err := json.Marshal(map[string]string{"text": probeText})
	if err != nil {
		res.Error = err.Error()
		return res
	}

	cmd := exec.Command(powershell, "-NoLogo", "-NoProfile", "-NonInteractive",
		"-ExecutionPolicy", "Bypass", "-File", filepath.Join(dir, "Json-Probe.ps1"), "-Variant", variant)
	var stdout, stderr bytes.Buffer
	cmd.Stdin = bytes.NewReader(input)
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	start := time.Now()
	err = cmd.Run()
	res.DurationMs = time.Since(start).Milliseconds()
	res.Stdout = stdout.String()
	res.Stderr = stderr.String()
	if cmd.ProcessState != nil {
		res.ExitCode = cmd.ProcessState.ExitCode()
	}
	if err != nil {
		res.Error = err.Error()
	}

	var parsed struct {
		Echo string `json:"echo"`
	}
	if json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &parsed) == nil {
		res.EchoMatch = parsed.Echo == probeText
	}
	return res
}

func writeReport(dir string) error {
	rep := report{StartedAt: time.Now(), PowerShell: powershellPath()}
	for _, variant := range []string{"contract", "raw"} {
		rep.Probes = append(rep.Probes, runProbe(dir, rep.PowerShell, variant))
	}
	data, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "testsvc-result.json"), data, 0o600)
}

type service struct{ dir string }

func (s *service) Execute(_ []string, requests <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}

	go func() {
		if err := writeReport(s.dir); err != nil {
			log.Printf("Bericht fehlgeschlagen: %v", err)
		}
	}()

	for req := range requests {
		switch req.Cmd {
		case svc.Interrogate:
			status <- req.CurrentStatus
		case svc.Stop, svc.Shutdown:
			status <- svc.Status{State: svc.StopPending}
			return false, 0
		}
	}
	return false, 0
}

func main() {
	exe, err := os.Executable()
	if err != nil {
		log.Fatal(err)
	}
	dir := filepath.Dir(exe)

	isService, err := svc.IsWindowsService()
	if err != nil {
		log.Fatal(err)
	}
	if !isService {
		// Aufruf von Hand, nur zum Prüfen des JSON-Vertrags.
		if err := writeReport(dir); err != nil {
			log.Fatal(err)
		}
		fmt.Println("Bericht geschrieben:", filepath.Join(dir, "testsvc-result.json"))
		return
	}

	logFile, err := os.OpenFile(filepath.Join(dir, "testsvc.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err == nil {
		defer logFile.Close()
		log.SetOutput(logFile)
	}
	if err := svc.Run(serviceName, &service{dir: dir}); err != nil {
		log.Fatal(err)
	}
}
