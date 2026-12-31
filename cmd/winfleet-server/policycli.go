package main

// Befehle für Einstellungen, Ausnahmen und Läufe (M5/M6). Das Webinterface
// kann dasselbe; die Kommandozeile dient Skripten wie den VM-Proben.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/Schlotti73/WinFleet/internal/protocol"
	"github.com/Schlotti73/WinFleet/internal/server/policy"
	"github.com/Schlotti73/WinFleet/internal/server/store"
	"github.com/Schlotti73/WinFleet/internal/server/update"
)

func parseScope(v string) (string, string, error) {
	if v == "global" {
		return store.ScopeGlobal, "", nil
	}
	kind, id, ok := strings.Cut(v, ":")
	switch {
	case ok && kind == "group" && id != "":
		return store.ScopeGroup, id, nil
	case ok && kind == "pc" && id != "":
		return store.ScopePC, id, nil
	}
	return "", "", errors.New("-scope: global, group:<id> oder pc:<agent-id>")
}

// settingCmd setzt oder entfernt eine Einstellung. Der Wert kommt aus einer
// Datei, weil Windows PowerShell 5.1 Anführungszeichen in Argumenten
// entfernt.
func settingCmd(args []string) error {
	fs := flag.NewFlagSet("setting", flag.ExitOnError)
	data := dataFlag(fs)
	scopeArg := fs.String("scope", "global", "Bereich")
	key := fs.String("key", "", "Schlüssel: "+strings.Join(policy.Keys, ", ")+"; Sicherung: "+strings.Join(policy.BackupKeys, ", ")+"; global auch "+
		strings.Join([]string{update.SettingEnabled, update.SettingChannel, update.SettingSource}, ", "))
	valueFile := fs.String("value-file", "", "Wert als JSON aus dieser Datei")
	clear := fs.Bool("clear", false, "Schlüssel entfernen (erben)")
	fs.Parse(args)
	scope, id, err := parseScope(*scopeArg)
	if err != nil {
		return err
	}
	var value json.RawMessage
	switch {
	case *clear && *valueFile == "":
	case !*clear && *valueFile != "":
		b, err := os.ReadFile(*valueFile)
		if err != nil {
			return err
		}
		value = json.RawMessage(bytes.TrimSpace(bytes.TrimPrefix(b, []byte{0xEF, 0xBB, 0xBF})))
		validate := policy.ValidateValue
		switch {
		case update.IsSetting(*key):
			validate = update.ValidateSetting
		case policy.IsBackupKey(*key):
			validate = policy.ValidateBackupValue
		}
		if err := validate(*key, value); err != nil {
			return err
		}
	default:
		return errors.New("entweder -value-file oder -clear")
	}
	if update.IsSetting(*key) && scope != store.ScopeGlobal {
		return fmt.Errorf("%s gilt nur global", *key)
	}
	st, err := openStore(*data)
	if err != nil {
		return err
	}
	defer st.Close()
	n, err := st.SetSettings(context.Background(), cliActor, scope, id, map[string]json.RawMessage{*key: value}, time.Now())
	if err != nil {
		return err
	}
	fmt.Printf("%d geändert; die Agents übernehmen das bei ihrer nächsten Verbindung (etwa eine Minute)\n", n)
	return nil
}

func excludeCmd(args []string) error {
	fs := flag.NewFlagSet("exclude", flag.ExitOnError)
	data := dataFlag(fs)
	scopeArg := fs.String("scope", "global", "Bereich")
	kind := fs.String("kind", "package", "package, kb oder update")
	target := fs.String("target", "", "Paket-ID, KB-Nummer oder UpdateID")
	allow := fs.Bool("allow", false, "Freigabe statt Ausnahme")
	reason := fs.String("reason", "", "Grund")
	until := fs.String("until", "", "gilt bis einschließlich (JJJJ-MM-TT)")
	del := fs.Int64("delete", 0, "Regel mit dieser ID löschen")
	fs.Parse(args)
	st, err := openStore(*data)
	if err != nil {
		return err
	}
	defer st.Close()
	ctx := context.Background()
	if *del != 0 {
		if err := st.DeleteExclusion(ctx, cliActor, *del, time.Now()); err != nil {
			return err
		}
		fmt.Println("gelöscht")
		return nil
	}
	scope, id, err := parseScope(*scopeArg)
	if err != nil {
		return err
	}
	rule := store.ExclusionRule{Scope: scope, ScopeID: id, Kind: *kind, Target: *target, Action: "exclude", Reason: *reason}
	if *allow {
		rule.Action = "allow"
	}
	if *until != "" {
		t, err := time.ParseInLocation("2006-01-02", *until, time.Local)
		if err != nil {
			return err
		}
		rule.Until = t.AddDate(0, 0, 1)
	}
	src := map[string]string{store.ScopeGlobal: protocol.SourceGlobal, store.ScopeGroup: protocol.SourceGroup, store.ScopePC: protocol.SourcePC}[scope]
	if err := protocol.ValidateExclusion(protocol.Exclusion{Kind: rule.Kind, Target: rule.Target, Reason: rule.Reason, Source: src}); err != nil {
		return err
	}
	n, err := st.AddExclusion(ctx, cliActor, rule, time.Now())
	if err != nil {
		return err
	}
	fmt.Println(n)
	return nil
}

func exclusionsCmd(args []string) error {
	fs := flag.NewFlagSet("exclusions", flag.ExitOnError)
	data := dataFlag(fs)
	fs.Parse(args)
	st, err := openStore(*data)
	if err != nil {
		return err
	}
	defer st.Close()
	list, err := st.ExclusionRules(context.Background())
	if err != nil {
		return err
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "ID\tART\tZIEL\tWIRKUNG\tBEREICH\tBIS\tGRUND")
	for _, e := range list {
		until := "-"
		if !e.Until.IsZero() {
			until = e.Until.Local().Format("2006-01-02 15:04")
		}
		fmt.Fprintf(w, "%d\t%s\t%s\t%s\t%s:%s\t%s\t%s\n", e.ID, e.Kind, e.Target, e.Action, e.Scope, e.ScopeID, until, e.Reason)
	}
	return w.Flush()
}

func runsCmd(args []string) error {
	fs := flag.NewFlagSet("runs", flag.ExitOnError)
	data := dataFlag(fs)
	agent := fs.String("agent", "", "nur Läufe dieses Agents")
	n := fs.Int("n", 20, "Anzahl")
	fs.Parse(args)
	st, err := openStore(*data)
	if err != nil {
		return err
	}
	defer st.Close()
	list, err := st.ListRuns(context.Background(), *agent, *n)
	if err != nil {
		return err
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "ID\tENDE\tPC\tAUSLÖSER\tART\tSTATUS\tFEHLER\tPAKETE")
	for _, r := range list {
		kind := "-"
		if r.Schedule != nil {
			kind = r.Schedule.Kind
		}
		var counts []string
		for o, c := range r.Counts {
			counts = append(counts, fmt.Sprintf("%s=%d", o, c))
		}
		sort.Strings(counts)
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", r.ID, r.FinishedAt.Local().Format("2006-01-02 15:04:05"), r.Hostname, r.Trigger,
			kind, r.Status, r.Error, strings.Join(counts, " "))
	}
	return w.Flush()
}

// defenderCmd zeigt den Defender-Stand, den der Agent zuletzt mit dem
// Heartbeat gemeldet hat (E20), als JSON; ohne Stand "null".
func defenderCmd(args []string) error {
	fs := flag.NewFlagSet("defender", flag.ExitOnError)
	data := dataFlag(fs)
	fs.Parse(args)
	if fs.NArg() < 1 {
		return errors.New("Agent-ID fehlt")
	}
	st, err := openStore(*data)
	if err != nil {
		return err
	}
	defer st.Close()
	a, err := st.GetAgent(context.Background(), fs.Arg(0))
	if err != nil {
		return err
	}
	b, _ := json.MarshalIndent(a.Defender, "", "  ")
	fmt.Println(string(b))
	return nil
}

func policyCmd(args []string) error {
	fs := flag.NewFlagSet("policy", flag.ExitOnError)
	data := dataFlag(fs)
	fs.Parse(args)
	if fs.NArg() < 1 {
		return errors.New("Agent-ID fehlt")
	}
	st, err := openStore(*data)
	if err != nil {
		return err
	}
	defer st.Close()
	ctx := context.Background()
	e, err := policy.ForAgent(ctx, st, fs.Arg(0), time.Now())
	if err != nil {
		return err
	}
	a, err := st.GetAgent(ctx, fs.Arg(0))
	if err != nil {
		return err
	}
	b, _ := json.MarshalIndent(e.Policy, "", "  ")
	fmt.Println(string(b))
	fmt.Fprintf(os.Stderr, "Agent meldet Version %q, aktuell %q, angemeldet %d, verschoben %d, nächstes Fenster %v, Neustart ausstehend %v\n",
		a.PolicyVersion, e.Policy.Version, a.LoggedOnUsers, a.Deferrals, a.NextWindow.Local(), a.RebootPending)
	return nil
}

// reinstallCmd schaltet die Freigabe für automatisches Uninstall-Install
// (E13) oder listet die Freigaben. Die PCs übernehmen eine Änderung über
// /v1/policy, aus diesem Prozess heraus nach höchstens einem Long-Poll.
func reinstallCmd(args []string) error {
	fs := flag.NewFlagSet("reinstall-flag", flag.ExitOnError)
	data := dataFlag(fs)
	note := fs.String("note", "", "Grund")
	fs.Parse(args)
	st, err := openStore(*data)
	if err != nil {
		return err
	}
	defer st.Close()
	ctx := context.Background()
	if fs.NArg() == 0 {
		flags, err := st.PackageFlags(ctx)
		if err != nil {
			return err
		}
		for _, f := range flags {
			if f.ReinstallAuto {
				fmt.Printf("%s\t%s\t%s\t%s\n", f.PackageID, f.UpdatedAt.Local().Format("2006-01-02 15:04"), f.UpdatedBy, f.Note)
			}
		}
		return nil
	}
	if fs.NArg() != 2 || (fs.Arg(1) != "on" && fs.Arg(1) != "off") {
		return fmt.Errorf("Aufruf: reinstall-flag [-note text] <paket-id> on|off")
	}
	if err := st.SetReinstallAuto(ctx, cliActor, fs.Arg(0), fs.Arg(1) == "on", *note, time.Now()); err != nil {
		return err
	}
	fmt.Println("gespeichert")
	return nil
}

// alertsCmd listet offene Hinweise auf Programme, die nach einem Auftrag
// fehlen (M7).
func alertsCmd(args []string) error {
	fs := flag.NewFlagSet("alerts", flag.ExitOnError)
	data := dataFlag(fs)
	fs.Parse(args)
	st, err := openStore(*data)
	if err != nil {
		return err
	}
	defer st.Close()
	alerts, err := st.OpenAlerts(context.Background())
	if err != nil {
		return err
	}
	fmt.Printf("%d offen\n", len(alerts))
	for _, a := range alerts {
		fmt.Printf("%d\t%s\t%s\t%s\t%s\t%s\t%s\n", a.ID, a.AgentID, a.Hostname, a.PackageID, a.Kind, a.CreatedAt.Local().Format("2006-01-02 15:04:05"), a.JobID)
	}
	return nil
}
