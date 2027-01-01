package backuprepo

import (
	"slices"
	"strings"
	"testing"
	"time"
)

func num(n int64) *int64 { return &n }

func diskKeys(d Disk, at time.Time) string {
	var out []string
	for _, p := range d.Problems(at) {
		key, _, _ := strings.Cut(p.Key, ":")
		out = append(out, strings.TrimPrefix(key, "disk."))
	}
	return strings.Join(out, " ")
}

const (
	usbSize = 2000398934016
	ssdSize = 500107862016
)

func twoDisks() ([]DiskPath, rawDisks) {
	paths := []DiskPath{{`D:\data`, "Server"}, {`F:\WinFleet`, "Datensicherung"}, {`F:\wfbak`, "Sicherung des Servers"}}
	usb := rawDisk{Number: 1, Name: "Intenso  External USB 3.0", Serial: "A1", Size: usbSize, Bus: 7, Health: []int{0, 0}, Temp: num(32), Hours: num(13631), ReadErr: num(0)}
	return paths, rawDisks{Disks: []rawDisk{{Number: 2, Name: "SSD", Serial: "B2", Size: ssdSize, Bus: 17, Health: []int{0, 5}, Temp: num(0)}, usb, usb}}
}

// TestDiskEvents: Meldungen gehören zu der Platte, die damals die Nummer
// hatte. Auf dem Pilot-Server tauschten zwei USB-Platten ihre Nummern.
func TestDiskEvents(t *testing.T) {
	paths, raw := twoDisks()
	ago := func(d time.Duration) int64 { return now.Add(-d).UnixMilli() }
	day := 24 * time.Hour
	raw.Arrivals = []rawArrival{ // unsortiert; damals war die USB-Platte Nummer 2
		{ago(2 * day), 1, "A1", usbSize}, {ago(2 * day), 2, "B2", ssdSize},
		{ago(9 * day), 2, "A1", usbSize}, {ago(9 * day), 1, "B2", ssdSize},
	}
	for range 13 {
		raw.Events = append(raw.Events, rawEvent{ago(8 * day), 153, 2})
	}
	raw.Events = append(raw.Events, rawEvent{ago(31 * day), 153, 2}, rawEvent{ago(day), 153, 1}, rawEvent{ago(day), 153, 9})
	d := assessDisks(raw, paths, Disks{}, now)
	if len(d.Disks) != 2 {
		t.Fatalf("Platten: %+v", d.Disks)
	}
	ssd, usb := d.Disks[0], d.Disks[1]
	if usb.Retries != 14 || usb.RetriesWeek != 1 || !usb.LastRetry.Equal(now.Add(-day)) || ssd.Retries != 0 {
		t.Fatalf("Zuordnung: usb %+v, ssd %+v", usb, ssd)
	}
	if usb.Name != "Intenso External USB 3.0" || usb.Bus != "USB" || !slices.Equal(usb.Uses, []string{"Datensicherung", "Sicherung des Servers"}) || len(usb.Paths) != 2 {
		t.Fatalf("Angaben: %+v", usb)
	}
	if ssd.Temperature != nil || ssd.Health != DiskHealthy || ssd.ReadErrors != nil {
		t.Fatalf("0 °C und fehlende Werte: %+v", ssd)
	}
	if got := diskKeys(usb, now); got != "" {
		t.Fatalf("alte Wiederholungen warnen: %s", got)
	}
	if got := d.summary(now); got != "2 Festplatten geprüft; nichts Auffälliges" {
		t.Error(got)
	}

	// Fünf in einer Woche warnen, und nach einer ruhigen Woche nicht mehr.
	for range 4 {
		raw.Events = append(raw.Events, rawEvent{ago(3 * day), 153, 1}) // vor dem letzten Anschließen: die SSD
		raw.Events = append(raw.Events, rawEvent{ago(3 * day), 153, 2})
	}
	usb = assessDisks(raw, paths, Disks{}, now).Disks[1]
	if got := diskKeys(usb, now); usb.RetriesWeek != 5 || got != "retries" {
		t.Fatalf("Woche %d, Befunde %q", usb.RetriesWeek, got)
	}
	if got := diskKeys(usb, now.Add(7*day)); got != "" {
		t.Fatalf("nach einer Woche: %q", got)
	}
}

// TestDiskEventsSerial: Ohne Seriennummer steht im Protokoll „NULL“, bei
// Get-Disk nichts. Die Meldungen zählen trotzdem, auch nach einem Wechsel
// der Nummern.
func TestDiskEventsSerial(t *testing.T) {
	paths, raw := twoDisks()
	raw.Disks[1].Serial, raw.Disks[2].Serial = "", ""
	ago := func(h time.Duration) int64 { return now.Add(-h * time.Hour).UnixMilli() }
	raw.Arrivals = []rawArrival{
		{ago(9), 2, "NULL", usbSize}, {ago(9), 1, "B2", ssdSize},
		{ago(2), 1, "NULL", usbSize}, {ago(2), 2, "B2", ssdSize},
	}
	raw.Events = []rawEvent{{ago(5), 153, 2}, {ago(5), 153, 1}, {ago(1), 153, 1}, {ago(1), 153, 1}}
	d := assessDisks(raw, paths, Disks{}, now).Disks
	if d[1].Retries != 3 || d[0].Retries != 1 {
		t.Fatalf("Zuordnung: usb %d, ssd %d", d[1].Retries, d[0].Retries)
	}

	// Unter der Nummer hing zuletzt eine andere Platte: nicht verwechseln.
	raw.Arrivals = append(raw.Arrivals, rawArrival{ago(0), 1, "C3", 4711})
	if d := assessDisks(raw, paths, Disks{}, now).Disks; d[1].Retries != 0 {
		t.Fatalf("fremde Platte gezählt: %d", d[1].Retries)
	}
}

// TestDiskEventsUnplugged: Abziehen ist kein Schaden. Auf der Test-VM kamen
// dabei je Platte 4 bis 6 Meldungen 51, ein Drittel Sekunde vor dem Ende.
func TestDiskEventsUnplugged(t *testing.T) {
	paths, raw := twoDisks()
	at := now.Add(-time.Hour).UnixMilli()
	raw.Arrivals = []rawArrival{{at - 60000, 1, "A1", usbSize}, {at + 350, 1, "", 0}, {at + 3000, 1, "A1", usbSize}}
	for range 6 {
		raw.Events = append(raw.Events, rawEvent{at, 51, 1})
	}
	// Ohne Abziehen danach, bei der anderen Platte und andere Meldungen zählen.
	raw.Events = append(raw.Events, rawEvent{at - 30000, 51, 1}, rawEvent{at + 5000, 51, 1}, rawEvent{at, 153, 1}, rawEvent{at, 51, 2})
	d := assessDisks(raw, paths, Disks{}, now).Disks
	if d[1].Retries != 3 || d[0].Retries != 1 {
		t.Fatalf("usb %d, ssd %d", d[1].Retries, d[0].Retries)
	}
}

func TestDiskProblems(t *testing.T) {
	paths, raw := twoDisks()
	usb := func(change func(*rawDisk), events []rawEvent, old Disks, at time.Time) Disk {
		r := raw
		r.Disks = slices.Clone(raw.Disks)
		change(&r.Disks[1])
		r.Events = events
		return assessDisks(r, paths, old, at).Disks[1]
	}
	same := func(*rawDisk) {}
	event := func(id int) []rawEvent { return []rawEvent{{now.Add(-time.Hour).UnixMilli(), id, 1}} }
	for _, c := range []struct {
		name string
		d    Disk
		want string
	}{
		{"gesund", usb(same, nil, Disks{}, now), ""},
		{"Warnung", usb(func(r *rawDisk) { r.Health = []int{0, 1} }, nil, Disks{}, now), "bad.health"},
		{"vorhergesagt", usb(same, event(52), Disks{}, now), "bad.health"},
		{"defekter Block", usb(same, event(7), Disks{}, now), "bad.faults"},
		{"gescheitert", usb(same, event(154), Disks{}, now), "bad.faults"},
		{"Lesefehler", usb(func(r *rawDisk) { r.ReadErr = num(3) }, nil, Disks{}, now), "bad.errors"},
		{"heiß", usb(func(r *rawDisk) { r.Temp = num(60) }, nil, Disks{}, now), "hot"},
		{"warme NVMe", usb(func(r *rawDisk) { r.Temp, r.Bus = num(79), 17 }, nil, Disks{}, now), ""},
		{"verbraucht", usb(func(r *rawDisk) { r.Wear = num(90) }, nil, Disks{}, now), "wear"},
	} {
		if got := diskKeys(c.d, now); got != c.want {
			t.Errorf("%s: %q statt %q", c.name, got, c.want)
		}
	}

	// Unveränderte Fehler werden nach 30 Tagen still, neue warnen wieder.
	errs := func(n int64) func(*rawDisk) { return func(r *rawDisk) { r.ReadErr = num(n) } }
	first := usb(errs(3), nil, Disks{}, now)
	later := now.Add(31 * 24 * time.Hour)
	second := usb(errs(3), nil, Disks{Disks: []Disk{first}}, later)
	if got := diskKeys(second, later); got != "" {
		t.Errorf("alte Fehler: %q", got)
	}
	if got := diskKeys(usb(errs(4), nil, Disks{Disks: []Disk{second}}, later), later); got != "bad.errors" {
		t.Errorf("neuer Fehler: %q", got)
	}
}

// TestDiskMissing: Eine abgezogene Platte behält ihren Stand, solange ihr
// Ordner eingetragen ist.
func TestDiskMissing(t *testing.T) {
	paths, raw := twoDisks()
	old := assessDisks(raw, paths, Disks{}, now)
	raw.Disks = slices.Clone(raw.Disks)
	raw.Disks[1] = rawDisk{Error: "weg"}
	raw.Disks[2] = rawDisk{Error: "weg"}
	at := now.Add(24 * time.Hour)
	d := assessDisks(raw, paths, old, at)
	if len(d.Disks) != 2 || !d.Disks[1].Missing || !d.Disks[1].Seen.Equal(now) {
		t.Fatalf("%+v", d.Disks)
	}
	if got := d.summary(at); got != "1 Festplatte geprüft, 1 nicht erreichbar; nichts Auffälliges" {
		t.Error(got)
	}
	raw.Disks = raw.Disks[:1]
	if d := assessDisks(raw, paths[:1], old, at); len(d.Disks) != 1 {
		t.Fatalf("Ordner nicht mehr eingetragen: %+v", d.Disks)
	}
}

// TestDiskProblemsWithoutRepo: Die Befunde kommen auch ohne Repository.
func TestDiskProblemsWithoutRepo(t *testing.T) {
	data := t.TempDir()
	if got, err := DiskPaths(data); err != nil || len(got) != 1 || got[0].Use != "Server" {
		t.Fatalf("Ordner: %+v %v", got, err)
	}
	must(t, writeFile(p(data, DisksFile), []byte(`{"at":"2026-12-31T12:00:00Z","disks":[{"id":"ab","name":"X","uses":["Server"],"health":"defekt"}]}`)))
	ps := Problems(data, now, noName)
	if len(ps) != 1 || ps[0].Key != "disk.bad.health:ab" || !strings.HasPrefix(ps[0].Text, "Festplatte X (Server): ") {
		t.Fatalf("%+v", ps)
	}
	must(t, writeFile(p(data, DisksFile), []byte(`{`)))
	if ps := Problems(data, now, noName); len(ps) != 1 || ps[0].Key != "disks" {
		t.Fatalf("unlesbar: %+v", ps)
	}
	if !networkPath(`\\nas\wf`) || networkPath(`F:\WinFleet`) {
		t.Error("networkPath")
	}
}
