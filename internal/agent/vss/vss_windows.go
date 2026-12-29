//go:build windows

package vss

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var (
	modVSS       = windows.NewLazySystemDLL("vssapi.dll")
	procCreate   = modVSS.NewProc("CreateVssBackupComponentsInternal")
	procFreeProp = modVSS.NewProc("VssFreeSnapshotPropertiesInternal")
	modOle32     = windows.NewLazySystemDLL("ole32.dll")
	procCoSec    = modOle32.NewProc("CoInitializeSecurity")
	modOleAut    = windows.NewLazySystemDLL("oleaut32.dll")
	procSysFree  = modOleAut.NewProc("SysFreeString")
)

// Werte aus vss.h und vsserror.h.
const (
	ctxBackup      = 0
	btCopy         = 5
	objSnapshotSet = 2
	asyncPending   = 0x00042309
	asyncFinished  = 0x0004230A
	asyncCancelled = 0x0004230B
	rpcTooLate     = 0x80010119

	rpcAuthnLevelPktPrivacy = 6
	rpcImpLevelIdentify     = 2
	eoacDynamicCloaking     = 0x40
)

// Positionen in der Vtable von IVssBackupComponents.
const (
	mRelease               = 2
	mInitializeForBackup   = 5
	mSetBackupState        = 6
	mGatherWriterMetadata  = 9
	mGetWriterMetadataCnt  = 10
	mGetWriterMetadata     = 11
	mFreeWriterMetadata    = 12
	mAddComponent          = 13
	mPrepareForBackup      = 14
	mAbortBackup           = 15
	mGatherWriterStatus    = 16
	mGetWriterStatusCount  = 17
	mFreeWriterStatus      = 18
	mGetWriterStatus       = 19
	mSetBackupSucceeded    = 20
	mBackupComplete        = 27
	mSetContext            = 35
	mStartSnapshotSet      = 36
	mAddToSnapshotSet      = 37
	mDoSnapshotSet         = 38
	mDeleteSnapshots       = 39
	mGetSnapshotProperties = 42
	mIsVolumeSupported     = 44
)

// Positionen in den Vtables von IVssExamineWriterMetadata, IVssWMComponent
// und IVssWMFiledesc, geprüft gegen vsbackup.h aus mingw-w64 (2026-12-23).
const (
	xGetIdentity   = 3
	xGetFileCounts = 4
	xGetComponent  = 7

	cGetComponentInfo  = 3
	cFreeComponentInfo = 4
	cGetFile           = 5
	cGetDatabaseFile   = 6
	cGetDatabaseLog    = 7

	fGetPath = 3
)

// componentInfo ist VSS_COMPONENTINFO.
type componentInfo struct {
	Type                   uint32
	LogicalPath            *uint16
	Name                   *uint16
	Caption                *uint16
	Icon                   *byte
	IconLen                uint32
	RestoreMetadata        uint8
	NotifyOnBackupComplete uint8
	Selectable             uint8
	SelectableForRestore   uint8
	Flags                  uint32
	Files                  uint32
	Databases              uint32
	LogFiles               uint32
	Dependencies           uint32
}

// Positionen in der Vtable von IVssAsync.
const (
	aCancel      = 3
	aQueryStatus = 5
)

// snapshotProp ist VSS_SNAPSHOT_PROP.
type snapshotProp struct {
	SnapshotID     windows.GUID
	SnapshotSetID  windows.GUID
	SnapshotsCount int32
	DeviceObject   *uint16
	OriginalVolume *uint16
	Originating    *uint16
	Service        *uint16
	ExposedName    *uint16
	ExposedPath    *uint16
	ProviderID     windows.GUID
	Attributes     int32
	Created        int64
	Status         int32
}

// obj ist ein COM-Objekt. Aufrufe gehen direkt an syscall.SyscallN, damit
// Zeiger in den Argumenten für die Dauer des Aufrufs gültig bleiben.
type obj struct{ p unsafe.Pointer }

func (o obj) fn(i int) uintptr {
	vtbl := *(*unsafe.Pointer)(o.p)
	return *(*uintptr)(unsafe.Add(vtbl, uintptr(i)*unsafe.Sizeof(uintptr(0))))
}

func (o obj) this() uintptr { return uintptr(o.p) }

func (o obj) release() {
	if o.p != nil {
		syscall.SyscallN(o.fn(mRelease), o.this())
	}
}

func failed(r uintptr) bool { return int32(uint32(r)) < 0 }

func vssErr(op string, r uintptr) error { return &Error{Op: op, HR: uint32(r)} }

// Create erstellt Snapshots der Volumes in einem Satz. Volumes, die VSS
// nicht unterstützt, fehlen im Satz. Der Satz muss mit Close freigegeben
// werden.
func Create(ctx context.Context, volumes []Volume, opt Options) (*Set, error) {
	if len(volumes) == 0 {
		return nil, errors.New("VSS: keine Volumes")
	}
	type result struct {
		set *Set
		err error
	}
	ready := make(chan result, 1)
	done := make(chan bool)
	closed := make(chan error, 1)
	go func() {
		// COM verlangt denselben Thread für Initialisierung und Ende. Der
		// Thread bleibt gesperrt und endet mit der Goroutine.
		runtime.LockOSThread()
		if err := windows.CoInitializeEx(0, windows.COINIT_MULTITHREADED); err != nil {
			ready <- result{nil, fmt.Errorf("VSS: COM: %w", err)}
			return
		}
		defer windows.CoUninitialize()
		if r, _, _ := syscall.SyscallN(procCoSec.Addr(), 0, ^uintptr(0), 0, 0, rpcAuthnLevelPktPrivacy, rpcImpLevelIdentify, 0, eoacDynamicCloaking, 0); failed(r) && uint32(r) != rpcTooLate {
			ready <- result{nil, vssErr("CoInitializeSecurity", r)}
			return
		}
		rq := &requestor{ctx: ctx, opt: opt}
		set, err := rq.create(volumes)
		if err != nil {
			rq.abort()
			ready <- result{nil, err}
			return
		}
		ready <- result{set, nil}
		ok := <-done
		closed <- rq.finish(ok)
	}()
	res := <-ready
	if res.err != nil {
		return nil, res.err
	}
	res.set.close = func(ok bool) error {
		done <- ok
		return <-closed
	}
	return res.set, nil
}

type requestor struct {
	ctx      context.Context
	bc       obj
	setID    windows.GUID
	started  bool // Snapshot-Satz begonnen
	snapshot bool // Snapshots erstellt
	opt      Options
	added    []addedComponent
}

// addedComponent ist eine ausgewählte Komponente mit ihrem Writer.
type addedComponent struct {
	instance, writer windows.GUID
	component
}

func (r *requestor) create(volumes []Volume) (*Set, error) {
	var bc unsafe.Pointer
	if err := procCreate.Find(); err != nil {
		return nil, fmt.Errorf("VSS: %w", err)
	}
	if hr, _, _ := syscall.SyscallN(procCreate.Addr(), uintptr(unsafe.Pointer(&bc))); failed(hr) {
		return nil, vssErr("CreateVssBackupComponents", hr)
	}
	r.bc = obj{bc}
	if hr, _, _ := syscall.SyscallN(r.bc.fn(mInitializeForBackup), r.bc.this(), 0); failed(hr) {
		return nil, vssErr("InitializeForBackup", hr)
	}
	if hr, _, _ := syscall.SyscallN(r.bc.fn(mSetContext), r.bc.this(), ctxBackup); failed(hr) {
		return nil, vssErr("SetContext", hr)
	}
	if hr, _, _ := syscall.SyscallN(r.bc.fn(mSetBackupState), r.bc.this(), b2u(r.opt.Select), 0, btCopy, 0); failed(hr) {
		return nil, vssErr("SetBackupState", hr)
	}
	if err := r.async("GatherWriterMetadata", mGatherWriterMetadata); err != nil {
		return nil, err
	}
	set := &Set{}
	var found []writerComponents
	if r.opt.Select {
		var err error
		if found, err = r.metadata(); err != nil {
			return nil, err
		}
	}
	syscall.SyscallN(r.bc.fn(mFreeWriterMetadata), r.bc.this())

	var zero windows.GUID
	var use []Volume
	for _, v := range volumes {
		name, err := windows.UTF16PtrFromString(v.Name)
		if err != nil {
			return nil, err
		}
		var ok int32
		hr, _, _ := syscall.SyscallN(r.bc.fn(mIsVolumeSupported), r.bc.this(), uintptr(unsafe.Pointer(&zero)),
			uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(&ok)))
		if !failed(hr) && ok != 0 {
			use = append(use, v)
		}
	}
	if len(use) == 0 {
		return nil, errors.New("VSS: kein Volume wird unterstützt")
	}
	if hr, _, _ := syscall.SyscallN(r.bc.fn(mStartSnapshotSet), r.bc.this(), uintptr(unsafe.Pointer(&r.setID))); failed(hr) {
		return nil, vssErr("StartSnapshotSet", hr)
	}
	r.started = true
	ids := make([]windows.GUID, len(use))
	for i, v := range use {
		name, _ := windows.UTF16PtrFromString(v.Name)
		hr, _, _ := syscall.SyscallN(r.bc.fn(mAddToSnapshotSet), r.bc.this(), uintptr(unsafe.Pointer(name)),
			uintptr(unsafe.Pointer(&zero)), uintptr(unsafe.Pointer(&ids[i])))
		if failed(hr) {
			return nil, fmt.Errorf("%w (%s)", vssErr("AddToSnapshotSet", hr), v.Name)
		}
	}
	if r.opt.Select {
		if err := r.addComponents(set, found, use); err != nil {
			return nil, err
		}
	}
	if err := r.async("PrepareForBackup", mPrepareForBackup); err != nil {
		return nil, err
	}
	if err := r.async("DoSnapshotSet", mDoSnapshotSet); err != nil {
		return nil, err
	}
	r.snapshot = true
	set.ID, set.Created = strings.ToLower(strings.Trim(r.setID.String(), "{}")), time.Now()
	writers, err := r.writers()
	if err != nil {
		return nil, err
	}
	set.Writers = writers
	for i, v := range use {
		var p snapshotProp
		hr, _, _ := syscall.SyscallN(r.bc.fn(mGetSnapshotProperties), r.bc.this(), uintptr(unsafe.Pointer(&ids[i])), uintptr(unsafe.Pointer(&p)))
		if failed(hr) {
			return nil, vssErr("GetSnapshotProperties", hr)
		}
		dev := windows.UTF16PtrToString(p.DeviceObject)
		if p.Created != 0 {
			set.Created = time.Unix(0, (p.Created-116444736000000000)*100)
		}
		syscall.SyscallN(procFreeProp.Addr(), uintptr(unsafe.Pointer(&p)))
		if !strings.HasPrefix(dev, `\\?\GLOBALROOT\Device\`) {
			return nil, fmt.Errorf("VSS: unerwarteter Pfad des Snapshots %q", dev)
		}
		set.Snapshots = append(set.Snapshots, Snapshot{Volume: v, Device: dev})
	}
	return set, nil
}

// async ruft eine Methode, die IVssAsync liefert, und wartet auf ihr Ende.
// Wird ctx beendet, bricht sie den Vorgang ab und wartet höchstens 60
// Sekunden auf die Bestätigung.
func (r *requestor) async(op string, method int) error {
	var a unsafe.Pointer
	if hr, _, _ := syscall.SyscallN(r.bc.fn(method), r.bc.this(), uintptr(unsafe.Pointer(&a))); failed(hr) {
		return vssErr(op, hr)
	}
	as := obj{a}
	defer as.release()
	var cancelled time.Time
	for {
		var status, reserved int32
		if hr, _, _ := syscall.SyscallN(as.fn(aQueryStatus), as.this(), uintptr(unsafe.Pointer(&status)), uintptr(unsafe.Pointer(&reserved))); failed(hr) {
			return vssErr(op+" (Status)", hr)
		}
		switch s := uint32(status); {
		case s == asyncFinished || (int32(s) >= 0 && s != asyncPending && s != asyncCancelled):
			return nil
		case s == asyncCancelled:
			return fmt.Errorf("VSS %s abgebrochen: %w", op, context.Cause(r.ctx))
		case int32(s) < 0:
			return &Error{Op: op, HR: s}
		}
		if r.ctx.Err() != nil {
			if cancelled.IsZero() {
				cancelled = time.Now()
				syscall.SyscallN(as.fn(aCancel), as.this())
			} else if time.Since(cancelled) > time.Minute {
				return fmt.Errorf("VSS %s: Abbruch nicht bestätigt: %w", op, r.ctx.Err())
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// writers liest den Zustand aller Writer.
func (r *requestor) writers() ([]Writer, error) {
	if err := r.async("GatherWriterStatus", mGatherWriterStatus); err != nil {
		return nil, err
	}
	defer syscall.SyscallN(r.bc.fn(mFreeWriterStatus), r.bc.this())
	var n uint32
	if hr, _, _ := syscall.SyscallN(r.bc.fn(mGetWriterStatusCount), r.bc.this(), uintptr(unsafe.Pointer(&n))); failed(hr) {
		return nil, vssErr("GetWriterStatusCount", hr)
	}
	out := make([]Writer, 0, n)
	for i := uint32(0); i < n; i++ {
		var inst, id windows.GUID
		var name *uint16
		var state uint32
		var fail uint32
		hr, _, _ := syscall.SyscallN(r.bc.fn(mGetWriterStatus), r.bc.this(), uintptr(i), uintptr(unsafe.Pointer(&inst)),
			uintptr(unsafe.Pointer(&id)), uintptr(unsafe.Pointer(&name)), uintptr(unsafe.Pointer(&state)), uintptr(unsafe.Pointer(&fail)))
		if failed(hr) {
			return nil, vssErr("GetWriterStatus", hr)
		}
		w := Writer{ID: strings.ToLower(strings.Trim(id.String(), "{}")), State: stateName(state)}
		if name != nil {
			w.Name = windows.UTF16PtrToString(name)
			syscall.SyscallN(procSysFree.Addr(), uintptr(unsafe.Pointer(name)))
		}
		if int32(fail) < 0 {
			w.Failure = fmt.Sprintf("0x%08X", fail)
		}
		out = append(out, w)
	}
	return out, nil
}

func b2u(b bool) uintptr {
	if b {
		return 1
	}
	return 0
}

func guidText(g windows.GUID) string { return strings.ToLower(strings.Trim(g.String(), "{}")) }

// takeBSTR liest eine Zeichenkette von COM und gibt sie frei.
func takeBSTR(p *uint16) string {
	if p == nil {
		return ""
	}
	s := windows.UTF16PtrToString(p)
	syscall.SyscallN(procSysFree.Addr(), uintptr(unsafe.Pointer(p)))
	return s
}

// writerComponents sind die Komponenten eines Writers.
type writerComponents struct {
	instance, writer windows.GUID
	name             string
	components       []component
}

// metadata liest die Komponenten aller Writer.
func (r *requestor) metadata() ([]writerComponents, error) {
	var n uint32
	if hr, _, _ := syscall.SyscallN(r.bc.fn(mGetWriterMetadataCnt), r.bc.this(), uintptr(unsafe.Pointer(&n))); failed(hr) {
		return nil, vssErr("GetWriterMetadataCount", hr)
	}
	var out []writerComponents
	for i := uint32(0); i < n; i++ {
		w, err := r.writerMetadata(i)
		if err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, nil
}

func (r *requestor) writerMetadata(i uint32) (writerComponents, error) {
	var w writerComponents
	var inst windows.GUID
	var p unsafe.Pointer
	if hr, _, _ := syscall.SyscallN(r.bc.fn(mGetWriterMetadata), r.bc.this(), uintptr(i), uintptr(unsafe.Pointer(&inst)), uintptr(unsafe.Pointer(&p))); failed(hr) {
		return w, vssErr("GetWriterMetadata", hr)
	}
	md := obj{p}
	defer md.release()
	var name *uint16
	var usage, source uint32
	if hr, _, _ := syscall.SyscallN(md.fn(xGetIdentity), md.this(), uintptr(unsafe.Pointer(&w.instance)), uintptr(unsafe.Pointer(&w.writer)),
		uintptr(unsafe.Pointer(&name)), uintptr(unsafe.Pointer(&usage)), uintptr(unsafe.Pointer(&source))); failed(hr) {
		return w, vssErr("GetIdentity", hr)
	}
	w.name = takeBSTR(name)
	var incl, excl, comps uint32
	if hr, _, _ := syscall.SyscallN(md.fn(xGetFileCounts), md.this(), uintptr(unsafe.Pointer(&incl)), uintptr(unsafe.Pointer(&excl)), uintptr(unsafe.Pointer(&comps))); failed(hr) {
		return w, vssErr("GetFileCounts", hr)
	}
	for k := uint32(0); k < comps; k++ {
		c, err := readComponent(md, k)
		if err != nil {
			return w, fmt.Errorf("%w (%s)", err, w.name)
		}
		c.writer = guidText(w.writer)
		w.components = append(w.components, c)
	}
	return w, nil
}

func readComponent(md obj, i uint32) (component, error) {
	var c component
	var p unsafe.Pointer
	if hr, _, _ := syscall.SyscallN(md.fn(xGetComponent), md.this(), uintptr(i), uintptr(unsafe.Pointer(&p))); failed(hr) {
		return c, vssErr("GetComponent", hr)
	}
	co := obj{p}
	defer co.release()
	var info *componentInfo
	if hr, _, _ := syscall.SyscallN(co.fn(cGetComponentInfo), co.this(), uintptr(unsafe.Pointer(&info))); failed(hr) || info == nil {
		return c, vssErr("GetComponentInfo", hr)
	}
	// FreeComponentInfo gibt auch die Texte frei.
	defer syscall.SyscallN(co.fn(cFreeComponentInfo), co.this(), uintptr(unsafe.Pointer(info)))
	text := func(p *uint16) string {
		if p == nil {
			return ""
		}
		return windows.UTF16PtrToString(p)
	}
	c.typ, c.logicalPath, c.name, c.caption, c.selectable = info.Type, text(info.LogicalPath), text(info.Name), text(info.Caption), info.Selectable != 0
	seen := map[string]bool{}
	for _, l := range []struct {
		n      uint32
		method int
	}{{info.Files, cGetFile}, {info.Databases, cGetDatabaseFile}, {info.LogFiles, cGetDatabaseLog}} {
		for k := uint32(0); k < l.n; k++ {
			var fp unsafe.Pointer
			if hr, _, _ := syscall.SyscallN(co.fn(l.method), co.this(), uintptr(k), uintptr(unsafe.Pointer(&fp))); failed(hr) {
				return c, vssErr("GetFile", hr)
			}
			fd := obj{fp}
			var path *uint16
			hr, _, _ := syscall.SyscallN(fd.fn(fGetPath), fd.this(), uintptr(unsafe.Pointer(&path)))
			fd.release()
			if failed(hr) {
				return c, vssErr("GetPath", hr)
			}
			s := takeBSTR(path)
			if ex, err := registry.ExpandString(s); err == nil {
				s = ex
			}
			if s != "" && !seen[strings.ToLower(s)] {
				seen[strings.ToLower(s)] = true
				c.paths = append(c.paths, s)
			}
		}
	}
	return c, nil
}

// addComponents wählt die Komponenten aus und meldet sie an.
func (r *requestor) addComponents(set *Set, found []writerComponents, use []Volume) error {
	set.Selected = map[string]string{}
	for _, w := range found {
		if guidText(w.writer) == writerHyperV {
			set.HyperVWriter = true
		}
		for _, c := range selectComponents(w.components, use, r.opt.VMs) {
			a := addedComponent{instance: w.instance, writer: w.writer, component: c}
			if err := r.component(mAddComponent, "AddComponent", &a); err != nil {
				return fmt.Errorf("%w (%s, %s)", err, w.name, c.full())
			}
			r.added = append(r.added, a)
			if c.writer == writerHyperV {
				set.Selected[strings.ToLower(strings.Trim(c.name, "{}"))] = c.caption
			}
		}
	}
	return nil
}

// component ruft AddComponent oder SetBackupSucceeded (dann mit extra) auf.
// Die GUIDs gehen als Zeiger: So übergibt x64 Strukturen über 8 Byte.
func (r *requestor) component(method int, op string, a *addedComponent, extra ...uintptr) error {
	name, err := windows.UTF16PtrFromString(a.name)
	if err != nil {
		return err
	}
	var lp *uint16
	if a.logicalPath != "" {
		if lp, err = windows.UTF16PtrFromString(a.logicalPath); err != nil {
			return err
		}
	}
	var succeeded uintptr
	if len(extra) > 0 {
		succeeded = extra[0]
	}
	hr, _, _ := syscall.SyscallN(r.bc.fn(method), r.bc.this(), uintptr(unsafe.Pointer(&a.instance)), uintptr(unsafe.Pointer(&a.writer)),
		uintptr(a.typ), uintptr(unsafe.Pointer(lp)), uintptr(unsafe.Pointer(name)), succeeded)
	if failed(hr) {
		return vssErr(op, hr)
	}
	return nil
}

// finish meldet das Ende an die Writer und löscht die Snapshots.
func (r *requestor) finish(ok bool) error {
	defer r.bc.release()
	for i := range r.added {
		r.component(mSetBackupSucceeded, "SetBackupSucceeded", &r.added[i], b2u(ok))
	}
	err := r.async("BackupComplete", mBackupComplete)
	if derr := r.deleteSet(); derr != nil && err == nil {
		err = derr
	}
	return err
}

func (r *requestor) deleteSet() error {
	var n int32
	var nondel windows.GUID
	hr, _, _ := syscall.SyscallN(r.bc.fn(mDeleteSnapshots), r.bc.this(), uintptr(unsafe.Pointer(&r.setID)), objSnapshotSet, 1,
		uintptr(unsafe.Pointer(&n)), uintptr(unsafe.Pointer(&nondel)))
	if failed(hr) {
		return vssErr("DeleteSnapshots", hr)
	}
	return nil
}

// abort räumt nach einem Fehler auf.
func (r *requestor) abort() {
	if r.bc.p == nil {
		return
	}
	if r.started {
		syscall.SyscallN(r.bc.fn(mAbortBackup), r.bc.this())
	}
	if r.snapshot {
		r.deleteSet()
	}
	r.bc.release()
	r.bc.p = nil
}
