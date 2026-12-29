package vss

import (
	"slices"
	"testing"
)

var testVols = []Volume{
	{Name: `\\?\Volume{c}\`, GUID: "c", Label: "C:", Paths: []string{`C:\`}},
	{Name: `\\?\Volume{d}\`, GUID: "d", Label: "D:", Paths: []string{`D:\`, `C:\Daten\`}},
}

func names(l []component) []string {
	var out []string
	for _, c := range l {
		out = append(out, c.full())
	}
	return out
}

func TestSelectComponents(t *testing.T) {
	const sql = "sql"
	for name, c := range map[string]struct {
		all  []component
		vms  []string
		want []string
	}{
		"einfach":         {[]component{{writer: "reg", name: "Registry", paths: []string{`C:\Windows\System32\config`}}}, nil, []string{"registry"}},
		"fremdes Volume":  {[]component{{writer: "x", name: "a", paths: []string{`E:\x`}}, {writer: "x", name: "b", paths: []string{`\\srv\x`}}}, nil, nil},
		"Eltern genuegen": {[]component{{writer: sql, name: "srv", selectable: true}, {writer: sql, logicalPath: "srv", name: "db1", selectable: true}}, nil, []string{"srv"}},
		"Kind auf E": {[]component{{writer: sql, name: "srv"}, {writer: sql, logicalPath: "srv", name: "db1", selectable: true, paths: []string{`D:\db`}},
			{writer: sql, logicalPath: "srv", name: "db2", selectable: true, paths: []string{`E:\db`}}}, nil, []string{`srv\db1`}},
		"nicht waehlbares Kind": {[]component{{writer: sql, name: "srv", paths: []string{`E:\x`}}, {writer: sql, logicalPath: "srv", name: "db1"}}, nil, nil},
		"asr":                   {[]component{{writer: writerASR, name: "ASR"}}, nil, nil},
		"nur gewaehlte VMs": {[]component{{writer: writerHyperV, name: "AAAA", selectable: true, paths: []string{`C:\Daten\vm`}},
			{writer: writerHyperV, name: "BBBB", selectable: true}, {writer: writerHyperV, name: "Host Component", selectable: true}}, []string{"aaaa"}, []string{"aaaa"}},
	} {
		if got := names(selectComponents(c.all, testVols, c.vms)); !slices.Equal(got, c.want) {
			t.Errorf("%s: %q, erwartet %q", name, got, c.want)
		}
	}
}

func TestLocate(t *testing.T) {
	for _, c := range []struct{ path, guid, rel string }{
		{`C:\VMs\a.vhdx`, "c", `VMs\a.vhdx`},
		{`c:\daten\VMs\a.vhdx`, "d", `VMs\a.vhdx`},
		{`C:\Daten`, "d", ""},
		{`C:\Datenbank\x`, "c", `Datenbank\x`},
		{`\\?\D:\x\`, "d", "x"},
		{`\\?\Volume{D}\x`, "d", "x"},
		{`\\srv\share\a.vhdx`, "", ""},
		{`E:\x`, "", ""},
	} {
		v, rel, ok := Locate(c.path, testVols)
		if ok != (c.guid != "") || (ok && (v.GUID != c.guid || rel != c.rel)) {
			t.Errorf("%s: %s %q %v", c.path, v.GUID, rel, ok)
		}
	}
}
