package manifest

import "strings"

// SafeName ersetzt, was unter Windows kein Dateiname sein kann: Zeichen wie
// : und *, Leerzeichen oder Punkt am Ende, reservierte Namen wie CON.
func SafeName(name string) string {
	out := strings.Map(func(r rune) rune {
		if strings.ContainsRune(`<>:"|?*/\`, r) || r < 0x20 {
			return '_'
		}
		return r
	}, name)
	if t := strings.TrimRight(out, ". "); t != out {
		out = t + strings.Repeat("_", len(out)-len(t))
	}
	base := strings.ToUpper(strings.SplitN(out, ".", 2)[0])
	switch base {
	case "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
		"LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9":
		out = "_" + out
	}
	if out == "" {
		out = "_"
	}
	return out
}
