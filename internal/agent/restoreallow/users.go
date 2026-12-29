package restoreallow

import (
	"fmt"
	"strings"
)

// ParseUsers liest Zuordnungen "alt=neu" von Profilordnern. Der neue muss
// unter profiles stehen; ein altes Profil hat höchstens ein Ziel, und in ein
// neues kommt höchstens ein altes, damit sich nie zwei Nutzer mischen.
func ParseUsers(pairs, profiles []string) (map[string]string, error) {
	out := map[string]string{}
	target := map[string]bool{}
	for _, p := range pairs {
		from, to, ok := strings.Cut(p, "=")
		from, to = strings.ToLower(strings.TrimSpace(from)), strings.TrimSpace(to)
		if !ok || from == "" || to == "" || strings.ContainsAny(from+to, `\/:*?"<>|`) {
			return nil, fmt.Errorf("-user %q: erwartet alt=neu mit den Ordnernamen unter C:\\Users, etwa anna=anna.schmidt", p)
		}
		have := ""
		for _, n := range profiles {
			if strings.EqualFold(n, to) {
				have = n
			}
		}
		if have == "" {
			return nil, fmt.Errorf("-user %q: auf diesem PC gibt es kein Profil %s; der Nutzer muss sich erst einmal anmelden (vorhanden: %s)", p, to, strings.Join(profiles, ", "))
		}
		if _, dup := out[from]; dup || target[have] {
			return nil, fmt.Errorf("-user %q: jedes Profil nur einmal zuordnen", p)
		}
		out[from], target[have] = have, true
	}
	return out, nil
}
