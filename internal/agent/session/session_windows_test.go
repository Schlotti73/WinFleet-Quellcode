package session

import "testing"

// Auf dem Entwicklungsrechner ist der Testende angemeldet.
func TestLoggedOn(t *testing.T) {
	users, err := LoggedOn()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("angemeldet: %v", users)
	if len(users) == 0 {
		t.Skip("niemand angemeldet (etwa als Dienst in einer CI)")
	}
}
