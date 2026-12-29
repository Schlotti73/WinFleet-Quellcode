package auth

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPassword(t *testing.T) {
	ctx := context.Background()
	h, err := HashPassword(ctx, "richtig-langes-Passwort ä")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "$argon2id$v=19$m=65536,t=3,p=2$") {
		t.Errorf("Format: %s", h)
	}
	h2, _ := HashPassword(ctx, "richtig-langes-Passwort ä")
	if h == h2 {
		t.Error("gleicher Hash ohne neues Salz")
	}
	for pw, want := range map[string]bool{"richtig-langes-Passwort ä": true, "richtig-langes-Passwort a": false, "": false} {
		ok, err := VerifyPassword(ctx, h, pw)
		if err != nil || ok != want {
			t.Errorf("%q: %v %v", pw, ok, err)
		}
	}
	if ok, err := VerifyPassword(ctx, "", "irgendwas"); ok || err != nil {
		t.Errorf("unbekanntes Konto: %v %v", ok, err)
	}
	if _, err := VerifyPassword(ctx, "$argon2id$v=19$m=999999999,t=1,p=1$AAAA$AAAA", "x"); err == nil {
		t.Error("überzogene Parameter angenommen")
	}
	if _, err := VerifyPassword(ctx, "md5$abc", "x"); err == nil {
		t.Error("fremdes Format angenommen")
	}
}

func TestPasswordPolicy(t *testing.T) {
	for pw, ok := range map[string]bool{
		"kurz":                   false,
		"genau-zwölf":            false, // 11 Zeichen
		"genau-zwölf!":           true,
		"d.admin.Name":           true,
		strings.Repeat("x", 129): false,
		"  D.Admin.Lang  ":       true,
		"martin.admin":           false, // gleich dem Namen
	} {
		if err := CheckPasswordPolicy("martin.admin", pw); (err == nil) != ok {
			t.Errorf("%q: %v", pw, err)
		}
	}
}

// RFC 6238, Anhang B, SHA-1, Geheimnis "12345678901234567890", 8 Stellen.
func TestTOTPVectors(t *testing.T) {
	secret := []byte("12345678901234567890")
	for unix, want := range map[int64]string{
		59: "94287082", 1111111109: "07081804", 1111111111: "14050471",
		1234567890: "89005924", 2000000000: "69279037", 20000000000: "65353130",
	} {
		if got := code(secret, unix/30, 8); got != want {
			t.Errorf("t=%d: %s, erwartet %s", unix, got, want)
		}
	}
}

func TestVerifyTOTP(t *testing.T) {
	secret, _ := NewTOTPSecret()
	now := time.Unix(1_800_000_015, 0)
	cur := Code(secret, now)
	step, ok := VerifyTOTP(secret, cur[:3]+" "+cur[3:], now, 0)
	if !ok || step != Step(now) {
		t.Fatalf("aktueller Code abgelehnt")
	}
	if _, ok := VerifyTOTP(secret, cur, now, step); ok {
		t.Error("Code ein zweites Mal angenommen")
	}
	prev := Code(secret, now.Add(-30*time.Second))
	if _, ok := VerifyTOTP(secret, prev, now, 0); !ok {
		t.Error("vorheriger Schritt abgelehnt")
	}
	old := Code(secret, now.Add(-90*time.Second))
	if _, ok := VerifyTOTP(secret, old, now, 0); ok && old != cur && old != prev {
		t.Error("Code von vor 90 s angenommen")
	}
	for _, bad := range []string{"", "12345", "1234567", "abcdef"} {
		if _, ok := VerifyTOTP(secret, bad, now, 0); ok {
			t.Errorf("%q angenommen", bad)
		}
	}
	uri := OTPAuthURI("WinFleet", "d.admin", secret)
	if !strings.HasPrefix(uri, "otpauth://totp/WinFleet:d.admin?") || !strings.Contains(uri, "secret="+b32.EncodeToString(secret)) {
		t.Errorf("URI %s", uri)
	}
	if s := SecretText(secret); len(strings.ReplaceAll(s, " ", "")) != 32 {
		t.Errorf("Geheimnis zum Abtippen: %s", s)
	}
}

func TestBox(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", KeyFile)
	b, err := LoadOrCreateKey(path)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := b.Seal([]byte("geheim"), []byte("user:1"))
	if err != nil {
		t.Fatal(err)
	}
	b2, err := LoadOrCreateKey(path)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := b2.Open(sealed, []byte("user:1"))
	if err != nil || string(plain) != "geheim" {
		t.Fatalf("%q %v", plain, err)
	}
	if _, err := b2.Open(sealed, []byte("user:2")); err == nil {
		t.Error("anderer Zweck angenommen")
	}
	sealed[len(sealed)-1] ^= 1
	if _, err := b2.Open(sealed, []byte("user:1")); err == nil {
		t.Error("veränderter Wert angenommen")
	}
}

func TestRecoveryCodes(t *testing.T) {
	codes, err := NewRecoveryCodes()
	if err != nil || len(codes) != RecoveryCodeCount {
		t.Fatal(codes, err)
	}
	seen := map[string]bool{}
	for _, c := range codes {
		if len(c) != 11 || c[5] != '-' || seen[c] {
			t.Errorf("Code %q", c)
		}
		seen[c] = true
	}
	if !bytes.Equal(HashRecoveryCode(codes[0]), HashRecoveryCode(" "+strings.ToUpper(strings.ReplaceAll(codes[0], "-", ""))+" ")) {
		t.Error("Normalisierung")
	}
	if LooksLikeTOTP(codes[0]) {
		t.Error("Wiederherstellungscode als TOTP erkannt")
	}
}

func TestLockout(t *testing.T) {
	for f, want := range map[int]time.Duration{0: 0, 4: 0, 5: time.Minute, 6: 2 * time.Minute, 8: 8 * time.Minute, 11: time.Hour, 50: time.Hour} {
		if got := LockoutAfter(f, FreeFailures); got != want {
			t.Errorf("%d Fehlversuche: %s, erwartet %s", f, got, want)
		}
	}
}
