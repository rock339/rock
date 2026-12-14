package auth

import (
	"strings"
	"testing"
	"time"
)

func TestPasswordHashRoundTrip(t *testing.T) {
	h, err := HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "$argon2id$") {
		t.Fatalf("hash = %q", h)
	}
	if !VerifyPassword(h, "correct horse battery staple") {
		t.Fatal("valid password rejected")
	}
	if VerifyPassword(h, "wrong password") {
		t.Fatal("wrong password accepted")
	}
	if VerifyPassword(h, "") {
		t.Fatal("empty password accepted")
	}
	if VerifyPassword("garbage", "correct horse battery staple") {
		t.Fatal("malformed hash accepted")
	}
	if VerifyPassword("$argon2i$v=19$m=1,t=1,p=1$aaaa$bbbb", "x") {
		t.Fatal("argon2i accepted")
	}
}

// TestVerifyPasswordRejectsOversizedInput guards the unauthenticated login
// path: a multi-megabyte password must be refused before argon2id allocates
// 64 MiB and burns CPU.
func TestVerifyPasswordRejectsOversizedInput(t *testing.T) {
	h, err := HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	huge := strings.Repeat("a", 4<<20)
	start := time.Now()
	if VerifyPassword(h, huge) {
		t.Fatal("oversized password accepted")
	}
	if elapsed := time.Since(start); elapsed > 50*time.Millisecond {
		t.Fatalf("oversized password was hashed (%s)", elapsed)
	}
	if err := ValidatePassword(huge); err == nil {
		t.Fatal("oversized password passed validation")
	}
}

func TestPasswordPolicy(t *testing.T) {
	if err := ValidatePassword("short"); err == nil {
		t.Fatal("short password accepted")
	}
	if err := ValidatePassword("long enough"); err != nil {
		t.Fatal(err)
	}
	if err := ValidatePassword("bad\x00password"); err == nil {
		t.Fatal("NUL accepted")
	}
}

func TestTokensAreUniqueAndHashed(t *testing.T) {
	a, err := RandomToken(32)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := RandomToken(32)
	if a == b || len(a) < 40 {
		t.Fatalf("tokens = %q %q", a, b)
	}
	if HashToken(a) == a || len(HashToken(a)) != 64 {
		t.Fatalf("hash = %q", HashToken(a))
	}
	if HashToken(a) != HashToken(a) {
		t.Fatal("hash is not deterministic")
	}
	s, err := NewSessionSecret()
	if err != nil {
		t.Fatal(err)
	}
	if s.ID == "" || s.Token == "" || s.CSRF == "" || s.Token == s.CSRF {
		t.Fatalf("secret = %+v", s)
	}
}

func TestRecoveryCode(t *testing.T) {
	c, err := NewRecoveryCode()
	if err != nil {
		t.Fatal(err)
	}
	if len(c) != 19 || strings.Count(c, "-") != 3 {
		t.Fatalf("code = %q", c)
	}
	n := NormalizeRecoveryCode(strings.ToLower(strings.ReplaceAll(c, "-", " ")))
	if strings.Contains(n, "-") || n != strings.ReplaceAll(c, "-", "") {
		t.Fatalf("normalized = %q from %q", n, c)
	}
	h, err := HashPassword(n)
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyPassword(h, NormalizeRecoveryCode(c)) {
		t.Fatal("round trip failed")
	}
}
