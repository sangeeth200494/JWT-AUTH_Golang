package passwordreset

import (
	"os"
	"strings"
	"testing"
)

func init() {
	if os.Getenv("JWT_SECRET") == "" {
		_ = os.Setenv("JWT_SECRET", "test-secret-key-1234567890-reset-testing")
	}
}

func TestNormalizeEmail(t *testing.T) {
	valid := []struct {
		in   string
		want string
	}{
		{"  Alice@Example.COM  ", "alice@example.com"},
		{"user+tag@domain.co", "user+tag@domain.co"},
	}
	for _, tc := range valid {
		got, err := normalizeEmail(tc.in)
		if err != nil {
			t.Fatalf("normalizeEmail(%q) unexpected error: %v", tc.in, err)
		}
		if got != tc.want {
			t.Fatalf("normalizeEmail(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	invalid := []string{
		"",
		"not-an-email",
		"Name <alice@example.com>",
		"alice@example.com\r\nBcc:evil@example.com",
		"alice @example.com",
	}
	for _, in := range invalid {
		if _, err := normalizeEmail(in); err == nil {
			t.Fatalf("normalizeEmail(%q) expected error, got nil", in)
		}
	}
}

func TestPasswordProblem(t *testing.T) {
	if msg := passwordProblem("short1"); msg == "" {
		t.Fatal("expected error for short password")
	}
	if msg := passwordProblem("onlyletters"); msg == "" {
		t.Fatal("expected error for password missing number")
	}
	if msg := passwordProblem("1234567890"); msg == "" {
		t.Fatal("expected error for password missing letter")
	}
	if msg := passwordProblem(strings.Repeat("a1", 40)); msg == "" {
		t.Fatal("expected error for password > 72 bytes")
	}
	if msg := passwordProblem("ValidPass123"); msg != "" {
		t.Fatalf("expected valid password, got error: %s", msg)
	}
}

func TestCodeAndTokenGeneration(t *testing.T) {
	code, err := newCode()
	if err != nil {
		t.Fatalf("newCode error: %v", err)
	}
	if len(code) != 6 || !digitsOnly(code) {
		t.Fatalf("expected 6-digit numeric code, got %q", code)
	}

	tok, err := newToken()
	if err != nil {
		t.Fatalf("newToken error: %v", err)
	}
	if len(tok) != 64 {
		t.Fatalf("expected 64-char hex token, got length %d", len(tok))
	}
}

func TestHashSecretAndConstantTimeCompare(t *testing.T) {
	h1 := hashSecret("123456")
	h2 := hashSecret("123456")
	h3 := hashSecret("654321")
	if !hashesEqual(h1, h2) {
		t.Fatal("expected identical hashes to compare equal")
	}
	if hashesEqual(h1, h3) {
		t.Fatal("expected different hashes to compare unequal")
	}
}

func TestMaskEmailAndCRLFCheck(t *testing.T) {
	if got := maskEmail("alice@example.com"); got != "a•••@example.com" {
		t.Fatalf("maskEmail got %q", got)
	}
	if !containsCRLF("bad\r\nvalue") {
		t.Fatal("expected CRLF detection")
	}
	if containsCRLF("clean value") {
		t.Fatal("unexpected CRLF match")
	}
}

func TestSendResetCodeLogMode(t *testing.T) {
	prev := os.Getenv("MAIL_MODE")
	defer os.Setenv("MAIL_MODE", prev)
	_ = os.Setenv("MAIL_MODE", "log")

	delivery, err := sendResetCode("alice@example.com", "alice", "123456")
	if err != nil {
		t.Fatalf("sendResetCode log mode error: %v", err)
	}
	if delivery != "console" {
		t.Fatalf("expected console delivery, got %q", delivery)
	}
}
