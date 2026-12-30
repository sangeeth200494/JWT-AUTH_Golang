package passwordreset

import "testing"

func TestSendResetCodeRejectsUnknownMode(t *testing.T) {
	t.Setenv("MAIL_MODE", "carrier-pigeon")
	if _, err := sendResetCode("a@example.com", "a", "123456"); err == nil {
		t.Fatal("expected error for unknown MAIL_MODE")
	}
}

func TestSendResetCodeSMTPRequiresCredentials(t *testing.T) {
	t.Setenv("MAIL_MODE", "smtp")
	t.Setenv("SMTP_HOST", "smtp-relay.brevo.com")
	t.Setenv("SMTP_PORT", "587")
	t.Setenv("SMTP_USER", "")
	t.Setenv("SMTP_PASSWORD", "")
	t.Setenv("SMTP_FROM", "sender@example.com")
	if _, err := sendResetCode("a@example.com", "a", "123456"); err == nil {
		t.Fatal("expected error when SMTP credentials are missing")
	}
}

func TestMessageIDDomain(t *testing.T) {
	if got := messageIDDomain("no-reply@example.com"); got != "example.com" {
		t.Fatalf("got %q", got)
	}
	if got := messageIDDomain("broken"); got != "localhost" {
		t.Fatalf("got %q", got)
	}
}
