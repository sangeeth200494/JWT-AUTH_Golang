package passwordreset

import (
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"html"
	"log"
	"net"
	"net/smtp"
	"os"
	"strconv"
	"strings"
	"time"
)

// sendResetCode delivers the one-time code.
// MAIL_MODE=log prints the code on the server console so a local app can be tested
// before SMTP is configured. MAIL_MODE=smtp sends a real email.
func sendResetCode(to, username, code string) (string, error) {
	if containsCRLF(to) || containsCRLF(username) {
		return "", fmt.Errorf("invalid characters in recipient fields")
	}

	mode := strings.ToLower(strings.TrimSpace(os.Getenv("MAIL_MODE")))
	if mode == "" || mode == "log" || mode == "console" {
		log.Printf("[password-reset] verification code for %s: %s", to, code)
		return "console", nil
	}
	if mode != "smtp" {
		return "", fmt.Errorf("unknown MAIL_MODE %q (use log or smtp)", mode)
	}

	host := strings.TrimSpace(os.Getenv("SMTP_HOST"))
	port := strings.TrimSpace(os.Getenv("SMTP_PORT"))
	user := os.Getenv("SMTP_USER")
	pass := os.Getenv("SMTP_PASSWORD")
	from := strings.TrimSpace(os.Getenv("SMTP_FROM"))
	if from == "" {
		from = user
	}
	if host == "" || port == "" || from == "" || user == "" || pass == "" {
		return "", fmt.Errorf("smtp is not configured (SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASSWORD, SMTP_FROM)")
	}
	if containsCRLF(from) {
		return "", fmt.Errorf("invalid SMTP_FROM header value")
	}
	if _, err := strconv.Atoi(port); err != nil {
		return "", fmt.Errorf("invalid smtp port")
	}

	name := strings.TrimSpace(username)
	if name == "" {
		name = "there"
	}
	subject := "Your password reset code"
	boundary := randomBoundary()

	plainBody := fmt.Sprintf(
		"Hi %s,\r\n\r\nYour password reset verification code is: %s\r\n\r\nThis code expires in 10 minutes. If you didn't request a password reset, you can safely ignore this email.\r\n",
		name, code,
	)

	htmlBody := fmt.Sprintf(
		`<!DOCTYPE html><html><body style="font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;background:#f4f4f5;padding:32px 16px;color:#18181b;">`+
			`<div style="max-width:440px;margin:0 auto;background:#ffffff;border:1px solid #e4e4e7;border-radius:10px;padding:32px;">`+
			`<h2 style="margin:0 0 12px;font-size:18px;font-weight:600;color:#09090b;">Password reset code</h2>`+
			`<p style="margin:0 0 20px;font-size:14px;line-height:1.5;color:#52525b;">Hi %s, use the verification code below to reset your password. It expires in 10 minutes.</p>`+
			`<div style="font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:28px;font-weight:700;letter-spacing:6px;text-align:center;background:#fafafa;border:1px solid #e4e4e7;border-radius:8px;padding:16px;margin:0 0 20px;color:#09090b;">%s</div>`+
			`<p style="margin:0;font-size:12px;line-height:1.5;color:#71717a;">If you didn't request this, you can safely ignore this email.</p>`+
			`</div></body></html>`,
		html.EscapeString(name),
		html.EscapeString(code),
	)

	msg := strings.Join([]string{
		"From: " + from,
		"To: " + to,
		"Subject: " + subject,
		"Date: " + time.Now().UTC().Format(time.RFC1123Z),
		"Message-ID: <" + randomBoundary() + "@" + messageIDDomain(from) + ">",
		"MIME-Version: 1.0",
		fmt.Sprintf("Content-Type: multipart/alternative; boundary=%q", boundary),
		"",
		"--" + boundary,
		"Content-Type: text/plain; charset=UTF-8",
		"Content-Transfer-Encoding: 8bit",
		"",
		plainBody,
		"--" + boundary,
		"Content-Type: text/html; charset=UTF-8",
		"Content-Transfer-Encoding: 8bit",
		"",
		htmlBody,
		"--" + boundary + "--",
		"",
	}, "\r\n")

	addr := net.JoinHostPort(host, port)
	auth := smtp.PlainAuth("", user, pass, host)

	// Hard timeouts: a slow mail server must never hang a request.
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	tlsConfig := &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
	var conn net.Conn
	var err error
	if port == "465" {
		conn, err = tls.DialWithDialer(dialer, "tcp", addr, tlsConfig)
	} else {
		conn, err = dialer.Dial("tcp", addr)
	}
	if err != nil {
		return "", err
	}
	conn.SetDeadline(time.Now().Add(30 * time.Second))
	client, err := smtp.NewClient(conn, host)
	if err != nil {
		conn.Close()
		return "", err
	}
	defer client.Close()

	if port != "465" {
		// TLS is mandatory: never send credentials or codes in plain text.
		if ok, _ := client.Extension("STARTTLS"); !ok {
			return "", fmt.Errorf("smtp server does not support STARTTLS; refusing plain-text send")
		}
		if err := client.StartTLS(tlsConfig); err != nil {
			return "", err
		}
	}
	if err := client.Auth(auth); err != nil {
		return "", err
	}
	if err := client.Mail(from); err != nil {
		return "", err
	}
	if err := client.Rcpt(to); err != nil {
		return "", err
	}
	writer, err := client.Data()
	if err != nil {
		return "", err
	}
	if _, err := writer.Write([]byte(msg)); err != nil {
		return "", err
	}
	if err := writer.Close(); err != nil {
		return "", err
	}
	return "email", client.Quit()
}

func containsCRLF(s string) bool {
	return strings.ContainsAny(s, "\r\n")
}

func randomBoundary() string {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		return "jwt-auth-reset-boundary"
	}
	return "boundary-" + hex.EncodeToString(b)
}

func messageIDDomain(from string) string {
	if i := strings.LastIndex(from, "@"); i >= 0 && i < len(from)-1 {
		return from[i+1:]
	}
	return "localhost"
}
