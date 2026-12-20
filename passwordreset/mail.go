package passwordreset

import (
	"crypto/tls"
	"fmt"
	"log"
	"net"
	"net/smtp"
	"os"
	"strconv"
	"strings"
)

// sendResetCode delivers the one-time code.
// MAIL_MODE=log prints the code on the server console so a local app can be tested
// before SMTP is configured. MAIL_MODE=smtp sends a real email.
func sendResetCode(to, username, code string) (string, error) {
	mode := strings.ToLower(strings.TrimSpace(os.Getenv("MAIL_MODE")))
	if mode == "" || mode == "log" || mode == "console" {
		log.Printf("[password-reset] verification code for %s: %s", to, code)
		return "console", nil
	}
	fmt.Println("mail mode is ok")

	host := strings.TrimSpace(os.Getenv("SMTP_HOST"))
	port := strings.TrimSpace(os.Getenv("SMTP_PORT"))
	user := os.Getenv("SMTP_USER")
	pass := os.Getenv("SMTP_PASSWORD")
	from := strings.TrimSpace(os.Getenv("SMTP_FROM"))
	if from == "" {
		from = user
	}
	if host == "" || port == "" || from == "" {
		return "", fmt.Errorf("smtp is not configured")
	}
	if _, err := strconv.Atoi(port); err != nil {
		return "", fmt.Errorf("invalid smtp port")
	}

	name := username
	if strings.TrimSpace(name) == "" {
		name = "there"
	}
	subject := "Your password reset code"
	body := fmt.Sprintf("Hi %s,\r\n\r\nYour password reset code is %s.\r\n\r\nIt expires in 10 minutes. If you didn't ask to reset your password, you can ignore this email.\r\n", name, code)
	msg := strings.Join([]string{
		"From: " + from,
		"To: " + to,
		"Subject: " + subject,
		"MIME-Version: 1.0",
		"Content-Type: text/plain; charset=UTF-8",
		"",
		body,
	}, "\r\n")

	addr := net.JoinHostPort(host, port)
	auth := smtp.PlainAuth("", user, pass, host)

	var client *smtp.Client
	var err error
	if port == "465" {
		conn, dialErr := tls.Dial("tcp", addr, &tls.Config{ServerName: host})
		if dialErr != nil {
			return "", dialErr
		}
		client, err = smtp.NewClient(conn, host)
	} else {
		client, err = smtp.Dial(addr)
	}
	if err != nil {
		return "", err
	}
	defer client.Close()

	if port != "465" {
		if ok, _ := client.Extension("STARTTLS"); ok {
			if err := client.StartTLS(&tls.Config{ServerName: host}); err != nil {
				return "", err
			}
		}
	}
	if user != "" {
		if err := client.Auth(auth); err != nil {
			return "", err
		}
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
