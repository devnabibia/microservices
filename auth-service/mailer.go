package main

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/smtp"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

const smtpTimeout = 10 * time.Second

type Mailer struct {
	host    string
	port    string
	from    string
	user    string
	pass    string
	baseURL string
}

func NewMailerFromEnv() *Mailer {
	port := strings.TrimSpace(os.Getenv("SMTP_PORT"))
	if port == "" {
		port = "587"
	}
	return &Mailer{
		host:    strings.TrimSpace(os.Getenv("SMTP_HOST")),
		port:    port,
		from:    strings.TrimSpace(os.Getenv("SMTP_FROM")),
		user:    os.Getenv("SMTP_USERNAME"),
		pass:    os.Getenv("SMTP_PASSWORD"),
		baseURL: strings.TrimRight(strings.TrimSpace(os.Getenv("APP_PUBLIC_URL")), "/"),
	}
}

func validPublicURL(raw string) bool {
	parsed, err := url.ParseRequestURI(raw)
	if err != nil || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return false
	}
	if parsed.Scheme == "https" {
		return true
	}
	if parsed.Scheme != "http" {
		return false
	}
	host := strings.ToLower(parsed.Hostname())
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

func (m *Mailer) Configured() bool {
	if m == nil || m.host == "" || m.from == "" || !validPublicURL(m.baseURL) {
		return false
	}
	port, err := strconv.Atoi(m.port)
	return err == nil && port > 0 && port < 65536
}

func (m *Mailer) send(to, subject, body string) error {
	if !m.Configured() {
		return fmt.Errorf("SMTP_HOST, SMTP_FROM, and a valid APP_PUBLIC_URL must be configured")
	}
	if strings.ContainsAny(to+m.from+subject, "\r\n") {
		return fmt.Errorf("invalid email header")
	}

	dialer := net.Dialer{Timeout: smtpTimeout}
	conn, err := dialer.Dial("tcp", net.JoinHostPort(m.host, m.port))
	if err != nil {
		return fmt.Errorf("connect to SMTP server: %w", err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(smtpTimeout)); err != nil {
		return fmt.Errorf("set SMTP deadline: %w", err)
	}

	client, err := smtp.NewClient(conn, m.host)
	if err != nil {
		return fmt.Errorf("initialize SMTP client: %w", err)
	}
	defer client.Close()

	if ok, _ := client.Extension("STARTTLS"); !ok {
		return fmt.Errorf("SMTP server must support STARTTLS")
	}
	if err := client.StartTLS(&tls.Config{ServerName: m.host, MinVersion: tls.VersionTLS12}); err != nil {
		return fmt.Errorf("start SMTP TLS: %w", err)
	}
	if m.user != "" || m.pass != "" {
		if m.user == "" || m.pass == "" {
			return fmt.Errorf("SMTP_USERNAME and SMTP_PASSWORD must both be configured")
		}
		if ok, _ := client.Extension("AUTH"); !ok {
			return fmt.Errorf("SMTP server does not support authentication")
		}
		if err := client.Auth(smtp.PlainAuth("", m.user, m.pass, m.host)); err != nil {
			return fmt.Errorf("authenticate with SMTP server: %w", err)
		}
	}
	if err := client.Mail(m.from); err != nil {
		return fmt.Errorf("set SMTP sender: %w", err)
	}
	if err := client.Rcpt(to); err != nil {
		return fmt.Errorf("set SMTP recipient: %w", err)
	}
	writer, err := client.Data()
	if err != nil {
		return fmt.Errorf("begin SMTP message: %w", err)
	}
	message := "From: " + m.from + "\r\n" +
		"To: " + to + "\r\n" +
		"Subject: " + subject + "\r\n" +
		"MIME-Version: 1.0\r\n" +
		"Content-Type: text/plain; charset=UTF-8\r\n\r\n" + body
	if _, err := writer.Write([]byte(message)); err != nil {
		_ = writer.Close()
		return fmt.Errorf("write SMTP message: %w", err)
	}
	if err := writer.Close(); err != nil {
		return fmt.Errorf("finish SMTP message: %w", err)
	}
	if err := client.Quit(); err != nil {
		return fmt.Errorf("close SMTP session: %w", err)
	}
	return nil
}

func (m *Mailer) SendVerification(to, token string) error {
	link := m.baseURL + "/user/verify-email?token=" + url.QueryEscape(token)
	body := "Welcome. Verify your email address using this link:\n\n" + link + "\n\nThis link expires in 24 hours and can only be used once. If you did not create this account, ignore this email."
	return m.send(to, "Verify your email address", body)
}

func (m *Mailer) SendPasswordReset(to, token string) error {
	link := m.baseURL + "/reset-password?token=" + url.QueryEscape(token)
	body := "A password reset was requested for your account. Use this link to choose a new password:\n\n" + link + "\n\nThis link expires in 1 hour and can only be used once. If you did not request this, ignore this email."
	return m.send(to, "Reset your password", body)
}
