package main

import (
	"fmt"
	"net/smtp"
	"net/url"
	"os"
	"strconv"
	"strings"
)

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

func (m *Mailer) Configured() bool {
	if m == nil || m.host == "" || m.from == "" || m.baseURL == "" {
		return false
	}
	port, err := strconv.Atoi(m.port)
	return err == nil && port > 0 && port < 65536
}

func (m *Mailer) send(to, subject, body string) error {
	if !m.Configured() {
		return fmt.Errorf("SMTP_HOST, SMTP_FROM, and APP_PUBLIC_URL must be configured")
	}
	if strings.ContainsAny(to+m.from, "\r\n") {
		return fmt.Errorf("invalid email header")
	}
	message := "From: " + m.from + "\r\n" +
		"To: " + to + "\r\n" +
		"Subject: " + subject + "\r\n" +
		"MIME-Version: 1.0\r\n" +
		"Content-Type: text/plain; charset=UTF-8\r\n\r\n" +
		body
	address := m.host + ":" + m.port
	var auth smtp.Auth
	if m.user != "" {
		auth = smtp.PlainAuth("", m.user, m.pass, m.host)
	}
	return smtp.SendMail(address, auth, m.from, []string{to}, []byte(message))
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
