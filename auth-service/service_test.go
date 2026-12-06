package main

import (
	"testing"
	"time"
)

func TestTokenRoundTripAndTampering(t *testing.T) {
	secret := "0123456789abcdef0123456789abcdef"
	token, _, err := CreateToken("person@example.com", secret, time.Now().Add(15*time.Minute))
	if err != nil {
		t.Fatalf("CreateToken() error = %v", err)
	}
	email, err := VerifyToken(token, secret, time.Now())
	if err != nil || email != "person@example.com" {
		t.Fatalf("VerifyToken() = %q, %v", email, err)
	}
	if _, err := VerifyToken(token, "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx", time.Now()); err == nil {
		t.Fatal("expected token signed with another secret to fail")
	}
}

func TestExpiredTokenIsRejected(t *testing.T) {
	secret := "0123456789abcdef0123456789abcdef"
	token, _, err := CreateToken("person@example.com", secret, time.Now().Add(-time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyToken(token, secret, time.Now()); err == nil {
		t.Fatal("expected expired token to be rejected")
	}
}

func TestPasswordDerivationUsesSalt(t *testing.T) {
	first := derivePassword("very-secure-password", []byte("salt-one"))
	second := derivePassword("very-secure-password", []byte("salt-two"))
	if string(first) == string(second) {
		t.Fatal("password hashes should differ for different salts")
	}
	if string(first) != string(derivePassword("very-secure-password", []byte("salt-one"))) {
		t.Fatal("same password and salt should derive the same hash")
	}
}

func TestMailerConfigurationRequiresPublicURLsAndSMTPHost(t *testing.T) {
	t.Setenv("SMTP_HOST", "smtp.example.test")
	t.Setenv("SMTP_PORT", "587")
	t.Setenv("SMTP_FROM", "noreply@example.test")
	t.Setenv("APP_PUBLIC_URL", "https://app.example.test")
	mailer := NewMailerFromEnv()
	if !mailer.Configured() {
		t.Fatal("expected complete SMTP configuration to be accepted")
	}
	t.Setenv("SMTP_HOST", "")
	if NewMailerFromEnv().Configured() {
		t.Fatal("expected missing SMTP host to disable mail delivery")
	}
}

func TestMailerRejectsInvalidPort(t *testing.T) {
	t.Setenv("SMTP_HOST", "smtp.example.test")
	t.Setenv("SMTP_PORT", "not-a-port")
	t.Setenv("SMTP_FROM", "noreply@example.test")
	t.Setenv("APP_PUBLIC_URL", "https://app.example.test")
	if NewMailerFromEnv().Configured() {
		t.Fatal("expected invalid SMTP port to disable mail delivery")
	}
}
