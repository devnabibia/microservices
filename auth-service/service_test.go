package main

import (
	"strings"
	"testing"
	"time"
)

func TestAuthenticateUser(t *testing.T) {
	cfg := Config{Username: "operator", Password: "correct-horse"}
	if !AuthenticateUser("operator", "correct-horse", cfg) {
		t.Fatal("expected valid credentials to authenticate")
	}
	if AuthenticateUser("operator", "wrong", cfg) {
		t.Fatal("expected invalid password to be rejected")
	}
	if AuthenticateUser("other", "correct-horse", cfg) {
		t.Fatal("expected invalid username to be rejected")
	}
}

func TestTokenRoundTripAndTampering(t *testing.T) {
	secret := strings.Repeat("s", 40)
	expires := time.Now().Add(15 * time.Minute)
	token, _, err := CreateToken("operator", secret, expires)
	if err != nil {
		t.Fatalf("CreateToken() error = %v", err)
	}
	username, err := VerifyToken(token, secret, time.Now())
	if err != nil || username != "operator" {
		t.Fatalf("VerifyToken() = %q, %v; want operator, nil", username, err)
	}
	if _, err := VerifyToken(token, strings.Repeat("x", 40), time.Now()); err == nil {
		t.Fatal("expected token signed with another secret to fail")
	}
	parts := strings.Split(token, ".")
	parts[1] = parts[1] + "x"
	if _, err := VerifyToken(strings.Join(parts, "."), secret, time.Now()); err == nil {
		t.Fatal("expected tampered token to fail")
	}
}

func TestExpiredTokenIsRejected(t *testing.T) {
	secret := strings.Repeat("s", 40)
	token, _, err := CreateToken("operator", secret, time.Now().Add(-time.Minute))
	if err != nil {
		t.Fatalf("CreateToken() error = %v", err)
	}
	if _, err := VerifyToken(token, secret, time.Now()); err == nil {
		t.Fatal("expected expired token to be rejected")
	}
}
