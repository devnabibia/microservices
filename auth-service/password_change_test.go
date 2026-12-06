package main

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"
)

func TestChangePasswordRevokesRefreshSessions(t *testing.T) {
	databaseURL := os.Getenv("DATABASE_URL")
	if databaseURL == "" {
		t.Skip("DATABASE_URL is not set; PostgreSQL integration test skipped")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	store, err := NewStore(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	email := fmt.Sprintf("password-change-%d@example.test", time.Now().UnixNano())
	oldPassword := "a-long-old-password-value"
	newPassword := "a-long-new-password-value"
	user, err := store.Register(ctx, "Password Change User", email, oldPassword)
	if err != nil {
		t.Fatal(err)
	}
	verification, err := store.IssueAccountToken(ctx, user.ID, "verify_email", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.VerifyEmail(ctx, verification); err != nil {
		t.Fatal(err)
	}
	refresh, err := store.CreateRefreshToken(ctx, user.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	if err := store.ChangePassword(ctx, user.ID, "incorrect-current-password", newPassword); err == nil {
		t.Fatal("wrong current password must be rejected")
	}
	if _, err := store.Authenticate(ctx, email, oldPassword); err != nil {
		t.Fatalf("wrong current password attempt must not change credentials: %v", err)
	}
	if err := store.ChangePassword(ctx, user.ID, oldPassword, newPassword); err != nil {
		t.Fatalf("ChangePassword() error = %v", err)
	}
	if _, err := store.Authenticate(ctx, email, oldPassword); err == nil {
		t.Fatal("old password must no longer authenticate")
	}
	if _, err := store.Authenticate(ctx, email, newPassword); err != nil {
		t.Fatalf("new password should authenticate: %v", err)
	}
	if _, _, err := store.RotateRefreshToken(ctx, refresh, time.Hour); err == nil {
		t.Fatal("password change must revoke existing refresh sessions")
	}
}
