package main

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"
)

func TestPostgresUserAndRefreshTokenLifecycle(t *testing.T) {
	databaseURL := os.Getenv("DATABASE_URL")
	if databaseURL == "" {
		t.Skip("DATABASE_URL is not set; PostgreSQL integration test skipped")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	store, err := NewStore(ctx, databaseURL)
	if err != nil {
		t.Fatalf("NewStore() error = %v", err)
	}
	defer store.Close()

	email := fmt.Sprintf("integration-%d@example.test", time.Now().UnixNano())
	user, err := store.Register(ctx, "Integration User", email, "a-long-integration-password")
	if err != nil {
		t.Fatalf("Register() error = %v", err)
	}
	if user.Email != email || user.Role != "user" || !user.IsActive || user.EmailVerified {
		t.Fatalf("unexpected registered user: %#v", user)
	}

	if _, err := store.Authenticate(ctx, email, "a-long-integration-password"); err == nil {
		t.Fatal("expected unverified account login to be rejected")
	}
	verificationToken, err := store.IssueAccountToken(ctx, user.ID, "verify_email", time.Hour)
	if err != nil {
		t.Fatalf("IssueAccountToken(verify_email) error = %v", err)
	}
	verified, err := store.VerifyEmail(ctx, verificationToken)
	if err != nil || !verified.EmailVerified {
		t.Fatalf("VerifyEmail() = %#v, %v", verified, err)
	}
	if _, err := store.VerifyEmail(ctx, verificationToken); err == nil {
		t.Fatal("expected verification token reuse to be rejected")
	}
	expiredToken, err := store.IssueAccountToken(ctx, user.ID, "verify_email", time.Nanosecond)
	if err != nil {
		t.Fatalf("IssueAccountToken(expired) error = %v", err)
	}
	time.Sleep(time.Millisecond)
	if _, err := store.VerifyEmail(ctx, expiredToken); err == nil {
		t.Fatal("expected expired verification token to be rejected")
	}
	authenticated, err := store.Authenticate(ctx, email, "a-long-integration-password")
	if err != nil || authenticated.ID != user.ID {
		t.Fatalf("Authenticate() = %#v, %v", authenticated, err)
	}
	if _, err := store.Authenticate(ctx, email, "incorrect-password"); err == nil {
		t.Fatal("expected incorrect password to be rejected")
	}

	refresh, err := store.CreateRefreshToken(ctx, user.ID, time.Hour)
	if err != nil {
		t.Fatalf("CreateRefreshToken() error = %v", err)
	}
	rotatedUser, nextRefresh, err := store.RotateRefreshToken(ctx, refresh, time.Hour)
	if err != nil || rotatedUser.ID != user.ID || nextRefresh == refresh {
		t.Fatalf("RotateRefreshToken() = %#v, %q, %v", rotatedUser, nextRefresh, err)
	}
	if _, _, err := store.RotateRefreshToken(ctx, refresh, time.Hour); err == nil {
		t.Fatal("expected the old refresh token to be rejected after rotation")
	}

	if err := store.RevokeRefreshToken(ctx, nextRefresh); err != nil {
		t.Fatalf("RevokeRefreshToken() error = %v", err)
	}
	if _, _, err := store.RotateRefreshToken(ctx, nextRefresh, time.Hour); err == nil {
		t.Fatal("expected revoked refresh token to be rejected")
	}

	admin, err := store.UpdateUserRole(ctx, user.ID, "admin")
	if err != nil || admin.Role != "admin" {
		t.Fatalf("UpdateUserRole() = %#v, %v", admin, err)
	}
	users, err := store.ListUsers(ctx, 10, 0)
	if err != nil || len(users) == 0 {
		t.Fatalf("ListUsers() = %d users, %v", len(users), err)
	}
	if err := store.RecordAuditEvent(ctx, &user.ID, &user.ID, "test_admin_action"); err != nil {
		t.Fatalf("RecordAuditEvent() error = %v", err)
	}
	events, err := store.ListAuditEvents(ctx, 10, 0)
	if err != nil || len(events) == 0 || events[0].Action != "test_admin_action" {
		t.Fatalf("ListAuditEvents() = %#v, %v", events, err)
	}
	sessionBeforeReset, err := store.CreateRefreshToken(ctx, user.ID, time.Hour)
	if err != nil {
		t.Fatalf("CreateRefreshToken(before reset) error = %v", err)
	}
	resetToken, err := store.IssueAccountToken(ctx, user.ID, "password_reset", time.Hour)
	if err != nil {
		t.Fatalf("IssueAccountToken(password_reset) error = %v", err)
	}
	if _, err := store.ResetPassword(ctx, resetToken, "a-new-integration-password"); err != nil {
		t.Fatalf("ResetPassword() error = %v", err)
	}
	if _, err := store.ResetPassword(ctx, resetToken, "another-password-value"); err == nil {
		t.Fatal("expected password reset token reuse to be rejected")
	}
	if _, err := store.Authenticate(ctx, email, "a-long-integration-password"); err == nil {
		t.Fatal("expected old password to be rejected")
	}
	if _, err := store.Authenticate(ctx, email, "a-new-integration-password"); err != nil {
		t.Fatalf("new password should authenticate: %v", err)
	}
	if _, _, err := store.RotateRefreshToken(ctx, sessionBeforeReset, time.Hour); err == nil {
		t.Fatal("expected password reset to revoke all existing refresh sessions")
	}

	disabled, err := store.UpdateUserStatus(ctx, user.ID, false)
	if err != nil || disabled.IsActive {
		t.Fatalf("UpdateUserStatus() = %#v, %v", disabled, err)
	}
	if _, err := store.Authenticate(ctx, email, "a-long-integration-password"); err == nil {
		t.Fatal("expected disabled account login to be rejected")
	}
	if _, err := store.GetUser(ctx, email); err == nil {
		t.Fatal("expected disabled account lookup to be rejected")
	}
	disabledRefresh, err := store.CreateRefreshToken(ctx, user.ID, time.Hour)
	if err != nil {
		t.Fatalf("CreateRefreshToken() for disabled user: %v", err)
	}
	if _, _, err := store.RotateRefreshToken(ctx, disabledRefresh, time.Hour); err == nil {
		t.Fatal("expected disabled account refresh to be rejected")
	}
}
