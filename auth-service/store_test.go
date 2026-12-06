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
	if user.Email != email || user.Role != "user" {
		t.Fatalf("unexpected registered user: %#v", user)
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
}
