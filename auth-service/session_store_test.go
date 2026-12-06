package main

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"
)

func TestUserSessionListAndRevocation(t *testing.T) {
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

	email := fmt.Sprintf("sessions-%d@example.test", time.Now().UnixNano())
	user, err := store.Register(ctx, "Session Owner", email, "a-long-session-test-password")
	if err != nil {
		t.Fatal(err)
	}
	token, err := store.IssueAccountToken(ctx, user.ID, "verify_email", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.VerifyEmail(ctx, token); err != nil {
		t.Fatal(err)
	}

	otherEmail := fmt.Sprintf("sessions-other-%d@example.test", time.Now().UnixNano())
	other, err := store.Register(ctx, "Other User", otherEmail, "a-long-session-test-password")
	if err != nil {
		t.Fatal(err)
	}
	otherToken, err := store.IssueAccountToken(ctx, other.ID, "verify_email", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.VerifyEmail(ctx, otherToken); err != nil {
		t.Fatal(err)
	}

	firstToken, err := store.CreateRefreshToken(ctx, user.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	secondToken, err := store.CreateRefreshToken(ctx, user.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	sessions, err := store.ListActiveSessions(ctx, user.ID)
	if err != nil || len(sessions) != 2 {
		t.Fatalf("ListActiveSessions() = %d, %v; want 2", len(sessions), err)
	}

	if revoked, err := store.RevokeSession(ctx, other.ID, sessions[0].ID); err != nil || revoked {
		t.Fatalf("another account must not revoke this session: revoked=%v err=%v", revoked, err)
	}
	if revoked, err := store.RevokeSession(ctx, user.ID, sessions[0].ID); err != nil || !revoked {
		t.Fatalf("owner session revocation: revoked=%v err=%v", revoked, err)
	}
	if revoked, err := store.RevokeSession(ctx, user.ID, sessions[0].ID); err != nil || revoked {
		t.Fatalf("repeated session revocation should be a no-op: revoked=%v err=%v", revoked, err)
	}
	sessions, err = store.ListActiveSessions(ctx, user.ID)
	if err != nil || len(sessions) != 1 {
		t.Fatalf("one session should remain: sessions=%d err=%v", len(sessions), err)
	}

	revokedCount, err := store.RevokeAllSessions(ctx, user.ID)
	if err != nil || revokedCount != 1 {
		t.Fatalf("RevokeAllSessions() = %d, %v; want 1", revokedCount, err)
	}
	sessions, err = store.ListActiveSessions(ctx, user.ID)
	if err != nil || len(sessions) != 0 {
		t.Fatalf("all sessions should be revoked: sessions=%d err=%v", len(sessions), err)
	}
	for _, refresh := range []string{firstToken, secondToken} {
		if _, _, err := store.RotateRefreshToken(ctx, refresh, time.Hour); err == nil {
			t.Fatal("revoked session refresh token must not be usable")
		}
	}
}
