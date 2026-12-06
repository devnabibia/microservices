package main

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"
)

func TestCleanupExpiredRecords(t *testing.T) {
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

	var migrationVersion int64
	if err := store.pool.QueryRow(ctx, "SELECT COALESCE(MAX(version), 0) FROM schema_migrations").Scan(&migrationVersion); err != nil {
		t.Fatal(err)
	}
	if migrationVersion != 1 {
		t.Fatalf("schema migration version = %d, want 1", migrationVersion)
	}
	if err := store.migrate(ctx); err != nil {
		t.Fatalf("reapplying migrations should be safe: %v", err)
	}

	email := fmt.Sprintf("cleanup-%d@example.test", time.Now().UnixNano())
	user, err := store.Register(ctx, "Cleanup Test", email, "a-long-cleanup-test-password")
	if err != nil {
		t.Fatal(err)
	}
	tokenHash := fmt.Sprintf("%064d", user.ID)
	refreshHash := fmt.Sprintf("%064d", user.ID+1)
	_, err = store.pool.Exec(ctx, "INSERT INTO account_tokens (user_id, token_hash, purpose, expires_at) VALUES ($1, $2, 'verify_email', NOW() - INTERVAL '1 day')", user.ID, tokenHash)
	if err != nil {
		t.Fatal(err)
	}
	_, err = store.pool.Exec(ctx, "INSERT INTO refresh_tokens (user_id, token_hash, expires_at) VALUES ($1, $2, NOW() - INTERVAL '1 day')", user.ID, refreshHash)
	if err != nil {
		t.Fatal(err)
	}
	_, err = store.pool.Exec(ctx, "INSERT INTO email_outbox (user_id, recipient, purpose, encrypted_payload, expires_at, sent_at) VALUES ($1, $2, 'verify_email', $3, NOW() - INTERVAL '32 days', NOW() - INTERVAL '31 days')", user.ID, email, []byte("encrypted"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = store.pool.Exec(ctx, "INSERT INTO email_outbox (user_id, recipient, purpose, encrypted_payload, expires_at) VALUES ($1, $2, 'password_reset', $3, NOW() - INTERVAL '1 hour')", user.ID, email, []byte("expired-token"))
	if err != nil {
		t.Fatal(err)
	}

	if err := store.CleanupExpiredRecords(ctx); err != nil {
		t.Fatalf("cleanup expired records: %v", err)
	}
	for table := range map[string]struct{}{
		"account_tokens": {},
		"refresh_tokens": {},
	} {
		var count int
		query := "SELECT COUNT(*) FROM " + table + " WHERE user_id = $1"
		if err := store.pool.QueryRow(ctx, query, user.ID).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count != 0 {
			t.Errorf("%s retained %d expired records", table, count)
		}
	}
	var dead bool
	var payloadSize int
	if err := store.pool.QueryRow(ctx, "SELECT dead_at IS NOT NULL, octet_length(encrypted_payload) FROM email_outbox WHERE user_id = $1", user.ID).Scan(&dead, &payloadSize); err != nil {
		t.Fatal(err)
	}
	if !dead || payloadSize != 0 {
		t.Fatalf("expired email dead=%v payload_size=%d; want dead-lettered with payload erased", dead, payloadSize)
	}
	var oldSentCount int
	if err := store.pool.QueryRow(ctx, "SELECT COUNT(*) FROM email_outbox WHERE user_id = $1 AND sent_at IS NOT NULL", user.ID).Scan(&oldSentCount); err != nil {
		t.Fatal(err)
	}
	if oldSentCount != 0 {
		t.Fatalf("retained %d old sent emails", oldSentCount)
	}
}
