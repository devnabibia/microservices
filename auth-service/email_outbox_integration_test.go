package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"
)

func TestEmailOutboxPersistsEncryptedJobsAndRetries(t *testing.T) {
	databaseURL := os.Getenv("DATABASE_URL")
	if databaseURL == "" {
		t.Skip("DATABASE_URL is not set; PostgreSQL integration test skipped")
	}
	t.Setenv("OUTBOX_ENCRYPTION_KEY", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	encryption, err := NewOutboxCipherFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	store, err := NewStore(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	email := fmt.Sprintf("outbox-%d@example.test", time.Now().UnixNano())
	user, err := store.Register(ctx, "Outbox Test", email, "a-long-outbox-test-password")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.IssueAccountTokenAndQueueEmail(ctx, user.ID, email, "verify_email", time.Hour, encryption); err != nil {
		t.Fatalf("queue email: %v", err)
	}
	jobs, err := store.claimEmailJobs(ctx, 10)
	if err != nil || len(jobs) != 1 {
		t.Fatalf("claim jobs = %d, %v", len(jobs), err)
	}
	token, err := encryption.decrypt(jobs[0].payload)
	if err != nil || token == "" {
		t.Fatalf("decrypt queued token = %q, %v", token, err)
	}
	if _, err := store.VerifyEmail(ctx, token); err != nil {
		t.Fatalf("queued token should verify account: %v", err)
	}
	if err := store.retryEmail(ctx, jobs[0], errors.New("temporary SMTP failure")); err != nil {
		t.Fatalf("schedule retry: %v", err)
	}

	if err := store.IssueAccountTokenAndQueueEmail(ctx, user.ID, email, "verify_email", time.Hour, encryption); err != nil {
		t.Fatalf("queue replacement email: %v", err)
	}
	var deadCount int
	if err := store.pool.QueryRow(ctx, "SELECT COUNT(*) FROM email_outbox WHERE user_id = $1 AND dead_at IS NOT NULL", user.ID).Scan(&deadCount); err != nil || deadCount != 1 {
		t.Fatalf("superseded outbox jobs = %d, %v; want 1", deadCount, err)
	}
	jobs, err = store.claimEmailJobs(ctx, 10)
	if err != nil || len(jobs) != 1 {
		t.Fatalf("claim replacement job = %d, %v", len(jobs), err)
	}
	if err := store.markEmailSent(ctx, jobs[0].id); err != nil {
		t.Fatalf("mark email sent: %v", err)
	}
	var sent bool
	var payloadSize int
	if err := store.pool.QueryRow(ctx, "SELECT sent_at IS NOT NULL, octet_length(encrypted_payload) FROM email_outbox WHERE id = $1", jobs[0].id).Scan(&sent, &payloadSize); err != nil {
		t.Fatal(err)
	}
	if !sent || payloadSize != 0 {
		t.Fatalf("sent=%v payload_size=%d; expected sent and payload erased", sent, payloadSize)
	}
}
