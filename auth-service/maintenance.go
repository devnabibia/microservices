package main

import (
	"context"
	"log"
	"time"
)

func (s *Store) CleanupExpiredRecords(ctx context.Context) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	statements := []string{
		"UPDATE email_outbox SET dead_at = NOW(), locked_until = NULL, encrypted_payload = ''::bytea, last_error = 'email token expired' WHERE sent_at IS NULL AND dead_at IS NULL AND expires_at <= NOW()",
		"DELETE FROM account_tokens WHERE expires_at < NOW() OR consumed_at < NOW() - INTERVAL '30 days'",
		"DELETE FROM refresh_tokens WHERE expires_at < NOW() OR revoked_at < NOW() - INTERVAL '30 days'",
		"DELETE FROM email_outbox WHERE sent_at < NOW() - INTERVAL '30 days' OR dead_at < NOW() - INTERVAL '30 days'",
	}
	for _, statement := range statements {
		if _, err := tx.Exec(ctx, statement); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

func runStoreMaintenance(ctx context.Context, store *Store) {
	run := func() {
		cleanupContext, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		if err := store.CleanupExpiredRecords(cleanupContext); err != nil && ctx.Err() == nil {
			log.Printf("clean up expired database records: %v", err)
		}
	}
	run()
	ticker := time.NewTicker(24 * time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			run()
		}
	}
}
