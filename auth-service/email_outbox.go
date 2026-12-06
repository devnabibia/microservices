package main

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"time"
)

type outboxCipher struct {
	aead cipher.AEAD
}

func NewOutboxCipherFromEnv() (*outboxCipher, error) {
	raw := strings.TrimSpace(os.Getenv("OUTBOX_ENCRYPTION_KEY"))
	if raw == "" {
		return nil, errors.New("OUTBOX_ENCRYPTION_KEY is required")
	}
	key, err := hex.DecodeString(raw)
	if err != nil || len(key) != 32 {
		return nil, errors.New("OUTBOX_ENCRYPTION_KEY must be 64 hexadecimal characters")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &outboxCipher{aead: aead}, nil
}

func (c *outboxCipher) encrypt(value string) ([]byte, error) {
	if c == nil || c.aead == nil {
		return nil, errors.New("email outbox encryption is unavailable")
	}
	nonce := make([]byte, c.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return c.aead.Seal(nonce, nonce, []byte(value), nil), nil
}

func (c *outboxCipher) decrypt(value []byte) (string, error) {
	if c == nil || c.aead == nil {
		return "", errors.New("email outbox encryption is unavailable")
	}
	size := c.aead.NonceSize()
	if len(value) < size {
		return "", errors.New("invalid encrypted email payload")
	}
	plain, err := c.aead.Open(nil, value[:size], value[size:], nil)
	return string(plain), err
}

// IssueAccountTokenAndQueueEmail atomically creates a one-time account token and
// an encrypted email job. A failed transaction leaves neither record behind.
func (s *Store) IssueAccountTokenAndQueueEmail(ctx context.Context, userID int64, recipient, purpose string, ttl time.Duration, encryption *outboxCipher) error {
	if purpose != "verify_email" && purpose != "password_reset" {
		return errors.New("unsupported account token purpose")
	}
	if ttl <= 0 {
		return errors.New("token lifetime must be positive")
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return err
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	tokenHash := sha256.Sum256([]byte(token))
	expiresAt := time.Now().Add(ttl)
	encrypted, err := encryption.encrypt(token)
	if err != nil {
		return err
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, "UPDATE account_tokens SET consumed_at = NOW() WHERE user_id = $1 AND purpose = $2 AND consumed_at IS NULL", userID, purpose); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, "UPDATE email_outbox SET dead_at = NOW(), locked_until = NULL, encrypted_payload = ''::bytea, last_error = 'superseded by a newer account token' WHERE user_id = $1 AND purpose = $2 AND sent_at IS NULL AND dead_at IS NULL", userID, purpose); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, "INSERT INTO account_tokens (user_id, token_hash, purpose, expires_at) VALUES ($1, $2, $3, $4)", userID, fmt.Sprintf("%x", tokenHash), purpose, expiresAt); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, "INSERT INTO email_outbox (user_id, recipient, purpose, encrypted_payload, expires_at) VALUES ($1, $2, $3, $4, $5)", userID, recipient, purpose, encrypted, expiresAt); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

type emailJob struct {
	id        int64
	recipient string
	purpose   string
	payload   []byte
	attempts  int
}

func (s *Store) claimEmailJobs(ctx context.Context, limit int) ([]emailJob, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	rows, err := tx.Query(ctx, `
WITH picked AS (
	SELECT id FROM email_outbox
	WHERE sent_at IS NULL AND dead_at IS NULL AND expires_at > NOW() AND next_attempt_at <= NOW()
	  AND (locked_until IS NULL OR locked_until < NOW())
	ORDER BY created_at, id
	FOR UPDATE SKIP LOCKED
	LIMIT $1
)
UPDATE email_outbox e
SET locked_until = NOW() + INTERVAL '45 seconds'
FROM picked
WHERE e.id = picked.id
RETURNING e.id, e.recipient, e.purpose, e.encrypted_payload, e.attempts
`, limit)
	if err != nil {
		return nil, err
	}
	jobs := make([]emailJob, 0)
	for rows.Next() {
		var job emailJob
		if err := rows.Scan(&job.id, &job.recipient, &job.purpose, &job.payload, &job.attempts); err != nil {
			rows.Close()
			return nil, err
		}
		jobs = append(jobs, job)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return jobs, nil
}

func (s *Store) markEmailSent(ctx context.Context, id int64) error {
	_, err := s.pool.Exec(ctx, "UPDATE email_outbox SET sent_at = NOW(), locked_until = NULL, encrypted_payload = ''::bytea, last_error = NULL WHERE id = $1 AND sent_at IS NULL", id)
	return err
}

func (s *Store) retryEmail(ctx context.Context, job emailJob, cause error) error {
	attempts := job.attempts + 1
	message := cause.Error()
	if len(message) > 500 {
		message = message[:500]
	}
	delay := time.Duration(1<<min(attempts, 10)) * time.Second
	_, err := s.pool.Exec(ctx, `
UPDATE email_outbox
SET attempts = $2,
    next_attempt_at = NOW() + ($3 * INTERVAL '1 second'),
    locked_until = NULL,
    last_error = $4,
    dead_at = CASE WHEN $2 >= 10 THEN NOW() ELSE NULL END
WHERE id = $1 AND sent_at IS NULL
`, job.id, attempts, delay.Seconds(), message)
	return err
}

func runEmailOutbox(ctx context.Context, store *Store, mailer *Mailer, encryption *outboxCipher) {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		if err := processEmailOutboxBatch(ctx, store, mailer, encryption); err != nil && ctx.Err() == nil {
			log.Printf("process email outbox: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func processEmailOutboxBatch(ctx context.Context, store *Store, mailer *Mailer, encryption *outboxCipher) error {
	jobs, err := store.claimEmailJobs(ctx, 10)
	if err != nil {
		return err
	}
	for _, job := range jobs {
		token, decryptErr := encryption.decrypt(job.payload)
		if decryptErr != nil {
			if err := store.retryEmail(ctx, job, decryptErr); err != nil {
				return err
			}
			continue
		}
		var sendErr error
		switch job.purpose {
		case "verify_email":
			sendErr = mailer.SendVerification(job.recipient, token)
		case "password_reset":
			sendErr = mailer.SendPasswordReset(job.recipient, token)
		default:
			sendErr = fmt.Errorf("unsupported email purpose")
		}
		if sendErr != nil {
			if err := store.retryEmail(ctx, job, sendErr); err != nil {
				return err
			}
			continue
		}
		if err := store.markEmailSent(ctx, job.id); err != nil {
			return err
		}
	}
	return nil
}
