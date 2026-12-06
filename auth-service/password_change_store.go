package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"crypto/subtle"

	"github.com/jackc/pgx/v5"
)

func (s *Store) ChangePassword(ctx context.Context, userID int64, currentPassword, newPassword string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	var encodedHash, encodedSalt string
	err = tx.QueryRow(ctx, `
SELECT password_hash, password_salt
FROM users
WHERE id = $1 AND is_active = TRUE AND email_verified = TRUE
FOR UPDATE
`, userID).Scan(&encodedHash, &encodedSalt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return errors.New("active verified account required")
		}
		return err
	}
	expected, err := base64.RawStdEncoding.DecodeString(encodedHash)
	if err != nil {
		return errors.New("invalid stored password hash")
	}
	salt, err := base64.RawStdEncoding.DecodeString(encodedSalt)
	if err != nil {
		return errors.New("invalid stored password salt")
	}
	actual := derivePassword(currentPassword, salt)
	if len(expected) != len(actual) || subtle.ConstantTimeCompare(expected, actual) != 1 {
		return errors.New("invalid current password")
	}

	newSalt := make([]byte, 16)
	if _, err := rand.Read(newSalt); err != nil {
		return err
	}
	newHash := derivePassword(newPassword, newSalt)
	if _, err := tx.Exec(ctx, `
UPDATE users
SET password_hash = $2, password_salt = $3, updated_at = NOW()
WHERE id = $1
`, userID, base64.RawStdEncoding.EncodeToString(newHash), base64.RawStdEncoding.EncodeToString(newSalt)); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, "UPDATE refresh_tokens SET revoked_at = NOW() WHERE user_id = $1 AND revoked_at IS NULL", userID); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
