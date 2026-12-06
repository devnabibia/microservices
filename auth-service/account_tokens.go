package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

func (s *Store) IssueAccountToken(ctx context.Context, userID int64, purpose string, ttl time.Duration) (string, error) {
	if purpose != "verify_email" && purpose != "password_reset" {
		return "", fmt.Errorf("unsupported account token purpose")
	}
	if ttl <= 0 {
		return "", fmt.Errorf("token lifetime must be positive")
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	hash := sha256.Sum256([]byte(token))
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return "", err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, "UPDATE account_tokens SET consumed_at = NOW() WHERE user_id = $1 AND purpose = $2 AND consumed_at IS NULL", userID, purpose); err != nil {
		return "", err
	}
	if _, err := tx.Exec(ctx, "INSERT INTO account_tokens (user_id, token_hash, purpose, expires_at) VALUES ($1, $2, $3, $4)", userID, fmt.Sprintf("%x", hash), purpose, time.Now().Add(ttl)); err != nil {
		return "", err
	}
	if err := tx.Commit(ctx); err != nil {
		return "", err
	}
	return token, nil
}

func (s *Store) VerifyEmail(ctx context.Context, token string) (User, error) {
	hash := sha256.Sum256([]byte(token))
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return User{}, err
	}
	defer tx.Rollback(ctx)
	var user User
	err = tx.QueryRow(ctx, `
UPDATE account_tokens SET consumed_at = NOW()
WHERE token_hash = $1 AND purpose = 'verify_email' AND consumed_at IS NULL AND expires_at > NOW()
RETURNING user_id
`, fmt.Sprintf("%x", hash)).Scan(&user.ID)
	if err != nil {
		return User{}, fmt.Errorf("invalid or expired verification token")
	}
	err = tx.QueryRow(ctx, `
UPDATE users SET email_verified = TRUE, updated_at = NOW()
WHERE id = $1
RETURNING id, name, email, role, is_active, email_verified, created_at
`, user.ID).Scan(&user.ID, &user.Name, &user.Email, &user.Role, &user.IsActive, &user.EmailVerified, &user.CreatedAt)
	if err != nil {
		return User{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return User{}, err
	}
	return user, nil
}

func (s *Store) ResetPassword(ctx context.Context, token, password string) (User, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return User{}, err
	}
	hashPassword := derivePassword(password, salt)
	encodedHash := base64.RawStdEncoding.EncodeToString(hashPassword)
	encodedSalt := base64.RawStdEncoding.EncodeToString(salt)
	tokenHash := sha256.Sum256([]byte(token))
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return User{}, err
	}
	defer tx.Rollback(ctx)
	var user User
	err = tx.QueryRow(ctx, `
UPDATE account_tokens SET consumed_at = NOW()
WHERE token_hash = $1 AND purpose = 'password_reset' AND consumed_at IS NULL AND expires_at > NOW()
RETURNING user_id
`, fmt.Sprintf("%x", tokenHash)).Scan(&user.ID)
	if err != nil {
		return User{}, fmt.Errorf("invalid or expired password reset token")
	}
	err = tx.QueryRow(ctx, `
UPDATE users SET password_hash = $2, password_salt = $3, updated_at = NOW()
WHERE id = $1 AND is_active = TRUE
RETURNING id, name, email, role, is_active, email_verified, created_at
`, user.ID, encodedHash, encodedSalt).Scan(&user.ID, &user.Name, &user.Email, &user.Role, &user.IsActive, &user.EmailVerified, &user.CreatedAt)
	if err != nil {
		return User{}, err
	}
	if _, err := tx.Exec(ctx, "UPDATE refresh_tokens SET revoked_at = NOW() WHERE user_id = $1 AND revoked_at IS NULL", user.ID); err != nil {
		return User{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return User{}, err
	}
	return user, nil
}

func (s *Store) FindUserByEmail(ctx context.Context, email string) (User, error) {
	var user User
	err := s.pool.QueryRow(ctx, `
SELECT id, name, email, role, is_active, email_verified, created_at
FROM users WHERE email = lower($1) AND is_active = TRUE
`, email).Scan(&user.ID, &user.Name, &user.Email, &user.Role, &user.IsActive, &user.EmailVerified, &user.CreatedAt)
	return user, err
}

var _ = pgx.ErrNoRows
