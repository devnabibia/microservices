package main

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type User struct {
	ID            int64     `json:"id"`
	Name          string    `json:"name"`
	Email         string    `json:"email"`
	Role          string    `json:"role"`
	IsActive      bool      `json:"is_active"`
	EmailVerified bool      `json:"email_verified"`
	CreatedAt     time.Time `json:"created_at"`
}

type Store struct {
	pool *pgxpool.Pool
}

type databasePoolSettings struct {
	maxConns        int32
	minConns        int32
	maxConnLifetime time.Duration
	maxConnIdleTime time.Duration
}

func databasePoolSettingsFromEnv(lookup func(string) string) (databasePoolSettings, error) {
	maxConns, err := poolIntSetting(lookup, "DB_MAX_CONNS", 10, false)
	if err != nil {
		return databasePoolSettings{}, err
	}
	minConns, err := poolIntSetting(lookup, "DB_MIN_CONNS", 1, true)
	if err != nil {
		return databasePoolSettings{}, err
	}
	if minConns > maxConns {
		return databasePoolSettings{}, errors.New("DB_MIN_CONNS cannot exceed DB_MAX_CONNS")
	}
	maxLifetime, err := poolDurationSetting(lookup, "DB_MAX_CONN_LIFETIME", time.Hour)
	if err != nil {
		return databasePoolSettings{}, err
	}
	maxIdleTime, err := poolDurationSetting(lookup, "DB_MAX_CONN_IDLE_TIME", 15*time.Minute)
	if err != nil {
		return databasePoolSettings{}, err
	}
	return databasePoolSettings{
		maxConns:        maxConns,
		minConns:        minConns,
		maxConnLifetime: maxLifetime,
		maxConnIdleTime: maxIdleTime,
	}, nil
}

func poolIntSetting(lookup func(string) string, name string, fallback int32, allowZero bool) (int32, error) {
	raw := strings.TrimSpace(lookup(name))
	if raw == "" {
		return fallback, nil
	}
	value, err := strconv.ParseInt(raw, 10, 32)
	if err != nil || value < 0 || (!allowZero && value == 0) {
		return 0, fmt.Errorf("%s must be a %s integer", name, map[bool]string{true: "non-negative", false: "positive"}[allowZero])
	}
	return int32(value), nil
}

func poolDurationSetting(lookup func(string) string, name string, fallback time.Duration) (time.Duration, error) {
	raw := strings.TrimSpace(lookup(name))
	if raw == "" {
		return fallback, nil
	}
	value, err := time.ParseDuration(raw)
	if err != nil || value <= 0 {
		return 0, fmt.Errorf("%s must be a positive Go duration", name)
	}
	return value, nil
}

func NewStore(ctx context.Context, databaseURL string) (*Store, error) {
	if strings.TrimSpace(databaseURL) == "" {
		return nil, errors.New("DATABASE_URL must be configured")
	}
	poolConfig, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		return nil, fmt.Errorf("parse database configuration: %w", err)
	}
	settings, err := databasePoolSettingsFromEnv(os.Getenv)
	if err != nil {
		return nil, err
	}
	poolConfig.MaxConns = settings.maxConns
	poolConfig.MinConns = settings.minConns
	poolConfig.MaxConnLifetime = settings.maxConnLifetime
	poolConfig.MaxConnIdleTime = settings.maxConnIdleTime
	pool, err := pgxpool.NewWithConfig(ctx, poolConfig)
	if err != nil {
		return nil, fmt.Errorf("configure database pool: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("connect to database: %w", err)
	}
	store := &Store{pool: pool}
	if err := store.migrate(ctx); err != nil {
		pool.Close()
		return nil, err
	}
	return store, nil
}

func (s *Store) Close() { s.pool.Close() }

func (s *Store) Register(ctx context.Context, name, email, password string) (User, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return User{}, err
	}
	hash := derivePassword(password, salt)
	var user User
	err := s.pool.QueryRow(ctx, `
INSERT INTO users (name, email, password_hash, password_salt, email_verified)
VALUES ($1, lower($2), $3, $4, FALSE)
RETURNING id, name, email, role, is_active, email_verified, created_at
`, strings.TrimSpace(name), strings.TrimSpace(email), base64.RawStdEncoding.EncodeToString(hash), base64.RawStdEncoding.EncodeToString(salt)).Scan(
		&user.ID, &user.Name, &user.Email, &user.Role, &user.IsActive, &user.EmailVerified, &user.CreatedAt,
	)
	if err != nil {
		return User{}, err
	}
	return user, nil
}

func (s *Store) Authenticate(ctx context.Context, email, password string) (User, error) {
	var user User
	var encodedHash, encodedSalt string
	err := s.pool.QueryRow(ctx, `
SELECT id, name, email, role, is_active, email_verified, created_at, password_hash, password_salt
FROM users WHERE email = lower($1)
`, strings.TrimSpace(email)).Scan(&user.ID, &user.Name, &user.Email, &user.Role, &user.IsActive, &user.EmailVerified, &user.CreatedAt, &encodedHash, &encodedSalt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			// Spend comparable CPU for unknown emails to reduce account-enumeration timing differences.
			_ = derivePassword(password, []byte("microservices-dummy-salt"))
			return User{}, errors.New("invalid credentials")
		}
		return User{}, err
	}
	expected, err := base64.RawStdEncoding.DecodeString(encodedHash)
	if err != nil {
		return User{}, errors.New("invalid stored password hash")
	}
	salt, err := base64.RawStdEncoding.DecodeString(encodedSalt)
	if err != nil {
		return User{}, errors.New("invalid stored password salt")
	}
	actual := derivePassword(password, salt)
	if len(expected) != len(actual) || subtle.ConstantTimeCompare(expected, actual) != 1 || !user.IsActive {
		return User{}, errors.New("invalid credentials")
	}
	if !user.EmailVerified {
		return User{}, errors.New("email verification required")
	}
	return user, nil
}

func (s *Store) GetUser(ctx context.Context, email string) (User, error) {
	var user User
	err := s.pool.QueryRow(ctx, `
SELECT id, name, email, role, is_active, email_verified, created_at FROM users WHERE email = lower($1) AND is_active = TRUE AND email_verified = TRUE
`, email).Scan(&user.ID, &user.Name, &user.Email, &user.Role, &user.IsActive, &user.EmailVerified, &user.CreatedAt)
	return user, err
}

func (s *Store) CreateRefreshToken(ctx context.Context, userID int64, ttl time.Duration) (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	hash := sha256.Sum256([]byte(token))
	_, err := s.pool.Exec(ctx, `
INSERT INTO refresh_tokens (user_id, token_hash, expires_at) VALUES ($1, $2, $3)
`, userID, fmt.Sprintf("%x", hash), time.Now().Add(ttl))
	if err != nil {
		return "", err
	}
	return token, nil
}

func (s *Store) RotateRefreshToken(ctx context.Context, token string, ttl time.Duration) (User, string, error) {
	hash := sha256.Sum256([]byte(token))
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return User{}, "", err
	}
	defer tx.Rollback(ctx)

	var user User
	var tokenID int64
	var expiresAt time.Time
	err = tx.QueryRow(ctx, `
SELECT rt.id, rt.expires_at, u.id, u.name, u.email, u.role, u.is_active, u.email_verified, u.created_at
FROM refresh_tokens rt JOIN users u ON u.id = rt.user_id
WHERE rt.token_hash = $1 AND rt.revoked_at IS NULL AND u.is_active = TRUE AND u.email_verified = TRUE
FOR UPDATE OF rt
`, fmt.Sprintf("%x", hash)).Scan(&tokenID, &expiresAt, &user.ID, &user.Name, &user.Email, &user.Role, &user.IsActive, &user.EmailVerified, &user.CreatedAt)
	if err != nil {
		return User{}, "", errors.New("invalid refresh token")
	}
	if !expiresAt.After(time.Now()) {
		return User{}, "", errors.New("expired refresh token")
	}
	if _, err := tx.Exec(ctx, "UPDATE refresh_tokens SET revoked_at = NOW() WHERE id = $1", tokenID); err != nil {
		return User{}, "", err
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return User{}, "", err
	}
	next := base64.RawURLEncoding.EncodeToString(raw)
	nextHash := sha256.Sum256([]byte(next))
	if _, err := tx.Exec(ctx, `
INSERT INTO refresh_tokens (user_id, token_hash, expires_at) VALUES ($1, $2, $3)
`, user.ID, fmt.Sprintf("%x", nextHash), time.Now().Add(ttl)); err != nil {
		return User{}, "", err
	}
	if err := tx.Commit(ctx); err != nil {
		return User{}, "", err
	}
	return user, next, nil
}

func (s *Store) RevokeRefreshToken(ctx context.Context, token string) error {
	hash := sha256.Sum256([]byte(token))
	_, err := s.pool.Exec(ctx, "UPDATE refresh_tokens SET revoked_at = NOW() WHERE token_hash = $1 AND revoked_at IS NULL", fmt.Sprintf("%x", hash))
	return err
}

func (s *Store) ListUsers(ctx context.Context, limit, offset int) ([]User, error) {
	rows, err := s.pool.Query(ctx, `
SELECT id, name, email, role, is_active, email_verified, created_at
FROM users ORDER BY created_at DESC, id DESC LIMIT $1 OFFSET $2
`, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	users := make([]User, 0)
	for rows.Next() {
		var user User
		if err := rows.Scan(&user.ID, &user.Name, &user.Email, &user.Role, &user.IsActive, &user.EmailVerified, &user.CreatedAt); err != nil {
			return nil, err
		}
		users = append(users, user)
	}
	return users, rows.Err()
}

func (s *Store) UpdateUserRole(ctx context.Context, id int64, role string) (User, error) {
	var user User
	err := s.pool.QueryRow(ctx, `
UPDATE users SET role = $2, updated_at = NOW()
WHERE id = $1
RETURNING id, name, email, role, is_active, email_verified, created_at
`, id, role).Scan(&user.ID, &user.Name, &user.Email, &user.Role, &user.IsActive, &user.EmailVerified, &user.CreatedAt)
	return user, err
}

func (s *Store) UpdateUserStatus(ctx context.Context, id int64, active bool) (User, error) {
	var user User
	err := s.pool.QueryRow(ctx, `
UPDATE users SET is_active = $2, updated_at = NOW()
WHERE id = $1
RETURNING id, name, email, role, is_active, email_verified, created_at
`, id, active).Scan(&user.ID, &user.Name, &user.Email, &user.Role, &user.IsActive, &user.EmailVerified, &user.CreatedAt)
	return user, err
}

func derivePassword(password string, salt []byte) []byte {
	const iterations = 310000
	const keyLength = 32
	block := make([]byte, len(salt)+4)
	copy(block, salt)
	block[len(salt)+3] = 1
	u := hmacSHA256([]byte(password), block)
	result := append([]byte(nil), u...)
	for i := 1; i < iterations; i++ {
		u = hmacSHA256([]byte(password), u)
		for j := range result {
			result[j] ^= u[j]
		}
	}
	return result[:keyLength]
}

func hmacSHA256(key, value []byte) []byte {
	h := hmac.New(sha256.New, key)
	_, _ = h.Write(value)
	return h.Sum(nil)
}
