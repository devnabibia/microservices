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

type schemaMigration struct {
	version    int64
	statements []string
}

func (s *Store) migrate(ctx context.Context) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin schema migration: %w", err)
	}
	defer tx.Rollback(ctx)

	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(8452913748291)"); err != nil {
		return fmt.Errorf("lock schema migrations: %w", err)
	}
	if _, err := tx.Exec(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		version BIGINT PRIMARY KEY,
		applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
	)`); err != nil {
		return fmt.Errorf("create schema migration ledger: %w", err)
	}
	var currentVersion int64
	if err := tx.QueryRow(ctx, "SELECT COALESCE(MAX(version), 0) FROM schema_migrations").Scan(&currentVersion); err != nil {
		return fmt.Errorf("read schema migration version: %w", err)
	}

	migrations := []schemaMigration{
		{
			version:    1,
			statements: []string{
				`CREATE TABLE IF NOT EXISTS users (
			id BIGSERIAL PRIMARY KEY,
			name VARCHAR(120) NOT NULL,
			email VARCHAR(254) NOT NULL UNIQUE,
			password_hash TEXT NOT NULL,
			password_salt TEXT NOT NULL,
			role VARCHAR(32) NOT NULL DEFAULT 'user',
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		)`,
				`ALTER TABLE users ADD COLUMN IF NOT EXISTS is_active BOOLEAN NOT NULL DEFAULT TRUE`,
				`ALTER TABLE users ADD COLUMN IF NOT EXISTS email_verified BOOLEAN NOT NULL DEFAULT TRUE`,
				`CREATE TABLE IF NOT EXISTS account_tokens (id BIGSERIAL PRIMARY KEY, user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE, token_hash CHAR(64) NOT NULL UNIQUE, purpose VARCHAR(32) NOT NULL, expires_at TIMESTAMPTZ NOT NULL, consumed_at TIMESTAMPTZ, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW())`,
				"CREATE INDEX IF NOT EXISTS idx_account_tokens_user_purpose ON account_tokens(user_id, purpose)",
				"CREATE UNIQUE INDEX IF NOT EXISTS idx_account_tokens_one_active ON account_tokens(user_id, purpose) WHERE consumed_at IS NULL",
				"CREATE INDEX IF NOT EXISTS idx_account_tokens_expiry ON account_tokens(expires_at)",
				`CREATE TABLE IF NOT EXISTS audit_events (
			id BIGSERIAL PRIMARY KEY,
			actor_user_id BIGINT REFERENCES users(id) ON DELETE SET NULL,
			target_user_id BIGINT REFERENCES users(id) ON DELETE SET NULL,
			action VARCHAR(64) NOT NULL,
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		)`,
				"CREATE INDEX IF NOT EXISTS idx_audit_events_created_at ON audit_events(created_at DESC)",
				`CREATE TABLE IF NOT EXISTS refresh_tokens (
			id BIGSERIAL PRIMARY KEY,
			user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			token_hash CHAR(64) NOT NULL UNIQUE,
			expires_at TIMESTAMPTZ NOT NULL,
			revoked_at TIMESTAMPTZ,
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		)`,
				"CREATE INDEX IF NOT EXISTS idx_refresh_tokens_user_id ON refresh_tokens(user_id)",
				"CREATE INDEX IF NOT EXISTS idx_refresh_tokens_expires_at ON refresh_tokens(expires_at)",
				`CREATE TABLE IF NOT EXISTS email_outbox (
			id BIGSERIAL PRIMARY KEY,
			user_id BIGINT REFERENCES users(id) ON DELETE SET NULL,
			recipient VARCHAR(254) NOT NULL,
			purpose VARCHAR(32) NOT NULL CHECK (purpose IN ('verify_email', 'password_reset')),
			encrypted_payload BYTEA NOT NULL,
			expires_at TIMESTAMPTZ NOT NULL,
			attempts INTEGER NOT NULL DEFAULT 0,
			next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
			locked_until TIMESTAMPTZ,
			sent_at TIMESTAMPTZ,
			dead_at TIMESTAMPTZ,
			last_error VARCHAR(500),
			created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		)`,
				"ALTER TABLE email_outbox ADD COLUMN IF NOT EXISTS expires_at TIMESTAMPTZ",
				"UPDATE email_outbox SET expires_at = created_at + CASE WHEN purpose = 'password_reset' THEN INTERVAL '1 hour' ELSE INTERVAL '24 hours' END WHERE expires_at IS NULL",
				"ALTER TABLE email_outbox ALTER COLUMN expires_at SET NOT NULL",
				"CREATE INDEX IF NOT EXISTS idx_email_outbox_pending ON email_outbox(next_attempt_at, created_at) WHERE sent_at IS NULL AND dead_at IS NULL",
				"CREATE INDEX IF NOT EXISTS idx_email_outbox_expires_at ON email_outbox(expires_at) WHERE sent_at IS NULL AND dead_at IS NULL",
				"CREATE INDEX IF NOT EXISTS idx_email_outbox_sent_at ON email_outbox(sent_at) WHERE sent_at IS NOT NULL",
				"CREATE INDEX IF NOT EXISTS idx_email_outbox_dead_at ON email_outbox(dead_at) WHERE dead_at IS NOT NULL",
			},
		},
	}
	for _, migration := range migrations {
		if migration.version <= currentVersion {
			continue
		}
		for _, statement := range migration.statements {
			if _, err := tx.Exec(ctx, statement); err != nil {
				return fmt.Errorf("apply schema migration %d: %w", migration.version, err)
			}
		}
		if _, err := tx.Exec(ctx, "INSERT INTO schema_migrations (version) VALUES ($1)", migration.version); err != nil {
			return fmt.Errorf("record schema migration %d: %w", migration.version, err)
		}
		currentVersion = migration.version
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit schema migrations: %w", err)
	}
	return nil
}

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
