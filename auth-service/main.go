package main

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"
)

type credentials struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

type registration struct {
	Name     string `json:"name"`
	Email    string `json:"email"`
	Password string `json:"password"`
}

type refreshRequest struct {
	RefreshToken string `json:"refresh_token"`
}

type emailRequest struct {
	Email string `json:"email"`
}

type passwordResetRequest struct {
	Token    string `json:"token"`
	Password string `json:"password"`
}

type apiError struct {
	Error string `json:"error"`
}

var emailPattern = regexp.MustCompile(`^[^\s@]+@[^\s@]+\.[^\s@]+$`)

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	store, err := NewStore(ctx, os.Getenv("DATABASE_URL"))
	cancel()
	if err != nil {
		log.Fatal(err)
	}
	defer store.Close()

	internalToken := os.Getenv("AUTH_INTERNAL_TOKEN")
	if len(internalToken) < 32 {
		log.Fatal("AUTH_INTERNAL_TOKEN must contain at least 32 characters")
	}

	secret := os.Getenv("JWT_SECRET")
	if len(secret) < 32 {
		log.Fatal("JWT_SECRET must contain at least 32 characters")
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /health/live", livenessHandler("auth-service"))
	ready := readinessHandler("auth-service", func(ctx context.Context) error {
		return store.pool.Ping(ctx)
	})
	mux.Handle("GET /health/ready", ready)
	mux.Handle("GET /health", ready)

	mailer := NewMailerFromEnv()
	encryption, encryptionErr := NewOutboxCipherFromEnv()
	if encryptionErr != nil && mailer.Configured() {
		log.Printf("email outbox disabled: %v", encryptionErr)
	}
	maintenanceContext, cancelMaintenance := context.WithCancel(context.Background())
	maintenanceDone := make(chan struct{})
	go func() {
		defer close(maintenanceDone)
		runStoreMaintenance(maintenanceContext, store)
	}()

	workerDone := make(chan struct{})
	workerCancel := context.CancelFunc(func() {})
	if mailer.Configured() && encryption != nil {
		workerContext, cancelWorker := context.WithCancel(context.Background())
		workerCancel = cancelWorker
		go func() {
			defer close(workerDone)
			runEmailOutbox(workerContext, store, mailer, encryption)
		}()
	} else {
		close(workerDone)
	}
	mux.HandleFunc("POST /register", registerHandler(store, mailer, encryption))
	mux.HandleFunc("GET /verify-email", verifyEmailHandler(store))
	mux.HandleFunc("POST /verify-email/resend", resendVerificationHandler(store, mailer, encryption))
	mux.HandleFunc("POST /password-reset/request", requestPasswordResetHandler(store, mailer, encryption))
	mux.HandleFunc("POST /password-reset/confirm", confirmPasswordResetHandler(store))
	mux.HandleFunc("POST /password/change", changePasswordHandler(store, secret))
	mux.HandleFunc("POST /login", loginHandler(store, secret))
	mux.HandleFunc("POST /refresh", refreshHandler(store, secret))
	mux.HandleFunc("POST /logout", logoutHandler(store))
	mux.HandleFunc("GET /sessions", listSessionsHandler(store, secret))
	mux.HandleFunc("DELETE /sessions/{id}", revokeSessionHandler(store, secret))
	mux.HandleFunc("POST /sessions/revoke-all", revokeAllSessionsHandler(store, secret))
	mux.HandleFunc("GET /verify", verifyHandler(store, secret))
	mux.HandleFunc("GET /me", meHandler(store, secret))
	mux.Handle("GET /admin/users", adminOnly(store, secret, listUsersHandler(store)))
	mux.Handle("GET /admin/audit-events", adminOnly(store, secret, listAuditEventsHandler(store)))
	mux.Handle("PATCH /admin/users/{id}/role", adminOnly(store, secret, updateUserRoleHandler(store)))
	mux.Handle("PATCH /admin/users/{id}/status", adminOnly(store, secret, updateUserStatusHandler(store)))

	server := &http.Server{
		Addr:              ":8081",
		Handler:           securityHeaders(requestIDMiddleware(internalAuthMiddleware(mux, internalToken))),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	log.Printf("auth-service listening on %s", server.Addr)
	runHTTPServer(server, func() {
		cancelMaintenance()
		select {
		case <-maintenanceDone:
		case <-time.After(2 * time.Second):
			log.Printf("database maintenance did not stop before shutdown deadline")
		}
		workerCancel()
		select {
		case <-workerDone:
		case <-time.After(12 * time.Second):
			log.Printf("email outbox worker did not stop before shutdown deadline")
		}
	})
}

func registerHandler(store *Store, mailer *Mailer, encryption *outboxCipher) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var input registration
		if err := decodeJSON(w, r, &input); err != nil {
			writeJSON(w, http.StatusBadRequest, apiError{Error: "invalid JSON request"})
			return
		}
		input.Name = strings.TrimSpace(input.Name)
		input.Email = strings.TrimSpace(input.Email)
		if input.Name == "" || len(input.Name) > 120 || !emailPattern.MatchString(input.Email) || len(input.Email) > 254 || len(input.Password) < 10 || len(input.Password) > 128 {
			writeJSON(w, http.StatusBadRequest, apiError{Error: "provide a name, valid email, and password between 10 and 128 characters"})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		user, err := store.Register(ctx, input.Name, input.Email, input.Password)
		if err != nil {
			if strings.Contains(err.Error(), "duplicate key") {
				writeJSON(w, http.StatusConflict, apiError{Error: "an account with this email already exists"})
				return
			}
			log.Printf("register user: %v", err)
			writeJSON(w, http.StatusInternalServerError, apiError{Error: "could not create account"})
			return
		}
		if err := store.RecordAuditEvent(ctx, &user.ID, &user.ID, "user_registered"); err != nil {
			log.Printf("record registration audit event: %v", err)
		}
		queued := false
		if mailer.Configured() && encryption != nil {
			if queueErr := store.IssueAccountTokenAndQueueEmail(ctx, user.ID, user.Email, "verify_email", 24*time.Hour, encryption); queueErr == nil {
				queued = true
			} else {
				log.Printf("queue verification email: %v", queueErr)
			}
		}
		writeJSON(w, http.StatusCreated, map[string]interface{}{"user": user, "verification_email_queued": queued, "message": "account created; verify your email before signing in"})
	}
}

func verifyEmailHandler(store *Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token := strings.TrimSpace(r.URL.Query().Get("token"))
		if token == "" {
			writeJSON(w, http.StatusBadRequest, apiError{Error: "verification token is required"})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		user, err := store.VerifyEmail(ctx, token)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, apiError{Error: "verification link is invalid, expired, or already used"})
			return
		}
		if err := store.RecordAuditEvent(ctx, &user.ID, &user.ID, "email_verified"); err != nil {
			log.Printf("record email verification audit event: %v", err)
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{"message": "email verified; you can now sign in", "user": user})
	}
}

func resendVerificationHandler(store *Store, mailer *Mailer, encryption *outboxCipher) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var input emailRequest
		if err := decodeJSON(w, r, &input); err != nil || !emailPattern.MatchString(input.Email) {
			writeJSON(w, http.StatusBadRequest, apiError{Error: "valid email is required"})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		user, err := store.FindUserByEmail(ctx, input.Email)
		if err == nil && !user.EmailVerified && mailer.Configured() && encryption != nil {
			if queueErr := store.IssueAccountTokenAndQueueEmail(ctx, user.ID, user.Email, "verify_email", 24*time.Hour, encryption); queueErr != nil {
				log.Printf("queue verification email: %v", queueErr)
			}
		}
		writeJSON(w, http.StatusAccepted, map[string]string{"message": "if the account exists and needs verification, an email will be sent"})
	}
}

func requestPasswordResetHandler(store *Store, mailer *Mailer, encryption *outboxCipher) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var input emailRequest
		if err := decodeJSON(w, r, &input); err != nil || !emailPattern.MatchString(input.Email) {
			writeJSON(w, http.StatusBadRequest, apiError{Error: "valid email is required"})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		user, err := store.FindUserByEmail(ctx, input.Email)
		if err == nil && user.EmailVerified && mailer.Configured() && encryption != nil {
			if queueErr := store.IssueAccountTokenAndQueueEmail(ctx, user.ID, user.Email, "password_reset", time.Hour, encryption); queueErr != nil {
				log.Printf("queue password reset email: %v", queueErr)
			} else if auditErr := store.RecordAuditEvent(ctx, &user.ID, &user.ID, "password_reset_requested"); auditErr != nil {
				log.Printf("record password reset request: %v", auditErr)
			}
		}
		writeJSON(w, http.StatusAccepted, map[string]string{"message": "if an eligible account exists, password reset instructions will be sent"})
	}
}

func confirmPasswordResetHandler(store *Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var input passwordResetRequest
		if err := decodeJSON(w, r, &input); err != nil || strings.TrimSpace(input.Token) == "" || len(input.Password) < 10 || len(input.Password) > 128 {
			writeJSON(w, http.StatusBadRequest, apiError{Error: "a reset token and password between 10 and 128 characters are required"})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
		defer cancel()
		user, err := store.ResetPassword(ctx, input.Token, input.Password)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, apiError{Error: "password reset token is invalid, expired, or already used"})
			return
		}
		if auditErr := store.RecordAuditEvent(ctx, &user.ID, &user.ID, "password_reset_completed"); auditErr != nil {
			log.Printf("record password reset completion: %v", auditErr)
		}
		writeJSON(w, http.StatusOK, map[string]string{"message": "password updated; sign in again"})
	}
}

func loginHandler(store *Store, secret string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var input credentials
		if err := decodeJSON(w, r, &input); err != nil {
			writeJSON(w, http.StatusBadRequest, apiError{Error: "invalid JSON request"})
			return
		}
		if !emailPattern.MatchString(input.Email) || input.Password == "" {
			writeJSON(w, http.StatusBadRequest, apiError{Error: "valid email and password are required"})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		user, err := store.Authenticate(ctx, input.Email, input.Password)
		if err != nil {
			if err.Error() == "email verification required" {
				writeJSON(w, http.StatusForbidden, apiError{Error: "verify your email before signing in"})
			} else if err.Error() == "invalid credentials" {
				if auditErr := store.RecordAuditEvent(ctx, nil, nil, "login_failed"); auditErr != nil {
					log.Printf("record failed login audit event: %v", auditErr)
				}
				writeJSON(w, http.StatusUnauthorized, apiError{Error: "invalid credentials"})
			} else {
				log.Printf("authenticate user: %v", err)
				writeJSON(w, http.StatusInternalServerError, apiError{Error: "could not authenticate"})
			}
			return
		}
		access, expiresAt, err := CreateToken(user.Email, secret, time.Now().Add(15*time.Minute))
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, apiError{Error: "could not create access token"})
			return
		}
		refresh, err := store.CreateRefreshToken(ctx, user.ID, 30*24*time.Hour)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, apiError{Error: "could not create refresh token"})
			return
		}
		if err := store.RecordAuditEvent(ctx, &user.ID, &user.ID, "login_succeeded"); err != nil {
			log.Printf("record login audit event: %v", err)
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"access_token": access, "refresh_token": refresh, "token_type": "Bearer",
			"expires_at": expiresAt.UTC().Format(time.RFC3339), "user": user,
		})
	}
}

func refreshHandler(store *Store, secret string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var input refreshRequest
		if err := decodeJSON(w, r, &input); err != nil || input.RefreshToken == "" {
			writeJSON(w, http.StatusBadRequest, apiError{Error: "refresh_token is required"})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		user, nextRefresh, err := store.RotateRefreshToken(ctx, input.RefreshToken, 30*24*time.Hour)
		if err != nil {
			writeJSON(w, http.StatusUnauthorized, apiError{Error: "invalid or expired refresh token"})
			return
		}
		access, expiresAt, err := CreateToken(user.Email, secret, time.Now().Add(15*time.Minute))
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, apiError{Error: "could not create access token"})
			return
		}
		if err := store.RecordAuditEvent(ctx, &user.ID, &user.ID, "refresh_token_rotated"); err != nil {
			log.Printf("record refresh audit event: %v", err)
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"access_token": access, "refresh_token": nextRefresh, "token_type": "Bearer",
			"expires_at": expiresAt.UTC().Format(time.RFC3339), "user": user,
		})
	}
}

func logoutHandler(store *Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var input refreshRequest
		if err := decodeJSON(w, r, &input); err != nil || input.RefreshToken == "" {
			writeJSON(w, http.StatusBadRequest, apiError{Error: "refresh_token is required"})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		if err := store.RevokeRefreshToken(ctx, input.RefreshToken); err != nil {
			writeJSON(w, http.StatusInternalServerError, apiError{Error: "could not revoke session"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"message": "logged out"})
	}
}

func verifyHandler(store *Store, secret string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		email, err := bearerSubject(r, secret)
		if err != nil {
			writeJSON(w, http.StatusUnauthorized, apiError{Error: "invalid or expired access token"})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		user, err := store.GetUser(ctx, email)
		if err != nil || !user.IsActive {
			writeJSON(w, http.StatusUnauthorized, apiError{Error: "active account required"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{"valid": true, "email": email, "role": user.Role})
	}
}

func meHandler(store *Store, secret string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		email, err := bearerSubject(r, secret)
		if err != nil {
			writeJSON(w, http.StatusUnauthorized, apiError{Error: "invalid or expired access token"})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		user, err := store.GetUser(ctx, email)
		if err != nil {
			writeJSON(w, http.StatusNotFound, apiError{Error: "user not found"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{"user": user})
	}
}

func bearerSubject(r *http.Request, secret string) (string, error) {
	header := r.Header.Get("Authorization")
	if !strings.HasPrefix(header, "Bearer ") {
		return "", errors.New("bearer token required")
	}
	return VerifyToken(strings.TrimPrefix(header, "Bearer "), secret, time.Now())
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst interface{}) error {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	defer r.Body.Close()
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(dst); err != nil {
		return err
	}
	if err := decoder.Decode(new(interface{})); err != io.EOF {
		return errors.New("request must contain exactly one JSON value")
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, value interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}


// internalAuthMiddleware prevents direct public access to authentication and account
// operations when the service is deployed behind a public hosting ingress. Only
// liveness/readiness probes are exempt; all business routes require the gateway token.
func internalAuthMiddleware(next http.Handler, expected string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health/live" || r.URL.Path == "/health/ready" || r.URL.Path == "/health" {
			next.ServeHTTP(w, r)
			return
		}
		provided := r.Header.Get("X-Internal-Auth")
		if provided == "" || subtle.ConstantTimeCompare([]byte(provided), []byte(expected)) != 1 {
			writeJSON(w, http.StatusUnauthorized, apiError{Error: "unauthorized internal request"})
			return
		}
		next.ServeHTTP(w, r)
	})
}
