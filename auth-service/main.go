package main

import (
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"time"
)

type credentials struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

type apiError struct {
	Error string `json:"error"`
}

func main() {
	cfg, err := loadConfig()
	if err != nil {
		log.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "service": "auth-service"})
	})
	mux.HandleFunc("POST /login", loginHandler(cfg))
	mux.HandleFunc("GET /verify", verifyHandler(cfg))

	server := &http.Server{
		Addr:              ":8081",
		Handler:           securityHeaders(mux),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	log.Printf("auth-service listening on %s", server.Addr)
	log.Fatal(server.ListenAndServe())
}

func loadConfig() (Config, error) {
	cfg := Config{
		Username: os.Getenv("AUTH_USERNAME"),
		Password: os.Getenv("AUTH_PASSWORD"),
		Secret:   os.Getenv("JWT_SECRET"),
	}
	if cfg.Username == "" || cfg.Password == "" {
		return cfg, errors.New("AUTH_USERNAME and AUTH_PASSWORD must be configured")
	}
	if len(cfg.Secret) < 32 {
		return cfg, errors.New("JWT_SECRET must contain at least 32 characters")
	}
	return cfg, nil
}

func loginHandler(cfg Config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var input credentials
		if err := decodeJSON(w, r, &input); err != nil {
			writeJSON(w, http.StatusBadRequest, apiError{Error: "invalid JSON request"})
			return
		}
		if strings.TrimSpace(input.Username) == "" || input.Password == "" || len(input.Username) > 128 || len(input.Password) > 1024 {
			writeJSON(w, http.StatusBadRequest, apiError{Error: "username and password are required"})
			return
		}
		if !AuthenticateUser(input.Username, input.Password, cfg) {
			writeJSON(w, http.StatusUnauthorized, apiError{Error: "invalid credentials"})
			return
		}

		token, expiresAt, err := CreateToken(input.Username, cfg.Secret, time.Now().Add(15*time.Minute))
		if err != nil {
			log.Printf("create token: %v", err)
			writeJSON(w, http.StatusInternalServerError, apiError{Error: "could not create access token"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"access_token": token,
			"token_type":   "Bearer",
			"expires_at":   expiresAt.UTC().Format(time.RFC3339),
		})
	}
}

func verifyHandler(cfg Config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		header := r.Header.Get("Authorization")
		if !strings.HasPrefix(header, "Bearer ") {
			writeJSON(w, http.StatusUnauthorized, apiError{Error: "bearer token required"})
			return
		}
		username, err := VerifyToken(strings.TrimPrefix(header, "Bearer "), cfg.Secret, time.Now())
		if err != nil {
			writeJSON(w, http.StatusUnauthorized, apiError{Error: "invalid or expired token"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{"valid": true, "username": username})
	}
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
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}
