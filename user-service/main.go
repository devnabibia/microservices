package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"time"
)

type apiError struct {
	Error string `json:"error"`
}

func main() {
	internalToken := os.Getenv("AUTH_INTERNAL_TOKEN")
	if len(internalToken) < 32 {
		log.Fatal("AUTH_INTERNAL_TOKEN must contain at least 32 characters")
	}

	authURL := strings.TrimRight(os.Getenv("AUTH_SERVICE_URL"), "/")
	if authURL == "" {
		authURL = "http://localhost:8081"
	}
	limiterStore, err := newRateLimitStoreFromEnv()
	if err != nil {
		log.Fatalf("initialize rate limit store: %v", err)
	}
	defer limiterStore.Close()

	client := &http.Client{Timeout: 7 * time.Second}
	metrics := newHTTPMetrics()

	mux := http.NewServeMux()
	mux.HandleFunc("GET /metrics", metrics.handler)
	mux.HandleFunc("GET /health/live", livenessHandler("user-service"))
	ready := readinessHandler("user-service", func(ctx context.Context) error {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, authURL+"/health/ready", nil)
		if err == nil {
			req.Header.Set("X-Internal-Auth", internalToken)
		}
		if err != nil {
			return err
		}
		req.Header.Set("X-Internal-Auth", os.Getenv("AUTH_INTERNAL_TOKEN"))
		req.Header.Set("X-Internal-Auth", os.Getenv("AUTH_INTERNAL_TOKEN"))
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		if resp.StatusCode != http.StatusOK {
			return errors.New("auth service is not ready")
		}
		if err := limiterStore.Ping(ctx); err != nil {
			return errors.New("shared rate limit store is not ready")
		}
		return nil
	})
	mux.Handle("GET /health/ready", ready)
	mux.Handle("GET /health", ready)
	mux.HandleFunc("POST /user/register", proxyHandler(client, authURL+"/register"))
	mux.HandleFunc("GET /user/verify-email", proxyHandler(client, authURL+"/verify-email"))
	mux.HandleFunc("POST /user/verify-email/resend", proxyHandler(client, authURL+"/verify-email/resend"))
	mux.HandleFunc("POST /user/password-reset/request", proxyHandler(client, authURL+"/password-reset/request"))
	mux.HandleFunc("POST /user/password-reset/confirm", proxyHandler(client, authURL+"/password-reset/confirm"))
	mux.HandleFunc("POST /user/password/change", proxyHandler(client, authURL+"/password/change"))
	mux.HandleFunc("POST /user/login", proxyHandler(client, authURL+"/login"))
	mux.HandleFunc("POST /user/refresh", proxyHandler(client, authURL+"/refresh"))
	mux.HandleFunc("POST /user/logout", proxyHandler(client, authURL+"/logout"))
	mux.Handle("GET /user/sessions", proxyUserPathHandler(client, authURL))
	mux.Handle("DELETE /user/sessions/{id}", proxyUserPathHandler(client, authURL))
	mux.Handle("POST /user/sessions/revoke-all", proxyUserPathHandler(client, authURL))
	mux.HandleFunc("GET /user/verify", proxyHandler(client, authURL+"/verify"))
	mux.HandleFunc("GET /user/me", proxyHandler(client, authURL+"/me"))
	mux.Handle("GET /admin/users", proxyAdminHandler(client, authURL))
	mux.Handle("GET /admin/audit-events", proxyAdminHandler(client, authURL))
	mux.Handle("PATCH /admin/users/{id}/role", proxyAdminHandler(client, authURL))
	mux.Handle("PATCH /admin/users/{id}/status", proxyAdminHandler(client, authURL))

	server := &http.Server{
		Addr:              ":8080",
		Handler:           securityHeaders(requestIDMiddleware(metrics.middleware(rateLimitMiddlewareWithStore(mux, limiterStore)))),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	log.Printf("user-service listening on %s", server.Addr)
	runHTTPServer(server, nil)
}

func proxyHandler(client *http.Client, target string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		targetURL := target
		if r.URL.RawQuery != "" {
			targetURL += "?" + r.URL.RawQuery
		}
		var body io.Reader
		if r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
			defer r.Body.Close()
			body = r.Body
		}
		req, err := http.NewRequestWithContext(r.Context(), r.Method, targetURL, body)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, apiError{Error: "could not create auth request"})
			return
		}
		if contentType := r.Header.Get("Content-Type"); contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		if requestID := r.Header.Get("X-Request-ID"); requestID != "" {
			req.Header.Set("X-Request-ID", requestID)
		}
		if authorization := r.Header.Get("Authorization"); authorization != "" {
			req.Header.Set("Authorization", authorization)
		}
		req.Header.Set("X-Internal-Auth", os.Getenv("AUTH_INTERNAL_TOKEN"))
		resp, err := client.Do(req)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, apiError{Error: "authentication service unavailable"})
			return
		}
		defer resp.Body.Close()
		w.Header().Set("Content-Type", resp.Header.Get("Content-Type"))
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, io.LimitReader(resp.Body, 1<<20))
	}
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
		next.ServeHTTP(w, r)
	})
}

func proxyAdminHandler(client *http.Client, authURL string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		target := strings.TrimRight(authURL, "/") + r.URL.Path
		if r.URL.RawQuery != "" {
			target += "?" + r.URL.RawQuery
		}
		var body io.Reader
		if r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
			defer r.Body.Close()
			body = r.Body
		}
		req, err := http.NewRequestWithContext(r.Context(), r.Method, target, body)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, apiError{Error: "could not create admin request"})
			return
		}
		if contentType := r.Header.Get("Content-Type"); contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		if requestID := r.Header.Get("X-Request-ID"); requestID != "" {
			req.Header.Set("X-Request-ID", requestID)
		}
		if authorization := r.Header.Get("Authorization"); authorization != "" {
			req.Header.Set("Authorization", authorization)
		}
		req.Header.Set("X-Internal-Auth", os.Getenv("AUTH_INTERNAL_TOKEN"))
		resp, err := client.Do(req)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, apiError{Error: "authentication service unavailable"})
			return
		}
		defer resp.Body.Close()
		w.Header().Set("Content-Type", resp.Header.Get("Content-Type"))
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, io.LimitReader(resp.Body, 1<<20))
	})
}

func proxyUserPathHandler(client *http.Client, authURL string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := strings.TrimPrefix(r.URL.Path, "/user")
		target := strings.TrimRight(authURL, "/") + path
		if r.URL.RawQuery != "" {
			target += "?" + r.URL.RawQuery
		}
		var body io.Reader
		if r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
			defer r.Body.Close()
			body = r.Body
		}
		req, err := http.NewRequestWithContext(r.Context(), r.Method, target, body)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, apiError{Error: "could not create auth request"})
			return
		}
		for _, header := range []string{"Content-Type", "Authorization", "X-Request-ID"} {
			if value := r.Header.Get(header); value != "" {
				req.Header.Set(header, value)
			}
		}
		req.Header.Set("X-Internal-Auth", os.Getenv("AUTH_INTERNAL_TOKEN"))
		resp, err := client.Do(req)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, apiError{Error: "authentication service unavailable"})
			return
		}
		defer resp.Body.Close()
		w.Header().Set("Content-Type", resp.Header.Get("Content-Type"))
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, io.LimitReader(resp.Body, 1<<20))
	})
}
