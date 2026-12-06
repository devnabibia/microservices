package main

import (
	"encoding/json"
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
	authURL := strings.TrimRight(os.Getenv("AUTH_SERVICE_URL"), "/")
	if authURL == "" {
		authURL = "http://localhost:8081"
	}
	client := &http.Client{Timeout: 7 * time.Second}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "service": "user-service"})
	})
	mux.HandleFunc("POST /user/register", proxyHandler(client, authURL+"/register"))
	mux.HandleFunc("GET /user/verify-email", proxyHandler(client, authURL+"/verify-email"))
	mux.HandleFunc("POST /user/verify-email/resend", proxyHandler(client, authURL+"/verify-email/resend"))
	mux.HandleFunc("POST /user/password-reset/request", proxyHandler(client, authURL+"/password-reset/request"))
	mux.HandleFunc("POST /user/password-reset/confirm", proxyHandler(client, authURL+"/password-reset/confirm"))
	mux.HandleFunc("POST /user/login", proxyHandler(client, authURL+"/login"))
	mux.HandleFunc("POST /user/refresh", proxyHandler(client, authURL+"/refresh"))
	mux.HandleFunc("POST /user/logout", proxyHandler(client, authURL+"/logout"))
	mux.HandleFunc("GET /user/verify", proxyHandler(client, authURL+"/verify"))
	mux.HandleFunc("GET /user/me", proxyHandler(client, authURL+"/me"))
	mux.Handle("GET /admin/users", proxyAdminHandler(client, authURL))
	mux.Handle("GET /admin/audit-events", proxyAdminHandler(client, authURL))
	mux.Handle("PATCH /admin/users/{id}/role", proxyAdminHandler(client, authURL))
	mux.Handle("PATCH /admin/users/{id}/status", proxyAdminHandler(client, authURL))

	server := &http.Server{
		Addr:              ":8080",
		Handler:           rateLimitMiddleware(securityHeaders(mux)),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	log.Printf("user-service listening on %s", server.Addr)
	log.Fatal(server.ListenAndServe())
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
		if authorization := r.Header.Get("Authorization"); authorization != "" {
			req.Header.Set("Authorization", authorization)
		}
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
		if authorization := r.Header.Get("Authorization"); authorization != "" {
			req.Header.Set("Authorization", authorization)
		}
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
