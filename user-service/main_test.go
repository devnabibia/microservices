package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestProxyPreservesStatusBodyAndAuthorization(t *testing.T) {
	auth := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/register" || r.Method != http.MethodPost {
			t.Fatalf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer test-token" {
			t.Fatal("authorization header was not forwarded")
		}
		if r.Header.Get("X-Request-ID") != "trace-test-123" {
			t.Fatal("request ID was not forwarded")
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(`{"error":"account exists"}`))
	}))
	defer auth.Close()

	handler := proxyHandler(&http.Client{Timeout: time.Second}, auth.URL+"/register")
	req := httptest.NewRequest(http.MethodPost, "/user/register", strings.NewReader(`{"name":"A"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer test-token")
	req.Header.Set("X-Request-ID", "trace-test-123")
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, req)

	if recorder.Code != http.StatusConflict || !strings.Contains(recorder.Body.String(), "account exists") {
		t.Fatalf("unexpected response: %d %s", recorder.Code, recorder.Body.String())
	}
}

func TestProxyMapsUnavailableServiceToBadGateway(t *testing.T) {
	handler := proxyHandler(&http.Client{Timeout: time.Second}, "http://127.0.0.1:1")
	req := httptest.NewRequest(http.MethodGet, "/user/me", nil)
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, req)
	if recorder.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusBadGateway)
	}
}

func TestAdminProxyPreservesPathQueryAndMethod(t *testing.T) {
	auth := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/admin/users/42/role" || r.URL.Query().Get("source") != "test" || r.Method != http.MethodPatch {
			t.Fatalf("unexpected forwarded request: %s %s", r.Method, r.URL.String())
		}
		if r.Header.Get("Authorization") != "Bearer admin-token" {
			t.Fatal("authorization header was not forwarded")
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer auth.Close()

	handler := proxyAdminHandler(&http.Client{Timeout: time.Second}, auth.URL)
	req := httptest.NewRequest(http.MethodPatch, "/admin/users/42/role?source=test", strings.NewReader(`{"role":"admin"}`))
	req.Header.Set("Authorization", "Bearer admin-token")
	req.Header.Set("Content-Type", "application/json")
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, req)
	if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), `"ok":true`) {
		t.Fatalf("unexpected response: %d %s", recorder.Code, recorder.Body.String())
	}
}

func TestProxyForwardsQueryParameters(t *testing.T) {
	auth := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/verify-email" || r.URL.Query().Get("token") != "opaque-token" {
			t.Fatalf("query was not forwarded: %s", r.URL.String())
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer auth.Close()

	handler := proxyHandler(&http.Client{Timeout: time.Second}, auth.URL+"/verify-email")
	req := httptest.NewRequest(http.MethodGet, "/user/verify-email?token=opaque-token", nil)
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, req)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusOK)
	}
}

func TestSecurityHeadersAreSet(t *testing.T) {
	handler := securityHeaders(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/health", nil))

	expected := map[string]string{
		"X-Content-Type-Options":  "nosniff",
		"X-Frame-Options":         "DENY",
		"Referrer-Policy":         "no-referrer",
		"Permissions-Policy":      "camera=(), microphone=(), geolocation=()",
		"Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
	}
	for name, want := range expected {
		if got := recorder.Header().Get(name); got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
}


func TestUserSessionProxyMapsGatewayPathAndForwardsAuthorization(t *testing.T) {
	auth := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/sessions/123" || r.Method != http.MethodDelete {
			t.Fatalf("unexpected forwarded request: %s %s", r.Method, r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer user-token" {
			t.Fatal("authorization header was not forwarded")
		}
		if r.Header.Get("X-Request-ID") != "session-trace-123" {
			t.Fatal("request ID was not forwarded")
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"message":"session revoked"}`))
	}))
	defer auth.Close()

	handler := proxyUserPathHandler(&http.Client{Timeout: time.Second}, auth.URL)
	req := httptest.NewRequest(http.MethodDelete, "/user/sessions/123", nil)
	req.Header.Set("Authorization", "Bearer user-token")
	req.Header.Set("X-Request-ID", "session-trace-123")
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, req)

	if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), "session revoked") {
		t.Fatalf("unexpected response: %d %s", recorder.Code, recorder.Body.String())
	}
}
