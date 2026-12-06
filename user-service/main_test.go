package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestLoginProxyPreservesAuthStatusAndBody(t *testing.T) {
	auth := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/login" {
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"invalid credentials"}`))
	}))
	defer auth.Close()

	req := httptest.NewRequest(http.MethodPost, "/user/login", strings.NewReader(`{"username":"x","password":"bad"}`))
	recorder := httptest.NewRecorder()
	proxyJSON(recorder, req, &http.Client{Timeout: time.Second}, auth.URL+"/login")

	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusUnauthorized)
	}
	if !strings.Contains(recorder.Body.String(), "invalid credentials") {
		t.Fatalf("unexpected response body: %s", recorder.Body.String())
	}
}

func TestLoginProxyMapsUnavailableAuthServiceToBadGateway(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/user/login", strings.NewReader(`{"username":"x","password":"y"}`))
	recorder := httptest.NewRecorder()
	proxyJSON(recorder, req, &http.Client{Timeout: time.Second}, "http://127.0.0.1:1")

	if recorder.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusBadGateway)
	}
}
