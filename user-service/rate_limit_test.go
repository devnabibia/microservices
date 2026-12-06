package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestRateLimiterRefillsAndSeparatesClients(t *testing.T) {
	limiter := newRateLimiter(1, 1)
	now := time.Now()
	if !limiter.allow("client-a", now) {
		t.Fatal("first request should be allowed")
	}
	if limiter.allow("client-a", now) {
		t.Fatal("second immediate request should be rejected")
	}
	if !limiter.allow("client-b", now) {
		t.Fatal("different client should have an independent bucket")
	}
	if !limiter.allow("client-a", now.Add(time.Second)) {
		t.Fatal("bucket should refill")
	}
}

func TestRateLimitPoliciesAreRouteSpecific(t *testing.T) {
	tests := []struct {
		method   string
		path     string
		name     string
		capacity int
	}{
		{http.MethodPost, "/user/login", "login", 10},
		{http.MethodPost, "/user/register", "register", 5},
		{http.MethodPost, "/user/password-reset/request", "recovery", 3},
		{http.MethodPost, "/user/verify-email/resend", "recovery", 3},
		{http.MethodPost, "/user/password-reset/confirm", "reset-confirm", 5},
		{http.MethodPost, "/user/password/change", "password-change", 5},
		{http.MethodPost, "/user/refresh", "refresh", 20},
		{http.MethodGet, "/admin/users", "admin", 30},
		{http.MethodGet, "/health/live", "default", 60},
	}
	for _, test := range tests {
		policy := policyForRequest(test.method, test.path)
		if policy.name != test.name || policy.capacity != test.capacity {
			t.Errorf("%s %s policy = %#v, want %s/%d", test.method, test.path, policy, test.name, test.capacity)
		}
	}
}

func TestRateLimitMiddlewareLimitsLoginWithoutBlockingHealth(t *testing.T) {
	handler := rateLimitMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	for i := 0; i < 10; i++ {
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodPost, "/user/login", nil))
		if recorder.Code != http.StatusNoContent {
			t.Fatalf("login request %d status = %d", i, recorder.Code)
		}
	}
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodPost, "/user/login", nil))
	if recorder.Code != http.StatusTooManyRequests {
		t.Fatalf("login status = %d, want %d", recorder.Code, http.StatusTooManyRequests)
	}
	if got := recorder.Header().Get("Retry-After"); got != "5" {
		t.Fatalf("login Retry-After = %q, want 5", got)
	}
	health := httptest.NewRecorder()
	handler.ServeHTTP(health, httptest.NewRequest(http.MethodGet, "/health/live", nil))
	if health.Code != http.StatusNoContent {
		t.Fatalf("health status = %d, want %d", health.Code, http.StatusNoContent)
	}
}
