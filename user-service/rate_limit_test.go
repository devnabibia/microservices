package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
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


func TestRedisRateLimitStoreSharesBucketsAcrossInstances(t *testing.T) {
	redisURL := os.Getenv("REDIS_URL")
	if redisURL == "" {
		t.Skip("REDIS_URL is not set; Redis integration test skipped")
	}
	first, err := newRedisRateLimitStore(redisURL)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, err := newRedisRateLimitStore(redisURL)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := first.Ping(ctx); err != nil {
		t.Fatalf("Redis ping failed: %v", err)
	}
	key := "redis-rate-limit-test-" + time.Now().UTC().Format("20060102150405.000000000")
	policy := rateLimitPolicy{name: "integration-test", capacity: 1, perSec: 0.1}

	allowed, err := first.Allow(ctx, key, policy)
	if err != nil || !allowed {
		t.Fatalf("first request allowed=%v err=%v; want allowed", allowed, err)
	}
	allowed, err = second.Allow(ctx, key, policy)
	if err != nil {
		t.Fatal(err)
	}
	if allowed {
		t.Fatal("second client must share the exhausted Redis bucket")
	}
}

type failingRateLimitStore struct{}

func (failingRateLimitStore) Allow(context.Context, string, rateLimitPolicy) (bool, error) {
	return false, errors.New("Redis unavailable")
}
func (failingRateLimitStore) Ping(context.Context) error { return errors.New("Redis unavailable") }
func (failingRateLimitStore) Close() error               { return nil }

func TestRateLimitStoreFailureFailsClosed(t *testing.T) {
	handler := rateLimitMiddlewareWithStore(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}), failingRateLimitStore{})
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodPost, "/user/login", nil))
	if recorder.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusServiceUnavailable)
	}
}


func TestLivenessProbeDoesNotDependOnRateLimitStore(t *testing.T) {
	handler := rateLimitMiddlewareWithStore(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}), failingRateLimitStore{})
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/health/live", nil))
	if recorder.Code != http.StatusNoContent {
		t.Fatalf("liveness status = %d, want %d", recorder.Code, http.StatusNoContent)
	}
}
