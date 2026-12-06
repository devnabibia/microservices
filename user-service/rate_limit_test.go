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

func TestRateLimitMiddlewareReturns429(t *testing.T) {
	handler := rateLimitMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	for i := 0; i < 30; i++ {
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/health", nil))
		if recorder.Code != http.StatusNoContent {
			t.Fatalf("request %d status = %d", i, recorder.Code)
		}
	}
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/health", nil))
	if recorder.Code != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusTooManyRequests)
	}
}
