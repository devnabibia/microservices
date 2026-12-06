package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHealthEndpoints(t *testing.T) {
	live := httptest.NewRecorder()
	livenessHandler("service").ServeHTTP(live, httptest.NewRequest(http.MethodGet, "/health/live", nil))
	if live.Code != http.StatusOK {
		t.Fatalf("liveness status = %d, want %d", live.Code, http.StatusOK)
	}
	ready := httptest.NewRecorder()
	readinessHandler("service", func(context.Context) error { return nil }).ServeHTTP(ready, httptest.NewRequest(http.MethodGet, "/health/ready", nil))
	if ready.Code != http.StatusOK {
		t.Fatalf("readiness status = %d, want %d", ready.Code, http.StatusOK)
	}
	unready := httptest.NewRecorder()
	readinessHandler("service", func(context.Context) error { return errors.New("dependency down") }).ServeHTTP(unready, httptest.NewRequest(http.MethodGet, "/health/ready", nil))
	if unready.Code != http.StatusServiceUnavailable {
		t.Fatalf("unready status = %d, want %d", unready.Code, http.StatusServiceUnavailable)
	}
}
