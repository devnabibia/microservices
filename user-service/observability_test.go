package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRequestIDMiddlewareGeneratesAndPreservesIDs(t *testing.T) {
	handler := requestIDMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	generated := httptest.NewRecorder()
	handler.ServeHTTP(generated, httptest.NewRequest(http.MethodGet, "/", nil))
	id := generated.Header().Get("X-Request-ID")
	if !validRequestID(id) {
		t.Fatalf("generated request ID %q is invalid", id)
	}

	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.Header.Set("X-Request-ID", "trace-123.safe")
	preserved := httptest.NewRecorder()
	handler.ServeHTTP(preserved, request)
	if got := preserved.Header().Get("X-Request-ID"); got != "trace-123.safe" {
		t.Fatalf("request ID = %q, want preserved value", got)
	}

	request = httptest.NewRequest(http.MethodGet, "/", nil)
	request.Header.Set("X-Request-ID", "bad\r\nheader")
	replaced := httptest.NewRecorder()
	handler.ServeHTTP(replaced, request)
	if got := replaced.Header().Get("X-Request-ID"); !validRequestID(got) || got == "bad\r\nheader" {
		t.Fatalf("unsafe request ID was not replaced: %q", got)
	}
}

func TestMetricsEndpointRequiresBearerTokenAndExportsRequests(t *testing.T) {
	t.Setenv("METRICS_TOKEN", "")
	metrics := newHTTPMetrics()
	disabled := httptest.NewRecorder()
	metrics.handler(disabled, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if disabled.Code != http.StatusNotFound {
		t.Fatalf("disabled metrics status = %d, want %d", disabled.Code, http.StatusNotFound)
	}

	t.Setenv("METRICS_TOKEN", "test-metrics-secret")
	unauthorized := httptest.NewRecorder()
	metrics.handler(unauthorized, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("unauthorized metrics status = %d, want %d", unauthorized.Code, http.StatusUnauthorized)
	}

	handler := metrics.middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusCreated)
	}))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/user/register", nil))
	if response.Code != http.StatusCreated {
		t.Fatalf("request status = %d, want %d", response.Code, http.StatusCreated)
	}

	request := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	request.Header.Set("Authorization", "Bearer test-metrics-secret")
	exported := httptest.NewRecorder()
	metrics.handler(exported, request)
	body := exported.Body.String()
	if exported.Code != http.StatusOK || !strings.Contains(body, "http_requests_total{service=\"user-service\",method=\"POST\",status=\"201\"} 1") {
		t.Fatalf("metrics output missing request counter: status=%d body=%s", exported.Code, body)
	}
	if !strings.Contains(body, "http_request_duration_seconds_count") {
		t.Fatal("metrics output missing latency histogram")
	}
}
