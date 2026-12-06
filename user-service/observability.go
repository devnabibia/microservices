package main

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

var durationBounds = [...]float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10}

type metricKey struct {
	method string
	status int
}

type metricValue struct {
	requests    uint64
	durationSum float64
	buckets     [len(durationBounds)]uint64
}

func metricMethod(method string) string {
	switch method {
	case http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodHead, http.MethodOptions:
		return method
	default:
		return "OTHER"
	}
}

type httpMetrics struct {
	mu     sync.Mutex
	values map[metricKey]*metricValue
}

func newHTTPMetrics() *httpMetrics {
	return &httpMetrics{values: make(map[metricKey]*metricValue)}
}

type statusRecorder struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
}

func (w *statusRecorder) WriteHeader(status int) {
	if w.wroteHeader {
		return
	}
	w.status = status
	w.wroteHeader = true
	w.ResponseWriter.WriteHeader(status)
}

func (w *statusRecorder) Write(data []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(data)
}

func (m *httpMetrics) middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/metrics" {
			next.ServeHTTP(w, r)
			return
		}
		recorder := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		started := time.Now()
		next.ServeHTTP(recorder, r)
		elapsed := time.Since(started).Seconds()
		key := metricKey{method: metricMethod(r.Method), status: recorder.status}
		m.mu.Lock()
		value := m.values[key]
		if value == nil {
			value = &metricValue{}
			m.values[key] = value
		}
		value.requests++
		value.durationSum += elapsed
		for i, bound := range durationBounds {
			if elapsed <= bound {
				value.buckets[i]++
			}
		}
		m.mu.Unlock()
	})
}

func (m *httpMetrics) handler(w http.ResponseWriter, r *http.Request) {
	token := strings.TrimSpace(os.Getenv("METRICS_TOKEN"))
	if token == "" {
		http.NotFound(w, r)
		return
	}
	provided := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if subtle.ConstantTimeCompare([]byte(provided), []byte(token)) != 1 {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	m.mu.Lock()
	snapshot := make(map[metricKey]metricValue, len(m.values))
	for key, value := range m.values {
		snapshot[key] = *value
	}
	m.mu.Unlock()

	keys := make([]metricKey, 0, len(snapshot))
	for key := range snapshot {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].method == keys[j].method {
			return keys[i].status < keys[j].status
		}
		return keys[i].method < keys[j].method
	})

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	for _, key := range keys {
		value := snapshot[key]
		labels := fmt.Sprintf("service=\"user-service\",method=\"%s\",status=\"%d\"", key.method, key.status)
		for i, bound := range durationBounds {
			fmt.Fprintf(w, "http_request_duration_seconds_bucket{%s,le=\"%s\"} %d\n", labels, strconv.FormatFloat(bound, 'f', -1, 64), value.buckets[i])
		}
		fmt.Fprintf(w, "http_request_duration_seconds_bucket{%s,le=\"+Inf\"} %d\n", labels, value.requests)
		fmt.Fprintf(w, "http_request_duration_seconds_sum{%s} %g\n", labels, value.durationSum)
		fmt.Fprintf(w, "http_request_duration_seconds_count{%s} %d\n", labels, value.requests)
		fmt.Fprintf(w, "http_requests_total{%s} %d\n", labels, value.requests)
	}
}

func requestIDMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimSpace(r.Header.Get("X-Request-ID"))
		if !validRequestID(id) {
			id = generateRequestID()
		}
		r.Header.Set("X-Request-ID", id)
		w.Header().Set("X-Request-ID", id)
		next.ServeHTTP(w, r)
	})
}

func validRequestID(id string) bool {
	if id == "" || len(id) > 64 {
		return false
	}
	for _, char := range id {
		if (char >= 'a' && char <= 'z') || (char >= 'A' && char <= 'Z') || (char >= '0' && char <= '9') || char == '-' || char == '_' || char == '.' {
			continue
		}
		return false
	}
	return true
}

func generateRequestID() string {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err == nil {
		return hex.EncodeToString(raw)
	}
	return fmt.Sprintf("%x", time.Now().UnixNano())
}
