package main

import (
	"context"
	"math"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

type rateLimitEntry struct {
	tokens     float64
	lastRefill time.Time
	lastSeen   time.Time
}

type rateLimiter struct {
	mu       sync.Mutex
	entries  map[string]rateLimitEntry
	capacity float64
	perSec   float64
	requests uint64
}

func newRateLimiter(capacity int, refillPerSecond float64) *rateLimiter {
	return &rateLimiter{
		entries:  make(map[string]rateLimitEntry),
		capacity: float64(capacity),
		perSec:   refillPerSecond,
	}
}

func (l *rateLimiter) allow(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	l.requests++
	if l.requests%256 == 0 {
		for client, entry := range l.entries {
			if now.Sub(entry.lastSeen) > 10*time.Minute {
				delete(l.entries, client)
			}
		}
	}

	entry, exists := l.entries[key]
	if !exists {
		if len(l.entries) >= 20000 {
			return false
		}
		entry = rateLimitEntry{tokens: l.capacity, lastRefill: now, lastSeen: now}
	}

	elapsed := now.Sub(entry.lastRefill).Seconds()
	if elapsed > 0 {
		entry.tokens += elapsed * l.perSec
		if entry.tokens > l.capacity {
			entry.tokens = l.capacity
		}
		entry.lastRefill = now
	}
	entry.lastSeen = now
	if entry.tokens < 1 {
		l.entries[key] = entry
		return false
	}
	entry.tokens--
	l.entries[key] = entry
	return true
}

type rateLimitPolicy struct {
	name     string
	capacity int
	perSec   float64
}

func policyForRequest(method, path string) rateLimitPolicy {
	switch method + " " + path {
	case "POST /user/login":
		return rateLimitPolicy{name: "login", capacity: 10, perSec: 0.2}
	case "POST /user/register":
		return rateLimitPolicy{name: "register", capacity: 5, perSec: 0.05}
	case "POST /user/verify-email/resend", "POST /user/password-reset/request":
		return rateLimitPolicy{name: "recovery", capacity: 3, perSec: 0.05}
	case "POST /user/password-reset/confirm":
		return rateLimitPolicy{name: "reset-confirm", capacity: 5, perSec: 0.1}
	case "POST /user/password/change":
		return rateLimitPolicy{name: "password-change", capacity: 5, perSec: 0.1}
	case "POST /user/refresh":
		return rateLimitPolicy{name: "refresh", capacity: 20, perSec: 0.5}
	}
	if strings.HasPrefix(path, "/admin/") {
		return rateLimitPolicy{name: "admin", capacity: 30, perSec: 1}
	}
	return rateLimitPolicy{name: "default", capacity: 60, perSec: 5}
}

func remoteClientIP(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err == nil && host != "" {
		return host
	}
	if remoteAddr == "" {
		return "unknown"
	}
	return remoteAddr
}

type rateLimitStore interface {
	Allow(context.Context, string, rateLimitPolicy) (bool, error)
	Ping(context.Context) error
	Close() error
}

type localRateLimitStore struct {
	mu       sync.Mutex
	limiters map[string]*rateLimiter
}

func newLocalRateLimitStore() *localRateLimitStore {
	return &localRateLimitStore{limiters: make(map[string]*rateLimiter)}
}

func (s *localRateLimitStore) Allow(_ context.Context, key string, policy rateLimitPolicy) (bool, error) {
	s.mu.Lock()
	limiter := s.limiters[policy.name]
	if limiter == nil {
		limiter = newRateLimiter(policy.capacity, policy.perSec)
		s.limiters[policy.name] = limiter
	}
	s.mu.Unlock()
	return limiter.allow(key, time.Now()), nil
}

func (s *localRateLimitStore) Ping(context.Context) error { return nil }
func (s *localRateLimitStore) Close() error               { return nil }

func rateLimitMiddleware(next http.Handler) http.Handler {
	return rateLimitMiddlewareWithStore(next, newLocalRateLimitStore())
}

func rateLimitMiddlewareWithStore(next http.Handler, store rateLimitStore) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health/live" || r.URL.Path == "/health/ready" || r.URL.Path == "/health" {
			next.ServeHTTP(w, r)
			return
		}
		policy := policyForRequest(r.Method, r.URL.Path)
		key := remoteClientIP(r.RemoteAddr) + "|" + policy.name
		allowed, err := store.Allow(r.Context(), key, policy)
		if err != nil {
			writeJSON(w, http.StatusServiceUnavailable, apiError{Error: "rate limiting is temporarily unavailable"})
			return
		}
		if !allowed {
			w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(1/policy.perSec))))
			writeJSON(w, http.StatusTooManyRequests, apiError{Error: "too many requests; try again shortly"})
			return
		}
		next.ServeHTTP(w, r)
	})
}
