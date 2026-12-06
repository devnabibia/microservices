package main

import (
	"net"
	"net/http"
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

func rateLimitMiddleware(next http.Handler) http.Handler {
	limiter := newRateLimiter(30, 2)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil || host == "" {
			host = r.RemoteAddr
		}
		if host == "" {
			host = "unknown"
		}
		if !limiter.allow(host, time.Now()) {
			w.Header().Set("Retry-After", "1")
			writeJSON(w, http.StatusTooManyRequests, apiError{Error: "too many requests; try again shortly"})
			return
		}
		next.ServeHTTP(w, r)
	})
}
