package main

import (
	"context"
	"net/http"
	"time"
)

func livenessHandler(service string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "alive", "service": service})
	}
}

func readinessHandler(service string, check func(context.Context) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		if err := check(ctx); err != nil {
			writeJSON(w, http.StatusServiceUnavailable, apiError{Error: "service dependencies unavailable"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "ready", "service": service})
	}
}
