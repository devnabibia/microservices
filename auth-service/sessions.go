package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

func sessionUser(w http.ResponseWriter, r *http.Request, store *Store, secret string) (User, bool) {
	email, err := bearerSubject(r, secret)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, apiError{Error: "valid access token required"})
		return User{}, false
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	user, err := store.GetUser(ctx, email)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusUnauthorized, apiError{Error: "active verified account required"})
		} else {
			writeJSON(w, http.StatusServiceUnavailable, apiError{Error: "could not verify account"})
		}
		return User{}, false
	}
	return user, true
}

func listSessionsHandler(store *Store, secret string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user, ok := sessionUser(w, r, store, secret)
		if !ok {
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		sessions, err := store.ListActiveSessions(ctx, user.ID)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, apiError{Error: "could not list sessions"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{"sessions": sessions})
	}
}

func revokeSessionHandler(store *Store, secret string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user, ok := sessionUser(w, r, store, secret)
		if !ok {
			return
		}
		id, err := strconv.ParseInt(strings.TrimSpace(r.PathValue("id")), 10, 64)
		if err != nil || id <= 0 {
			writeJSON(w, http.StatusBadRequest, apiError{Error: "valid session ID is required"})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		revoked, err := store.RevokeSession(ctx, user.ID, id)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, apiError{Error: "could not revoke session"})
			return
		}
		if !revoked {
			writeJSON(w, http.StatusNotFound, apiError{Error: "active session not found"})
			return
		}
		if err := store.RecordAuditEvent(ctx, &user.ID, &user.ID, "session_revoked"); err != nil {
			// Session revocation has already succeeded; audit failure must not reverse it.
			log.Printf("record session revocation audit event: %v", err)
		}
		writeJSON(w, http.StatusOK, map[string]string{"message": "session revoked"})
	}
}

func revokeAllSessionsHandler(store *Store, secret string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user, ok := sessionUser(w, r, store, secret)
		if !ok {
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		count, err := store.RevokeAllSessions(ctx, user.ID)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, apiError{Error: "could not revoke sessions"})
			return
		}
		if err := store.RecordAuditEvent(ctx, &user.ID, &user.ID, "all_sessions_revoked"); err != nil {
			log.Printf("record all-sessions revocation audit event: %v", err)
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"message":          "all active sessions revoked; sign in again on devices you still use",
			"revoked_sessions": count,
		})
	}
}
