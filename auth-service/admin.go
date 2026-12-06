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

func adminOnly(store *Store, secret string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		email, err := bearerSubject(r, secret)
		if err != nil {
			writeJSON(w, http.StatusUnauthorized, apiError{Error: "valid access token required"})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		user, err := store.GetUser(ctx, email)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				writeJSON(w, http.StatusUnauthorized, apiError{Error: "active account required"})
			} else {
				writeJSON(w, http.StatusServiceUnavailable, apiError{Error: "could not verify account permissions"})
			}
			return
		}
		if !user.IsActive {
			writeJSON(w, http.StatusUnauthorized, apiError{Error: "active account required"})
			return
		}
		if user.Role != "admin" {
			writeJSON(w, http.StatusForbidden, apiError{Error: "administrator role required"})
			return
		}
		ctx = context.WithValue(r.Context(), adminActorKey{}, user)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

type adminActorKey struct{}

func actorFromContext(ctx context.Context) User {
	user, _ := ctx.Value(adminActorKey{}).(User)
	return user
}

func listUsersHandler(store *Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
		if limit <= 0 || limit > 100 {
			limit = 50
		}
		if offset < 0 {
			offset = 0
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		users, err := store.ListUsers(ctx, limit, offset)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, apiError{Error: "could not list users"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{"users": users, "limit": limit, "offset": offset})
	}
}

func updateUserRoleHandler(store *Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, err := parseUserID(r)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, apiError{Error: "valid user ID is required"})
			return
		}
		var input struct {
			Role string `json:"role"`
		}
		if err := decodeJSON(w, r, &input); err != nil || (input.Role != "user" && input.Role != "admin") {
			writeJSON(w, http.StatusBadRequest, apiError{Error: "role must be user or admin"})
			return
		}
		actor := actorFromContext(r.Context())
		if actor.ID == id && input.Role != "admin" {
			writeJSON(w, http.StatusConflict, apiError{Error: "administrators cannot remove their own admin role"})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		user, err := store.UpdateUserRole(ctx, id, input.Role)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				writeJSON(w, http.StatusNotFound, apiError{Error: "user not found"})
			} else {
				writeJSON(w, http.StatusInternalServerError, apiError{Error: "could not update user role"})
			}
			return
		}
		if err := store.RecordAuditEvent(ctx, &actor.ID, &user.ID, "user_role_updated"); err != nil {
			log.Printf("record admin role audit event: %v", err)
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{"user": user})
	}
}

func updateUserStatusHandler(store *Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, err := parseUserID(r)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, apiError{Error: "valid user ID is required"})
			return
		}
		var input struct {
			Active *bool `json:"active"`
		}
		if err := decodeJSON(w, r, &input); err != nil || input.Active == nil {
			writeJSON(w, http.StatusBadRequest, apiError{Error: "active must be provided as a boolean"})
			return
		}
		actor := actorFromContext(r.Context())
		if actor.ID == id && !*input.Active {
			writeJSON(w, http.StatusConflict, apiError{Error: "administrators cannot deactivate their own account"})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		user, err := store.UpdateUserStatus(ctx, id, *input.Active)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				writeJSON(w, http.StatusNotFound, apiError{Error: "user not found"})
			} else {
				writeJSON(w, http.StatusInternalServerError, apiError{Error: "could not update account status"})
			}
			return
		}
		if err := store.RecordAuditEvent(ctx, &actor.ID, &user.ID, "user_status_updated"); err != nil {
			log.Printf("record admin status audit event: %v", err)
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{"user": user})
	}
}

func parseUserID(r *http.Request) (int64, error) {
	id, err := strconv.ParseInt(strings.TrimSpace(r.PathValue("id")), 10, 64)
	if err != nil || id <= 0 {
		return 0, errors.New("invalid user id")
	}
	return id, nil
}
