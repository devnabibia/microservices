package main

import (
	"context"
	"log"
	"net/http"
	"strings"
	"time"
)

type passwordChangeRequest struct {
	CurrentPassword string `json:"current_password"`
	NewPassword     string `json:"new_password"`
}

func changePasswordHandler(store *Store, secret string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		email, err := bearerSubject(r, secret)
		if err != nil {
			writeJSON(w, http.StatusUnauthorized, apiError{Error: "valid access token required"})
			return
		}
		var input passwordChangeRequest
		if err := decodeJSON(w, r, &input); err != nil ||
			len(input.CurrentPassword) < 1 || len(input.CurrentPassword) > 128 ||
			len(input.NewPassword) < 10 || len(input.NewPassword) > 128 ||
			input.CurrentPassword == input.NewPassword {
			writeJSON(w, http.StatusBadRequest, apiError{Error: "current password and a different new password between 10 and 128 characters are required"})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		defer cancel()
		user, err := store.GetUser(ctx, email)
		if err != nil {
			writeJSON(w, http.StatusUnauthorized, apiError{Error: "active verified account required"})
			return
		}
		if err := store.ChangePassword(ctx, user.ID, input.CurrentPassword, input.NewPassword); err != nil {
			if strings.Contains(err.Error(), "invalid current password") {
				writeJSON(w, http.StatusUnauthorized, apiError{Error: "current password is incorrect"})
				return
			}
			log.Printf("change password: %v", err)
			writeJSON(w, http.StatusInternalServerError, apiError{Error: "could not change password"})
			return
		}
		if err := store.RecordAuditEvent(ctx, &user.ID, &user.ID, "password_changed"); err != nil {
			log.Printf("record password change audit event: %v", err)
		}
		writeJSON(w, http.StatusOK, map[string]string{
			"message": "password changed; all refresh sessions were revoked, so sign in again",
		})
	}
}
