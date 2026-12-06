package main

import (
	"context"
	"net/http"
	"strconv"
	"time"
)

func listAuditEventsHandler(store *Store) http.HandlerFunc {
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
		events, err := store.ListAuditEvents(ctx, limit, offset)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, apiError{Error: "could not list audit events"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{"events": events, "limit": limit, "offset": offset})
	}
}
