package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"
)

func TestAdminRoutesRequireDatabaseAdminRole(t *testing.T) {
	databaseURL := os.Getenv("DATABASE_URL")
	if databaseURL == "" {
		t.Skip("DATABASE_URL is not set; PostgreSQL integration test skipped")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	store, err := NewStore(ctx, databaseURL)
	if err != nil {
		t.Fatalf("NewStore() error = %v", err)
	}
	defer store.Close()

	email := "admin-check-" + time.Now().Format("150405.000000000") + "@example.test"
	user, err := store.Register(ctx, "Role Test", email, "a-long-admin-test-password")
	if err != nil {
		t.Fatalf("Register() error = %v", err)
	}
	verificationToken, err := store.IssueAccountToken(ctx, user.ID, "verify_email", time.Hour)
	if err != nil {
		t.Fatalf("IssueAccountToken() error = %v", err)
	}
	if _, err := store.VerifyEmail(ctx, verificationToken); err != nil {
		t.Fatalf("VerifyEmail() error = %v", err)
	}
	secret := "0123456789abcdef0123456789abcdef"
	token, _, err := CreateToken(email, secret, time.Now().Add(15*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle("GET /admin/users", adminOnly(store, secret, listUsersHandler(store)))
	handler := mux

	request := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/admin/users", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, req)
		return recorder
	}
	if got := request().Code; got != http.StatusForbidden {
		t.Fatalf("ordinary user status = %d, want %d", got, http.StatusForbidden)
	}

	if _, err := store.UpdateUserRole(ctx, user.ID, "admin"); err != nil {
		t.Fatalf("UpdateUserRole() error = %v", err)
	}
	if got := request().Code; got != http.StatusOK {
		t.Fatalf("promoted user status = %d, want %d", got, http.StatusOK)
	}

	if _, err := store.UpdateUserStatus(ctx, user.ID, false); err != nil {
		t.Fatalf("UpdateUserStatus() error = %v", err)
	}
	if got := request().Code; got != http.StatusUnauthorized {
		t.Fatalf("disabled admin status = %d, want %d", got, http.StatusUnauthorized)
	}
}
