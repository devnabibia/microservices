package main

import (
	"context"
	"os"
	"testing"
	"time"
)

func TestDatabaseMigrationHistoryIsIdempotent(t *testing.T) {
	databaseURL := os.Getenv("DATABASE_URL")
	if databaseURL == "" {
		t.Skip("DATABASE_URL is not set; PostgreSQL integration test skipped")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	store, err := NewStore(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	if err := store.migrate(ctx); err != nil {
		t.Fatalf("second migration run failed: %v", err)
	}

	var migrationName string
	if err := store.pool.QueryRow(ctx, "SELECT name FROM schema_migrations WHERE version = 1").Scan(&migrationName); err != nil {
		t.Fatalf("read migration history: %v", err)
	}
	if migrationName != "0001_initial_schema.sql" {
		t.Fatalf("migration name = %q, want initial schema migration", migrationName)
	}

	var count int
	if err := store.pool.QueryRow(ctx, "SELECT COUNT(*) FROM schema_migrations WHERE version = 1").Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("version 1 recorded %d times, want exactly once", count)
	}
}
