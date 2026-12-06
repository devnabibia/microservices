package main

import (
	"testing"
	"time"
)

func TestDatabasePoolSettingsDefaults(t *testing.T) {
	settings, err := databasePoolSettingsFromEnv(func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	if settings.maxConns != 10 || settings.minConns != 1 {
		t.Fatalf("connection limits = %d/%d, want 10/1", settings.maxConns, settings.minConns)
	}
	if settings.maxConnLifetime != time.Hour || settings.maxConnIdleTime != 15*time.Minute {
		t.Fatalf("connection lifetimes = %s/%s", settings.maxConnLifetime, settings.maxConnIdleTime)
	}
}

func TestDatabasePoolSettingsParseAndValidate(t *testing.T) {
	values := map[string]string{
		"DB_MAX_CONNS":          "24",
		"DB_MIN_CONNS":          "0",
		"DB_MAX_CONN_LIFETIME":  "2h",
		"DB_MAX_CONN_IDLE_TIME": "20m",
	}
	settings, err := databasePoolSettingsFromEnv(func(key string) string { return values[key] })
	if err != nil {
		t.Fatal(err)
	}
	if settings.maxConns != 24 || settings.minConns != 0 || settings.maxConnLifetime != 2*time.Hour || settings.maxConnIdleTime != 20*time.Minute {
		t.Fatalf("unexpected pool settings: %#v", settings)
	}
}

func TestDatabasePoolSettingsRejectInvalidValues(t *testing.T) {
	tests := []map[string]string{
		{"DB_MAX_CONNS": "0"},
		{"DB_MIN_CONNS": "-1"},
		{"DB_MAX_CONNS": "2", "DB_MIN_CONNS": "3"},
		{"DB_MAX_CONN_LIFETIME": "not-a-duration"},
		{"DB_MAX_CONN_IDLE_TIME": "0s"},
	}
	for _, values := range tests {
		_, err := databasePoolSettingsFromEnv(func(key string) string { return values[key] })
		if err == nil {
			t.Errorf("expected invalid settings to fail: %#v", values)
		}
	}
}
