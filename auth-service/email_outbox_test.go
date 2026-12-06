package main

import (
	"bytes"
	"testing"
)

func TestOutboxCipherRoundTripAndTampering(t *testing.T) {
	t.Setenv("OUTBOX_ENCRYPTION_KEY", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	cipher, err := NewOutboxCipherFromEnv()
	if err != nil {
		t.Fatalf("NewOutboxCipherFromEnv: %v", err)
	}
	token := "sensitive-one-time-token-value"
	encrypted, err := cipher.encrypt(token)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	if bytes.Contains(encrypted, []byte(token)) {
		t.Fatal("encrypted payload contains plaintext token")
	}
	decoded, err := cipher.decrypt(encrypted)
	if err != nil || decoded != token {
		t.Fatalf("decrypt = %q, %v", decoded, err)
	}
	encrypted[len(encrypted)-1] ^= 0xff
	if _, err := cipher.decrypt(encrypted); err == nil {
		t.Fatal("expected tampered ciphertext to be rejected")
	}
}

func TestOutboxCipherRequiresA256BitHexKey(t *testing.T) {
	for _, key := range []string{"", "not-hex", "abcd"} {
		t.Setenv("OUTBOX_ENCRYPTION_KEY", key)
		if _, err := NewOutboxCipherFromEnv(); err == nil {
			t.Fatalf("expected invalid key %q to be rejected", key)
		}
	}
}
