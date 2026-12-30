package acme

import (
	"crypto/elliptic"
	"testing"
)

func TestGenerateAccountKey(t *testing.T) {
	key, err := GenerateAccountKey()
	if err != nil {
		t.Fatalf("generate account key: %v", err)
	}
	if key == nil {
		t.Fatal("expected non-nil key")
	}
	if key.Curve != elliptic.P256() {
		t.Fatalf("expected P-256 curve, got %v", key.Curve)
	}
}

func TestAccountKeyThumbprint(t *testing.T) {
	key, err := GenerateAccountKey()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	thumbprint := accountKeyThumbprint(key)
	if thumbprint == "" {
		t.Fatal("expected non-empty thumbprint")
	}

	// Same key should produce same thumbprint
	thumbprint2 := accountKeyThumbprint(key)
	if thumbprint != thumbprint2 {
		t.Fatal("expected same thumbprint for same key")
	}

	// Different key should produce different thumbprint
	key2, err := GenerateAccountKey()
	if err != nil {
		t.Fatalf("generate key 2: %v", err)
	}
	thumbprint3 := accountKeyThumbprint(key2)
	if thumbprint == thumbprint3 {
		t.Fatal("expected different thumbprint for different key")
	}
}

func TestSignJWS(t *testing.T) {
	key, err := GenerateAccountKey()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	payload := []byte("test-payload")
	jws, err := signJWS("https://example.com/newAccount", key, payload)
	if err != nil {
		t.Fatalf("sign JWS: %v", err)
	}

	if jws["protected"] == nil {
		t.Fatal("expected protected header")
	}
	if jws["payload"] == nil {
		t.Fatal("expected payload")
	}
	if jws["signature"] == nil {
		t.Fatal("expected signature")
	}
}
