package pqc

import (
	"testing"
)

func TestPQCConfig(t *testing.T) {
	c := Config{
		Enabled:        true,
		KEMAlgorithm:   AlgorithmKyber768,
		SigAlgorithm:   AlgorithmDilithium3,
		HybridMode:     true,
	}
	m := NewManager(c)
	cfg := m.Config()
	if !cfg.Enabled || cfg.KEMAlgorithm != AlgorithmKyber768 || cfg.SigAlgorithm != AlgorithmDilithium3 || !cfg.HybridMode {
		t.Fatal("config not applied correctly")
	}
}

func TestSecurityLevelForAlgorithm(t *testing.T) {
	if SecurityLevelForAlgorithm(AlgorithmKyber512) != SecurityLevel1 {
		t.Fatal("expected SecurityLevel1 for Kyber512")
	}
	if SecurityLevelForAlgorithm(AlgorithmKyber768) != SecurityLevel3 {
		t.Fatal("expected SecurityLevel3 for Kyber768")
	}
	if SecurityLevelForAlgorithm(AlgorithmKyber1024) != SecurityLevel5 {
		t.Fatal("expected SecurityLevel5 for Kyber1024")
	}
	if SecurityLevelForAlgorithm(AlgorithmDilithium2) != SecurityLevel1 {
		t.Fatal("expected SecurityLevel1 for Dilithium2")
	}
	if SecurityLevelForAlgorithm(AlgorithmDilithium3) != SecurityLevel3 {
		t.Fatal("expected SecurityLevel3 for Dilithium3")
	}
	if SecurityLevelForAlgorithm(AlgorithmDilithium5) != SecurityLevel5 {
		t.Fatal("expected SecurityLevel5 for Dilithium5")
	}
}

func TestPQCKeyGeneration(t *testing.T) {
	pub, priv, err := GenerateKEMKeyPair(AlgorithmKyber768)
	if err != nil {
		t.Fatalf("generate keypair: %v", err)
	}
	if len(pub) == 0 || len(priv) == 0 {
		t.Fatal("expected non-empty keys")
	}
}

func TestPQCEncapsulateDecapsulate(t *testing.T) {
	pub, priv, err := GenerateKEMKeyPair(AlgorithmKyber768)
	if err != nil {
		t.Fatalf("generate keypair: %v", err)
	}

	ct, ss, err := Encapsulate(AlgorithmKyber768, pub)
	if err != nil {
		t.Fatalf("encapsulate: %v", err)
	}
	if len(ct) == 0 || len(ss) == 0 {
		t.Fatal("expected non-empty ciphertext and shared secret")
	}

	ss2, err := Decapsulate(AlgorithmKyber768, ct, priv)
	if err != nil {
		t.Fatalf("decapsulate: %v", err)
	}
	if len(ss2) == 0 {
		t.Fatal("expected non-empty shared secret")
	}
}
