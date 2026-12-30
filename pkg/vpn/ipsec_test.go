package vpn

import "testing"

func TestIPsecConfigValidate(t *testing.T) {
	c := &IPsecConfig{
		TunnelID:    "ipsec1",
		IKEVersion:  IKEv2,
		AuthMethod:  AuthPSK,
		PSK:         "secret",
		DHGroup:     DHGroup14,
		Encryption:  "aes256",
		Hash:        "sha256",
		IKELifetime: "28800s",
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("expected valid config, got: %v", err)
	}

	c.AuthMethod = AuthCert
	c.PSK = ""
	if err := c.Validate(); err == nil {
		t.Fatal("expected error for cert auth without cert/key")
	}
	c.AuthMethod = AuthPSK
	if err := c.Validate(); err == nil {
		t.Fatal("expected error for psk auth without psk")
	}
}

func TestIPsecStrongswanConf(t *testing.T) {
	c := &IPsecConfig{
		TunnelID:    "ipsec1",
		IKEVersion:  IKEv2,
		AuthMethod:  AuthPSK,
		PSK:         "supersecret",
		DHGroup:     DHGroup14,
		Encryption:  "aes256",
		Hash:        "sha256",
		PFS:         "modp2048",
		IKELifetime: "28800s",
	}
	conf := c.strongswanConn("conn-branch")
	if !stringsContains(conf, "conn conn-branch") {
		t.Fatalf("expected conn name, got:\n%s", conf)
	}
	if !stringsContains(conf, "authby=psk") {
		t.Fatalf("expected authby=psk, got:\n%s", conf)
	}
	if !stringsContains(conf, "ike=aes256-sha256-modp2048") {
		t.Fatalf("expected ike proposal, got:\n%s", conf)
	}
	if !stringsContains(conf, "keyexchange=ikev2") {
		t.Fatalf("expected ikev2, got:\n%s", conf)
	}
	if !stringsContains(conf, "auto=start") {
		t.Fatalf("expected auto=start, got:\n%s", conf)
	}

	c.AuthMethod = AuthCert
	conf = c.strongswanConn("conn-cert")
	if !stringsContains(conf, "authby=rsasig") {
		t.Fatalf("expected authby=rsasig for cert auth, got:\n%s", conf)
	}
}

func TestIPsecSecrets(t *testing.T) {
	c := &IPsecConfig{
		TunnelID:   "ipsec1",
		AuthMethod: AuthPSK,
		PSK:        "psk123",
	}
	secret := c.strongswanSecret("10.0.0.1", "10.0.0.2")
	if !stringsContains(secret, "10.0.0.1 10.0.0.2 : PSK \"psk123\"") {
		t.Fatalf("expected PSK secret line, got:\n%s", secret)
	}

	c.AuthMethod = AuthCert
	secret = c.strongswanSecret("10.0.0.1", "10.0.0.2")
	if secret != "" {
		t.Fatalf("expected empty secret for cert auth, got:\n%s", secret)
	}
}

func stringsContains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
