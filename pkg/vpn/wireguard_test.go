package vpn

import "testing"

func TestWireGuardConfigValidate(t *testing.T) {
	c := &WireGuardConfig{
		TunnelID:        "wg1",
		PrivateKey:      "base64privatekey==",
		PublicKey:       "base64publickey==",
		PeerPublicKey:   "base64peerkey==",
		PeerAllowedIPs:  "10.0.1.0/24",
		ListenPort:      51820,
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("expected valid config, got: %v", err)
	}

	c.PrivateKey = ""
	if err := c.Validate(); err == nil {
		t.Fatal("expected error for empty private key")
	}
	c.PrivateKey = "base64privatekey=="
	c.PeerAllowedIPs = ""
	if err := c.Validate(); err == nil {
		t.Fatal("expected error for empty peer allowed ips")
	}
}

func TestWireGuardConf(t *testing.T) {
	c := &WireGuardConfig{
		TunnelID:          "wg1",
		PrivateKey:        "privkey==",
		PublicKey:         "pubkey==",
		ListenPort:        51820,
		PeerPublicKey:     "peerpubkey==",
		PeerAllowedIPs:    "10.0.1.0/24",
		PeerEndpoint:      "203.0.113.5:51820",
		PersistentKeepalive: 25,
	}
	conf := c.TunnelConf()
	if !stringsContains(conf, "[Interface]") {
		t.Fatalf("expected [Interface] section, got:\n%s", conf)
	}
	if !stringsContains(conf, "PrivateKey = privkey==") {
		t.Fatalf("expected private key, got:\n%s", conf)
	}
	if !stringsContains(conf, "ListenPort = 51820") {
		t.Fatalf("expected listen port, got:\n%s", conf)
	}
	if !stringsContains(conf, "[Peer]") {
		t.Fatalf("expected [Peer] section, got:\n%s", conf)
	}
	if !stringsContains(conf, "PublicKey = peerpubkey==") {
		t.Fatalf("expected peer public key, got:\n%s", conf)
	}
	if !stringsContains(conf, "AllowedIPs = 10.0.1.0/24") {
		t.Fatalf("expected allowed ips, got:\n%s", conf)
	}
	if !stringsContains(conf, "Endpoint = 203.0.113.5:51820") {
		t.Fatalf("expected endpoint, got:\n%s", conf)
	}
	if !stringsContains(conf, "PersistentKeepalive = 25") {
		t.Fatalf("expected keepalive, got:\n%s", conf)
	}

	// No endpoint, no keepalive
	c.PeerEndpoint = ""
	c.PersistentKeepalive = 0
	conf = c.TunnelConf()
	if stringsContains(conf, "Endpoint =") {
		t.Fatalf("expected no endpoint line, got:\n%s", conf)
	}
	if stringsContains(conf, "PersistentKeepalive =") {
		t.Fatalf("expected no keepalive line, got:\n%s", conf)
	}
}

