package vpn

import "testing"

func TestTunnelValidate(t *testing.T) {
	tunnel := &Tunnel{
		ID:            "vpn1",
		Name:          "branch-to-hq",
		Type:          TypeIPsec,
		Enabled:       true,
		LocalID:       "10.0.0.1",
		RemoteID:      "10.0.0.2",
		LocalSubnets:  []string{"192.168.1.0/24"},
		RemoteSubnets: []string{"192.168.2.0/24"},
	}
	if err := tunnel.Validate(); err != nil {
		t.Fatalf("expected valid tunnel, got: %v", err)
	}

	tunnel.ID = ""
	if err := tunnel.Validate(); err == nil {
		t.Fatal("expected error for empty ID")
	}
	tunnel.ID = "vpn1"
	tunnel.Type = "bogus"
	if err := tunnel.Validate(); err == nil {
		t.Fatal("expected error for invalid type")
	}
	tunnel.Type = TypeIPsec
	tunnel.LocalSubnets = []string{"not-a-cidr"}
	if err := tunnel.Validate(); err == nil {
		t.Fatal("expected error for invalid subnet")
	}
}

func TestTunnelByID(t *testing.T) {
	list := TunnelList{
		{ID: "a", Name: "a", Type: TypeWireGuard},
		{ID: "b", Name: "b", Type: TypeIPsec},
	}
	if list.ByID("b").Name != "b" {
		t.Fatal("expected tunnel b")
	}
	if list.ByID("missing") != nil {
		t.Fatal("expected nil for missing tunnel")
	}
}

func TestInMemoryStoreCRUD(t *testing.T) {
	s := NewInMemoryStore()

	t1 := &Tunnel{ID: "t1", Name: "one", Type: TypeWireGuard}
	if err := s.CreateTunnel(t1); err != nil {
		t.Fatalf("create: %v", err)
	}
	if err := s.CreateTunnel(&Tunnel{ID: "t1", Name: "dup", Type: TypeWireGuard}); err == nil {
		t.Fatal("expected duplicate create to fail")
	}

	got, ok := s.GetTunnel("t1")
	if !ok || got.Name != "one" {
		t.Fatalf("get failed: %+v %v", got, ok)
	}

	t2 := &Tunnel{ID: "t1", Name: "updated", Type: TypeIPsec}
	if err := s.UpdateTunnel("t1", t2); err != nil {
		t.Fatalf("update: %v", err)
	}
	got, _ = s.GetTunnel("t1")
	if got.Name != "updated" {
		t.Fatalf("expected updated name, got %s", got.Name)
	}

	if err := s.DeleteTunnel("t1"); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if _, ok := s.GetTunnel("t1"); ok {
		t.Fatal("expected tunnel deleted")
	}

	ts := s.Tunnels()
	if len(ts) != 0 {
		t.Fatalf("expected empty list, got %d", len(ts))
	}
}

func TestInMemoryStoreOrder(t *testing.T) {
	s := NewInMemoryStore()
	s.CreateTunnel(&Tunnel{ID: "a", Name: "a", Type: TypeWireGuard})
	s.CreateTunnel(&Tunnel{ID: "c", Name: "c", Type: TypeWireGuard})
	s.CreateTunnel(&Tunnel{ID: "b", Name: "b", Type: TypeWireGuard})
	ts := s.Tunnels()
	if len(ts) != 3 || ts[0].ID != "a" || ts[1].ID != "c" || ts[2].ID != "b" {
		t.Fatalf("expected insertion order a,c,b, got %v", ts)
	}
}

func TestManagerLifecycle(t *testing.T) {
	store := NewInMemoryStore()
	m := NewManager(store)

	tun := &Tunnel{ID: "v1", Name: "wg-remote", Type: TypeWireGuard,
		LocalSubnets: []string{"10.0.0.0/24"}, RemoteSubnets: []string{"10.0.1.0/24"}}
	if err := m.CreateTunnel(tun); err != nil {
		t.Fatalf("create: %v", err)
	}

	if err := m.SetStatus("v1", StatusUp, nil); err != nil {
		t.Fatalf("set status: %v", err)
	}
	got, _ := m.GetTunnel("v1")
	if got.Status != StatusUp || got.LastUp == nil {
		t.Fatalf("expected status up with last_up set, got %+v", got)
	}

	if err := m.SetStatus("v1", StatusDown, nil); err != nil {
		t.Fatalf("set down: %v", err)
	}
	got, _ = m.GetTunnel("v1")
	if got.Status != StatusDown || got.LastDown == nil {
		t.Fatalf("expected status down with last_down set, got %+v", got)
	}

	if err := m.SetStatus("missing", StatusUp, nil); err == nil {
		t.Fatal("expected error for missing tunnel")
	}

	// Render should not crash with no tunnels
	_, err := m.RenderIPsec()
	if err != nil {
		t.Fatalf("render ipsec: %v", err)
	}
	_, err = m.RenderWireGuard()
	if err != nil {
		t.Fatalf("render wireguard: %v", err)
	}

	if err := m.DeleteTunnel("v1"); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if _, ok := m.GetTunnel("v1"); ok {
		t.Fatal("expected tunnel deleted")
	}
}

func TestManagerRenderIPsec(t *testing.T) {
	store := NewInMemoryStore()
	m := NewManager(store)

	tun := &Tunnel{
		ID:            "ipsec1",
		Name:          "branch-to-hq",
		Type:          TypeIPsec,
		Enabled:       true,
		LocalSubnets:  []string{"192.168.1.0/24"},
		RemoteSubnets: []string{"192.168.2.0/24"},
		IPsec: &IPsecConfig{
			TunnelID:    "ipsec1",
			IKEVersion:  IKEv2,
			AuthMethod:  AuthPSK,
			PSK:         "supersecret",
			DHGroup:     DHGroup14,
			Encryption:  "aes256",
			Hash:        "sha256",
			PFS:         "modp2048",
			IKELifetime: "28800s",
		},
	}
	if err := m.CreateTunnel(tun); err != nil {
		t.Fatalf("create: %v", err)
	}

	conf, err := m.RenderIPsec()
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	if !stringsContains(conf, "conn ipsec1") {
		t.Fatalf("expected conn name in render, got:\n%s", conf)
	}
	if !stringsContains(conf, "authby=psk") {
		t.Fatalf("expected authby=psk, got:\n%s", conf)
	}
	if !stringsContains(conf, "192.168.1.0/24") {
		t.Fatalf("expected local subnet, got:\n%s", conf)
	}
	if !stringsContains(conf, "supersecret") {
		t.Fatalf("expected PSK in secrets, got:\n%s", conf)
	}

	// Disabled tunnel should not render
	tun.Enabled = false
	if err := m.UpdateTunnel("ipsec1", tun); err != nil {
		t.Fatalf("update: %v", err)
	}
	conf, err = m.RenderIPsec()
	if err != nil {
		t.Fatalf("render disabled: %v", err)
	}
	if stringsContains(conf, "conn ipsec1") {
		t.Fatalf("expected no render for disabled tunnel, got:\n%s", conf)
	}
}

func TestManagerRenderWireGuard(t *testing.T) {
	store := NewInMemoryStore()
	m := NewManager(store)

	tun := &Tunnel{
		ID:            "wg1",
		Name:          "remote-user",
		Type:          TypeWireGuard,
		Enabled:       true,
		LocalSubnets:  []string{"10.0.0.0/24"},
		RemoteSubnets: []string{"10.0.1.0/24"},
		WireGuard: &WireGuardConfig{
			TunnelID:        "wg1",
			PrivateKey:      "base64priv==",
			PublicKey:       "base64pub==",
			ListenPort:      51820,
			PeerPublicKey:   "base64peer==",
			PeerAllowedIPs:  "10.0.1.0/24",
			PersistentKeepalive: 25,
		},
	}
	if err := m.CreateTunnel(tun); err != nil {
		t.Fatalf("create: %v", err)
	}

	conf, err := m.RenderWireGuard()
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	if !stringsContains(conf, "[Interface]") {
		t.Fatalf("expected [Interface], got:\n%s", conf)
	}
	if !stringsContains(conf, "[Peer]") {
		t.Fatalf("expected [Peer], got:\n%s", conf)
	}
	if !stringsContains(conf, "PersistentKeepalive = 25") {
		t.Fatalf("expected keepalive, got:\n%s", conf)
	}
}

var _ = stringsContains // ensure helper used


