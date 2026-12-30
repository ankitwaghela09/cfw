package sslvpn

import (
	"errors"
	"net"
	"testing"
)

func mustPortal(t *testing.T, id string) *Portal {
	t.Helper()
	return &Portal{
		ID:          id,
		Name:        id,
		ListenIP:    "10.0.0.1",
		ListenPort:  443,
		AuthMethod:  AuthMethodLocal,
		DefaultPage: "/",
		Enabled:     true,
	}
}

func mustTunnel(t *testing.T, id string) *Tunnel {
	t.Helper()
	_, subnet, _ := net.ParseCIDR("10.10.10.0/24")
	return &Tunnel{
		ID:            id,
		Name:          id,
		TunnelSubnet:  subnet.String(),
		DNS:           []string{"8.8.8.8"},
		SplitTunnel:   []string{"10.0.0.0/24"},
		AuthMethod:    AuthMethodLocal,
		ClientSubnet:  "10.10.10.100-10.10.10.200",
		Enabled:       true,
	}
}

func mustAuthServer(t *testing.T, id, typ string) *AuthServerRef {
	t.Helper()
	return &AuthServerRef{
		ID:      id,
		Type:    typ,
		Host:    "10.0.0.10",
		Port:    389,
		BindDN:  "cn=admin,dc=example,dc=com",
		BaseDN:  "dc=example,dc=com",
		Enabled: true,
	}
}

func mustBookmark(name string, typ BookmarkType, url string) *Bookmark {
	return &Bookmark{
		Name:    name,
		Type:    typ,
		URL:     url,
		Order:   1,
		Enabled: true,
	}
}

func TestManagerAddGetRemovePortal(t *testing.T) {
	m := NewManager()

	p := mustPortal(t, "portal-1")
	if err := m.AddPortal(p); err != nil {
		t.Fatalf("add portal: %v", err)
	}
	if err := m.AddPortal(p); err != ErrDuplicate {
		t.Fatalf("expected ErrDuplicate, got %v", err)
	}
	if m.CountPortals() != 1 {
		t.Fatalf("expected 1 portal, got %d", m.CountPortals())
	}

	got, ok := m.GetPortal("portal-1")
	if !ok || got.ID != "portal-1" {
		t.Fatal("expected to get portal portal-1")
	}

	if err := m.RemovePortal("portal-1"); err != nil {
		t.Fatalf("remove portal: %v", err)
	}
	if m.CountPortals() != 0 {
		t.Fatalf("expected 0 portals after removal, got %d", m.CountPortals())
	}
	if err := m.RemovePortal("portal-1"); err != ErrNotFound {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestManagerEnableDisablePortal(t *testing.T) {
	m := NewManager()
	p := mustPortal(t, "portal-1")
	if err := m.AddPortal(p); err != nil {
		t.Fatalf("add portal: %v", err)
	}

	if err := m.EnablePortal("portal-1", false); err != nil {
		t.Fatalf("disable portal: %v", err)
	}
	got, ok := m.GetPortal("portal-1")
	if !ok || got.Enabled {
		t.Fatal("expected portal disabled")
	}

	if err := m.EnablePortal("portal-1", true); err != nil {
		t.Fatalf("enable portal: %v", err)
	}
	got, _ = m.GetPortal("portal-1")
	if !got.Enabled {
		t.Fatal("expected portal enabled")
	}

	if err := m.EnablePortal("missing", true); err != ErrNotFound {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestManagerInvalidPortal(t *testing.T) {
	m := NewManager()
	p := mustPortal(t, "portal-1")
	p.ListenIP = "not-an-ip"
	if err := m.AddPortal(p); err != ErrInvalid {
		t.Fatalf("expected ErrInvalid for bad listen ip, got %v", err)
	}

	p.ListenIP = "10.0.0.1"
	p.ListenPort = 0
	if err := m.AddPortal(p); err != ErrInvalid {
		t.Fatalf("expected ErrInvalid for zero port, got %v", err)
	}

	p.ListenPort = 443
	p.AuthMethod = "bogus"
	if err := m.AddPortal(p); err != ErrInvalid {
		t.Fatalf("expected ErrInvalid for bogus auth method, got %v", err)
	}
}

func TestManagerTunnelCRUD(t *testing.T) {
	m := NewManager()
	tun := mustTunnel(t, "tun-1")
	if err := m.AddTunnel(tun); err != nil {
		t.Fatalf("add tunnel: %v", err)
	}
	if m.CountTunnels() != 1 {
		t.Fatalf("expected 1 tunnel, got %d", m.CountTunnels())
	}
	got, ok := m.GetTunnel("tun-1")
	if !ok || got.TunnelSubnet != "10.10.10.0/24" {
		t.Fatal("expected to get tunnel tun-1")
	}
	if err := m.RemoveTunnel("tun-1"); err != nil {
		t.Fatalf("remove tunnel: %v", err)
	}
	if err := m.RemoveTunnel("tun-1"); err != ErrNotFound {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
	if err := m.EnableTunnel("missing", true); err != ErrNotFound {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestManagerInvalidTunnel(t *testing.T) {
	m := NewManager()
	tun := mustTunnel(t, "tun-1")
	tun.TunnelSubnet = "not-a-cidr"
	if err := m.AddTunnel(tun); err != ErrInvalid {
		t.Fatalf("expected ErrInvalid for bad tunnel subnet, got %v", err)
	}
}

func TestManagerAuthServerCRUD(t *testing.T) {
	m := NewManager()
	a := mustAuthServer(t, "ldap-1", "ldap")
	if err := m.AddAuthServer(a); err != nil {
		t.Fatalf("add auth server: %v", err)
	}
	if m.CountAuthServers() != 1 {
		t.Fatalf("expected 1 auth server, got %d", m.CountAuthServers())
	}
	got, ok := m.GetAuthServer("ldap-1")
	if !ok || got.Type != "ldap" {
		t.Fatal("expected to get auth server ldap-1")
	}
	if err := m.RemoveAuthServer("ldap-1"); err != nil {
		t.Fatalf("remove auth server: %v", err)
	}
	if err := m.RemoveAuthServer("ldap-1"); err != ErrNotFound {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
	if err := m.EnableAuthServer("missing", true); err != ErrNotFound {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestManagerInvalidAuthServer(t *testing.T) {
	m := NewManager()
	a := mustAuthServer(t, "radius-1", "bogus")
	if err := m.AddAuthServer(a); err != ErrInvalid {
		t.Fatalf("expected ErrInvalid for bogus type, got %v", err)
	}

	a.Type = "radius"
	a.Host = ""
	if err := m.AddAuthServer(a); err != ErrInvalid {
		t.Fatalf("expected ErrInvalid for empty host, got %v", err)
	}
}

func TestExportClientConfig(t *testing.T) {
	m := NewManager()
	p := mustPortal(t, "portal-1")
	if err := m.AddPortal(p); err != nil {
		t.Fatalf("add portal: %v", err)
	}

	cfg, err := m.ExportClientConfig("portal-1")
	if err != nil {
		t.Fatalf("export client config: %v", err)
	}
	if cfg.PortalURL != "https://10.0.0.1:443/" {
		t.Fatalf("expected portal url https://10.0.0.1:443/, got %q", cfg.PortalURL)
	}
	if cfg.CA == "" {
		t.Fatal("expected CA cert")
	}
	if cfg.ClientCert == "" {
		t.Fatal("expected client cert")
	}
	if cfg.ClientKey == "" {
		t.Fatal("expected client key")
	}

	// export disabled portal
	m.EnablePortal("portal-1", false)
	_, err = m.ExportClientConfig("portal-1")
	if err == nil {
		t.Fatal("expected error exporting disabled portal config")
	}

	// export missing portal
	_, err = m.ExportClientConfig("missing")
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestExportClientConfigWithTunnel(t *testing.T) {
	m := NewManager()
	p := mustPortal(t, "portal-1")
	p.Name = "remote"
	if err := m.AddPortal(p); err != nil {
		t.Fatalf("add portal: %v", err)
	}
	tun := mustTunnel(t, "portal-1") // same ID as portal -> linked
	tun.Name = "remote"
	tun.DNS = []string{"8.8.8.8", "1.1.1.1"}
	tun.SplitTunnel = []string{"10.0.0.0/24", "192.168.0.0/16"}
	if err := m.AddTunnel(tun); err != nil {
		t.Fatalf("add tunnel: %v", err)
	}

	cfg, err := m.ExportClientConfig("portal-1")
	if err != nil {
		t.Fatalf("export client config: %v", err)
	}
	if cfg.TunnelSubnet != "10.10.10.0/24" {
		t.Fatalf("expected tunnel subnet, got %q", cfg.TunnelSubnet)
	}
	if len(cfg.DNS) != 2 || cfg.DNS[0] != "8.8.8.8" || cfg.DNS[1] != "1.1.1.1" {
		t.Fatalf("expected dns, got %v", cfg.DNS)
	}
	if len(cfg.SplitTunnel) != 2 || cfg.SplitTunnel[0] != "10.0.0.0/24" {
		t.Fatalf("expected split tunnel, got %v", cfg.SplitTunnel)
	}
}

func TestGenerateSecret(t *testing.T) {
	s1, err := GenerateSecret(16)
	if err != nil {
		t.Fatalf("generate secret: %v", err)
	}
	if len(s1) == 0 {
		t.Fatal("expected non-empty secret")
	}
	s2, err := GenerateSecret(16)
	if err != nil {
		t.Fatalf("generate secret: %v", err)
	}
	if s1 == s2 {
		t.Fatal("expected different secrets")
	}
}

func TestListPortalsSorted(t *testing.T) {
	m := NewManager()
	for _, id := range []string{"c", "a", "b"} {
		p := mustPortal(t, id)
		if err := m.AddPortal(p); err != nil {
			t.Fatalf("add portal: %v", err)
		}
	}
	list := m.ListPortals()
	ids := []string{list[0].ID, list[1].ID, list[2].ID}
	if ids[0] != "a" || ids[1] != "b" || ids[2] != "c" {
		t.Fatalf("expected sorted order a,b,c got %v", ids)
	}
}

func TestBookmarkValidationAndUse(t *testing.T) {
	m := NewManager()
	p := mustPortal(t, "portal-1")
	p.Bookmarks = []*Bookmark{
		mustBookmark("Web", BookmarkHTTP, "http://10.0.0.50:8080"),
		mustBookmark("RDP", BookmarkRDP, "rdp://10.0.0.50:3389"),
		mustBookmark("VNC", BookmarkVNC, "vnc://10.0.0.50:5900"),
	}
	if err := m.AddPortal(p); err != nil {
		t.Fatalf("add portal: %v", err)
	}
	got, ok := m.GetPortal("portal-1")
	if !ok || len(got.Bookmarks) != 3 {
		t.Fatalf("expected 3 bookmarks, got %d ok=%v", len(got.Bookmarks), ok)
	}
	// verify portal validation passes with bookmarks
	if err := p.Validate(); err != nil {
		t.Fatalf("portal validate: %v", err)
	}
}
