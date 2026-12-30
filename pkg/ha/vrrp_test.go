package ha

import "testing"

func TestVRRPConfigValidate(t *testing.T) {
	c := &VRRPConfig{VRouter: 42, VIP: "10.0.0.100", Interface: "eth0", Priority: 100, State: StateMaster}
	if err := c.Validate(); err != nil {
		t.Fatalf("expected valid config, got: %v", err)
	}

	c.VRouter = 0
	if err := c.Validate(); err == nil {
		t.Fatal("expected error for vrouter 0")
	}
	c.VRouter = 42
	c.VIP = ""
	if err := c.Validate(); err == nil {
		t.Fatal("expected error for empty VIP")
	}
	c.VIP = "10.0.0.100"
	c.Interface = ""
	if err := c.Validate(); err == nil {
		t.Fatal("expected error for empty interface")
	}
	c.Interface = "eth0"
	c.State = StateFault
	if err := c.Validate(); err == nil {
		t.Fatal("expected error for invalid state")
	}
}

func TestVRRPConfigKeepalivedConf(t *testing.T) {
	c := &VRRPConfig{
		VRouter:   42,
		VIP:       "10.0.0.100",
		Interface: "eth0",
		Priority:  100,
		State:     StateMaster,
		AuthPass:  "secret",
	}
	conf := c.keepalivedConf()
	if !stringsContains(conf, "vrrp_instance VI_1") {
		t.Fatalf("expected vrrp_instance block, got:\n%s", conf)
	}
	if !stringsContains(conf, "state MASTER") {
		t.Fatalf("expected state MASTER, got:\n%s", conf)
	}
	if !stringsContains(conf, "interface eth0") {
		t.Fatalf("expected interface eth0, got:\n%s", conf)
	}
	if !stringsContains(conf, "virtual_router_id 42") {
		t.Fatalf("expected vrouter 42, got:\n%s", conf)
	}
	if !stringsContains(conf, "priority 100") {
		t.Fatalf("expected priority 100, got:\n%s", conf)
	}
	if !stringsContains(conf, "10.0.0.100") {
		t.Fatalf("expected VIP in conf, got:\n%s", conf)
	}
	if !stringsContains(conf, "auth_pass secret") {
		t.Fatalf("expected auth_pass, got:\n%s", conf)
	}
}

func TestVRRPForPeer(t *testing.T) {
	local := &Peer{ID: "fw1", Role: RoleActive, VIP: "10.0.0.100", Priority: 100}
	remote := &Peer{ID: "fw2", Role: RolePassive, VIP: "10.0.0.100", Priority: 90}

	localV := VRRPForPeer(local, "eth0", "pass")
	if localV.State != StateMaster || localV.Priority != 100 {
		t.Fatalf("expected local master/priority 100, got %+v", localV)
	}

	remoteV := VRRPForPeer(remote, "eth0", "pass")
	if remoteV.State != StateBackup || remoteV.Priority != 90 {
		t.Fatalf("expected remote backup/priority 90, got %+v", remoteV)
	}
}

