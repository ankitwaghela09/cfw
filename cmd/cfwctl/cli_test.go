package main

import (
	"bytes"
	"net"
	"strings"
	"testing"

	"cfw/pkg/policy"
)

func runCLI(t *testing.T, input string) (string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	cli := NewCLI(strings.NewReader(input), &stdout, &stderr)
	err := cli.Run(nil)
	if err != nil {
		t.Logf("cli returned: %v", err)
	}
	return stdout.String(), stderr.String()
}

func runCLIBatch(t *testing.T, args ...string) (string, string, error) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	cli := NewCLI(nil, &stdout, &stderr)
	err := cli.Run(args)
	return stdout.String(), stderr.String(), err
}

func TestCreateAndShowPolicy(t *testing.T) {
	input := `config firewall policy
edit 1
set name "allow-http"
set srcintf LAN
set dstintf WAN
set srcaddr "10.0.0.0/24"
set dstaddr "192.168.0.0/24"
set service tcp/80
set action accept
set log enable
next
end
show
`
	stdout, _ := runCLI(t, input)
	if !strings.Contains(stdout, "allow-http") {
		t.Fatalf("expected policy name in output, got:\n%s", stdout)
	}
	if !strings.Contains(stdout, "accept") {
		t.Fatalf("expected action accept in output, got:\n%s", stdout)
	}
	if !strings.Contains(stdout, "enable") {
		t.Fatalf("expected log enable in output, got:\n%s", stdout)
	}
}

func TestGetListsPolicies(t *testing.T) {
	stdout, _, _ := runCLIBatch(t,
		"config firewall policy",
		"edit 1",
		"set name p1",
		"set action accept",
		"next",
		"edit 2",
		"set name p2",
		"set action deny",
		"next",
		"end",
		"get",
	)
	if !strings.Contains(stdout, "p1") || !strings.Contains(stdout, "p2") {
		t.Fatalf("expected both policies in get output, got:\n%s", stdout)
	}
	if !strings.Contains(stdout, "accept") || !strings.Contains(stdout, "deny") {
		t.Fatalf("expected both actions in get output, got:\n%s", stdout)
	}
}

func TestDeletePolicy(t *testing.T) {
	stdout, _, _ := runCLIBatch(t,
		"config firewall policy",
		"edit 1",
		"set name p1",
		"next",
		"end",
		"delete 1",
		"get",
	)
	if strings.Contains(stdout, "p1") {
		t.Fatalf("expected policy 1 to be deleted, got:\n%s", stdout)
	}
	if !strings.Contains(stdout, "No policies configured") {
		t.Fatalf("expected 'No policies configured', got:\n%s", stdout)
	}
}

func TestImplicitDenyViaEval(t *testing.T) {
	// Test that pkg/policy.Eval returns nil for unmatched traffic
	srcIP := net.ParseIP("10.0.0.5")
	dstIP := net.ParseIP("192.168.0.50")
	list := policy.PolicyList{
		{ID: "1", Name: "allow-http", SrcZone: "LAN", DstZone: "WAN",
			SrcAddr: []*policy.Address{policy.InlineCIDR("10.0.0.0/24")},
			DstAddr: []*policy.Address{policy.InlineCIDR("192.168.0.0/24")},
			Service: []*policy.Service{policy.InlineTCP(80)},
			Action:  policy.ActionAccept, Enabled: true},
	}
	p := list.Eval("LAN", "WAN", srcIP, dstIP, policy.ProtocolTCP, 443)
	if p != nil {
		t.Fatalf("expected nil for unmatched port 443, got %+v", p)
	}
	p = list.Eval("LAN", "WAN", srcIP, dstIP, policy.ProtocolTCP, 80)
	if p == nil || p.Action != policy.ActionAccept {
		t.Fatalf("expected allow for port 80, got %+v", p)
	}
}

func TestBatchMode(t *testing.T) {
	stdout, _, _ := runCLIBatch(t,
		"config firewall policy",
		"edit 42",
		"set name batch-policy",
		"set action accept",
		"next",
		"end",
		"get",
	)
	if !strings.Contains(stdout, "batch-policy") {
		t.Fatalf("expected batch-created policy in output, got:\n%s", stdout)
	}
	if !strings.Contains(stdout, "42") {
		t.Fatalf("expected policy id 42 in output, got:\n%s", stdout)
	}
}

func TestDiag(t *testing.T) {
	stdout, _, _ := runCLIBatch(t, "diag")
	if !strings.Contains(stdout, "diagnostics") {
		t.Fatalf("expected diagnostics output, got:\n%s", stdout)
	}
}

func TestUnknownCommand(t *testing.T) {
	_, _, err := runCLIBatch(t, "frobnicate")
	if err == nil || !strings.Contains(err.Error(), "unknown command") {
		t.Fatalf("expected unknown command error, got: %v", err)
	}
}

func TestSetInvalidAction(t *testing.T) {
	_, _, err := runCLIBatch(t,
		"config firewall policy",
		"edit 1",
		"set action maybe",
	)
	if err == nil || !strings.Contains(err.Error(), "invalid action") {
		t.Fatalf("expected invalid action error, got: %v", err)
	}
}

func TestEditNotInConfigMode(t *testing.T) {
	_, _, err := runCLIBatch(t, "edit 1")
	if err == nil || !strings.Contains(err.Error(), "not in config mode") {
		t.Fatalf("expected not-in-config-mode error, got: %v", err)
	}
}

func TestAbortDiscardsEdit(t *testing.T) {
	stdout, _, _ := runCLIBatch(t,
		"config firewall policy",
		"edit 99",
		"set name temp",
		"abort",
		"get",
	)
	if strings.Contains(stdout, "temp") {
		t.Fatalf("expected aborted policy name to not appear, got:\n%s", stdout)
	}
	if !strings.Contains(stdout, "No policies configured") {
		t.Fatalf("expected 'No policies configured', got:\n%s", stdout)
	}
}


