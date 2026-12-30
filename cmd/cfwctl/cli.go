package main

import (
	"bufio"
	"fmt"
	"io"
	"strconv"
	"strings"

	"cfw/pkg/policy"
)

// CLI is the FortiGate-style command line interface.
type CLI struct {
	policies  policy.PolicyList
	editing   *policy.Policy
	editIsNew bool
	configOn  bool
	editOn    bool
	stdin     io.Reader
	stdout    io.Writer
	stderr    io.Writer
}

// NewCLI creates a CLI reading from stdin and writing to stdout/stderr.
func NewCLI(stdin io.Reader, stdout, stderr io.Writer) *CLI {
	return &CLI{
		stdin:  stdin,
		stdout: stdout,
		stderr: stderr,
	}
}

// Run is the CLI entry point. With no args it runs interactively;
// with args each arg is treated as a separate command line and all are
// processed in order before exiting.
func (c *CLI) Run(args []string) error {
	if len(args) > 0 {
		for _, arg := range args {
			tokens, err := tokenize(arg)
			if err != nil {
				return err
			}
			if err := c.dispatch(tokens); err != nil {
				if err == io.EOF {
					return nil
				}
				return err
			}
		}
		return nil
	}
	return c.execInteractive()
}

func (c *CLI) execInteractive() error {
	scanner := bufio.NewScanner(c.stdin)
	for {
		fmt.Fprint(c.stdout, "cfw# ")
		if !scanner.Scan() {
			return nil // EOF
		}
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		tokens, err := tokenize(line)
		if err != nil {
			fmt.Fprintln(c.stderr, err)
			continue
		}
		if err := c.dispatch(tokens); err != nil {
			if err == io.EOF {
				return nil
			}
			fmt.Fprintln(c.stderr, err)
		}
	}
}

func (c *CLI) dispatch(tokens []string) error {
	if len(tokens) == 0 {
		return nil
	}
	switch tokens[0] {
	case "config":
		return c.cmdConfig(tokens[1:])
	case "edit":
		return c.cmdEdit(tokens[1:])
	case "set":
		return c.cmdSet(tokens[1:])
	case "unset":
		return c.cmdUnset(tokens[1:])
	case "next":
		return c.cmdNext()
	case "end":
		return c.cmdEnd()
	case "abort":
		return c.cmdAbort()
	case "show":
		return c.cmdShow(tokens[1:])
	case "get":
		return c.cmdGet(tokens[1:])
	case "delete":
		return c.cmdDelete(tokens[1:])
	case "diag":
		return c.cmdDiag(tokens[1:])
	case "exit", "quit":
		return io.EOF
	default:
		return fmt.Errorf("unknown command: %s", tokens[0])
	}
}

// ---- config ----

func (c *CLI) cmdConfig(args []string) error {
	if len(args) < 2 || args[0] != "firewall" || args[1] != "policy" {
		return fmt.Errorf("usage: config firewall policy")
	}
	c.configOn = true
	c.editOn = false
	c.editing = nil
	fmt.Fprintln(c.stdout, "Entering firewall policy configuration mode.")
	return nil
}

// ---- edit ----

func (c *CLI) cmdEdit(args []string) error {
	if !c.configOn {
		return fmt.Errorf("not in config mode (use 'config firewall policy')")
	}
	if len(args) != 1 {
		return fmt.Errorf("usage: edit <id>")
	}
	id := args[0]
	for _, p := range c.policies {
		if p.ID == id {
			c.editing = p
			c.editIsNew = false
			c.editOn = true
			fmt.Fprintf(c.stdout, "Editing existing policy %s.\n", id)
			return nil
		}
	}
	c.editing = &policy.Policy{
		ID:       id,
		Action:   policy.ActionDeny,
		Enabled:  false,
		NATMode:  policy.NATNone,
		Schedule: "always",
	}
	c.editIsNew = true
	c.editOn = true
	fmt.Fprintf(c.stdout, "Creating new policy %s.\n", id)
	return nil
}

// ---- set ----

func (c *CLI) cmdSet(args []string) error {
	if !c.editOn || c.editing == nil {
		return fmt.Errorf("not editing a policy (use 'edit <id>')")
	}
	if len(args) < 2 {
		return fmt.Errorf("usage: set <field> <value>")
	}
	field := args[0]
	values := args[1:]
	switch field {
	case "name":
		c.editing.Name = values[0]
	case "srcintf":
		c.editing.SrcZone = values[0]
	case "dstintf":
		c.editing.DstZone = values[0]
	case "srcaddr":
		addrs, err := addressListFromStrings(values)
		if err != nil {
			return err
		}
		c.editing.SrcAddr = addrs
	case "dstaddr":
		addrs, err := addressListFromStrings(values)
		if err != nil {
			return err
		}
		c.editing.DstAddr = addrs
	case "service":
		svcs, err := serviceListFromStrings(values)
		if err != nil {
			return err
		}
		c.editing.Service = svcs
	case "action":
		switch values[0] {
		case "accept":
			c.editing.Action = policy.ActionAccept
		case "deny":
			c.editing.Action = policy.ActionDeny
		default:
			return fmt.Errorf("invalid action: %s (accept|deny)", values[0])
		}
	case "schedule":
		c.editing.Schedule = values[0]
	case "log":
		switch values[0] {
		case "enable":
			c.editing.Log = true
		case "disable":
			c.editing.Log = false
		default:
			return fmt.Errorf("invalid log: %s (enable|disable)", values[0])
		}
	case "nat":
		switch values[0] {
		case "none":
			c.editing.NATMode = policy.NATNone
		case "snat":
			c.editing.NATMode = policy.NATSNAT
		case "dnat":
			c.editing.NATMode = policy.NATDNAT
		case "snat_dnat":
			c.editing.NATMode = policy.NATSNATDNAT
		default:
			return fmt.Errorf("invalid nat: %s (none|snat|dnat|snat_dnat)", values[0])
		}
	case "enabled":
		switch values[0] {
		case "enable":
			c.editing.Enabled = true
		case "disable":
			c.editing.Enabled = false
		default:
			return fmt.Errorf("invalid enabled: %s (enable|disable)", values[0])
		}
	default:
		return fmt.Errorf("unknown field: %s", field)
	}
	return nil
}

// ---- unset ----

func (c *CLI) cmdUnset(args []string) error {
	if !c.editOn || c.editing == nil {
		return fmt.Errorf("not editing a policy (use 'edit <id>')")
	}
	if len(args) != 1 {
		return fmt.Errorf("usage: unset <field>")
	}
	switch args[0] {
	case "name":
		c.editing.Name = ""
	case "srcintf":
		c.editing.SrcZone = ""
	case "dstintf":
		c.editing.DstZone = ""
	case "srcaddr":
		c.editing.SrcAddr = nil
	case "dstaddr":
		c.editing.DstAddr = nil
	case "service":
		c.editing.Service = nil
	case "schedule":
		c.editing.Schedule = ""
	case "log":
		c.editing.Log = false
	case "nat":
		c.editing.NATMode = policy.NATNone
	case "enabled":
		c.editing.Enabled = false
	default:
		return fmt.Errorf("unknown field: %s", args[0])
	}
	return nil
}

// ---- next ----

func (c *CLI) cmdNext() error {
	if !c.editOn || c.editing == nil {
		return fmt.Errorf("not editing a policy")
	}
	if c.editIsNew {
		c.policies = append(c.policies, c.editing)
		c.editIsNew = false
	}
	id := c.editing.ID
	c.editing = nil
	c.editOn = false
	fmt.Fprintf(c.stdout, "Policy %s saved.\n", id)
	return nil
}

// ---- end ----

func (c *CLI) cmdEnd() error {
	if c.editOn && c.editing != nil {
		if err := c.cmdNext(); err != nil {
			return err
		}
	}
	c.configOn = false
	fmt.Fprintln(c.stdout, "Exiting firewall policy configuration mode.")
	return nil
}

// ---- abort ----

func (c *CLI) cmdAbort() error {
	if !c.editOn {
		return fmt.Errorf("not editing a policy")
	}
	c.editing = nil
	c.editOn = false
	c.editIsNew = false
	fmt.Fprintln(c.stdout, "Edit aborted.")
	return nil
}

// ---- show ----

func (c *CLI) cmdShow(args []string) error {
	if c.editOn && c.editing != nil {
		c.showPolicy(c.editing)
		return nil
	}
	if c.configOn {
		fmt.Fprintln(c.stdout, "config firewall policy")
		for _, p := range c.policies {
			c.showPolicy(p)
			fmt.Fprintln(c.stdout, "    next")
		}
		fmt.Fprintln(c.stdout, "end")
		return nil
	}
	// Show full running config
	fmt.Fprintln(c.stdout, "config firewall policy")
	for _, p := range c.policies {
		c.showPolicy(p)
		fmt.Fprintln(c.stdout, "    next")
	}
	fmt.Fprintln(c.stdout, "end")
	return nil
}

func (c *CLI) showPolicy(p *policy.Policy) {
	fmt.Fprintf(c.stdout, "    edit %s\n", p.ID)
	fmt.Fprintf(c.stdout, "        set name %q\n", p.Name)
	fmt.Fprintf(c.stdout, "        set srcintf %q\n", p.SrcZone)
	fmt.Fprintf(c.stdout, "        set dstintf %q\n", p.DstZone)
	fmt.Fprintf(c.stdout, "        set srcaddr %s\n", addressListToString(p.SrcAddr))
	fmt.Fprintf(c.stdout, "        set dstaddr %s\n", addressListToString(p.DstAddr))
	fmt.Fprintf(c.stdout, "        set service %s\n", serviceListToString(p.Service))
	fmt.Fprintf(c.stdout, "        set action %s\n", p.Action)
	fmt.Fprintf(c.stdout, "        set schedule %q\n", p.Schedule)
	fmt.Fprintf(c.stdout, "        set log %s\n", boolStr(p.Log))
	fmt.Fprintf(c.stdout, "        set nat %s\n", p.NATMode)
	fmt.Fprintf(c.stdout, "        set enabled %s\n", boolStr(p.Enabled))
}

// ---- get ----

func (c *CLI) cmdGet(args []string) error {
	if len(c.policies) == 0 {
		fmt.Fprintln(c.stdout, "No policies configured.")
		return nil
	}
	fmt.Fprintf(c.stdout, "%-6s %-20s %-10s %-10s %-8s %-5s %-8s %-10s\n",
		"ID", "NAME", "SRCZONE", "DSTZONE", "ACTION", "LOG", "NAT", "ENABLED")
	for _, p := range c.policies {
		fmt.Fprintf(c.stdout, "%-6s %-20s %-10s %-10s %-8s %-5s %-8s %-10s\n",
			p.ID, p.Name, p.SrcZone, p.DstZone, p.Action, boolStr(p.Log),
			p.NATMode, boolStr(p.Enabled))
	}
	return nil
}

// ---- delete ----

func (c *CLI) cmdDelete(args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("usage: delete <id>")
	}
	id := args[0]
	for i, p := range c.policies {
		if p.ID == id {
			c.policies = append(c.policies[:i], c.policies[i+1:]...)
			fmt.Fprintf(c.stdout, "Policy %s deleted.\n", id)
			return nil
		}
	}
	return fmt.Errorf("policy not found: %s", id)
}

// ---- diag ----

func (c *CLI) cmdDiag(args []string) error {
	fmt.Fprintln(c.stdout, "cfwctl diagnostics")
	fmt.Fprintf(c.stdout, "  policies: %d\n", len(c.policies))
	fmt.Fprintf(c.stdout, "  config mode: %v\n", c.configOn)
	fmt.Fprintf(c.stdout, "  edit mode: %v\n", c.editOn)
	if c.editing != nil {
		fmt.Fprintf(c.stdout, "  editing: %s\n", c.editing.ID)
	}
	return nil
}

// ---- helpers ----

func addressListFromStrings(values []string) ([]*policy.Address, error) {
	var list []*policy.Address
	for _, v := range values {
		if strings.Contains(v, "/") {
			list = append(list, policy.InlineCIDR(v))
		} else {
			list = append(list, &policy.Address{Name: v, Value: v, Inline: true})
		}
	}
	return list, nil
}

func serviceListFromStrings(values []string) ([]*policy.Service, error) {
	var list []*policy.Service
	for _, v := range values {
		upper := strings.ToUpper(v)
		if upper == "ALL" {
			list = append(list, policy.AnyService())
		} else if strings.Contains(v, "/") {
			parts := strings.SplitN(v, "/", 2)
			proto := policy.ServiceProtocol(strings.ToLower(parts[0]))
			ports := strings.Split(parts[1], ",")
			var portNums []uint16
			for _, p := range ports {
				port, err := strconv.ParseUint(strings.TrimSpace(p), 10, 16)
				if err != nil {
					return nil, fmt.Errorf("invalid port: %s", p)
				}
				portNums = append(portNums, uint16(port))
			}
			list = append(list, &policy.Service{
				Protocol:   proto,
				PortRanges: policy.PortsToRanges(portNums),
				Inline:     true,
			})
		} else {
			list = append(list, &policy.Service{Name: v, Inline: true})
		}
	}
	return list, nil
}

func addressListToString(list []*policy.Address) string {
	if len(list) == 0 {
		return ""
	}
	var parts []string
	for _, a := range list {
		parts = append(parts, a.String())
	}
	return strings.Join(parts, " ")
}

func serviceListToString(list []*policy.Service) string {
	if len(list) == 0 {
		return ""
	}
	var parts []string
	for _, s := range list {
		parts = append(parts, s.String())
	}
	return strings.Join(parts, " ")
}

func boolStr(b bool) string {
	if b {
		return "enable"
	}
	return "disable"
}

// tokenize splits a command line into tokens, respecting double quotes.
func tokenize(s string) ([]string, error) {
	var tokens []string
	var current strings.Builder
	inQuote := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if inQuote {
			if ch == '"' {
				inQuote = false
				tokens = append(tokens, current.String())
				current.Reset()
			} else {
				current.WriteByte(ch)
			}
		} else {
			if ch == '"' {
				inQuote = true
			} else if ch == ' ' || ch == '\t' {
				if current.Len() > 0 {
					tokens = append(tokens, current.String())
					current.Reset()
				}
			} else {
				current.WriteByte(ch)
			}
		}
	}
	if inQuote {
		return nil, fmt.Errorf("unterminated quote")
	}
	if current.Len() > 0 {
		tokens = append(tokens, current.String())
	}
	return tokens, nil
}


