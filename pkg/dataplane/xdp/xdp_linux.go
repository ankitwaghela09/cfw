//go:build linux
// +build linux

package xdp

/*
#cgo LDFLAGS: -lbpf -lelf
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include <linux/bpf.h>
#include <unistd.h>
#include <stdint.h>

// Load an XDP program from an object file.
// Returns the program FD or -1 on error.
extern int xdp_load_program(const char *filename, int prog_type);

// Attach an XDP program FD to an interface index.
// Returns 0 on success, -1 on error.
extern int xdp_attach_to_ifindex(int prog_fd, int ifindex);

// Detach an XDP program from an interface index.
// Returns 0 on success, -1 on error.
extern int xdp_detach_from_ifindex(int prog_fd, int ifindex);

// Get interface index by name.
// Returns the index or -1 on error.
extern int xdp_ifindex_by_name(const char *name);
*/
import "C"
import (
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"unsafe"
)

// linuxDataplane is the Linux implementation of the XDP dataplane using libbpf.
type linuxDataplane struct {
	mu       sync.RWMutex
	programs map[uint32]*loadedProgram
	attached map[string]uint32 // iface name -> prog fd
	rules    []*Rule
	stats    *Stats
}

// loadedProgram represents a loaded eBPF program.
type loadedProgram struct {
	name  string
	fd    uint32
	iface string
}

// Compile-time check that linuxDataplane implements Dataplane.
var _ Dataplane = (*linuxDataplane)(nil)

// newDataplane creates a Linux XDP dataplane.
func newDataplane() (Dataplane, error) {
	return &linuxDataplane{
		programs: make(map[uint32]*loadedProgram),
		attached: make(map[string]uint32),
		stats:    NewStats(),
	}, nil
}

// Supported returns true on Linux where libbpf/XDP is available.
func (d *linuxDataplane) Supported() bool {
	return true
}

// LoadProgram loads an XDP eBPF program from an ELF object file.
func (d *linuxDataplane) LoadProgram(name string, filename string) (uint32, error) {
	if filename == "" {
		return 0, fmt.Errorf("program filename is required")
	}

	if _, err := os.Stat(filename); err != nil {
		return 0, fmt.Errorf("program file %q not found: %w", filename, err)
	}

	cFilename := C.CString(filename)
	defer C.free(unsafe.Pointer(cFilename))

	fd := C.xdp_load_program(cFilename, C.int(C.BPF_PROG_TYPE_XDP))
	if fd < 0 {
		return 0, fmt.Errorf("failed to load XDP program %q: libbpf returned %d", name, fd)
	}

	progFD := uint32(fd)

	d.mu.Lock()
	d.programs[progFD] = &loadedProgram{
		name: name,
		fd:   progFD,
	}
	d.stats.ProgramsLoaded = len(d.programs)
	d.mu.Unlock()

	return progFD, nil
}

// UnloadProgram unloads a loaded eBPF program and detaches it if attached.
func (d *linuxDataplane) UnloadProgram(fd uint32) error {
	d.mu.Lock()
	prog, exists := d.programs[fd]
	if exists {
		if prog.iface != "" {
			C.xdp_detach_from_ifindex(C.int(prog.fd), C.ifindexByName(prog.iface))
			delete(d.attached, prog.iface)
			d.stats.InterfacesAttached = len(d.attached)
		}
		delete(d.programs, fd)
		d.stats.ProgramsLoaded = len(d.programs)
	}
	d.mu.Unlock()

	if !exists {
		return fmt.Errorf("program fd %d not found", fd)
	}

	C.close(C.int(fd))
	return nil
}

// Attach attaches a loaded program to a network interface.
func (d *linuxDataplane) Attach(fd uint32, iface string) error {
	if iface == "" {
		return fmt.Errorf("interface name is required")
	}

	d.mu.Lock()
	defer d.mu.Unlock()

	if _, exists := d.attached[iface]; exists {
		return fmt.Errorf("%w: %s", ErrAlreadyAttached, iface)
	}

	prog, exists := d.programs[fd]
	if !exists {
		return fmt.Errorf("program fd %d not found", fd)
	}

	ifindex := C.ifindexByName(iface)
	if ifindex < 0 {
		return fmt.Errorf("interface %q not found", iface)
	}

	ret := C.xdp_attach_to_ifindex(C.int(fd), ifindex)
	if ret < 0 {
		return fmt.Errorf("failed to attach program %d to interface %s: libbpf returned %d", fd, iface, ret)
	}

	prog.iface = iface
	d.attached[iface] = fd
	d.stats.InterfacesAttached = len(d.attached)
	return nil
}

// Detach removes the XDP program from a network interface.
func (d *linuxDataplane) Detach(iface string) error {
	d.mu.Lock()
	defer d.mu.Unlock()

	fd, exists := d.attached[iface]
	if !exists {
		return fmt.Errorf("%w: %s", ErrNotAttached, iface)
	}

	ret := C.xdp_detach_from_ifindex(C.int(fd), C.ifindexByName(iface))
	if ret < 0 {
		return fmt.Errorf("failed to detach from interface %s: libbpf returned %d", iface, ret)
	}

	if prog, ok := d.programs[fd]; ok {
		prog.iface = ""
	}
	delete(d.attached, iface)
	d.stats.InterfacesAttached = len(d.attached)
	return nil
}

// AddRule adds a fast-path rule evaluated before packets reach nftables.
func (d *linuxDataplane) AddRule(rule *Rule) error {
	if rule == nil {
		return errors.New("rule is required")
	}
	if rule.ID == "" {
		return errors.New("rule ID is required")
	}

	d.mu.Lock()
	defer d.mu.Unlock()

	for _, r := range d.rules {
		if r.ID == rule.ID {
			return fmt.Errorf("rule %q already exists", rule.ID)
		}
	}

	ruleCopy := *rule
	d.rules = append(d.rules, &ruleCopy)
	return nil
}

// RemoveRule removes a rule by ID.
func (d *linuxDataplane) RemoveRule(id string) error {
	d.mu.Lock()
	defer d.mu.Unlock()

	for i, r := range d.rules {
		if r.ID == id {
			d.rules = append(d.rules[:i], d.rules[i+1:]...)
			return nil
		}
	}
	return fmt.Errorf("rule %q not found", id)
}

// EnableRule toggles a rule on or off.
func (d *linuxDataplane) EnableRule(id string, enabled bool) error {
	d.mu.Lock()
	defer d.mu.Unlock()

	for _, r := range d.rules {
		if r.ID == id {
			r.Enabled = enabled
			return nil
		}
	}
	return fmt.Errorf("rule %q not found", id)
}

// ListRules returns all configured rules.
func (d *linuxDataplane) ListRules() []*Rule {
	d.mu.RLock()
	defer d.mu.RUnlock()

	out := make([]*Rule, len(d.rules))
	copy(out, d.rules)
	return out
}

// Stats returns current dataplane statistics.
func (d *linuxDataplane) Stats() Stats {
	return d.stats.Snapshot()
}

// parseMatchIP parses an IP or CIDR string from a match value.
func parseMatchIP(value string) (net.IP, *net.IPNet, error) {
	if strings.Contains(value, "/") {
		_, ipnet, err := net.ParseCIDR(value)
		if err != nil {
			return nil, nil, err
		}
		return ipnet.IP, ipnet, nil
	}
	ip := net.ParseIP(value)
	if ip == nil {
		return nil, nil, fmt.Errorf("invalid IP address %q", value)
	}
	return ip, nil, nil
}

// ifindexByName is a cgo helper declared in the C block above.
func ifindexByName(name string) C.int {
	cName := C.CString(name)
	defer C.free(unsafe.Pointer(cName))
	return C.xdp_ifindex_by_name(cName)
}


