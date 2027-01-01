package kernel

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/farazghri-cloud/tunnelplus/internal/config"
)

// TunnelStatus reports live state and measured RTT for an active kernel direct tunnel.
type TunnelStatus struct {
	config.KernelTunnelConfig
	Interface string  `json:"interface"`
	TunnelIP  string  `json:"tunnel_ip"`
	PeerIP    string  `json:"peer_ip"`
	Online    bool    `json:"online"`
	RTTMs     float64 `json:"rtt_ms"`
	Error     string  `json:"error,omitempty"`
}

// ProbeResult reports the outcome of testing one kernel tunnel method between Iran and Foreign.
type ProbeResult struct {
	Method string  `json:"method"`
	Tag    string  `json:"tag"`
	OK     bool    `json:"ok"`
	RTTMs  float64 `json:"rtt_ms"`
	Error  string  `json:"error,omitempty"`
}

func MethodTag(method string) string {
	switch method {
	case "gre":
		return "🚀 Kernel GRE Direct (IP Proto 47 — Zero CPU, Best for WireGuard)"
	case "ipip":
		return "🚀 Kernel IPIP Direct (IP Proto 4 — Lowest Overhead, 20B)"
	case "fou-gre":
		return "⚡ Kernel FOU-GRE (GRE inside UDP — Crosses NAT/Proto-47 Blocks)"
	case "gue-ipip":
		return "⚡ Kernel GUE-IPIP (IPIP inside UDP — Crosses NAT/Proto-4 Blocks)"
	default:
		return method
	}
}

// InterfaceName returns the kernel device name for a tunnel slot.
func InterfaceName(slot int) string {
	return fmt.Sprintf("tpk%d", slot)
}

// TunnelIPs returns (localTunnelIP, peerTunnelIP) in 10.99.<slot>.0/30.
func TunnelIPs(slot int, role string) (string, string) {
	if role == "foreign" {
		return fmt.Sprintf("10.99.%d.2", slot), fmt.Sprintf("10.99.%d.1", slot)
	}
	return fmt.Sprintf("10.99.%d.1", slot), fmt.Sprintf("10.99.%d.2", slot)
}

// DeriveGREKey derives a deterministic non-zero 32-bit GRE key shared by Iran and Foreign.
func DeriveGREKey(token string, slot int) uint32 {
	sum := sha256.Sum256([]byte(fmt.Sprintf("tp-kernel-gre:%s:%d", token, slot)))
	k := binary.BigEndian.Uint32(sum[:4])
	if k == 0 {
		k = uint32(slot) + 1
	}
	return k
}

// DefaultMTU returns a safe MTU for Iran<->Europe links to prevent silent PMTU blackholes.
func DefaultMTU(method string) int {
	switch method {
	case "ipip":
		return 1456
	case "gre":
		return 1440
	case "gue-ipip":
		return 1436
	case "fou-gre":
		return 1420
	default:
		return 1420
	}
}

// DefaultFOUPort returns the default UDP encapsulation port for FOU-GRE / GUE-IPIP.
func DefaultFOUPort(slot int) int {
	return 5500 + slot
}

// ValidateConfig checks that a KernelTunnelConfig is safe and well-formed before invoking ip/iptables.
func ValidateConfig(cfg config.KernelTunnelConfig) error {
	if !config.IsValidKernelMethod(cfg.Method) {
		return fmt.Errorf("unsupported kernel tunnel method %q (expected gre, ipip, fou-gre, or gue-ipip)", cfg.Method)
	}
	if cfg.Role != "iran" && cfg.Role != "foreign" {
		return fmt.Errorf("invalid role %q (expected iran or foreign)", cfg.Role)
	}
	if cfg.Slot < 1 || cfg.Slot > 250 {
		return fmt.Errorf("slot %d out of range [1..250]", cfg.Slot)
	}
	if net.ParseIP(strings.TrimSpace(cfg.LocalIP)).To4() == nil {
		return fmt.Errorf("invalid IPv4 local_ip %q", cfg.LocalIP)
	}
	if net.ParseIP(strings.TrimSpace(cfg.RemoteIP)).To4() == nil {
		return fmt.Errorf("invalid IPv4 remote_ip %q", cfg.RemoteIP)
	}
	return nil
}

// Apply creates/replaces the Linux kernel tunnel interface, routes, sysctls, and iptables port forwarding.
func Apply(cfg config.KernelTunnelConfig) error {
	if err := ValidateConfig(cfg); err != nil {
		return err
	}
	if runtime.GOOS != "linux" {
		return errors.New("kernel direct tunnels (GRE/IPIP/FOU/GUE) require Linux")
	}

	ifName := InterfaceName(cfg.Slot)
	comment := fmt.Sprintf("tpk-%d", cfg.Slot)
	localTunIP, peerTunIP := TunnelIPs(cfg.Slot, cfg.Role)
	mtu := cfg.MTU
	if mtu < 1200 || mtu > 1500 {
		mtu = DefaultMTU(cfg.Method)
	}
	fouPort := cfg.FOUPort
	if fouPort < 1 || fouPort > 65535 {
		fouPort = DefaultFOUPort(cfg.Slot)
	}

	// Best-effort remove existing interface & rules before recreating cleanly
	_ = Remove(cfg.Slot, fouPort)

	// Load required kernel modules
	switch cfg.Method {
	case "gre":
		_ = runCmd("modprobe", "ip_gre")
	case "ipip":
		_ = runCmd("modprobe", "ipip")
	case "fou-gre":
		_ = runCmd("modprobe", "fou")
		_ = runCmd("modprobe", "ip_gre")
	case "gue-ipip":
		_ = runCmd("modprobe", "fou")
		_ = runCmd("modprobe", "ipip")
	}

	greKey := cfg.GREKey
	if greKey == 0 {
		greKey = DeriveGREKey(cfg.Token, cfg.Slot)
	}
	keyStr := strconv.FormatUint(uint64(greKey), 10)
	fouPortStr := strconv.Itoa(fouPort)

	var err error
	switch cfg.Method {
	case "gre":
		// Use ip link add type gre with nopmtudisc + ignore-df (avoids silent PMTU blackholes on Iran links),
		// falling back gracefully on older kernels / iproute2 builds.
		err = runCmd("ip", "link", "add", ifName, "type", "gre",
			"local", cfg.LocalIP, "remote", cfg.RemoteIP, "ttl", "255", "key", keyStr, "nopmtudisc", "ignore-df")
		if err != nil {
			err = runCmd("ip", "link", "add", ifName, "type", "gre",
				"local", cfg.LocalIP, "remote", cfg.RemoteIP, "ttl", "255", "key", keyStr)
		}
		if err != nil {
			err = runCmd("ip", "tunnel", "add", ifName, "mode", "gre",
				"local", cfg.LocalIP, "remote", cfg.RemoteIP, "ttl", "255", "key", keyStr)
		}
	case "ipip":
		err = runCmd("ip", "link", "add", ifName, "type", "ipip",
			"local", cfg.LocalIP, "remote", cfg.RemoteIP, "ttl", "255")
		if err != nil {
			err = runCmd("ip", "tunnel", "add", ifName, "mode", "ipip",
				"local", cfg.LocalIP, "remote", cfg.RemoteIP, "ttl", "255")
		}
	case "fou-gre":
		if ferr := runCmd("ip", "fou", "add", "port", fouPortStr, "ipproto", "47"); ferr != nil && !strings.Contains(ferr.Error(), "File exists") {
			// Continue anyway in case FOU receiver on this port already exists; ip link add will report if unsupported
		}
		err = runCmd("ip", "link", "add", ifName, "type", "gre",
			"local", cfg.LocalIP, "remote", cfg.RemoteIP, "ttl", "255", "key", keyStr,
			"encap", "fou", "encap-sport", "auto", "encap-dport", fouPortStr)
	case "gue-ipip":
		if ferr := runCmd("ip", "fou", "add", "port", fouPortStr, "gue"); ferr != nil && !strings.Contains(ferr.Error(), "File exists") {
			// Continue anyway in case GUE receiver on this port already exists
		}
		err = runCmd("ip", "link", "add", ifName, "type", "ipip",
			"local", cfg.LocalIP, "remote", cfg.RemoteIP, "ttl", "255",
			"encap", "gue", "encap-sport", "auto", "encap-dport", fouPortStr)
	}
	if err != nil {
		return fmt.Errorf("create kernel %s interface %s: %w", cfg.Method, ifName, err)
	}

	if err := runCmd("ip", "addr", "add", localTunIP+"/30", "dev", ifName); err != nil {
		_ = Remove(cfg.Slot, fouPort)
		return fmt.Errorf("assign tunnel IP %s: %w", localTunIP, err)
	}
	if err := runCmd("ip", "link", "set", "dev", ifName, "mtu", strconv.Itoa(mtu), "up"); err != nil {
		_ = Remove(cfg.Slot, fouPort)
		return fmt.Errorf("bring interface %s up: %w", ifName, err)
	}

	// Enable IP forwarding and loose reverse-path filtering on this tunnel interface
	_ = runCmd("sysctl", "-w",
		"net.ipv4.ip_forward=1",
		"net.ipv4.conf.all.rp_filter=2",
		fmt.Sprintf("net.ipv4.conf.%s.rp_filter=2", ifName))

	// Allow underlay packets from remote peer through host firewall
	switch cfg.Method {
	case "gre":
		_ = runCmd("iptables", "-I", "INPUT", "-p", "47", "-s", cfg.RemoteIP, "-j", "ACCEPT", "-m", "comment", "--comment", comment)
	case "ipip":
		_ = runCmd("iptables", "-I", "INPUT", "-p", "4", "-s", cfg.RemoteIP, "-j", "ACCEPT", "-m", "comment", "--comment", comment)
	case "fou-gre", "gue-ipip":
		_ = runCmd("iptables", "-I", "INPUT", "-p", "udp", "--dport", fouPortStr, "-s", cfg.RemoteIP, "-j", "ACCEPT", "-m", "comment", "--comment", comment)
	}

	// Allow traffic on tunnel interface + TCP MSS clamping so large TLS/HTTP packets never stall
	_ = runCmd("iptables", "-I", "INPUT", "-i", ifName, "-j", "ACCEPT", "-m", "comment", "--comment", comment)
	_ = runCmd("iptables", "-I", "FORWARD", "-i", ifName, "-j", "ACCEPT", "-m", "comment", "--comment", comment)
	_ = runCmd("iptables", "-I", "FORWARD", "-o", ifName, "-j", "ACCEPT", "-m", "comment", "--comment", comment)
	_ = runCmd("iptables", "-t", "mangle", "-A", "FORWARD", "-o", ifName, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN",
		"-j", "TCPMSS", "--clamp-mss-to-pmtu", "-m", "comment", "--comment", comment)
	_ = runCmd("iptables", "-t", "mangle", "-A", "FORWARD", "-i", ifName, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN",
		"-j", "TCPMSS", "--clamp-mss-to-pmtu", "-m", "comment", "--comment", comment)

	if cfg.Role == "iran" {
		// DNAT each configured forwarded port or port range over the kernel tunnel to Foreign's tunnel IP.
		// Native ranges (e.g. "1194-2090" for multi-port OpenVPN panels like GassLight) compile down to a
		// SINGLE O(1) iptables rule preserving exact destination ports!
		protos := expandKernelProtos(cfg.Protocol)
		for _, spec := range cfg.Ports {
			if startP, endP, ok := parseKernelPortRange(spec); ok {
				rangeArg := fmt.Sprintf("%d:%d", startP, endP)
				for _, proto := range protos {
					_ = runCmd("iptables", "-I", "INPUT", "-p", proto, "--dport", rangeArg, "-j", "ACCEPT", "-m", "comment", "--comment", comment)
					_ = runCmd("iptables", "-t", "nat", "-A", "PREROUTING", "-p", proto, "--dport", rangeArg,
						"-j", "DNAT", "--to-destination", peerTunIP, "-m", "comment", "--comment", comment)
				}
				continue
			}
			pairs, perr := config.ParsePortSpec(spec, "0.0.0.0")
			if perr != nil {
				continue
			}
			for _, pair := range pairs {
				_, lPort, _ := net.SplitHostPort(pair.ListenAddrString())
				_, tPort, _ := net.SplitHostPort(pair.TargetAddrString())
				if lPort == "" || tPort == "" {
					continue
				}
				for _, proto := range protos {
					_ = runCmd("iptables", "-I", "INPUT", "-p", proto, "--dport", lPort, "-j", "ACCEPT", "-m", "comment", "--comment", comment)
					_ = runCmd("iptables", "-t", "nat", "-A", "PREROUTING", "-p", proto, "--dport", lPort,
						"-j", "DNAT", "--to-destination", peerTunIP+":"+tPort, "-m", "comment", "--comment", comment)
				}
			}
		}
		_ = runCmd("iptables", "-t", "nat", "-A", "POSTROUTING", "-o", ifName, "-j", "MASQUERADE", "-m", "comment", "--comment", comment)
	} else {
		// Foreign side: masquerade outbound traffic arriving from the tunnel subnet
		subnet := fmt.Sprintf("10.99.%d.0/30", cfg.Slot)
		_ = runCmd("iptables", "-t", "nat", "-A", "POSTROUTING", "-s", subnet, "!", "-o", ifName, "-j", "MASQUERADE", "-m", "comment", "--comment", comment)
	}

	return nil
}

// Remove cleanly tears down the kernel tunnel interface, FOU receiver (if any), and all tagged iptables rules.
func Remove(slot int, fouPort int) error {
	if runtime.GOOS != "linux" {
		return nil
	}
	ifName := InterfaceName(slot)
	comment := fmt.Sprintf("tpk-%d", slot)

	_ = runCmd("ip", "link", "set", "dev", ifName, "down")
	_ = runCmd("ip", "link", "del", ifName)
	_ = runCmd("ip", "tunnel", "del", ifName)
	if fouPort > 0 {
		_ = runCmd("ip", "fou", "del", "port", strconv.Itoa(fouPort))
	}

	// Remove all iptables rules carrying this tunnel's comment tag across filter, nat, and mangle tables
	for _, table := range []string{"filter", "nat", "mangle"} {
		removeTaggedIPTablesRules(table, comment)
	}
	return nil
}

var rttRegex = regexp.MustCompile(`time=([0-9]+(?:\.[0-9]+)?)\s*ms`)

// PingPeer sends 2 fast ICMP pings through the kernel tunnel to verify live end-to-end connectivity.
func PingPeer(ctx context.Context, slot int, role string) (bool, float64, string) {
	if runtime.GOOS != "linux" {
		return false, 0, "linux only"
	}
	_, peerIP := TunnelIPs(slot, role)
	pCtx, cancel := context.WithTimeout(ctx, 3500*time.Millisecond)
	defer cancel()

	cmd := exec.CommandContext(pCtx, "ping", "-c", "2", "-W", "1", "-i", "0.2", peerIP)
	out, err := cmd.CombinedOutput()
	matches := rttRegex.FindAllStringSubmatch(string(out), -1)
	if len(matches) == 0 {
		if err != nil {
			return false, 0, "no reply over tunnel (" + peerIP + ")"
		}
		return false, 0, "100% packet loss"
	}
	var sum float64
	for _, m := range matches {
		v, _ := strconv.ParseFloat(m[1], 64)
		sum += v
	}
	avg := sum / float64(len(matches))
	return true, float64(int(avg*10+0.5)) / 10.0, ""
}

func expandKernelProtos(p string) []string {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case "tcp":
		return []string{"tcp"}
	case "udp":
		return []string{"udp"}
	default:
		return []string{"tcp", "udp"}
	}
}

// parseKernelPortRange parses a native port range like "1194-2090" or "1194:2090"
// into (start, end, true) so iptables can forward thousands of ports in ONE single rule.
func parseKernelPortRange(spec string) (int, int, bool) {
	s := strings.TrimSpace(spec)
	if s == "" || strings.Contains(s, "->") || strings.Contains(s, "=") {
		return 0, 0, false
	}
	sep := "-"
	if strings.Contains(s, ":") && !strings.Contains(s, "-") {
		sep = ":"
	}
	if !strings.Contains(s, sep) {
		return 0, 0, false
	}
	parts := strings.SplitN(s, sep, 2)
	start, err1 := strconv.Atoi(strings.TrimSpace(parts[0]))
	end, err2 := strconv.Atoi(strings.TrimSpace(parts[1]))
	if err1 != nil || err2 != nil || start < 1 || end > 65535 || start >= end {
		return 0, 0, false
	}
	return start, end, true
}

func runCmd(name string, args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg != "" {
			return fmt.Errorf("%s %s: %s (%w)", name, strings.Join(args, " "), msg, err)
		}
		return fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
	}
	return nil
}

func removeTaggedIPTablesRules(table, tag string) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "iptables", "-t", table, "-S").Output()
	if err != nil {
		return
	}
	lines := strings.Split(string(out), "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "-A ") || !strings.Contains(line, tag) {
			continue
		}
		// Convert "-A CHAIN ..." -> "-D CHAIN ..." safely preserving quoted comments
		args := splitShellFields(strings.TrimPrefix(line, "-A "))
		if len(args) == 0 {
			continue
		}
		delArgs := append([]string{"-t", table, "-D"}, args...)
		_ = runCmd("iptables", delArgs...)
	}
}

func splitShellFields(s string) []string {
	var fields []string
	var cur strings.Builder
	inQuote := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch == '"' {
			inQuote = !inQuote
			continue
		}
		if ch == ' ' && !inQuote {
			if cur.Len() > 0 {
				fields = append(fields, cur.String())
				cur.Reset()
			}
			continue
		}
		cur.WriteByte(ch)
	}
	if cur.Len() > 0 {
		fields = append(fields, cur.String())
	}
	return fields
}
