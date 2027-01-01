package config

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	ModeHub  = "hub"
	ModeNode = "node"

	TransportWSS           = "wss-mux"
	TransportTLS           = "tls-mux"
	TransportQUIC          = "quic"
	TransportTCP           = "tcp-mux"
	TransportUTLSWSS       = "utls-wss"
	TransportUTLSTLS       = "utls-tls"
	TransportH2            = "h2-mux"
	TransportKCP           = "kcp-mux"
	TransportUTLSWSSDirect = "utls-wss-direct"
	TransportUTLSDirect    = "utls-direct"
	TransportTCPDirect     = "tcp-direct"
	TransportRawDirect     = "raw-direct"
	TransportWSDirect      = "ws-direct"
	TransportKCPFast       = "kcp-fast"
	TransportUDPObfs       = "udp-obfs"
	TransportTCPStealth    = "tcp-stealth"
	TransportTLSFrag       = "tls-frag"
	TransportFakeTLS       = "faketls"

	StrategyFailover   = "failover"
	StrategyLeastRTT   = "least-rtt"
	StrategyRoundRobin = "round-robin"

	ProtoTCP  = "tcp"
	ProtoUDP  = "udp"
	ProtoBoth = "both"
)

var validNodeIDRegex = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)

// Config is the unified top-level configuration for Hub (Iran) or Node (Foreign).
type Config struct {
	Mode string `yaml:"mode"`

	// Shared transport settings
	Transport string    `yaml:"transport"`
	WSPath    string    `yaml:"ws_path,omitempty"`
	Token     string    `yaml:"token"`
	TLS       TLSConfig `yaml:"tls"`

	// Hub-specific settings (Iran server)
	Listen        string               `yaml:"listen,omitempty"`
	AdminAPI      string               `yaml:"admin_api,omitempty"`
	Decoy         DecoyConfig          `yaml:"decoy,omitempty"`
	AllowedNodes  []string             `yaml:"allowed_nodes,omitempty"`
	PingInterval  Duration             `yaml:"ping_interval,omitempty"`
	Peers         []PeerConfig         `yaml:"peers,omitempty"`
	Routes        []RouteConfig        `yaml:"routes,omitempty"`
	KernelTunnels []KernelTunnelConfig `yaml:"kernel_tunnels,omitempty"`

	// Node-specific settings (Foreign server)
	NodeID         string               `yaml:"node_id,omitempty"`
	HubAddr        string               `yaml:"hub_addr,omitempty"`
	PoolSize       int                  `yaml:"pool_size,omitempty"`
	ReconnectMin   Duration             `yaml:"reconnect_min,omitempty"`
	ReconnectMax   Duration             `yaml:"reconnect_max,omitempty"`
	ExtraListeners []NodeListenerConfig `yaml:"extra_listeners,omitempty"`
	NodeKernels    []KernelTunnelConfig `yaml:"node_kernels,omitempty"`

	// Built-in Web Dashboard & Agent API (both Iran Hub and Foreign Node)
	Panel PanelConfig `yaml:"panel,omitempty"`

	// Common forwarding timeouts
	UDPTimeout Duration `yaml:"udp_timeout,omitempty"`
}

// KernelTunnelConfig persists a Layer-3 Linux kernel direct tunnel (gre, ipip, fou-gre, gue-ipip)
// on either Iran (role="iran") or Foreign (role="foreign") so it auto-restores across reboots.
type KernelTunnelConfig struct {
	ID        string   `yaml:"id" json:"id"`
	Method    string   `yaml:"method" json:"method"` // gre | ipip | fou-gre | gue-ipip
	Role      string   `yaml:"role" json:"role"`     // iran | foreign
	Slot      int      `yaml:"slot" json:"slot"`     // 1..250 -> 10.99.<slot>.1/30 <-> .2/30
	LocalIP   string   `yaml:"local_ip" json:"local_ip"`
	RemoteIP  string   `yaml:"remote_ip" json:"remote_ip"`
	AgentAddr string   `yaml:"agent_addr,omitempty" json:"agent_addr,omitempty"`
	Token     string   `yaml:"token,omitempty" json:"-"`
	GREKey    uint32   `yaml:"gre_key,omitempty" json:"gre_key,omitempty"`
	FOUPort   int      `yaml:"fou_port,omitempty" json:"fou_port,omitempty"`
	MTU       int      `yaml:"mtu,omitempty" json:"mtu,omitempty"`
	Protocol  string   `yaml:"protocol,omitempty" json:"protocol,omitempty"` // tcp | udp | both
	Ports     []string `yaml:"ports,omitempty" json:"ports,omitempty"`
}

// IsValidKernelMethod reports whether m is one of the 4 supported Linux kernel direct tunnels.
func IsValidKernelMethod(m string) bool {
	switch m {
	case "gre", "ipip", "fou-gre", "gue-ipip":
		return true
	default:
		return false
	}
}

// NodeListenerConfig defines an additional independent Direct-Mode listener on a Foreign Node
// so multiple Iran servers (e.g. V2Ray on Iran-1 + WireGuard on Iran-2) never interfere!
type NodeListenerConfig struct {
	ID        string `yaml:"id" json:"id"`
	Listen    string `yaml:"listen" json:"listen"`
	Transport string `yaml:"transport" json:"transport"`
	WSPath    string `yaml:"ws_path,omitempty" json:"ws_path,omitempty"`
	SNI       string `yaml:"sni,omitempty" json:"sni,omitempty"`
}

// PanelConfig configures the embedded Web Dashboard and authenticated Agent API.
type PanelConfig struct {
	Enabled      bool   `yaml:"enabled,omitempty"`
	Listen       string `yaml:"listen,omitempty"`
	Username     string `yaml:"username,omitempty"`
	PasswordHash string `yaml:"password_hash,omitempty"`
	PublicIP     string `yaml:"public_ip,omitempty"`
}

// PeerConfig configures an outbound Direct-Mode connection from the Iran Hub to a Foreign Server.
type PeerConfig struct {
	NodeID    string    `yaml:"node_id"`
	Addr      string    `yaml:"addr"`
	AgentAddr string    `yaml:"agent_addr,omitempty"`
	Transport string    `yaml:"transport,omitempty"`
	WSPath    string    `yaml:"ws_path,omitempty"`
	Token     string    `yaml:"token,omitempty"`
	PoolSize  int       `yaml:"pool_size,omitempty"`
	AutoPool  bool      `yaml:"auto_pool,omitempty"`
	TLS       TLSConfig `yaml:"tls,omitempty"`
}

// TLSConfig controls TLS 1.3 certificates and pinning.
type TLSConfig struct {
	CertFile           string `yaml:"cert_file,omitempty"`
	KeyFile            string `yaml:"key_file,omitempty"`
	AutoCert           bool   `yaml:"auto_cert,omitempty"`
	SNI                string `yaml:"sni,omitempty"`
	CertPin            string `yaml:"cert_pin,omitempty"`
	InsecureSkipVerify bool   `yaml:"insecure_skip_verify,omitempty"`
}

// DecoyConfig configures the anti-DPI fallback HTTP response.
type DecoyConfig struct {
	Enabled    bool   `yaml:"enabled"`
	StatusCode int    `yaml:"status_code,omitempty"`
	Body       string `yaml:"body,omitempty"`
}

// RouteConfig maps one or more listening ports on the Iran Hub to one or more Foreign Nodes.
type RouteConfig struct {
	Name     string   `yaml:"name" json:"name"`
	Node     string   `yaml:"node,omitempty" json:"node,omitempty"`
	Nodes    []string `yaml:"nodes,omitempty" json:"nodes,omitempty"`
	Strategy string   `yaml:"strategy,omitempty" json:"strategy,omitempty"`
	Protocol string   `yaml:"protocol,omitempty" json:"protocol,omitempty"`
	BindIP   string   `yaml:"bind_ip,omitempty" json:"bind_ip,omitempty"`
	Ports    []string `yaml:"ports" json:"ports"`
}

// PortMapping is a single expanded port forwarding entry.
type PortMapping struct {
	RouteName  string
	ListenAddr string
	TargetAddr string
	Protocol   string // "tcp" or "udp"
	Nodes      []string
	Strategy   string
}

// Duration wraps time.Duration for clean YAML marshaling/unmarshaling.
type Duration struct {
	time.Duration
}

func (d Duration) MarshalYAML() (any, error) {
	if d.Duration == 0 {
		return nil, nil
	}
	return d.Duration.String(), nil
}

func (d *Duration) UnmarshalYAML(value *yaml.Node) error {
	var s string
	if err := value.Decode(&s); err != nil {
		return err
	}
	if strings.TrimSpace(s) == "" {
		d.Duration = 0
		return nil
	}
	parsed, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", s, err)
	}
	d.Duration = parsed
	return nil
}

// Load reads, defaults, and validates a YAML configuration file.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse yaml %s: %w", path, err)
	}
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// Save writes a Config atomically to disk with restrictive permissions.
func Save(path string, cfg *Config) error {
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return fmt.Errorf("create config dir: %w", err)
	}
	out, err := yaml.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, out, 0o600); err != nil {
		return fmt.Errorf("write temp config: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("replace config: %w", err)
	}
	return nil
}

// ApplyDefaults populates sensible production defaults.
func (c *Config) ApplyDefaults() {
	if c.Transport == "" {
		c.Transport = TransportWSS
	}
	if c.WSPath == "" {
		c.WSPath = "/api/v2/stream"
	}
	if !strings.HasPrefix(c.WSPath, "/") {
		c.WSPath = "/" + c.WSPath
	}
	if c.UDPTimeout.Duration <= 0 {
		c.UDPTimeout.Duration = 60 * time.Second
	}
	if c.Panel.Enabled {
		if c.Panel.Listen == "" {
			c.Panel.Listen = "0.0.0.0:2099"
		}
		if c.Panel.Username == "" {
			c.Panel.Username = "admin"
		}
	}

	switch c.Mode {
	case ModeHub:
		if c.Listen == "" && len(c.Peers) == 0 {
			c.Listen = "0.0.0.0:443"
		}
		if c.AdminAPI == "" {
			c.AdminAPI = "127.0.0.1:9099"
		}
		if c.PingInterval.Duration <= 0 {
			c.PingInterval.Duration = 10 * time.Second
		}
		if c.ReconnectMin.Duration <= 0 {
			c.ReconnectMin.Duration = 1 * time.Second
		}
		if c.ReconnectMax.Duration <= 0 {
			c.ReconnectMax.Duration = 15 * time.Second
		}
		if c.TLS.CertFile == "" {
			c.TLS.CertFile = "/etc/tunnelplus/certs/server.crt"
		}
		if c.TLS.KeyFile == "" {
			c.TLS.KeyFile = "/etc/tunnelplus/certs/server.key"
		}
		if c.TLS.SNI == "" {
			c.TLS.SNI = "aparat.com"
		}
		if c.Decoy.StatusCode == 0 {
			c.Decoy.StatusCode = 200
		}
		if c.Decoy.Body == "" {
			c.Decoy.Body = "<!doctype html><html><head><meta charset=\"utf-8\"><title>Service Online</title></head><body><h1>200 OK</h1><p>Edge node operational.</p></body></html>"
		}
		for i := range c.Peers {
			if c.Peers[i].Transport == "" {
				c.Peers[i].Transport = c.Transport
			}
			if c.Peers[i].WSPath == "" {
				c.Peers[i].WSPath = c.WSPath
			}
			if c.Peers[i].Token == "" {
				c.Peers[i].Token = c.Token
			}
			if c.Peers[i].AutoPool {
				if c.Peers[i].PoolSize < 0 {
					c.Peers[i].PoolSize = 0
				}
				if c.Peers[i].PoolSize > 64 {
					c.Peers[i].PoolSize = 64
				}
			} else {
				if c.Peers[i].PoolSize <= 0 {
					c.Peers[i].PoolSize = 8
				}
				if c.Peers[i].PoolSize > 64 {
					c.Peers[i].PoolSize = 64
				}
			}
			if c.Peers[i].TLS.SNI == "" {
				c.Peers[i].TLS.SNI = c.TLS.SNI
			}
		}
		for i := range c.Routes {
			if c.Routes[i].Protocol == "" {
				c.Routes[i].Protocol = ProtoTCP
			}
			if c.Routes[i].Strategy == "" {
				c.Routes[i].Strategy = StrategyFailover
			}
			if c.Routes[i].BindIP == "" {
				c.Routes[i].BindIP = "0.0.0.0"
			}
		}
	case ModeNode:
		if c.PoolSize <= 0 {
			c.PoolSize = 8
		}
		if c.PoolSize > 64 {
			c.PoolSize = 64
		}
		if c.ReconnectMin.Duration <= 0 {
			c.ReconnectMin.Duration = 1 * time.Second
		}
		if c.ReconnectMax.Duration <= 0 {
			c.ReconnectMax.Duration = 15 * time.Second
		}
		if c.TLS.CertFile == "" {
			c.TLS.CertFile = "/etc/tunnelplus/certs/server.crt"
		}
		if c.TLS.KeyFile == "" {
			c.TLS.KeyFile = "/etc/tunnelplus/certs/server.key"
		}
		if c.TLS.SNI == "" {
			c.TLS.SNI = "aparat.com"
		}
		if c.Decoy.StatusCode == 0 {
			c.Decoy.StatusCode = 200
		}
		if c.Decoy.Body == "" {
			c.Decoy.Body = "<!doctype html><html><head><meta charset=\"utf-8\"><title>Service Online</title></head><body><h1>200 OK</h1></body></html>"
		}
	}
}

// IsValidTransport reports whether name is one of the 18 supported TunnelPlus transports.
func IsValidTransport(name string) bool {
	switch name {
	case TransportWSS, TransportTLS, TransportQUIC, TransportTCP,
		TransportUTLSWSS, TransportUTLSTLS, TransportH2, TransportKCP,
		TransportUTLSWSSDirect, TransportUTLSDirect, TransportTCPDirect, TransportRawDirect,
		TransportWSDirect, TransportKCPFast, TransportUDPObfs,
		TransportTCPStealth, TransportTLSFrag, TransportFakeTLS:
		return true
	default:
		return false
	}
}

// IsDirectPoolTransport reports whether name is a non-muxed 1-to-1 pre-warmed direct transport
// (zero Head-of-Line blocking, independent per-stream BBR flow).
func IsDirectPoolTransport(name string) bool {
	switch name {
	case TransportUTLSWSSDirect, TransportUTLSDirect, TransportTCPDirect, TransportRawDirect,
		TransportWSDirect, TransportUDPObfs, TransportTCPStealth, TransportTLSFrag, TransportFakeTLS:
		return true
	default:
		return false
	}
}

// Validate checks configuration correctness.
func (c *Config) Validate() error {
	if c.Mode != ModeHub && c.Mode != ModeNode {
		return fmt.Errorf("invalid mode %q (expected %q or %q)", c.Mode, ModeHub, ModeNode)
	}
	if !IsValidTransport(c.Transport) {
		return fmt.Errorf("invalid transport %q", c.Transport)
	}
	if len(strings.TrimSpace(c.Token)) < 16 {
		return errors.New("token must be at least 16 characters")
	}

	if c.Mode == ModeHub {
		if c.Listen != "" {
			if _, _, err := net.SplitHostPort(c.Listen); err != nil {
				return fmt.Errorf("invalid hub listen address %q: %w", c.Listen, err)
			}
		}
		seenPeers := make(map[string]struct{})
		for _, p := range c.Peers {
			if !ValidateNodeID(p.NodeID) {
				return fmt.Errorf("invalid peer node_id %q", p.NodeID)
			}
			if _, dup := seenPeers[p.NodeID]; dup {
				return fmt.Errorf("duplicate peer node_id %q", p.NodeID)
			}
			seenPeers[p.NodeID] = struct{}{}
			if _, _, err := net.SplitHostPort(p.Addr); err != nil {
				return fmt.Errorf("invalid peer %q addr %q: %w", p.NodeID, p.Addr, err)
			}
		}
		if _, err := c.ExpandRoutes(); err != nil {
			return err
		}
	}

	if c.Mode == ModeNode {
		if !ValidateNodeID(c.NodeID) {
			return fmt.Errorf("invalid node_id %q (allowed: 1-64 chars of [a-zA-Z0-9._-])", c.NodeID)
		}
		if c.Listen == "" && c.HubAddr == "" {
			return errors.New("node config must set either hub_addr (reverse mode) or listen (direct mode)")
		}
		if c.HubAddr != "" {
			if _, _, err := net.SplitHostPort(c.HubAddr); err != nil {
				return fmt.Errorf("invalid hub_addr %q: %w", c.HubAddr, err)
			}
		}
		if c.Listen != "" {
			if _, _, err := net.SplitHostPort(c.Listen); err != nil {
				return fmt.Errorf("invalid node listen address %q: %w", c.Listen, err)
			}
		}
	}

	return nil
}

// ValidateNodeID checks whether a foreign node identifier is safe and valid.
func ValidateNodeID(id string) bool {
	return validNodeIDRegex.MatchString(id)
}

// TargetNodes returns the deduplicated ordered target node list for a route.
func (r RouteConfig) TargetNodes() []string {
	seen := make(map[string]struct{})
	var out []string
	if r.Node != "" {
		seen[r.Node] = struct{}{}
		out = append(out, r.Node)
	}
	for _, n := range r.Nodes {
		n = strings.TrimSpace(n)
		if n == "" {
			continue
		}
		if _, ok := seen[n]; !ok {
			seen[n] = struct{}{}
			out = append(out, n)
		}
	}
	return out
}

// ExpandRoutes expands all hub routes (including ranges and proto=both) into concrete listeners
// and verifies there are no duplicate listen address+protocol conflicts.
func (c *Config) ExpandRoutes() ([]PortMapping, error) {
	var result []PortMapping
	seenRoutes := make(map[string]struct{})
	seenListeners := make(map[string]string)

	for _, r := range c.Routes {
		if strings.TrimSpace(r.Name) == "" {
			return nil, errors.New("route name cannot be empty")
		}
		if _, dup := seenRoutes[r.Name]; dup {
			return nil, fmt.Errorf("duplicate route name %q", r.Name)
		}
		seenRoutes[r.Name] = struct{}{}

		nodes := r.TargetNodes()
		if len(nodes) == 0 {
			return nil, fmt.Errorf("route %q must specify at least one foreign node", r.Name)
		}
		for _, n := range nodes {
			if !ValidateNodeID(n) {
				return nil, fmt.Errorf("route %q has invalid node_id %q", r.Name, n)
			}
		}

		strategy := r.Strategy
		if strategy == "" {
			strategy = StrategyFailover
		}
		switch strategy {
		case StrategyFailover, StrategyLeastRTT, StrategyRoundRobin:
		default:
			return nil, fmt.Errorf("route %q has invalid strategy %q", r.Name, strategy)
		}

		protos, err := expandProtocols(r.Protocol)
		if err != nil {
			return nil, fmt.Errorf("route %q: %w", r.Name, err)
		}

		bindIP := r.BindIP
		if bindIP == "" {
			bindIP = "0.0.0.0"
		}

		if len(r.Ports) == 0 {
			return nil, fmt.Errorf("route %q must specify at least one port", r.Name)
		}

		for _, spec := range r.Ports {
			pairs, err := ParsePortSpec(spec, bindIP)
			if err != nil {
				return nil, fmt.Errorf("route %q port %q: %w", r.Name, spec, err)
			}
			for _, pair := range pairs {
				for _, proto := range protos {
					key := proto + "://" + pair.listenAddr
					if prev, conflict := seenListeners[key]; conflict {
						return nil, fmt.Errorf("listener conflict on %s between route %q and route %q", key, prev, r.Name)
					}
					seenListeners[key] = r.Name
					result = append(result, PortMapping{
						RouteName:  r.Name,
						ListenAddr: pair.listenAddr,
						TargetAddr: pair.targetAddr,
						Protocol:   proto,
						Nodes:      nodes,
						Strategy:   strategy,
					})
				}
			}
		}
	}

	return result, nil
}

func expandProtocols(p string) ([]string, error) {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case "", ProtoTCP:
		return []string{ProtoTCP}, nil
	case ProtoUDP:
		return []string{ProtoUDP}, nil
	case ProtoBoth:
		return []string{ProtoTCP, ProtoUDP}, nil
	default:
		return nil, fmt.Errorf("invalid protocol %q (expected tcp, udp, or both)", p)
	}
}

type listenTargetPair struct {
	listenAddr string
	targetAddr string
}

func (p listenTargetPair) ListenAddrString() string { return p.listenAddr }
func (p listenTargetPair) TargetAddrString() string { return p.targetAddr }

// ParsePortSpec parses port specifications:
//   - "443"                     -> listen <bindIP>:443, target 127.0.0.1:443
//   - "8443->443"               -> listen <bindIP>:8443, target 127.0.0.1:443
//   - "8443->10.0.0.2:443"      -> listen <bindIP>:8443, target 10.0.0.2:443
//   - "0.0.0.0:8443->443"       -> listen 0.0.0.0:8443, target 127.0.0.1:443
//   - "20000-20010"             -> listen <bindIP>:20000..20010, target 127.0.0.1:20000..20010
func ParsePortSpec(spec string, defaultBindIP string) ([]listenTargetPair, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil, errors.New("empty port spec")
	}

	// Arrow syntax: listen->target (also accept '=' as alias for convenience)
	if strings.Contains(spec, "->") || strings.Contains(spec, "=") {
		sep := "->"
		if !strings.Contains(spec, "->") {
			sep = "="
		}
		parts := strings.SplitN(spec, sep, 2)
		left := strings.TrimSpace(parts[0])
		right := strings.TrimSpace(parts[1])

		listenAddr, err := normalizeAddr(left, defaultBindIP)
		if err != nil {
			return nil, fmt.Errorf("invalid listen side %q: %w", left, err)
		}
		targetAddr, err := normalizeAddr(right, "127.0.0.1")
		if err != nil {
			return nil, fmt.Errorf("invalid target side %q: %w", right, err)
		}
		return []listenTargetPair{{listenAddr: listenAddr, targetAddr: targetAddr}}, nil
	}

	// Range syntax: start-end (e.g., 20000-20010)
	if strings.Contains(spec, "-") && !strings.Contains(spec, ":") {
		parts := strings.SplitN(spec, "-", 2)
		start, err1 := parsePortNumber(parts[0])
		end, err2 := parsePortNumber(parts[1])
		if err1 != nil || err2 != nil {
			return nil, fmt.Errorf("invalid port range %q", spec)
		}
		if start > end {
			return nil, fmt.Errorf("port range start %d > end %d", start, end)
		}
		if end-start > 1000 {
			return nil, fmt.Errorf("port range %q exceeds maximum 1000 ports per spec", spec)
		}
		out := make([]listenTargetPair, 0, end-start+1)
		for p := start; p <= end; p++ {
			ps := strconv.Itoa(p)
			out = append(out, listenTargetPair{
				listenAddr: net.JoinHostPort(defaultBindIP, ps),
				targetAddr: net.JoinHostPort("127.0.0.1", ps),
			})
		}
		return out, nil
	}

	// Single port or host:port
	if port, err := parsePortNumber(spec); err == nil {
		ps := strconv.Itoa(port)
		return []listenTargetPair{{
			listenAddr: net.JoinHostPort(defaultBindIP, ps),
			targetAddr: net.JoinHostPort("127.0.0.1", ps),
		}}, nil
	}

	host, portStr, err := net.SplitHostPort(spec)
	if err != nil {
		return nil, fmt.Errorf("invalid port specification %q", spec)
	}
	port, err := parsePortNumber(portStr)
	if err != nil {
		return nil, err
	}
	if host == "" {
		host = defaultBindIP
	}
	ps := strconv.Itoa(port)
	return []listenTargetPair{{
		listenAddr: net.JoinHostPort(host, ps),
		targetAddr: net.JoinHostPort("127.0.0.1", ps),
	}}, nil
}

func normalizeAddr(s string, defaultHost string) (string, error) {
	if port, err := parsePortNumber(s); err == nil {
		return net.JoinHostPort(defaultHost, strconv.Itoa(port)), nil
	}
	host, portStr, err := net.SplitHostPort(s)
	if err != nil {
		return "", err
	}
	port, err := parsePortNumber(portStr)
	if err != nil {
		return "", err
	}
	if host == "" {
		host = defaultHost
	}
	return net.JoinHostPort(host, strconv.Itoa(port)), nil
}

func parsePortNumber(s string) (int, error) {
	p, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || p < 1 || p > 65535 {
		return 0, fmt.Errorf("port %q must be between 1 and 65535", s)
	}
	return p, nil
}
