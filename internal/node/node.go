package node

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"math/rand"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/farazghri-cloud/tunnelplus/internal/config"
	tpcrypto "github.com/farazghri-cloud/tunnelplus/internal/crypto"
	"github.com/farazghri-cloud/tunnelplus/internal/kernel"
	"github.com/farazghri-cloud/tunnelplus/internal/protocol"
	"github.com/farazghri-cloud/tunnelplus/internal/transport"
)

// ExtraListenerSnapshot describes one additional independent Direct-Mode tunnel endpoint on this Foreign Node.
type ExtraListenerSnapshot struct {
	ID          string `json:"id"`
	Listen      string `json:"listen"`
	Port        int    `json:"port"`
	Transport   string `json:"transport"`
	SNI         string `json:"sni,omitempty"`
	PairingCode string `json:"pairing_code"`
}

// PanelSnapshot describes live metrics for the Foreign Node Web Dashboard.
type PanelSnapshot struct {
	Version        string                  `json:"version"`
	Mode           string                  `json:"mode"`
	NodeID         string                  `json:"node_id"`
	Direction      string                  `json:"direction"` // "direct" or "reverse"
	Listen         string                  `json:"listen,omitempty"`
	HubAddr        string                  `json:"hub_addr,omitempty"`
	Transport      string                  `json:"transport"`
	WSPath         string                  `json:"ws_path,omitempty"`
	SNI            string                  `json:"sni,omitempty"`
	CertPin        string                  `json:"cert_pin,omitempty"`
	PublicIP       string                  `json:"public_ip,omitempty"`
	PanelListen    string                  `json:"panel_listen,omitempty"`
	PairingCode    string                      `json:"pairing_code,omitempty"`
	ExtraListeners []ExtraListenerSnapshot     `json:"extra_listeners,omitempty"`
	NodeKernels    []config.KernelTunnelConfig `json:"node_kernels,omitempty"`
	UptimeSec      int64                       `json:"uptime_sec"`
	ActivePool     int64                   `json:"active_pool"`
	ActiveStreams  int64                   `json:"active_streams"`
	BytesTX        int64                   `json:"bytes_tx"`
	BytesRX        int64                   `json:"bytes_rx"`
}

type directEndpoint struct {
	port   int
	srv    transport.Server
	cancel context.CancelFunc
	done   chan struct{}
}

// Node runs on each Foreign Server in either Direct mode (accepting connections from Iran Hub)
// or Reverse mode (dialing outbound to Iran Hub).
type Node struct {
	cfgMu      sync.RWMutex
	cfg        *config.Config
	configPath string
	version    string
	startedAt  time.Time

	cert    tls.Certificate
	certPin string

	directMu  sync.Mutex
	directCtx context.Context
	endpoints map[int]*directEndpoint

	activeConns   atomic.Int64
	activeStreams atomic.Int64
	bytesTX       atomic.Int64
	bytesRX       atomic.Int64
}

// New creates a Foreign Node instance.
func New(cfg *config.Config) (*Node, error) {
	return NewWithMeta(cfg, "", "dev")
}

// NewWithMeta creates a Foreign Node instance with config path & version for Web Panel management.
func NewWithMeta(cfg *config.Config, configPath, version string) (*Node, error) {
	if cfg.Mode != config.ModeNode {
		return nil, fmt.Errorf("expected node config, got mode %q", cfg.Mode)
	}
	n := &Node{
		cfg:        cfg,
		configPath: configPath,
		version:    version,
		startedAt:  time.Now(),
		endpoints:  make(map[int]*directEndpoint),
	}
	if cfg.Listen != "" {
		cert, pin, err := tpcrypto.EnsureHubCertificate(cfg.TLS)
		if err != nil {
			return nil, err
		}
		n.cert = cert
		n.certPin = pin
	}
	return n, nil
}

// ActiveSessions returns how many pooled sessions are currently connected.
func (n *Node) ActiveSessions() int64 {
	return n.activeConns.Load()
}

// ConfigSnapshot returns a shallow copy of the current node config.
func (n *Node) ConfigSnapshot() config.Config {
	n.cfgMu.RLock()
	defer n.cfgMu.RUnlock()
	return *n.cfg
}

// Token returns the current shared secret token.
func (n *Node) Token() string {
	n.cfgMu.RLock()
	defer n.cfgMu.RUnlock()
	return n.cfg.Token
}

// CertPin returns the SHA-256 fingerprint pin of this Foreign Node's TLS certificate.
func (n *Node) CertPin() string {
	return n.certPin
}

func (n *Node) pairingCodeFor(cfg config.Config, nodeID, listenAddr, tr, wsPath, sni string) (string, error) {
	if listenAddr == "" {
		return "", fmt.Errorf("pairing code is only available in direct mode")
	}
	_, portStr, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return "", err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return "", err
	}

	agentPort := 0
	if cfg.Panel.Enabled && cfg.Panel.Listen != "" {
		if _, apStr, err := net.SplitHostPort(cfg.Panel.Listen); err == nil {
			agentPort, _ = strconv.Atoi(apStr)
		}
	}

	host := cfg.Panel.PublicIP
	if host == "" {
		host = "FOREIGN_IP"
	}
	if wsPath == "" {
		wsPath = cfg.WSPath
	}
	if sni == "" {
		sni = cfg.TLS.SNI
	}

	return protocol.EncodePairingCode(protocol.PairingPayload{
		Version:   2,
		NodeID:    nodeID,
		Host:      host,
		Port:      port,
		AgentPort: agentPort,
		Transport: tr,
		WSPath:    wsPath,
		SNI:       sni,
		Token:     cfg.Token,
		CertPin:   n.certPin,
	})
}

// PairingCode builds a single copy-pasteable TP2-... code for pairing with the Iran Web Panel.
func (n *Node) PairingCode() (string, error) {
	n.cfgMu.RLock()
	cfg := *n.cfg
	n.cfgMu.RUnlock()
	return n.pairingCodeFor(cfg, cfg.NodeID, cfg.Listen, cfg.Transport, cfg.WSPath, cfg.TLS.SNI)
}

// Snapshot returns live telemetry for the Foreign Node Web Panel.
func (n *Node) Snapshot() PanelSnapshot {
	n.cfgMu.RLock()
	cfg := *n.cfg
	extrasCfg := append([]config.NodeListenerConfig(nil), n.cfg.ExtraListeners...)
	kernelsCfg := append([]config.KernelTunnelConfig(nil), n.cfg.NodeKernels...)
	n.cfgMu.RUnlock()

	dir := "reverse"
	if cfg.Listen != "" {
		dir = "direct"
	}
	pairCode, _ := n.pairingCodeFor(cfg, cfg.NodeID, cfg.Listen, cfg.Transport, cfg.WSPath, cfg.TLS.SNI)

	extras := make([]ExtraListenerSnapshot, 0, len(extrasCfg))
	for _, ex := range extrasCfg {
		_, pStr, _ := net.SplitHostPort(ex.Listen)
		pNum, _ := strconv.Atoi(pStr)
		exCode, _ := n.pairingCodeFor(cfg, ex.ID, ex.Listen, ex.Transport, ex.WSPath, ex.SNI)
		extras = append(extras, ExtraListenerSnapshot{
			ID:          ex.ID,
			Listen:      ex.Listen,
			Port:        pNum,
			Transport:   ex.Transport,
			SNI:         ex.SNI,
			PairingCode: exCode,
		})
	}
	sort.Slice(extras, func(i, j int) bool { return extras[i].Port < extras[j].Port })

	return PanelSnapshot{
		Version:        n.version,
		Mode:           config.ModeNode,
		NodeID:         cfg.NodeID,
		Direction:      dir,
		Listen:         cfg.Listen,
		HubAddr:        cfg.HubAddr,
		Transport:      cfg.Transport,
		WSPath:         cfg.WSPath,
		SNI:            cfg.TLS.SNI,
		CertPin:        n.certPin,
		PublicIP:       cfg.Panel.PublicIP,
		PanelListen:    cfg.Panel.Listen,
		PairingCode:    pairCode,
		ExtraListeners: extras,
		NodeKernels:    kernelsCfg,
		UptimeSec:      int64(time.Since(n.startedAt).Seconds()),
		ActivePool:     n.activeConns.Load(),
		ActiveStreams:  n.activeStreams.Load(),
		BytesTX:        n.bytesTX.Load(),
		BytesRX:        n.bytesRX.Load(),
	}
}

// Run starts the Foreign Node in either Direct mode (listening for Iran Hub connections)
// or Reverse mode (spawning pool_size outbound workers to the Iran Hub).
func (n *Node) Run(ctx context.Context) error {
	n.cfgMu.RLock()
	isDirect := n.cfg.Listen != ""
	cfgCopy := *n.cfg
	n.cfgMu.RUnlock()

	if isDirect {
		return n.runDirectLoop(ctx)
	}
	log.Printf("[node/%s] starting reverse mode (hub=%s, transport=%s, pool_size=%d)",
		cfgCopy.NodeID, cfgCopy.HubAddr, cfgCopy.Transport, cfgCopy.PoolSize)

	var wg sync.WaitGroup
	for slot := 0; slot < cfgCopy.PoolSize; slot++ {
		wg.Add(1)
		go func(poolSlot uint16) {
			defer wg.Done()
			n.runWorker(ctx, poolSlot)
		}(uint16(slot))
	}

	wg.Wait()
	return nil
}

func parseListenPort(listenAddr string) int {
	_, portStr, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return 0
	}
	p, _ := strconv.Atoi(portStr)
	return p
}

func (n *Node) runDirectLoop(ctx context.Context) error {
	n.directMu.Lock()
	n.directCtx = ctx
	n.directMu.Unlock()

	n.cfgMu.RLock()
	tr := n.cfg.Transport
	sni := n.cfg.TLS.SNI
	wsPath := n.cfg.WSPath
	extras := append([]config.NodeListenerConfig(nil), n.cfg.ExtraListeners...)
	n.cfgMu.RUnlock()

	if err := n.SwitchPortTransport(0, tr, sni, wsPath, false); err != nil {
		return err
	}

	// Start any configured independent extra listeners (e.g. dedicated WireGuard port for Iran-2)
	for _, ex := range extras {
		exPort := parseListenPort(ex.Listen)
		if exPort <= 0 {
			continue
		}
		if err := n.SwitchPortTransport(exPort, ex.Transport, ex.SNI, ex.WSPath, false); err != nil {
			log.Printf("[node/%s] warning: failed to start extra listener %s on %s: %v", n.cfg.NodeID, ex.ID, ex.Listen, err)
		}
	}

	// Auto-restore any persisted Layer-3 kernel tunnels on startup
	n.cfgMu.RLock()
	savedKernels := append([]config.KernelTunnelConfig(nil), n.cfg.NodeKernels...)
	n.cfgMu.RUnlock()
	for _, kt := range savedKernels {
		if err := kernel.Apply(kt); err != nil {
			log.Printf("[node/%s] warning: failed to restore kernel tunnel %s (%s): %v", n.cfg.NodeID, kt.ID, kt.Method, err)
		} else {
			log.Printf("[node/%s] restored kernel tunnel %s (%s slot=%d)", n.cfg.NodeID, kt.ID, kt.Method, kt.Slot)
		}
	}

	<-ctx.Done()
	n.stopAllDirectServersLocked()
	return nil
}

// ApplyKernelTunnel configures a Linux kernel direct tunnel (GRE/IPIP/FOU-GRE/GUE-IPIP) on this Foreign Node.
func (n *Node) ApplyKernelTunnel(kt config.KernelTunnelConfig, persist bool) error {
	kt.Role = "foreign"
	if kt.GREKey == 0 {
		tok := kt.Token
		if tok == "" {
			n.cfgMu.RLock()
			tok = n.cfg.Token
			n.cfgMu.RUnlock()
		}
		kt.GREKey = kernel.DeriveGREKey(tok, kt.Slot)
	}
	if err := kernel.Apply(kt); err != nil {
		return err
	}
	if !persist {
		return nil
	}
	n.cfgMu.Lock()
	defer n.cfgMu.Unlock()
	replaced := false
	for i, existing := range n.cfg.NodeKernels {
		if existing.Slot == kt.Slot {
			n.cfg.NodeKernels[i] = kt
			replaced = true
			break
		}
	}
	if !replaced {
		n.cfg.NodeKernels = append(n.cfg.NodeKernels, kt)
	}
	if n.configPath != "" {
		return config.Save(n.configPath, n.cfg)
	}
	return nil
}

// RemoveKernelTunnel tears down a Linux kernel direct tunnel on this Foreign Node.
func (n *Node) RemoveKernelTunnel(slot int, fouPort int, persist bool) error {
	_ = kernel.Remove(slot, fouPort)
	if !persist {
		return nil
	}
	n.cfgMu.Lock()
	defer n.cfgMu.Unlock()
	kept := make([]config.KernelTunnelConfig, 0, len(n.cfg.NodeKernels))
	for _, existing := range n.cfg.NodeKernels {
		if existing.Slot != slot {
			kept = append(kept, existing)
		}
	}
	n.cfg.NodeKernels = kept
	if n.configPath != "" {
		return config.Save(n.configPath, n.cfg)
	}
	return nil
}

// SwitchDirectTransport hot-switches the Foreign Node's primary Direct-Mode listener.
func (n *Node) SwitchDirectTransport(tr, sni, wsPath string, persist bool) error {
	return n.SwitchPortTransport(0, tr, sni, wsPath, persist)
}

// SwitchPortTransport hot-switches a specific Direct-Mode listener port (0 = primary port)
// WITHOUT disturbing any other independent listeners running on other ports!
func (n *Node) SwitchPortTransport(port int, tr, sni, wsPath string, persist bool) error {
	if !config.IsValidTransport(tr) {
		return fmt.Errorf("unsupported transport %q", tr)
	}

	n.directMu.Lock()
	defer n.directMu.Unlock()

	if n.directCtx == nil {
		return fmt.Errorf("node is not running in direct mode")
	}

	n.cfgMu.Lock()
	primaryPort := parseListenPort(n.cfg.Listen)
	targetPort := port
	if targetPort <= 0 {
		targetPort = primaryPort
	}

	probeCfg := *n.cfg
	extraIdx := -1
	if targetPort != primaryPort {
		for i, ex := range n.cfg.ExtraListeners {
			if parseListenPort(ex.Listen) == targetPort {
				extraIdx = i
				probeCfg.Listen = ex.Listen
				probeCfg.NodeID = ex.ID
				probeCfg.Transport = ex.Transport
				if ex.SNI != "" {
					probeCfg.TLS.SNI = ex.SNI
				}
				if ex.WSPath != "" {
					probeCfg.WSPath = ex.WSPath
				}
				break
			}
		}
		if extraIdx < 0 {
			n.cfgMu.Unlock()
			return fmt.Errorf("no listener configured on port %d", targetPort)
		}
	}

	probeCfg.Transport = tr
	if sni != "" {
		probeCfg.TLS.SNI = sni
	}
	if wsPath != "" {
		probeCfg.WSPath = wsPath
	}

	if persist {
		if extraIdx >= 0 {
			n.cfg.ExtraListeners[extraIdx].Transport = probeCfg.Transport
			n.cfg.ExtraListeners[extraIdx].SNI = probeCfg.TLS.SNI
			n.cfg.ExtraListeners[extraIdx].WSPath = probeCfg.WSPath
		} else {
			n.cfg.Transport = probeCfg.Transport
			n.cfg.TLS.SNI = probeCfg.TLS.SNI
			n.cfg.WSPath = probeCfg.WSPath
		}
		if n.configPath != "" {
			if err := config.Save(n.configPath, n.cfg); err != nil {
				n.cfgMu.Unlock()
				return fmt.Errorf("save node config: %w", err)
			}
		}
	}
	n.cfgMu.Unlock()

	// Stop ONLY this targetPort listener — all other ports keep serving uninterrupted!
	n.stopEndpointInternal(targetPort)

	srvCtx, srvCancel := context.WithCancel(n.directCtx)
	srv, err := transport.NewServer(&probeCfg, n.cert, nil, func(acc transport.AcceptedSession) {
		active := n.activeConns.Add(1)
		log.Printf("[node/%s:%d] direct hub connected (slot=%d, transport=%s, remote=%s, active_pool=%d)",
			probeCfg.NodeID, targetPort, acc.Info.PoolSlot, probeCfg.Transport, acc.Session.RemoteAddr(), active)
		go func() {
			serveErr := n.serveSession(srvCtx, acc.Session)
			_ = acc.Session.Close()
			rem := n.activeConns.Add(-1)
			if srvCtx.Err() == nil {
				log.Printf("[node/%s:%d] direct hub slot=%d disconnected: %v (active_pool=%d)",
					probeCfg.NodeID, targetPort, acc.Info.PoolSlot, serveErr, rem)
			}
		}()
	})
	if err != nil {
		srvCancel()
		return err
	}

	done := make(chan struct{})
	n.endpoints[targetPort] = &directEndpoint{
		port:   targetPort,
		srv:    srv,
		cancel: srvCancel,
		done:   done,
	}

	go func() {
		defer close(done)
		_ = srv.Serve(srvCtx)
	}()

	log.Printf("[node/%s] listening in DIRECT mode on %s (transport=%s, persist=%v)",
		probeCfg.NodeID, srv.Addr(), probeCfg.Transport, persist)
	return nil
}

// RestoreConfiguredTransport switches the primary Direct-Mode listener back to saved config.
func (n *Node) RestoreConfiguredTransport() error {
	return n.RestorePortTransport(0)
}

// RestorePortTransport restores a specific listener port (0 = primary) to its saved transport.
func (n *Node) RestorePortTransport(port int) error {
	n.cfgMu.RLock()
	primaryPort := parseListenPort(n.cfg.Listen)
	targetPort := port
	if targetPort <= 0 {
		targetPort = primaryPort
	}
	tr := n.cfg.Transport
	sni := n.cfg.TLS.SNI
	wsPath := n.cfg.WSPath
	if targetPort != primaryPort {
		found := false
		for _, ex := range n.cfg.ExtraListeners {
			if parseListenPort(ex.Listen) == targetPort {
				tr = ex.Transport
				if ex.SNI != "" {
					sni = ex.SNI
				}
				if ex.WSPath != "" {
					wsPath = ex.WSPath
				}
				found = true
				break
			}
		}
		if !found {
			n.cfgMu.RUnlock()
			return fmt.Errorf("no listener configured on port %d", targetPort)
		}
	}
	n.cfgMu.RUnlock()
	return n.SwitchPortTransport(targetPort, tr, sni, wsPath, false)
}

// AddExtraListener adds and starts a brand-new independent tunnel port on this Foreign Node
// (e.g. port 2083 for a second Iran server / WireGuard) with zero disruption to existing ports!
func (n *Node) AddExtraListener(id string, port int, tr, sni, wsPath string) (ExtraListenerSnapshot, error) {
	if port < 1 || port > 65535 {
		return ExtraListenerSnapshot{}, fmt.Errorf("invalid port %d", port)
	}
	if tr == "" {
		tr = config.TransportWSDirect
	}
	if !config.IsValidTransport(tr) {
		return ExtraListenerSnapshot{}, fmt.Errorf("unsupported transport %q", tr)
	}
	id = strings.TrimSpace(id)
	if id == "" {
		id = fmt.Sprintf("wg-%d", port)
	}
	if !config.ValidateNodeID(id) {
		return ExtraListenerSnapshot{}, fmt.Errorf("invalid listener id %q", id)
	}

	n.cfgMu.Lock()
	primaryPort := parseListenPort(n.cfg.Listen)
	panelPort := parseListenPort(n.cfg.Panel.Listen)
	if port == primaryPort || (panelPort > 0 && port == panelPort) {
		n.cfgMu.Unlock()
		return ExtraListenerSnapshot{}, fmt.Errorf("port %d is already used by primary tunnel or web panel", port)
	}
	for _, ex := range n.cfg.ExtraListeners {
		if parseListenPort(ex.Listen) == port {
			n.cfgMu.Unlock()
			return ExtraListenerSnapshot{}, fmt.Errorf("extra listener on port %d already exists", port)
		}
	}
	if sni == "" {
		sni = n.cfg.TLS.SNI
	}
	if wsPath == "" {
		wsPath = n.cfg.WSPath
	}
	listenAddr := fmt.Sprintf("0.0.0.0:%d", port)
	newEx := config.NodeListenerConfig{
		ID:        id,
		Listen:    listenAddr,
		Transport: tr,
		WSPath:    wsPath,
		SNI:       sni,
	}
	n.cfg.ExtraListeners = append(n.cfg.ExtraListeners, newEx)
	if n.configPath != "" {
		if err := config.Save(n.configPath, n.cfg); err != nil {
			n.cfg.ExtraListeners = n.cfg.ExtraListeners[:len(n.cfg.ExtraListeners)-1]
			n.cfgMu.Unlock()
			return ExtraListenerSnapshot{}, fmt.Errorf("save config: %w", err)
		}
	}
	cfgCopy := *n.cfg
	n.cfgMu.Unlock()

	if err := n.SwitchPortTransport(port, tr, sni, wsPath, false); err != nil {
		// Roll back config entry if bind failed (e.g. port already in use)
		_ = n.RemoveExtraListener(port)
		return ExtraListenerSnapshot{}, err
	}

	code, _ := n.pairingCodeFor(cfgCopy, id, listenAddr, tr, wsPath, sni)
	return ExtraListenerSnapshot{
		ID:          id,
		Listen:      listenAddr,
		Port:        port,
		Transport:   tr,
		SNI:         sni,
		PairingCode: code,
	}, nil
}

// RemoveExtraListener stops and removes an extra listener port without touching the primary port.
func (n *Node) RemoveExtraListener(port int) error {
	n.directMu.Lock()
	n.stopEndpointInternal(port)
	n.directMu.Unlock()

	n.cfgMu.Lock()
	defer n.cfgMu.Unlock()
	kept := make([]config.NodeListenerConfig, 0, len(n.cfg.ExtraListeners))
	for _, ex := range n.cfg.ExtraListeners {
		if parseListenPort(ex.Listen) != port {
			kept = append(kept, ex)
		}
	}
	n.cfg.ExtraListeners = kept
	if n.configPath != "" {
		return config.Save(n.configPath, n.cfg)
	}
	return nil
}

func (n *Node) stopAllDirectServersLocked() {
	n.directMu.Lock()
	defer n.directMu.Unlock()
	for port := range n.endpoints {
		n.stopEndpointInternal(port)
	}
}

func (n *Node) stopEndpointInternal(port int) {
	ep, ok := n.endpoints[port]
	if !ok || ep == nil {
		return
	}
	delete(n.endpoints, port)
	if ep.cancel != nil {
		ep.cancel()
	}
	if ep.srv != nil {
		_ = ep.srv.Close()
	}
	if ep.done != nil {
		select {
		case <-ep.done:
		case <-time.After(2 * time.Second):
		}
	}
}

func (n *Node) runWorker(ctx context.Context, slot uint16) {
	n.cfgMu.RLock()
	cfg := *n.cfg
	n.cfgMu.RUnlock()

	backoff := cfg.ReconnectMin.Duration
	maxBackoff := cfg.ReconnectMax.Duration
	if backoff <= 0 {
		backoff = time.Second
	}
	if maxBackoff < backoff {
		maxBackoff = 15 * time.Second
	}

	if slot > 0 {
		stagger := time.Duration(slot) * 150 * time.Millisecond
		select {
		case <-ctx.Done():
			return
		case <-time.After(stagger):
		}
	}

	for {
		if ctx.Err() != nil {
			return
		}

		sess, err := transport.Dial(ctx, &cfg, slot)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			log.Printf("[node/%s] slot #%d dial failed: %v (retrying in %s)", cfg.NodeID, slot, err, backoff)
			sleepWithJitter(ctx, backoff)
			backoff *= 2
			if backoff > maxBackoff {
				backoff = maxBackoff
			}
			continue
		}

		backoff = cfg.ReconnectMin.Duration
		active := n.activeConns.Add(1)
		log.Printf("[node/%s] slot #%d connected to hub %s via %s (active_pool=%d/%d)",
			cfg.NodeID, slot, cfg.HubAddr, cfg.Transport, active, cfg.PoolSize)

		serveErr := n.serveSession(ctx, sess)

		_ = sess.Close()
		rem := n.activeConns.Add(-1)
		if ctx.Err() != nil {
			return
		}
		log.Printf("[node/%s] slot #%d disconnected: %v (active_pool=%d/%d), reconnecting...",
			cfg.NodeID, slot, serveErr, rem, cfg.PoolSize)
		sleepWithJitter(ctx, backoff)
	}
}

func (n *Node) serveSession(ctx context.Context, sess transport.MuxSession) error {
	for {
		stream, err := sess.AcceptStream(ctx)
		if err != nil {
			return err
		}
		go n.handleStream(ctx, stream)
	}
}

func (n *Node) handleStream(ctx context.Context, stream net.Conn) {
	// 45s accommodates pre-warmed standby connections (max idle 15s) while preventing leaked streams.
	_ = stream.SetDeadline(time.Now().Add(45 * time.Second))
	streamType, targetAddr, err := protocol.ReadStreamHeader(stream)
	if err != nil {
		_ = stream.Close()
		return
	}

	switch streamType {
	case protocol.StreamTypePing:
		var payload [8]byte
		if _, err := io.ReadFull(stream, payload[:]); err == nil {
			_, _ = stream.Write(payload[:])
		}
		_ = stream.Close()

	case protocol.StreamTypeBench:
		n.handleBenchStream(stream, targetAddr)

	case protocol.StreamTypeTCP:
		n.handleTCPStream(ctx, stream, targetAddr, false)

	case protocol.StreamTypeTCPFast:
		n.handleTCPStream(ctx, stream, targetAddr, true)

	case protocol.StreamTypeUDP:
		n.handleUDPStream(ctx, stream, targetAddr)

	default:
		_ = protocol.WriteStreamReply(stream, protocol.StreamReplyFail)
		_ = stream.Close()
	}
}

func (n *Node) handleBenchStream(stream net.Conn, sizeStr string) {
	defer stream.Close()
	const maxBenchBytes = 4 * 1024 * 1024
	totalBytes := 512 * 1024
	if parsed, err := strconv.Atoi(sizeStr); err == nil && parsed > 0 {
		totalBytes = parsed
	}
	if totalBytes > maxBenchBytes {
		totalBytes = maxBenchBytes
	}

	_ = stream.SetDeadline(time.Now().Add(15 * time.Second))

	// For stateless unreliable UDP (udp-obfs), pace 1200B chunks gently with 1.5x headroom
	// so natural WAN UDP packet loss never stalls benchmark goodput measurement.
	if _, isUnreliable := stream.(transport.UnreliableStream); isUnreliable {
		chunk := make([]byte, 1200)
		for i := range chunk {
			chunk[i] = byte(i*31 + 7)
		}
		budget := totalBytes + totalBytes/2
		sent := 0
		pkts := 0
		for sent < budget {
			toWrite := len(chunk)
			if budget-sent < toWrite {
				toWrite = budget - sent
			}
			written, err := stream.Write(chunk[:toWrite])
			if err != nil {
				return
			}
			sent += written
			pkts++
			if pkts%4 == 0 {
				time.Sleep(150 * time.Microsecond)
			}
		}
		return
	}

	chunk := make([]byte, 32*1024)
	for i := range chunk {
		chunk[i] = byte(i*31 + 7)
	}

	remaining := totalBytes
	for remaining > 0 {
		toWrite := len(chunk)
		if remaining < toWrite {
			toWrite = remaining
		}
		written, err := stream.Write(chunk[:toWrite])
		if err != nil {
			return
		}
		remaining -= written
	}
}

func (n *Node) handleTCPStream(ctx context.Context, stream net.Conn, targetAddr string, fastOpen bool) {
	dialer := &net.Dialer{Timeout: 8 * time.Second, KeepAlive: 15 * time.Second}
	targetConn, err := dialer.DialContext(ctx, "tcp", targetAddr)
	if err != nil {
		if !fastOpen {
			_ = protocol.WriteStreamReply(stream, protocol.StreamReplyFail)
		}
		_ = stream.Close()
		return
	}
	if tc, ok := targetConn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(15 * time.Second)
	}

	if !fastOpen {
		if err := protocol.WriteStreamReply(stream, protocol.StreamReplyOK); err != nil {
			_ = targetConn.Close()
			_ = stream.Close()
			return
		}
	}
	_ = stream.SetDeadline(time.Time{})

	n.activeStreams.Add(1)
	defer n.activeStreams.Add(-1)

	protocol.ProxyBidirectional(stream, targetConn, &n.bytesTX, &n.bytesRX)
}

func (n *Node) handleUDPStream(ctx context.Context, stream net.Conn, targetAddr string) {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	targetConn, err := dialer.DialContext(ctx, "udp", targetAddr)
	if err != nil {
		_ = protocol.WriteStreamReply(stream, protocol.StreamReplyFail)
		_ = stream.Close()
		return
	}
	defer targetConn.Close()
	defer stream.Close()

	if err := protocol.WriteStreamReply(stream, protocol.StreamReplyOK); err != nil {
		return
	}
	_ = stream.SetDeadline(time.Time{})

	n.cfgMu.RLock()
	timeout := n.cfg.UDPTimeout.Duration
	n.cfgMu.RUnlock()
	if timeout <= 0 {
		timeout = 60 * time.Second
	}

	n.activeStreams.Add(1)
	defer n.activeStreams.Add(-1)

	done := make(chan struct{})
	var once sync.Once
	closeBoth := func() {
		once.Do(func() {
			close(done)
			_ = targetConn.Close()
			_ = stream.Close()
		})
	}

	go func() {
		select {
		case <-ctx.Done():
			closeBoth()
		case <-done:
		}
	}()

	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		defer closeBoth()
		buf := make([]byte, 65535)
		for {
			_ = stream.SetReadDeadline(time.Now().Add(timeout))
			rn, err := protocol.ReadUDPDatagram(stream, buf)
			if err != nil {
				return
			}
			if rn > 0 {
				n.bytesRX.Add(int64(rn))
				_ = targetConn.SetWriteDeadline(time.Now().Add(5 * time.Second))
				if _, werr := targetConn.Write(buf[:rn]); werr != nil {
					return
				}
			}
		}
	}()

	go func() {
		defer wg.Done()
		defer closeBoth()
		buf := make([]byte, 65535)
		for {
			_ = targetConn.SetReadDeadline(time.Now().Add(timeout))
			rn, err := targetConn.Read(buf)
			if err != nil {
				return
			}
			if rn > 0 {
				n.bytesTX.Add(int64(rn))
				_ = stream.SetWriteDeadline(time.Now().Add(10 * time.Second))
				if werr := protocol.WriteUDPDatagram(stream, buf[:rn]); werr != nil {
					return
				}
			}
		}
	}()

	wg.Wait()
}

func sleepWithJitter(ctx context.Context, base time.Duration) {
	jitter := time.Duration(rand.Int63n(int64(base/4 + 1)))
	t := time.NewTimer(base + jitter)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}
