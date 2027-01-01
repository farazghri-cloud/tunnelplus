package node

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"math/rand"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/farazghri-cloud/tunnelplus/internal/config"
	tpcrypto "github.com/farazghri-cloud/tunnelplus/internal/crypto"
	"github.com/farazghri-cloud/tunnelplus/internal/protocol"
	"github.com/farazghri-cloud/tunnelplus/internal/transport"
)

// PanelSnapshot describes live metrics for the Foreign Node Web Dashboard.
type PanelSnapshot struct {
	Version       string `json:"version"`
	Mode          string `json:"mode"`
	NodeID        string `json:"node_id"`
	Direction     string `json:"direction"` // "direct" or "reverse"
	Listen        string `json:"listen,omitempty"`
	HubAddr       string `json:"hub_addr,omitempty"`
	Transport     string `json:"transport"`
	WSPath        string `json:"ws_path,omitempty"`
	SNI           string `json:"sni,omitempty"`
	CertPin       string `json:"cert_pin,omitempty"`
	PublicIP      string `json:"public_ip,omitempty"`
	PanelListen   string `json:"panel_listen,omitempty"`
	PairingCode   string `json:"pairing_code,omitempty"`
	UptimeSec     int64  `json:"uptime_sec"`
	ActivePool    int64  `json:"active_pool"`
	ActiveStreams int64  `json:"active_streams"`
	BytesTX       int64  `json:"bytes_tx"`
	BytesRX       int64  `json:"bytes_rx"`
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

	directMu     sync.Mutex
	directCtx    context.Context
	directSrv    transport.Server
	directCancel context.CancelFunc
	directDone   chan struct{}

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

// PairingCode builds a single copy-pasteable TP2-... code for pairing with the Iran Web Panel.
func (n *Node) PairingCode() (string, error) {
	n.cfgMu.RLock()
	cfg := *n.cfg
	n.cfgMu.RUnlock()

	if cfg.Listen == "" {
		return "", fmt.Errorf("pairing code is only available in direct mode")
	}
	_, portStr, err := net.SplitHostPort(cfg.Listen)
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

	return protocol.EncodePairingCode(protocol.PairingPayload{
		Version:   2,
		NodeID:    cfg.NodeID,
		Host:      host,
		Port:      port,
		AgentPort: agentPort,
		Transport: cfg.Transport,
		WSPath:    cfg.WSPath,
		SNI:       cfg.TLS.SNI,
		Token:     cfg.Token,
		CertPin:   n.certPin,
	})
}

// Snapshot returns live telemetry for the Foreign Node Web Panel.
func (n *Node) Snapshot() PanelSnapshot {
	n.cfgMu.RLock()
	cfg := *n.cfg
	n.cfgMu.RUnlock()

	dir := "reverse"
	if cfg.Listen != "" {
		dir = "direct"
	}
	pairCode, _ := n.PairingCode()

	return PanelSnapshot{
		Version:       n.version,
		Mode:          config.ModeNode,
		NodeID:        cfg.NodeID,
		Direction:     dir,
		Listen:        cfg.Listen,
		HubAddr:       cfg.HubAddr,
		Transport:     cfg.Transport,
		WSPath:        cfg.WSPath,
		SNI:           cfg.TLS.SNI,
		CertPin:       n.certPin,
		PublicIP:      cfg.Panel.PublicIP,
		PanelListen:   cfg.Panel.Listen,
		PairingCode:   pairCode,
		UptimeSec:     int64(time.Since(n.startedAt).Seconds()),
		ActivePool:    n.activeConns.Load(),
		ActiveStreams: n.activeStreams.Load(),
		BytesTX:       n.bytesTX.Load(),
		BytesRX:       n.bytesRX.Load(),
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

func (n *Node) runDirectLoop(ctx context.Context) error {
	n.directMu.Lock()
	n.directCtx = ctx
	n.directMu.Unlock()

	n.cfgMu.RLock()
	tr := n.cfg.Transport
	sni := n.cfg.TLS.SNI
	wsPath := n.cfg.WSPath
	n.cfgMu.RUnlock()

	if err := n.SwitchDirectTransport(tr, sni, wsPath, false); err != nil {
		return err
	}

	<-ctx.Done()
	n.stopDirectServerLocked()
	return nil
}

// SwitchDirectTransport hot-switches the Foreign Node's Direct-Mode listener to a new transport
// (used both for temporary Smart Benchmark probing and permanent 1-click Apply!).
func (n *Node) SwitchDirectTransport(tr, sni, wsPath string, persist bool) error {
	if !config.IsValidTransport(tr) {
		return fmt.Errorf("unsupported transport %q", tr)
	}

	n.directMu.Lock()
	defer n.directMu.Unlock()

	if n.directCtx == nil {
		return fmt.Errorf("node is not running in direct mode")
	}

	// Stop existing listener cleanly and wait for port release
	n.stopDirectServerInternal()

	n.cfgMu.Lock()
	probeCfg := *n.cfg
	probeCfg.Transport = tr
	if sni != "" {
		probeCfg.TLS.SNI = sni
	}
	if wsPath != "" {
		probeCfg.WSPath = wsPath
	}
	if persist {
		n.cfg.Transport = probeCfg.Transport
		n.cfg.TLS.SNI = probeCfg.TLS.SNI
		n.cfg.WSPath = probeCfg.WSPath
		if n.configPath != "" {
			if err := config.Save(n.configPath, n.cfg); err != nil {
				n.cfgMu.Unlock()
				return fmt.Errorf("save node config: %w", err)
			}
		}
	}
	n.cfgMu.Unlock()

	srvCtx, srvCancel := context.WithCancel(n.directCtx)
	srv, err := transport.NewServer(&probeCfg, n.cert, nil, func(acc transport.AcceptedSession) {
		active := n.activeConns.Add(1)
		log.Printf("[node/%s] direct hub connected (slot=%d, transport=%s, remote=%s, active_pool=%d)",
			probeCfg.NodeID, acc.Info.PoolSlot, probeCfg.Transport, acc.Session.RemoteAddr(), active)
		go func() {
			serveErr := n.serveSession(srvCtx, acc.Session)
			_ = acc.Session.Close()
			rem := n.activeConns.Add(-1)
			if srvCtx.Err() == nil {
				log.Printf("[node/%s] direct hub slot=%d disconnected: %v (active_pool=%d)",
					probeCfg.NodeID, acc.Info.PoolSlot, serveErr, rem)
			}
		}()
	})
	if err != nil {
		srvCancel()
		return err
	}

	done := make(chan struct{})
	n.directSrv = srv
	n.directCancel = srvCancel
	n.directDone = done

	go func() {
		defer close(done)
		_ = srv.Serve(srvCtx)
	}()

	log.Printf("[node/%s] listening in DIRECT mode on %s (transport=%s, persist=%v)",
		probeCfg.NodeID, srv.Addr(), probeCfg.Transport, persist)
	return nil
}

// RestoreConfiguredTransport switches the Direct-Mode listener back to the saved config transport.
func (n *Node) RestoreConfiguredTransport() error {
	n.cfgMu.RLock()
	tr := n.cfg.Transport
	sni := n.cfg.TLS.SNI
	wsPath := n.cfg.WSPath
	n.cfgMu.RUnlock()
	return n.SwitchDirectTransport(tr, sni, wsPath, false)
}

func (n *Node) stopDirectServerLocked() {
	n.directMu.Lock()
	defer n.directMu.Unlock()
	n.stopDirectServerInternal()
}

func (n *Node) stopDirectServerInternal() {
	if n.directCancel != nil {
		n.directCancel()
		n.directCancel = nil
	}
	if n.directSrv != nil {
		_ = n.directSrv.Close()
		n.directSrv = nil
	}
	if n.directDone != nil {
		select {
		case <-n.directDone:
		case <-time.After(2 * time.Second):
		}
		n.directDone = nil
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
		_ = tc.SetReadBuffer(256 * 1024)
		_ = tc.SetWriteBuffer(256 * 1024)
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
