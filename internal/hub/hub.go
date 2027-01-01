package hub

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand"
	"net"
	"net/http"
	"runtime"
	"sort"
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

// StatusSnapshot is returned by the Hub Admin API (/status).
type StatusSnapshot struct {
	Version     string           `json:"version"`
	Mode        string           `json:"mode"`
	Listen      string           `json:"listen"`
	Transport   string           `json:"transport"`
	WSPath      string           `json:"ws_path,omitempty"`
	CertPin     string           `json:"cert_pin"`
	UptimeSec   int64            `json:"uptime_sec"`
	Nodes       []NodeStatus     `json:"nodes"`
	Listeners   []ListenerStatus `json:"listeners"`
	TotalTX     int64            `json:"total_tx"`
	TotalRX     int64            `json:"total_rx"`
	ActiveConns int64            `json:"active_conns"`
}

// NodeStatus reports live metrics for one connected Foreign Server.
type NodeStatus struct {
	NodeID        string  `json:"node_id"`
	RemoteIP      string  `json:"remote_ip"`
	Sessions      int     `json:"sessions"`
	TargetPool    int     `json:"target_pool,omitempty"`
	AutoPool      bool    `json:"auto_pool,omitempty"`
	RTTMs         float64 `json:"rtt_ms"`
	ActiveStreams int64   `json:"active_streams"`
	BytesTX       int64   `json:"bytes_tx"`
	BytesRX       int64   `json:"bytes_rx"`
	LastSeenSec   int64   `json:"last_seen_sec"`
}

// ListenerStatus reports one active port-forwarding listener on the Iran Hub.
type ListenerStatus struct {
	RouteName  string   `json:"route_name"`
	Protocol   string   `json:"protocol"`
	ListenAddr string   `json:"listen_addr"`
	TargetAddr string   `json:"target_addr"`
	Nodes      []string `json:"nodes"`
	Strategy   string   `json:"strategy"`
}

type pooledSession struct {
	sess        transport.MuxSession
	active      atomic.Int64
	failedPings atomic.Int32
	draining    atomic.Bool
}

type nodeEntry struct {
	id            string
	mu            sync.Mutex
	sessions      []*pooledSession
	rrIdx         uint64
	rttMs         float64
	remoteIP      string
	lastSeen      time.Time
	activeStreams atomic.Int64
	bytesTX       atomic.Int64
	bytesRX       atomic.Int64
}

func (n *nodeEntry) addSession(sess transport.MuxSession) (*pooledSession, int) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.pruneLocked()
	ps := &pooledSession{sess: sess}
	n.sessions = append(n.sessions, ps)
	if sess.RemoteAddr() != nil {
		host, _, err := net.SplitHostPort(sess.RemoteAddr().String())
		if err == nil {
			n.remoteIP = host
		} else {
			n.remoteIP = sess.RemoteAddr().String()
		}
	}
	n.lastSeen = time.Now()
	return ps, len(n.sessions)
}

func (n *nodeEntry) pruneLocked() {
	alive := n.sessions[:0]
	for _, ps := range n.sessions {
		if !ps.sess.IsClosed() {
			alive = append(alive, ps)
		}
	}
	n.sessions = alive
}

func (n *nodeEntry) healthySessionCount() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.pruneLocked()
	return len(n.sessions)
}

// pickSession selects the healthy non-draining pooled session with the fewest active streams
// (least-loaded), using round-robin starting offset to break ties evenly across all channels.
func (n *nodeEntry) pickSession() *pooledSession {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.pruneLocked()
	total := len(n.sessions)
	if total == 0 {
		return nil
	}
	start := int(n.rrIdx % uint64(total))
	n.rrIdx++

	var best *pooledSession
	var bestLoad int64
	var fallback *pooledSession
	var fallbackLoad int64

	for i := 0; i < total; i++ {
		cand := n.sessions[(start+i)%total]
		load := cand.active.Load()
		if cand.draining.Load() {
			if fallback == nil || load < fallbackLoad {
				fallback = cand
				fallbackLoad = load
			}
			continue
		}
		if best == nil || load < bestLoad {
			best = cand
			bestLoad = load
		}
	}
	if best != nil {
		return best
	}
	return fallback
}

func (n *nodeEntry) getRTT() float64 {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.rttMs
}

func (n *nodeEntry) removeSession(target *pooledSession) {
	n.mu.Lock()
	defer n.mu.Unlock()
	alive := n.sessions[:0]
	for _, ps := range n.sessions {
		if ps != target && !ps.sess.IsClosed() {
			alive = append(alive, ps)
		}
	}
	n.sessions = alive
}

func (n *nodeEntry) updateRTT(ms float64) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.rttMs <= 0 {
		n.rttMs = ms
	} else {
		n.rttMs = 0.7*n.rttMs + 0.3*ms
	}
	n.lastSeen = time.Now()
}

func (n *nodeEntry) snapshot() NodeStatus {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.pruneLocked()
	ago := int64(0)
	if !n.lastSeen.IsZero() {
		ago = int64(time.Since(n.lastSeen).Seconds())
	}
	return NodeStatus{
		NodeID:        n.id,
		RemoteIP:      n.remoteIP,
		Sessions:      len(n.sessions),
		RTTMs:         n.rttMs,
		ActiveStreams: n.activeStreams.Load(),
		BytesTX:       n.bytesTX.Load(),
		BytesRX:       n.bytesRX.Load(),
		LastSeenSec:   ago,
	}
}

type activeListener struct {
	key     string
	mapping atomic.Pointer[config.PortMapping]
	cancel  context.CancelFunc
	closer  io.Closer
}

type peerSlotHandle struct {
	slot   uint16
	cancel context.CancelFunc
	ps     atomic.Pointer[pooledSession]
}

type activePeer struct {
	connSig    string // connection identity (addr/transport/token/tls) — unchanged on pool-only updates!
	peer       config.PeerConfig
	isDirect   bool
	ctx        context.Context
	cancel     context.CancelFunc
	minBackoff time.Duration
	maxBackoff time.Duration
	dialCfg    config.Config

	mu         sync.Mutex
	autoPool   bool
	manualPool int
	targetPool int
	slots      map[uint16]*peerSlotHandle
}

// ComputeAutoPoolTarget calculates the optimal number of pooled connections/standby slots
// dynamically from live active streams, RTT latency, transport architecture, and server CPU count.
func ComputeAutoPoolTarget(isDirect bool, streams int64, rttMs float64, numCPU int) int {
	if numCPU < 1 {
		numCPU = 1
	}
	hwCap := numCPU * 12
	if hwCap < 16 {
		hwCap = 16
	}
	if hwCap > 48 {
		hwCap = 48
	}

	var target int
	if isDirect {
		// 1-to-1 Direct transports: Pool = hot pre-warmed standby slots ready for 0ms pickup
		switch {
		case streams <= 100:
			target = 6
		case streams <= 400:
			target = 10
		case streams <= 900:
			target = 16
		case streams <= 1600:
			target = 22
		default:
			target = 32
		}
	} else {
		// Muxed transports: keep ~60-80 streams per channel to avoid HoL blocking & bufferbloat
		switch {
		case streams <= 100:
			target = 4
		case streams <= 300:
			target = 8
		case streams <= 600:
			target = 12
		case streams <= 1000:
			target = 16
		case streams <= 1600:
			target = 24
		case streams <= 2500:
			target = 32
		default:
			target = 48
		}
		if streams > 50 && rttMs > 280 {
			target += 4
		}
	}

	if target > hwCap {
		target = hwCap
	}
	if target < 2 {
		target = 2
	}
	return target
}

// Hub is the Iran-side tunnel server accepting 1..N Foreign Nodes (reverse mode)
// and/or dialing 1..N Foreign Nodes outbound (direct mode) and forwarding ports to them.
type Hub struct {
	version    string
	configPath string
	startedAt  time.Time

	cfgMu   sync.RWMutex
	cfg     *config.Config
	allowed map[string]struct{}

	cert    tls.Certificate
	certPin string

	srv      transport.Server
	adminSrv *http.Server

	nodesMu sync.RWMutex
	nodes   map[string]*nodeEntry

	routeRRMu sync.Mutex
	routeRR   map[string]*atomic.Uint64

	listenersMu sync.Mutex
	listeners   map[string]*activeListener

	peersMu sync.Mutex
	peers   map[string]*activePeer

	runCtx    context.Context
	runCancel context.CancelFunc
}

// New creates a Hub instance, loading/generating its TLS certificate and validating config.
func New(cfg *config.Config, configPath, version string) (*Hub, error) {
	if cfg.Mode != config.ModeHub {
		return nil, fmt.Errorf("expected hub config, got mode %q", cfg.Mode)
	}
	cert, pin, err := tpcrypto.EnsureHubCertificate(cfg.TLS)
	if err != nil {
		return nil, err
	}

	h := &Hub{
		version:    version,
		configPath: configPath,
		startedAt:  time.Now(),
		cfg:        cfg,
		allowed:    makeAllowedSet(cfg.AllowedNodes),
		cert:       cert,
		certPin:    pin,
		nodes:      make(map[string]*nodeEntry),
		routeRR:    make(map[string]*atomic.Uint64),
		listeners:  make(map[string]*activeListener),
		peers:      make(map[string]*activePeer),
	}
	return h, nil
}

// CertPin returns the SHA-256 hex fingerprint of the hub's TLS certificate.
func (h *Hub) CertPin() string {
	return h.certPin
}

// ConfigPath returns the path to the hub's YAML configuration file.
func (h *Hub) ConfigPath() string {
	return h.configPath
}

// PeersAndRoutes returns thread-safe copies of configured direct peers and port-forwarding routes.
func (h *Hub) PeersAndRoutes() ([]config.PeerConfig, []config.RouteConfig) {
	h.cfgMu.RLock()
	defer h.cfgMu.RUnlock()
	peers := append([]config.PeerConfig(nil), h.cfg.Peers...)
	routes := append([]config.RouteConfig(nil), h.cfg.Routes...)
	return peers, routes
}

// KernelTunnels returns a thread-safe copy of configured Iran-side kernel direct tunnels.
func (h *Hub) KernelTunnels() []config.KernelTunnelConfig {
	h.cfgMu.RLock()
	defer h.cfgMu.RUnlock()
	return append([]config.KernelTunnelConfig(nil), h.cfg.KernelTunnels...)
}

// ListenAddr returns the bound transport listener address (useful when listening on :0 in tests).
func (h *Hub) ListenAddr() string {
	if h.srv == nil {
		return ""
	}
	return h.srv.Addr()
}

// Start initializes the transport server (if reverse listen is set), direct outbound peers,
// port-forwarding listeners, admin API, and health pinger.
func (h *Hub) Start(ctx context.Context) error {
	h.runCtx, h.runCancel = context.WithCancel(ctx)

	h.cfgMu.RLock()
	cfg := h.cfg
	h.cfgMu.RUnlock()

	if cfg.Listen != "" {
		srv, err := transport.NewServer(cfg, h.cert, h.isNodeAllowed, h.onAcceptedSession)
		if err != nil {
			return err
		}
		h.srv = srv
	}

	mappings, err := cfg.ExpandRoutes()
	if err != nil {
		if h.srv != nil {
			_ = h.srv.Close()
		}
		return err
	}
	if err := h.ReconcileRoutes(mappings); err != nil {
		if h.srv != nil {
			_ = h.srv.Close()
		}
		h.stopAllListeners()
		return err
	}

	h.ReconcilePeers(cfg.Peers)

	// Auto-restore persisted Layer-3 kernel tunnels (GRE / IPIP / FOU-GRE / GUE-IPIP) across reboots
	for _, kt := range cfg.KernelTunnels {
		if kerr := kernel.Apply(kt); kerr != nil {
			log.Printf("[hub] warning: failed to restore kernel tunnel %s (%s): %v", kt.ID, kt.Method, kerr)
		} else {
			log.Printf("[hub] restored kernel tunnel %s (%s slot=%d -> %s)", kt.ID, kt.Method, kt.Slot, kt.RemoteIP)
		}
	}

	if cfg.AdminAPI != "" {
		if err := h.startAdminAPI(cfg.AdminAPI); err != nil {
			log.Printf("[hub] warning: failed to start admin API on %s: %v", cfg.AdminAPI, err)
		}
	}

	go h.pingLoop(h.runCtx)

	listenInfo := "direct-only"
	if h.srv != nil {
		listenInfo = h.srv.Addr()
	}
	log.Printf("[hub] started (listen=%s, transport=%s, peers=%d, listeners=%d)",
		listenInfo, cfg.Transport, len(cfg.Peers), len(mappings))
	return nil
}

// Serve blocks until ctx is cancelled or the transport server exits.
func (h *Hub) Serve(ctx context.Context) error {
	if err := h.Start(ctx); err != nil {
		return err
	}
	var err error
	if h.srv != nil {
		err = h.srv.Serve(h.runCtx)
	} else {
		<-h.runCtx.Done()
	}
	h.Close()
	return err
}

// Close shuts down the hub, all listeners, peer dialers, admin API, and node sessions.
func (h *Hub) Close() {
	if h.runCancel != nil {
		h.runCancel()
	}
	h.stopAllPeers()
	if h.srv != nil {
		_ = h.srv.Close()
	}
	if h.adminSrv != nil {
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = h.adminSrv.Shutdown(shutCtx)
		cancel()
	}
	h.stopAllListeners()

	h.nodesMu.Lock()
	for _, n := range h.nodes {
		n.mu.Lock()
		for _, ps := range n.sessions {
			_ = ps.sess.Close()
		}
		n.sessions = nil
		n.mu.Unlock()
	}
	h.nodesMu.Unlock()
}

// ReloadFromDisk reloads hub.yaml and reconciles port-forwarding routes with zero downtime.
func (h *Hub) ReloadFromDisk() (int, error) {
	if h.configPath == "" {
		return 0, errors.New("hub was not started with a config file path")
	}
	newCfg, err := config.Load(h.configPath)
	if err != nil {
		return 0, fmt.Errorf("reload config: %w", err)
	}
	if newCfg.Mode != config.ModeHub {
		return 0, errors.New("reloaded config is not in hub mode")
	}
	mappings, err := newCfg.ExpandRoutes()
	if err != nil {
		return 0, err
	}
	if err := h.ReconcileRoutes(mappings); err != nil {
		return 0, err
	}

	h.cfgMu.Lock()
	h.cfg.Routes = newCfg.Routes
	h.cfg.Peers = newCfg.Peers
	h.cfg.KernelTunnels = newCfg.KernelTunnels
	h.cfg.AllowedNodes = newCfg.AllowedNodes
	h.cfg.UDPTimeout = newCfg.UDPTimeout
	h.allowed = makeAllowedSet(newCfg.AllowedNodes)
	h.cfgMu.Unlock()

	h.ReconcilePeers(newCfg.Peers)

	log.Printf("[hub] hot-reloaded config (%d active listeners, %d direct peers)", len(mappings), len(newCfg.Peers))
	return len(mappings), nil
}

// ReconcilePeers starts, updates, or stops outbound direct-mode Foreign peer dialers with zero downtime.
// Pool-only changes (Manual <-> Auto or PoolSize updates) are applied in-place without dropping users!
func (h *Hub) ReconcilePeers(peers []config.PeerConfig) {
	h.peersMu.Lock()
	defer h.peersMu.Unlock()

	desired := make(map[string]config.PeerConfig, len(peers))
	for _, p := range peers {
		desired[p.NodeID] = p
	}

	for id, ap := range h.peers {
		if _, exists := desired[id]; !exists {
			ap.cancel()
			delete(h.peers, id)
			h.nodesMu.Lock()
			if entry, ok := h.nodes[id]; ok && entry.healthySessionCount() == 0 {
				delete(h.nodes, id)
			}
			h.nodesMu.Unlock()
			log.Printf("[hub] stopped direct peer %q", id)
		}
	}

	for id, p := range desired {
		connSig := fmt.Sprintf("%s|%s|%s|%s|%s|%s|%v",
			p.Addr, p.Transport, p.WSPath, p.Token, p.TLS.SNI, p.TLS.CertPin, p.TLS.InsecureSkipVerify)
		if existing, exists := h.peers[id]; exists {
			if existing.connSig == connSig {
				// Connection parameters unchanged — apply any Auto/Manual pool policy change live with zero downtime!
				existing.updatePoolPolicy(h, p.AutoPool, p.PoolSize)
				continue
			}
			existing.cancel()
			delete(h.peers, id)
		}
		ap := h.startDirectPeer(p, connSig)
		h.peers[id] = ap
	}
}

func (h *Hub) stopAllPeers() {
	h.peersMu.Lock()
	defer h.peersMu.Unlock()
	for id, ap := range h.peers {
		ap.cancel()
		delete(h.peers, id)
	}
}

func (h *Hub) startDirectPeer(p config.PeerConfig, connSig string) *activePeer {
	h.cfgMu.RLock()
	minBackoff := h.cfg.ReconnectMin.Duration
	maxBackoff := h.cfg.ReconnectMax.Duration
	h.cfgMu.RUnlock()
	if minBackoff <= 0 {
		minBackoff = time.Second
	}
	if maxBackoff < minBackoff {
		maxBackoff = 15 * time.Second
	}

	isDirect := config.IsDirectPoolTransport(p.Transport)
	initialTarget := p.PoolSize
	if p.AutoPool {
		initialTarget = ComputeAutoPoolTarget(isDirect, 0, 0, runtime.NumCPU())
	} else if initialTarget <= 0 {
		initialTarget = 8
	}

	dialCfg := config.Config{
		Mode:      config.ModeNode,
		NodeID:    p.NodeID,
		HubAddr:   p.Addr,
		Transport: p.Transport,
		WSPath:    p.WSPath,
		Token:     p.Token,
		PoolSize:  initialTarget,
		TLS:       p.TLS,
	}
	if dialCfg.TLS.CertPin == "" {
		dialCfg.TLS.InsecureSkipVerify = true
	}

	pCtx, pCancel := context.WithCancel(h.runCtx)
	ap := &activePeer{
		connSig:    connSig,
		peer:       p,
		isDirect:   isDirect,
		ctx:        pCtx,
		cancel:     pCancel,
		minBackoff: minBackoff,
		maxBackoff: maxBackoff,
		dialCfg:    dialCfg,
		autoPool:   p.AutoPool,
		manualPool: p.PoolSize,
		targetPool: initialTarget,
		slots:      make(map[uint16]*peerSlotHandle),
	}

	modeStr := fmt.Sprintf("manual=%d", initialTarget)
	if p.AutoPool {
		modeStr = fmt.Sprintf("auto(start=%d)", initialTarget)
	}
	log.Printf("[hub] starting direct outbound peer %q -> %s (transport=%s, pool=%s)",
		p.NodeID, p.Addr, p.Transport, modeStr)

	ap.mu.Lock()
	ap.scaleToLocked(h, initialTarget, true)
	ap.mu.Unlock()

	go ap.autoScaleLoop(h)
	return ap
}

func (ap *activePeer) updatePoolPolicy(h *Hub, autoPool bool, manualPool int) {
	ap.mu.Lock()
	defer ap.mu.Unlock()
	if ap.autoPool == autoPool && (autoPool || ap.manualPool == manualPool) {
		return
	}
	ap.autoPool = autoPool
	ap.manualPool = manualPool

	var target int
	if autoPool {
		streams, rtt := h.getNodeMetrics(ap.peer.NodeID)
		target = ComputeAutoPoolTarget(ap.isDirect, streams, rtt, runtime.NumCPU())
		log.Printf("[hub/auto-pool/%s] enabled AUTO mode (current=%d -> target=%d, streams=%d)",
			ap.peer.NodeID, len(ap.slots), target, streams)
	} else {
		target = manualPool
		if target <= 0 {
			target = 8
		}
		log.Printf("[hub/pool/%s] switched to MANUAL mode (current=%d -> target=%d)",
			ap.peer.NodeID, len(ap.slots), target)
	}
	ap.scaleToLocked(h, target, false)
}

func (ap *activePeer) poolSnapshot() (target int, auto bool) {
	ap.mu.Lock()
	defer ap.mu.Unlock()
	return ap.targetPool, ap.autoPool
}

func (ap *activePeer) autoScaleLoop(h *Hub) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	lowTicks := 0
	for {
		select {
		case <-ap.ctx.Done():
			return
		case <-ticker.C:
		}

		ap.mu.Lock()
		if !ap.autoPool {
			lowTicks = 0
			ap.mu.Unlock()
			continue
		}
		cur := len(ap.slots)
		streams, rtt := h.getNodeMetrics(ap.peer.NodeID)
		desired := ComputeAutoPoolTarget(ap.isDirect, streams, rtt, runtime.NumCPU())

		if desired > cur {
			lowTicks = 0
			step := desired - cur
			if step > 6 {
				step = 6 // smooth ramp-up (max +6 slots per 5s tick)
			}
			next := cur + step
			ap.scaleToLocked(h, next, false)
			log.Printf("[hub/auto-pool/%s] scaled UP %d -> %d (streams=%d, rtt=%.1fms)",
				ap.peer.NodeID, cur, next, streams, rtt)
		} else if desired < cur {
			lowTicks++
			// Wait 60s (12 ticks) of sustained lower load before scaling down (anti-flapping hysteresis)
			if lowTicks >= 12 {
				step := cur - desired
				if step > 2 {
					step = 2
				}
				next := cur - step
				ap.scaleToLocked(h, next, false)
				lowTicks = 6 // pace subsequent scale-downs every 30s
				log.Printf("[hub/auto-pool/%s] scaled DOWN %d -> %d gracefully (streams=%d, rtt=%.1fms)",
					ap.peer.NodeID, cur, next, streams, rtt)
			}
		} else {
			lowTicks = 0
		}
		ap.mu.Unlock()
	}
}

func (ap *activePeer) scaleToLocked(h *Hub, target int, staggerInitial bool) {
	if target < 1 {
		target = 1
	}
	if target > 64 {
		target = 64
	}
	ap.targetPool = target

	// Scale UP: allocate lowest unused slot IDs [0..63]
	added := 0
	for len(ap.slots) < target {
		var slot uint16
		for s := uint16(0); s < 64; s++ {
			if _, used := ap.slots[s]; !used {
				slot = s
				break
			}
		}
		sCtx, sCancel := context.WithCancel(ap.ctx)
		handle := &peerSlotHandle{slot: slot, cancel: sCancel}
		ap.slots[slot] = handle

		var delay time.Duration
		if staggerInitial {
			delay = time.Duration(slot) * 120 * time.Millisecond
		} else if added > 0 {
			delay = time.Duration(added) * 100 * time.Millisecond
		}
		added++
		go ap.runSlotWorker(h, sCtx, handle, delay)
	}

	// Scale DOWN gracefully: pick the slot with the fewest active streams, mark draining,
	// and wait for active streams to finish naturally before closing!
	for len(ap.slots) > target {
		var victim *peerSlotHandle
		var victimLoad int64 = 1<<62 - 1
		for _, handle := range ap.slots {
			var load int64
			if ps := handle.ps.Load(); ps != nil {
				load = ps.active.Load()
			}
			if victim == nil || load < victimLoad || (load == victimLoad && handle.slot > victim.slot) {
				victim = handle
				victimLoad = load
			}
		}
		if victim == nil {
			break
		}
		delete(ap.slots, victim.slot)
		go ap.drainAndCancelSlot(victim)
	}
}

func (ap *activePeer) drainAndCancelSlot(handle *peerSlotHandle) {
	ps := handle.ps.Load()
	if ps != nil {
		ps.draining.Store(true)
	}
	// For 1-to-1 direct transports, existing user connections live on their own sockets,
	// so cancelling the standby slot worker immediately drops zero users!
	if ap.isDirect || ps == nil {
		handle.cancel()
		return
	}
	// For muxed transports, wait up to 60s for active streams on this channel to finish cleanly.
	deadline := time.Now().Add(60 * time.Second)
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for time.Now().Before(deadline) {
		if ps.active.Load() <= 0 || ps.sess.IsClosed() {
			break
		}
		select {
		case <-ap.ctx.Done():
			handle.cancel()
			return
		case <-ticker.C:
		}
	}
	handle.cancel()
}

func (ap *activePeer) runSlotWorker(h *Hub, ctx context.Context, handle *peerSlotHandle, initialDelay time.Duration) {
	if initialDelay > 0 {
		t := time.NewTimer(initialDelay)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
	}

	dialCfg := ap.dialCfg
	backoff := ap.minBackoff
	for {
		if ctx.Err() != nil {
			return
		}
		sess, err := transport.Dial(ctx, &dialCfg, handle.slot)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			log.Printf("[hub/direct/%s] slot #%d dial %s failed: %v (retry in %s)",
				ap.peer.NodeID, handle.slot, ap.peer.Addr, err, backoff)
			jitter := time.Duration(rand.Int63n(int64(backoff/4 + 1)))
			t := time.NewTimer(backoff + jitter)
			select {
			case <-ctx.Done():
				t.Stop()
				return
			case <-t.C:
			}
			backoff *= 2
			if backoff > ap.maxBackoff {
				backoff = ap.maxBackoff
			}
			continue
		}

		backoff = ap.minBackoff
		ps := h.registerSession(transport.AcceptedSession{
			Info: protocol.HandshakeInfo{
				NodeID:   ap.peer.NodeID,
				PoolSlot: handle.slot,
				SentAt:   time.Now(),
			},
			Session: sess,
		})
		handle.ps.Store(ps)

		select {
		case <-ctx.Done():
			handle.ps.Store(nil)
			_ = sess.Close()
			return
		case <-sess.Done():
			handle.ps.Store(nil)
			_ = sess.Close()
			if ctx.Err() != nil {
				return
			}
			log.Printf("[hub/direct/%s] slot #%d disconnected, reconnecting...", ap.peer.NodeID, handle.slot)
			t := time.NewTimer(ap.minBackoff)
			select {
			case <-ctx.Done():
				t.Stop()
				return
			case <-t.C:
			}
		}
	}
}

func (h *Hub) getNodeMetrics(nodeID string) (streams int64, rttMs float64) {
	h.nodesMu.RLock()
	entry := h.nodes[nodeID]
	h.nodesMu.RUnlock()
	if entry == nil {
		return 0, 0
	}
	return entry.activeStreams.Load(), entry.getRTT()
}

// ReconcileRoutes updates active TCP/UDP forwarding listeners without dropping unchanged ones.
func (h *Hub) ReconcileRoutes(mappings []config.PortMapping) error {
	h.listenersMu.Lock()
	defer h.listenersMu.Unlock()

	desired := make(map[string]config.PortMapping, len(mappings))
	for _, m := range mappings {
		key := m.Protocol + "://" + m.ListenAddr
		desired[key] = m
	}

	// Remove listeners no longer present
	for key, al := range h.listeners {
		if _, exists := desired[key]; !exists {
			al.cancel()
			_ = al.closer.Close()
			delete(h.listeners, key)
			log.Printf("[hub] stopped listener %s", key)
		}
	}

	// Add new listeners or update existing ones in place
	var firstErr error
	for key, m := range desired {
		mCopy := m
		if existing, exists := h.listeners[key]; exists {
			existing.mapping.Store(&mCopy)
			continue
		}
		al, err := h.startListenerLocked(key, mCopy)
		if err != nil {
			log.Printf("[hub] failed to start listener %s: %v", key, err)
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		h.listeners[key] = al
		log.Printf("[hub] forwarding %s -> %s via %v (%s)", key, mCopy.TargetAddr, mCopy.Nodes, mCopy.Strategy)
	}
	return firstErr
}

func (h *Hub) stopAllListeners() {
	h.listenersMu.Lock()
	defer h.listenersMu.Unlock()
	for key, al := range h.listeners {
		al.cancel()
		_ = al.closer.Close()
		delete(h.listeners, key)
	}
}

func (h *Hub) startListenerLocked(key string, m config.PortMapping) (*activeListener, error) {
	ctx, cancel := context.WithCancel(h.runCtx)
	al := &activeListener{
		key:    key,
		cancel: cancel,
	}
	mCopy := m
	al.mapping.Store(&mCopy)

	switch m.Protocol {
	case config.ProtoTCP:
		ln, err := net.Listen("tcp", m.ListenAddr)
		if err != nil {
			cancel()
			return nil, err
		}
		al.closer = ln
		go h.serveTCPListener(ctx, ln, al)
		return al, nil

	case config.ProtoUDP:
		udpAddr, err := net.ResolveUDPAddr("udp", m.ListenAddr)
		if err != nil {
			cancel()
			return nil, err
		}
		uc, err := net.ListenUDP("udp", udpAddr)
		if err != nil {
			cancel()
			return nil, err
		}
		al.closer = uc
		go h.serveUDPListener(ctx, uc, al)
		return al, nil

	default:
		cancel()
		return nil, fmt.Errorf("unsupported listener protocol: %s", m.Protocol)
	}
}

func (h *Hub) onAcceptedSession(acc transport.AcceptedSession) {
	_ = h.registerSession(acc)
}

func (h *Hub) registerSession(acc transport.AcceptedSession) *pooledSession {
	h.nodesMu.Lock()
	entry, ok := h.nodes[acc.Info.NodeID]
	if !ok {
		entry = &nodeEntry{id: acc.Info.NodeID, rttMs: -1}
		h.nodes[acc.Info.NodeID] = entry
	}
	h.nodesMu.Unlock()

	ps, count := entry.addSession(acc.Session)
	log.Printf("[hub] foreign node %q connected (slot=%d, remote=%s, pool_active=%d)",
		acc.Info.NodeID, acc.Info.PoolSlot, acc.Session.RemoteAddr(), count)

	// Immediately measure initial RTT
	go h.pingSession(h.runCtx, entry, ps)
	return ps
}

func (h *Hub) pingLoop(ctx context.Context) {
	h.cfgMu.RLock()
	interval := h.cfg.PingInterval.Duration
	h.cfgMu.RUnlock()
	if interval <= 0 {
		interval = 10 * time.Second
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			h.nodesMu.RLock()
			entries := make([]*nodeEntry, 0, len(h.nodes))
			for _, n := range h.nodes {
				entries = append(entries, n)
			}
			h.nodesMu.RUnlock()

			for _, n := range entries {
				ps := n.pickSession()
				if ps == nil {
					continue
				}
				go h.pingSession(ctx, n, ps)
			}
		}
	}
}

func (h *Hub) pingSession(ctx context.Context, entry *nodeEntry, ps *pooledSession) {
	pingCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	recordFail := func(step string, err error) {
		strikes := ps.failedPings.Add(1)
		log.Printf("[hub] ping %s failed for %q (strike %d/2): %v", step, entry.id, strikes, err)
		if strikes >= 2 || ps.sess.IsClosed() {
			_ = ps.sess.Close()
			entry.removeSession(ps)
		}
	}

	start := time.Now()
	st, err := ps.sess.OpenStream(pingCtx)
	if err != nil {
		recordFail("OpenStream", err)
		return
	}
	defer st.Close()
	_ = st.SetDeadline(time.Now().Add(10 * time.Second))

	if err := protocol.WriteStreamHeader(st, protocol.StreamTypePing, ""); err != nil {
		recordFail("WriteStreamHeader", err)
		return
	}
	var payload [8]byte
	binary.BigEndian.PutUint64(payload[:], uint64(start.UnixNano()))
	if _, err := st.Write(payload[:]); err != nil {
		recordFail("Write", err)
		return
	}
	var echo [8]byte
	if _, err := io.ReadFull(st, echo[:]); err != nil {
		recordFail("ReadFull echo", err)
		return
	}
	ps.failedPings.Store(0)
	rttMs := float64(time.Since(start).Microseconds()) / 1000.0
	entry.updateRTT(rttMs)
}

func (h *Hub) selectCandidateNodes(m *config.PortMapping) []*nodeEntry {
	h.nodesMu.RLock()
	healthy := make([]*nodeEntry, 0, len(m.Nodes))
	for _, id := range m.Nodes {
		if n, ok := h.nodes[id]; ok && n.healthySessionCount() > 0 {
			healthy = append(healthy, n)
		}
	}
	h.nodesMu.RUnlock()

	if len(healthy) <= 1 {
		return healthy
	}

	switch m.Strategy {
	case config.StrategyLeastRTT:
		sort.SliceStable(healthy, func(i, j int) bool {
			healthy[i].mu.Lock()
			ri := healthy[i].rttMs
			healthy[i].mu.Unlock()
			healthy[j].mu.Lock()
			rj := healthy[j].rttMs
			healthy[j].mu.Unlock()
			if ri <= 0 {
				ri = 1e9
			}
			if rj <= 0 {
				rj = 1e9
			}
			return ri < rj
		})
	case config.StrategyRoundRobin:
		counter := h.getRouteRRCounter(m.RouteName + ":" + m.ListenAddr)
		shift := int(counter.Add(1)-1) % len(healthy)
		if shift > 0 {
			rotated := make([]*nodeEntry, 0, len(healthy))
			rotated = append(rotated, healthy[shift:]...)
			rotated = append(rotated, healthy[:shift]...)
			healthy = rotated
		}
	default:
		// failover preserves declared node priority order
	}
	return healthy
}

func (h *Hub) getRouteRRCounter(key string) *atomic.Uint64 {
	h.routeRRMu.Lock()
	defer h.routeRRMu.Unlock()
	c, ok := h.routeRR[key]
	if !ok {
		c = &atomic.Uint64{}
		h.routeRR[key] = c
	}
	return c
}

func sessionSupportsFastOpen(sess transport.MuxSession) bool {
	if fo, ok := sess.(transport.FastOpenSession); ok {
		return fo.SupportsFastOpen()
	}
	return false
}

func (h *Hub) openStreamForMapping(ctx context.Context, m *config.PortMapping, streamType byte) (*nodeEntry, *pooledSession, net.Conn, error) {
	candidates := h.selectCandidateNodes(m)
	if len(candidates) == 0 {
		return nil, nil, nil, fmt.Errorf("no healthy foreign node connected for %v", m.Nodes)
	}

	replyTimeout := 8 * time.Second
	if len(candidates) > 1 {
		// Faster failover when backup foreign nodes exist
		replyTimeout = 3 * time.Second
	}

	var lastErr error
	for _, entry := range candidates {
		// Try up to 2 least-loaded sessions in the node's pool
		for attempt := 0; attempt < 2; attempt++ {
			ps := entry.pickSession()
			if ps == nil {
				break
			}
			openCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
			st, err := ps.sess.OpenStream(openCtx)
			cancel()
			if err != nil {
				lastErr = err
				_ = ps.sess.Close()
				entry.removeSession(ps)
				continue
			}

			// 0-RTT Fast Open: on single-node TCP routes with v2.3+ peers, skip the extra
			// StreamReplyOK round-trip so user data rides immediately behind the 17-byte header!
			useFastOpen := streamType == protocol.StreamTypeTCP && len(candidates) == 1 && sessionSupportsFastOpen(ps.sess)
			hdrType := streamType
			if useFastOpen {
				hdrType = protocol.StreamTypeTCPFast
			}

			_ = st.SetDeadline(time.Now().Add(replyTimeout))
			if err := protocol.WriteStreamHeader(st, hdrType, m.TargetAddr); err != nil {
				lastErr = err
				_ = st.Close()
				if ps.sess.IsClosed() {
					entry.removeSession(ps)
				}
				continue
			}
			if !useFastOpen {
				if err := protocol.ReadStreamReply(st); err != nil {
					lastErr = err
					_ = st.Close()
					// Never tear down a live multiplexed session carrying other users on one slow stream!
					// Move immediately to the next failover candidate if any.
					break
				}
			}
			_ = st.SetDeadline(time.Time{})
			return entry, ps, st, nil
		}
	}
	if lastErr == nil {
		lastErr = errors.New("all candidate foreign nodes failed")
	}
	return nil, nil, nil, lastErr
}

func (h *Hub) serveTCPListener(ctx context.Context, ln net.Listener, al *activeListener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		go h.handleTCPClient(ctx, conn, al.mapping.Load())
	}
}

func (h *Hub) handleTCPClient(ctx context.Context, clientConn net.Conn, m *config.PortMapping) {
	// Keep TCP window auto-tuning enabled on client sockets (do NOT set fixed SO_RCVBUF/SO_SNDBUF)
	if tc, ok := clientConn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(15 * time.Second)
	}

	entry, ps, stream, err := h.openStreamForMapping(ctx, m, protocol.StreamTypeTCP)
	if err != nil {
		_ = clientConn.Close()
		return
	}

	entry.activeStreams.Add(1)
	ps.active.Add(1)
	defer func() {
		ps.active.Add(-1)
		entry.activeStreams.Add(-1)
	}()

	protocol.ProxyBidirectional(clientConn, stream, &entry.bytesTX, &entry.bytesRX)
}

type udpClientSession struct {
	entry      *nodeEntry
	ps         *pooledSession
	stream     net.Conn
	writeMu    sync.Mutex
	lastActive atomic.Int64
	closed     atomic.Bool
}

func (s *udpClientSession) close() {
	if s.closed.CompareAndSwap(false, true) {
		_ = s.stream.Close()
		if s.ps != nil {
			s.ps.active.Add(-1)
		}
		s.entry.activeStreams.Add(-1)
	}
}

func (h *Hub) serveUDPListener(ctx context.Context, uc *net.UDPConn, al *activeListener) {
	var mu sync.Mutex
	sessions := make(map[string]*udpClientSession)

	// Idle UDP session reaper
	go func() {
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				mu.Lock()
				for k, s := range sessions {
					s.close()
					delete(sessions, k)
				}
				mu.Unlock()
				return
			case <-ticker.C:
				h.cfgMu.RLock()
				timeout := h.cfg.UDPTimeout.Duration
				h.cfgMu.RUnlock()
				if timeout <= 0 {
					timeout = 60 * time.Second
				}
				cutoff := time.Now().Add(-timeout).UnixNano()

				mu.Lock()
				for k, s := range sessions {
					if s.lastActive.Load() < cutoff || s.closed.Load() {
						s.close()
						delete(sessions, k)
					}
				}
				mu.Unlock()
			}
		}
	}()

	buf := make([]byte, 65535)
	for {
		n, clientAddr, err := uc.ReadFromUDP(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		if n == 0 {
			continue
		}
		payload := make([]byte, n)
		copy(payload, buf[:n])

		key := clientAddr.String()
		mu.Lock()
		sess, exists := sessions[key]
		if exists && sess.closed.Load() {
			delete(sessions, key)
			exists = false
		}
		mu.Unlock()

		if !exists {
			m := al.mapping.Load()
			entry, ps, stream, err := h.openStreamForMapping(ctx, m, protocol.StreamTypeUDP)
			if err != nil {
				continue
			}
			entry.activeStreams.Add(1)
			ps.active.Add(1)
			newSess := &udpClientSession{
				entry:  entry,
				ps:     ps,
				stream: stream,
			}
			newSess.lastActive.Store(time.Now().UnixNano())

			mu.Lock()
			if existing, raced := sessions[key]; raced && !existing.closed.Load() {
				mu.Unlock()
				newSess.close()
				sess = existing
			} else {
				sessions[key] = newSess
				mu.Unlock()
				sess = newSess

				// Start reverse datagram pump (Foreign Node -> Iran UDP client)
				go func(cs *udpClientSession, dst *net.UDPAddr, mapKey string) {
					defer func() {
						cs.close()
						mu.Lock()
						if cur, ok := sessions[mapKey]; ok && cur == cs {
							delete(sessions, mapKey)
						}
						mu.Unlock()
					}()
					rbuf := make([]byte, 65535)
					for {
						rn, rerr := protocol.ReadUDPDatagram(cs.stream, rbuf)
						if rerr != nil {
							return
						}
						cs.lastActive.Store(time.Now().UnixNano())
						if rn > 0 {
							cs.entry.bytesRX.Add(int64(rn))
							_, _ = uc.WriteToUDP(rbuf[:rn], dst)
						}
					}
				}(sess, clientAddr, key)
			}
		}

		sess.lastActive.Store(time.Now().UnixNano())
		sess.writeMu.Lock()
		werr := protocol.WriteUDPDatagram(sess.stream, payload)
		sess.writeMu.Unlock()
		if werr != nil {
			sess.close()
			mu.Lock()
			if cur, ok := sessions[key]; ok && cur == sess {
				delete(sessions, key)
			}
			mu.Unlock()
		} else {
			sess.entry.bytesTX.Add(int64(len(payload)))
		}
	}
}

// Snapshot returns a live JSON-serializable status snapshot of the Hub.
func (h *Hub) Snapshot() StatusSnapshot {
	h.cfgMu.RLock()
	snap := StatusSnapshot{
		Version:   h.version,
		Mode:      config.ModeHub,
		Listen:    h.cfg.Listen,
		Transport: h.cfg.Transport,
		CertPin:   h.certPin,
		UptimeSec: int64(time.Since(h.startedAt).Seconds()),
	}
	if h.cfg.Transport == config.TransportWSS {
		snap.WSPath = h.cfg.WSPath
	}
	h.cfgMu.RUnlock()

	h.peersMu.Lock()
	peerTargets := make(map[string]struct {
		target int
		auto   bool
	}, len(h.peers))
	for id, ap := range h.peers {
		t, a := ap.poolSnapshot()
		peerTargets[id] = struct {
			target int
			auto   bool
		}{target: t, auto: a}
	}
	h.peersMu.Unlock()

	h.nodesMu.RLock()
	nodes := make([]NodeStatus, 0, len(h.nodes))
	for _, n := range h.nodes {
		ns := n.snapshot()
		if pt, ok := peerTargets[ns.NodeID]; ok {
			ns.TargetPool = pt.target
			ns.AutoPool = pt.auto
		}
		snap.TotalTX += ns.BytesTX
		snap.TotalRX += ns.BytesRX
		snap.ActiveConns += ns.ActiveStreams
		nodes = append(nodes, ns)
	}
	h.nodesMu.RUnlock()
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].NodeID < nodes[j].NodeID })
	snap.Nodes = nodes

	h.listenersMu.Lock()
	listeners := make([]ListenerStatus, 0, len(h.listeners))
	for _, al := range h.listeners {
		m := al.mapping.Load()
		listeners = append(listeners, ListenerStatus{
			RouteName:  m.RouteName,
			Protocol:   m.Protocol,
			ListenAddr: m.ListenAddr,
			TargetAddr: m.TargetAddr,
			Nodes:      m.Nodes,
			Strategy:   m.Strategy,
		})
	}
	h.listenersMu.Unlock()
	sort.Slice(listeners, func(i, j int) bool {
		if listeners[i].RouteName != listeners[j].RouteName {
			return listeners[i].RouteName < listeners[j].RouteName
		}
		return listeners[i].ListenAddr < listeners[j].ListenAddr
	})
	snap.Listeners = listeners

	return snap
}

func (h *Hub) startAdminAPI(addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/status", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(h.Snapshot())
	})
	mux.HandleFunc("/reload", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		count, err := h.ReloadFromDisk()
		w.Header().Set("Content-Type", "application/json")
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": err.Error()})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "listeners": count})
	})

	h.adminSrv = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		if err := h.adminSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("[hub] admin API error: %v", err)
		}
	}()
	return nil
}

func (h *Hub) isNodeAllowed(nodeID string) bool {
	h.cfgMu.RLock()
	defer h.cfgMu.RUnlock()
	if len(h.allowed) == 0 {
		return true
	}
	_, ok := h.allowed[nodeID]
	return ok
}

func makeAllowedSet(list []string) map[string]struct{} {
	set := make(map[string]struct{}, len(list))
	for _, s := range list {
		s = strings.TrimSpace(s)
		if s != "" {
			set[s] = struct{}{}
		}
	}
	return set
}
