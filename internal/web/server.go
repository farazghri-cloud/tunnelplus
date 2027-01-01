package web

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/farazghri-cloud/tunnelplus/internal/config"
	tpcrypto "github.com/farazghri-cloud/tunnelplus/internal/crypto"
	"github.com/farazghri-cloud/tunnelplus/internal/hub"
	"github.com/farazghri-cloud/tunnelplus/internal/kernel"
	"github.com/farazghri-cloud/tunnelplus/internal/node"
	"github.com/farazghri-cloud/tunnelplus/internal/protocol"
)

//go:embed static/*
var staticFiles embed.FS

const sessionCookieName = "tp_session"

// Server serves the embedded Web Panel (Iran Hub OR Foreign Node) plus the HMAC-authenticated
// Foreign Agent API used for 1-click Smart Auto-Benchmarking and remote protocol switching.
type Server struct {
	mode       string
	panelCfg   config.PanelConfig
	hub        *hub.Hub
	node       *node.Node
	cookieKey  []byte
	httpSrv    *http.Server
	ln         net.Listener
	loginMu    sync.Mutex
	loginFails map[string]loginAttempt
}

type loginAttempt struct {
	count int
	until time.Time
}

// NewHubServer creates a Web Panel attached to an Iran Hub.
func NewHubServer(panelCfg config.PanelConfig, h *hub.Hub) (*Server, error) {
	return newServer(config.ModeHub, panelCfg, h, nil)
}

// NewNodeServer creates a Web Panel + Agent API attached to a Foreign Node.
func NewNodeServer(panelCfg config.PanelConfig, n *node.Node) (*Server, error) {
	return newServer(config.ModeNode, panelCfg, nil, n)
}

func newServer(mode string, panelCfg config.PanelConfig, h *hub.Hub, n *node.Node) (*Server, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	if panelCfg.Listen == "" {
		panelCfg.Listen = "0.0.0.0:2099"
	}
	if panelCfg.Username == "" {
		panelCfg.Username = "admin"
	}

	s := &Server{
		mode:       mode,
		panelCfg:   panelCfg,
		hub:        h,
		node:       n,
		cookieKey:  key,
		loginFails: make(map[string]loginAttempt),
	}

	mux := http.NewServeMux()

	// Auth endpoints
	mux.HandleFunc("/api/me", s.handleMe)
	mux.HandleFunc("/api/login", s.handleLogin)
	mux.HandleFunc("/api/logout", s.handleLogout)

	// Hub (Iran) Panel APIs
	mux.HandleFunc("/api/hub/overview", s.requireAuth(s.handleHubOverview))
	mux.HandleFunc("/api/hub/decode-code", s.requireAuth(s.handleDecodeCode))
	mux.HandleFunc("/api/hub/benchmark", s.requireAuth(s.handleHubBenchmark))
	mux.HandleFunc("/api/hub/benchmark-stream", s.requireAuth(s.handleHubBenchmarkStream))
	mux.HandleFunc("/api/hub/connect", s.requireAuth(s.handleHubConnect))
	mux.HandleFunc("/api/hub/peer/remove", s.requireAuth(s.handleHubPeerRemove))
	mux.HandleFunc("/api/hub/route/save", s.requireAuth(s.handleHubRouteSave))
	mux.HandleFunc("/api/hub/route/remove", s.requireAuth(s.handleHubRouteRemove))
	mux.HandleFunc("/api/hub/kernel/list", s.requireAuth(s.handleHubKernelList))
	mux.HandleFunc("/api/hub/kernel/probe", s.requireAuth(s.handleHubKernelProbe))
	mux.HandleFunc("/api/hub/kernel/apply", s.requireAuth(s.handleHubKernelApply))
	mux.HandleFunc("/api/hub/kernel/update", s.requireAuth(s.handleHubKernelUpdate))
	mux.HandleFunc("/api/hub/kernel/remove", s.requireAuth(s.handleHubKernelRemove))

	// Node (Foreign) Panel APIs
	mux.HandleFunc("/api/node/overview", s.requireAuth(s.handleNodeOverview))
	mux.HandleFunc("/api/node/switch", s.requireAuth(s.handleNodeSwitch))
	mux.HandleFunc("/api/node/listener/add", s.requireAuth(s.handleNodeListenerAdd))
	mux.HandleFunc("/api/node/listener/remove", s.requireAuth(s.handleNodeListenerRemove))

	// Foreign Agent Control APIs (HMAC-SHA256 authenticated using shared tunnel token)
	mux.HandleFunc("/api/agent/ping", s.requireAgentHMAC(s.handleAgentPing))
	mux.HandleFunc("/api/agent/probe", s.requireAgentHMAC(s.handleAgentProbe))
	mux.HandleFunc("/api/agent/apply", s.requireAgentHMAC(s.handleAgentApply))
	mux.HandleFunc("/api/agent/restore", s.requireAgentHMAC(s.handleAgentRestore))
	mux.HandleFunc("/api/agent/kernel/apply", s.requireAgentHMAC(s.handleAgentKernelApply))
	mux.HandleFunc("/api/agent/kernel/remove", s.requireAgentHMAC(s.handleAgentKernelRemove))

	// Embedded Web UI
	subFS, err := fs.Sub(staticFiles, "static")
	if err != nil {
		return nil, err
	}
	fileServer := http.FileServer(http.FS(subFS))
	mux.Handle("/", fileServer)

	s.httpSrv = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	return s, nil
}

// Start binds the panel HTTP listener and starts serving in the background.
func (s *Server) Start(ctx context.Context) error {
	ln, err := net.Listen("tcp", s.panelCfg.Listen)
	if err != nil {
		return fmt.Errorf("panel listen %s: %w", s.panelCfg.Listen, err)
	}
	s.ln = ln

	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = s.httpSrv.Shutdown(shutCtx)
	}()

	go func() {
		if err := s.httpSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("[panel] server error: %v", err)
		}
	}()

	log.Printf("[panel] Web Dashboard (%s) listening on http://%s", s.mode, ln.Addr().String())
	return nil
}

// Addr returns the bound listener address.
func (s *Server) Addr() string {
	if s.ln == nil {
		return ""
	}
	return s.ln.Addr().String()
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"authenticated": s.isAuthenticated(r),
		"mode":          s.mode,
		"username":      s.panelCfg.Username,
	})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	clientIP, _, _ := net.SplitHostPort(r.RemoteAddr)
	if s.isRateLimited(clientIP) {
		writeError(w, http.StatusTooManyRequests, "too many failed attempts, try again in 1 minute")
		return
	}

	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	okUser := strings.EqualFold(strings.TrimSpace(req.Username), s.panelCfg.Username)
	okPass := s.panelCfg.PasswordHash == "" || tpcrypto.VerifyPassword(req.Password, s.panelCfg.PasswordHash)
	if !okUser || !okPass {
		s.recordLoginFailure(clientIP)
		writeError(w, http.StatusUnauthorized, "invalid username or password")
		return
	}

	s.clearLoginFailure(clientIP)
	exp := time.Now().Add(24 * time.Hour).Unix()
	token := s.signSession(s.panelCfg.Username, exp)
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   86400,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "mode": s.mode})
}

func (s *Server) handleLogout(w http.ResponseWriter, _ *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		MaxAge:   -1,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.isAuthenticated(r) {
			writeError(w, http.StatusUnauthorized, "authentication required")
			return
		}
		next(w, r)
	}
}

func (s *Server) isAuthenticated(r *http.Request) bool {
	if s.panelCfg.PasswordHash == "" {
		return true
	}
	c, err := r.Cookie(sessionCookieName)
	if err != nil || c.Value == "" {
		return false
	}
	parts := strings.SplitN(c.Value, ".", 3)
	if len(parts) != 3 {
		return false
	}
	exp, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || time.Now().Unix() > exp {
		return false
	}
	expected := s.signSession(parts[0], exp)
	return hmac.Equal([]byte(c.Value), []byte(expected))
}

func (s *Server) signSession(user string, exp int64) string {
	payload := fmt.Sprintf("%s.%d", user, exp)
	mac := hmac.New(sha256.New, s.cookieKey)
	mac.Write([]byte(payload))
	return payload + "." + hex.EncodeToString(mac.Sum(nil))
}

func (s *Server) isRateLimited(ip string) bool {
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	a, ok := s.loginFails[ip]
	return ok && time.Now().Before(a.until)
}

func (s *Server) recordLoginFailure(ip string) {
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	now := time.Now()
	if len(s.loginFails) > 512 {
		for k, v := range s.loginFails {
			if !v.until.IsZero() && now.After(v.until) {
				delete(s.loginFails, k)
			}
		}
	}
	a := s.loginFails[ip]
	a.count++
	if a.count >= 5 {
		a.until = now.Add(time.Minute)
		a.count = 0
	}
	s.loginFails[ip] = a
}

func (s *Server) clearLoginFailure(ip string) {
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	delete(s.loginFails, ip)
}

// ---------- Hub (Iran) Panel Handlers ----------

func (s *Server) handleHubOverview(w http.ResponseWriter, _ *http.Request) {
	if s.hub == nil {
		writeError(w, http.StatusBadRequest, "not running in hub mode")
		return
	}
	snap := s.hub.Snapshot()
	peers, routes := s.hub.PeersAndRoutes()
	// Strip secret tokens from peer list returned to browser UI
	type safePeer struct {
		NodeID    string `json:"node_id"`
		Addr      string `json:"addr"`
		AgentAddr string `json:"agent_addr,omitempty"`
		Transport string `json:"transport"`
		PoolSize  int    `json:"pool_size"`
		AutoPool  bool   `json:"auto_pool"`
		SNI       string `json:"sni,omitempty"`
		HasPin    bool   `json:"has_pin"`
	}
	sp := make([]safePeer, 0, len(peers))
	for _, p := range peers {
		sp = append(sp, safePeer{
			NodeID:    p.NodeID,
			Addr:      p.Addr,
			AgentAddr: p.AgentAddr,
			Transport: p.Transport,
			PoolSize:  p.PoolSize,
			AutoPool:  p.AutoPool,
			SNI:       p.TLS.SNI,
			HasPin:    p.TLS.CertPin != "",
		})
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"status":    snap,
		"peers":     sp,
		"routes":    routes,
		"public_ip": s.panelCfg.PublicIP,
	})
}

func (s *Server) handleDecodeCode(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	payload, err := protocol.DecodePairingCode(req.Code)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"node_id":    payload.NodeID,
		"host":       payload.Host,
		"port":       payload.Port,
		"agent_port": payload.AgentPort,
		"transport":  payload.Transport,
		"sni":        payload.SNI,
		"ws_path":    payload.WSPath,
		"has_pin":    payload.CertPin != "",
	})
}

func (s *Server) resolveBenchmarkPayload(pairingCode, nodeID, sni string) (protocol.PairingPayload, error) {
	var payload protocol.PairingPayload
	if strings.TrimSpace(pairingCode) != "" {
		var err error
		payload, err = protocol.DecodePairingCode(pairingCode)
		if err != nil {
			return payload, err
		}
	} else if strings.TrimSpace(nodeID) != "" {
		peers, _ := s.hub.PeersAndRoutes()
		found := false
		for _, p := range peers {
			if p.NodeID == nodeID {
				host, portStr, _ := net.SplitHostPort(p.Addr)
				port, _ := strconv.Atoi(portStr)
				agentPort := 0
				if p.AgentAddr != "" {
					if _, apStr, err := net.SplitHostPort(p.AgentAddr); err == nil {
						agentPort, _ = strconv.Atoi(apStr)
					}
				}
				payload = protocol.PairingPayload{
					Version:   2,
					NodeID:    p.NodeID,
					Host:      host,
					Port:      port,
					AgentPort: agentPort,
					Transport: p.Transport,
					WSPath:    p.WSPath,
					SNI:       p.TLS.SNI,
					Token:     p.Token,
					CertPin:   p.TLS.CertPin,
				}
				found = true
				break
			}
		}
		if !found {
			return payload, errors.New("peer not found")
		}
	} else {
		return payload, errors.New("pairing_code or node_id is required")
	}

	if strings.TrimSpace(sni) != "" {
		payload.SNI = strings.TrimSpace(sni)
	}
	return payload, nil
}

func (s *Server) handleHubBenchmark(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || s.hub == nil {
		writeError(w, http.StatusBadRequest, "invalid request")
		return
	}
	var req struct {
		PairingCode string `json:"pairing_code"`
		NodeID      string `json:"node_id"`
		SNI         string `json:"sni"`
		Profile     string `json:"profile"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16384)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	payload, err := s.resolveBenchmarkPayload(req.PairingCode, req.NodeID, req.SNI)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	profile := strings.TrimSpace(req.Profile)
	if profile == "" {
		profile = "all"
	}

	results, agentUsed := RunBenchmarkProfile(r.Context(), payload, profile, nil)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"agent_used": agentUsed,
		"node_id":    payload.NodeID,
		"host":       payload.Host,
		"port":       payload.Port,
		"results":    results,
	})
}

// handleHubBenchmarkStream streams NDJSON progress lines after EACH tested protocol so the UI
// displays live results within 1 second instead of waiting for all protocols to finish!
func (s *Server) handleHubBenchmarkStream(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || s.hub == nil {
		writeError(w, http.StatusBadRequest, "invalid request")
		return
	}
	var req struct {
		PairingCode string `json:"pairing_code"`
		NodeID      string `json:"node_id"`
		SNI         string `json:"sni"`
		Profile     string `json:"profile"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16384)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	payload, err := s.resolveBenchmarkPayload(req.PairingCode, req.NodeID, req.SNI)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	profile := strings.TrimSpace(req.Profile)
	if profile == "" {
		profile = "quick"
	}

	flusher, _ := w.(http.Flusher)
	w.Header().Set("Content-Type", "application/x-ndjson; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	sendEvent := func(v any) {
		b, _ := json.Marshal(v)
		_, _ = w.Write(append(b, '\n'))
		if flusher != nil {
			flusher.Flush()
		}
	}

	total := len(TransportsForProfile(profile))
	sendEvent(map[string]any{
		"type":    "start",
		"total":   total,
		"profile": profile,
		"node_id": payload.NodeID,
	})

	results, agentUsed := RunBenchmarkProfile(r.Context(), payload, profile, func(res BenchmarkResult, idx, tot int) {
		sendEvent(map[string]any{
			"type":   "result",
			"index":  idx,
			"total":  tot,
			"result": res,
		})
	})

	sendEvent(map[string]any{
		"type":       "done",
		"agent_used": agentUsed,
		"results":    results,
	})
}

func (s *Server) handleHubConnect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || s.hub == nil {
		writeError(w, http.StatusBadRequest, "invalid request")
		return
	}
	var req struct {
		PairingCode string `json:"pairing_code"`
		NodeID      string `json:"node_id"`
		Transport   string `json:"transport"`
		SNI         string `json:"sni"`
		PoolSize    int    `json:"pool_size"`
		AutoPool    *bool  `json:"auto_pool"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16384)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}

	cfgPath := s.hub.ConfigPath()
	if cfgPath == "" {
		writeError(w, http.StatusInternalServerError, "hub config path unavailable")
		return
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	var peer config.PeerConfig
	needRemoteApply := false
	if strings.TrimSpace(req.PairingCode) != "" {
		payload, err := protocol.DecodePairingCode(req.PairingCode)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		nodeID := strings.TrimSpace(req.NodeID)
		if nodeID == "" {
			nodeID = payload.NodeID
		}
		tr := strings.TrimSpace(req.Transport)
		if tr == "" {
			tr = payload.Transport
		}
		sni := strings.TrimSpace(req.SNI)
		if sni == "" {
			sni = payload.SNI
		}
		agentAddr := ""
		if payload.AgentPort > 0 {
			agentAddr = net.JoinHostPort(payload.Host, strconv.Itoa(payload.AgentPort))
		}
		autoPool := false
		pool := req.PoolSize
		if req.AutoPool != nil {
			autoPool = *req.AutoPool
		} else if pool <= 0 {
			autoPool = true
		}
		if autoPool {
			pool = 0
		} else if pool <= 0 {
			pool = 12
		}

		peer = config.PeerConfig{
			NodeID:    nodeID,
			Addr:      net.JoinHostPort(payload.Host, strconv.Itoa(payload.Port)),
			AgentAddr: agentAddr,
			Transport: tr,
			WSPath:    payload.WSPath,
			Token:     payload.Token,
			PoolSize:  pool,
			AutoPool:  autoPool,
			TLS: config.TLSConfig{
				SNI:                sni,
				CertPin:            payload.CertPin,
				InsecureSkipVerify: payload.CertPin == "",
			},
		}
		// Only switch Foreign Node's transport if the user explicitly chose a different protocol/SNI
		// (Quick Connect preserves Foreign Node's live listener so other Iran servers are never disrupted!)
		if (strings.TrimSpace(req.Transport) != "" && tr != payload.Transport) ||
			(strings.TrimSpace(req.SNI) != "" && sni != payload.SNI) {
			needRemoteApply = true
		}
	} else if strings.TrimSpace(req.NodeID) != "" {
		found := false
		for _, existing := range cfg.Peers {
			if existing.NodeID == req.NodeID {
				peer = existing
				if tr := strings.TrimSpace(req.Transport); tr != "" && tr != existing.Transport {
					peer.Transport = tr
					needRemoteApply = true
				}
				if sni := strings.TrimSpace(req.SNI); sni != "" && sni != existing.TLS.SNI {
					peer.TLS.SNI = sni
					needRemoteApply = true
				}
				if req.AutoPool != nil {
					peer.AutoPool = *req.AutoPool
					if peer.AutoPool {
						peer.PoolSize = 0
					} else if req.PoolSize > 0 {
						peer.PoolSize = req.PoolSize
					} else if peer.PoolSize <= 0 {
						peer.PoolSize = 12
					}
				} else if req.PoolSize > 0 {
					peer.AutoPool = false
					peer.PoolSize = req.PoolSize
				}
				found = true
				break
			}
		}
		if !found {
			writeError(w, http.StatusNotFound, "peer not found")
			return
		}
	} else {
		writeError(w, http.StatusBadRequest, "pairing_code or node_id required")
		return
	}

	// Only notify Foreign Agent when transport/SNI actually changed (pool-only updates stay 100% zero-downtime!)
	remoteApplied := false
	if needRemoteApply && peer.AgentAddr != "" {
		targetPort := 0
		if _, pStr, err := net.SplitHostPort(peer.Addr); err == nil {
			targetPort, _ = strconv.Atoi(pStr)
		}
		if err := ApplyRemoteTransport(r.Context(), peer.AgentAddr, peer.Token, targetPort, peer.Transport, peer.TLS.SNI, peer.WSPath); err == nil {
			remoteApplied = true
		} else {
			log.Printf("[panel] remote agent apply to %s skipped/failed: %v", peer.AgentAddr, err)
		}
	}

	replaced := false
	for i, existing := range cfg.Peers {
		if existing.NodeID == peer.NodeID {
			cfg.Peers[i] = peer
			replaced = true
			break
		}
	}
	if !replaced {
		cfg.Peers = append(cfg.Peers, peer)
	}

	if err := config.Save(cfgPath, cfg); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if _, err := s.hub.ReloadFromDisk(); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":             true,
		"node_id":        peer.NodeID,
		"transport":      peer.Transport,
		"remote_applied": remoteApplied,
	})
}

func (s *Server) handleHubPeerRemove(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || s.hub == nil {
		writeError(w, http.StatusBadRequest, "invalid request")
		return
	}
	var req struct {
		NodeID string `json:"node_id"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	cfgPath := s.hub.ConfigPath()
	cfg, err := config.Load(cfgPath)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	kept := make([]config.PeerConfig, 0, len(cfg.Peers))
	for _, p := range cfg.Peers {
		if p.NodeID != req.NodeID {
			kept = append(kept, p)
		}
	}
	cfg.Peers = kept
	if err := config.Save(cfgPath, cfg); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	_, _ = s.hub.ReloadFromDisk()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleHubRouteSave(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || s.hub == nil {
		writeError(w, http.StatusBadRequest, "invalid request")
		return
	}
	var req struct {
		Name     string   `json:"name"`
		Nodes    []string `json:"nodes"`
		Strategy string   `json:"strategy"`
		Protocol string   `json:"protocol"`
		BindIP   string   `json:"bind_ip"`
		Ports    []string `json:"ports"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16384)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	cfgPath := s.hub.ConfigPath()
	cfg, err := config.Load(cfgPath)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	route := config.RouteConfig{
		Name:     strings.TrimSpace(req.Name),
		Strategy: strings.TrimSpace(req.Strategy),
		Protocol: strings.TrimSpace(req.Protocol),
		BindIP:   strings.TrimSpace(req.BindIP),
		Ports:    cleanList(req.Ports),
	}
	nodes := cleanList(req.Nodes)
	if len(nodes) == 1 {
		route.Node = nodes[0]
	} else {
		route.Nodes = nodes
	}

	replaced := false
	for i, existing := range cfg.Routes {
		if existing.Name == route.Name {
			cfg.Routes[i] = route
			replaced = true
			break
		}
	}
	if !replaced {
		cfg.Routes = append(cfg.Routes, route)
	}

	if err := config.Save(cfgPath, cfg); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	count, err := s.hub.ReloadFromDisk()
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "listeners": count})
}

func (s *Server) handleHubRouteRemove(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || s.hub == nil {
		writeError(w, http.StatusBadRequest, "invalid request")
		return
	}
	var req struct {
		Name string `json:"name"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	cfgPath := s.hub.ConfigPath()
	cfg, err := config.Load(cfgPath)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	kept := make([]config.RouteConfig, 0, len(cfg.Routes))
	for _, rt := range cfg.Routes {
		if rt.Name != req.Name {
			kept = append(kept, rt)
		}
	}
	cfg.Routes = kept
	if err := config.Save(cfgPath, cfg); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	_, _ = s.hub.ReloadFromDisk()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// ---------- Node (Foreign) Panel & Agent Handlers ----------

func (s *Server) handleNodeOverview(w http.ResponseWriter, _ *http.Request) {
	if s.node == nil {
		writeError(w, http.StatusBadRequest, "not running in node mode")
		return
	}
	writeJSON(w, http.StatusOK, s.node.Snapshot())
}

func (s *Server) handleNodeSwitch(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || s.node == nil {
		writeError(w, http.StatusBadRequest, "invalid request")
		return
	}
	var req struct {
		Port      int    `json:"port"`
		Transport string `json:"transport"`
		SNI       string `json:"sni"`
		WSPath    string `json:"ws_path"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if err := s.node.SwitchPortTransport(req.Port, req.Transport, req.SNI, req.WSPath, true); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "snapshot": s.node.Snapshot()})
}

func (s *Server) handleNodeListenerAdd(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || s.node == nil {
		writeError(w, http.StatusBadRequest, "invalid request")
		return
	}
	var req struct {
		ID        string `json:"id"`
		Port      int    `json:"port"`
		Transport string `json:"transport"`
		SNI       string `json:"sni"`
		WSPath    string `json:"ws_path"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	ex, err := s.node.AddExtraListener(req.ID, req.Port, req.Transport, req.SNI, req.WSPath)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "listener": ex, "snapshot": s.node.Snapshot()})
}

func (s *Server) handleNodeListenerRemove(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || s.node == nil {
		writeError(w, http.StatusBadRequest, "invalid request")
		return
	}
	var req struct {
		Port int `json:"port"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if err := s.node.RemoveExtraListener(req.Port); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "snapshot": s.node.Snapshot()})
}

func (s *Server) requireAgentHMAC(next func(http.ResponseWriter, *http.Request, []byte)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.node == nil {
			writeError(w, http.StatusNotFound, "agent API only runs on foreign nodes")
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, 16384))
		if err != nil {
			writeError(w, http.StatusBadRequest, "read body failed")
			return
		}
		if err := tpcrypto.VerifyAgentRequest(
			s.node.Token(),
			r.Header.Get("X-TP-Timestamp"),
			r.Header.Get("X-TP-Signature"),
			body,
		); err != nil {
			writeError(w, http.StatusUnauthorized, err.Error())
			return
		}
		next(w, r, body)
	}
}

func (s *Server) handleAgentPing(w http.ResponseWriter, _ *http.Request, _ []byte) {
	snap := s.node.Snapshot()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"node_id":   snap.NodeID,
		"transport": snap.Transport,
	})
}

func (s *Server) handleAgentProbe(w http.ResponseWriter, _ *http.Request, body []byte) {
	var req struct {
		Port      int    `json:"port"`
		Transport string `json:"transport"`
		SNI       string `json:"sni"`
		WSPath    string `json:"ws_path"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if err := s.node.SwitchPortTransport(req.Port, req.Transport, req.SNI, req.WSPath, false); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "port": req.Port, "transport": req.Transport})
}

func (s *Server) handleAgentApply(w http.ResponseWriter, _ *http.Request, body []byte) {
	var req struct {
		Port      int    `json:"port"`
		Transport string `json:"transport"`
		SNI       string `json:"sni"`
		WSPath    string `json:"ws_path"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if err := s.node.SwitchPortTransport(req.Port, req.Transport, req.SNI, req.WSPath, true); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "port": req.Port, "transport": req.Transport})
}

func (s *Server) handleAgentRestore(w http.ResponseWriter, _ *http.Request, body []byte) {
	var req struct {
		Port int `json:"port"`
	}
	if len(body) > 0 {
		_ = json.Unmarshal(body, &req)
	}
	if err := s.node.RestorePortTransport(req.Port); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleAgentKernelApply(w http.ResponseWriter, _ *http.Request, body []byte) {
	var req struct {
		Tunnel  config.KernelTunnelConfig `json:"tunnel"`
		Persist bool                      `json:"persist"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if err := s.node.ApplyKernelTunnel(req.Tunnel, req.Persist); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "slot": req.Tunnel.Slot, "method": req.Tunnel.Method})
}

func (s *Server) handleAgentKernelRemove(w http.ResponseWriter, _ *http.Request, body []byte) {
	var req struct {
		Slot    int  `json:"slot"`
		FOUPort int  `json:"fou_port"`
		Persist bool `json:"persist"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if err := s.node.RemoveKernelTunnel(req.Slot, req.FOUPort, req.Persist); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// ---------- Hub (Iran) Kernel Direct Tunnel Handlers (GRE / IPIP / FOU-GRE / GUE-IPIP) ----------

func (s *Server) detectLocalIPv4For(remoteHost string) string {
	if ip := net.ParseIP(strings.TrimSpace(s.panelCfg.PublicIP)).To4(); ip != nil {
		return ip.String()
	}
	conn, err := net.DialTimeout("udp4", net.JoinHostPort(remoteHost, "80"), 2*time.Second)
	if err == nil {
		defer conn.Close()
		if ua, ok := conn.LocalAddr().(*net.UDPAddr); ok && ua.IP.To4() != nil {
			return ua.IP.To4().String()
		}
	}
	return ""
}

func (s *Server) handleHubKernelList(w http.ResponseWriter, r *http.Request) {
	if s.hub == nil {
		writeError(w, http.StatusBadRequest, "not running in hub mode")
		return
	}
	list := s.hub.KernelTunnels()
	out := make([]kernel.TunnelStatus, len(list))
	var wg sync.WaitGroup
	for i, kt := range list {
		wg.Add(1)
		go func(idx int, cfg config.KernelTunnelConfig) {
			defer wg.Done()
			locIP, peerIP := kernel.TunnelIPs(cfg.Slot, "iran")
			ok, rtt, errMsg := kernel.PingPeer(r.Context(), cfg.Slot, "iran")
			out[idx] = kernel.TunnelStatus{
				KernelTunnelConfig: cfg,
				Interface:          kernel.InterfaceName(cfg.Slot),
				TunnelIP:           locIP,
				PeerIP:             peerIP,
				Online:             ok,
				RTTMs:              rtt,
				Error:              errMsg,
			}
		}(i, kt)
	}
	wg.Wait()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "tunnels": out})
}

func (s *Server) handleHubKernelProbe(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || s.hub == nil {
		writeError(w, http.StatusBadRequest, "invalid request")
		return
	}
	var req struct {
		PairingCode string `json:"pairing_code"`
		NodeID      string `json:"node_id"`
		LocalIP     string `json:"local_ip"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16384)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	payload, err := s.resolveBenchmarkPayload(req.PairingCode, req.NodeID, "")
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	iranIP := strings.TrimSpace(req.LocalIP)
	if iranIP == "" {
		iranIP = s.detectLocalIPv4For(payload.Host)
	}
	if net.ParseIP(iranIP).To4() == nil {
		writeError(w, http.StatusBadRequest, "cannot detect Iran IPv4; please enter local_ip")
		return
	}

	results := RunKernelBenchmark(r.Context(), iranIP, payload)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"iran_ip": iranIP,
		"host":    payload.Host,
		"results": results,
	})
}

func (s *Server) handleHubKernelApply(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || s.hub == nil {
		writeError(w, http.StatusBadRequest, "invalid request")
		return
	}
	var req struct {
		PairingCode string   `json:"pairing_code"`
		NodeID      string   `json:"node_id"`
		ID          string   `json:"id"`
		Method      string   `json:"method"`
		Protocol    string   `json:"protocol"`
		Ports       []string `json:"ports"`
		LocalIP     string   `json:"local_ip"`
		MTU         int      `json:"mtu"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16384)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	method := strings.ToLower(strings.TrimSpace(req.Method))
	if method == "" {
		method = "gre"
	}
	if !config.IsValidKernelMethod(method) {
		writeError(w, http.StatusBadRequest, "invalid kernel method (expected gre, ipip, fou-gre, or gue-ipip)")
		return
	}
	payload, err := s.resolveBenchmarkPayload(req.PairingCode, req.NodeID, "")
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	iranIP := strings.TrimSpace(req.LocalIP)
	if iranIP == "" {
		iranIP = s.detectLocalIPv4For(payload.Host)
	}
	if net.ParseIP(iranIP).To4() == nil {
		writeError(w, http.StatusBadRequest, "cannot detect valid Iran IPv4 address")
		return
	}

	cfgPath := s.hub.ConfigPath()
	cfg, err := config.Load(cfgPath)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	id := strings.TrimSpace(req.ID)
	if id == "" {
		id = fmt.Sprintf("%s-%s", method, payload.NodeID)
	}
	slot := 0
	usedSlots := make(map[int]bool)
	for _, existing := range cfg.KernelTunnels {
		usedSlots[existing.Slot] = true
		if existing.ID == id {
			slot = existing.Slot
		}
	}
	if slot == 0 {
		// Derive starting slot offset from Iran IP so two different Iran servers connecting via GRE/IPIP
		// to the SAME Foreign server automatically pick non-overlapping slots (e.g. tpk73 vs tpk141)!
		ipSum := sha256.Sum256([]byte("tp-slot-base:" + iranIP))
		base := 1 + int(ipSum[0])%200
		for offset := 0; offset < 240; offset++ {
			cand := ((base - 1 + offset) % 240) + 1
			if !usedSlots[cand] {
				slot = cand
				break
			}
		}
	}
	if slot == 0 {
		writeError(w, http.StatusBadRequest, "no free kernel tunnel slots available")
		return
	}

	fouPort := kernel.DefaultFOUPort(slot)
	mtu := req.MTU
	if mtu < 1200 || mtu > 1500 {
		mtu = kernel.DefaultMTU(method)
	}
	proto := strings.ToLower(strings.TrimSpace(req.Protocol))
	if proto == "" {
		proto = "both"
	}
	ports := cleanList(req.Ports)

	agentAddr := ""
	if payload.AgentPort > 0 {
		agentAddr = net.JoinHostPort(payload.Host, strconv.Itoa(payload.AgentPort))
	}

	greKey := kernel.DeriveGREKey(payload.Token, slot)

	// 1. Configure Foreign side automatically via authenticated Agent API
	foreignApplied := false
	if agentAddr != "" {
		foreignCfg := config.KernelTunnelConfig{
			ID:       id,
			Method:   method,
			Role:     "foreign",
			Slot:     slot,
			LocalIP:  payload.Host,
			RemoteIP: iranIP,
			Token:    payload.Token,
			GREKey:   greKey,
			FOUPort:  fouPort,
			MTU:      mtu,
		}
		fBody, _ := json.Marshal(map[string]any{"tunnel": foreignCfg, "persist": true})
		if err := callForeignAgent(r.Context(), agentAddr, payload.Token, "/api/agent/kernel/apply", fBody); err != nil {
			writeError(w, http.StatusBadGateway, "foreign kernel setup failed: "+err.Error())
			return
		}
		foreignApplied = true
	}

	// 2. Configure Iran side locally
	iranCfg := config.KernelTunnelConfig{
		ID:        id,
		Method:    method,
		Role:      "iran",
		Slot:      slot,
		LocalIP:   iranIP,
		RemoteIP:  payload.Host,
		AgentAddr: agentAddr,
		Token:     payload.Token,
		GREKey:    greKey,
		FOUPort:   fouPort,
		MTU:       mtu,
		Protocol:  proto,
		Ports:     ports,
	}
	if err := kernel.Apply(iranCfg); err != nil {
		writeError(w, http.StatusInternalServerError, "iran kernel setup failed: "+err.Error())
		return
	}

	// 3. Persist to hub config.yaml and reload
	replaced := false
	for i, existing := range cfg.KernelTunnels {
		if existing.ID == id || existing.Slot == slot {
			cfg.KernelTunnels[i] = iranCfg
			replaced = true
			break
		}
	}
	if !replaced {
		cfg.KernelTunnels = append(cfg.KernelTunnels, iranCfg)
	}
	if err := config.Save(cfgPath, cfg); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	_, _ = s.hub.ReloadFromDisk()

	// 4. Verify live end-to-end ICMP ping through the newly created kernel tunnel!
	online, rtt, pingErr := kernel.PingPeer(r.Context(), slot, "iran")
	locIP, peerIP := kernel.TunnelIPs(slot, "iran")

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":              true,
		"foreign_applied": foreignApplied,
		"status": kernel.TunnelStatus{
			KernelTunnelConfig: iranCfg,
			Interface:          kernel.InterfaceName(slot),
			TunnelIP:           locIP,
			PeerIP:             peerIP,
			Online:             online,
			RTTMs:              rtt,
			Error:              pingErr,
		},
	})
}

func (s *Server) handleHubKernelUpdate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || s.hub == nil {
		writeError(w, http.StatusBadRequest, "invalid request")
		return
	}
	var req struct {
		ID       string   `json:"id"`
		Slot     int      `json:"slot"`
		Protocol string   `json:"protocol"`
		Ports    []string `json:"ports"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	cfgPath := s.hub.ConfigPath()
	cfg, err := config.Load(cfgPath)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	idx := -1
	for i, kt := range cfg.KernelTunnels {
		if (req.ID != "" && kt.ID == req.ID) || (req.Slot > 0 && kt.Slot == req.Slot) {
			idx = i
			break
		}
	}
	if idx < 0 {
		writeError(w, http.StatusNotFound, "kernel tunnel not found")
		return
	}

	updated := cfg.KernelTunnels[idx]
	if p := strings.ToLower(strings.TrimSpace(req.Protocol)); p == "tcp" || p == "udp" || p == "both" {
		updated.Protocol = p
	}
	updated.Ports = cleanList(req.Ports)

	if err := kernel.Apply(updated); err != nil {
		writeError(w, http.StatusInternalServerError, "update kernel tunnel failed: "+err.Error())
		return
	}
	cfg.KernelTunnels[idx] = updated
	if err := config.Save(cfgPath, cfg); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	_, _ = s.hub.ReloadFromDisk()

	online, rtt, pingErr := kernel.PingPeer(r.Context(), updated.Slot, "iran")
	locIP, peerIP := kernel.TunnelIPs(updated.Slot, "iran")
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true,
		"status": kernel.TunnelStatus{
			KernelTunnelConfig: updated,
			Interface:          kernel.InterfaceName(updated.Slot),
			TunnelIP:           locIP,
			PeerIP:             peerIP,
			Online:             online,
			RTTMs:              rtt,
			Error:              pingErr,
		},
	})
}

func (s *Server) handleHubKernelRemove(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || s.hub == nil {
		writeError(w, http.StatusBadRequest, "invalid request")
		return
	}
	var req struct {
		ID   string `json:"id"`
		Slot int    `json:"slot"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	cfgPath := s.hub.ConfigPath()
	cfg, err := config.Load(cfgPath)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	var kept []config.KernelTunnelConfig
	for _, kt := range cfg.KernelTunnels {
		if (req.ID != "" && kt.ID == req.ID) || (req.Slot > 0 && kt.Slot == req.Slot) {
			_ = kernel.Remove(kt.Slot, kt.FOUPort)
			if kt.AgentAddr != "" && kt.Token != "" {
				delBody, _ := json.Marshal(map[string]any{"slot": kt.Slot, "fou_port": kt.FOUPort, "persist": true})
				_ = callForeignAgent(r.Context(), kt.AgentAddr, kt.Token, "/api/agent/kernel/remove", delBody)
			}
			continue
		}
		kept = append(kept, kt)
	}
	cfg.KernelTunnels = kept
	if err := config.Save(cfgPath, cfg); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	_, _ = s.hub.ReloadFromDisk()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{"ok": false, "error": msg})
}

func cleanList(in []string) []string {
	out := make([]string, 0, len(in))
	for _, item := range in {
		for _, part := range strings.Split(item, ",") {
			part = strings.TrimSpace(part)
			if part != "" {
				out = append(out, part)
			}
		}
	}
	return out
}
