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
	mux.HandleFunc("/api/hub/connect", s.requireAuth(s.handleHubConnect))
	mux.HandleFunc("/api/hub/peer/remove", s.requireAuth(s.handleHubPeerRemove))
	mux.HandleFunc("/api/hub/route/save", s.requireAuth(s.handleHubRouteSave))
	mux.HandleFunc("/api/hub/route/remove", s.requireAuth(s.handleHubRouteRemove))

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
	a := s.loginFails[ip]
	a.count++
	if a.count >= 5 {
		a.until = time.Now().Add(time.Minute)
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

func (s *Server) handleHubBenchmark(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || s.hub == nil {
		writeError(w, http.StatusBadRequest, "invalid request")
		return
	}
	var req struct {
		PairingCode string `json:"pairing_code"`
		NodeID      string `json:"node_id"`
		SNI         string `json:"sni"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16384)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}

	var payload protocol.PairingPayload
	if strings.TrimSpace(req.PairingCode) != "" {
		var err error
		payload, err = protocol.DecodePairingCode(req.PairingCode)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	} else if strings.TrimSpace(req.NodeID) != "" {
		// Re-benchmark an already-connected direct peer!
		peers, _ := s.hub.PeersAndRoutes()
		found := false
		for _, p := range peers {
			if p.NodeID == req.NodeID {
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
			writeError(w, http.StatusNotFound, "peer not found")
			return
		}
	} else {
		writeError(w, http.StatusBadRequest, "pairing_code or node_id is required")
		return
	}

	if strings.TrimSpace(req.SNI) != "" {
		payload.SNI = strings.TrimSpace(req.SNI)
	}

	results, agentUsed := RunBenchmark(r.Context(), payload)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"agent_used": agentUsed,
		"node_id":    payload.NodeID,
		"host":       payload.Host,
		"port":       payload.Port,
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
