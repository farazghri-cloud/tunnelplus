package transport

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"time"

	"github.com/farazghri-cloud/tunnelplus/internal/config"
	tpcrypto "github.com/farazghri-cloud/tunnelplus/internal/crypto"
	"github.com/farazghri-cloud/tunnelplus/internal/protocol"
	"github.com/gorilla/websocket"
	"github.com/hashicorp/yamux"
	"github.com/xtaci/smux"
)

type wssServer struct {
	cfg       *config.Config
	allow     AllowFunc
	onSession SessionHandler
	useSmux   bool
	ln        net.Listener
	httpSrv   *http.Server
	upgrader  websocket.Upgrader
}

func newWSSServer(cfg *config.Config, cert tls.Certificate, allow AllowFunc, onSession SessionHandler, useSmux bool) (*wssServer, error) {
	rawLn, err := listenTunedTCP(cfg.Listen)
	if err != nil {
		return nil, fmt.Errorf("wss listen %s: %w", cfg.Listen, err)
	}
	tlsCfg := tpcrypto.BuildHubTLSConfig(cert, []string{"http/1.1"})
	tlsLn := tls.NewListener(rawLn, tlsCfg)

	s := &wssServer{
		cfg:       cfg,
		allow:     allow,
		onSession: onSession,
		useSmux:   useSmux,
		ln:        tlsLn,
		upgrader: websocket.Upgrader{
			ReadBufferSize:  64 * 1024,
			WriteBufferSize: 64 * 1024,
			WriteBufferPool: wsWriteBufPool,
			CheckOrigin:     func(_ *http.Request) bool { return true },
		},
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleHTTP)

	s.httpSrv = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	return s, nil
}

func (s *wssServer) Addr() string {
	return s.ln.Addr().String()
}

func (s *wssServer) Serve(ctx context.Context) error {
	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = s.httpSrv.Shutdown(shutCtx)
	}()

	err := s.httpSrv.Serve(s.ln)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func (s *wssServer) Close() error {
	return s.httpSrv.Close()
}

func (s *wssServer) handleHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != s.cfg.WSPath || !websocket.IsWebSocketUpgrade(r) {
		s.serveDecoy(w, r)
		return
	}

	ws, err := s.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}

	conn := newWSConn(ws)
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	info, rejectCode, err := protocol.ReadAndVerifyHandshake(conn, s.cfg.Token)
	if err != nil {
		_ = protocol.WriteHandshakeReply(conn, rejectCode)
		_ = conn.Close()
		log.Printf("[hub/wss] rejected connection from %s: %v", r.RemoteAddr, err)
		return
	}
	if !isNodeAllowed(s.allow, info.NodeID) {
		_ = protocol.WriteHandshakeReply(conn, protocol.HandshakeErrDeny)
		_ = conn.Close()
		log.Printf("[hub/wss] denied unlisted node %q from %s", info.NodeID, r.RemoteAddr)
		return
	}
	if err := protocol.WriteHandshakeReply(conn, protocol.HandshakeOK); err != nil {
		_ = conn.Close()
		return
	}
	_ = conn.SetDeadline(time.Time{})

	if s.useSmux {
		sm, err := smux.Server(conn, defaultSmuxConfig())
		if err != nil {
			_ = conn.Close()
			log.Printf("[hub/utls-wss] smux server init failed for %s: %v", info.NodeID, err)
			return
		}
		s.onSession(AcceptedSession{
			Info:    info,
			Session: &smuxSession{sess: sm},
		})
		return
	}

	ym, err := yamux.Server(conn, defaultYamuxConfig())
	if err != nil {
		_ = conn.Close()
		log.Printf("[hub/wss] yamux server init failed for %s: %v", info.NodeID, err)
		return
	}

	s.onSession(AcceptedSession{
		Info:    info,
		Session: &yamuxSession{sess: ym},
	})
}

func (s *wssServer) serveDecoy(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Server", "nginx/1.24.0")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if !s.cfg.Decoy.Enabled {
		http.NotFound(w, r)
		return
	}
	status := s.cfg.Decoy.StatusCode
	if status == 0 {
		status = http.StatusOK
	}
	w.WriteHeader(status)
	_, _ = w.Write([]byte(s.cfg.Decoy.Body))
}

func dialWSS(ctx context.Context, cfg *config.Config, poolSlot uint16) (MuxSession, error) {
	tlsCfg := tpcrypto.BuildNodeTLSConfig(cfg.TLS, []string{"http/1.1"})
	dialer := &websocket.Dialer{
		NetDialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
			nd := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 15 * time.Second}
			c, err := nd.DialContext(dctx, network, addr)
			if err == nil {
				tuneTCPConn(c)
			}
			return c, err
		},
		TLSClientConfig:  tlsCfg,
		HandshakeTimeout: 12 * time.Second,
		ReadBufferSize:   64 * 1024,
		WriteBufferSize:  64 * 1024,
		WriteBufferPool:  wsWriteBufPool,
	}

	headers := http.Header{}
	headers.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36")
	if cfg.TLS.SNI != "" {
		headers.Set("Host", cfg.TLS.SNI)
	}

	urlStr := fmt.Sprintf("wss://%s%s", cfg.HubAddr, cfg.WSPath)
	ws, _, err := dialer.DialContext(ctx, urlStr, headers)
	if err != nil {
		return nil, fmt.Errorf("wss dial %s: %w", cfg.HubAddr, err)
	}

	conn := newWSConn(ws)
	stopWatch := context.AfterFunc(ctx, func() { _ = conn.Close() })
	_ = conn.SetDeadline(handshakeDeadline(ctx, 10*time.Second))
	if err := protocol.WriteHandshake(conn, cfg.Token, cfg.NodeID, poolSlot); err != nil {
		stopWatch()
		_ = conn.Close()
		return nil, fmt.Errorf("wss handshake write: %w", err)
	}
	caps, err := protocol.ReadHandshakeReplyCaps(conn)
	stopWatch()
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})

	ym, err := yamux.Client(conn, defaultYamuxConfig())
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("wss yamux client: %w", err)
	}
	return &yamuxSession{sess: ym, fastOpen: caps&protocol.HandshakeCapFastOpen != 0}, nil
}
