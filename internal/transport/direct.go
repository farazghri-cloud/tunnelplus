package transport

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/farazghri-cloud/tunnelplus/internal/config"
	tpcrypto "github.com/farazghri-cloud/tunnelplus/internal/crypto"
	"github.com/farazghri-cloud/tunnelplus/internal/protocol"
	"github.com/gorilla/websocket"
)

const (
	directStandbyMaxAge     = 15 * time.Second
	directStandbyRefreshInt = 12 * time.Second
)

// directPoolServer serves non-muxed 1-to-1 direct transports (utls-wss-direct, utls-direct,
// tcp-direct, raw-direct). Every user stream gets its own independent TCP socket — eliminating
// TCP-over-TCP Head-of-Line blocking and bypassing per-flow ISP throttling.
type directPoolServer struct {
	cfg       *config.Config
	allow     AllowFunc
	onSession SessionHandler

	rawLn    net.Listener
	tlsCfg   *tls.Config
	httpSrv  *http.Server
	upgrader websocket.Upgrader

	mu       sync.Mutex
	closed   bool
	sessions map[string]*directServerSession
}

func newDirectPoolServer(cfg *config.Config, cert tls.Certificate, allow AllowFunc, onSession SessionHandler) (*directPoolServer, error) {
	// Use listenStreamTCP (no fixed SO_SNDBUF/SO_RCVBUF) so Linux BBR auto-tuning stays active across thousands of 1-to-1 sockets.
	rawLn, err := listenStreamTCP(cfg.Listen)
	if err != nil {
		return nil, fmt.Errorf("%s listen %s: %w", cfg.Transport, cfg.Listen, err)
	}

	s := &directPoolServer{
		cfg:       cfg,
		allow:     allow,
		onSession: onSession,
		rawLn:     rawLn,
		sessions:  make(map[string]*directServerSession),
	}

	switch cfg.Transport {
	case config.TransportUTLSWSSDirect:
		s.tlsCfg = tpcrypto.BuildHubTLSConfig(cert, []string{"http/1.1"})
		s.rawLn = tls.NewListener(rawLn, s.tlsCfg)
		s.upgrader = websocket.Upgrader{
			ReadBufferSize:  16 * 1024,
			WriteBufferSize: 16 * 1024,
			WriteBufferPool: wsWriteBufPool,
			CheckOrigin:     func(_ *http.Request) bool { return true },
		}
		mux := http.NewServeMux()
		mux.HandleFunc("/", s.handleWSSHTTP)
		s.httpSrv = &http.Server{
			Handler:           mux,
			ReadHeaderTimeout: 10 * time.Second,
			IdleTimeout:       60 * time.Second,
		}
	case config.TransportWSDirect:
		// Plain HTTP/1.1 WebSocket + Zero-Alloc AES-256-GCM (NO TLS handshake — bypasses TLS-blocking Iran ISPs!)
		s.upgrader = websocket.Upgrader{
			ReadBufferSize:  16 * 1024,
			WriteBufferSize: 16 * 1024,
			WriteBufferPool: wsWriteBufPool,
			CheckOrigin:     func(_ *http.Request) bool { return true },
		}
		mux := http.NewServeMux()
		mux.HandleFunc("/", s.handleWSSHTTP)
		s.httpSrv = &http.Server{
			Handler:           mux,
			ReadHeaderTimeout: 10 * time.Second,
			IdleTimeout:       60 * time.Second,
		}
	case config.TransportUTLSDirect, config.TransportTLSFrag:
		s.tlsCfg = tpcrypto.BuildHubTLSConfig(cert, []string{"http/1.1"})
	case config.TransportTCPDirect, config.TransportRawDirect, config.TransportTCPStealth, config.TransportFakeTLS:
		// Raw TCP listener (AES-256-GCM, Stealth, FakeTLS, or HMAC + zero-copy splice)
	default:
		_ = rawLn.Close()
		return nil, fmt.Errorf("unsupported direct-pool transport: %s", cfg.Transport)
	}

	return s, nil
}

func (s *directPoolServer) Addr() string {
	return s.rawLn.Addr().String()
}

func (s *directPoolServer) Serve(ctx context.Context) error {
	if s.httpSrv != nil {
		go func() {
			<-ctx.Done()
			shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_ = s.httpSrv.Shutdown(shutCtx)
			s.closeAllSessions()
		}()
		err := s.httpSrv.Serve(s.rawLn)
		s.closeAllSessions()
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}

	go func() {
		<-ctx.Done()
		_ = s.rawLn.Close()
		s.closeAllSessions()
	}()

	for {
		rawConn, err := s.rawLn.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				s.closeAllSessions()
				return nil
			}
			log.Printf("[hub/%s] accept error: %v", s.cfg.Transport, err)
			continue
		}
		go s.handleRawConn(ctx, rawConn)
	}
}

func (s *directPoolServer) Close() error {
	s.closeAllSessions()
	if s.httpSrv != nil {
		return s.httpSrv.Close()
	}
	return s.rawLn.Close()
}

func (s *directPoolServer) closeAllSessions() {
	s.mu.Lock()
	s.closed = true
	toClose := make([]*directServerSession, 0, len(s.sessions))
	for k, sess := range s.sessions {
		toClose = append(toClose, sess)
		delete(s.sessions, k)
	}
	s.mu.Unlock()
	for _, sess := range toClose {
		_ = sess.Close()
	}
}

func (s *directPoolServer) handleWSSHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != s.cfg.WSPath || !websocket.IsWebSocketUpgrade(r) {
		s.serveDecoy(w, r)
		return
	}
	ws, err := s.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	var conn net.Conn = newWSConn(ws)
	if s.cfg.Transport == config.TransportWSDirect {
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		encConn, aerr := newAEADConn(conn, s.cfg.Token, true)
		if aerr != nil {
			_ = conn.Close()
			return
		}
		conn = encConn
	}
	s.finishHandshakeAndDispatch(conn, r.RemoteAddr)
}

func (s *directPoolServer) serveDecoy(w http.ResponseWriter, r *http.Request) {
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

func (s *directPoolServer) handleRawConn(ctx context.Context, rawConn net.Conn) {
	remote := rawConn.RemoteAddr().String()

	switch s.cfg.Transport {
	case config.TransportUTLSDirect, config.TransportTLSFrag:
		tlsConn := tls.Server(rawConn, s.tlsCfg)
		hsCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		err := tlsConn.HandshakeContext(hsCtx)
		cancel()
		if err != nil {
			_ = tlsConn.Close()
			return
		}
		pConn := newPeekConn(tlsConn)
		_ = pConn.SetDeadline(time.Now().Add(8 * time.Second))
		magic, err := pConn.br.Peek(4)
		if err != nil {
			_ = pConn.Close()
			return
		}
		if string(magic) != protocol.MagicBytes {
			writeRawHTTPDecoy(pConn, s.cfg.Decoy)
			_ = pConn.Close()
			return
		}
		s.finishHandshakeAndDispatch(pConn, remote)

	case config.TransportTCPDirect:
		_ = rawConn.SetDeadline(time.Now().Add(10 * time.Second))
		encConn, err := newAEADConn(rawConn, s.cfg.Token, true)
		if err != nil {
			_ = rawConn.Close()
			return
		}
		s.finishHandshakeAndDispatch(encConn, remote)

	case config.TransportTCPStealth:
		_ = rawConn.SetDeadline(time.Now().Add(10 * time.Second))
		stConn, err := newStealthConn(rawConn, s.cfg.Token, true)
		if err != nil {
			_ = rawConn.Close()
			return
		}
		s.finishHandshakeAndDispatch(stConn, remote)

	case config.TransportFakeTLS:
		_ = rawConn.SetDeadline(time.Now().Add(10 * time.Second))
		ftConn, err := newFakeTLSConn(rawConn, s.cfg.Token, s.cfg.TLS.SNI, true)
		if err != nil {
			_ = rawConn.Close()
			return
		}
		s.finishHandshakeAndDispatch(ftConn, remote)

	case config.TransportRawDirect:
		pConn := newPeekConn(rawConn)
		_ = pConn.SetDeadline(time.Now().Add(8 * time.Second))
		magic, err := pConn.br.Peek(4)
		if err != nil {
			_ = pConn.Close()
			return
		}
		if string(magic) != protocol.MagicBytes {
			writeRawHTTPDecoy(pConn, s.cfg.Decoy)
			_ = pConn.Close()
			return
		}
		s.finishHandshakeAndDispatch(pConn, remote)
	}
}

func (s *directPoolServer) finishHandshakeAndDispatch(conn net.Conn, remote string) {
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	info, rejectCode, err := protocol.ReadAndVerifyHandshake(conn, s.cfg.Token)
	if err != nil {
		_ = protocol.WriteHandshakeReply(conn, rejectCode)
		_ = conn.Close()
		log.Printf("[hub/%s] rejected connection from %s: %v", s.cfg.Transport, remote, err)
		return
	}
	if !isNodeAllowed(s.allow, info.NodeID) {
		_ = protocol.WriteHandshakeReply(conn, protocol.HandshakeErrDeny)
		_ = conn.Close()
		log.Printf("[hub/%s] denied unlisted node %q from %s", s.cfg.Transport, info.NodeID, remote)
		return
	}
	if err := protocol.WriteHandshakeReply(conn, protocol.HandshakeOK); err != nil {
		_ = conn.Close()
		return
	}
	_ = conn.SetDeadline(time.Time{})

	key := fmt.Sprintf("%s#%d", info.NodeID, info.PoolSlot)
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = conn.Close()
		return
	}
	sess, exists := s.sessions[key]
	if !exists || sess.IsClosed() {
		sess = newDirectServerSession(conn.RemoteAddr())
		s.sessions[key] = sess
		s.mu.Unlock()
		s.onSession(AcceptedSession{
			Info:    info,
			Session: sess,
		})
	} else {
		s.mu.Unlock()
	}

	sess.push(conn)
}

// directServerSession delivers each incoming 1-to-1 TCP/TLS/WSS connection directly as a stream
// to Node.serveSession without any multiplexing layer.
type directServerSession struct {
	remoteAddr net.Addr
	acceptCh   chan net.Conn
	doneCh     chan struct{}
	mu         sync.Mutex
	closed     bool
}

func newDirectServerSession(remoteAddr net.Addr) *directServerSession {
	return &directServerSession{
		remoteAddr: remoteAddr,
		acceptCh:   make(chan net.Conn, 256),
		doneCh:     make(chan struct{}),
	}
}

func (s *directServerSession) push(c net.Conn) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = c.Close()
		return
	}
	select {
	case s.acceptCh <- c:
		s.mu.Unlock()
		return
	default:
	}
	s.mu.Unlock()

	// Brief wait if acceptCh is momentarily full under a huge spike
	t := time.NewTimer(2 * time.Second)
	defer t.Stop()
	select {
	case s.acceptCh <- c:
	case <-s.doneCh:
		_ = c.Close()
	case <-t.C:
		_ = c.Close()
	}
}

func (s *directServerSession) OpenStream(_ context.Context) (net.Conn, error) {
	return nil, errors.New("direct-pool server session does not open outbound streams (use Direct Mode)")
}

func (s *directServerSession) AcceptStream(ctx context.Context) (net.Conn, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-s.doneCh:
		return nil, net.ErrClosed
	case c := <-s.acceptCh:
		return c, nil
	}
}

func (s *directServerSession) Done() <-chan struct{} { return s.doneCh }

func (s *directServerSession) IsClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

func (s *directServerSession) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	close(s.doneCh)
	for {
		select {
		case c := <-s.acceptCh:
			_ = c.Close()
		default:
			s.mu.Unlock()
			return nil
		}
	}
}

func (s *directServerSession) RemoteAddr() net.Addr { return s.remoteAddr }

// ---------- Client-side 1-to-1 Pre-Warmed Direct Pool ----------

type standbyConn struct {
	conn      net.Conn
	createdAt time.Time
}

type directClientSession struct {
	cfg        config.Config
	poolSlot   uint16
	fastOpen   bool
	remoteAddr net.Addr

	ctx      context.Context
	cancel   context.CancelFunc
	standby  chan standbyConn
	refillCh chan struct{}
	doneCh   chan struct{}

	mu     sync.Mutex
	closed bool
}

func dialDirectPool(ctx context.Context, cfg *config.Config, poolSlot uint16) (MuxSession, error) {
	firstConn, caps, err := dialOneDirectConn(ctx, cfg, poolSlot)
	if err != nil {
		return nil, err
	}

	sCtx, sCancel := context.WithCancel(context.Background())
	sess := &directClientSession{
		cfg:        *cfg,
		poolSlot:   poolSlot,
		fastOpen:   caps&protocol.HandshakeCapFastOpen != 0,
		remoteAddr: firstConn.RemoteAddr(),
		ctx:        sCtx,
		cancel:     sCancel,
		standby:    make(chan standbyConn, 2),
		refillCh:   make(chan struct{}, 1),
		doneCh:     make(chan struct{}),
	}
	sess.standby <- standbyConn{conn: firstConn, createdAt: time.Now()}
	go sess.refillLoop()
	return sess, nil
}

func (s *directClientSession) SupportsFastOpen() bool { return s.fastOpen }

func (s *directClientSession) OpenStream(ctx context.Context) (net.Conn, error) {
	if s.IsClosed() {
		return nil, net.ErrClosed
	}

	// 1. Pop a fresh pre-warmed standby connection in ~0.001ms (zero handshake delay!)
	for {
		select {
		case item := <-s.standby:
			if time.Since(item.createdAt) < directStandbyMaxAge {
				s.signalRefill()
				return item.conn, nil
			}
			_ = item.conn.Close()
		default:
			goto dialFresh
		}
	}

dialFresh:
	// 2. Standby pool temporarily empty under a burst: dial a fresh dedicated 1-to-1 connection immediately
	s.signalRefill()
	conn, _, err := dialOneDirectConn(ctx, &s.cfg, s.poolSlot)
	if err != nil {
		return nil, err
	}
	return conn, nil
}

func (s *directClientSession) AcceptStream(_ context.Context) (net.Conn, error) {
	return nil, errors.New("direct-pool client transports require Direct Mode (Iran -> Foreign)")
}

func (s *directClientSession) Done() <-chan struct{} { return s.doneCh }

func (s *directClientSession) IsClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

func (s *directClientSession) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	close(s.doneCh)
	s.cancel()
	for {
		select {
		case item := <-s.standby:
			_ = item.conn.Close()
		default:
			s.mu.Unlock()
			return nil
		}
	}
}

func (s *directClientSession) RemoteAddr() net.Addr { return s.remoteAddr }

func (s *directClientSession) signalRefill() {
	select {
	case s.refillCh <- struct{}{}:
	default:
	}
}

func (s *directClientSession) refillLoop() {
	ticker := time.NewTicker(directStandbyRefreshInt)
	defer ticker.Stop()

	consecFails := 0

	for {
		select {
		case <-s.ctx.Done():
			return
		case <-ticker.C:
			// Evict stale standby connections so no user ever hits a NAT/DPI-expired idle socket
			s.evictStaleStandby()
		case <-s.refillCh:
		}

		if s.ctx.Err() != nil {
			return
		}
		if len(s.standby) >= 1 {
			continue
		}

		dCtx, cancel := context.WithTimeout(s.ctx, 6*time.Second)
		conn, _, err := dialOneDirectConn(dCtx, &s.cfg, s.poolSlot)
		cancel()
		if err != nil {
			if s.ctx.Err() != nil {
				return
			}
			consecFails++
			if consecFails >= 3 {
				_ = s.Close()
				return
			}
			continue
		}
		consecFails = 0

		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			_ = conn.Close()
			return
		}
		select {
		case s.standby <- standbyConn{conn: conn, createdAt: time.Now()}:
		default:
			_ = conn.Close()
		}
		s.mu.Unlock()
	}
}

func (s *directClientSession) evictStaleStandby() {
	for i := 0; i < cap(s.standby); i++ {
		select {
		case item := <-s.standby:
			if time.Since(item.createdAt) < directStandbyMaxAge {
				s.mu.Lock()
				if s.closed {
					s.mu.Unlock()
					_ = item.conn.Close()
					return
				}
				select {
				case s.standby <- item:
				default:
					_ = item.conn.Close()
				}
				s.mu.Unlock()
				return
			}
			_ = item.conn.Close()
		default:
			return
		}
	}
}

func dialOneDirectConn(ctx context.Context, cfg *config.Config, poolSlot uint16) (net.Conn, byte, error) {
	var conn net.Conn
	var err error

	switch cfg.Transport {
	case config.TransportUTLSWSSDirect:
		dialer := &websocket.Dialer{
			NetDialTLSContext: func(dctx context.Context, _, addr string) (net.Conn, error) {
				return dialUTLSStreamConn(dctx, addr, cfg.TLS)
			},
			HandshakeTimeout: 10 * time.Second,
			ReadBufferSize:   16 * 1024,
			WriteBufferSize:  16 * 1024,
			WriteBufferPool:  wsWriteBufPool,
		}
		headers := http.Header{}
		headers.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
		if cfg.TLS.SNI != "" {
			headers.Set("Host", cfg.TLS.SNI)
		}
		urlStr := fmt.Sprintf("wss://%s%s", cfg.HubAddr, cfg.WSPath)
		ws, _, werr := dialer.DialContext(ctx, urlStr, headers)
		if werr != nil {
			return nil, 0, fmt.Errorf("utls-wss-direct dial %s: %w", cfg.HubAddr, werr)
		}
		conn = newWSConn(ws)

	case config.TransportWSDirect:
		dialer := &websocket.Dialer{
			NetDialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
				nd := &net.Dialer{Timeout: 8 * time.Second, KeepAlive: 15 * time.Second}
				c, derr := nd.DialContext(dctx, network, addr)
				if derr == nil {
					tuneStreamTCPConn(c)
				}
				return c, derr
			},
			HandshakeTimeout: 8 * time.Second,
			ReadBufferSize:   16 * 1024,
			WriteBufferSize:  16 * 1024,
			WriteBufferPool:  wsWriteBufPool,
		}
		headers := http.Header{}
		headers.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
		if cfg.TLS.SNI != "" {
			headers.Set("Host", cfg.TLS.SNI)
		}
		urlStr := fmt.Sprintf("ws://%s%s", cfg.HubAddr, cfg.WSPath)
		ws, _, werr := dialer.DialContext(ctx, urlStr, headers)
		if werr != nil {
			return nil, 0, fmt.Errorf("ws-direct dial %s: %w", cfg.HubAddr, werr)
		}
		wsC := newWSConn(ws)
		_ = wsC.SetDeadline(handshakeDeadline(ctx, 8*time.Second))
		encConn, aerr := newAEADConn(wsC, cfg.Token, false)
		if aerr != nil {
			_ = wsC.Close()
			return nil, 0, fmt.Errorf("ws-direct aead setup: %w", aerr)
		}
		conn = encConn

	case config.TransportUTLSDirect:
		conn, err = dialUTLSStreamConn(ctx, cfg.HubAddr, cfg.TLS)
		if err != nil {
			return nil, 0, err
		}

	case config.TransportTLSFrag:
		conn, err = dialUTLSFragStreamConn(ctx, cfg.HubAddr, cfg.TLS)
		if err != nil {
			return nil, 0, err
		}

	case config.TransportTCPStealth:
		nd := &net.Dialer{Timeout: 8 * time.Second, KeepAlive: 15 * time.Second}
		rawConn, derr := nd.DialContext(ctx, "tcp", cfg.HubAddr)
		if derr != nil {
			return nil, 0, fmt.Errorf("tcp-stealth dial %s: %w", cfg.HubAddr, derr)
		}
		tuneStreamTCPConn(rawConn)
		_ = rawConn.SetDeadline(handshakeDeadline(ctx, 10*time.Second))
		stConn, serr := newStealthConn(rawConn, cfg.Token, false)
		if serr != nil {
			_ = rawConn.Close()
			return nil, 0, fmt.Errorf("tcp-stealth setup: %w", serr)
		}
		conn = stConn

	case config.TransportFakeTLS:
		nd := &net.Dialer{Timeout: 8 * time.Second, KeepAlive: 15 * time.Second}
		rawConn, derr := nd.DialContext(ctx, "tcp", cfg.HubAddr)
		if derr != nil {
			return nil, 0, fmt.Errorf("faketls dial %s: %w", cfg.HubAddr, derr)
		}
		tuneStreamTCPConn(rawConn)
		_ = rawConn.SetDeadline(handshakeDeadline(ctx, 10*time.Second))
		ftConn, ferr := newFakeTLSConn(rawConn, cfg.Token, cfg.TLS.SNI, false)
		if ferr != nil {
			_ = rawConn.Close()
			return nil, 0, fmt.Errorf("faketls setup: %w", ferr)
		}
		conn = ftConn

	case config.TransportTCPDirect:
		nd := &net.Dialer{Timeout: 8 * time.Second, KeepAlive: 15 * time.Second}
		rawConn, derr := nd.DialContext(ctx, "tcp", cfg.HubAddr)
		if derr != nil {
			return nil, 0, fmt.Errorf("tcp-direct dial %s: %w", cfg.HubAddr, derr)
		}
		tuneStreamTCPConn(rawConn)
		_ = rawConn.SetDeadline(handshakeDeadline(ctx, 8*time.Second))
		encConn, aerr := newAEADConn(rawConn, cfg.Token, false)
		if aerr != nil {
			_ = rawConn.Close()
			return nil, 0, fmt.Errorf("tcp-direct aead setup: %w", aerr)
		}
		conn = encConn

	case config.TransportRawDirect:
		nd := &net.Dialer{Timeout: 8 * time.Second, KeepAlive: 15 * time.Second}
		rawConn, derr := nd.DialContext(ctx, "tcp", cfg.HubAddr)
		if derr != nil {
			return nil, 0, fmt.Errorf("raw-direct dial %s: %w", cfg.HubAddr, derr)
		}
		tuneStreamTCPConn(rawConn)
		conn = rawConn

	default:
		return nil, 0, fmt.Errorf("unsupported direct-pool transport: %s", cfg.Transport)
	}

	stopWatch := context.AfterFunc(ctx, func() { _ = conn.Close() })
	_ = conn.SetDeadline(handshakeDeadline(ctx, 8*time.Second))
	if err := protocol.WriteHandshake(conn, cfg.Token, cfg.NodeID, poolSlot); err != nil {
		stopWatch()
		_ = conn.Close()
		return nil, 0, fmt.Errorf("%s handshake write: %w", cfg.Transport, err)
	}
	caps, err := protocol.ReadHandshakeReplyCaps(conn)
	stopWatch()
	if err != nil {
		_ = conn.Close()
		return nil, 0, err
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, caps, nil
}
