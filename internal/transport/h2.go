package transport

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/farazghri-cloud/tunnelplus/internal/config"
	tpcrypto "github.com/farazghri-cloud/tunnelplus/internal/crypto"
	"github.com/farazghri-cloud/tunnelplus/internal/protocol"
	"github.com/xtaci/smux"
	"golang.org/x/net/http2"
)

type h2Server struct {
	cfg       *config.Config
	allow     AllowFunc
	onSession SessionHandler
	ln        net.Listener
	httpSrv   *http.Server
}

func newH2Server(cfg *config.Config, cert tls.Certificate, allow AllowFunc, onSession SessionHandler) (*h2Server, error) {
	rawLn, err := listenTunedTCP(cfg.Listen)
	if err != nil {
		return nil, fmt.Errorf("h2 listen %s: %w", cfg.Listen, err)
	}
	tlsCfg := tpcrypto.BuildHubTLSConfig(cert, []string{"h2", "http/1.1"})
	tlsLn := tls.NewListener(rawLn, tlsCfg)

	s := &h2Server{
		cfg:       cfg,
		allow:     allow,
		onSession: onSession,
		ln:        tlsLn,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleHTTP)

	s.httpSrv = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	if err := http2.ConfigureServer(s.httpSrv, &http2.Server{
		MaxConcurrentStreams: 256,
		MaxReadFrameSize:     64 * 1024,
		IdleTimeout:          60 * time.Second,
	}); err != nil {
		_ = tlsLn.Close()
		return nil, fmt.Errorf("configure http2 server: %w", err)
	}
	return s, nil
}

func (s *h2Server) Addr() string { return s.ln.Addr().String() }

func (s *h2Server) Serve(ctx context.Context) error {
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

func (s *h2Server) Close() error { return s.httpSrv.Close() }

func (s *h2Server) handleHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || r.URL.Path != s.cfg.WSPath {
		s.serveDecoy(w, r)
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/grpc")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	flusher.Flush()

	remoteAddr, _ := net.ResolveTCPAddr("tcp", r.RemoteAddr)
	conn := &h2ServerConn{
		r:          r.Body,
		w:          w,
		flusher:    flusher,
		remoteAddr: remoteAddr,
		doneCh:     make(chan struct{}),
	}
	defer conn.markClosed()

	hsTimer := time.AfterFunc(10*time.Second, func() { _ = conn.Close() })
	info, rejectCode, err := protocol.ReadAndVerifyHandshake(conn, s.cfg.Token)
	hsTimer.Stop()
	if err != nil {
		_ = protocol.WriteHandshakeReply(conn, rejectCode)
		log.Printf("[hub/h2] rejected connection from %s: %v", r.RemoteAddr, err)
		return
	}
	if !isNodeAllowed(s.allow, info.NodeID) {
		_ = protocol.WriteHandshakeReply(conn, protocol.HandshakeErrDeny)
		log.Printf("[hub/h2] denied unlisted node %q from %s", info.NodeID, r.RemoteAddr)
		return
	}
	if err := protocol.WriteHandshakeReply(conn, protocol.HandshakeOK); err != nil {
		return
	}

	sm, err := smux.Server(conn, defaultSmuxConfig())
	if err != nil {
		log.Printf("[hub/h2] smux server init failed for %s: %v", info.NodeID, err)
		return
	}
	defer sm.Close()

	s.onSession(AcceptedSession{
		Info:    info,
		Session: &smuxSession{sess: sm},
	})

	// Keep the HTTP/2 stream handler alive until the smux session or HTTP request ends.
	select {
	case <-sm.CloseChan():
	case <-r.Context().Done():
	case <-conn.doneCh:
	}
}

func (s *h2Server) serveDecoy(w http.ResponseWriter, r *http.Request) {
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

func dialH2(ctx context.Context, cfg *config.Config, poolSlot uint16) (MuxSession, error) {
	tr := &http2.Transport{
		AllowHTTP:       false,
		ReadIdleTimeout: 15 * time.Second,
		PingTimeout:     10 * time.Second,
		DialTLSContext: func(dctx context.Context, _, addr string, _ *tls.Config) (net.Conn, error) {
			return dialUTLSConn(dctx, addr, cfg.TLS)
		},
	}

	streamCtx, streamCancel := context.WithCancel(context.Background())
	pr, pw := io.Pipe()

	urlStr := fmt.Sprintf("https://%s%s", cfg.HubAddr, cfg.WSPath)
	req, err := http.NewRequestWithContext(streamCtx, http.MethodPost, urlStr, pr)
	if err != nil {
		streamCancel()
		_ = pr.Close()
		_ = pw.Close()
		return nil, err
	}
	req.Header.Set("Content-Type", "application/grpc")
	req.Header.Set("User-Agent", "grpc-go/1.67.1")
	if cfg.TLS.SNI != "" {
		req.Host = cfg.TLS.SNI
	}

	// Cancel dial cleanly if caller's ctx expires during initial connect
	stopWatch := context.AfterFunc(ctx, func() {
		streamCancel()
		_ = pw.Close()
	})
	resp, err := tr.RoundTrip(req)
	stopWatch()
	if err != nil {
		streamCancel()
		_ = pw.Close()
		tr.CloseIdleConnections()
		return nil, fmt.Errorf("h2 dial %s: %w", cfg.HubAddr, err)
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		streamCancel()
		_ = pw.Close()
		tr.CloseIdleConnections()
		return nil, fmt.Errorf("h2 unexpected status %d", resp.StatusCode)
	}

	remoteAddr, _ := net.ResolveTCPAddr("tcp", cfg.HubAddr)
	conn := &h2ClientConn{
		r:          resp.Body,
		w:          pw,
		cancel:     streamCancel,
		tr:         tr,
		remoteAddr: remoteAddr,
	}

	hsTimeout := time.Until(handshakeDeadline(ctx, 10*time.Second))
	if hsTimeout < 500*time.Millisecond {
		hsTimeout = 500 * time.Millisecond
	}
	hsTimer := time.AfterFunc(hsTimeout, func() { _ = conn.Close() })
	stopHSWatch := context.AfterFunc(ctx, func() { _ = conn.Close() })
	if err := protocol.WriteHandshake(conn, cfg.Token, cfg.NodeID, poolSlot); err != nil {
		hsTimer.Stop()
		stopHSWatch()
		_ = conn.Close()
		return nil, fmt.Errorf("h2 handshake write: %w", err)
	}
	caps, err := protocol.ReadHandshakeReplyCaps(conn)
	hsTimer.Stop()
	stopHSWatch()
	if err != nil {
		_ = conn.Close()
		return nil, err
	}

	sm, err := smux.Client(conn, defaultSmuxConfig())
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("h2 smux client: %w", err)
	}
	return &smuxSession{sess: sm, fastOpen: caps&protocol.HandshakeCapFastOpen != 0}, nil
}

type h2ServerConn struct {
	r          io.ReadCloser
	w          http.ResponseWriter
	flusher    http.Flusher
	remoteAddr net.Addr

	wMu       sync.Mutex
	closed    bool
	closeOnce sync.Once
	doneCh    chan struct{}
}

func (c *h2ServerConn) Read(p []byte) (int, error) {
	return c.r.Read(p)
}

func (c *h2ServerConn) Write(p []byte) (int, error) {
	c.wMu.Lock()
	defer c.wMu.Unlock()
	if c.closed {
		return 0, net.ErrClosed
	}
	n, err := c.w.Write(p)
	if err == nil {
		c.flusher.Flush()
	}
	return n, err
}

func (c *h2ServerConn) markClosed() {
	c.wMu.Lock()
	c.closed = true
	c.wMu.Unlock()
	c.closeOnce.Do(func() {
		close(c.doneCh)
		_ = c.r.Close()
	})
}

func (c *h2ServerConn) Close() error {
	c.markClosed()
	return nil
}

func (c *h2ServerConn) LocalAddr() net.Addr                { return &net.TCPAddr{} }
func (c *h2ServerConn) RemoteAddr() net.Addr               { return c.remoteAddr }
func (c *h2ServerConn) SetDeadline(_ time.Time) error      { return nil }
func (c *h2ServerConn) SetReadDeadline(_ time.Time) error  { return nil }
func (c *h2ServerConn) SetWriteDeadline(_ time.Time) error { return nil }

type h2ClientConn struct {
	r          io.ReadCloser
	w          *io.PipeWriter
	cancel     context.CancelFunc
	tr         *http2.Transport
	remoteAddr net.Addr
	closeOnce  sync.Once
}

func (c *h2ClientConn) Read(p []byte) (int, error)  { return c.r.Read(p) }
func (c *h2ClientConn) Write(p []byte) (int, error) { return c.w.Write(p) }
func (c *h2ClientConn) Close() error {
	c.closeOnce.Do(func() {
		_ = c.w.Close()
		_ = c.r.Close()
		c.cancel()
		c.tr.CloseIdleConnections()
	})
	return nil
}
func (c *h2ClientConn) LocalAddr() net.Addr                { return &net.TCPAddr{} }
func (c *h2ClientConn) RemoteAddr() net.Addr               { return c.remoteAddr }
func (c *h2ClientConn) SetDeadline(_ time.Time) error      { return nil }
func (c *h2ClientConn) SetReadDeadline(_ time.Time) error  { return nil }
func (c *h2ClientConn) SetWriteDeadline(_ time.Time) error { return nil }
