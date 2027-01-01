package transport

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"time"

	"github.com/farazghri-cloud/tunnelplus/internal/config"
	"github.com/farazghri-cloud/tunnelplus/internal/protocol"
	"github.com/gorilla/websocket"
	"github.com/hashicorp/yamux"
)

// MuxSession abstracts a multiplexed or 1-to-1 pooled encrypted transport session.
type MuxSession interface {
	OpenStream(ctx context.Context) (net.Conn, error)
	AcceptStream(ctx context.Context) (net.Conn, error)
	Done() <-chan struct{}
	IsClosed() bool
	Close() error
	RemoteAddr() net.Addr
}

// FastOpenSession is optionally implemented by sessions whose remote peer supports
// 0-RTT optimistic TCP stream opening (StreamTypeTCPFast, saving 1 full RTT per connection).
type FastOpenSession interface {
	SupportsFastOpen() bool
}

// wsWriteBufPool is shared across WebSocket upgraders and dialers to eliminate per-connection
// write buffer allocations under high concurrency.
var wsWriteBufPool = &sync.Pool{}

// AcceptedSession is delivered to the Hub when a Foreign Node completes authentication.
type AcceptedSession struct {
	Info    protocol.HandshakeInfo
	Session MuxSession
}

// SessionHandler is called for each newly authenticated session on the Hub.
type SessionHandler func(AcceptedSession)

// AllowFunc decides whether a foreign node ID is allowed to register.
type AllowFunc func(nodeID string) bool

// Server listens for incoming Foreign Node connections on the Iran Hub.
type Server interface {
	Serve(ctx context.Context) error
	Close() error
	Addr() string
}

// NewServer creates the transport listener matching cfg.Transport.
func NewServer(cfg *config.Config, cert tls.Certificate, allow AllowFunc, onSession SessionHandler) (Server, error) {
	switch cfg.Transport {
	case config.TransportWSS:
		return newWSSServer(cfg, cert, allow, onSession, false)
	case config.TransportUTLSWSS:
		return newWSSServer(cfg, cert, allow, onSession, true)
	case config.TransportTLS:
		return newTLSServer(cfg, cert, allow, onSession, false)
	case config.TransportUTLSTLS:
		return newTLSServer(cfg, cert, allow, onSession, true)
	case config.TransportH2:
		return newH2Server(cfg, cert, allow, onSession)
	case config.TransportKCP:
		return newKCPServer(cfg, allow, onSession, false)
	case config.TransportKCPFast:
		return newKCPServer(cfg, allow, onSession, true)
	case config.TransportQUIC:
		return newQUICServer(cfg, cert, allow, onSession)
	case config.TransportTCP:
		return newTCPAEADServer(cfg, allow, onSession)
	case config.TransportUTLSWSSDirect, config.TransportUTLSDirect, config.TransportTCPDirect, config.TransportRawDirect, config.TransportWSDirect,
		config.TransportTCPStealth, config.TransportTLSFrag, config.TransportFakeTLS:
		return newDirectPoolServer(cfg, cert, allow, onSession)
	case config.TransportUDPObfs:
		return newUDPObfsServer(cfg, allow, onSession)
	default:
		return nil, fmt.Errorf("unsupported transport: %s", cfg.Transport)
	}
}

// Dial connects a Foreign Node to the Iran Hub using cfg.Transport and completes the TP01 handshake.
func Dial(ctx context.Context, cfg *config.Config, poolSlot uint16) (MuxSession, error) {
	switch cfg.Transport {
	case config.TransportWSS:
		return dialWSS(ctx, cfg, poolSlot)
	case config.TransportUTLSWSS:
		return dialUTLSWSS(ctx, cfg, poolSlot)
	case config.TransportTLS:
		return dialTLS(ctx, cfg, poolSlot)
	case config.TransportUTLSTLS:
		return dialUTLSTLS(ctx, cfg, poolSlot)
	case config.TransportH2:
		return dialH2(ctx, cfg, poolSlot)
	case config.TransportKCP:
		return dialKCP(ctx, cfg, poolSlot, false)
	case config.TransportKCPFast:
		return dialKCP(ctx, cfg, poolSlot, true)
	case config.TransportQUIC:
		return dialQUIC(ctx, cfg, poolSlot)
	case config.TransportTCP:
		return dialTCPAEAD(ctx, cfg, poolSlot)
	case config.TransportUTLSWSSDirect, config.TransportUTLSDirect, config.TransportTCPDirect, config.TransportRawDirect, config.TransportWSDirect,
		config.TransportTCPStealth, config.TransportTLSFrag, config.TransportFakeTLS:
		return dialDirectPool(ctx, cfg, poolSlot)
	case config.TransportUDPObfs:
		return dialUDPObfs(ctx, cfg, poolSlot)
	default:
		return nil, fmt.Errorf("unsupported transport: %s", cfg.Transport)
	}
}

func isNodeAllowed(allow AllowFunc, nodeID string) bool {
	if allow == nil {
		return true
	}
	return allow(nodeID)
}

// handshakeDeadline returns the tighter of ctx's deadline and now+fallback so every dialer
// respects fast benchmark timeouts and user cancellation immediately.
func handshakeDeadline(ctx context.Context, fallback time.Duration) time.Time {
	dl := time.Now().Add(fallback)
	if ctx != nil {
		if cdl, ok := ctx.Deadline(); ok && cdl.Before(dl) {
			return cdl
		}
	}
	return dl
}

func defaultYamuxConfig() *yamux.Config {
	cfg := yamux.DefaultConfig()
	cfg.AcceptBacklog = 1024
	cfg.EnableKeepAlive = true
	cfg.KeepAliveInterval = 20 * time.Second
	cfg.ConnectionWriteTimeout = 20 * time.Second
	cfg.MaxStreamWindowSize = 1 * 1024 * 1024 // 1 MiB balanced for 2GB+ VPS & high-BDP links
	cfg.StreamOpenTimeout = 15 * time.Second
	cfg.StreamCloseTimeout = 15 * time.Second
	cfg.LogOutput = os.Stderr
	return cfg
}

// yamuxSession wraps *yamux.Session to satisfy MuxSession.
type yamuxSession struct {
	sess     *yamux.Session
	fastOpen bool
}

func (y *yamuxSession) SupportsFastOpen() bool { return y.fastOpen }

func (y *yamuxSession) OpenStream(_ context.Context) (net.Conn, error) {
	return y.sess.OpenStream()
}

func (y *yamuxSession) AcceptStream(ctx context.Context) (net.Conn, error) {
	type res struct {
		conn net.Conn
		err  error
	}
	ch := make(chan res, 1)
	go func() {
		s, err := y.sess.AcceptStream()
		ch <- res{conn: s, err: err}
	}()
	select {
	case <-ctx.Done():
		_ = y.sess.Close()
		return nil, ctx.Err()
	case r := <-ch:
		return r.conn, r.err
	}
}

func (y *yamuxSession) Done() <-chan struct{} { return y.sess.CloseChan() }
func (y *yamuxSession) IsClosed() bool        { return y.sess.IsClosed() }
func (y *yamuxSession) Close() error          { return y.sess.Close() }
func (y *yamuxSession) RemoteAddr() net.Addr  { return y.sess.RemoteAddr() }

// wsConn adapts *websocket.Conn to a thread-safe net.Conn suitable for yamux.
type wsConn struct {
	ws      *websocket.Conn
	readMu  sync.Mutex
	writeMu sync.Mutex
	reader  io.Reader
}

func newWSConn(ws *websocket.Conn) *wsConn {
	return &wsConn{ws: ws}
}

func (c *wsConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	for {
		if c.reader == nil {
			msgType, r, err := c.ws.NextReader()
			if err != nil {
				return 0, err
			}
			if msgType != websocket.BinaryMessage && msgType != websocket.TextMessage {
				continue
			}
			c.reader = r
		}
		n, err := c.reader.Read(p)
		if err == io.EOF {
			c.reader = nil
			if n > 0 {
				return n, nil
			}
			continue
		}
		return n, err
	}
}

func (c *wsConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	if err := c.ws.WriteMessage(websocket.BinaryMessage, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *wsConn) Close() error                       { return c.ws.Close() }
func (c *wsConn) LocalAddr() net.Addr                { return c.ws.LocalAddr() }
func (c *wsConn) RemoteAddr() net.Addr               { return c.ws.RemoteAddr() }
func (c *wsConn) SetReadDeadline(t time.Time) error  { return c.ws.SetReadDeadline(t) }
func (c *wsConn) SetWriteDeadline(t time.Time) error { return c.ws.SetWriteDeadline(t) }
func (c *wsConn) SetDeadline(t time.Time) error {
	if err := c.ws.SetReadDeadline(t); err != nil {
		return err
	}
	return c.ws.SetWriteDeadline(t)
}

// peekConn wraps a net.Conn with a bufio.Reader so initial magic bytes can be inspected
// for decoy HTTP fallback before passing the stream to handshake/yamux.
type peekConn struct {
	net.Conn
	br *bufio.Reader
}

func newPeekConn(c net.Conn) *peekConn {
	return &peekConn{
		Conn: c,
		br:   bufio.NewReaderSize(c, 4096),
	}
}

func (p *peekConn) Read(b []byte) (int, error) {
	return p.br.Read(b)
}

func (p *peekConn) RawTCPConn() *net.TCPConn {
	tc, _ := p.Conn.(*net.TCPConn)
	return tc
}

func (p *peekConn) DrainReadBuffer() []byte {
	n := p.br.Buffered()
	if n <= 0 {
		return nil
	}
	buf := make([]byte, n)
	_, _ = io.ReadFull(p.br, buf)
	return buf
}

type tunedTCPListener struct {
	net.Listener
	isMux bool
}

func listenTunedTCP(addr string) (net.Listener, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	return &tunedTCPListener{Listener: ln, isMux: true}, nil
}

func listenStreamTCP(addr string) (net.Listener, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	return &tunedTCPListener{Listener: ln, isMux: false}, nil
}

func (l *tunedTCPListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		if l.isMux {
			tuneTCPConn(c)
		} else {
			tuneStreamTCPConn(c)
		}
	}
	return c, err
}

// tuneTCPConn tunes long-lived multiplexed backbone sockets (4-24 per peer).
func tuneTCPConn(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(15 * time.Second)
		_ = tc.SetReadBuffer(2 * 1024 * 1024)
		_ = tc.SetWriteBuffer(2 * 1024 * 1024)
	}
}

// tuneStreamTCPConn tunes 1-to-1 per-user sockets WITHOUT calling SetReadBuffer/SetWriteBuffer
// so Linux BBR dynamic TCP window auto-tuning stays enabled and thousands of concurrent sockets
// never trigger kernel tcp_mem upload pressure!
func tuneStreamTCPConn(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(15 * time.Second)
	}
}

func writeRawHTTPDecoy(w io.Writer, decoy config.DecoyConfig) {
	if !decoy.Enabled {
		return
	}
	status := decoy.StatusCode
	if status == 0 {
		status = 200
	}
	body := decoy.Body
	resp := fmt.Sprintf(
		"HTTP/1.1 %d OK\r\nServer: nginx/1.24.0\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		status, len(body), body,
	)
	_, _ = io.WriteString(w, resp)
}
