package transport

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"time"

	"github.com/farazghri-cloud/tunnelplus/internal/config"
	tpcrypto "github.com/farazghri-cloud/tunnelplus/internal/crypto"
	"github.com/farazghri-cloud/tunnelplus/internal/protocol"
	"github.com/quic-go/quic-go"
)

func defaultQUICConfig() *quic.Config {
	return &quic.Config{
		KeepAlivePeriod:                15 * time.Second,
		MaxIdleTimeout:                 45 * time.Second,
		MaxIncomingStreams:             8192,
		InitialStreamReceiveWindow:     4 * 1024 * 1024,
		MaxStreamReceiveWindow:         32 * 1024 * 1024,
		InitialConnectionReceiveWindow: 8 * 1024 * 1024,
		MaxConnectionReceiveWindow:     64 * 1024 * 1024,
		Allow0RTT:                      true,
	}
}

type quicServer struct {
	cfg       *config.Config
	allow     AllowFunc
	onSession SessionHandler
	udpConn   *net.UDPConn
	ln        *quic.Listener
}

func newQUICServer(cfg *config.Config, cert tls.Certificate, allow AllowFunc, onSession SessionHandler) (*quicServer, error) {
	udpAddr, err := net.ResolveUDPAddr("udp", cfg.Listen)
	if err != nil {
		return nil, fmt.Errorf("quic resolve %s: %w", cfg.Listen, err)
	}
	udpConn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return nil, fmt.Errorf("quic listen %s: %w", cfg.Listen, err)
	}
	_ = udpConn.SetReadBuffer(8 * 1024 * 1024)
	_ = udpConn.SetWriteBuffer(8 * 1024 * 1024)

	tlsCfg := tpcrypto.BuildHubTLSConfig(cert, []string{"h3"})
	ln, err := quic.Listen(udpConn, tlsCfg, defaultQUICConfig())
	if err != nil {
		_ = udpConn.Close()
		return nil, fmt.Errorf("quic listen %s: %w", cfg.Listen, err)
	}
	return &quicServer{
		cfg:       cfg,
		allow:     allow,
		onSession: onSession,
		udpConn:   udpConn,
		ln:        ln,
	}, nil
}

func (s *quicServer) Addr() string {
	return s.ln.Addr().String()
}

func (s *quicServer) Serve(ctx context.Context) error {
	go func() {
		<-ctx.Done()
		_ = s.Close()
	}()

	for {
		conn, err := s.ln.Accept(ctx)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, quic.ErrServerClosed) {
				return nil
			}
			log.Printf("[hub/quic] accept error: %v", err)
			continue
		}
		go s.handleConn(ctx, conn)
	}
}

func (s *quicServer) Close() error {
	err := s.ln.Close()
	if s.udpConn != nil {
		_ = s.udpConn.Close()
	}
	return err
}

func (s *quicServer) handleConn(ctx context.Context, conn quic.Connection) {
	hsCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	stream, err := conn.AcceptStream(hsCtx)
	cancel()
	if err != nil {
		_ = conn.CloseWithError(1, "handshake timeout")
		return
	}

	_ = stream.SetDeadline(time.Now().Add(8 * time.Second))
	info, rejectCode, err := protocol.ReadAndVerifyHandshake(stream, s.cfg.Token)
	if err != nil {
		_ = protocol.WriteHandshakeReply(stream, rejectCode)
		_ = stream.Close()
		_ = conn.CloseWithError(2, "auth failed")
		log.Printf("[hub/quic] rejected connection from %s: %v", conn.RemoteAddr(), err)
		return
	}
	if !isNodeAllowed(s.allow, info.NodeID) {
		_ = protocol.WriteHandshakeReply(stream, protocol.HandshakeErrDeny)
		_ = stream.Close()
		_ = conn.CloseWithError(3, "node denied")
		log.Printf("[hub/quic] denied unlisted node %q from %s", info.NodeID, conn.RemoteAddr())
		return
	}
	if err := protocol.WriteHandshakeReply(stream, protocol.HandshakeOK); err != nil {
		_ = stream.Close()
		_ = conn.CloseWithError(4, "reply failed")
		return
	}
	_ = stream.Close()

	s.onSession(AcceptedSession{
		Info:    info,
		Session: &quicMuxSession{conn: conn},
	})
}

func dialQUIC(ctx context.Context, cfg *config.Config, poolSlot uint16) (MuxSession, error) {
	tlsCfg := tpcrypto.BuildNodeTLSConfig(cfg.TLS, []string{"h3"})
	dialCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
	conn, err := quic.DialAddr(dialCtx, cfg.HubAddr, tlsCfg, defaultQUICConfig())
	cancel()
	if err != nil {
		return nil, fmt.Errorf("quic dial %s: %w", cfg.HubAddr, err)
	}

	hsCtx, hsCancel := context.WithTimeout(ctx, 10*time.Second)
	stream, err := conn.OpenStreamSync(hsCtx)
	hsCancel()
	if err != nil {
		_ = conn.CloseWithError(1, "open handshake stream failed")
		return nil, fmt.Errorf("quic open handshake stream: %w", err)
	}

	_ = stream.SetDeadline(handshakeDeadline(ctx, 8*time.Second))
	if err := protocol.WriteHandshake(stream, cfg.Token, cfg.NodeID, poolSlot); err != nil {
		_ = stream.Close()
		_ = conn.CloseWithError(2, "handshake write failed")
		return nil, fmt.Errorf("quic handshake write: %w", err)
	}
	caps, err := protocol.ReadHandshakeReplyCaps(stream)
	if err != nil {
		_ = stream.Close()
		_ = conn.CloseWithError(3, "handshake rejected")
		return nil, err
	}
	_ = stream.Close()

	return &quicMuxSession{conn: conn, fastOpen: caps&protocol.HandshakeCapFastOpen != 0}, nil
}

// quicMuxSession wraps a quic.Connection as a MuxSession.
type quicMuxSession struct {
	conn     quic.Connection
	fastOpen bool
}

func (q *quicMuxSession) SupportsFastOpen() bool { return q.fastOpen }

func (q *quicMuxSession) OpenStream(ctx context.Context) (net.Conn, error) {
	st, err := q.conn.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	return &quicStreamConn{stream: st, conn: q.conn}, nil
}

func (q *quicMuxSession) AcceptStream(ctx context.Context) (net.Conn, error) {
	st, err := q.conn.AcceptStream(ctx)
	if err != nil {
		return nil, err
	}
	return &quicStreamConn{stream: st, conn: q.conn}, nil
}

func (q *quicMuxSession) Done() <-chan struct{} {
	return q.conn.Context().Done()
}

func (q *quicMuxSession) IsClosed() bool {
	select {
	case <-q.conn.Context().Done():
		return true
	default:
		return false
	}
}

func (q *quicMuxSession) Close() error {
	return q.conn.CloseWithError(0, "session closed")
}

func (q *quicMuxSession) RemoteAddr() net.Addr {
	return q.conn.RemoteAddr()
}

// quicStreamConn adapts quic.Stream to net.Conn + CloseWrite().
type quicStreamConn struct {
	stream quic.Stream
	conn   quic.Connection
}

func (s *quicStreamConn) Read(p []byte) (int, error)         { return s.stream.Read(p) }
func (s *quicStreamConn) Write(p []byte) (int, error)        { return s.stream.Write(p) }
func (s *quicStreamConn) CloseWrite() error                  { return s.stream.Close() }
func (s *quicStreamConn) LocalAddr() net.Addr                { return s.conn.LocalAddr() }
func (s *quicStreamConn) RemoteAddr() net.Addr               { return s.conn.RemoteAddr() }
func (s *quicStreamConn) SetDeadline(t time.Time) error      { return s.stream.SetDeadline(t) }
func (s *quicStreamConn) SetReadDeadline(t time.Time) error  { return s.stream.SetReadDeadline(t) }
func (s *quicStreamConn) SetWriteDeadline(t time.Time) error { return s.stream.SetWriteDeadline(t) }
func (s *quicStreamConn) Close() error {
	s.stream.CancelRead(0)
	return s.stream.Close()
}
