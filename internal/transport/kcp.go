package transport

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log"
	"net"
	"time"

	"github.com/farazghri-cloud/tunnelplus/internal/config"
	"github.com/farazghri-cloud/tunnelplus/internal/protocol"
	kcp "github.com/xtaci/kcp-go/v5"
	"github.com/xtaci/smux"
)

const (
	kcpDataShards   = 10
	kcpParityShards = 3
)

func kcpBlockCrypt(token string) (kcp.BlockCrypt, error) {
	key := sha256.Sum256([]byte("tp-kcp-aes256:" + token))
	return kcp.NewAESBlockCrypt(key[:])
}

func tuneKCP(sess *kcp.UDPSession, turbo bool) {
	sess.SetStreamMode(true)
	sess.SetWriteDelay(false)
	if turbo {
		// kcp-fast: ultra-low latency 5ms tick, 4096 window, zero FEC overhead (ideal for WireGuard/gaming)
		sess.SetNoDelay(1, 5, 2, 1)
		sess.SetWindowSize(4096, 4096)
	} else {
		// kcp-mux: 10ms tick + 10/3 Reed-Solomon FEC for heavy packet-loss links
		sess.SetNoDelay(1, 10, 2, 1)
		sess.SetWindowSize(2048, 2048)
	}
	sess.SetMtu(1350)
	sess.SetACKNoDelay(true)
	_ = sess.SetReadBuffer(8 * 1024 * 1024)
	_ = sess.SetWriteBuffer(8 * 1024 * 1024)
}

type kcpServer struct {
	cfg       *config.Config
	allow     AllowFunc
	onSession SessionHandler
	turbo     bool
	ln        *kcp.Listener
}

func newKCPServer(cfg *config.Config, allow AllowFunc, onSession SessionHandler, turbo bool) (*kcpServer, error) {
	block, err := kcpBlockCrypt(cfg.Token)
	if err != nil {
		return nil, err
	}
	dataShards, parityShards := kcpDataShards, kcpParityShards
	if turbo {
		dataShards, parityShards = 0, 0
	}
	ln, err := kcp.ListenWithOptions(cfg.Listen, block, dataShards, parityShards)
	if err != nil {
		return nil, fmt.Errorf("kcp listen %s: %w", cfg.Listen, err)
	}
	_ = ln.SetReadBuffer(8 * 1024 * 1024)
	_ = ln.SetWriteBuffer(8 * 1024 * 1024)
	return &kcpServer{
		cfg:       cfg,
		allow:     allow,
		onSession: onSession,
		turbo:     turbo,
		ln:        ln,
	}, nil
}

func (s *kcpServer) Addr() string { return s.ln.Addr().String() }

func (s *kcpServer) Serve(ctx context.Context) error {
	go func() {
		<-ctx.Done()
		_ = s.ln.Close()
	}()
	for {
		conn, err := s.ln.AcceptKCP()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			log.Printf("[hub/kcp] accept error: %v", err)
			return nil
		}
		go s.handleConn(conn)
	}
}

func (s *kcpServer) Close() error { return s.ln.Close() }

func (s *kcpServer) handleConn(conn *kcp.UDPSession) {
	tuneKCP(conn, s.turbo)
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	info, rejectCode, err := protocol.ReadAndVerifyHandshake(conn, s.cfg.Token)
	if err != nil {
		_ = protocol.WriteHandshakeReply(conn, rejectCode)
		_ = conn.Close()
		log.Printf("[hub/kcp] rejected connection from %s: %v", conn.RemoteAddr(), err)
		return
	}
	if !isNodeAllowed(s.allow, info.NodeID) {
		_ = protocol.WriteHandshakeReply(conn, protocol.HandshakeErrDeny)
		_ = conn.Close()
		log.Printf("[hub/kcp] denied unlisted node %q from %s", info.NodeID, conn.RemoteAddr())
		return
	}
	if err := protocol.WriteHandshakeReply(conn, protocol.HandshakeOK); err != nil {
		_ = conn.Close()
		return
	}
	_ = conn.SetDeadline(time.Time{})

	sm, err := smux.Server(conn, defaultSmuxConfig())
	if err != nil {
		_ = conn.Close()
		log.Printf("[hub/kcp] smux server init failed for %s: %v", info.NodeID, err)
		return
	}

	s.onSession(AcceptedSession{
		Info:    info,
		Session: &smuxSession{sess: sm},
	})
}

func dialKCP(ctx context.Context, cfg *config.Config, poolSlot uint16, turbo bool) (MuxSession, error) {
	block, err := kcpBlockCrypt(cfg.Token)
	if err != nil {
		return nil, err
	}
	dataShards, parityShards := kcpDataShards, kcpParityShards
	if turbo {
		dataShards, parityShards = 0, 0
	}
	conn, err := kcp.DialWithOptions(cfg.HubAddr, block, dataShards, parityShards)
	if err != nil {
		return nil, fmt.Errorf("kcp dial %s: %w", cfg.HubAddr, err)
	}
	tuneKCP(conn, turbo)

	stopWatch := context.AfterFunc(ctx, func() { _ = conn.Close() })
	_ = conn.SetDeadline(handshakeDeadline(ctx, 8*time.Second))
	if err := protocol.WriteHandshake(conn, cfg.Token, cfg.NodeID, poolSlot); err != nil {
		stopWatch()
		_ = conn.Close()
		return nil, fmt.Errorf("kcp handshake write: %w", err)
	}
	caps, err := protocol.ReadHandshakeReplyCaps(conn)
	if err != nil {
		stopWatch()
		_ = conn.Close()
		return nil, err
	}
	stopWatch()
	_ = conn.SetDeadline(time.Time{})

	sm, err := smux.Client(conn, defaultSmuxConfig())
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("kcp smux client: %w", err)
	}
	return &smuxSession{sess: sm, fastOpen: caps&protocol.HandshakeCapFastOpen != 0}, nil
}
