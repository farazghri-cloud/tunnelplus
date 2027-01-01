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
	"github.com/hashicorp/yamux"
	"github.com/xtaci/smux"
)

type tlsServer struct {
	cfg       *config.Config
	allow     AllowFunc
	onSession SessionHandler
	useSmux   bool
	rawLn     net.Listener
	tlsCfg    *tls.Config
}

func newTLSServer(cfg *config.Config, cert tls.Certificate, allow AllowFunc, onSession SessionHandler, useSmux bool) (*tlsServer, error) {
	rawLn, err := listenTunedTCP(cfg.Listen)
	if err != nil {
		return nil, fmt.Errorf("tls listen %s: %w", cfg.Listen, err)
	}
	return &tlsServer{
		cfg:       cfg,
		allow:     allow,
		onSession: onSession,
		useSmux:   useSmux,
		rawLn:     rawLn,
		tlsCfg:    tpcrypto.BuildHubTLSConfig(cert, []string{"http/1.1"}),
	}, nil
}

func (s *tlsServer) Addr() string {
	return s.rawLn.Addr().String()
}

func (s *tlsServer) Serve(ctx context.Context) error {
	go func() {
		<-ctx.Done()
		_ = s.rawLn.Close()
	}()

	for {
		rawConn, err := s.rawLn.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			log.Printf("[hub/tls] accept error: %v", err)
			continue
		}
		go s.handleConn(ctx, rawConn)
	}
}

func (s *tlsServer) Close() error {
	return s.rawLn.Close()
}

func (s *tlsServer) handleConn(ctx context.Context, rawConn net.Conn) {
	tuneTCPConn(rawConn)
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
		// Active probe / browser / DPI scanner fallback
		writeRawHTTPDecoy(pConn, s.cfg.Decoy)
		_ = pConn.Close()
		return
	}

	info, rejectCode, err := protocol.ReadAndVerifyHandshake(pConn, s.cfg.Token)
	if err != nil {
		_ = protocol.WriteHandshakeReply(pConn, rejectCode)
		_ = pConn.Close()
		log.Printf("[hub/tls] rejected connection from %s: %v", rawConn.RemoteAddr(), err)
		return
	}
	if !isNodeAllowed(s.allow, info.NodeID) {
		_ = protocol.WriteHandshakeReply(pConn, protocol.HandshakeErrDeny)
		_ = pConn.Close()
		log.Printf("[hub/tls] denied unlisted node %q from %s", info.NodeID, rawConn.RemoteAddr())
		return
	}
	if err := protocol.WriteHandshakeReply(pConn, protocol.HandshakeOK); err != nil {
		_ = pConn.Close()
		return
	}
	_ = pConn.SetDeadline(time.Time{})

	if s.useSmux {
		sm, err := smux.Server(pConn, defaultSmuxConfig())
		if err != nil {
			_ = pConn.Close()
			log.Printf("[hub/utls-tls] smux server init failed for %s: %v", info.NodeID, err)
			return
		}
		s.onSession(AcceptedSession{
			Info:    info,
			Session: &smuxSession{sess: sm},
		})
		return
	}

	ym, err := yamux.Server(pConn, defaultYamuxConfig())
	if err != nil {
		_ = pConn.Close()
		log.Printf("[hub/tls] yamux server init failed for %s: %v", info.NodeID, err)
		return
	}

	s.onSession(AcceptedSession{
		Info:    info,
		Session: &yamuxSession{sess: ym},
	})
}

func dialTLS(ctx context.Context, cfg *config.Config, poolSlot uint16) (MuxSession, error) {
	nd := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 15 * time.Second}
	rawConn, err := nd.DialContext(ctx, "tcp", cfg.HubAddr)
	if err != nil {
		return nil, fmt.Errorf("tls tcp dial %s: %w", cfg.HubAddr, err)
	}
	tuneTCPConn(rawConn)

	tlsCfg := tpcrypto.BuildNodeTLSConfig(cfg.TLS, []string{"http/1.1"})
	tlsConn := tls.Client(rawConn, tlsCfg)

	hsCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
	err = tlsConn.HandshakeContext(hsCtx)
	cancel()
	if err != nil {
		_ = tlsConn.Close()
		return nil, fmt.Errorf("tls handshake %s: %w", cfg.HubAddr, err)
	}

	stopWatch := context.AfterFunc(ctx, func() { _ = tlsConn.Close() })
	_ = tlsConn.SetDeadline(handshakeDeadline(ctx, 10*time.Second))
	if err := protocol.WriteHandshake(tlsConn, cfg.Token, cfg.NodeID, poolSlot); err != nil {
		stopWatch()
		_ = tlsConn.Close()
		return nil, fmt.Errorf("tls handshake write: %w", err)
	}
	caps, err := protocol.ReadHandshakeReplyCaps(tlsConn)
	stopWatch()
	if err != nil {
		_ = tlsConn.Close()
		return nil, err
	}
	_ = tlsConn.SetDeadline(time.Time{})

	ym, err := yamux.Client(tlsConn, defaultYamuxConfig())
	if err != nil {
		_ = tlsConn.Close()
		return nil, fmt.Errorf("tls yamux client: %w", err)
	}
	return &yamuxSession{sess: ym, fastOpen: caps&protocol.HandshakeCapFastOpen != 0}, nil
}
