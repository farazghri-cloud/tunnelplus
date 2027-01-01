package transport

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/farazghri-cloud/tunnelplus/internal/config"
	"github.com/farazghri-cloud/tunnelplus/internal/protocol"
	"github.com/gorilla/websocket"
	utls "github.com/refraction-networking/utls"
	"github.com/xtaci/smux"
)

func buildUTLSConfig(cfg config.TLSConfig) *utls.Config {
	pin := strings.ToLower(strings.TrimSpace(cfg.CertPin))
	uCfg := &utls.Config{
		ServerName: cfg.SNI,
		MinVersion: utls.VersionTLS12,
	}
	if pin != "" {
		uCfg.InsecureSkipVerify = true
		uCfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("server presented no TLS certificate")
			}
			sum := sha256.Sum256(rawCerts[0])
			got := hex.EncodeToString(sum[:])
			if got != pin {
				return fmt.Errorf("TLS cert_pin mismatch: got %s, expected %s", got, pin)
			}
			return nil
		}
	} else {
		uCfg.InsecureSkipVerify = cfg.InsecureSkipVerify
	}
	return uCfg
}

// dialUTLSConn establishes a TCP connection and performs a genuine Google Chrome TLS handshake
// (JA3/JA4 + GREASE extensions via uTLS) to defeat TLS fingerprint DPI throttling.
func dialUTLSConn(ctx context.Context, addr string, tlsCfg config.TLSConfig) (net.Conn, error) {
	return dialUTLSConnWithTune(ctx, addr, tlsCfg, true)
}

// dialUTLSStreamConn is identical to dialUTLSConn but preserves Linux TCP window auto-tuning
// for high-concurrency 1-to-1 direct connections (thousands of concurrent sockets).
func dialUTLSStreamConn(ctx context.Context, addr string, tlsCfg config.TLSConfig) (net.Conn, error) {
	return dialUTLSConnWithTune(ctx, addr, tlsCfg, false)
}

func dialUTLSConnWithTune(ctx context.Context, addr string, tlsCfg config.TLSConfig, isMux bool) (net.Conn, error) {
	nd := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 15 * time.Second}
	rawConn, err := nd.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	if isMux {
		tuneTCPConn(rawConn)
	} else {
		tuneStreamTCPConn(rawConn)
	}

	uConn := utls.UClient(rawConn, buildUTLSConfig(tlsCfg), utls.HelloChrome_Auto)
	hsCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
	err = uConn.HandshakeContext(hsCtx)
	cancel()
	if err != nil {
		_ = rawConn.Close()
		return nil, fmt.Errorf("utls chrome handshake %s: %w", addr, err)
	}
	return uConn, nil
}

// dialUTLSWSS connects over Chrome-fingerprinted TLS 1.3 + WebSocket + Smux v2.
func dialUTLSWSS(ctx context.Context, cfg *config.Config, poolSlot uint16) (MuxSession, error) {
	dialer := &websocket.Dialer{
		NetDialTLSContext: func(dctx context.Context, _, addr string) (net.Conn, error) {
			return dialUTLSConn(dctx, addr, cfg.TLS)
		},
		HandshakeTimeout: 12 * time.Second,
		ReadBufferSize:   64 * 1024,
		WriteBufferSize:  64 * 1024,
		WriteBufferPool:  wsWriteBufPool,
	}

	headers := http.Header{}
	headers.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
	if cfg.TLS.SNI != "" {
		headers.Set("Host", cfg.TLS.SNI)
	}

	urlStr := fmt.Sprintf("wss://%s%s", cfg.HubAddr, cfg.WSPath)
	ws, _, err := dialer.DialContext(ctx, urlStr, headers)
	if err != nil {
		return nil, fmt.Errorf("utls-wss dial %s: %w", cfg.HubAddr, err)
	}

	conn := newWSConn(ws)
	stopWatch := context.AfterFunc(ctx, func() { _ = conn.Close() })
	_ = conn.SetDeadline(handshakeDeadline(ctx, 10*time.Second))
	if err := protocol.WriteHandshake(conn, cfg.Token, cfg.NodeID, poolSlot); err != nil {
		stopWatch()
		_ = conn.Close()
		return nil, fmt.Errorf("utls-wss handshake write: %w", err)
	}
	caps, err := protocol.ReadHandshakeReplyCaps(conn)
	stopWatch()
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})

	sm, err := smux.Client(conn, defaultSmuxConfig())
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("utls-wss smux client: %w", err)
	}
	return &smuxSession{sess: sm, fastOpen: caps&protocol.HandshakeCapFastOpen != 0}, nil
}

// dialUTLSTLS connects over Chrome-fingerprinted TLS 1.3 + Smux v2 (zero WebSocket overhead).
func dialUTLSTLS(ctx context.Context, cfg *config.Config, poolSlot uint16) (MuxSession, error) {
	uConn, err := dialUTLSConn(ctx, cfg.HubAddr, cfg.TLS)
	if err != nil {
		return nil, err
	}

	stopWatch := context.AfterFunc(ctx, func() { _ = uConn.Close() })
	_ = uConn.SetDeadline(handshakeDeadline(ctx, 10*time.Second))
	if err := protocol.WriteHandshake(uConn, cfg.Token, cfg.NodeID, poolSlot); err != nil {
		stopWatch()
		_ = uConn.Close()
		return nil, fmt.Errorf("utls-tls handshake write: %w", err)
	}
	caps, err := protocol.ReadHandshakeReplyCaps(uConn)
	stopWatch()
	if err != nil {
		_ = uConn.Close()
		return nil, err
	}
	_ = uConn.SetDeadline(time.Time{})

	sm, err := smux.Client(uConn, defaultSmuxConfig())
	if err != nil {
		_ = uConn.Close()
		return nil, fmt.Errorf("utls-tls smux client: %w", err)
	}
	return &smuxSession{sess: sm, fastOpen: caps&protocol.HandshakeCapFastOpen != 0}, nil
}
