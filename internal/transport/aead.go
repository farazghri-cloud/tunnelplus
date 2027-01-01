package transport

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"sync"
	"time"

	"github.com/farazghri-cloud/tunnelplus/internal/config"
	"github.com/farazghri-cloud/tunnelplus/internal/protocol"
	"github.com/hashicorp/yamux"
)

const (
	aeadSaltSize  = 32
	aeadMaxChunk  = 16384
	aeadNonceSize = 12
)

// aeadConn wraps a raw TCP net.Conn with zero-allocation per-session AES-256-GCM encryption
// (zero TLS/SNI fingerprint, hardware AES-NI accelerated, indistinguishable random stream).
type aeadConn struct {
	net.Conn
	rAEAD     cipher.AEAD
	wAEAD     cipher.AEAD
	rSeq      uint64
	wSeq      uint64
	rMu       sync.Mutex
	wMu       sync.Mutex
	wFrameBuf []byte
	rFrameBuf []byte
	rPlainBuf []byte
	readBuf   []byte
}

func newAEADConn(raw net.Conn, token string, isServer bool) (*aeadConn, error) {
	var localSalt, remoteSalt [aeadSaltSize]byte
	if _, err := rand.Read(localSalt[:]); err != nil {
		return nil, err
	}

	// Exchange 32-byte random salts concurrently so there is no extra RTT penalty.
	errCh := make(chan error, 1)
	go func() {
		_, err := raw.Write(localSalt[:])
		errCh <- err
	}()
	if _, err := io.ReadFull(raw, remoteSalt[:]); err != nil {
		return nil, fmt.Errorf("aead salt read: %w", err)
	}
	if err := <-errCh; err != nil {
		return nil, fmt.Errorf("aead salt write: %w", err)
	}

	var clientSalt, serverSalt []byte
	if isServer {
		clientSalt = remoteSalt[:]
		serverSalt = localSalt[:]
	} else {
		clientSalt = localSalt[:]
		serverSalt = remoteSalt[:]
	}

	c2sKey := deriveAEADKey(token, "tp-c2s-v1", clientSalt, serverSalt)
	s2cKey := deriveAEADKey(token, "tp-s2c-v1", clientSalt, serverSalt)

	var rKey, wKey []byte
	if isServer {
		rKey, wKey = c2sKey, s2cKey
	} else {
		rKey, wKey = s2cKey, c2sKey
	}

	rBlock, err := aes.NewCipher(rKey)
	if err != nil {
		return nil, err
	}
	wBlock, err := aes.NewCipher(wKey)
	if err != nil {
		return nil, err
	}
	rAEAD, err := cipher.NewGCM(rBlock)
	if err != nil {
		return nil, err
	}
	wAEAD, err := cipher.NewGCM(wBlock)
	if err != nil {
		return nil, err
	}

	return &aeadConn{
		Conn:      raw,
		rAEAD:     rAEAD,
		wAEAD:     wAEAD,
		wFrameBuf: make([]byte, 2+aeadMaxChunk+wAEAD.Overhead()),
		rFrameBuf: make([]byte, aeadMaxChunk+rAEAD.Overhead()),
		rPlainBuf: make([]byte, 0, aeadMaxChunk),
	}, nil
}

func deriveAEADKey(token, label string, clientSalt, serverSalt []byte) []byte {
	mac := hmac.New(sha256.New, []byte(token))
	mac.Write([]byte(label))
	mac.Write(clientSalt)
	mac.Write(serverSalt)
	return mac.Sum(nil)
}

func makeNonce(seq uint64) [aeadNonceSize]byte {
	var nonce [aeadNonceSize]byte
	binary.BigEndian.PutUint64(nonce[4:], seq)
	return nonce
}

func (c *aeadConn) Write(p []byte) (int, error) {
	c.wMu.Lock()
	defer c.wMu.Unlock()

	total := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > aeadMaxChunk {
			chunk = p[:aeadMaxChunk]
		}
		nonce := makeNonce(c.wSeq)
		c.wSeq++

		ct := c.wAEAD.Seal(c.wFrameBuf[2:2], nonce[:], chunk, nil)
		binary.BigEndian.PutUint16(c.wFrameBuf[0:2], uint16(len(ct)))

		if _, err := c.Conn.Write(c.wFrameBuf[:2+len(ct)]); err != nil {
			return total, err
		}
		total += len(chunk)
		p = p[len(chunk):]
	}
	return total, nil
}

func (c *aeadConn) Read(p []byte) (int, error) {
	c.rMu.Lock()
	defer c.rMu.Unlock()

	if len(c.readBuf) > 0 {
		n := copy(p, c.readBuf)
		c.readBuf = c.readBuf[n:]
		return n, nil
	}

	var lenBuf [2]byte
	if _, err := io.ReadFull(c.Conn, lenBuf[:]); err != nil {
		return 0, err
	}
	ctLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if ctLen < c.rAEAD.Overhead() || ctLen > aeadMaxChunk+c.rAEAD.Overhead() {
		return 0, fmt.Errorf("aead invalid frame length %d", ctLen)
	}

	ct := c.rFrameBuf[:ctLen]
	if _, err := io.ReadFull(c.Conn, ct); err != nil {
		return 0, err
	}

	nonce := makeNonce(c.rSeq)
	c.rSeq++

	pt, err := c.rAEAD.Open(c.rPlainBuf[:0], nonce[:], ct, nil)
	if err != nil {
		return 0, fmt.Errorf("aead decrypt failed: %w", err)
	}
	c.rPlainBuf = pt

	n := copy(p, pt)
	if n < len(pt) {
		c.readBuf = pt[n:]
	}
	return n, nil
}

type tcpAEADServer struct {
	cfg       *config.Config
	allow     AllowFunc
	onSession SessionHandler
	rawLn     net.Listener
}

func newTCPAEADServer(cfg *config.Config, allow AllowFunc, onSession SessionHandler) (*tcpAEADServer, error) {
	rawLn, err := listenTunedTCP(cfg.Listen)
	if err != nil {
		return nil, fmt.Errorf("tcp-mux listen %s: %w", cfg.Listen, err)
	}
	return &tcpAEADServer{
		cfg:       cfg,
		allow:     allow,
		onSession: onSession,
		rawLn:     rawLn,
	}, nil
}

func (s *tcpAEADServer) Addr() string {
	return s.rawLn.Addr().String()
}

func (s *tcpAEADServer) Serve(ctx context.Context) error {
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
			log.Printf("[hub/tcp-mux] accept error: %v", err)
			continue
		}
		go s.handleConn(rawConn)
	}
}

func (s *tcpAEADServer) Close() error {
	return s.rawLn.Close()
}

func (s *tcpAEADServer) handleConn(rawConn net.Conn) {
	tuneTCPConn(rawConn)
	_ = rawConn.SetDeadline(time.Now().Add(10 * time.Second))

	encConn, err := newAEADConn(rawConn, s.cfg.Token, true)
	if err != nil {
		_ = rawConn.Close()
		return
	}

	info, rejectCode, err := protocol.ReadAndVerifyHandshake(encConn, s.cfg.Token)
	if err != nil {
		_ = protocol.WriteHandshakeReply(encConn, rejectCode)
		_ = encConn.Close()
		log.Printf("[hub/tcp-mux] rejected connection from %s: %v", rawConn.RemoteAddr(), err)
		return
	}
	if !isNodeAllowed(s.allow, info.NodeID) {
		_ = protocol.WriteHandshakeReply(encConn, protocol.HandshakeErrDeny)
		_ = encConn.Close()
		log.Printf("[hub/tcp-mux] denied unlisted node %q from %s", info.NodeID, rawConn.RemoteAddr())
		return
	}
	if err := protocol.WriteHandshakeReply(encConn, protocol.HandshakeOK); err != nil {
		_ = encConn.Close()
		return
	}
	_ = encConn.SetDeadline(time.Time{})

	ym, err := yamux.Server(encConn, defaultYamuxConfig())
	if err != nil {
		_ = encConn.Close()
		log.Printf("[hub/tcp-mux] yamux server init failed for %s: %v", info.NodeID, err)
		return
	}

	s.onSession(AcceptedSession{
		Info:    info,
		Session: &yamuxSession{sess: ym},
	})
}

func dialTCPAEAD(ctx context.Context, cfg *config.Config, poolSlot uint16) (MuxSession, error) {
	nd := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 15 * time.Second}
	rawConn, err := nd.DialContext(ctx, "tcp", cfg.HubAddr)
	if err != nil {
		return nil, fmt.Errorf("tcp-mux dial %s: %w", cfg.HubAddr, err)
	}
	tuneTCPConn(rawConn)
	stopWatch := context.AfterFunc(ctx, func() { _ = rawConn.Close() })
	_ = rawConn.SetDeadline(handshakeDeadline(ctx, 10*time.Second))

	encConn, err := newAEADConn(rawConn, cfg.Token, false)
	if err != nil {
		stopWatch()
		_ = rawConn.Close()
		return nil, fmt.Errorf("tcp-mux aead setup: %w", err)
	}

	if err := protocol.WriteHandshake(encConn, cfg.Token, cfg.NodeID, poolSlot); err != nil {
		stopWatch()
		_ = encConn.Close()
		return nil, fmt.Errorf("tcp-mux handshake write: %w", err)
	}
	caps, err := protocol.ReadHandshakeReplyCaps(encConn)
	stopWatch()
	if err != nil {
		_ = encConn.Close()
		return nil, err
	}
	_ = encConn.SetDeadline(time.Time{})

	ym, err := yamux.Client(encConn, defaultYamuxConfig())
	if err != nil {
		_ = encConn.Close()
		return nil, fmt.Errorf("tcp-mux yamux client: %w", err)
	}
	return &yamuxSession{sess: ym, fastOpen: caps&protocol.HandshakeCapFastOpen != 0}, nil
}
