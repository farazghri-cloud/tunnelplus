package transport

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/farazghri-cloud/tunnelplus/internal/config"
	"github.com/farazghri-cloud/tunnelplus/internal/protocol"
)

const (
	udpObfsMagic      = "TPUG"
	udpObfsIVSize     = 12
	udpObfsHdrSize    = 4 + 1 + 4 // magic(4) + kind(1) + flowID(4)
	udpObfsMaxChunk   = 1280      // safe below 1500 MTU to avoid IP fragmentation on Iran links
	udpObfsHello      = byte(0x01)
	udpObfsHelloReply = byte(0x02)
	udpObfsData       = byte(0x03)
	udpObfsClose      = byte(0x04)
)

// UnreliableStream marks a stateless UDP stream (udp-obfs) so benchmark senders can tolerate
// natural WAN UDP packet loss while real WireGuard traffic stays 100% zero-HoL stateless UDP.
type UnreliableStream interface {
	IsUnreliableUDP() bool
}

func makeUDPObfsCipher(token string) (cipher.Block, error) {
	key := sha256.Sum256([]byte("tp-udp-obfs-aes256:" + token))
	return aes.NewCipher(key[:])
}

func sealUDPObfsPacket(block cipher.Block, kind byte, flowID uint32, body []byte) ([]byte, error) {
	out := make([]byte, udpObfsIVSize+udpObfsHdrSize+len(body))
	if _, err := rand.Read(out[:udpObfsIVSize]); err != nil {
		return nil, err
	}
	var iv [aes.BlockSize]byte
	copy(iv[:udpObfsIVSize], out[:udpObfsIVSize])

	plain := out[udpObfsIVSize:]
	copy(plain[0:4], udpObfsMagic)
	plain[4] = kind
	binary.BigEndian.PutUint32(plain[5:9], flowID)
	copy(plain[9:], body)

	cipher.NewCTR(block, iv[:]).XORKeyStream(plain, plain)
	return out, nil
}

func openUDPObfsPacket(block cipher.Block, raw []byte) (kind byte, flowID uint32, body []byte, ok bool) {
	if len(raw) < udpObfsIVSize+udpObfsHdrSize {
		return 0, 0, nil, false
	}
	var iv [aes.BlockSize]byte
	copy(iv[:udpObfsIVSize], raw[:udpObfsIVSize])

	plain := make([]byte, len(raw)-udpObfsIVSize)
	cipher.NewCTR(block, iv[:]).XORKeyStream(plain, raw[udpObfsIVSize:])
	if string(plain[0:4]) != udpObfsMagic {
		return 0, 0, nil, false
	}
	return plain[4], binary.BigEndian.Uint32(plain[5:9]), plain[9:], true
}

// ---------- Server Side (Foreign Node) ----------

type udpObfsServer struct {
	cfg       *config.Config
	allow     AllowFunc
	onSession SessionHandler
	block     cipher.Block
	uc        *net.UDPConn

	mu       sync.Mutex
	closed   bool
	sessions map[string]*udpObfsServerSession // keyed by remote UDP addr
}

func newUDPObfsServer(cfg *config.Config, allow AllowFunc, onSession SessionHandler) (*udpObfsServer, error) {
	block, err := makeUDPObfsCipher(cfg.Token)
	if err != nil {
		return nil, err
	}
	addr, err := net.ResolveUDPAddr("udp", cfg.Listen)
	if err != nil {
		return nil, fmt.Errorf("udp-obfs resolve %s: %w", cfg.Listen, err)
	}
	uc, err := net.ListenUDP("udp", addr)
	if err != nil {
		return nil, fmt.Errorf("udp-obfs listen %s: %w", cfg.Listen, err)
	}
	_ = uc.SetReadBuffer(8 * 1024 * 1024)
	_ = uc.SetWriteBuffer(8 * 1024 * 1024)

	return &udpObfsServer{
		cfg:       cfg,
		allow:     allow,
		onSession: onSession,
		block:     block,
		uc:        uc,
		sessions:  make(map[string]*udpObfsServerSession),
	}, nil
}

func (s *udpObfsServer) Addr() string { return s.uc.LocalAddr().String() }

func (s *udpObfsServer) Serve(ctx context.Context) error {
	go func() {
		<-ctx.Done()
		_ = s.Close()
	}()

	buf := make([]byte, 65535)
	for {
		n, raddr, err := s.uc.ReadFromUDP(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				s.closeAllSessions()
				return nil
			}
			log.Printf("[hub/udp-obfs] read error: %v", err)
			continue
		}
		kind, flowID, body, ok := openUDPObfsPacket(s.block, buf[:n])
		if !ok {
			// Silent drop for invalid tokens / active probes
			continue
		}

		rkey := raddr.String()
		switch kind {
		case udpObfsHello:
			s.handleHello(raddr, rkey, flowID, body)
		case udpObfsData:
			s.mu.Lock()
			sess := s.sessions[rkey]
			s.mu.Unlock()
			if sess != nil {
				sess.deliverData(flowID, body)
			}
		case udpObfsClose:
			s.mu.Lock()
			sess := s.sessions[rkey]
			s.mu.Unlock()
			if sess != nil {
				sess.closeFlow(flowID, false)
			}
		}
	}
}

func (s *udpObfsServer) handleHello(raddr *net.UDPAddr, rkey string, flowID uint32, body []byte) {
	if len(body) < 3 {
		return
	}
	slot := binary.BigEndian.Uint16(body[0:2])
	idLen := int(body[2])
	if idLen == 0 || idLen > 64 || len(body) < 3+idLen {
		return
	}
	nodeID := string(body[3 : 3+idLen])
	if !isNodeAllowed(s.allow, nodeID) {
		if pkt, err := sealUDPObfsPacket(s.block, udpObfsHelloReply, flowID, []byte{0x01, protocol.HandshakeErrDeny}); err == nil {
			_, _ = s.uc.WriteToUDP(pkt, raddr)
		}
		return
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	// Prune closed or idle (>5m) legacy client-port sessions so map never grows unbounded over reconnects
	if len(s.sessions) > 64 {
		cutoff := time.Now().Add(-5 * time.Minute).UnixNano()
		for k, old := range s.sessions {
			if k != rkey && (old.IsClosed() || old.lastSeen.Load() < cutoff) {
				delete(s.sessions, k)
				go old.Close()
			}
		}
	}
	sess, exists := s.sessions[rkey]
	if !exists || sess.IsClosed() {
		sess = newUDPObfsServerSession(s.uc, raddr, s.block)
		s.sessions[rkey] = sess
		s.mu.Unlock()
		s.onSession(AcceptedSession{
			Info: protocol.HandshakeInfo{
				NodeID:   nodeID,
				PoolSlot: slot,
				SentAt:   time.Now(),
			},
			Session: sess,
		})
	} else {
		sess.lastSeen.Store(time.Now().UnixNano())
		s.mu.Unlock()
	}

	if pkt, err := sealUDPObfsPacket(s.block, udpObfsHelloReply, flowID, []byte{0x00, 0x00}); err == nil {
		_, _ = s.uc.WriteToUDP(pkt, raddr)
	}
}

func (s *udpObfsServer) Close() error {
	s.closeAllSessions()
	return s.uc.Close()
}

func (s *udpObfsServer) closeAllSessions() {
	s.mu.Lock()
	s.closed = true
	toClose := make([]*udpObfsServerSession, 0, len(s.sessions))
	for k, sess := range s.sessions {
		toClose = append(toClose, sess)
		delete(s.sessions, k)
	}
	s.mu.Unlock()
	for _, sess := range toClose {
		_ = sess.Close()
	}
}

type udpObfsServerSession struct {
	uc         *net.UDPConn
	remoteAddr *net.UDPAddr
	block      cipher.Block

	acceptCh chan net.Conn
	doneCh   chan struct{}
	lastSeen atomic.Int64

	mu     sync.Mutex
	closed bool
	flows  map[uint32]*udpObfsStream
}

func newUDPObfsServerSession(uc *net.UDPConn, remoteAddr *net.UDPAddr, block cipher.Block) *udpObfsServerSession {
	s := &udpObfsServerSession{
		uc:         uc,
		remoteAddr: remoteAddr,
		block:      block,
		acceptCh:   make(chan net.Conn, 256),
		doneCh:     make(chan struct{}),
		flows:      make(map[uint32]*udpObfsStream),
	}
	s.lastSeen.Store(time.Now().UnixNano())
	return s
}

func (s *udpObfsServerSession) sendPacket(kind byte, flowID uint32, body []byte) error {
	pkt, err := sealUDPObfsPacket(s.block, kind, flowID, body)
	if err != nil {
		return err
	}
	_, err = s.uc.WriteToUDP(pkt, s.remoteAddr)
	return err
}

func (s *udpObfsServerSession) deliverData(flowID uint32, body []byte) {
	s.lastSeen.Store(time.Now().UnixNano())
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	st, ok := s.flows[flowID]
	if !ok {
		st = newUDPObfsStream(flowID, s.uc.LocalAddr(), s.remoteAddr, s.sendPacket, func(id uint32) {
			s.closeFlow(id, true)
		})
		s.flows[flowID] = st
		select {
		case s.acceptCh <- st:
		default:
			delete(s.flows, flowID)
			s.mu.Unlock()
			_ = st.localClose()
			return
		}
	}
	s.mu.Unlock()
	st.enqueue(body)
}

func (s *udpObfsServerSession) closeFlow(flowID uint32, notifyPeer bool) {
	s.mu.Lock()
	st, ok := s.flows[flowID]
	if ok {
		delete(s.flows, flowID)
	}
	s.mu.Unlock()
	if ok {
		_ = st.localClose()
	}
	if notifyPeer {
		_ = s.sendPacket(udpObfsClose, flowID, nil)
	}
}

func (s *udpObfsServerSession) OpenStream(_ context.Context) (net.Conn, error) {
	return nil, errors.New("udp-obfs server session does not open outbound streams (use Direct Mode)")
}

func (s *udpObfsServerSession) AcceptStream(ctx context.Context) (net.Conn, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-s.doneCh:
		return nil, net.ErrClosed
	case c := <-s.acceptCh:
		return c, nil
	}
}

func (s *udpObfsServerSession) Done() <-chan struct{} { return s.doneCh }

func (s *udpObfsServerSession) IsClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

func (s *udpObfsServerSession) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	close(s.doneCh)
	flows := make([]*udpObfsStream, 0, len(s.flows))
	for id, st := range s.flows {
		flows = append(flows, st)
		delete(s.flows, id)
	}
	s.mu.Unlock()
	for _, st := range flows {
		_ = st.localClose()
	}
	return nil
}

func (s *udpObfsServerSession) RemoteAddr() net.Addr { return s.remoteAddr }

// ---------- Client Side (Iran Hub) ----------

type udpObfsClientSession struct {
	uc         *net.UDPConn
	remoteAddr net.Addr
	block      cipher.Block

	nextFlow atomic.Uint32
	doneCh   chan struct{}

	mu     sync.Mutex
	closed bool
	flows  map[uint32]*udpObfsStream
}

func dialUDPObfs(ctx context.Context, cfg *config.Config, poolSlot uint16) (MuxSession, error) {
	block, err := makeUDPObfsCipher(cfg.Token)
	if err != nil {
		return nil, err
	}
	raddr, err := net.ResolveUDPAddr("udp", cfg.HubAddr)
	if err != nil {
		return nil, fmt.Errorf("udp-obfs resolve %s: %w", cfg.HubAddr, err)
	}
	uc, err := net.DialUDP("udp", nil, raddr)
	if err != nil {
		return nil, fmt.Errorf("udp-obfs dial %s: %w", cfg.HubAddr, err)
	}
	_ = uc.SetReadBuffer(8 * 1024 * 1024)
	_ = uc.SetWriteBuffer(8 * 1024 * 1024)

	// Send Hello with retries (UDP-resilient handshake)
	helloBody := make([]byte, 3+len(cfg.NodeID))
	binary.BigEndian.PutUint16(helloBody[0:2], poolSlot)
	helloBody[2] = byte(len(cfg.NodeID))
	copy(helloBody[3:], cfg.NodeID)

	pkt, err := sealUDPObfsPacket(block, udpObfsHello, 0, helloBody)
	if err != nil {
		_ = uc.Close()
		return nil, err
	}

	stopWatch := context.AfterFunc(ctx, func() { _ = uc.Close() })
	defer stopWatch()

	buf := make([]byte, 2048)
	var handshook bool
	for attempt := 0; attempt < 2 && !handshook; attempt++ {
		if ctx.Err() != nil {
			_ = uc.Close()
			return nil, ctx.Err()
		}
		if _, werr := uc.Write(pkt); werr != nil {
			_ = uc.Close()
			return nil, fmt.Errorf("udp-obfs hello write: %w", werr)
		}
		_ = uc.SetReadDeadline(time.Now().Add(900 * time.Millisecond))
		n, rerr := uc.Read(buf)
		if rerr != nil {
			continue
		}
		kind, _, body, ok := openUDPObfsPacket(block, buf[:n])
		if ok && kind == udpObfsHelloReply && len(body) >= 2 {
			if body[0] != 0x00 {
				_ = uc.Close()
				return nil, fmt.Errorf("udp-obfs handshake rejected (code 0x%02x)", body[1])
			}
			handshook = true
		}
	}
	if !handshook {
		_ = uc.Close()
		return nil, fmt.Errorf("udp-obfs handshake %s: timeout (UDP port may be blocked)", cfg.HubAddr)
	}
	_ = uc.SetReadDeadline(time.Time{})

	sess := &udpObfsClientSession{
		uc:         uc,
		remoteAddr: raddr,
		block:      block,
		doneCh:     make(chan struct{}),
		flows:      make(map[uint32]*udpObfsStream),
	}
	go sess.readLoop()
	return sess, nil
}

func (s *udpObfsClientSession) sendPacket(kind byte, flowID uint32, body []byte) error {
	pkt, err := sealUDPObfsPacket(s.block, kind, flowID, body)
	if err != nil {
		return err
	}
	_, err = s.uc.Write(pkt)
	return err
}

func (s *udpObfsClientSession) readLoop() {
	buf := make([]byte, 65535)
	for {
		n, err := s.uc.Read(buf)
		if err != nil {
			_ = s.Close()
			return
		}
		kind, flowID, body, ok := openUDPObfsPacket(s.block, buf[:n])
		if !ok {
			continue
		}
		switch kind {
		case udpObfsData:
			s.mu.Lock()
			st := s.flows[flowID]
			s.mu.Unlock()
			if st != nil {
				st.enqueue(body)
			}
		case udpObfsClose:
			s.closeFlow(flowID, false)
		}
	}
}

func (s *udpObfsClientSession) closeFlow(flowID uint32, notifyPeer bool) {
	s.mu.Lock()
	st, ok := s.flows[flowID]
	if ok {
		delete(s.flows, flowID)
	}
	s.mu.Unlock()
	if ok {
		_ = st.localClose()
	}
	if notifyPeer {
		_ = s.sendPacket(udpObfsClose, flowID, nil)
	}
}

func (s *udpObfsClientSession) OpenStream(_ context.Context) (net.Conn, error) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, net.ErrClosed
	}
	flowID := s.nextFlow.Add(1)
	if flowID == 0 {
		flowID = s.nextFlow.Add(1)
	}
	st := newUDPObfsStream(flowID, s.uc.LocalAddr(), s.remoteAddr, s.sendPacket, func(id uint32) {
		s.closeFlow(id, true)
	})
	s.flows[flowID] = st
	s.mu.Unlock()
	return st, nil
}

func (s *udpObfsClientSession) AcceptStream(_ context.Context) (net.Conn, error) {
	return nil, errors.New("udp-obfs requires Direct Mode (Iran -> Foreign)")
}

func (s *udpObfsClientSession) Done() <-chan struct{} { return s.doneCh }

func (s *udpObfsClientSession) IsClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

func (s *udpObfsClientSession) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	close(s.doneCh)
	flows := make([]*udpObfsStream, 0, len(s.flows))
	for id, st := range s.flows {
		flows = append(flows, st)
		delete(s.flows, id)
	}
	s.mu.Unlock()
	for _, st := range flows {
		_ = st.localClose()
	}
	return s.uc.Close()
}

func (s *udpObfsClientSession) RemoteAddr() net.Addr { return s.remoteAddr }

// ---------- Stateless UDP Flow net.Conn Adapter ----------

type udpObfsStream struct {
	flowID     uint32
	localAddr  net.Addr
	remoteAddr net.Addr
	sendFn     func(kind byte, flowID uint32, body []byte) error
	onClose    func(flowID uint32)

	rxCh     chan []byte
	doneCh   chan struct{}
	rMu      sync.Mutex
	leftover []byte

	dlMu          sync.Mutex
	readDeadline  time.Time
	deadlineWake  chan struct{}
	closeOnce     sync.Once
	closed        atomic.Bool
}

func newUDPObfsStream(
	flowID uint32,
	localAddr, remoteAddr net.Addr,
	sendFn func(byte, uint32, []byte) error,
	onClose func(uint32),
) *udpObfsStream {
	return &udpObfsStream{
		flowID:       flowID,
		localAddr:    localAddr,
		remoteAddr:   remoteAddr,
		sendFn:       sendFn,
		onClose:      onClose,
		rxCh:         make(chan []byte, 256),
		doneCh:       make(chan struct{}),
		deadlineWake: make(chan struct{}, 1),
	}
}

func (s *udpObfsStream) IsUnreliableUDP() bool { return true }

func (s *udpObfsStream) enqueue(body []byte) {
	if s.closed.Load() {
		return
	}
	cp := make([]byte, len(body))
	copy(cp, body)
	select {
	case s.rxCh <- cp:
	default:
		// Drop oldest/excess datagram instead of stalling UDP reader loop (zero HoL!)
	}
}

func (s *udpObfsStream) Read(p []byte) (int, error) {
	s.rMu.Lock()
	defer s.rMu.Unlock()

	if len(s.leftover) > 0 {
		n := copy(p, s.leftover)
		s.leftover = s.leftover[n:]
		return n, nil
	}

	for {
		s.dlMu.Lock()
		dl := s.readDeadline
		s.dlMu.Unlock()

		var timer *time.Timer
		var timerC <-chan time.Time
		if !dl.IsZero() {
			rem := time.Until(dl)
			if rem <= 0 {
				return 0, osTimeoutError{}
			}
			timer = time.NewTimer(rem)
			timerC = timer.C
		}

		select {
		case pkt := <-s.rxCh:
			if timer != nil {
				timer.Stop()
			}
			n := copy(p, pkt)
			if n < len(pkt) {
				s.leftover = pkt[n:]
			}
			return n, nil
		case <-s.doneCh:
			if timer != nil {
				timer.Stop()
			}
			return 0, io.EOF
		case <-s.deadlineWake:
			if timer != nil {
				timer.Stop()
			}
			continue
		case <-timerC:
			return 0, osTimeoutError{}
		}
	}
}

func (s *udpObfsStream) Write(p []byte) (int, error) {
	if s.closed.Load() {
		return 0, net.ErrClosed
	}
	if len(p) <= udpObfsMaxChunk {
		if err := s.sendFn(udpObfsData, s.flowID, p); err != nil {
			return 0, err
		}
		return len(p), nil
	}
	total := 0
	for len(p) > 0 {
		if s.closed.Load() {
			return total, net.ErrClosed
		}
		chunk := p
		if len(chunk) > udpObfsMaxChunk {
			chunk = p[:udpObfsMaxChunk]
		}
		if err := s.sendFn(udpObfsData, s.flowID, chunk); err != nil {
			return total, err
		}
		total += len(chunk)
		p = p[len(chunk):]
	}
	return total, nil
}

func (s *udpObfsStream) localClose() error {
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		close(s.doneCh)
	})
	return nil
}

func (s *udpObfsStream) Close() error {
	wasClosed := s.closed.Swap(true)
	_ = s.localClose()
	if !wasClosed && s.onClose != nil {
		s.onClose(s.flowID)
	}
	return nil
}

func (s *udpObfsStream) LocalAddr() net.Addr  { return s.localAddr }
func (s *udpObfsStream) RemoteAddr() net.Addr { return s.remoteAddr }
func (s *udpObfsStream) SetDeadline(t time.Time) error {
	return s.SetReadDeadline(t)
}
func (s *udpObfsStream) SetReadDeadline(t time.Time) error {
	s.dlMu.Lock()
	s.readDeadline = t
	s.dlMu.Unlock()
	select {
	case s.deadlineWake <- struct{}{}:
	default:
	}
	return nil
}
func (s *udpObfsStream) SetWriteDeadline(_ time.Time) error { return nil }

type osTimeoutError struct{}

func (osTimeoutError) Error() string   { return "i/o timeout" }
func (osTimeoutError) Timeout() bool   { return true }
func (osTimeoutError) Temporary() bool { return true }
