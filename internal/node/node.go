package node

import (
	"context"
	"fmt"
	"io"
	"log"
	"math/rand"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/farazghri-cloud/tunnelplus/internal/config"
	tpcrypto "github.com/farazghri-cloud/tunnelplus/internal/crypto"
	"github.com/farazghri-cloud/tunnelplus/internal/protocol"
	"github.com/farazghri-cloud/tunnelplus/internal/transport"
)

// Node runs on each Foreign Server and maintains a pool of reverse encrypted
// multiplexed tunnels to the Iran Hub.
type Node struct {
	cfg           *config.Config
	activeConns   atomic.Int64
	activeStreams atomic.Int64
	bytesTX       atomic.Int64
	bytesRX       atomic.Int64
}

// New creates a Foreign Node instance.
func New(cfg *config.Config) (*Node, error) {
	if cfg.Mode != config.ModeNode {
		return nil, fmt.Errorf("expected node config, got mode %q", cfg.Mode)
	}
	return &Node{cfg: cfg}, nil
}

// ActiveSessions returns how many pooled sessions are currently connected to the Hub.
func (n *Node) ActiveSessions() int64 {
	return n.activeConns.Load()
}

// Run starts the Foreign Node in either Direct mode (listening for Iran Hub connections)
// or Reverse mode (spawning pool_size outbound workers to the Iran Hub).
func (n *Node) Run(ctx context.Context) error {
	if n.cfg.Listen != "" {
		return n.runDirectServer(ctx)
	}
	log.Printf("[node/%s] starting reverse mode (hub=%s, transport=%s, pool_size=%d)",
		n.cfg.NodeID, n.cfg.HubAddr, n.cfg.Transport, n.cfg.PoolSize)

	var wg sync.WaitGroup
	for slot := 0; slot < n.cfg.PoolSize; slot++ {
		wg.Add(1)
		go func(poolSlot uint16) {
			defer wg.Done()
			n.runWorker(ctx, poolSlot)
		}(uint16(slot))
	}

	wg.Wait()
	return nil
}

func (n *Node) runDirectServer(ctx context.Context) error {
	cert, pin, err := tpcrypto.EnsureHubCertificate(n.cfg.TLS)
	if err != nil {
		return err
	}

	srv, err := transport.NewServer(n.cfg, cert, nil, func(acc transport.AcceptedSession) {
		active := n.activeConns.Add(1)
		log.Printf("[node/%s] direct hub connected (slot=%d, remote=%s, active_pool=%d)",
			n.cfg.NodeID, acc.Info.PoolSlot, acc.Session.RemoteAddr(), active)
		go func() {
			serveErr := n.serveSession(ctx, acc.Session)
			_ = acc.Session.Close()
			rem := n.activeConns.Add(-1)
			if ctx.Err() == nil {
				log.Printf("[node/%s] direct hub slot=%d disconnected: %v (active_pool=%d)",
					n.cfg.NodeID, acc.Info.PoolSlot, serveErr, rem)
			}
		}()
	})
	if err != nil {
		return err
	}

	log.Printf("[node/%s] listening in DIRECT mode on %s (transport=%s, cert_pin=%s)",
		n.cfg.NodeID, srv.Addr(), n.cfg.Transport, pin)
	return srv.Serve(ctx)
}

func (n *Node) runWorker(ctx context.Context, slot uint16) {
	backoff := n.cfg.ReconnectMin.Duration
	maxBackoff := n.cfg.ReconnectMax.Duration
	if backoff <= 0 {
		backoff = time.Second
	}
	if maxBackoff < backoff {
		maxBackoff = 15 * time.Second
	}

	// Small initial stagger so pool workers don't stampede simultaneously
	if slot > 0 {
		stagger := time.Duration(slot) * 150 * time.Millisecond
		select {
		case <-ctx.Done():
			return
		case <-time.After(stagger):
		}
	}

	for {
		if ctx.Err() != nil {
			return
		}

		sess, err := transport.Dial(ctx, n.cfg, slot)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			log.Printf("[node/%s] slot #%d dial failed: %v (retrying in %s)", n.cfg.NodeID, slot, err, backoff)
			sleepWithJitter(ctx, backoff)
			backoff *= 2
			if backoff > maxBackoff {
				backoff = maxBackoff
			}
			continue
		}

		backoff = n.cfg.ReconnectMin.Duration
		active := n.activeConns.Add(1)
		log.Printf("[node/%s] slot #%d connected to hub %s via %s (active_pool=%d/%d)",
			n.cfg.NodeID, slot, n.cfg.HubAddr, n.cfg.Transport, active, n.cfg.PoolSize)

		serveErr := n.serveSession(ctx, sess)

		_ = sess.Close()
		rem := n.activeConns.Add(-1)
		if ctx.Err() != nil {
			return
		}
		log.Printf("[node/%s] slot #%d disconnected: %v (active_pool=%d/%d), reconnecting...",
			n.cfg.NodeID, slot, serveErr, rem, n.cfg.PoolSize)
		sleepWithJitter(ctx, backoff)
	}
}

func (n *Node) serveSession(ctx context.Context, sess transport.MuxSession) error {
	for {
		stream, err := sess.AcceptStream(ctx)
		if err != nil {
			return err
		}
		go n.handleStream(ctx, stream)
	}
}

func (n *Node) handleStream(ctx context.Context, stream net.Conn) {
	_ = stream.SetDeadline(time.Now().Add(10 * time.Second))
	streamType, targetAddr, err := protocol.ReadStreamHeader(stream)
	if err != nil {
		_ = stream.Close()
		return
	}

	switch streamType {
	case protocol.StreamTypePing:
		var payload [8]byte
		if _, err := io.ReadFull(stream, payload[:]); err == nil {
			_, _ = stream.Write(payload[:])
		}
		_ = stream.Close()

	case protocol.StreamTypeTCP:
		n.handleTCPStream(ctx, stream, targetAddr)

	case protocol.StreamTypeUDP:
		n.handleUDPStream(ctx, stream, targetAddr)

	default:
		_ = protocol.WriteStreamReply(stream, protocol.StreamReplyFail)
		_ = stream.Close()
	}
}

func (n *Node) handleTCPStream(ctx context.Context, stream net.Conn, targetAddr string) {
	dialer := &net.Dialer{Timeout: 8 * time.Second, KeepAlive: 15 * time.Second}
	targetConn, err := dialer.DialContext(ctx, "tcp", targetAddr)
	if err != nil {
		_ = protocol.WriteStreamReply(stream, protocol.StreamReplyFail)
		_ = stream.Close()
		return
	}
	if tc, ok := targetConn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(15 * time.Second)
	}

	if err := protocol.WriteStreamReply(stream, protocol.StreamReplyOK); err != nil {
		_ = targetConn.Close()
		_ = stream.Close()
		return
	}
	_ = stream.SetDeadline(time.Time{})

	n.activeStreams.Add(1)
	defer n.activeStreams.Add(-1)

	protocol.ProxyBidirectional(stream, targetConn, &n.bytesTX, &n.bytesRX)
}

func (n *Node) handleUDPStream(ctx context.Context, stream net.Conn, targetAddr string) {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	targetConn, err := dialer.DialContext(ctx, "udp", targetAddr)
	if err != nil {
		_ = protocol.WriteStreamReply(stream, protocol.StreamReplyFail)
		_ = stream.Close()
		return
	}
	defer targetConn.Close()
	defer stream.Close()

	if err := protocol.WriteStreamReply(stream, protocol.StreamReplyOK); err != nil {
		return
	}
	_ = stream.SetDeadline(time.Time{})

	timeout := n.cfg.UDPTimeout.Duration
	if timeout <= 0 {
		timeout = 60 * time.Second
	}

	n.activeStreams.Add(1)
	defer n.activeStreams.Add(-1)

	done := make(chan struct{})
	var once sync.Once
	closeBoth := func() {
		once.Do(func() {
			close(done)
			_ = targetConn.Close()
			_ = stream.Close()
		})
	}

	// Cancel if parent ctx is cancelled
	go func() {
		select {
		case <-ctx.Done():
			closeBoth()
		case <-done:
		}
	}()

	var wg sync.WaitGroup
	wg.Add(2)

	// Hub -> Local UDP target
	go func() {
		defer wg.Done()
		defer closeBoth()
		buf := make([]byte, 65535)
		for {
			_ = stream.SetReadDeadline(time.Now().Add(timeout))
			rn, err := protocol.ReadUDPDatagram(stream, buf)
			if err != nil {
				return
			}
			if rn > 0 {
				n.bytesRX.Add(int64(rn))
				_ = targetConn.SetWriteDeadline(time.Now().Add(5 * time.Second))
				if _, werr := targetConn.Write(buf[:rn]); werr != nil {
					return
				}
			}
		}
	}()

	// Local UDP target -> Hub
	go func() {
		defer wg.Done()
		defer closeBoth()
		buf := make([]byte, 65535)
		for {
			_ = targetConn.SetReadDeadline(time.Now().Add(timeout))
			rn, err := targetConn.Read(buf)
			if err != nil {
				return
			}
			if rn > 0 {
				n.bytesTX.Add(int64(rn))
				_ = stream.SetWriteDeadline(time.Now().Add(10 * time.Second))
				if werr := protocol.WriteUDPDatagram(stream, buf[:rn]); werr != nil {
					return
				}
			}
		}
	}()

	wg.Wait()
}

func sleepWithJitter(ctx context.Context, base time.Duration) {
	jitter := time.Duration(rand.Int63n(int64(base/4 + 1)))
	t := time.NewTimer(base + jitter)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}
