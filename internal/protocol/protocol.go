package protocol

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const (
	MagicBytes       = "TP01"
	MaxClockSkewSecs = 120

	HandshakeOK       byte = 0x00
	HandshakeErrAuth  byte = 0x01
	HandshakeErrSkew  byte = 0x02
	HandshakeErrDeny  byte = 0x03
	HandshakeErrProto byte = 0x04

	// Handshake capability bitmask sent in reply byte[1] when status == HandshakeOK.
	HandshakeCapFastOpen byte = 0x01

	StreamTypeTCP     byte = 0x01
	StreamTypeUDP     byte = 0x02
	StreamTypePing    byte = 0x03
	StreamTypeBench   byte = 0x04
	StreamTypeTCPFast byte = 0x11 // 0-RTT optimistic TCP open (no StreamReplyOK wait)

	StreamReplyOK   byte = 0x00
	StreamReplyFail byte = 0x01

	MaxUDPDatagramSize = 65507
)

var bufPool = sync.Pool{
	New: func() any {
		// 16 KiB matches TLS 1.3 max record size — optimal throughput with 4x lower RAM under 3,000+ streams
		b := make([]byte, 16*1024)
		return &b
	},
}

// HandshakeInfo holds verified peer identity from a tunnel session handshake.
type HandshakeInfo struct {
	NodeID   string
	PoolSlot uint16
	SentAt   time.Time
}

// WriteHandshake writes a signed TP01 session handshake to w.
// Format: Magic(4) | Timestamp(8) | Nonce(16) | NodeIDLen(1) | NodeID(N) | PoolSlot(2) | HMAC-SHA256(32)
func WriteHandshake(w io.Writer, token, nodeID string, poolSlot uint16) error {
	if len(nodeID) == 0 || len(nodeID) > 64 {
		return fmt.Errorf("invalid node_id length: %d", len(nodeID))
	}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return err
	}

	ts := time.Now().Unix()
	payloadLen := 4 + 8 + 16 + 1 + len(nodeID) + 2
	buf := make([]byte, payloadLen+sha256.Size)

	copy(buf[0:4], MagicBytes)
	binary.BigEndian.PutUint64(buf[4:12], uint64(ts))
	copy(buf[12:28], nonce)
	buf[28] = byte(len(nodeID))
	copy(buf[29:29+len(nodeID)], nodeID)
	binary.BigEndian.PutUint16(buf[29+len(nodeID):31+len(nodeID)], poolSlot)

	mac := computeHMAC(token, buf[:payloadLen])
	copy(buf[payloadLen:], mac)

	_, err := w.Write(buf)
	return err
}

// ReadAndVerifyHandshake reads and cryptographically verifies a TP01 handshake.
// Returns (info, rejectCode, err). If err != nil, rejectCode indicates the reason.
func ReadAndVerifyHandshake(r io.Reader, token string) (HandshakeInfo, byte, error) {
	header := make([]byte, 4+8+16+1)
	if _, err := io.ReadFull(r, header); err != nil {
		return HandshakeInfo{}, HandshakeErrProto, fmt.Errorf("read handshake header: %w", err)
	}
	if string(header[0:4]) != MagicBytes {
		return HandshakeInfo{}, HandshakeErrProto, errors.New("invalid magic bytes")
	}

	ts := int64(binary.BigEndian.Uint64(header[4:12]))
	nodeLen := int(header[28])
	if nodeLen == 0 || nodeLen > 64 {
		return HandshakeInfo{}, HandshakeErrProto, fmt.Errorf("invalid node_id length %d", nodeLen)
	}

	rest := make([]byte, nodeLen+2+sha256.Size)
	if _, err := io.ReadFull(r, rest); err != nil {
		return HandshakeInfo{}, HandshakeErrProto, fmt.Errorf("read handshake body: %w", err)
	}

	nodeID := string(rest[:nodeLen])
	poolSlot := binary.BigEndian.Uint16(rest[nodeLen : nodeLen+2])
	gotMAC := rest[nodeLen+2:]

	payload := make([]byte, 0, len(header)+nodeLen+2)
	payload = append(payload, header...)
	payload = append(payload, rest[:nodeLen+2]...)

	expectedMAC := computeHMAC(token, payload)
	if !hmac.Equal(gotMAC, expectedMAC) {
		return HandshakeInfo{}, HandshakeErrAuth, errors.New("HMAC authentication failed")
	}

	now := time.Now().Unix()
	diff := now - ts
	if diff < 0 {
		diff = -diff
	}
	if diff > MaxClockSkewSecs {
		return HandshakeInfo{}, HandshakeErrSkew, fmt.Errorf("handshake timestamp skew %ds exceeds %ds", diff, MaxClockSkewSecs)
	}

	return HandshakeInfo{
		NodeID:   nodeID,
		PoolSlot: poolSlot,
		SentAt:   time.Unix(ts, 0),
	}, HandshakeOK, nil
}

// WriteHandshakeReply writes the 2-byte hub handshake acknowledgment.
// When status == HandshakeOK, byte[1] advertises supported capabilities (backward-compatible).
func WriteHandshakeReply(w io.Writer, status byte) error {
	var resp [2]byte
	if status == HandshakeOK {
		resp[0] = 0x00
		resp[1] = HandshakeCapFastOpen
	} else {
		resp[0] = 0x01
		resp[1] = status
	}
	_, err := w.Write(resp[:])
	return err
}

// ReadHandshakeReply reads the hub handshake acknowledgment.
func ReadHandshakeReply(r io.Reader) error {
	_, err := ReadHandshakeReplyCaps(r)
	return err
}

// ReadHandshakeReplyCaps reads the hub handshake acknowledgment and returns advertised capability bits.
func ReadHandshakeReplyCaps(r io.Reader) (byte, error) {
	var resp [2]byte
	if _, err := io.ReadFull(r, resp[:]); err != nil {
		return 0, fmt.Errorf("read handshake reply: %w", err)
	}
	if resp[0] == 0x00 {
		return resp[1], nil
	}
	switch resp[1] {
	case HandshakeErrAuth:
		return 0, errors.New("hub rejected handshake: invalid token")
	case HandshakeErrSkew:
		return 0, errors.New("hub rejected handshake: server clocks out of sync (>120s)")
	case HandshakeErrDeny:
		return 0, errors.New("hub rejected handshake: node_id not in allowed_nodes")
	default:
		return 0, fmt.Errorf("hub rejected handshake: code 0x%02x", resp[1])
	}
}

// WriteStreamHeader writes the per-stream header sent from Hub to Node.
// Format: Type(1) | AddrLen(1) | Addr(N)
func WriteStreamHeader(w io.Writer, streamType byte, targetAddr string) error {
	if len(targetAddr) > 255 {
		return fmt.Errorf("target address too long: %d", len(targetAddr))
	}
	buf := make([]byte, 2+len(targetAddr))
	buf[0] = streamType
	buf[1] = byte(len(targetAddr))
	copy(buf[2:], targetAddr)
	_, err := w.Write(buf)
	return err
}

// ReadStreamHeader reads a stream opening header.
func ReadStreamHeader(r io.Reader) (byte, string, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, "", err
	}
	addrLen := int(hdr[1])
	if addrLen == 0 {
		return hdr[0], "", nil
	}
	addr := make([]byte, addrLen)
	if _, err := io.ReadFull(r, addr); err != nil {
		return 0, "", err
	}
	return hdr[0], string(addr), nil
}

// WriteStreamReply writes the 1-byte status reply from Node to Hub.
func WriteStreamReply(w io.Writer, code byte) error {
	_, err := w.Write([]byte{code})
	return err
}

// ReadStreamReply reads the 1-byte status reply from Node.
func ReadStreamReply(r io.Reader) error {
	var b [1]byte
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return err
	}
	if b[0] != StreamReplyOK {
		return fmt.Errorf("remote target dial failed (code 0x%02x)", b[0])
	}
	return nil
}

// WriteUDPDatagram writes a uint16 length-prefixed UDP payload onto a stream.
func WriteUDPDatagram(w io.Writer, payload []byte) error {
	if len(payload) > MaxUDPDatagramSize {
		return fmt.Errorf("UDP datagram too large: %d", len(payload))
	}
	frame := make([]byte, 2+len(payload))
	binary.BigEndian.PutUint16(frame[0:2], uint16(len(payload)))
	copy(frame[2:], payload)
	_, err := w.Write(frame)
	return err
}

// ReadUDPDatagram reads a uint16 length-prefixed UDP payload from a stream into buf.
func ReadUDPDatagram(r io.Reader, buf []byte) (int, error) {
	var lenBuf [2]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return 0, err
	}
	n := int(binary.BigEndian.Uint16(lenBuf[:]))
	if n > len(buf) {
		return 0, fmt.Errorf("UDP datagram size %d exceeds buffer %d", n, len(buf))
	}
	if n == 0 {
		return 0, nil
	}
	if _, err := io.ReadFull(r, buf[:n]); err != nil {
		return 0, err
	}
	return n, nil
}

type closeWriter interface {
	CloseWrite() error
}

// RawTCPUnwrapper can be implemented by thin connection wrappers (e.g. peekConn)
// so ProxyBidirectional can hand raw *net.TCPConn directly to Linux kernel splice(2).
type RawTCPUnwrapper interface {
	RawTCPConn() *net.TCPConn
	DrainReadBuffer() []byte
}

// ProxyBidirectional copies bytes between a and b concurrently with zero-copy Linux splice(2)
// when both endpoints are raw TCP sockets, or pooled 64KB buffers otherwise.
// tx counts bytes written from a -> b; rx counts bytes written from b -> a.
func ProxyBidirectional(a, b net.Conn, tx, rx *atomic.Int64) {
	var wg sync.WaitGroup
	wg.Add(2)

	copyDir := func(dst, src net.Conn, counter *atomic.Int64) {
		defer wg.Done()

		var n int64
		var err error

		// Unwrap raw TCP connections (e.g. raw-direct) so Go's net.TCPConn.ReadFrom uses Linux splice(2)
		dstTCP, _ := dst.(*net.TCPConn)
		if dstTCP == nil {
			if u, ok := dst.(RawTCPUnwrapper); ok {
				dstTCP = u.RawTCPConn()
			}
		}
		srcTCP, _ := src.(*net.TCPConn)
		var srcUnwrapper RawTCPUnwrapper
		if srcTCP == nil {
			if u, ok := src.(RawTCPUnwrapper); ok {
				if raw := u.RawTCPConn(); raw != nil {
					srcTCP = raw
					srcUnwrapper = u
				}
			}
		}

		if dstTCP != nil && srcTCP != nil {
			if srcUnwrapper != nil {
				if srcPending := srcUnwrapper.DrainReadBuffer(); len(srcPending) > 0 {
					wn, werr := dstTCP.Write(srcPending)
					n += int64(wn)
					if werr != nil {
						err = werr
					}
				}
			}
			if err == nil {
				cn, cerr := io.Copy(dstTCP, srcTCP)
				n += cn
				err = cerr
			}
		} else {
			bufPtr := bufPool.Get().(*[]byte)
			n, err = io.CopyBuffer(dst, src, *bufPtr)
			bufPool.Put(bufPtr)
		}

		if counter != nil && n > 0 {
			counter.Add(n)
		}

		if cw, ok := dst.(closeWriter); ok {
			_ = cw.CloseWrite()
			// Bound half-closed drain window to 5s so mobile/abandoned flows never pile up in CLOSE_WAIT
			_ = dst.SetReadDeadline(time.Now().Add(5 * time.Second))
		} else if dstTCP != nil {
			_ = dstTCP.CloseWrite()
			_ = dstTCP.SetReadDeadline(time.Now().Add(5 * time.Second))
		} else if err != nil && !errors.Is(err, io.EOF) {
			// Abnormal disconnect: tear down peer immediately to prevent zombie stream buildup.
			_ = dst.Close()
		} else {
			// Clean EOF on mux streams without CloseWrite: brief 300ms drain window for trailing bytes.
			_ = dst.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		}
	}

	go copyDir(b, a, tx)
	go copyDir(a, b, rx)

	wg.Wait()
	_ = a.Close()
	_ = b.Close()
}

func computeHMAC(token string, data []byte) []byte {
	mac := hmac.New(sha256.New, []byte(token))
	mac.Write(data)
	return mac.Sum(nil)
}
