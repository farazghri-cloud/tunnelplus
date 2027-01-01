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
	mrand "math/rand"
	"net"
	"sync"
	"time"

	"github.com/farazghri-cloud/tunnelplus/internal/config"
	utls "github.com/refraction-networking/utls"
)

// =============================================================================
// 1. tcp-stealth: Obfs4 / Shadowsocks-2022 Style Stealth TCP
//    - Fragmented random-length preamble (32..160 bytes random padding)
//    - Encrypted 2-byte frame length headers (zero plaintext length signature!)
//    - Per-packet random padding on small frames (hides WireGuard/keepalive sizes)
//    - Hardware-accelerated AES-256-GCM + AES-256-CTR with reusable buffers
// =============================================================================

const (
	stealthMagic    = "TPST"
	stealthIVSize   = 16
	stealthMaxChunk = 16000
	stealthMaxPad   = 31
)

type stealthConn struct {
	net.Conn
	rAEAD     cipher.AEAD
	wAEAD     cipher.AEAD
	rLenMask  cipher.Stream
	wLenMask  cipher.Stream
	rSeq      uint64
	wSeq      uint64
	rMu       sync.Mutex
	wMu       sync.Mutex
	wPlainBuf []byte
	wFrameBuf []byte
	rFrameBuf []byte
	rPlainBuf []byte
	readBuf   []byte
}

func newStealthConn(raw net.Conn, token string, isServer bool) (*stealthConn, error) {
	preKey := sha256.Sum256([]byte("tp-stealth-pre:" + token))
	preBlock, err := aes.NewCipher(preKey[:])
	if err != nil {
		return nil, err
	}

	var localIV, remoteIV [stealthIVSize]byte
	if _, err := rand.Read(localIV[:]); err != nil {
		return nil, err
	}

	// Build variable-length preamble: [IV(16)] + CTR([magic(4)][padLen(1)][randomPad(32..160)])
	var b [1]byte
	_, _ = rand.Read(b[:])
	padLen := 32 + int(b[0])%129 // 32..160 bytes

	preamble := make([]byte, stealthIVSize+5+padLen)
	copy(preamble[:stealthIVSize], localIV[:])
	plain := preamble[stealthIVSize:]
	copy(plain[0:4], stealthMagic)
	plain[4] = byte(padLen)
	_, _ = rand.Read(plain[5:])
	cipher.NewCTR(preBlock, localIV[:]).XORKeyStream(plain, plain)

	// Send preamble concurrently (fragmented on client side so DPI never sees fixed packet lengths!)
	errCh := make(chan error, 1)
	go func() {
		if !isServer {
			// Split initial preamble into randomized 20..48 byte TCP segments
			rem := preamble
			for len(rem) > 0 {
				seg := 20 + mrand.Intn(29)
				if seg > len(rem) {
					seg = len(rem)
				}
				if _, werr := raw.Write(rem[:seg]); werr != nil {
					errCh <- werr
					return
				}
				rem = rem[seg:]
				if len(rem) > 0 {
					time.Sleep(time.Duration(2+mrand.Intn(4)) * time.Millisecond)
				}
			}
			errCh <- nil
			return
		}
		_, werr := raw.Write(preamble)
		errCh <- werr
	}()

	// Read & verify peer preamble
	if _, err := io.ReadFull(raw, remoteIV[:]); err != nil {
		return nil, fmt.Errorf("stealth iv read: %w", err)
	}
	rStream := cipher.NewCTR(preBlock, remoteIV[:])
	var hdr [5]byte
	if _, err := io.ReadFull(raw, hdr[:]); err != nil {
		return nil, fmt.Errorf("stealth hdr read: %w", err)
	}
	rStream.XORKeyStream(hdr[:], hdr[:])
	if string(hdr[0:4]) != stealthMagic {
		return nil, errors.New("stealth invalid preamble magic")
	}
	rPadLen := int(hdr[4])
	if rPadLen > 0 {
		discard := make([]byte, rPadLen)
		if _, err := io.ReadFull(raw, discard); err != nil {
			return nil, fmt.Errorf("stealth pad read: %w", err)
		}
	}
	if err := <-errCh; err != nil {
		return nil, fmt.Errorf("stealth preamble write: %w", err)
	}

	var clientIV, serverIV []byte
	if isServer {
		clientIV = remoteIV[:]
		serverIV = localIV[:]
	} else {
		clientIV = localIV[:]
		serverIV = remoteIV[:]
	}

	c2sKey := deriveAEADKey(token, "tp-stealth-c2s-aead", clientIV, serverIV)
	s2cKey := deriveAEADKey(token, "tp-stealth-s2c-aead", clientIV, serverIV)
	c2sMaskKey := deriveAEADKey(token, "tp-stealth-c2s-mask", clientIV, serverIV)
	s2cMaskKey := deriveAEADKey(token, "tp-stealth-s2c-mask", clientIV, serverIV)

	var rKey, wKey, rMaskKey, wMaskKey, rMaskIV, wMaskIV []byte
	if isServer {
		rKey, wKey = c2sKey, s2cKey
		rMaskKey, wMaskKey = c2sMaskKey, s2cMaskKey
		rMaskIV, wMaskIV = clientIV, serverIV
	} else {
		rKey, wKey = s2cKey, c2sKey
		rMaskKey, wMaskKey = s2cMaskKey, c2sMaskKey
		rMaskIV, wMaskIV = serverIV, clientIV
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
	rMaskBlock, err := aes.NewCipher(rMaskKey)
	if err != nil {
		return nil, err
	}
	wMaskBlock, err := aes.NewCipher(wMaskKey)
	if err != nil {
		return nil, err
	}

	maxInner := 1 + stealthMaxChunk + stealthMaxPad
	return &stealthConn{
		Conn:      raw,
		rAEAD:     rAEAD,
		wAEAD:     wAEAD,
		rLenMask:  cipher.NewCTR(rMaskBlock, rMaskIV),
		wLenMask:  cipher.NewCTR(wMaskBlock, wMaskIV),
		wPlainBuf: make([]byte, maxInner),
		wFrameBuf: make([]byte, 2+maxInner+wAEAD.Overhead()),
		rFrameBuf: make([]byte, maxInner+rAEAD.Overhead()),
		rPlainBuf: make([]byte, 0, maxInner),
	}, nil
}

func (c *stealthConn) Write(p []byte) (int, error) {
	c.wMu.Lock()
	defer c.wMu.Unlock()

	total := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > stealthMaxChunk {
			chunk = p[:stealthMaxChunk]
		}

		// Add small randomized padding on short frames to defeat statistical packet-size DPI
		padLen := 0
		if len(chunk) <= 512 {
			padLen = mrand.Intn(stealthMaxPad + 1)
		}
		innerLen := 1 + len(chunk) + padLen
		c.wPlainBuf[0] = byte(padLen)
		copy(c.wPlainBuf[1:1+len(chunk)], chunk)
		if padLen > 0 {
			for i := 0; i < padLen; i++ {
				c.wPlainBuf[1+len(chunk)+i] = byte(c.wSeq + uint64(i*37))
			}
		}

		nonce := makeNonce(c.wSeq)
		c.wSeq++

		ct := c.wAEAD.Seal(c.wFrameBuf[2:2], nonce[:], c.wPlainBuf[:innerLen], nil)
		binary.BigEndian.PutUint16(c.wFrameBuf[0:2], uint16(len(ct)))
		// Encrypt the 2-byte length header so ZERO plaintext structure appears on the wire!
		c.wLenMask.XORKeyStream(c.wFrameBuf[0:2], c.wFrameBuf[0:2])

		if _, err := c.Conn.Write(c.wFrameBuf[:2+len(ct)]); err != nil {
			return total, err
		}
		total += len(chunk)
		p = p[len(chunk):]
	}
	return total, nil
}

func (c *stealthConn) Read(p []byte) (int, error) {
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
	c.rLenMask.XORKeyStream(lenBuf[:], lenBuf[:])
	ctLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	maxCT := 1 + stealthMaxChunk + stealthMaxPad + c.rAEAD.Overhead()
	if ctLen < 1+c.rAEAD.Overhead() || ctLen > maxCT {
		return 0, fmt.Errorf("stealth invalid frame length %d", ctLen)
	}

	ct := c.rFrameBuf[:ctLen]
	if _, err := io.ReadFull(c.Conn, ct); err != nil {
		return 0, err
	}

	nonce := makeNonce(c.rSeq)
	c.rSeq++

	pt, err := c.rAEAD.Open(c.rPlainBuf[:0], nonce[:], ct, nil)
	if err != nil {
		return 0, fmt.Errorf("stealth decrypt failed: %w", err)
	}
	c.rPlainBuf = pt
	if len(pt) < 1 {
		return 0, errors.New("stealth empty frame")
	}
	padLen := int(pt[0])
	if 1+padLen > len(pt) {
		return 0, errors.New("stealth invalid pad length")
	}
	payload := pt[1 : len(pt)-padLen]

	n := copy(p, payload)
	if n < len(payload) {
		c.readBuf = payload[n:]
	}
	return n, nil
}

// =============================================================================
// 2. tls-frag: ClientHello-Fragmented Chrome uTLS 1.3 (GoodbyeDPI / Xray Fragment)
//    - Splits ONLY the first 640 bytes (TLS ClientHello + SNI) into small 20..44B
//      TCP segments with micro-delays so stateless Iran SNI DPI cannot parse it.
//    - Switches immediately to zero-overhead full-speed passthrough after handshake!
// =============================================================================

type fragConn struct {
	net.Conn
	mu        sync.Mutex
	remaining int
}

func (f *fragConn) Write(p []byte) (int, error) {
	f.mu.Lock()
	remQuota := f.remaining
	if remQuota <= 0 {
		f.mu.Unlock()
		return f.Conn.Write(p)
	}
	f.mu.Unlock()

	total := 0
	for len(p) > 0 {
		f.mu.Lock()
		remQuota = f.remaining
		f.mu.Unlock()
		if remQuota <= 0 {
			n, err := f.Conn.Write(p)
			return total + n, err
		}
		seg := 20 + mrand.Intn(25) // 20..44 bytes
		if seg > len(p) {
			seg = len(p)
		}
		n, err := f.Conn.Write(p[:seg])
		total += n
		f.mu.Lock()
		f.remaining -= n
		f.mu.Unlock()
		if err != nil {
			return total, err
		}
		p = p[n:]
		if len(p) > 0 {
			time.Sleep(time.Duration(3+mrand.Intn(5)) * time.Millisecond)
		}
	}
	return total, nil
}

func dialUTLSFragStreamConn(ctx context.Context, addr string, tlsCfg config.TLSConfig) (net.Conn, error) {
	nd := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 15 * time.Second}
	rawConn, err := nd.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	tuneStreamTCPConn(rawConn)

	fc := &fragConn{Conn: rawConn, remaining: 640}
	uConn := utls.UClient(fc, buildUTLSConfig(tlsCfg), utls.HelloChrome_Auto)
	hsCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
	err = uConn.HandshakeContext(hsCtx)
	cancel()
	if err != nil {
		_ = rawConn.Close()
		return nil, fmt.Errorf("tls-frag chrome handshake %s: %w", addr, err)
	}
	// Disable fragmentation immediately once TLS handshake completes
	fc.mu.Lock()
	fc.remaining = 0
	fc.mu.Unlock()
	return uConn, nil
}

// =============================================================================
// 3. faketls: TLS 1.3 Record Mimicry (ShadowTLS / obfs-tls Style, 1-RTT Connect!)
//    - Authentic TLS 1.3 ClientHello (with SNI + HMAC-authenticated SessionID)
//    - Authentic TLS 1.3 ServerHello + ChangeCipherSpec (no self-signed cert!)
//    - Every payload wrapped in real TLS 1.3 AppData records (0x17 0x03 0x03 len)
// =============================================================================

const (
	fakeTLSRecordHandshake byte = 0x16
	fakeTLSRecordCCS       byte = 0x14
	fakeTLSRecordAppData   byte = 0x17
	fakeTLSMaxChunk             = 16300
)

type fakeTLSConn struct {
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

func computeFakeTLSTag(token string, clientRandom []byte) []byte {
	mac := hmac.New(sha256.New, []byte(token))
	mac.Write([]byte("tp-faketls-v1:"))
	mac.Write(clientRandom)
	return mac.Sum(nil)
}

func buildFakeClientHello(sni string, clientRandom, sessionID []byte) []byte {
	if sni == "" {
		sni = "aparat.com"
	}
	// SNI extension (type 0x0000)
	sniBytes := []byte(sni)
	sniExt := make([]byte, 9+len(sniBytes))
	binary.BigEndian.PutUint16(sniExt[0:2], 0x0000)
	binary.BigEndian.PutUint16(sniExt[2:4], uint16(5+len(sniBytes)))
	binary.BigEndian.PutUint16(sniExt[4:6], uint16(3+len(sniBytes)))
	sniExt[6] = 0x00 // host_name
	binary.BigEndian.PutUint16(sniExt[7:9], uint16(len(sniBytes)))
	copy(sniExt[9:], sniBytes)

	// supported_versions extension (type 0x002b): TLS 1.3 (0x0304) + TLS 1.2 (0x0303)
	svExt := []byte{0x00, 0x2b, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03}

	// Random x25519-like key_share padding (32 random bytes) for realism
	ksRand := make([]byte, 32)
	_, _ = rand.Read(ksRand)
	ksExt := make([]byte, 10+32)
	binary.BigEndian.PutUint16(ksExt[0:2], 0x0033)
	binary.BigEndian.PutUint16(ksExt[2:4], 38)
	binary.BigEndian.PutUint16(ksExt[4:6], 36)
	binary.BigEndian.PutUint16(ksExt[6:8], 0x001d) // x25519
	binary.BigEndian.PutUint16(ksExt[8:10], 32)
	copy(ksExt[10:], ksRand)

	exts := make([]byte, 0, len(sniExt)+len(svExt)+len(ksExt))
	exts = append(exts, sniExt...)
	exts = append(exts, svExt...)
	exts = append(exts, ksExt...)

	// Modern Chrome TLS 1.3 + 1.2 cipher suites
	ciphers := []byte{
		0x00, 0x0c,
		0x13, 0x01, // TLS_AES_128_GCM_SHA256
		0x13, 0x02, // TLS_AES_256_GCM_SHA384
		0x13, 0x03, // TLS_CHACHA20_POLY1305_SHA256
		0xc0, 0x2b, // ECDHE_ECDSA_AES_128_GCM
		0xc0, 0x2f, // ECDHE_RSA_AES_128_GCM
		0xcc, 0xa9, // ECDHE_ECDSA_CHACHA20
	}

	bodyLen := 2 + 32 + 1 + 32 + len(ciphers) + 2 + 2 + len(exts)
	hsLen := 4 + bodyLen
	rec := make([]byte, 5+hsLen)
	// TLS record header: Handshake (0x16), Legacy TLS 1.0 (0x0301)
	rec[0] = fakeTLSRecordHandshake
	rec[1] = 0x03
	rec[2] = 0x01
	binary.BigEndian.PutUint16(rec[3:5], uint16(hsLen))
	// Handshake header: ClientHello (0x01)
	rec[5] = 0x01
	rec[6] = byte(bodyLen >> 16)
	rec[7] = byte(bodyLen >> 8)
	rec[8] = byte(bodyLen)

	off := 9
	rec[off] = 0x03
	rec[off+1] = 0x03 // legacy TLS 1.2
	off += 2
	copy(rec[off:off+32], clientRandom)
	off += 32
	rec[off] = 32
	off++
	copy(rec[off:off+32], sessionID)
	off += 32
	copy(rec[off:], ciphers)
	off += len(ciphers)
	rec[off] = 0x01   // compression methods len
	rec[off+1] = 0x00 // null compression
	off += 2
	binary.BigEndian.PutUint16(rec[off:off+2], uint16(len(exts)))
	off += 2
	copy(rec[off:], exts)
	return rec
}

func buildFakeServerHello(serverRandom, sessionID []byte) []byte {
	// supported_versions (TLS 1.3) + fake x25519 key_share
	svExt := []byte{0x00, 0x2b, 0x00, 0x02, 0x03, 0x04}
	ksRand := make([]byte, 32)
	_, _ = rand.Read(ksRand)
	ksExt := make([]byte, 8+32)
	binary.BigEndian.PutUint16(ksExt[0:2], 0x0033)
	binary.BigEndian.PutUint16(ksExt[2:4], 36)
	binary.BigEndian.PutUint16(ksExt[4:6], 0x001d)
	binary.BigEndian.PutUint16(ksExt[6:8], 32)
	copy(ksExt[8:], ksRand)

	exts := append(svExt, ksExt...)
	bodyLen := 2 + 32 + 1 + 32 + 2 + 1 + 2 + len(exts)
	hsLen := 4 + bodyLen
	// ServerHello record + ChangeCipherSpec record (6 bytes)
	out := make([]byte, 5+hsLen+6)
	out[0] = fakeTLSRecordHandshake
	out[1] = 0x03
	out[2] = 0x03
	binary.BigEndian.PutUint16(out[3:5], uint16(hsLen))
	out[5] = 0x02 // ServerHello
	out[6] = byte(bodyLen >> 16)
	out[7] = byte(bodyLen >> 8)
	out[8] = byte(bodyLen)

	off := 9
	out[off] = 0x03
	out[off+1] = 0x03
	off += 2
	copy(out[off:off+32], serverRandom)
	off += 32
	out[off] = 32
	off++
	copy(out[off:off+32], sessionID)
	off += 32
	out[off] = 0x13
	out[off+1] = 0x01 // TLS_AES_128_GCM_SHA256
	off += 2
	out[off] = 0x00 // compression
	off++
	binary.BigEndian.PutUint16(out[off:off+2], uint16(len(exts)))
	off += 2
	copy(out[off:], exts)
	off += len(exts)

	// TLS 1.3 compatibility ChangeCipherSpec record
	copy(out[off:], []byte{fakeTLSRecordCCS, 0x03, 0x03, 0x00, 0x01, 0x01})
	return out
}

func newFakeTLSConn(raw net.Conn, token, sni string, isServer bool) (*fakeTLSConn, error) {
	var clientRandom, serverRandom [32]byte

	if isServer {
		var recHdr [5]byte
		if _, err := io.ReadFull(raw, recHdr[:]); err != nil {
			return nil, fmt.Errorf("faketls read clienthello hdr: %w", err)
		}
		if recHdr[0] != fakeTLSRecordHandshake || recHdr[1] != 0x03 {
			return nil, errors.New("faketls non-TLS probe")
		}
		recLen := int(binary.BigEndian.Uint16(recHdr[3:5]))
		if recLen < 72 || recLen > 4096 {
			return nil, fmt.Errorf("faketls invalid clienthello len %d", recLen)
		}
		rec := make([]byte, recLen)
		if _, err := io.ReadFull(raw, rec); err != nil {
			return nil, fmt.Errorf("faketls read clienthello body: %w", err)
		}
		if rec[0] != 0x01 || rec[38] != 32 {
			return nil, errors.New("faketls malformed clienthello")
		}
		copy(clientRandom[:], rec[6:38])
		gotTag := rec[39:71]
		wantTag := computeFakeTLSTag(token, clientRandom[:])
		if !hmac.Equal(gotTag, wantTag) {
			return nil, errors.New("faketls auth tag mismatch")
		}

		if _, err := rand.Read(serverRandom[:]); err != nil {
			return nil, err
		}
		sh := buildFakeServerHello(serverRandom[:], gotTag)
		if _, err := raw.Write(sh); err != nil {
			return nil, fmt.Errorf("faketls write serverhello: %w", err)
		}
	} else {
		if _, err := rand.Read(clientRandom[:]); err != nil {
			return nil, err
		}
		tag := computeFakeTLSTag(token, clientRandom[:])
		ch := buildFakeClientHello(sni, clientRandom[:], tag)
		if _, err := raw.Write(ch); err != nil {
			return nil, fmt.Errorf("faketls write clienthello: %w", err)
		}

		// Read ServerHello record
		var recHdr [5]byte
		if _, err := io.ReadFull(raw, recHdr[:]); err != nil {
			return nil, fmt.Errorf("faketls read serverhello hdr: %w", err)
		}
		if recHdr[0] != fakeTLSRecordHandshake || recHdr[1] != 0x03 {
			return nil, errors.New("faketls unexpected serverhello record")
		}
		recLen := int(binary.BigEndian.Uint16(recHdr[3:5]))
		if recLen < 72 || recLen > 4096 {
			return nil, fmt.Errorf("faketls invalid serverhello len %d", recLen)
		}
		rec := make([]byte, recLen)
		if _, err := io.ReadFull(raw, rec); err != nil {
			return nil, fmt.Errorf("faketls read serverhello body: %w", err)
		}
		if rec[0] != 0x02 || rec[38] != 32 {
			return nil, errors.New("faketls malformed serverhello")
		}
		copy(serverRandom[:], rec[6:38])

		// Read ChangeCipherSpec record (6 bytes)
		var ccs [6]byte
		if _, err := io.ReadFull(raw, ccs[:]); err != nil {
			return nil, fmt.Errorf("faketls read ccs: %w", err)
		}
	}

	c2sKey := deriveAEADKey(token, "tp-faketls-c2s", clientRandom[:], serverRandom[:])
	s2cKey := deriveAEADKey(token, "tp-faketls-s2c", clientRandom[:], serverRandom[:])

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

	return &fakeTLSConn{
		Conn:      raw,
		rAEAD:     rAEAD,
		wAEAD:     wAEAD,
		wFrameBuf: make([]byte, 5+fakeTLSMaxChunk+wAEAD.Overhead()),
		rFrameBuf: make([]byte, fakeTLSMaxChunk+rAEAD.Overhead()),
		rPlainBuf: make([]byte, 0, fakeTLSMaxChunk),
	}, nil
}

func (c *fakeTLSConn) Write(p []byte) (int, error) {
	c.wMu.Lock()
	defer c.wMu.Unlock()

	total := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > fakeTLSMaxChunk {
			chunk = p[:fakeTLSMaxChunk]
		}
		ctLen := len(chunk) + c.wAEAD.Overhead()
		// Genuine TLS 1.3 Application Data record header (used as AAD too!)
		c.wFrameBuf[0] = fakeTLSRecordAppData
		c.wFrameBuf[1] = 0x03
		c.wFrameBuf[2] = 0x03
		binary.BigEndian.PutUint16(c.wFrameBuf[3:5], uint16(ctLen))

		nonce := makeNonce(c.wSeq)
		c.wSeq++

		c.wAEAD.Seal(c.wFrameBuf[5:5], nonce[:], chunk, c.wFrameBuf[0:5])
		if _, err := c.Conn.Write(c.wFrameBuf[:5+ctLen]); err != nil {
			return total, err
		}
		total += len(chunk)
		p = p[len(chunk):]
	}
	return total, nil
}

func (c *fakeTLSConn) Read(p []byte) (int, error) {
	c.rMu.Lock()
	defer c.rMu.Unlock()

	if len(c.readBuf) > 0 {
		n := copy(p, c.readBuf)
		c.readBuf = c.readBuf[n:]
		return n, nil
	}

	var hdr [5]byte
	if _, err := io.ReadFull(c.Conn, hdr[:]); err != nil {
		return 0, err
	}
	if hdr[0] != fakeTLSRecordAppData || hdr[1] != 0x03 || hdr[2] != 0x03 {
		return 0, fmt.Errorf("faketls unexpected record header 0x%02x 0x%02x 0x%02x", hdr[0], hdr[1], hdr[2])
	}
	ctLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	if ctLen < c.rAEAD.Overhead() || ctLen > fakeTLSMaxChunk+c.rAEAD.Overhead() {
		return 0, fmt.Errorf("faketls invalid record length %d", ctLen)
	}

	ct := c.rFrameBuf[:ctLen]
	if _, err := io.ReadFull(c.Conn, ct); err != nil {
		return 0, err
	}

	nonce := makeNonce(c.rSeq)
	c.rSeq++

	pt, err := c.rAEAD.Open(c.rPlainBuf[:0], nonce[:], ct, hdr[:])
	if err != nil {
		return 0, fmt.Errorf("faketls decrypt failed: %w", err)
	}
	c.rPlainBuf = pt

	n := copy(p, pt)
	if n < len(pt) {
		c.readBuf = pt[n:]
	}
	return n, nil
}
