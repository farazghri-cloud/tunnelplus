package protocol

import (
	"bytes"
	"testing"
)

func TestHandshakeRoundTripAndAuth(t *testing.T) {
	token := "super-secret-tunnelplus-token-1234567890"
	var buf bytes.Buffer

	if err := WriteHandshake(&buf, token, "de-frankfurt-1", 3); err != nil {
		t.Fatalf("WriteHandshake: %v", err)
	}

	// Valid verification
	info, code, err := ReadAndVerifyHandshake(bytes.NewReader(buf.Bytes()), token)
	if err != nil {
		t.Fatalf("ReadAndVerifyHandshake valid: %v (code=0x%02x)", err, code)
	}
	if info.NodeID != "de-frankfurt-1" || info.PoolSlot != 3 {
		t.Fatalf("unexpected info: %+v", info)
	}

	// Wrong token must fail with HandshakeErrAuth
	_, code, err = ReadAndVerifyHandshake(bytes.NewReader(buf.Bytes()), "wrong-token-0000000000000000")
	if err == nil || code != HandshakeErrAuth {
		t.Fatalf("expected HandshakeErrAuth, got err=%v code=0x%02x", err, code)
	}
}

func TestUDPDatagramFraming(t *testing.T) {
	var buf bytes.Buffer
	msg := []byte("hello-wireguard-udp-packet-12345")

	if err := WriteUDPDatagram(&buf, msg); err != nil {
		t.Fatalf("WriteUDPDatagram: %v", err)
	}
	out := make([]byte, 1024)
	n, err := ReadUDPDatagram(&buf, out)
	if err != nil {
		t.Fatalf("ReadUDPDatagram: %v", err)
	}
	if !bytes.Equal(out[:n], msg) {
		t.Fatalf("got %q, want %q", out[:n], msg)
	}
}
