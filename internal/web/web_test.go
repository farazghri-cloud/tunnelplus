package web_test

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/farazghri-cloud/tunnelplus/internal/config"
	tpcrypto "github.com/farazghri-cloud/tunnelplus/internal/crypto"
	"github.com/farazghri-cloud/tunnelplus/internal/node"
	"github.com/farazghri-cloud/tunnelplus/internal/protocol"
	"github.com/farazghri-cloud/tunnelplus/internal/web"
)

func TestPairingCodeAndAuthHelpers(t *testing.T) {
	p := protocol.PairingPayload{
		Version:   2,
		NodeID:    "de-1",
		Host:      "1.2.3.4",
		Port:      443,
		AgentPort: 2099,
		Transport: config.TransportWSS,
		WSPath:    "/api/v2/stream",
		SNI:       "aparat.com",
		Token:     "0123456789abcdef0123456789abcdef",
		CertPin:   "deadbeef",
	}
	code, err := protocol.EncodePairingCode(p)
	if err != nil {
		t.Fatalf("EncodePairingCode: %v", err)
	}
	decoded, err := protocol.DecodePairingCode("  " + code + "\n")
	if err != nil {
		t.Fatalf("DecodePairingCode: %v", err)
	}
	if decoded.NodeID != p.NodeID || decoded.Host != p.Host || decoded.Port != p.Port || decoded.AgentPort != p.AgentPort {
		t.Fatalf("pairing mismatch: %+v vs %+v", decoded, p)
	}

	hash, err := tpcrypto.HashPassword("MySecretPass123")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if !tpcrypto.VerifyPassword("MySecretPass123", hash) {
		t.Fatal("VerifyPassword failed on correct password")
	}
	if tpcrypto.VerifyPassword("wrong", hash) {
		t.Fatal("VerifyPassword accepted wrong password")
	}
}

func TestSmartAutoBenchmarkAndRemoteApply(t *testing.T) {
	dir := t.TempDir()
	token := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	// Find a port free on both TCP and UDP so all 4 transports (including QUIC) can bind it cleanly
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	tunPort := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	cfgPath := filepath.Join(dir, "node.yaml")
	nodeCfg := &config.Config{
		Mode:      config.ModeNode,
		NodeID:    "de-bench",
		Listen:    fmt.Sprintf("127.0.0.1:%d", tunPort),
		Transport: config.TransportWSS,
		WSPath:    "/api/v2/stream",
		Token:     token,
		Panel: config.PanelConfig{
			Enabled:  true,
			Listen:   "127.0.0.1:0",
			Username: "admin",
			PublicIP: "127.0.0.1",
		},
		TLS: config.TLSConfig{
			CertFile: filepath.Join(dir, "server.crt"),
			KeyFile:  filepath.Join(dir, "server.key"),
			AutoCert: true,
			SNI:      "aparat.com",
		},
	}
	if err := config.Save(cfgPath, nodeCfg); err != nil {
		t.Fatalf("save nodeCfg: %v", err)
	}

	nObj, err := node.NewWithMeta(nodeCfg, cfgPath, "2.0.0-test")
	if err != nil {
		t.Fatalf("node.NewWithMeta: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	panelSrv, err := web.NewNodeServer(nodeCfg.Panel, nObj)
	if err != nil {
		t.Fatalf("web.NewNodeServer: %v", err)
	}
	if err := panelSrv.Start(ctx); err != nil {
		t.Fatalf("panelSrv.Start: %v", err)
	}

	go func() { _ = nObj.Run(ctx) }()
	time.Sleep(200 * time.Millisecond)

	_, agentPortStr, err := net.SplitHostPort(panelSrv.Addr())
	if err != nil {
		t.Fatalf("split panel addr: %v", err)
	}
	agentPort, _ := strconv.Atoi(agentPortStr)

	payload := protocol.PairingPayload{
		Version:   2,
		NodeID:    "de-bench",
		Host:      "127.0.0.1",
		Port:      tunPort,
		AgentPort: agentPort,
		Transport: config.TransportWSS,
		WSPath:    "/api/v2/stream",
		SNI:       "aparat.com",
		Token:     token,
		CertPin:   nObj.CertPin(),
	}

	results, agentUsed := web.RunBenchmark(ctx, payload)
	if !agentUsed {
		t.Fatal("expected Foreign Agent API to be reachable and used for multi-protocol benchmark")
	}
	if len(results) != 18 {
		t.Fatalf("expected 18 transport benchmark results, got %d", len(results))
	}

	recCount := 0
	for _, r := range results {
		if !r.OK {
			t.Fatalf("transport %s failed benchmark: %s", r.Transport, r.Error)
		}
		if r.RTTMs <= 0 || r.SpeedMbps <= 0 {
			t.Fatalf("transport %s invalid metrics: rtt=%.2f speed=%.2f", r.Transport, r.RTTMs, r.SpeedMbps)
		}
		if r.Recommended {
			recCount++
		}
	}
	if recCount != 1 {
		t.Fatalf("expected exactly 1 recommended transport, got %d", recCount)
	}

	// Verify 1-click remote apply switches Foreign Node primary port permanently to utls-wss-direct
	if err := web.ApplyRemoteTransport(ctx, panelSrv.Addr(), token, tunPort, config.TransportUTLSWSSDirect, "aparat.com", "/api/v2/stream"); err != nil {
		t.Fatalf("ApplyRemoteTransport primary: %v", err)
	}
	if got := nObj.Snapshot().Transport; got != config.TransportUTLSWSSDirect {
		t.Fatalf("expected node transport %q after apply, got %q", config.TransportUTLSWSSDirect, got)
	}

	// Verify independent extra listener (Multi-Iran isolation: Iran-2 WireGuard never touches Iran-1 primary port!)
	exLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen extra: %v", err)
	}
	extraPort := exLn.Addr().(*net.TCPAddr).Port
	_ = exLn.Close()

	exSnap, err := nObj.AddExtraListener("wg-extra", extraPort, config.TransportWSDirect, "aparat.com", "/api/v2/stream")
	if err != nil {
		t.Fatalf("AddExtraListener: %v", err)
	}
	if exSnap.Port != extraPort || exSnap.PairingCode == "" {
		t.Fatalf("unexpected extra listener snapshot: %+v", exSnap)
	}

	// Switch ONLY extraPort via Agent API -> primary port MUST stay utls-wss-direct!
	if err := web.ApplyRemoteTransport(ctx, panelSrv.Addr(), token, extraPort, config.TransportUDPObfs, "aparat.com", "/api/v2/stream"); err != nil {
		t.Fatalf("ApplyRemoteTransport extra: %v", err)
	}
	snapAfter := nObj.Snapshot()
	if snapAfter.Transport != config.TransportUTLSWSSDirect {
		t.Fatalf("primary transport was disrupted! got %q, want %q", snapAfter.Transport, config.TransportUTLSWSSDirect)
	}
	if len(snapAfter.ExtraListeners) != 1 || snapAfter.ExtraListeners[0].Transport != config.TransportUDPObfs {
		t.Fatalf("extra listener did not switch cleanly: %+v", snapAfter.ExtraListeners)
	}

	// Verify embedded modular Web UI assets (index.html, styles.css, app.js) all serve HTTP 200
	for _, asset := range []string{"/", "/styles.css", "/app.js"} {
		resp, gerr := http.Get("http://" + panelSrv.Addr() + asset)
		if gerr != nil {
			t.Fatalf("GET %s failed: %v", asset, gerr)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s returned HTTP %d, want 200", asset, resp.StatusCode)
		}
	}
}
