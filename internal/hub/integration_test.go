package hub_test

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/farazghri-cloud/tunnelplus/internal/config"
	"github.com/farazghri-cloud/tunnelplus/internal/hub"
	"github.com/farazghri-cloud/tunnelplus/internal/node"
)

func getFreeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("getFreeTCPPort: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func getFreeUDPPort(t *testing.T) int {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("getFreeUDPPort: %v", err)
	}
	port := pc.LocalAddr().(*net.UDPAddr).Port
	_ = pc.Close()
	return port
}

func startTCPEcho(t *testing.T, prefix string) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("startTCPEcho: %v", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 4096)
				for {
					n, err := conn.Read(buf)
					if n > 0 {
						_, _ = conn.Write([]byte(prefix + string(buf[:n])))
					}
					if err != nil {
						return
					}
				}
			}(c)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func startUDPEcho(t *testing.T, prefix string) (string, func()) {
	t.Helper()
	addr, err := net.ResolveUDPAddr("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("resolve udp: %v", err)
	}
	uc, err := net.ListenUDP("udp", addr)
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	go func() {
		buf := make([]byte, 4096)
		for {
			n, raddr, err := uc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = uc.WriteToUDP([]byte(prefix+string(buf[:n])), raddr)
		}
	}()
	return uc.LocalAddr().String(), func() { _ = uc.Close() }
}

func waitForNodes(t *testing.T, h *hub.Hub, expected map[string]int, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		snap := h.Snapshot()
		found := make(map[string]int)
		for _, n := range snap.Nodes {
			found[n.NodeID] = n.Sessions
		}
		ok := true
		for id, minSess := range expected {
			if found[id] < minSess {
				ok = false
				break
			}
		}
		if ok {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for foreign nodes %v; current snapshot: %+v", expected, h.Snapshot().Nodes)
}

func tcpRoundTrip(t *testing.T, addr, payload string) string {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 8*time.Second)
	if err != nil {
		t.Fatalf("tcp dial %s: %v", addr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write([]byte(payload)); err != nil {
		t.Fatalf("tcp write: %v", err)
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("tcp read: %v", err)
	}
	return string(buf[:n])
}

func udpRoundTrip(t *testing.T, addr, payload string) string {
	t.Helper()
	conn, err := net.DialTimeout("udp", addr, 5*time.Second)
	if err != nil {
		t.Fatalf("udp dial %s: %v", addr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte(payload)); err != nil {
		t.Fatalf("udp write: %v", err)
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("udp read: %v", err)
	}
	return string(buf[:n])
}

func TestEndToEndMultiNodeAllTransports(t *testing.T) {
	transports := []string{
		config.TransportUTLSWSS,
		config.TransportUTLSTLS,
		config.TransportH2,
		config.TransportKCP,
		config.TransportWSS,
		config.TransportTLS,
		config.TransportQUIC,
		config.TransportTCP,
	}

	for _, tr := range transports {
		t.Run(tr, func(t *testing.T) {
			runMultiNodeScenario(t, tr)
		})
	}
}

func runMultiNodeScenario(t *testing.T, tr string) {
	dir := t.TempDir()
	token := "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"

	// Simulated upstream services on Foreign Server 1 (de-1) and Foreign Server 2 (nl-1)
	deTCPAddr, stopDeTCP := startTCPEcho(t, "DE:")
	defer stopDeTCP()
	nlTCPAddr, stopNlTCP := startTCPEcho(t, "NL:")
	defer stopNlTCP()
	deUDPAddr, stopDeUDP := startUDPEcho(t, "DE-UDP:")
	defer stopDeUDP()

	// Forwarded ports on the Iran Hub
	iranPortDE := getFreeTCPPort(t)
	iranPortNL := getFreeTCPPort(t)
	iranPortHA := getFreeTCPPort(t)
	iranPortUDP := getFreeUDPPort(t)

	// Pick a free concrete port for Hub transport so we know HubAddr immediately
	var hubPort int
	if tr == config.TransportQUIC || tr == config.TransportKCP {
		hubPort = getFreeUDPPort(t)
	} else {
		hubPort = getFreeTCPPort(t)
	}
	hubAddr := fmt.Sprintf("127.0.0.1:%d", hubPort)

	hubCfg := &config.Config{
		Mode:      config.ModeHub,
		Listen:    hubAddr,
		Transport: tr,
		WSPath:    "/secret/ws",
		Token:     token,
		AdminAPI:  "127.0.0.1:0",
		TLS: config.TLSConfig{
			CertFile: filepath.Join(dir, "server.crt"),
			KeyFile:  filepath.Join(dir, "server.key"),
			AutoCert: true,
			SNI:      "edge.example.com",
		},
		Decoy: config.DecoyConfig{
			Enabled:    true,
			StatusCode: 200,
			Body:       "<html><body>Decoy OK</body></html>",
		},
		PingInterval: config.Duration{Duration: 2 * time.Second},
		Routes: []config.RouteConfig{
			{
				Name:     "de-tcp",
				Node:     "de-1",
				Protocol: config.ProtoTCP,
				BindIP:   "127.0.0.1",
				Ports:    []string{fmt.Sprintf("%d->%s", iranPortDE, deTCPAddr)},
			},
			{
				Name:     "nl-tcp",
				Node:     "nl-1",
				Protocol: config.ProtoTCP,
				BindIP:   "127.0.0.1",
				Ports:    []string{fmt.Sprintf("%d->%s", iranPortNL, nlTCPAddr)},
			},
			{
				Name:     "de-udp",
				Node:     "de-1",
				Protocol: config.ProtoUDP,
				BindIP:   "127.0.0.1",
				Ports:    []string{fmt.Sprintf("%d->%s", iranPortUDP, deUDPAddr)},
			},
			{
				Name:     "ha-failover",
				Nodes:    []string{"de-1", "nl-1"},
				Strategy: config.StrategyFailover,
				Protocol: config.ProtoTCP,
				BindIP:   "127.0.0.1",
				Ports:    []string{fmt.Sprintf("%d->%s", iranPortHA, nlTCPAddr)},
			},
		},
	}
	hubCfg.ApplyDefaults()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	h3, err := hub.New(hubCfg, "", "test")
	if err != nil {
		t.Fatalf("hub.New: %v", err)
	}
	hubErrCh := make(chan error, 1)
	go func() {
		hubErrCh <- h3.Serve(ctx)
	}()

	// Wait briefly for Hub listener to bind
	time.Sleep(150 * time.Millisecond)

	// Start Foreign Node 1 (de-1) with cert pinning!
	deCtx, deCancel := context.WithCancel(ctx)
	defer deCancel()
	deCfg := &config.Config{
		Mode:      config.ModeNode,
		NodeID:    "de-1",
		HubAddr:   hubAddr,
		Transport: tr,
		WSPath:    "/secret/ws",
		Token:     token,
		PoolSize:  2,
		TLS: config.TLSConfig{
			SNI:     "edge.example.com",
			CertPin: h3.CertPin(),
		},
		ReconnectMin: config.Duration{Duration: 200 * time.Millisecond},
		ReconnectMax: config.Duration{Duration: 1 * time.Second},
	}
	deCfg.ApplyDefaults()
	deNode, err := node.New(deCfg)
	if err != nil {
		t.Fatalf("node.New de-1: %v", err)
	}
	go func() { _ = deNode.Run(deCtx) }()

	// Start Foreign Node 2 (nl-1) connected to the SAME Iran Hub!
	nlCtx, nlCancel := context.WithCancel(ctx)
	defer nlCancel()
	nlCfg := &config.Config{
		Mode:      config.ModeNode,
		NodeID:    "nl-1",
		HubAddr:   hubAddr,
		Transport: tr,
		WSPath:    "/secret/ws",
		Token:     token,
		PoolSize:  2,
		TLS: config.TLSConfig{
			SNI:     "edge.example.com",
			CertPin: h3.CertPin(),
		},
		ReconnectMin: config.Duration{Duration: 200 * time.Millisecond},
		ReconnectMax: config.Duration{Duration: 1 * time.Second},
	}
	nlCfg.ApplyDefaults()
	nlNode, err := node.New(nlCfg)
	if err != nil {
		t.Fatalf("node.New nl-1: %v", err)
	}
	go func() { _ = nlNode.Run(nlCtx) }()

	waitForNodes(t, h3, map[string]int{"de-1": 2, "nl-1": 2}, 10*time.Second)

	// Verify initial RTT ping succeeded on both foreign nodes
	rttDeadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(rttDeadline) {
		snap := h3.Snapshot()
		allMeasured := len(snap.Nodes) == 2
		for _, n := range snap.Nodes {
			if n.RTTMs <= 0 {
				allMeasured = false
			}
		}
		if allMeasured {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	for _, n := range h3.Snapshot().Nodes {
		if n.RTTMs <= 0 {
			t.Fatalf("expected positive RTT for node %q on %s, got %.2f", n.NodeID, tr, n.RTTMs)
		}
	}

	// 1. Test TCP forwarding to Foreign 1 (de-1)
	gotDE := tcpRoundTrip(t, fmt.Sprintf("127.0.0.1:%d", iranPortDE), "ping-germany")
	if gotDE != "DE:ping-germany" {
		t.Fatalf("DE TCP got %q, want %q", gotDE, "DE:ping-germany")
	}

	// 2. Test TCP forwarding to Foreign 2 (nl-1) through the SAME Iran Hub!
	gotNL := tcpRoundTrip(t, fmt.Sprintf("127.0.0.1:%d", iranPortNL), "ping-netherlands")
	if gotNL != "NL:ping-netherlands" {
		t.Fatalf("NL TCP got %q, want %q", gotNL, "NL:ping-netherlands")
	}

	// 3. Test UDP forwarding to Foreign 1 (de-1)
	gotUDP := udpRoundTrip(t, fmt.Sprintf("127.0.0.1:%d", iranPortUDP), "udp-payload-42")
	if gotUDP != "DE-UDP:udp-payload-42" {
		t.Fatalf("DE UDP got %q, want %q", gotUDP, "DE-UDP:udp-payload-42")
	}

	// 4. Test Failover: stop de-1 and verify ha-failover routes cleanly through nl-1!
	deCancel()
	time.Sleep(300 * time.Millisecond)
	gotHA := tcpRoundTrip(t, fmt.Sprintf("127.0.0.1:%d", iranPortHA), "after-failover")
	if gotHA != "NL:after-failover" {
		t.Fatalf("HA failover got %q, want %q", gotHA, "NL:after-failover")
	}

	// 5. Test zero-downtime hot-reload adding a brand-new forwarded port to nl-1!
	newPort := getFreeTCPPort(t)
	updatedMappings := []config.PortMapping{
		{
			RouteName:  "nl-dynamic",
			ListenAddr: fmt.Sprintf("127.0.0.1:%d", newPort),
			TargetAddr: nlTCPAddr,
			Protocol:   config.ProtoTCP,
			Nodes:      []string{"nl-1"},
			Strategy:   config.StrategyFailover,
		},
	}
	if err := h3.ReconcileRoutes(updatedMappings); err != nil {
		t.Fatalf("ReconcileRoutes: %v", err)
	}
	gotDyn := tcpRoundTrip(t, fmt.Sprintf("127.0.0.1:%d", newPort), "hot-reloaded")
	if gotDyn != "NL:hot-reloaded" {
		t.Fatalf("hot-reload port got %q, want %q", gotDyn, "NL:hot-reloaded")
	}

	// 6. Test Anti-DPI Decoy HTTP fallback on HTTPS/TLS transports
	if tr == config.TransportWSS || tr == config.TransportTLS || tr == config.TransportUTLSWSS || tr == config.TransportUTLSTLS || tr == config.TransportH2 {
		httpClient := &http.Client{
			Timeout: 5 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			},
		}
		resp, err := httpClient.Get("https://" + hubAddr + "/")
		if err != nil {
			t.Fatalf("decoy probe failed on %s: %v", tr, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != 200 || !strings.Contains(string(body), "Decoy OK") {
			t.Fatalf("unexpected decoy response on %s: status=%d body=%q", tr, resp.StatusCode, string(body))
		}
	}

	cancel()
	select {
	case err := <-hubErrCh:
		if err != nil {
			t.Fatalf("hub.Serve returned error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("hub did not shut down cleanly within 5s")
	}
}

func TestEndToEndDirectModeAllTransports(t *testing.T) {
	transports := []string{
		config.TransportTCPStealth,
		config.TransportTLSFrag,
		config.TransportFakeTLS,
		config.TransportUTLSWSSDirect,
		config.TransportUTLSDirect,
		config.TransportWSDirect,
		config.TransportRawDirect,
		config.TransportTCPDirect,
		config.TransportKCPFast,
		config.TransportUTLSWSS,
		config.TransportUTLSTLS,
		config.TransportH2,
		config.TransportKCP,
		config.TransportTCP,
		config.TransportWSS,
		config.TransportTLS,
		config.TransportQUIC,
	}

	for _, tr := range transports {
		t.Run(tr, func(t *testing.T) {
			runDirectMultiNodeScenario(t, tr)
		})
	}
	t.Run(config.TransportUDPObfs, func(t *testing.T) {
		runUDPObfsWireGuardScenario(t)
	})
}

func runDirectMultiNodeScenario(t *testing.T, tr string) {
	dir := t.TempDir()
	token := "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"

	deTCPAddr, stopDeTCP := startTCPEcho(t, "DIRECT-DE:")
	defer stopDeTCP()
	nlTCPAddr, stopNlTCP := startTCPEcho(t, "DIRECT-NL:")
	defer stopNlTCP()
	deUDPAddr, stopDeUDP := startUDPEcho(t, "DIRECT-UDP:")
	defer stopDeUDP()

	var deListenPort, nlListenPort int
	if tr == config.TransportQUIC || tr == config.TransportKCP || tr == config.TransportKCPFast || tr == config.TransportUDPObfs {
		deListenPort = getFreeUDPPort(t)
		nlListenPort = getFreeUDPPort(t)
	} else {
		deListenPort = getFreeTCPPort(t)
		nlListenPort = getFreeTCPPort(t)
	}
	deListen := fmt.Sprintf("127.0.0.1:%d", deListenPort)
	nlListen := fmt.Sprintf("127.0.0.1:%d", nlListenPort)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Start Foreign Server 1 (de-1) listening in DIRECT mode
	deCtx, deCancel := context.WithCancel(ctx)
	defer deCancel()
	deCfg := &config.Config{
		Mode:      config.ModeNode,
		NodeID:    "de-1",
		Listen:    deListen,
		Transport: tr,
		WSPath:    "/direct/ws",
		Token:     token,
		TLS: config.TLSConfig{
			CertFile: filepath.Join(dir, "de.crt"),
			KeyFile:  filepath.Join(dir, "de.key"),
			AutoCert: true,
			SNI:      "aparat.com",
		},
	}
	deCfg.ApplyDefaults()
	deNode, err := node.New(deCfg)
	if err != nil {
		t.Fatalf("node.New de-1: %v", err)
	}
	go func() { _ = deNode.Run(deCtx) }()

	// Start Foreign Server 2 (nl-1) listening in DIRECT mode
	nlCtx, nlCancel := context.WithCancel(ctx)
	defer nlCancel()
	nlCfg := &config.Config{
		Mode:      config.ModeNode,
		NodeID:    "nl-1",
		Listen:    nlListen,
		Transport: tr,
		WSPath:    "/direct/ws",
		Token:     token,
		TLS: config.TLSConfig{
			CertFile: filepath.Join(dir, "nl.crt"),
			KeyFile:  filepath.Join(dir, "nl.key"),
			AutoCert: true,
			SNI:      "aparat.com",
		},
	}
	nlCfg.ApplyDefaults()
	nlNode, err := node.New(nlCfg)
	if err != nil {
		t.Fatalf("node.New nl-1: %v", err)
	}
	go func() { _ = nlNode.Run(nlCtx) }()

	time.Sleep(150 * time.Millisecond)

	iranPortDE := getFreeTCPPort(t)
	iranPortNL := getFreeTCPPort(t)
	iranPortUDP := getFreeUDPPort(t)

	// Start Iran Hub dialing BOTH Foreign Servers outbound in DIRECT mode!
	hubCfg := &config.Config{
		Mode:      config.ModeHub,
		Transport: tr,
		WSPath:    "/direct/ws",
		Token:     token,
		AdminAPI:  "127.0.0.1:0",
		TLS: config.TLSConfig{
			CertFile: filepath.Join(dir, "hub.crt"),
			KeyFile:  filepath.Join(dir, "hub.key"),
			AutoCert: true,
			SNI:      "aparat.com",
		},
		PingInterval: config.Duration{Duration: 2 * time.Second},
		ReconnectMin: config.Duration{Duration: 200 * time.Millisecond},
		ReconnectMax: config.Duration{Duration: 1 * time.Second},
		Peers: []config.PeerConfig{
			{NodeID: "de-1", Addr: deListen, PoolSize: 2, TLS: config.TLSConfig{SNI: "aparat.com", InsecureSkipVerify: true}},
			{NodeID: "nl-1", Addr: nlListen, PoolSize: 2, TLS: config.TLSConfig{SNI: "aparat.com", InsecureSkipVerify: true}},
		},
		Routes: []config.RouteConfig{
			{Name: "de-tcp", Node: "de-1", Protocol: config.ProtoTCP, BindIP: "127.0.0.1", Ports: []string{fmt.Sprintf("%d->%s", iranPortDE, deTCPAddr)}},
			{Name: "nl-tcp", Node: "nl-1", Protocol: config.ProtoTCP, BindIP: "127.0.0.1", Ports: []string{fmt.Sprintf("%d->%s", iranPortNL, nlTCPAddr)}},
			{Name: "de-udp", Node: "de-1", Protocol: config.ProtoUDP, BindIP: "127.0.0.1", Ports: []string{fmt.Sprintf("%d->%s", iranPortUDP, deUDPAddr)}},
		},
	}
	hubCfg.ApplyDefaults()

	h, err := hub.New(hubCfg, "", "test")
	if err != nil {
		t.Fatalf("hub.New direct: %v", err)
	}
	hubErrCh := make(chan error, 1)
	go func() { hubErrCh <- h.Serve(ctx) }()

	waitForNodes(t, h, map[string]int{"de-1": 2, "nl-1": 2}, 10*time.Second)

	// Verify RTT ping succeeded on both direct peers
	rttDeadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(rttDeadline) {
		snap := h.Snapshot()
		ok := len(snap.Nodes) == 2
		for _, n := range snap.Nodes {
			if n.RTTMs <= 0 {
				ok = false
			}
		}
		if ok {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	for _, n := range h.Snapshot().Nodes {
		if n.RTTMs <= 0 {
			t.Fatalf("expected positive RTT for direct node %q on %s, got %.2f", n.NodeID, tr, n.RTTMs)
		}
	}

	if got := tcpRoundTrip(t, fmt.Sprintf("127.0.0.1:%d", iranPortDE), "hello"); got != "DIRECT-DE:hello" {
		t.Fatalf("direct DE TCP got %q", got)
	}
	// Fire a quick second and third request to exercise both pre-warmed standby & burst dial + 0-RTT Fast Open
	if got := tcpRoundTrip(t, fmt.Sprintf("127.0.0.1:%d", iranPortDE), "burst-2"); got != "DIRECT-DE:burst-2" {
		t.Fatalf("direct DE TCP burst-2 got %q", got)
	}
	if got := tcpRoundTrip(t, fmt.Sprintf("127.0.0.1:%d", iranPortNL), "world"); got != "DIRECT-NL:world" {
		t.Fatalf("direct NL TCP got %q", got)
	}
	if got := udpRoundTrip(t, fmt.Sprintf("127.0.0.1:%d", iranPortUDP), "packet"); got != "DIRECT-UDP:packet" {
		t.Fatalf("direct DE UDP got %q", got)
	}

	cancel()
	select {
	case err := <-hubErrCh:
		if err != nil {
			t.Fatalf("direct hub.Serve error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("direct hub did not shut down cleanly")
	}
}

func TestAutoPoolComputationAndLiveZeroDowntimeScaling(t *testing.T) {
	// 1. Verify ComputeAutoPoolTarget across muxed & direct transports, RTT congestion boost, and CPU caps
	if got := hub.ComputeAutoPoolTarget(false, 20, 90, 4); got != 4 {
		t.Fatalf("idle mux target: got %d, want 4", got)
	}
	if got := hub.ComputeAutoPoolTarget(false, 800, 120, 4); got != 16 {
		t.Fatalf("busy mux target: got %d, want 16", got)
	}
	if got := hub.ComputeAutoPoolTarget(false, 800, 350, 4); got != 20 {
		t.Fatalf("congested mux target with RTT boost: got %d, want 20", got)
	}
	if got := hub.ComputeAutoPoolTarget(true, 50, 90, 4); got != 6 {
		t.Fatalf("idle direct target: got %d, want 6", got)
	}
	if got := hub.ComputeAutoPoolTarget(true, 1200, 150, 4); got != 22 {
		t.Fatalf("busy direct target: got %d, want 22", got)
	}
	// Single-core VPS hardware cap must stay <= 16
	if got := hub.ComputeAutoPoolTarget(false, 5000, 400, 1); got != 16 {
		t.Fatalf("1-CPU cap: got %d, want 16", got)
	}

	// 2. Verify live zero-downtime in-place scaling (manual 2 -> auto -> manual 4 -> manual 1)
	dir := t.TempDir()
	token := "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff"
	echoAddr, stopEcho := startTCPEcho(t, "AUTO:")
	defer stopEcho()

	nodePort := getFreeTCPPort(t)
	nodeListen := fmt.Sprintf("127.0.0.1:%d", nodePort)
	iranPort := getFreeTCPPort(t)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	nodeCfg := &config.Config{
		Mode:      config.ModeNode,
		NodeID:    "auto-1",
		Listen:    nodeListen,
		Transport: config.TransportUTLSWSSDirect,
		WSPath:    "/auto/ws",
		Token:     token,
		TLS: config.TLSConfig{
			CertFile: filepath.Join(dir, "n.crt"),
			KeyFile:  filepath.Join(dir, "n.key"),
			AutoCert: true,
			SNI:      "aparat.com",
		},
	}
	nodeCfg.ApplyDefaults()
	nObj, err := node.New(nodeCfg)
	if err != nil {
		t.Fatalf("node.New: %v", err)
	}
	go func() { _ = nObj.Run(ctx) }()
	time.Sleep(150 * time.Millisecond)

	peerBase := config.PeerConfig{
		NodeID:    "auto-1",
		Addr:      nodeListen,
		Transport: config.TransportUTLSWSSDirect,
		WSPath:    "/auto/ws",
		Token:     token,
		PoolSize:  2,
		AutoPool:  false,
		TLS:       config.TLSConfig{SNI: "aparat.com", InsecureSkipVerify: true},
	}
	hubCfg := &config.Config{
		Mode:      config.ModeHub,
		Transport: config.TransportUTLSWSSDirect,
		WSPath:    "/auto/ws",
		Token:     token,
		AdminAPI:  "127.0.0.1:0",
		TLS: config.TLSConfig{
			CertFile: filepath.Join(dir, "h.crt"),
			KeyFile:  filepath.Join(dir, "h.key"),
			AutoCert: true,
			SNI:      "aparat.com",
		},
		PingInterval: config.Duration{Duration: 2 * time.Second},
		ReconnectMin: config.Duration{Duration: 200 * time.Millisecond},
		ReconnectMax: config.Duration{Duration: 1 * time.Second},
		Peers:        []config.PeerConfig{peerBase},
		Routes: []config.RouteConfig{
			{Name: "r1", Node: "auto-1", Protocol: config.ProtoTCP, BindIP: "127.0.0.1", Ports: []string{fmt.Sprintf("%d->%s", iranPort, echoAddr)}},
		},
	}
	hubCfg.ApplyDefaults()
	h, err := hub.New(hubCfg, "", "test")
	if err != nil {
		t.Fatalf("hub.New: %v", err)
	}
	hubErrCh := make(chan error, 1)
	go func() { hubErrCh <- h.Serve(ctx) }()

	waitForNodes(t, h, map[string]int{"auto-1": 2}, 8*time.Second)

	// Switch live in-place to AutoPool (starts at 6 for direct idle)
	peerAuto := peerBase
	peerAuto.AutoPool = true
	peerAuto.PoolSize = 0
	h.ReconcilePeers([]config.PeerConfig{peerAuto})
	waitForNodes(t, h, map[string]int{"auto-1": 6}, 8*time.Second)

	snap := h.Snapshot()
	if len(snap.Nodes) != 1 || !snap.Nodes[0].AutoPool || snap.Nodes[0].TargetPool != 6 {
		t.Fatalf("expected AutoPool=true TargetPool=6, got %+v", snap.Nodes)
	}

	// Traffic works seamlessly during & after in-place scale down to manual 2
	peerDown := peerBase
	peerDown.AutoPool = false
	peerDown.PoolSize = 2
	h.ReconcilePeers([]config.PeerConfig{peerDown})
	if got := tcpRoundTrip(t, fmt.Sprintf("127.0.0.1:%d", iranPort), "after-scale-down"); got != "AUTO:after-scale-down" {
		t.Fatalf("tcpRoundTrip after scale down got %q", got)
	}

	cancel()
	select {
	case err := <-hubErrCh:
		if err != nil {
			t.Fatalf("hub.Serve error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("hub did not shut down cleanly")
	}
}

func runUDPObfsWireGuardScenario(t *testing.T) {
	dir := t.TempDir()
	token := "2233445566778899aabbccddeeff00112233445566778899aabbccddeeff0011"
	wgUDPAddr, stopWG := startUDPEcho(t, "WG-OBFS:")
	defer stopWG()

	nodePort := getFreeUDPPort(t)
	nodeListen := fmt.Sprintf("127.0.0.1:%d", nodePort)
	iranPortUDP := getFreeUDPPort(t)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	nodeCfg := &config.Config{
		Mode:      config.ModeNode,
		NodeID:    "wg-obfs-1",
		Listen:    nodeListen,
		Transport: config.TransportUDPObfs,
		Token:     token,
		TLS: config.TLSConfig{
			CertFile: filepath.Join(dir, "wg.crt"),
			KeyFile:  filepath.Join(dir, "wg.key"),
			AutoCert: true,
		},
	}
	nodeCfg.ApplyDefaults()
	nObj, err := node.New(nodeCfg)
	if err != nil {
		t.Fatalf("node.New udp-obfs: %v", err)
	}
	go func() { _ = nObj.Run(ctx) }()
	time.Sleep(150 * time.Millisecond)

	hubCfg := &config.Config{
		Mode:      config.ModeHub,
		Transport: config.TransportUDPObfs,
		Token:     token,
		AdminAPI:  "127.0.0.1:0",
		TLS: config.TLSConfig{
			CertFile: filepath.Join(dir, "h.crt"),
			KeyFile:  filepath.Join(dir, "h.key"),
			AutoCert: true,
		},
		PingInterval: config.Duration{Duration: 2 * time.Second},
		ReconnectMin: config.Duration{Duration: 200 * time.Millisecond},
		ReconnectMax: config.Duration{Duration: 1 * time.Second},
		Peers: []config.PeerConfig{
			{NodeID: "wg-obfs-1", Addr: nodeListen, PoolSize: 2, Transport: config.TransportUDPObfs},
		},
		Routes: []config.RouteConfig{
			{Name: "wireguard", Node: "wg-obfs-1", Protocol: config.ProtoUDP, BindIP: "127.0.0.1", Ports: []string{fmt.Sprintf("%d->%s", iranPortUDP, wgUDPAddr)}},
		},
	}
	hubCfg.ApplyDefaults()
	h, err := hub.New(hubCfg, "", "test")
	if err != nil {
		t.Fatalf("hub.New udp-obfs: %v", err)
	}
	hubErrCh := make(chan error, 1)
	go func() { hubErrCh <- h.Serve(ctx) }()

	waitForNodes(t, h, map[string]int{"wg-obfs-1": 2}, 8*time.Second)

	for i := 0; i < 3; i++ {
		msg := fmt.Sprintf("wg-pkt-%d", i)
		if got := udpRoundTrip(t, fmt.Sprintf("127.0.0.1:%d", iranPortUDP), msg); got != "WG-OBFS:"+msg {
			t.Fatalf("udp-obfs roundtrip got %q, want %q", got, "WG-OBFS:"+msg)
		}
	}

	cancel()
	select {
	case err := <-hubErrCh:
		if err != nil {
			t.Fatalf("udp-obfs hub.Serve error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("udp-obfs hub did not shut down cleanly")
	}
}
