package web

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/farazghri-cloud/tunnelplus/internal/config"
	tpcrypto "github.com/farazghri-cloud/tunnelplus/internal/crypto"
	"github.com/farazghri-cloud/tunnelplus/internal/kernel"
	"github.com/farazghri-cloud/tunnelplus/internal/protocol"
	"github.com/farazghri-cloud/tunnelplus/internal/transport"
)

// BenchmarkResult holds the measured performance of one transport protocol between Iran and Foreign.
type BenchmarkResult struct {
	Transport   string  `json:"transport"`
	Tag         string  `json:"tag"`
	OK          bool    `json:"ok"`
	RTTMs       float64 `json:"rtt_ms"`
	SpeedMbps   float64 `json:"speed_mbps"`
	Recommended bool    `json:"recommended"`
	Error       string  `json:"error,omitempty"`
}

func transportTag(tr string) string {
	switch tr {
	case config.TransportTCPStealth:
		return "🥷 Stealth TCP: Encrypted Lengths + Fragmented Preamble + Random Pad"
	case config.TransportTLSFrag:
		return "✂️ Fragmented Chrome uTLS 1.3 (SNI DPI Bypass)"
	case config.TransportFakeTLS:
		return "🎭 FakeTLS 1.3 Mimicry (1-RTT TLS Records, No Real Cert)"
	case config.TransportUDPObfs:
		return "🛡️ WireGuard Turbo: Stateless Obfuscated UDP (فقط UDP)"
	case config.TransportKCPFast:
		return "⚡ WireGuard + TCP: Turbo UDP KCP (5ms, Zero FEC Bloat)"
	case config.TransportWSDirect:
		return "⚡ 1-to-1 HTTP WS + AES-256-GCM (بدون TLS — ضد فیلتر TLS)"
	case config.TransportUTLSWSSDirect:
		return "⚡ 1-to-1 Chrome uTLS + WS (Zero-HoL, Best Anti-DPI)"
	case config.TransportUTLSDirect:
		return "⚡ 1-to-1 Chrome uTLS 1.3 (Zero-HoL, Fast)"
	case config.TransportRawDirect:
		return "🚀 1-to-1 Zero-Copy Splice (Max Speed / Min Ping)"
	case config.TransportTCPDirect:
		return "⚡ 1-to-1 AES-256-GCM TCP (Zero-HoL)"
	case config.TransportUTLSWSS:
		return "Mux: Chrome uTLS + WS + Smux"
	case config.TransportUTLSTLS:
		return "Mux: Chrome uTLS + TLS + Smux"
	case config.TransportH2:
		return "Mux: HTTP/2 gRPC + Chrome uTLS"
	case config.TransportKCP:
		return "UDP: KCP + FEC (10+3) + AES-256"
	case config.TransportQUIC:
		return "UDP: QUIC / HTTP3 (0-RTT)"
	case config.TransportWSS:
		return "Mux: TLS 1.3 + WS + Yamux"
	case config.TransportTLS:
		return "Mux: TLS 1.3 + Yamux"
	case config.TransportTCP:
		return "Mux: AES-256-GCM Raw TCP"
	default:
		return tr
	}
}

// TransportsForProfile returns the ordered protocol list for a benchmark preset:
//   - "quick":     6 fastest high-success anti-DPI transports (~6-10s)
//   - "wireguard": 6 WireGuard/UDP & TLS-bypass transports (~5-9s)
//   - "all":       all 18 transports
func TransportsForProfile(profile string) []string {
	switch profile {
	case "quick":
		return []string{
			config.TransportTCPStealth,
			config.TransportUTLSDirect,
			config.TransportUTLSWSSDirect,
			config.TransportTLSFrag,
			config.TransportFakeTLS,
			config.TransportRawDirect,
		}
	case "wireguard", "wg":
		return []string{
			config.TransportUDPObfs,
			config.TransportKCPFast,
			config.TransportQUIC,
			config.TransportTCPStealth,
			config.TransportWSDirect,
			config.TransportFakeTLS,
		}
	default:
		return []string{
			config.TransportTCPStealth,
			config.TransportTLSFrag,
			config.TransportFakeTLS,
			config.TransportUTLSWSSDirect,
			config.TransportUTLSDirect,
			config.TransportWSDirect,
			config.TransportRawDirect,
			config.TransportTCPDirect,
			config.TransportUDPObfs,
			config.TransportKCPFast,
			config.TransportQUIC,
			config.TransportKCP,
			config.TransportUTLSWSS,
			config.TransportUTLSTLS,
			config.TransportH2,
			config.TransportWSS,
			config.TransportTLS,
			config.TransportTCP,
		}
	}
}

// RunBenchmark tests all 18 supported transports between the Iran Hub and a Foreign Node.
func RunBenchmark(ctx context.Context, payload protocol.PairingPayload) ([]BenchmarkResult, bool) {
	return RunBenchmarkProfile(ctx, payload, "all", nil)
}

// RunBenchmarkProfile runs a preset ("quick", "wireguard", or "all") and streams each result live via onResult.
func RunBenchmarkProfile(
	ctx context.Context,
	payload protocol.PairingPayload,
	profile string,
	onResult func(res BenchmarkResult, idx, total int),
) ([]BenchmarkResult, bool) {
	allTransports := TransportsForProfile(profile)

	agentReachable := false
	agentAddr := ""
	if payload.AgentPort > 0 {
		agentAddr = net.JoinHostPort(payload.Host, strconv.Itoa(payload.AgentPort))
		if err := callForeignAgent(ctx, agentAddr, payload.Token, "/api/agent/ping", nil); err == nil {
			agentReachable = true
		}
	}

	if agentReachable {
		// Always restore ONLY this target port's saved transport after probing finishes
		defer func() {
			rCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			rBody, _ := json.Marshal(map[string]any{"port": payload.Port})
			_ = callForeignAgent(rCtx, agentAddr, payload.Token, "/api/agent/restore", rBody)
		}()
	}

	total := len(allTransports)
	results := make([]BenchmarkResult, 0, total)
	for i, tr := range allTransports {
		if ctx.Err() != nil {
			break
		}

		var res BenchmarkResult
		if agentReachable {
			body, _ := json.Marshal(map[string]any{
				"port":      payload.Port,
				"transport": tr,
				"sni":       payload.SNI,
				"ws_path":   payload.WSPath,
			})
			if err := callForeignAgent(ctx, agentAddr, payload.Token, "/api/agent/probe", body); err != nil {
				res = BenchmarkResult{
					Transport: tr,
					Tag:       transportTag(tr),
					OK:        false,
					Error:     "agent switch failed: " + err.Error(),
				}
				results = append(results, res)
				if onResult != nil {
					onResult(res, i+1, total)
				}
				continue
			}
			select {
			case <-ctx.Done():
				break
			case <-time.After(80 * time.Millisecond):
			}
		} else if tr != payload.Transport {
			res = BenchmarkResult{
				Transport: tr,
				Tag:       transportTag(tr),
				OK:        false,
				Error:     "Foreign panel port unreachable (only current transport tested)",
			}
			results = append(results, res)
			if onResult != nil {
				onResult(res, i+1, total)
			}
			continue
		}

		res = probeSingleTransport(ctx, payload, tr)
		results = append(results, res)
		if onResult != nil {
			onResult(res, i+1, total)
		}
	}

	markRecommended(results)
	return results, agentReachable
}

// RunKernelBenchmark tests all 4 Linux kernel direct tunnel methods (gre, ipip, fou-gre, gue-ipip)
// between Iran and Foreign in ~4-6s using temporary probe slot 250, cleaning up automatically afterward.
func RunKernelBenchmark(ctx context.Context, iranIP string, payload protocol.PairingPayload) []kernel.ProbeResult {
	methods := []string{"gre", "ipip", "fou-gre", "gue-ipip"}
	const probeSlot = 250
	probeFOUPort := kernel.DefaultFOUPort(probeSlot)

	agentAddr := ""
	if payload.AgentPort > 0 {
		agentAddr = net.JoinHostPort(payload.Host, strconv.Itoa(payload.AgentPort))
	}

	results := make([]kernel.ProbeResult, 0, len(methods))
	if agentAddr == "" {
		for _, m := range methods {
			results = append(results, kernel.ProbeResult{
				Method: m,
				Tag:    kernel.MethodTag(m),
				OK:     false,
				Error:  "Foreign agent port required in Pairing Code for auto kernel test",
			})
		}
		return results
	}

	defer func() {
		_ = kernel.Remove(probeSlot, probeFOUPort)
		rCtx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		delBody, _ := json.Marshal(map[string]any{"slot": probeSlot, "fou_port": probeFOUPort, "persist": false})
		_ = callForeignAgent(rCtx, agentAddr, payload.Token, "/api/agent/kernel/remove", delBody)
	}()

	for _, method := range methods {
		if ctx.Err() != nil {
			break
		}
		pr := kernel.ProbeResult{Method: method, Tag: kernel.MethodTag(method)}

		greKey := kernel.DeriveGREKey(payload.Token, probeSlot)
		foreignCfg := config.KernelTunnelConfig{
			ID:       "probe",
			Method:   method,
			Role:     "foreign",
			Slot:     probeSlot,
			LocalIP:  payload.Host,
			RemoteIP: iranIP,
			Token:    payload.Token,
			GREKey:   greKey,
			FOUPort:  probeFOUPort,
		}
		body, _ := json.Marshal(map[string]any{"tunnel": foreignCfg, "persist": false})
		if err := callForeignAgent(ctx, agentAddr, payload.Token, "/api/agent/kernel/apply", body); err != nil {
			pr.Error = "foreign setup: " + err.Error()
			results = append(results, pr)
			continue
		}

		iranCfg := config.KernelTunnelConfig{
			ID:       "probe",
			Method:   method,
			Role:     "iran",
			Slot:     probeSlot,
			LocalIP:  iranIP,
			RemoteIP: payload.Host,
			Token:    payload.Token,
			GREKey:   greKey,
			FOUPort:  probeFOUPort,
		}
		if err := kernel.Apply(iranCfg); err != nil {
			pr.Error = "iran setup: " + err.Error()
			results = append(results, pr)
			continue
		}

		ok, rtt, perr := kernel.PingPeer(ctx, probeSlot, "iran")
		pr.OK = ok
		pr.RTTMs = rtt
		pr.Error = perr
		results = append(results, pr)
	}

	return results
}

// ApplyRemoteTransport instructs a Foreign Node's authenticated Agent API to permanently switch
// a specific listener port (0 = primary) to the chosen transport and save its config.yaml.
func ApplyRemoteTransport(ctx context.Context, agentAddr, token string, port int, tr, sni, wsPath string) error {
	if agentAddr == "" {
		return nil
	}
	body, _ := json.Marshal(map[string]any{
		"port":      port,
		"transport": tr,
		"sni":       sni,
		"ws_path":   wsPath,
	})
	return callForeignAgent(ctx, agentAddr, token, "/api/agent/apply", body)
}

func probeSingleTransport(ctx context.Context, payload protocol.PairingPayload, tr string) BenchmarkResult {
	res := BenchmarkResult{Transport: tr, Tag: transportTag(tr)}

	dialCfg := &config.Config{
		Mode:      config.ModeNode,
		NodeID:    payload.NodeID,
		HubAddr:   net.JoinHostPort(payload.Host, strconv.Itoa(payload.Port)),
		Transport: tr,
		WSPath:    payload.WSPath,
		Token:     payload.Token,
		TLS: config.TLSConfig{
			SNI:                payload.SNI,
			CertPin:            payload.CertPin,
			InsecureSkipVerify: payload.CertPin == "",
		},
	}
	dialCfg.ApplyDefaults()

	dialCtx, dialCancel := context.WithTimeout(ctx, 3500*time.Millisecond)
	sess, err := transport.Dial(dialCtx, dialCfg, 999)
	dialCancel()
	if err != nil {
		res.Error = err.Error()
		return res
	}
	defer sess.Close()

	// 1. Measure 2 fast real RTT pings
	var rttSum float64
	const pingCount = 2
	for i := 0; i < pingCount; i++ {
		rtt, perr := measurePing(ctx, sess)
		if perr != nil {
			res.Error = "ping failed: " + perr.Error()
			return res
		}
		rttSum += rtt
	}
	res.RTTMs = math.Round((rttSum/float64(pingCount))*10) / 10

	// 2. Measure 512 KiB 4-stream parallel throughput (fast & accurate)
	const benchBytes = 512 * 1024
	mbps, berr := measureThroughput(ctx, sess, benchBytes)
	if berr != nil {
		res.Error = "speed test failed: " + berr.Error()
		return res
	}
	res.SpeedMbps = math.Round(mbps*10) / 10
	res.OK = true
	return res
}

func measurePing(ctx context.Context, sess transport.MuxSession) (float64, error) {
	pCtx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	defer cancel()

	st, err := sess.OpenStream(pCtx)
	if err != nil {
		return 0, err
	}
	defer st.Close()
	_ = st.SetDeadline(time.Now().Add(2500 * time.Millisecond))

	start := time.Now()
	if err := protocol.WriteStreamHeader(st, protocol.StreamTypePing, ""); err != nil {
		return 0, err
	}
	var payload [8]byte
	binary.BigEndian.PutUint64(payload[:], uint64(start.UnixNano()))
	if _, err := st.Write(payload[:]); err != nil {
		return 0, err
	}
	var echo [8]byte
	if _, err := io.ReadFull(st, echo[:]); err != nil {
		return 0, err
	}
	return float64(time.Since(start).Microseconds()) / 1000.0, nil
}

// measureThroughput measures realistic multi-stream aggregate speed using 4 parallel streams
// (total numBytes) so zero-HoL 1-to-1 transports accurately reflect their multi-flow advantage.
func measureThroughput(ctx context.Context, sess transport.MuxSession, numBytes int) (float64, error) {
	const streams = 4
	perStream := numBytes / streams
	if perStream < 64*1024 {
		perStream = 64 * 1024
	}

	bCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	// Open all 4 streams first so dial setup doesn't skew steady-state transfer measurement
	conns := make([]net.Conn, 0, streams)
	for i := 0; i < streams; i++ {
		st, err := sess.OpenStream(bCtx)
		if err != nil {
			for _, c := range conns {
				_ = c.Close()
			}
			return 0, err
		}
		_ = st.SetDeadline(time.Now().Add(5 * time.Second))
		conns = append(conns, st)
	}
	defer func() {
		for _, c := range conns {
			_ = c.Close()
		}
	}()

	var totalGot atomic.Int64
	var firstErr error
	var errMu sync.Mutex
	var wg sync.WaitGroup

	start := time.Now()
	sizeArg := strconv.Itoa(perStream)
	for _, st := range conns {
		wg.Add(1)
		go func(c net.Conn) {
			defer wg.Done()
			if err := protocol.WriteStreamHeader(c, protocol.StreamTypeBench, sizeArg); err != nil {
				errMu.Lock()
				if firstErr == nil {
					firstErr = err
				}
				errMu.Unlock()
				return
			}
			got, err := io.Copy(io.Discard, io.LimitReader(c, int64(perStream)))
			totalGot.Add(got)
			if err != nil || got < int64(perStream) {
				errMu.Lock()
				if firstErr == nil {
					if err != nil {
						firstErr = err
					} else {
						firstErr = fmt.Errorf("short benchmark read: %d/%d", got, perStream)
					}
				}
				errMu.Unlock()
			}
		}(st)
	}
	wg.Wait()

	if firstErr != nil {
		return 0, firstErr
	}
	elapsed := time.Since(start).Seconds()
	if elapsed <= 0 {
		elapsed = 0.001
	}
	return float64(totalGot.Load()*8) / elapsed / 1e6, nil
}

func markRecommended(results []BenchmarkResult) {
	bestIdx := -1
	bestScore := -1.0

	for i, r := range results {
		if !r.OK {
			continue
		}
		// Composite score: real multi-stream speed + low RTT + anti-DPI/Zero-HoL preference
		rttFactor := 1200.0 / (r.RTTMs + 20.0)
		speedFactor := math.Min(r.SpeedMbps, 400.0) * 0.65
		bonus := 0.0
		switch r.Transport {
		case config.TransportTCPStealth:
			bonus = 11.5 // Encrypted lengths + fragmented preamble + random padding
		case config.TransportTLSFrag:
			bonus = 11.2 // ClientHello-fragmented Chrome uTLS 1.3
		case config.TransportFakeTLS:
			bonus = 11.0 // 1-RTT TLS 1.3 record mimicry
		case config.TransportUTLSWSSDirect:
			bonus = 11.0 // Zero-HoL 1-to-1 Chrome uTLS + WS (best DPI + per-flow speed)
		case config.TransportUTLSDirect:
			bonus = 10.5 // Zero-HoL 1-to-1 Chrome uTLS 1.3 (zero WS overhead)
		case config.TransportWSDirect:
			bonus = 10.2 // Zero-HoL 1-to-1 HTTP WS + AES-256-GCM (bypasses TLS blocking)
		case config.TransportRawDirect:
			bonus = 10.0 // Zero-Copy Linux splice(2) max raw speed
		case config.TransportKCPFast:
			bonus = 9.5 // Low-latency 5ms UDP KCP (WireGuard + TCP)
		case config.TransportTCPDirect:
			bonus = 9.0 // Zero-HoL 1-to-1 AES-256-GCM
		case config.TransportUDPObfs:
			bonus = 8.5 // Stateless Obfuscated UDP (dedicated WireGuard / UDP routes)
		case config.TransportUTLSWSS:
			bonus = 7.0
		case config.TransportH2:
			bonus = 6.5
		case config.TransportUTLSTLS:
			bonus = 6.0
		case config.TransportKCP:
			bonus = 5.5
		case config.TransportWSS:
			bonus = 5.0
		case config.TransportQUIC:
			bonus = 4.5
		case config.TransportTLS:
			bonus = 3.0
		}
		score := rttFactor + speedFactor + bonus
		if score > bestScore {
			bestScore = score
			bestIdx = i
		}
	}
	if bestIdx >= 0 {
		results[bestIdx].Recommended = true
	}
}

func callForeignAgent(ctx context.Context, agentAddr, token, path string, body []byte) error {
	reqCtx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()

	method := http.MethodPost
	if body == nil && path == "/api/agent/ping" {
		method = http.MethodGet
	}

	var bodyReader io.Reader
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(reqCtx, method, "http://"+agentAddr+path, bodyReader)
	if err != nil {
		return err
	}
	ts := time.Now().Unix()
	sig := tpcrypto.SignAgentRequest(token, ts, body)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-TP-Timestamp", strconv.FormatInt(ts, 10))
	req.Header.Set("X-TP-Signature", sig)

	client := &http.Client{Timeout: 6 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, string(bytes.TrimSpace(msg)))
	}
	return nil
}
