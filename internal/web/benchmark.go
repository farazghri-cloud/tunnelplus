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
	"time"

	"github.com/farazghri-cloud/tunnelplus/internal/config"
	tpcrypto "github.com/farazghri-cloud/tunnelplus/internal/crypto"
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
	case config.TransportUTLSWSS:
		return "Chrome uTLS + WS + Smux"
	case config.TransportUTLSTLS:
		return "Chrome uTLS + TLS + Smux"
	case config.TransportH2:
		return "HTTP/2 gRPC + Chrome uTLS"
	case config.TransportKCP:
		return "UDP KCP + FEC + AES-256"
	case config.TransportQUIC:
		return "UDP QUIC / HTTP3"
	case config.TransportWSS:
		return "TLS 1.3 + WS + Yamux"
	case config.TransportTLS:
		return "TLS 1.3 + Yamux"
	case config.TransportTCP:
		return "AES-256-GCM Raw TCP"
	default:
		return tr
	}
}

// RunBenchmark tests all 8 supported transports between the Iran Hub and a Foreign Node,
// measuring real handshake, RTT latency (3x ping), and 1 MiB encrypted stream throughput.
func RunBenchmark(ctx context.Context, payload protocol.PairingPayload) ([]BenchmarkResult, bool) {
	allTransports := []string{
		config.TransportUTLSWSS,
		config.TransportUTLSTLS,
		config.TransportH2,
		config.TransportKCP,
		config.TransportQUIC,
		config.TransportWSS,
		config.TransportTLS,
		config.TransportTCP,
	}

	agentReachable := false
	agentAddr := ""
	if payload.AgentPort > 0 {
		agentAddr = net.JoinHostPort(payload.Host, strconv.Itoa(payload.AgentPort))
		if err := callForeignAgent(ctx, agentAddr, payload.Token, "/api/agent/ping", nil); err == nil {
			agentReachable = true
		}
	}

	if agentReachable {
		// Always restore Foreign Node's saved transport after probing finishes
		defer func() {
			rCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = callForeignAgent(rCtx, agentAddr, payload.Token, "/api/agent/restore", nil)
		}()
	}

	results := make([]BenchmarkResult, 0, len(allTransports))
	for _, tr := range allTransports {
		if ctx.Err() != nil {
			break
		}

		if agentReachable {
			body, _ := json.Marshal(map[string]string{
				"transport": tr,
				"sni":       payload.SNI,
				"ws_path":   payload.WSPath,
			})
			if err := callForeignAgent(ctx, agentAddr, payload.Token, "/api/agent/probe", body); err != nil {
				results = append(results, BenchmarkResult{
					Transport: tr,
					Tag:       transportTag(tr),
					OK:        false,
					Error:     "agent switch failed: " + err.Error(),
				})
				continue
			}
			// Brief settle for listener bind
			select {
			case <-ctx.Done():
				break
			case <-time.After(150 * time.Millisecond):
			}
		} else if tr != payload.Transport {
			results = append(results, BenchmarkResult{
				Transport: tr,
				Tag:       transportTag(tr),
				OK:        false,
				Error:     "Foreign panel port unreachable (only current transport tested)",
			})
			continue
		}

		res := probeSingleTransport(ctx, payload, tr)
		results = append(results, res)
	}

	markRecommended(results)
	return results, agentReachable
}

// ApplyRemoteTransport instructs a Foreign Node's authenticated Agent API to permanently switch
// to the chosen transport and save its config.yaml.
func ApplyRemoteTransport(ctx context.Context, agentAddr, token, tr, sni, wsPath string) error {
	if agentAddr == "" {
		return nil
	}
	body, _ := json.Marshal(map[string]string{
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

	dialCtx, dialCancel := context.WithTimeout(ctx, 6*time.Second)
	sess, err := transport.Dial(dialCtx, dialCfg, 999)
	dialCancel()
	if err != nil {
		res.Error = err.Error()
		return res
	}
	defer sess.Close()

	// 1. Measure 3 real RTT pings
	var rttSum float64
	const pingCount = 3
	for i := 0; i < pingCount; i++ {
		rtt, perr := measurePing(ctx, sess)
		if perr != nil {
			res.Error = "ping failed: " + perr.Error()
			return res
		}
		rttSum += rtt
	}
	res.RTTMs = math.Round((rttSum/float64(pingCount))*10) / 10

	// 2. Measure 1 MiB encrypted stream throughput (past TCP slow-start)
	const benchBytes = 1024 * 1024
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
	pCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()

	start := time.Now()
	st, err := sess.OpenStream(pCtx)
	if err != nil {
		return 0, err
	}
	defer st.Close()
	_ = st.SetDeadline(time.Now().Add(4 * time.Second))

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

func measureThroughput(ctx context.Context, sess transport.MuxSession, numBytes int) (float64, error) {
	bCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()

	st, err := sess.OpenStream(bCtx)
	if err != nil {
		return 0, err
	}
	defer st.Close()
	_ = st.SetDeadline(time.Now().Add(8 * time.Second))

	start := time.Now()
	if err := protocol.WriteStreamHeader(st, protocol.StreamTypeBench, strconv.Itoa(numBytes)); err != nil {
		return 0, err
	}

	got, err := io.Copy(io.Discard, io.LimitReader(st, int64(numBytes)))
	if err != nil {
		return 0, err
	}
	if got < int64(numBytes) {
		return 0, fmt.Errorf("short benchmark read: %d/%d", got, numBytes)
	}
	elapsed := time.Since(start).Seconds()
	if elapsed <= 0 {
		elapsed = 0.001
	}
	return float64(got*8) / elapsed / 1e6, nil
}

func markRecommended(results []BenchmarkResult) {
	bestIdx := -1
	bestScore := -1.0

	for i, r := range results {
		if !r.OK {
			continue
		}
		// Composite score: higher speed & lower RTT win; anti-DPI preference for Chrome uTLS / H2 / WSS / KCP
		rttFactor := 1000.0 / (r.RTTMs + 20.0)
		speedFactor := math.Min(r.SpeedMbps, 300.0) * 0.55
		bonus := 0.0
		switch r.Transport {
		case config.TransportUTLSWSS:
			bonus = 8.0 // Chrome JA3/JA4 + WebSocket + Smux v2
		case config.TransportH2:
			bonus = 7.0 // Native HTTP/2 gRPC + Chrome uTLS
		case config.TransportUTLSTLS:
			bonus = 6.5 // Chrome JA3/JA4 + TLS 1.3 + Smux v2
		case config.TransportKCP:
			bonus = 6.0 // UDP KCP + FEC anti-loss
		case config.TransportWSS:
			bonus = 5.5
		case config.TransportQUIC:
			bonus = 4.0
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
