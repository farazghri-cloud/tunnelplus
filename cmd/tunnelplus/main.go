package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"runtime/debug"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/farazghri-cloud/tunnelplus/internal/config"
	tpcrypto "github.com/farazghri-cloud/tunnelplus/internal/crypto"
	"github.com/farazghri-cloud/tunnelplus/internal/hub"
	"github.com/farazghri-cloud/tunnelplus/internal/node"
	"github.com/farazghri-cloud/tunnelplus/internal/web"
)

var (
	version = "2.4.1"
	commit  = "dev"
)

const repoRawInstallerURL = "https://raw.githubusercontent.com/farazghri-cloud/tunnelplus/main/install.sh"

func main() {
	log.SetFlags(log.LstdFlags | log.Lmsgprefix)

	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	sub := os.Args[1]
	args := os.Args[2:]

	var err error
	switch sub {
	case "run":
		err = cmdRun(args)
	case "init-hub":
		err = cmdInitHub(args)
	case "init-node":
		err = cmdInitNode(args)
	case "route":
		err = cmdRoute(args)
	case "peer":
		err = cmdPeer(args)
	case "panel":
		err = cmdPanel(args)
	case "status":
		err = cmdStatus(args)
	case "reload":
		err = cmdReload(args)
	case "cert-pin":
		err = cmdCertPin(args)
	case "join-cmd":
		err = cmdJoinCmd(args)
	case "version", "-v", "--version":
		fmt.Printf("tunnelplus %s (%s)\n", version, commit)
		return
	case "help", "-h", "--help":
		printUsage()
		return
	default:
		fmt.Fprintf(os.Stderr, "Unknown command: %s\n\n", sub)
		printUsage()
		os.Exit(1)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Print(`TunnelPlus - High-Performance Encrypted Multi-Node Reverse Tunnel (Iran <-> Foreign)

Usage:
  tunnelplus <command> [flags]

Commands:
  run         Start the Hub (Iran) or Node (Foreign) daemon
  init-hub    Initialize an Iran Hub configuration & TLS 1.3 certificate
  init-node   Initialize a Foreign Node configuration (reverse or direct mode)
  panel       Enable/manage the built-in Web Dashboard & Pairing Code (enable | code)
  peer        Manage Direct-Mode Foreign server peers on Iran Hub (add | remove | list)
  route       Manage port forwarding rules (add | remove | list)
  status      Show live Hub status, connected foreign nodes, RTT & active ports
  reload      Hot-reload Hub port forwarding rules with zero downtime
  join-cmd    Print one-line Foreign server join command from Hub config
  cert-pin    Print SHA-256 certificate pin for a TLS certificate
  version     Print version information
`)
}

func tuneGoMemoryLimit() {
	if os.Getenv("GOMEMLIMIT") != "" {
		return
	}
	data, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "MemTotal:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				kb, err := strconv.ParseInt(fields[1], 10, 64)
				if err == nil && kb > 0 {
					// Cap Go heap at 50% of system RAM (min 256 MiB) so Linux kernel always keeps
					// generous headroom for BBR TCP send/receive buffers without entering tcp_mem pressure.
					limit := (kb * 1024) / 2
					const minLimit = 256 * 1024 * 1024
					if limit < minLimit {
						limit = minLimit
					}
					debug.SetMemoryLimit(limit)
					if os.Getenv("GOGC") == "" {
						debug.SetGCPercent(60)
					}
					log.Printf("[runtime] auto-tuned GOMEMLIMIT=%d MiB (50%% of %d MiB RAM)", limit/(1024*1024), kb/1024)
				}
			}
			break
		}
	}
}

func cmdRun(args []string) error {
	tuneGoMemoryLimit()
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	cfgPath := fs.String("c", "/etc/tunnelplus/config.yaml", "Path to YAML configuration file")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	switch cfg.Mode {
	case config.ModeHub:
		h, err := hub.New(cfg, *cfgPath, version)
		if err != nil {
			return err
		}

		if cfg.Panel.Enabled {
			panelSrv, perr := web.NewHubServer(cfg.Panel, h)
			if perr != nil {
				return perr
			}
			if perr := panelSrv.Start(ctx); perr != nil {
				log.Printf("[hub] warning: failed to start web panel on %s: %v", cfg.Panel.Listen, perr)
			}
		}

		reloadCh := make(chan os.Signal, 1)
		notifyReload(reloadCh)
		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case <-reloadCh:
					if n, rerr := h.ReloadFromDisk(); rerr != nil {
						log.Printf("[hub] SIGHUP reload failed: %v", rerr)
					} else {
						log.Printf("[hub] SIGHUP reload succeeded (%d listeners)", n)
					}
				}
			}
		}()

		return h.Serve(ctx)

	case config.ModeNode:
		n, err := node.NewWithMeta(cfg, *cfgPath, version)
		if err != nil {
			return err
		}
		if cfg.Panel.Enabled {
			panelSrv, perr := web.NewNodeServer(cfg.Panel, n)
			if perr != nil {
				return perr
			}
			if perr := panelSrv.Start(ctx); perr != nil {
				log.Printf("[node] warning: failed to start web panel on %s: %v", cfg.Panel.Listen, perr)
			}
		}
		return n.Run(ctx)

	default:
		return fmt.Errorf("unsupported mode: %s", cfg.Mode)
	}
}

func cmdInitHub(args []string) error {
	fs := flag.NewFlagSet("init-hub", flag.ExitOnError)
	cfgPath := fs.String("c", "/etc/tunnelplus/hub.yaml", "Output config path")
	listen := fs.String("listen", "0.0.0.0:2067", "Hub listen address (ip:port)")
	tr := fs.String("transport", config.TransportWSS, "Transport: wss-mux | tls-mux | tcp-mux | quic")
	wsPath := fs.String("ws-path", "/api/v2/stream", "WebSocket path (for wss-mux)")
	sni := fs.String("sni", "aparat.com", "TLS SNI / Certificate CN")
	token := fs.String("token", "", "Shared secret token (auto-generated if empty)")
	certFile := fs.String("cert", "/etc/tunnelplus/certs/server.crt", "TLS certificate path")
	keyFile := fs.String("key", "/etc/tunnelplus/certs/server.key", "TLS private key path")
	adminAPI := fs.String("admin-api", "127.0.0.1:9099", "Local Admin API bind address")
	publicIP := fs.String("public-ip", "YOUR_IRAN_IP", "Iran server public IP/domain")
	enablePanel := fs.Bool("panel", true, "Enable built-in Web Dashboard")
	panelPort := fs.Int("panel-port", 2099, "Web Dashboard listen port")
	panelUser := fs.String("panel-user", "admin", "Web Dashboard username")
	panelPass := fs.String("panel-pass", "", "Web Dashboard password (auto-generated if empty)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	tok := strings.TrimSpace(*token)
	if tok == "" {
		var err error
		tok, err = tpcrypto.GenerateToken()
		if err != nil {
			return fmt.Errorf("generate token: %w", err)
		}
	}

	var panelCfg config.PanelConfig
	plainPass := strings.TrimSpace(*panelPass)
	if *enablePanel {
		if plainPass == "" {
			var err error
			plainPass, err = tpcrypto.GeneratePassword(12)
			if err != nil {
				return err
			}
		}
		hash, err := tpcrypto.HashPassword(plainPass)
		if err != nil {
			return err
		}
		panelCfg = config.PanelConfig{
			Enabled:      true,
			Listen:       fmt.Sprintf("0.0.0.0:%d", *panelPort),
			Username:     strings.TrimSpace(*panelUser),
			PasswordHash: hash,
			PublicIP:     strings.TrimSpace(*publicIP),
		}
	}

	cfg := &config.Config{
		Mode:      config.ModeHub,
		Listen:    *listen,
		Transport: *tr,
		WSPath:    *wsPath,
		Token:     tok,
		AdminAPI:  *adminAPI,
		Panel:     panelCfg,
		TLS: config.TLSConfig{
			CertFile: *certFile,
			KeyFile:  *keyFile,
			AutoCert: true,
			SNI:      *sni,
		},
		Decoy: config.DecoyConfig{
			Enabled:    true,
			StatusCode: 200,
		},
	}

	if err := config.Save(*cfgPath, cfg); err != nil {
		return err
	}

	_, pin, err := tpcrypto.EnsureHubCertificate(cfg.TLS)
	if err != nil {
		return err
	}

	fmt.Println("============================================================")
	fmt.Println("  TunnelPlus Iran Hub Initialized Successfully!")
	fmt.Println("============================================================")
	fmt.Printf("  Config     : %s\n", *cfgPath)
	fmt.Printf("  Transport  : %s\n", cfg.Transport)
	fmt.Printf("  Cert Pin   : %s\n", pin)
	if panelCfg.Enabled {
		fmt.Println("------------------------------------------------------------")
		fmt.Printf("  Web Panel  : http://%s:%d\n", *publicIP, *panelPort)
		fmt.Printf("  Username   : %s\n", panelCfg.Username)
		fmt.Printf("  Password   : %s\n", plainPass)
	}
	fmt.Println("============================================================")
	return nil
}

func cmdInitNode(args []string) error {
	fs := flag.NewFlagSet("init-node", flag.ExitOnError)
	cfgPath := fs.String("c", "/etc/tunnelplus/node.yaml", "Output config path")
	nodeID := fs.String("id", "foreign-1", "Unique Foreign node identifier (e.g., de-1, nl-1)")
	hubAddr := fs.String("hub", "", "Iran Hub address for Reverse mode (IRAN_IP:PORT)")
	listen := fs.String("listen", "", "Listen address for Direct mode (e.g., 0.0.0.0:2067)")
	tr := fs.String("transport", config.TransportTCP, "Transport: tcp-mux | wss-mux | tls-mux | quic")
	wsPath := fs.String("ws-path", "/api/v2/stream", "WebSocket path (for wss-mux)")
	token := fs.String("token", "", "Shared secret token (auto-generated in direct mode if empty)")
	pin := fs.String("pin", "", "Hub TLS certificate SHA-256 pin (reverse mode)")
	certFile := fs.String("cert", "/etc/tunnelplus/certs/server.crt", "TLS cert path (direct mode)")
	keyFile := fs.String("key", "/etc/tunnelplus/certs/server.key", "TLS key path (direct mode)")
	sni := fs.String("sni", "aparat.com", "TLS SNI")
	pool := fs.Int("pool", 4, "Connection pool size (1-32)")
	insecure := fs.Bool("insecure", false, "Skip TLS verification if cert pin is not provided")
	publicIP := fs.String("public-ip", "FOREIGN_IP", "Foreign server public IP (for pairing code)")
	enablePanel := fs.Bool("panel", true, "Enable built-in Web Dashboard & Smart Benchmark Agent (direct mode)")
	panelPort := fs.Int("panel-port", 2099, "Web Dashboard & Agent port")
	panelUser := fs.String("panel-user", "admin", "Web Dashboard username")
	panelPass := fs.String("panel-pass", "", "Web Dashboard password (auto-generated if empty)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if strings.TrimSpace(*listen) == "" && strings.TrimSpace(*hubAddr) == "" {
		return fmt.Errorf("specify either --listen (direct mode) or --hub (reverse mode)")
	}

	tok := strings.TrimSpace(*token)
	if tok == "" {
		if strings.TrimSpace(*listen) != "" {
			var err error
			tok, err = tpcrypto.GenerateToken()
			if err != nil {
				return err
			}
		} else {
			return fmt.Errorf("--token is required in reverse mode")
		}
	}

	var panelCfg config.PanelConfig
	plainPass := strings.TrimSpace(*panelPass)
	if *enablePanel && strings.TrimSpace(*listen) != "" {
		if plainPass == "" {
			var err error
			plainPass, err = tpcrypto.GeneratePassword(12)
			if err != nil {
				return err
			}
		}
		hash, err := tpcrypto.HashPassword(plainPass)
		if err != nil {
			return err
		}
		panelCfg = config.PanelConfig{
			Enabled:      true,
			Listen:       fmt.Sprintf("0.0.0.0:%d", *panelPort),
			Username:     strings.TrimSpace(*panelUser),
			PasswordHash: hash,
			PublicIP:     strings.TrimSpace(*publicIP),
		}
	}

	cfg := &config.Config{
		Mode:      config.ModeNode,
		NodeID:    strings.TrimSpace(*nodeID),
		HubAddr:   strings.TrimSpace(*hubAddr),
		Listen:    strings.TrimSpace(*listen),
		Transport: strings.TrimSpace(*tr),
		WSPath:    strings.TrimSpace(*wsPath),
		Token:     tok,
		PoolSize:  *pool,
		Panel:     panelCfg,
		TLS: config.TLSConfig{
			CertFile:           *certFile,
			KeyFile:            *keyFile,
			AutoCert:           strings.TrimSpace(*listen) != "",
			SNI:                strings.TrimSpace(*sni),
			CertPin:            strings.TrimSpace(*pin),
			InsecureSkipVerify: *insecure || strings.TrimSpace(*pin) == "",
		},
		Decoy: config.DecoyConfig{
			Enabled:    true,
			StatusCode: 200,
		},
	}

	if err := config.Save(*cfgPath, cfg); err != nil {
		return err
	}

	if cfg.Listen != "" {
		nObj, err := node.NewWithMeta(cfg, *cfgPath, version)
		if err != nil {
			return err
		}
		pairCode, _ := nObj.PairingCode()
		fmt.Println("============================================================")
		fmt.Printf("  Foreign Node %q Initialized Successfully!\n", cfg.NodeID)
		fmt.Println("============================================================")
		fmt.Printf("  Tunnel    : %s (%s)\n", cfg.Listen, cfg.Transport)
		if panelCfg.Enabled {
			fmt.Printf("  Web Panel : http://%s:%d\n", *publicIP, *panelPort)
			fmt.Printf("  Username  : %s\n", panelCfg.Username)
			fmt.Printf("  Password  : %s\n", plainPass)
		}
		fmt.Println("------------------------------------------------------------")
		fmt.Println("  Pairing Code (paste into Iran Web Panel -> Auto-Test & Connect):")
		fmt.Println()
		fmt.Println(" ", pairCode)
		fmt.Println("============================================================")
		return nil
	}

	fmt.Printf("Foreign Node %q configured at %s (hub=%s, transport=%s, pool=%d)\n",
		cfg.NodeID, *cfgPath, cfg.HubAddr, cfg.Transport, cfg.PoolSize)
	return nil
}

func cmdPanel(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: tunnelplus panel <enable|code> [flags]")
	}
	action := args[0]
	rest := args[1:]

	switch action {
	case "enable":
		fs := flag.NewFlagSet("panel enable", flag.ExitOnError)
		cfgPath := fs.String("c", "/etc/tunnelplus/config.yaml", "Path to config.yaml")
		port := fs.Int("port", 2099, "Web Panel port")
		user := fs.String("user", "admin", "Web Panel username")
		pass := fs.String("pass", "", "Web Panel password (auto-generated if empty)")
		publicIP := fs.String("public-ip", "", "Public IP of this server")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		cfg, err := config.Load(*cfgPath)
		if err != nil {
			return err
		}
		plainPass := strings.TrimSpace(*pass)
		if plainPass == "" {
			plainPass, err = tpcrypto.GeneratePassword(12)
			if err != nil {
				return err
			}
		}
		hash, err := tpcrypto.HashPassword(plainPass)
		if err != nil {
			return err
		}
		cfg.Panel.Enabled = true
		cfg.Panel.Listen = fmt.Sprintf("0.0.0.0:%d", *port)
		cfg.Panel.Username = strings.TrimSpace(*user)
		cfg.Panel.PasswordHash = hash
		if strings.TrimSpace(*publicIP) != "" {
			cfg.Panel.PublicIP = strings.TrimSpace(*publicIP)
		}
		if err := config.Save(*cfgPath, cfg); err != nil {
			return err
		}

		dispIP := cfg.Panel.PublicIP
		if dispIP == "" {
			dispIP = "SERVER_IP"
		}
		fmt.Println("============================================================")
		fmt.Printf("  TunnelPlus Web Panel Enabled (%s)\n", cfg.Mode)
		fmt.Println("============================================================")
		fmt.Printf("  URL      : http://%s:%d\n", dispIP, *port)
		fmt.Printf("  Username : %s\n", cfg.Panel.Username)
		fmt.Printf("  Password : %s\n", plainPass)
		if cfg.Mode == config.ModeNode && cfg.Listen != "" {
			if nObj, nerr := node.NewWithMeta(cfg, *cfgPath, version); nerr == nil {
				if code, cerr := nObj.PairingCode(); cerr == nil {
					fmt.Println("------------------------------------------------------------")
					fmt.Println("  Pairing Code:")
					fmt.Println(" ", code)
				}
			}
		}
		fmt.Println("============================================================")
		fmt.Println("  Restart service to activate: systemctl restart tunnelplus")
		return nil

	case "code":
		fs := flag.NewFlagSet("panel code", flag.ExitOnError)
		cfgPath := fs.String("c", "/etc/tunnelplus/config.yaml", "Path to node config.yaml")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		cfg, err := config.Load(*cfgPath)
		if err != nil {
			return err
		}
		nObj, err := node.NewWithMeta(cfg, *cfgPath, version)
		if err != nil {
			return err
		}
		code, err := nObj.PairingCode()
		if err != nil {
			return err
		}
		fmt.Println(code)
		return nil

	default:
		return fmt.Errorf("unknown panel subcommand %q (expected enable or code)", action)
	}
}

func cmdPeer(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: tunnelplus peer <add|remove|list> [flags]")
	}
	action := args[0]
	rest := args[1:]

	switch action {
	case "add":
		fs := flag.NewFlagSet("peer add", flag.ExitOnError)
		cfgPath := fs.String("c", "/etc/tunnelplus/config.yaml", "Path to hub config.yaml")
		nodeID := fs.String("id", "", "Unique Foreign Node ID (e.g., nth-1, de-1)")
		addr := fs.String("addr", "", "Foreign server address (FOREIGN_IP:PORT)")
		tr := fs.String("transport", "", "Transport: tcp-mux | wss-mux | tls-mux | quic (defaults to hub transport)")
		wsPath := fs.String("ws-path", "", "WebSocket path (for wss-mux)")
		token := fs.String("token", "", "Shared token (defaults to hub token)")
		pin := fs.String("pin", "", "Foreign server TLS SHA-256 cert pin")
		sni := fs.String("sni", "", "TLS SNI")
		pool := fs.Int("pool", 4, "Connection pool size (1-32)")
		apiAddr := fs.String("api", "", "Admin API address for live reload")
		noReload := fs.Bool("no-reload", false, "Do not trigger live reload after saving")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if strings.TrimSpace(*nodeID) == "" || strings.TrimSpace(*addr) == "" {
			return fmt.Errorf("--id and --addr are required (e.g., --id nth-1 --addr 1.2.3.4:2067)")
		}

		cfg, err := config.Load(*cfgPath)
		if err != nil {
			return err
		}
		if cfg.Mode != config.ModeHub {
			return fmt.Errorf("peer commands can only modify a hub config")
		}

		peer := config.PeerConfig{
			NodeID:    strings.TrimSpace(*nodeID),
			Addr:      strings.TrimSpace(*addr),
			Transport: strings.TrimSpace(*tr),
			WSPath:    strings.TrimSpace(*wsPath),
			Token:     strings.TrimSpace(*token),
			PoolSize:  *pool,
			TLS: config.TLSConfig{
				SNI:                strings.TrimSpace(*sni),
				CertPin:            strings.TrimSpace(*pin),
				InsecureSkipVerify: strings.TrimSpace(*pin) == "",
			},
		}

		replaced := false
		for i, existing := range cfg.Peers {
			if existing.NodeID == peer.NodeID {
				cfg.Peers[i] = peer
				replaced = true
				break
			}
		}
		if !replaced {
			cfg.Peers = append(cfg.Peers, peer)
		}

		if err := config.Save(*cfgPath, cfg); err != nil {
			return err
		}
		fmt.Printf("Saved direct peer %q -> %s (pool=%d)\n", peer.NodeID, peer.Addr, peer.PoolSize)

		if !*noReload {
			targetAPI := *apiAddr
			if targetAPI == "" {
				targetAPI = cfg.AdminAPI
			}
			if targetAPI != "" {
				if n, rerr := triggerReload(targetAPI); rerr == nil {
					fmt.Printf("Live hub reloaded successfully (%d active listeners).\n", n)
				}
			}
		}
		return nil

	case "remove", "rm", "del":
		fs := flag.NewFlagSet("peer remove", flag.ExitOnError)
		cfgPath := fs.String("c", "/etc/tunnelplus/config.yaml", "Path to hub config.yaml")
		nodeID := fs.String("id", "", "Foreign Node ID to remove")
		apiAddr := fs.String("api", "", "Admin API address")
		noReload := fs.Bool("no-reload", false, "Do not trigger live reload after saving")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if strings.TrimSpace(*nodeID) == "" {
			return fmt.Errorf("--id is required")
		}
		cfg, err := config.Load(*cfgPath)
		if err != nil {
			return err
		}
		kept := make([]config.PeerConfig, 0, len(cfg.Peers))
		found := false
		for _, p := range cfg.Peers {
			if p.NodeID == *nodeID {
				found = true
				continue
			}
			kept = append(kept, p)
		}
		if !found {
			return fmt.Errorf("peer %q not found", *nodeID)
		}
		cfg.Peers = kept
		if err := config.Save(*cfgPath, cfg); err != nil {
			return err
		}
		fmt.Printf("Removed direct peer %q.\n", *nodeID)
		if !*noReload {
			targetAPI := *apiAddr
			if targetAPI == "" {
				targetAPI = cfg.AdminAPI
			}
			if targetAPI != "" {
				if n, rerr := triggerReload(targetAPI); rerr == nil {
					fmt.Printf("Live hub reloaded successfully (%d active listeners).\n", n)
				}
			}
		}
		return nil

	case "list", "ls":
		fs := flag.NewFlagSet("peer list", flag.ExitOnError)
		cfgPath := fs.String("c", "/etc/tunnelplus/config.yaml", "Path to hub config.yaml")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		cfg, err := config.Load(*cfgPath)
		if err != nil {
			return err
		}
		if len(cfg.Peers) == 0 {
			fmt.Println("No direct-mode foreign peers configured.")
			return nil
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "NODE ID\tFOREIGN ADDR\tTRANSPORT\tPOOL")
		for _, p := range cfg.Peers {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%d\n", p.NodeID, p.Addr, p.Transport, p.PoolSize)
		}
		_ = tw.Flush()
		return nil

	default:
		return fmt.Errorf("unknown peer subcommand %q (expected add, remove, or list)", action)
	}
}

func cmdRoute(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: tunnelplus route <add|remove|list> [flags]")
	}
	action := args[0]
	rest := args[1:]

	switch action {
	case "add":
		fs := flag.NewFlagSet("route add", flag.ExitOnError)
		cfgPath := fs.String("c", "/etc/tunnelplus/hub.yaml", "Path to hub.yaml")
		name := fs.String("name", "", "Route name (e.g., germany-main)")
		nodesStr := fs.String("nodes", "", "Comma-separated foreign node IDs (e.g., de-1 or de-1,nl-1)")
		strategy := fs.String("strategy", config.StrategyFailover, "Multi-node strategy: failover | least-rtt | round-robin")
		proto := fs.String("proto", config.ProtoBoth, "Protocol: tcp | udp | both")
		bindIP := fs.String("bind", "0.0.0.0", "Listen bind IP on Iran server")
		portsStr := fs.String("ports", "", "Comma-separated ports (e.g., 443,2053,8443->443,20000-20010)")
		apiAddr := fs.String("api", "", "Admin API address for live reload (defaults to hub.yaml admin_api)")
		noReload := fs.Bool("no-reload", false, "Do not trigger live reload after saving")
		if err := fs.Parse(rest); err != nil {
			return err
		}

		if strings.TrimSpace(*name) == "" {
			return fmt.Errorf("--name is required")
		}
		nodes := splitCSV(*nodesStr)
		if len(nodes) == 0 {
			return fmt.Errorf("--nodes is required (e.g., --nodes de-1)")
		}
		ports := splitCSV(*portsStr)
		if len(ports) == 0 {
			return fmt.Errorf("--ports is required (e.g., --ports 2053,2083,8443->443)")
		}

		cfg, err := config.Load(*cfgPath)
		if err != nil {
			return err
		}
		if cfg.Mode != config.ModeHub {
			return fmt.Errorf("route commands can only modify a hub config")
		}

		newRoute := config.RouteConfig{
			Name:     strings.TrimSpace(*name),
			Strategy: strings.TrimSpace(*strategy),
			Protocol: strings.TrimSpace(*proto),
			BindIP:   strings.TrimSpace(*bindIP),
			Ports:    ports,
		}
		if len(nodes) == 1 {
			newRoute.Node = nodes[0]
		} else {
			newRoute.Nodes = nodes
		}

		replaced := false
		for i, r := range cfg.Routes {
			if r.Name == newRoute.Name {
				cfg.Routes[i] = newRoute
				replaced = true
				break
			}
		}
		if !replaced {
			cfg.Routes = append(cfg.Routes, newRoute)
		}

		if err := config.Save(*cfgPath, cfg); err != nil {
			return err
		}

		verb := "Added"
		if replaced {
			verb = "Updated"
		}
		fmt.Printf("%s route %q -> nodes=%v proto=%s ports=%v\n", verb, newRoute.Name, nodes, newRoute.Protocol, newRoute.Ports)

		if !*noReload {
			targetAPI := *apiAddr
			if targetAPI == "" {
				targetAPI = cfg.AdminAPI
			}
			if targetAPI != "" {
				if n, rerr := triggerReload(targetAPI); rerr == nil {
					fmt.Printf("Live hub reloaded successfully (%d active listeners).\n", n)
				} else {
					fmt.Printf("Saved to disk (hub not running or reload skipped: %v).\n", rerr)
				}
			}
		}
		return nil

	case "remove", "rm", "del":
		fs := flag.NewFlagSet("route remove", flag.ExitOnError)
		cfgPath := fs.String("c", "/etc/tunnelplus/hub.yaml", "Path to hub.yaml")
		name := fs.String("name", "", "Route name to remove")
		apiAddr := fs.String("api", "", "Admin API address")
		noReload := fs.Bool("no-reload", false, "Do not trigger live reload after saving")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if strings.TrimSpace(*name) == "" {
			return fmt.Errorf("--name is required")
		}

		cfg, err := config.Load(*cfgPath)
		if err != nil {
			return err
		}
		kept := make([]config.RouteConfig, 0, len(cfg.Routes))
		found := false
		for _, r := range cfg.Routes {
			if r.Name == *name {
				found = true
				continue
			}
			kept = append(kept, r)
		}
		if !found {
			return fmt.Errorf("route %q not found", *name)
		}
		cfg.Routes = kept

		if err := config.Save(*cfgPath, cfg); err != nil {
			return err
		}
		fmt.Printf("Removed route %q.\n", *name)

		if !*noReload {
			targetAPI := *apiAddr
			if targetAPI == "" {
				targetAPI = cfg.AdminAPI
			}
			if targetAPI != "" {
				if n, rerr := triggerReload(targetAPI); rerr == nil {
					fmt.Printf("Live hub reloaded successfully (%d active listeners).\n", n)
				}
			}
		}
		return nil

	case "list", "ls":
		fs := flag.NewFlagSet("route list", flag.ExitOnError)
		cfgPath := fs.String("c", "/etc/tunnelplus/hub.yaml", "Path to hub.yaml")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		cfg, err := config.Load(*cfgPath)
		if err != nil {
			return err
		}
		if len(cfg.Routes) == 0 {
			fmt.Println("No port forwarding routes configured.")
			return nil
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "NAME\tNODES\tSTRATEGY\tPROTO\tPORTS")
		for _, r := range cfg.Routes {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n",
				r.Name,
				strings.Join(r.TargetNodes(), ","),
				r.Strategy,
				r.Protocol,
				strings.Join(r.Ports, ","),
			)
		}
		_ = tw.Flush()
		return nil

	default:
		return fmt.Errorf("unknown route subcommand %q (expected add, remove, or list)", action)
	}
}

func cmdStatus(args []string) error {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	apiAddr := fs.String("api", "127.0.0.1:9099", "Hub Admin API address")
	asJSON := fs.Bool("json", false, "Output raw JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	client := &http.Client{Timeout: 4 * time.Second}
	resp, err := client.Get("http://" + *apiAddr + "/status")
	if err != nil {
		return fmt.Errorf("cannot reach Hub Admin API at %s: %w", *apiAddr, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if *asJSON {
		fmt.Println(string(body))
		return nil
	}

	var snap hub.StatusSnapshot
	if err := json.Unmarshal(body, &snap); err != nil {
		return err
	}

	fmt.Println("======================================================================")
	fmt.Printf("  TunnelPlus Hub v%s  |  Uptime: %s  |  Transport: %s\n",
		snap.Version, formatDuration(time.Duration(snap.UptimeSec)*time.Second), snap.Transport)
	fmt.Printf("  Listen: %s  |  Active Streams: %d  |  TX: %s  |  RX: %s\n",
		snap.Listen, snap.ActiveConns, formatBytes(snap.TotalTX), formatBytes(snap.TotalRX))
	fmt.Printf("  Cert Pin: %s\n", snap.CertPin)
	fmt.Println("======================================================================")

	fmt.Println("\nConnected Foreign Servers (Nodes):")
	if len(snap.Nodes) == 0 {
		fmt.Println("  (no foreign servers connected yet)")
	} else {
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "  NODE ID\tREMOTE IP\tPOOL\tRTT\tSTREAMS\tTX\tRX\tSTATE")
		for _, n := range snap.Nodes {
			state := "ONLINE"
			if n.Sessions == 0 {
				state = "OFFLINE"
			}
			rtt := "-"
			if n.RTTMs > 0 {
				rtt = fmt.Sprintf("%.1f ms", n.RTTMs)
			}
			poolStr := fmt.Sprintf("%d", n.Sessions)
			if n.TargetPool > 0 {
				if n.AutoPool {
					poolStr = fmt.Sprintf("%d/%d AUTO", n.Sessions, n.TargetPool)
				} else {
					poolStr = fmt.Sprintf("%d/%d", n.Sessions, n.TargetPool)
				}
			}
			fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\t%d\t%s\t%s\t%s\n",
				n.NodeID, n.RemoteIP, poolStr, rtt, n.ActiveStreams,
				formatBytes(n.BytesTX), formatBytes(n.BytesRX), state)
		}
		_ = tw.Flush()
	}

	fmt.Println("\nActive Port Forwarding Listeners:")
	if len(snap.Listeners) == 0 {
		fmt.Println("  (no forwarding ports configured)")
	} else {
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "  ROUTE\tPROTO\tIRAN LISTEN\tFOREIGN TARGET\tNODES\tSTRATEGY")
		for _, l := range snap.Listeners {
			fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\t%s\t%s\n",
				l.RouteName, strings.ToUpper(l.Protocol), l.ListenAddr, l.TargetAddr,
				strings.Join(l.Nodes, ","), l.Strategy)
		}
		_ = tw.Flush()
	}
	fmt.Println()
	return nil
}

func cmdReload(args []string) error {
	fs := flag.NewFlagSet("reload", flag.ExitOnError)
	apiAddr := fs.String("api", "127.0.0.1:9099", "Hub Admin API address")
	if err := fs.Parse(args); err != nil {
		return err
	}
	n, err := triggerReload(*apiAddr)
	if err != nil {
		return err
	}
	fmt.Printf("Hub reloaded successfully (%d active listeners).\n", n)
	return nil
}

func cmdCertPin(args []string) error {
	fs := flag.NewFlagSet("cert-pin", flag.ExitOnError)
	certPath := fs.String("cert", "/etc/tunnelplus/certs/server.crt", "Path to TLS PEM certificate")
	if err := fs.Parse(args); err != nil {
		return err
	}
	pin, err := tpcrypto.CertPinFromFile(*certPath)
	if err != nil {
		return err
	}
	fmt.Println(pin)
	return nil
}

func cmdJoinCmd(args []string) error {
	fs := flag.NewFlagSet("join-cmd", flag.ExitOnError)
	cfgPath := fs.String("c", "/etc/tunnelplus/hub.yaml", "Path to hub.yaml")
	publicIP := fs.String("public-ip", "YOUR_IRAN_IP", "Iran Hub public IP or domain")
	nodeID := fs.String("id", "de-1", "Suggested Foreign Node ID")
	pool := fs.Int("pool", 4, "Pool size")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	pin, err := tpcrypto.CertPinFromFile(cfg.TLS.CertFile)
	if err != nil {
		return err
	}
	_, port := splitHostPortDefault(cfg.Listen, "443")
	fmt.Println(buildJoinCommand(*publicIP, port, *nodeID, cfg, pin, *pool))
	return nil
}

func buildJoinCommand(publicIP, port, nodeID string, cfg *config.Config, pin string, pool int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "bash <(curl -fsSL %s) --node --hub %s:%s --id %s --transport %s --token %s --pin %s --sni %s --pool %d",
		repoRawInstallerURL, publicIP, port, nodeID, cfg.Transport, cfg.Token, pin, cfg.TLS.SNI, pool)
	if cfg.Transport == config.TransportWSS && cfg.WSPath != "" {
		fmt.Fprintf(&b, " --ws-path %s", cfg.WSPath)
	}
	return b.String()
}

func triggerReload(apiAddr string) (int, error) {
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Post("http://"+apiAddr+"/reload", "application/json", nil)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()

	var result struct {
		OK        bool   `json:"ok"`
		Listeners int    `json:"listeners"`
		Error     string `json:"error"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return 0, err
	}
	if !result.OK {
		return 0, fmt.Errorf("%s", result.Error)
	}
	return result.Listeners, nil
}

func splitCSV(s string) []string {
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func splitHostPortDefault(addr, defPort string) (string, string) {
	if idx := strings.LastIndex(addr, ":"); idx != -1 {
		return addr[:idx], addr[idx+1:]
	}
	return addr, defPort
}

func formatBytes(b int64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := int64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.2f %ciB", float64(b)/float64(div), "KMGTPE"[exp])
}

func formatDuration(d time.Duration) string {
	if d < time.Minute {
		return fmt.Sprintf("%ds", int(d.Seconds()))
	}
	if d < time.Hour {
		return fmt.Sprintf("%dm%ds", int(d.Minutes()), int(d.Seconds())%60)
	}
	hours := int(d.Hours())
	mins := int(d.Minutes()) % 60
	if hours < 24 {
		return fmt.Sprintf("%dh%dm", hours, mins)
	}
	return fmt.Sprintf("%dd%dh", hours/24, hours%24)
}
