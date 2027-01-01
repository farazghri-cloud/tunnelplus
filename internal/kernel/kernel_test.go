package kernel

import (
	"testing"

	"github.com/farazghri-cloud/tunnelplus/internal/config"
)

func TestKernelHelpersAndValidation(t *testing.T) {
	if got := InterfaceName(7); got != "tpk7" {
		t.Fatalf("InterfaceName: got %q, want tpk7", got)
	}
	iranIP, foreignIP := TunnelIPs(3, "iran")
	if iranIP != "10.99.3.1" || foreignIP != "10.99.3.2" {
		t.Fatalf("TunnelIPs iran: got %s / %s", iranIP, foreignIP)
	}
	fLocal, fPeer := TunnelIPs(3, "foreign")
	if fLocal != "10.99.3.2" || fPeer != "10.99.3.1" {
		t.Fatalf("TunnelIPs foreign: got %s / %s", fLocal, fPeer)
	}

	k1 := DeriveGREKey("secret-token-123456", 1)
	k2 := DeriveGREKey("secret-token-123456", 1)
	k3 := DeriveGREKey("secret-token-123456", 2)
	if k1 == 0 || k1 != k2 || k1 == k3 {
		t.Fatalf("unexpected GRE keys: k1=%d k2=%d k3=%d", k1, k2, k3)
	}

	for _, m := range []string{"gre", "ipip", "fou-gre", "gue-ipip"} {
		cfg := config.KernelTunnelConfig{
			ID:       "wg-" + m,
			Method:   m,
			Role:     "iran",
			Slot:     1,
			LocalIP:  "212.108.97.224",
			RemoteIP: "185.162.233.53",
		}
		if err := ValidateConfig(cfg); err != nil {
			t.Fatalf("ValidateConfig(%s) failed: %v", m, err)
		}
		if DefaultMTU(m) < 1400 {
			t.Fatalf("unexpected DefaultMTU(%s)=%d", m, DefaultMTU(m))
		}
	}

	// Reject invalid method & injection attempt in IP
	if err := ValidateConfig(config.KernelTunnelConfig{Method: "bad", Role: "iran", Slot: 1, LocalIP: "1.1.1.1", RemoteIP: "2.2.2.2"}); err == nil {
		t.Fatal("expected error for invalid method")
	}
	if err := ValidateConfig(config.KernelTunnelConfig{Method: "gre", Role: "iran", Slot: 1, LocalIP: "1.1.1.1; rm -rf /", RemoteIP: "2.2.2.2"}); err == nil {
		t.Fatal("expected error for malformed IP")
	}
}
