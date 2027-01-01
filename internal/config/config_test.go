package config

import (
	"path/filepath"
	"testing"
)

func TestParsePortSpec(t *testing.T) {
	tests := []struct {
		name       string
		spec       string
		bindIP     string
		wantCount  int
		wantListen string
		wantTarget string
		wantErr    bool
	}{
		{
			name:       "single port",
			spec:       "443",
			bindIP:     "0.0.0.0",
			wantCount:  1,
			wantListen: "0.0.0.0:443",
			wantTarget: "127.0.0.1:443",
		},
		{
			name:       "remapped port arrow",
			spec:       "8443->443",
			bindIP:     "0.0.0.0",
			wantCount:  1,
			wantListen: "0.0.0.0:8443",
			wantTarget: "127.0.0.1:443",
		},
		{
			name:       "remapped custom target host",
			spec:       "8443->10.0.0.5:9443",
			bindIP:     "0.0.0.0",
			wantCount:  1,
			wantListen: "0.0.0.0:8443",
			wantTarget: "10.0.0.5:9443",
		},
		{
			name:       "remapped equals alias",
			spec:       "2053=3053",
			bindIP:     "127.0.0.1",
			wantCount:  1,
			wantListen: "127.0.0.1:2053",
			wantTarget: "127.0.0.1:3053",
		},
		{
			name:       "port range",
			spec:       "20000-20004",
			bindIP:     "0.0.0.0",
			wantCount:  5,
			wantListen: "0.0.0.0:20000",
			wantTarget: "127.0.0.1:20000",
		},
		{
			name:    "invalid port zero",
			spec:    "0",
			bindIP:  "0.0.0.0",
			wantErr: true,
		},
		{
			name:    "inverted range",
			spec:    "20010-20000",
			bindIP:  "0.0.0.0",
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			pairs, err := ParsePortSpec(tc.spec, tc.bindIP)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error for %q, got nil", tc.spec)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(pairs) != tc.wantCount {
				t.Fatalf("got %d pairs, want %d", len(pairs), tc.wantCount)
			}
			if pairs[0].listenAddr != tc.wantListen || pairs[0].targetAddr != tc.wantTarget {
				t.Fatalf("got (%s -> %s), want (%s -> %s)",
					pairs[0].listenAddr, pairs[0].targetAddr, tc.wantListen, tc.wantTarget)
			}
		})
	}
}

func TestExpandRoutesAndConflictDetection(t *testing.T) {
	cfg := &Config{
		Mode:      ModeHub,
		Listen:    "0.0.0.0:443",
		Transport: TransportWSS,
		Token:     "0123456789abcdef0123456789abcdef",
		Routes: []RouteConfig{
			{
				Name:     "germany",
				Node:     "de-1",
				Protocol: ProtoBoth,
				Ports:    []string{"2053", "8443->443"},
			},
			{
				Name:     "netherlands",
				Nodes:    []string{"nl-1", "fi-1"},
				Strategy: StrategyLeastRTT,
				Protocol: ProtoTCP,
				Ports:    []string{"30000-30002"},
			},
		},
	}
	cfg.ApplyDefaults()
	mappings, err := cfg.ExpandRoutes()
	if err != nil {
		t.Fatalf("ExpandRoutes failed: %v", err)
	}
	// germany: 2 ports * 2 protos = 4; netherlands: 3 ports * 1 proto = 3 -> total 7
	if len(mappings) != 7 {
		t.Fatalf("got %d mappings, want 7", len(mappings))
	}

	// Add conflicting route on TCP 2053
	cfg.Routes = append(cfg.Routes, RouteConfig{
		Name:     "conflict",
		Node:     "nl-1",
		Protocol: ProtoTCP,
		Ports:    []string{"2053"},
	})
	if _, err := cfg.ExpandRoutes(); err == nil {
		t.Fatal("expected listener conflict error, got nil")
	}
}

func TestSaveAndLoadRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "hub.yaml")

	orig := &Config{
		Mode:      ModeHub,
		Listen:    "0.0.0.0:8443",
		Transport: TransportTLS,
		Token:     "0123456789abcdef0123456789abcdef",
		Routes: []RouteConfig{
			{
				Name:     "de",
				Node:     "de-1",
				Protocol: ProtoBoth,
				Ports:    []string{"2053", "2083->443"},
			},
		},
	}
	if err := Save(path, orig); err != nil {
		t.Fatalf("Save failed: %v", err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if loaded.Listen != orig.Listen || loaded.Transport != orig.Transport || len(loaded.Routes) != 1 {
		t.Fatalf("round-trip mismatch: %+v", loaded)
	}
}
