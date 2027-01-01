package protocol

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

const PairingPrefix = "TP2-"

// PairingPayload encodes everything the Iran Hub needs to benchmark and pair with a Foreign Node.
type PairingPayload struct {
	Version   int    `json:"v"`
	NodeID    string `json:"id"`
	Host      string `json:"h"`
	Port      int    `json:"p"`
	AgentPort int    `json:"ap,omitempty"`
	Transport string `json:"tr"`
	WSPath    string `json:"wp,omitempty"`
	SNI       string `json:"sni,omitempty"`
	Token     string `json:"t"`
	CertPin   string `json:"pin,omitempty"`
}

// EncodePairingCode serializes a PairingPayload into a single copy-paste-safe token.
func EncodePairingCode(p PairingPayload) (string, error) {
	if p.Version == 0 {
		p.Version = 2
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	return PairingPrefix + base64.RawURLEncoding.EncodeToString(raw), nil
}

// DecodePairingCode parses a TP2-... pairing code back into a PairingPayload.
func DecodePairingCode(code string) (PairingPayload, error) {
	code = strings.TrimSpace(code)
	code = strings.ReplaceAll(code, "\r", "")
	code = strings.ReplaceAll(code, "\n", "")
	code = strings.ReplaceAll(code, " ", "")

	if !strings.HasPrefix(code, PairingPrefix) {
		return PairingPayload{}, errors.New("pairing code must start with TP2-")
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(code, PairingPrefix))
	if err != nil {
		return PairingPayload{}, fmt.Errorf("invalid pairing code encoding: %w", err)
	}
	var p PairingPayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return PairingPayload{}, fmt.Errorf("invalid pairing code JSON: %w", err)
	}
	if p.Host == "" || p.Port <= 0 || p.Token == "" || p.NodeID == "" {
		return PairingPayload{}, errors.New("incomplete pairing code (missing host, port, id, or token)")
	}
	return p, nil
}
