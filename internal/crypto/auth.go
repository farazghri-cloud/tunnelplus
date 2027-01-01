package crypto

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"strings"
	"time"
)

const passwordAlphabet = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"

// GeneratePassword returns a readable cryptographically random alphanumeric password.
func GeneratePassword(length int) (string, error) {
	if length < 8 {
		length = 12
	}
	maxIdx := big.NewInt(int64(len(passwordAlphabet)))
	out := make([]byte, length)
	for i := range out {
		n, err := rand.Int(rand.Reader, maxIdx)
		if err != nil {
			return "", err
		}
		out[i] = passwordAlphabet[n.Int64()]
	}
	return string(out), nil
}

// HashPassword produces a salted SHA-256 hash formatted as "<saltHex>:<hashHex>".
func HashPassword(password string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	sum := hashWithSalt(salt, password)
	return hex.EncodeToString(salt) + ":" + hex.EncodeToString(sum), nil
}

// VerifyPassword verifies a plaintext password against a stored "<saltHex>:<hashHex>".
func VerifyPassword(password, stored string) bool {
	parts := strings.SplitN(strings.TrimSpace(stored), ":", 2)
	if len(parts) != 2 {
		return false
	}
	salt, err1 := hex.DecodeString(parts[0])
	want, err2 := hex.DecodeString(parts[1])
	if err1 != nil || err2 != nil || len(salt) == 0 || len(want) != sha256.Size {
		return false
	}
	got := hashWithSalt(salt, password)
	return hmac.Equal(got, want)
}

func hashWithSalt(salt []byte, password string) []byte {
	h := sha256.New()
	h.Write(salt)
	h.Write([]byte(password))
	return h.Sum(nil)
}

// SignAgentRequest computes HMAC-SHA256 over "<ts>\n<body>" using the shared tunnel token.
func SignAgentRequest(token string, ts int64, body []byte) string {
	mac := hmac.New(sha256.New, []byte(token))
	mac.Write([]byte(strconv.FormatInt(ts, 10)))
	mac.Write([]byte{'\n'})
	mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}

// VerifyAgentRequest verifies timestamp skew (<=120s) and HMAC signature on Foreign Agent API calls.
func VerifyAgentRequest(token, tsHeader, sigHeader string, body []byte) error {
	if token == "" {
		return errors.New("missing agent token")
	}
	ts, err := strconv.ParseInt(strings.TrimSpace(tsHeader), 10, 64)
	if err != nil {
		return errors.New("invalid X-TP-Timestamp header")
	}
	diff := time.Now().Unix() - ts
	if diff < 0 {
		diff = -diff
	}
	if diff > 120 {
		return fmt.Errorf("request timestamp skew %ds exceeds 120s", diff)
	}
	expected := SignAgentRequest(token, ts, body)
	if !hmac.Equal([]byte(strings.ToLower(strings.TrimSpace(sigHeader))), []byte(expected)) {
		return errors.New("invalid HMAC signature")
	}
	return nil
}
