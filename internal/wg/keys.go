package wg

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"

	"golang.org/x/crypto/curve25519"
)

// GeneratePrivateKey returns a new base64-encoded, clamped Curve25519
// private key (same clamping rules as `wg genkey`).
func GeneratePrivateKey() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return PrivateKeyFromBytes(b), nil
}

// PrivateKeyFromBytes clamps raw bytes and encodes them as a WireGuard key.
func PrivateKeyFromBytes(b []byte) string {
	c := make([]byte, 32)
	copy(c, b)
	c[0] &= 248
	c[31] &= 127
	c[31] |= 64
	return base64.StdEncoding.EncodeToString(c)
}

// PublicKeyFromPrivate derives the base64 public key of a private key.
func PublicKeyFromPrivate(privB64 string) (string, error) {
	priv, err := base64.StdEncoding.DecodeString(privB64)
	if err != nil || len(priv) != 32 {
		return "", fmt.Errorf("invalid private key encoding")
	}
	pub, err := curve25519.X25519(clamp(priv), curve25519.Basepoint)
	if err != nil {
		return "", fmt.Errorf("curve25519 derivation failed: %w", err)
	}
	return base64.StdEncoding.EncodeToString(pub), nil
}

// GeneratePSK returns a fresh 32-byte pre-shared key.
func GeneratePSK() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(b), nil
}

// ValidKeyB64 reports whether s decodes to exactly 32 bytes.
func ValidKeyB64(s string) bool {
	b, err := base64.StdEncoding.DecodeString(s)
	return err == nil && len(b) == 32
}

func clamp(b []byte) []byte {
	c := make([]byte, 32)
	copy(c, b)
	c[0] &= 248
	c[31] &= 127
	c[31] |= 64
	return c
}
