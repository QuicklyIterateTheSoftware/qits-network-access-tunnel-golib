// Package wgkey is a WireGuard (Curve25519) key pair as the phone keeps it: the private key as the
// base64 of its 32 bytes, the format `wg genkey` prints, and the public key derived from it. The
// private key never leaves the phone: only the public key is sent to qits-network-access.
package wgkey

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/curve25519"
)

// Size is the length of a WireGuard key in bytes.
const Size = 32

// Private is a clamped Curve25519 private key.
type Private [Size]byte

// Public is a Curve25519 public key.
type Public [Size]byte

// Generate makes a new private key from the system's randomness, clamped as WireGuard clamps it.
func Generate() (Private, error) {
	var k Private
	if _, err := rand.Read(k[:]); err != nil {
		return Private{}, fmt.Errorf("generate a private key: %w", err)
	}
	k[0] &= 248
	k[31] = (k[31] & 127) | 64
	return k, nil
}

// Public derives the key's public half.
func (k Private) Public() (Public, error) {
	out, err := curve25519.X25519(k[:], curve25519.Basepoint)
	if err != nil {
		return Public{}, fmt.Errorf("derive the public key: %w", err)
	}
	var p Public
	copy(p[:], out)
	return p, nil
}

// Base64 is the key as `wg genkey` prints it.
func (k Private) Base64() string { return base64.StdEncoding.EncodeToString(k[:]) }

// Hex is the key as the WireGuard UAPI (IpcSet) takes it.
func (k Private) Hex() string { return hex.EncodeToString(k[:]) }

// Base64 is the key as `wg pubkey` prints it, and as qits-network-access stores it.
func (p Public) Base64() string { return base64.StdEncoding.EncodeToString(p[:]) }

// Hex is the key as the WireGuard UAPI (IpcSet) takes it.
func (p Public) Hex() string { return hex.EncodeToString(p[:]) }

// ParsePrivate reads a base64 private key: 44 characters decoding to 32 bytes. The error never
// carries the text it was given.
func ParsePrivate(text string) (Private, error) {
	raw, err := decode(text)
	if err != nil {
		return Private{}, fmt.Errorf("private key: %w", err)
	}
	var k Private
	copy(k[:], raw)
	return k, nil
}

// ParsePublic reads a base64 public key: 44 characters decoding to 32 bytes.
func ParsePublic(text string) (Public, error) {
	raw, err := decode(text)
	if err != nil {
		return Public{}, fmt.Errorf("public key: %w", err)
	}
	var p Public
	copy(p[:], raw)
	return p, nil
}

func decode(text string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(text))
	if err != nil {
		return nil, errors.New("not base64")
	}
	if len(raw) != Size {
		return nil, fmt.Errorf("%d bytes, not %d", len(raw), Size)
	}
	return raw, nil
}
