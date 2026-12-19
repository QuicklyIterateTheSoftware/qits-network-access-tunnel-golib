package wgkey

import (
	"strings"
	"testing"
)

func TestAGeneratedKeyRoundTripsAndIsClamped(t *testing.T) {
	k, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	if k[0]&7 != 0 || k[31]&128 != 0 || k[31]&64 == 0 {
		t.Fatalf("not clamped: %x", k)
	}
	back, err := ParsePrivate(k.Base64())
	if err != nil || back != k {
		t.Fatalf("round trip: %v", err)
	}
	pub, err := k.Public()
	if err != nil {
		t.Fatal(err)
	}
	if p, err := ParsePublic(pub.Base64()); err != nil || p != pub {
		t.Fatalf("public round trip: %v", err)
	}
	if len(k.Hex()) != 64 || len(pub.Hex()) != 64 {
		t.Fatal("hex is not 64 characters")
	}
}

// The public half of RFC 7748's test vector, as `wg pubkey` would print it.
func TestThePublicKeyIsCurve25519s(t *testing.T) {
	k, err := ParsePrivate("dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=")
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := k.Public()
	if got, want := pub.Hex(), "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"; got != want {
		t.Fatalf("public %s, want %s", got, want)
	}
}

func TestABadKeyIsRefusedWithoutEchoingIt(t *testing.T) {
	for _, text := range []string{"", "not base64!", "AAAA", strings.Repeat("A", 48)} {
		_, err := ParsePrivate(text)
		if err == nil {
			t.Fatalf("%q parsed", text)
		}
		if text != "" && strings.Contains(err.Error(), text) {
			t.Fatalf("the error %q echoes the key", err)
		}
	}
}
