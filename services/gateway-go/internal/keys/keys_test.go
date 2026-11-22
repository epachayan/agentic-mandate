package keys

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"testing"
)

func TestKeyringRoundTripAndOwnerBinding(t *testing.T) {
	kr, err := NewKeyring(map[string][]byte{"k1": bytes.Repeat([]byte{1}, 32)}, "k1")
	if err != nil {
		t.Fatal(err)
	}
	ct, err := kr.Seal([]byte("refresh-token"), "user-a")
	if err != nil {
		t.Fatal(err)
	}
	pt, err := kr.Open(ct, "user-a")
	if err != nil || string(pt) != "refresh-token" {
		t.Fatalf("round trip: %q %v", pt, err)
	}
	if _, err := kr.Open(ct, "user-b"); err == nil {
		t.Fatal("ciphertext must not open for another owner")
	}
}

func TestKeyringRotationKeepsOldKeysReadable(t *testing.T) {
	old, _ := NewKeyring(map[string][]byte{"k1": bytes.Repeat([]byte{1}, 32)}, "k1")
	ct, _ := old.Seal([]byte("x"), "u")
	rotated, err := NewKeyring(map[string][]byte{"k1": bytes.Repeat([]byte{1}, 32), "k2": bytes.Repeat([]byte{2}, 32)}, "k2")
	if err != nil {
		t.Fatal(err)
	}
	if pt, err := rotated.Open(ct, "u"); err != nil || string(pt) != "x" {
		t.Fatalf("old ciphertext after rotation: %v", err)
	}
	ct2, _ := rotated.Seal([]byte("y"), "u")
	if _, err := old.Open(ct2, "u"); err == nil {
		t.Fatal("old keyring must not open new-key ciphertext")
	}
}

func TestKeyringRejectsBadKeys(t *testing.T) {
	if _, err := NewKeyring(map[string][]byte{"k1": make([]byte, 16)}, "k1"); err == nil {
		t.Fatal("16-byte key accepted")
	}
	if _, err := NewKeyring(map[string][]byte{"a.b": make([]byte, 32)}, "a.b"); err == nil {
		t.Fatal("dotted key id accepted")
	}
}

func TestParseSigningKeyPEMDerivesStableKid(t *testing.T) {
	k, _ := GenerateSigningKey()
	der, _ := x509.MarshalPKCS8PrivateKey(k.Private)
	p := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	got, err := ParseSigningKeyPEM(p, "")
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != k.ID {
		t.Fatalf("kid %s != %s", got.ID, k.ID)
	}
	set := JWKS(got)
	if len(set.Keys) != 1 || set.Keys[0].KeyID != k.ID || !set.Keys[0].IsPublic() {
		t.Fatalf("jwks: %+v", set.Keys)
	}
}
