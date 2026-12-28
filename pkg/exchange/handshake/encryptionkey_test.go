package handshake

import (
	"context"
	"crypto/ecdh"
	"encoding/base64"
	"path/filepath"
	"strings"
	"testing"

	"github.com/beckn-one/beckn-onix/pkg/plugin/implementation/exchangeenvelope"
)

func x25519Public(t *testing.T, fill byte) string {
	t.Helper()
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = fill
	}
	k, err := ecdh.X25519().NewPrivateKey(seed)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(k.PublicKey().Bytes())
}

func TestPublishPutsTheEncryptionKeyInTheJWKSNextToTheSigningKey(t *testing.T) {
	w := newWorld(t)
	w.a.svc.Keys = fakeKeys{seed: w.a.seed, kid: w.a.kid, pub: base64.StdEncoding.EncodeToString(w.a.pub), encr: x25519Public(t, 7)}
	dir := publisherOf(t, w.a)
	if _, err := w.a.svc.Publish(context.Background(), "admin", 3600); err != nil {
		t.Fatal(err)
	}
	jwks, _ := readJSONFile(filepath.Join(dir, ".well-known", "jwks.json"))
	if _, err := ValidateKeyset(jwks); err != nil {
		t.Fatalf("the JWKS no longer validates as a peer reads it: %v", err)
	}
	enc, err := EncryptionKeyOf(jwks)
	if err != nil || base64.StdEncoding.EncodeToString(enc) != x25519Public(t, 7) {
		t.Fatalf("EncryptionKeyOf = %x, %v", enc, err)
	}
	for _, k := range jwks["keys"].([]any) {
		m := k.(map[string]any)
		if m["crv"] == "X25519" && (m["use"] != "enc" || m["kid"] != exchangeenvelope.KeyID(enc) || m["kid"] == w.a.kid) {
			t.Errorf("enc entry = %v", m)
		}
	}
	// Registered with the key as an encryption key, beside the signing key.
	keys := w.a.registry.participant("a.test")["keys"].([]any)
	// The Participant schema allows no use: the purpose is in alg.
	if len(keys) != 2 || asRecord(keys[1])["alg"] != "x25519" || asRecord(keys[1])["use"] != nil {
		t.Errorf("own entry keys = %v", keys)
	}
}

func TestAKeysetWithoutAnEncryptionKeyPublishesNone(t *testing.T) {
	w := newWorld(t)
	dir := publisherOf(t, w.a)
	if _, err := w.a.svc.Publish(context.Background(), "admin", 3600); err != nil {
		t.Fatal(err)
	}
	jwks, _ := readJSONFile(filepath.Join(dir, ".well-known", "jwks.json"))
	if enc, err := EncryptionKeyOf(jwks); err != nil || enc != nil {
		t.Errorf("EncryptionKeyOf = %x, %v", enc, err)
	}
}

func TestEncryptionKeyOfRefusals(t *testing.T) {
	x := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	for name, keys := range map[string][]any{
		"two keys":    {map[string]any{"kty": "OKP", "crv": "X25519", "use": "enc", "kid": "a", "x": x}, map[string]any{"kty": "OKP", "crv": "X25519", "use": "enc", "kid": "b", "x": x}},
		"not for enc": {map[string]any{"kty": "OKP", "crv": "X25519", "use": "sig", "kid": "a", "x": x}},
		"short key":   {map[string]any{"kty": "OKP", "crv": "X25519", "use": "enc", "kid": "a", "x": "AAAA"}},
	} {
		if _, err := EncryptionKeyOf(map[string]any{"keys": keys}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestAPeersEncryptionKeyIsFiledAndFollowsRotation(t *testing.T) {
	w := newWorld(t)
	w.b.encr = x25519Public(t, 9)
	ctx := context.Background()
	p, err := w.a.svc.Fetcher.Fetch(ctx, "b.test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.a.svc.filePeer(ctx, p); err != nil {
		t.Fatal(err)
	}
	keys := w.a.registry.participant("b.test")["keys"].([]any)
	if len(keys) != 2 || activeEncryptionKey(w.a.registry.participant("b.test")) != x25519Public(t, 9) {
		t.Fatalf("filed keys = %v", keys)
	}
	// Filed again, unchanged: nothing is added.
	if _, err := w.a.svc.filePeer(ctx, p); err != nil {
		t.Fatal(err)
	}
	if got := len(w.a.registry.participant("b.test")["keys"].([]any)); got != 2 {
		t.Errorf("keys after a repeat = %d", got)
	}
	// A rotated key: the new one is active, the old one retired.
	w.b.encr = x25519Public(t, 10)
	p2, err := w.a.svc.Fetcher.Fetch(ctx, "b.test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.a.svc.filePeer(ctx, p2); err != nil {
		t.Fatal(err)
	}
	entry := w.a.registry.participant("b.test")
	if activeEncryptionKey(entry) != x25519Public(t, 10) {
		t.Errorf("active key = %q", activeEncryptionKey(entry))
	}
	retired := 0
	for _, k := range entry["keys"].([]any) {
		if isEncryption(k) && strings.EqualFold(asRecord(k)["status"].(string), "revoked") {
			retired++
		}
	}
	if retired != 1 {
		t.Errorf("retired encryption keys = %d", retired)
	}
}
