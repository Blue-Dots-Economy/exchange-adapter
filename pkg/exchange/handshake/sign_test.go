package handshake

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

// python_vector.json was signed by deploy/exchange/federation/handshake.py,
// so these tests hold the Go signing to the bytes the Python tool signs.
type pythonVector struct {
	Seed       string          `json:"seed"`
	Kid        string          `json:"kid"`
	Descriptor json.RawMessage `json:"descriptor"`
	JWKS       json.RawMessage `json:"jwks"`
	Canonical  string          `json:"canonical"`
}

func loadVector(t *testing.T) (pythonVector, map[string]any, map[string]any) {
	t.Helper()
	raw, err := os.ReadFile("testdata/python_vector.json")
	if err != nil {
		t.Fatal(err)
	}
	var v pythonVector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	d, err := Decode(v.Descriptor)
	if err != nil {
		t.Fatal(err)
	}
	k, err := Decode(v.JWKS)
	if err != nil {
		t.Fatal(err)
	}
	return v, d, k
}

func TestCanonicalMatchesPython(t *testing.T) {
	v, d, _ := loadVector(t)
	got, err := Canonical(d)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != v.Canonical {
		t.Fatalf("canonical differs\n go: %s\n py: %s", got, v.Canonical)
	}
}

func TestVerifyPythonSignature(t *testing.T) {
	_, d, k := loadVector(t)
	keys, err := ValidateKeyset(k)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(d, keys); err != nil {
		t.Fatalf("python signature does not verify in Go: %v", err)
	}
	if err := ValidateDescriptor(d, time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)); err != nil {
		t.Fatalf("descriptor refused: %v", err)
	}
}

func TestSignMatchesPython(t *testing.T) {
	v, d, _ := loadVector(t)
	signed, err := Sign(d, v.Seed, v.Kid)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := signed["signature"].(map[string]any)["value"], d["signature"].(map[string]any)["value"]; got != want {
		t.Fatalf("signature differs from python's: %v vs %v", got, want)
	}
}

func TestVerifyRefusesTampering(t *testing.T) {
	_, d, k := loadVector(t)
	keys, _ := ValidateKeyset(k)
	d["name"] = "Someone else"
	if err := Verify(d, keys); err == nil || !strings.Contains(err.Error(), "does not verify") {
		t.Fatalf("tampered descriptor verified: %v", err)
	}
}

func TestVerifyRefusesUnknownKey(t *testing.T) {
	_, d, k := loadVector(t)
	keys, _ := ValidateKeyset(k)
	d["signature"].(map[string]any)["keyId"] = "1-00000000-0000-0000-0000-000000000000"
	if err := Verify(d, keys); err == nil || !strings.Contains(err.Error(), "no published Ed25519 key") {
		t.Fatalf("unknown key accepted: %v", err)
	}
}

func TestCanonicalRefusesFloats(t *testing.T) {
	d, _ := Decode([]byte(`{"a": 1.5}`))
	if _, err := Canonical(d); err == nil {
		t.Fatal("a non-integer number was signed")
	}
	d, _ = Decode([]byte(`{"a": 9007199254740993}`))
	if _, err := Canonical(d); err == nil {
		t.Fatal("an integer outside the JCS range was signed")
	}
}

func TestValidateDescriptorRefusesFutureIssue(t *testing.T) {
	_, d, _ := loadVector(t)
	if err := ValidateDescriptor(d, time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)); err == nil {
		t.Fatal("a descriptor issued in the future was accepted")
	}
}

func TestValidateKeysetRefusesDuplicateKid(t *testing.T) {
	k, _ := Decode([]byte(`{"keys":[{"kid":"a","kty":"OKP","crv":"Ed25519","x":"AAAA"},{"kid":"a"}]}`))
	if _, err := ValidateKeyset(k); err == nil {
		t.Fatal("duplicate kid accepted")
	}
}
