// Package handshake connects this exchange to another one: the Operator APIs
// (/exchange/v1/operator/*), the signed request and answer between Adapters
// (/exchange/v1/handshake/*) and the registry records they keep.
package handshake

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/gowebpki/jcs"
)

// Algorithm is the only signature algorithm a document may name.
const Algorithm = "Ed25519"

const maxSafeInteger = 1<<53 - 1

// Signature is the signature block a signed document carries.
type Signature struct {
	KeyID     string `json:"keyId"`
	Algorithm string `json:"algorithm"`
	Value     string `json:"value"`
}

// Canonical returns the bytes that get signed: RFC 8785 (JCS) of the document
// without its signature. Non-integer numbers and integers outside the range JCS
// signs exactly are refused, as handshake.py refuses them.
func Canonical(doc map[string]any) ([]byte, error) {
	without := make(map[string]any, len(doc))
	for k, v := range doc {
		if k != "signature" {
			without[k] = v
		}
	}
	if err := checkNumbers(without); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(without)
	if err != nil {
		return nil, err
	}
	return jcs.Transform(raw)
}

func checkNumbers(v any) error {
	switch t := v.(type) {
	case map[string]any:
		for _, x := range t {
			if err := checkNumbers(x); err != nil {
				return err
			}
		}
	case []any:
		for _, x := range t {
			if err := checkNumbers(x); err != nil {
				return err
			}
		}
	case []string:
	case json.Number:
		n, err := t.Int64()
		if err != nil {
			return fmt.Errorf("non-integer number %s cannot be signed", t)
		}
		if n > maxSafeInteger || n < -maxSafeInteger {
			return fmt.Errorf("integer %s is outside the range JCS signs exactly", t)
		}
	case float64:
		if t != float64(int64(t)) {
			return fmt.Errorf("non-integer number %v cannot be signed", t)
		}
		if t > maxSafeInteger || t < -maxSafeInteger {
			return fmt.Errorf("integer %v is outside the range JCS signs exactly", t)
		}
	case int, int64:
	case string, bool, nil:
	default:
		return fmt.Errorf("%T cannot be signed", v)
	}
	return nil
}

// Sign returns a copy of doc carrying its signature, made with the base64
// Ed25519 seed the key manager holds and named by keyID.
func Sign(doc map[string]any, seedB64, keyID string) (map[string]any, error) {
	seed, err := base64.StdEncoding.DecodeString(seedB64)
	if err != nil {
		return nil, fmt.Errorf("signing key is not base64: %w", err)
	}
	if len(seed) != ed25519.SeedSize {
		return nil, errors.New("signing key is not a 32-byte Ed25519 seed")
	}
	canon, err := Canonical(doc)
	if err != nil {
		return nil, err
	}
	signed := make(map[string]any, len(doc)+1)
	for k, v := range doc {
		if k != "signature" {
			signed[k] = v
		}
	}
	signed["signature"] = map[string]any{
		"keyId":     keyID,
		"algorithm": Algorithm,
		"value":     b64url(ed25519.Sign(ed25519.NewKeyFromSeed(seed), canon)),
	}
	return signed, nil
}

// SignatureOf reads a document's signature block.
func SignatureOf(doc map[string]any) (Signature, error) {
	raw, ok := doc["signature"].(map[string]any)
	if !ok {
		return Signature{}, errors.New("document carries no signature")
	}
	s := Signature{}
	s.KeyID, _ = raw["keyId"].(string)
	s.Algorithm, _ = raw["algorithm"].(string)
	s.Value, _ = raw["value"].(string)
	if s.Algorithm != Algorithm {
		return Signature{}, fmt.Errorf("unsupported signature algorithm: %q", s.Algorithm)
	}
	if s.KeyID == "" {
		return Signature{}, errors.New("signature names no keyId")
	}
	return s, nil
}

// Verify checks doc's signature against the keys {kid: public key}.
func Verify(doc map[string]any, keys map[string]ed25519.PublicKey) error {
	sig, err := SignatureOf(doc)
	if err != nil {
		return err
	}
	pub, ok := keys[sig.KeyID]
	if !ok {
		return fmt.Errorf("no published Ed25519 key matches the signature's keyId %q", sig.KeyID)
	}
	value, err := unb64url(sig.Value)
	if err != nil {
		return err
	}
	canon, err := Canonical(doc)
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, canon, value) {
		return errors.New("signature does not verify")
	}
	return nil
}

// Decode parses JSON keeping numbers exact, so a signed integer is checked as written.
func Decode(raw []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var doc map[string]any
	if err := dec.Decode(&doc); err != nil {
		return nil, err
	}
	if doc == nil {
		return nil, errors.New("document is not a JSON object")
	}
	return doc, nil
}

func b64url(raw []byte) string { return base64.RawURLEncoding.EncodeToString(raw) }

func unb64url(s string) ([]byte, error) {
	if strings.ContainsAny(s, "+/=") {
		return nil, errors.New("value is not base64url")
	}
	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil, errors.New("value is not base64url")
	}
	return raw, nil
}
