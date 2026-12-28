// Package exchangeenvelope encrypts the message.action of every action message
// between two exchanges to the receiving exchange (C120, R25-10 to R25-13 of
// docs/plans/R2.4-R2.5-Implementation-Plan.md).
//
// The cipher is HPKE (RFC 9180) in base mode, from the Go standard library:
// KEM DHKEM(X25519, HKDF-SHA256), KDF HKDF-SHA256, AEAD AES-256-GCM, with a
// fresh ephemeral key per message. The associated data is
// senderId|receiverId|transactionId|messageId|action of the message's own
// context, so a ciphertext cannot be moved to another message. OAN's encrypter
// (AES in ECB mode, no integrity check) is not used.
//
// The package has no state and no logging: a plaintext or a key never leaves
// the functions below except as their result.
package exchangeenvelope

import (
	"context"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

const (
	// Algorithm is the envelope's alg (C120).
	Algorithm = "HPKE-X25519-SHA256-AES256GCM"
	// Info is the HPKE info string.
	Info = "bluedots-exchange-action-v1"
	// CodeEncryptionFailed is the NACK code for a payload that does not open.
	CodeEncryptionFailed = "ENCRYPTION_FAILED"

	keyLength = 32
)

// ErrEncryption is every failure to open an envelope: unknown key id, wrong key,
// changed ciphertext or context, or a payload that is not an envelope. One
// error, so the cause is not told to a sender who may be probing.
var ErrEncryption = errors.New("the message action could not be decrypted")

// ErrNoKey is a receiver that publishes no usable encryption key: nothing is
// sent to it (EXCHANGE_NOT_ADMITTED).
var ErrNoKey = errors.New("the receiving exchange publishes no encryption key")

// Envelope is what stands in for message.action (C120).
type Envelope struct {
	Alg string `json:"alg"`
	KID string `json:"kid"`
	Enc string `json:"enc"`
	CT  string `json:"ct"`
}

// Binding is the part of a message's context the ciphertext is bound to.
type Binding struct {
	SenderID      string
	ReceiverID    string
	TransactionID string
	MessageID     string
	Action        string
}

// BindingOf reads the binding from a Beckn context. Every member must be a
// non-empty string: a context that leaves one out would bind the ciphertext to
// less than the contract says.
func BindingOf(context map[string]any) (Binding, error) {
	read := func(name string) (string, error) {
		v, _ := context[name].(string)
		if strings.TrimSpace(v) == "" || strings.Contains(v, "|") {
			return "", fmt.Errorf("context.%s is missing or not usable", name)
		}
		return v, nil
	}
	var b Binding
	var err error
	for _, f := range []struct {
		name string
		to   *string
	}{
		{"senderId", &b.SenderID}, {"receiverId", &b.ReceiverID}, {"transactionId", &b.TransactionID},
		{"messageId", &b.MessageID}, {"action", &b.Action},
	} {
		if *f.to, err = read(f.name); err != nil {
			return Binding{}, err
		}
	}
	return b, nil
}

func (b Binding) aad() []byte {
	return []byte(strings.Join([]string{b.SenderID, b.ReceiverID, b.TransactionID, b.MessageID, b.Action}, "|"))
}

// KeyID is the id an encryption key is published and named by: derived from
// the public key itself, so the sender (which reads the key from the registry)
// and the receiver (which holds it) agree on it with nothing else exchanged.
func KeyID(public []byte) string {
	sum := sha256.Sum256(public)
	return "enc-" + hex.EncodeToString(sum[:8])
}

// KeyIDOf is KeyID of a key as the registry and key manager hold it: base64,
// optionally labelled "base64:".
func KeyIDOf(publicBase64 string) (string, error) {
	raw, err := decodeKey(publicBase64)
	if err != nil {
		return "", err
	}
	return KeyID(raw), nil
}

func decodeKey(b64 string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(strings.TrimSpace(b64), "base64:"))
	if err != nil || len(raw) != keyLength {
		return nil, errors.New("not a 32-byte X25519 key")
	}
	return raw, nil
}

func suite() (hpke.KEM, hpke.KDF, hpke.AEAD) {
	return hpke.DHKEM(ecdh.X25519()), hpke.HKDFSHA256(), hpke.AES256GCM()
}

// Seal encrypts plaintext (the JSON of message.action) to the receiver's
// public key, as the key manager and registry hold it.
func Seal(receiverPublic string, b Binding, plaintext []byte) (Envelope, error) {
	if strings.TrimSpace(receiverPublic) == "" {
		return Envelope{}, ErrNoKey
	}
	raw, err := decodeKey(receiverPublic)
	if err != nil {
		return Envelope{}, fmt.Errorf("%w: %v", ErrNoKey, err)
	}
	kem, kdf, aead := suite()
	pk, err := kem.NewPublicKey(raw)
	if err != nil {
		return Envelope{}, fmt.Errorf("%w: %v", ErrNoKey, err)
	}
	enc, sender, err := hpke.NewSender(pk, kdf, aead, []byte(Info))
	if err != nil {
		return Envelope{}, fmt.Errorf("starting the encryption: %w", err)
	}
	ct, err := sender.Seal(b.aad(), plaintext)
	if err != nil {
		return Envelope{}, fmt.Errorf("encrypting: %w", err)
	}
	return Envelope{
		Alg: Algorithm, KID: KeyID(raw),
		Enc: base64.RawURLEncoding.EncodeToString(enc),
		CT:  base64.RawURLEncoding.EncodeToString(ct),
	}, nil
}

// Open decrypts an envelope with this exchange's private key (base64, as the
// key manager holds it). Every failure is ErrEncryption.
func Open(ownPrivate string, b Binding, e Envelope) ([]byte, error) {
	if e.Alg != Algorithm {
		return nil, ErrEncryption
	}
	rawPriv, err := decodeKey(ownPrivate)
	if err != nil {
		return nil, ErrEncryption
	}
	kem, kdf, aead := suite()
	priv, err := kem.NewPrivateKey(rawPriv)
	if err != nil {
		return nil, ErrEncryption
	}
	if e.KID != KeyID(priv.PublicKey().Bytes()) {
		return nil, ErrEncryption
	}
	enc, err := base64.RawURLEncoding.DecodeString(e.Enc)
	if err != nil {
		return nil, ErrEncryption
	}
	ct, err := base64.RawURLEncoding.DecodeString(e.CT)
	if err != nil {
		return nil, ErrEncryption
	}
	recipient, err := hpke.NewRecipient(enc, priv, kdf, aead, []byte(Info))
	if err != nil {
		return nil, ErrEncryption
	}
	plaintext, err := recipient.Open(b.aad(), ct)
	if err != nil {
		return nil, ErrEncryption
	}
	return plaintext, nil
}

// split reads a Beckn body into its members and its message members. The
// context is read only by the callers that have an action to bind: an ACK or a
// NACK has none.
func split(body []byte) (top, message map[string]json.RawMessage, err error) {
	if err = json.Unmarshal(body, &top); err != nil || top == nil {
		return nil, nil, errors.New("the message is not a JSON object")
	}
	if raw, ok := top["message"]; ok {
		if err = json.Unmarshal(raw, &message); err != nil {
			return nil, nil, errors.New("the message has no readable message member")
		}
	}
	return top, message, nil
}

func contextOf(top map[string]json.RawMessage) (map[string]any, error) {
	var context map[string]any
	if err := json.Unmarshal(top["context"], &context); err != nil || context == nil {
		return nil, errors.New("the message has no context")
	}
	return context, nil
}

func join(top, message map[string]json.RawMessage) ([]byte, error) {
	m, err := json.Marshal(message)
	if err != nil {
		return nil, err
	}
	top["message"] = m
	return json.Marshal(top)
}

// SealBody replaces message.action of an encoded action message with its
// envelope, encrypted to receiverPublic. A message with no message.action (an
// ACK, or an answer carrying message.error: codes and messages only) is
// returned as it is.
func SealBody(body []byte, receiverPublic string) ([]byte, error) {
	top, message, err := split(body)
	if err != nil {
		return nil, err
	}
	action, ok := message["action"]
	if !ok {
		return body, nil
	}
	context, err := contextOf(top)
	if err != nil {
		return nil, err
	}
	b, err := BindingOf(context)
	if err != nil {
		return nil, err
	}
	env, err := Seal(receiverPublic, b, action)
	if err != nil {
		return nil, err
	}
	raw, _ := json.Marshal(env)
	message["action"] = raw
	return join(top, message)
}

// OpenBody replaces the envelope in message.action with the plaintext action.
// A message.action that is not an envelope is refused: there is no plain-text
// fallback (R25-13). A message with no message.action is returned as it is.
func OpenBody(body []byte, ownPrivate string) ([]byte, error) {
	top, message, err := split(body)
	if err != nil {
		return nil, ErrEncryption
	}
	raw, ok := message["action"]
	if !ok {
		return body, nil
	}
	var env Envelope
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&env); err != nil || env.CT == "" || env.Enc == "" || env.KID == "" {
		return nil, ErrEncryption
	}
	context, err := contextOf(top)
	if err != nil {
		return nil, ErrEncryption
	}
	b, err := BindingOf(context)
	if err != nil {
		return nil, ErrEncryption
	}
	plaintext, err := Open(ownPrivate, b, env)
	if err != nil {
		return nil, err
	}
	if !json.Valid(plaintext) {
		return nil, ErrEncryption
	}
	message["action"] = plaintext
	return join(top, message)
}

// IsEnvelope reports whether raw is an envelope, whatever it holds.
func IsEnvelope(raw []byte) bool {
	var env Envelope
	return json.Unmarshal(raw, &env) == nil && env.Alg != "" && env.CT != ""
}

type openedKey struct{}

// MarkOpened records, in the request's context, that the body's message.action
// was decrypted by OpenBody. A step that reads an action asks Opened first, so
// a receiver configured without the opening step refuses an action message
// instead of reading a plain-text one (R25-13).
func MarkOpened(ctx context.Context) context.Context {
	return context.WithValue(ctx, openedKey{}, true)
}

// Opened reports whether MarkOpened was applied to ctx.
func Opened(ctx context.Context) bool {
	opened, _ := ctx.Value(openedKey{}).(bool)
	return opened
}
