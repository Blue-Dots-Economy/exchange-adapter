package exchangeenvelope

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

type keypair struct{ private, public string }

func newKeypair(t *testing.T) keypair {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return keypair{
		private: base64.StdEncoding.EncodeToString(k.Bytes()),
		public:  base64.StdEncoding.EncodeToString(k.PublicKey().Bytes()),
	}
}

func binding() Binding {
	return Binding{SenderID: "a.local", ReceiverID: "b.local", TransactionID: "tx-1", MessageID: "m-1", Action: "confirm"}
}

func TestRoundTrip(t *testing.T) {
	k := newKeypair(t)
	plain := []byte(`{"action_id":"x","contact":{"name":"Asha"}}`)
	env, err := Seal(k.public, binding(), plain)
	if err != nil {
		t.Fatal(err)
	}
	if env.Alg != Algorithm {
		t.Errorf("alg = %q", env.Alg)
	}
	wantKID, _ := KeyIDOf(k.public)
	if env.KID != wantKID {
		t.Errorf("kid = %q, want %q", env.KID, wantKID)
	}
	if strings.Contains(env.CT, "Asha") || strings.Contains(env.Enc, "Asha") {
		t.Error("the envelope shows the plaintext")
	}
	got, err := Open(k.private, binding(), env)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(plain) {
		t.Errorf("opened %q", got)
	}
}

func TestEveryMessageHasItsOwnEphemeralKey(t *testing.T) {
	k := newKeypair(t)
	a, _ := Seal(k.public, binding(), []byte(`{}`))
	b, _ := Seal(k.public, binding(), []byte(`{}`))
	if a.Enc == b.Enc || a.CT == b.CT {
		t.Error("two encryptions of one message share an ephemeral key or a ciphertext")
	}
}

func TestRefusals(t *testing.T) {
	k, other := newKeypair(t), newKeypair(t)
	env, err := Seal(k.public, binding(), []byte(`{"a":1}`))
	if err != nil {
		t.Fatal(err)
	}
	flip := func(s string) string {
		raw, _ := base64.RawURLEncoding.DecodeString(s)
		raw[len(raw)-1] ^= 1
		return base64.RawURLEncoding.EncodeToString(raw)
	}
	cases := map[string]func() error{
		"wrong key": func() error { _, err := Open(other.private, binding(), env); return err },
		"changed ciphertext": func() error {
			e := env
			e.CT = flip(e.CT)
			_, err := Open(k.private, binding(), e)
			return err
		},
		"changed ephemeral key": func() error {
			e := env
			e.Enc = flip(e.Enc)
			_, err := Open(k.private, binding(), e)
			return err
		},
		"unknown kid": func() error {
			e := env
			e.KID = "enc-0000000000000000"
			_, err := Open(k.private, binding(), e)
			return err
		},
		"other algorithm": func() error {
			e := env
			e.Alg = "none"
			_, err := Open(k.private, binding(), e)
			return err
		},
		"bad private key": func() error { _, err := Open("AAAA", binding(), env); return err },
	}
	for _, field := range []string{"sender", "receiver", "transaction", "message", "action"} {
		field := field
		cases["changed "+field] = func() error {
			b := binding()
			switch field {
			case "sender":
				b.SenderID = "c.local"
			case "receiver":
				b.ReceiverID = "c.local"
			case "transaction":
				b.TransactionID = "tx-2"
			case "message":
				b.MessageID = "m-2"
			case "action":
				b.Action = "cancel"
			}
			_, err := Open(k.private, b, env)
			return err
		}
	}
	for name, run := range cases {
		if err := run(); !errors.Is(err, ErrEncryption) {
			t.Errorf("%s: err = %v, want ErrEncryption", name, err)
		}
	}
}

func TestSealWithoutKeyIsRefused(t *testing.T) {
	for _, key := range []string{"", "  ", "not base64!", base64.StdEncoding.EncodeToString([]byte("short"))} {
		if _, err := Seal(key, binding(), []byte(`{}`)); !errors.Is(err, ErrNoKey) {
			t.Errorf("key %q: err = %v, want ErrNoKey", key, err)
		}
	}
}

func TestRegistryLabelOnKeyIsAccepted(t *testing.T) {
	k := newKeypair(t)
	env, err := Seal("base64:"+k.public, binding(), []byte(`{"a":1}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(k.private, binding(), env); err != nil {
		t.Fatal(err)
	}
}

func message(action string) []byte {
	body, _ := json.Marshal(map[string]any{
		"context": map[string]any{
			"action": action, "senderId": "a.local", "receiverId": "b.local",
			"transactionId": "tx-1", "messageId": "m-1", "version": "2.0.0",
		},
		"message": map[string]any{"action": map[string]any{"action_id": "tx-1", "contact": map[string]any{"name": "Asha"}}},
	})
	return body
}

func TestBodyRoundTripKeepsContext(t *testing.T) {
	k := newKeypair(t)
	sealed, err := SealBody(message("on_status"), k.public)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(sealed), "Asha") || strings.Contains(string(sealed), "action_id") {
		t.Fatalf("the sealed body shows the action: %s", sealed)
	}
	var in struct {
		Context map[string]any             `json:"context"`
		Message map[string]json.RawMessage `json:"message"`
	}
	if err := json.Unmarshal(sealed, &in); err != nil {
		t.Fatal(err)
	}
	if in.Context["action"] != "on_status" || in.Context["messageId"] != "m-1" {
		t.Errorf("context changed: %v", in.Context)
	}
	if !IsEnvelope(in.Message["action"]) {
		t.Errorf("message.action is not an envelope: %s", in.Message["action"])
	}

	opened, err := OpenBody(sealed, k.private)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(opened), `"name":"Asha"`) {
		t.Errorf("opened body lost the action: %s", opened)
	}
}

func TestBodyRefusals(t *testing.T) {
	k, other := newKeypair(t), newKeypair(t)
	sealed, _ := SealBody(message("confirm"), k.public)

	if _, err := OpenBody(message("confirm"), k.private); !errors.Is(err, ErrEncryption) {
		t.Errorf("plain-text action: err = %v, want ErrEncryption", err)
	}
	if _, err := OpenBody(sealed, other.private); !errors.Is(err, ErrEncryption) {
		t.Errorf("wrong key: err = %v", err)
	}
	// The envelope moved to a message with another id, or another action.
	var in map[string]json.RawMessage
	_ = json.Unmarshal(sealed, &in)
	for _, change := range []struct{ field, value string }{
		{"messageId", "m-2"}, {"transactionId", "tx-2"}, {"action", "cancel"}, {"senderId", "c.local"}, {"receiverId", "c.local"},
	} {
		var ctx map[string]any
		_ = json.Unmarshal(in["context"], &ctx)
		ctx[change.field] = change.value
		moved := map[string]any{"context": ctx, "message": json.RawMessage(in["message"])}
		body, _ := json.Marshal(moved)
		if _, err := OpenBody(body, k.private); !errors.Is(err, ErrEncryption) {
			t.Errorf("moved with %s changed: err = %v", change.field, err)
		}
	}
	if _, err := OpenBody([]byte(`nope`), k.private); !errors.Is(err, ErrEncryption) {
		t.Errorf("not JSON: err = %v", err)
	}
}

func TestErrorAnswersStayInClear(t *testing.T) {
	k := newKeypair(t)
	body := []byte(`{"context":{"action":"on_cancel"},"message":{"error":{"code":"RECEIVER_ALREADY_ACTED","message":"x"}}}`)
	sealed, err := SealBody(body, k.public)
	if err != nil || string(sealed) != string(body) {
		t.Fatalf("sealed = %s, %v", sealed, err)
	}
	opened, err := OpenBody(body, k.private)
	if err != nil || string(opened) != string(body) {
		t.Fatalf("opened = %s, %v", opened, err)
	}
}

func TestSealBodyNeedsACompleteContext(t *testing.T) {
	k := newKeypair(t)
	body := []byte(`{"context":{"action":"confirm","senderId":"a"},"message":{"action":{"x":1}}}`)
	if _, err := SealBody(body, k.public); err == nil {
		t.Error("a context without receiverId, transactionId and messageId was sealed")
	}
}

func TestAnAckPassesBothWaysUntouched(t *testing.T) {
	k := newKeypair(t)
	ack := []byte(`{"message":{"status":"ACK","messageId":"m-1"}}`)
	if out, err := SealBody(ack, k.public); err != nil || string(out) != string(ack) {
		t.Errorf("SealBody = %s, %v", out, err)
	}
	if out, err := OpenBody(ack, k.private); err != nil || string(out) != string(ack) {
		t.Errorf("OpenBody = %s, %v", out, err)
	}
}

// The same vector is in deploy/exchange/federation/test_handshake.py: the Python
// publisher and this package must name a key alike.
func TestKeyIDVector(t *testing.T) {
	if got := KeyID(make([]byte, 32)); got != "enc-66687aadf862bd77" {
		t.Errorf("KeyID = %q", got)
	}
}
