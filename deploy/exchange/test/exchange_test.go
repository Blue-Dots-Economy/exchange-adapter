//go:build exchange_integration

// Package test checks signing and verification between the two local
// exchanges. It runs against the stack in deploy/exchange (see run.sh): it
// signs as exchange A with A's key from Vault and calls exchange B's receiver.
package test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/beckn-one/beckn-onix/pkg/plugin/implementation/signer"
	vault "github.com/hashicorp/vault/api"
)

const (
	sender   = "exchange-a.local"
	receiver = "exchange-b.local"
)

func env(t *testing.T, name string) string {
	t.Helper()
	v := os.Getenv(name)
	if v == "" {
		t.Fatalf("%s is not set", name)
	}
	return v
}

// senderKeys reads exchange A's keyset from Vault.
func senderKeys(t *testing.T) (keyID, privateKey string) {
	t.Helper()
	cfg := vault.DefaultConfig()
	cfg.Address = env(t, "VAULT_ADDR")
	client, err := vault.NewClient(cfg)
	if err != nil {
		t.Fatalf("vault client: %v", err)
	}
	client.SetToken(env(t, "VAULT_TOKEN"))
	secret, err := client.Logical().Read("secret/data/keys/" + sender)
	if err != nil || secret == nil {
		t.Fatalf("read A's keyset: %v", err)
	}
	data := secret.Data["data"].(map[string]any)
	return data["uniqueKeyID"].(string), data["signingPrivateKey"].(string)
}

// schemaContext is what the discover asks for: SCHEMA_CONTEXT, or the
// context of the job posting schema exchange B serves.
func schemaContext() string {
	if v := os.Getenv("SCHEMA_CONTEXT"); v != "" {
		return v
	}
	return "https://exchange-b.local/schemas/blue_dot/provider/job_posting_1.0/context.jsonld"
}

func discover(t *testing.T) []byte {
	t.Helper()
	now := time.Now().UTC().Format(time.RFC3339)
	body := fmt.Sprintf(`{"context":{"action":"discover","version":"2.0.0","bapId":%q,"bapUri":"https://exchange-a.local","bppId":%q,"bppUri":"https://exchange-b.local","messageId":"it-%d","transactionId":"it-%d","timestamp":%q,"ttl":"PT30S","schemaContext":[%q]},"message":{"intent":{"textSearch":"welder"}}}`,
		sender, receiver, time.Now().UnixNano(), time.Now().UnixNano(), now, schemaContext())
	return []byte(body)
}

// authHeader signs body as exchange A, in the form the sign step writes.
func authHeader(t *testing.T, body []byte, keyID, privateKey string, created, expires time.Time) string {
	t.Helper()
	s, _, err := signer.New(context.Background(), &signer.Config{})
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	sig, err := s.Sign(context.Background(), body, privateKey, created.Unix(), expires.Unix())
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return fmt.Sprintf(`Signature keyId="%s|%s|ed25519",algorithm="ed25519",created="%d",expires="%d",headers="(created) (expires) digest",signature="%s"`,
		sender, keyID, created.Unix(), expires.Unix(), sig)
}

type reply struct {
	status    int
	code      string
	ack       string
	answered  bool // a sync answer (R1.4): message.items present
	signature string
}

// codeSearchUnavailable is exchangeSync's answer when signals-search could not
// be read. It is sent only after validateSign and checkCrossNetworkRequester
// passed, so it shows the message was trusted.
const codeSearchUnavailable = "NET_DOWNSTREAM_UNAVAILABLE"

// accepted reports whether the receiver trusted the message: an ACK, a sync
// answer, or signals-search unavailable behind the trust checks.
func (r reply) accepted() bool {
	return (r.status == http.StatusOK && (r.ack == "ACK" || r.answered)) || r.code == codeSearchUnavailable
}

func send(t *testing.T, body []byte, auth string) reply {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, env(t, "RECEIVER_URL")+"/discover", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST: %v", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var parsed struct {
		Message struct {
			Status string `json:"status"`
			Ack    struct {
				Status string `json:"status"`
			} `json:"ack"`
			Error struct {
				Code string `json:"code"`
			} `json:"error"`
			Items json.RawMessage `json:"items"`
		} `json:"message"`
	}
	_ = json.Unmarshal(raw, &parsed)
	ack := parsed.Message.Ack.Status
	if ack == "" {
		ack = parsed.Message.Status
	}
	return reply{status: resp.StatusCode, code: parsed.Message.Error.Code, ack: ack,
		answered: len(parsed.Message.Items) > 0, signature: resp.Header.Get("Signature")}
}

func TestSignedMessageAccepted(t *testing.T) {
	keyID, key := senderKeys(t)
	body := discover(t)
	now := time.Now()
	got := send(t, body, authHeader(t, body, keyID, key, now, now.Add(5*time.Minute)))
	if !got.accepted() {
		t.Fatalf("got %+v, want it accepted (ACK, a sync answer, or %s)", got, codeSearchUnavailable)
	}
	if !strings.Contains(got.signature, `keyId="`+receiver+"|") {
		t.Fatalf("answer not signed by %s: %q", receiver, got.signature)
	}
}

func TestRejected(t *testing.T) {
	keyID, key := senderKeys(t)
	now := time.Now()

	tests := []struct {
		name string
		make func() ([]byte, string)
		code string
	}{
		{"tampered body", func() ([]byte, string) {
			body := discover(t)
			auth := authHeader(t, body, keyID, key, now, now.Add(5*time.Minute))
			return bytes.Replace(body, []byte("welder"), []byte("welded"), 1), auth
		}, "AUT_SIGNATURE_INVALID"},
		{"no signature", func() ([]byte, string) {
			return discover(t), ""
		}, "AUT_SIGNATURE_MISSING"},
		{"expired signature", func() ([]byte, string) {
			body := discover(t)
			return body, authHeader(t, body, keyID, key, now.Add(-10*time.Minute), now.Add(-5*time.Minute))
		}, "AUT_SIGNATURE_INVALID"},
		{"unknown key id", func() ([]byte, string) {
			body := discover(t)
			return body, authHeader(t, body, "not-a-registered-key", key, now, now.Add(5*time.Minute))
		}, "AUT_SUBSCRIBER_NOT_FOUND"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			body, auth := tt.make()
			got := send(t, body, auth)
			if got.status != http.StatusUnauthorized || got.code != tt.code {
				t.Fatalf("got %+v, want 401 %s", got, tt.code)
			}
		})
	}
}

// TestExpectation sends signed discovers until the reply matches EXPECT
// ("ACK" for accepted, see reply.accepted, or an error code) or WAIT_SECONDS pass. run.sh uses it after each
// handshake step, since a registry change reaches the receiver only when its
// cached lookup expires.
func TestExpectation(t *testing.T) {
	want := os.Getenv("EXPECT")
	if want == "" {
		t.Skip("EXPECT is not set")
	}
	wait := 90 * time.Second
	if v := os.Getenv("WAIT_SECONDS"); v != "" {
		if d, err := time.ParseDuration(v + "s"); err == nil {
			wait = d
		}
	}
	keyID, key := senderKeys(t)
	deadline := time.Now().Add(wait)
	for {
		body := discover(t)
		now := time.Now()
		got := send(t, body, authHeader(t, body, keyID, key, now, now.Add(5*time.Minute)))
		if (want == "ACK" && got.accepted()) || (want != "ACK" && got.code == want) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("got %+v, want %s within %s", got, want, wait)
		}
		time.Sleep(5 * time.Second)
	}
}
