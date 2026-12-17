package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"sync"
	"testing"

	vault "github.com/hashicorp/vault/api"
)

// memVault is a KV v2 store for one path, enough for the command.
type memVault struct {
	mu     sync.Mutex
	data   map[string]any
	writes int
}

func (m *memVault) server(t *testing.T, path string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/"+path {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		switch r.Method {
		case http.MethodGet:
			if m.data == nil {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"data": m.data}})
		case http.MethodPut, http.MethodPost:
			var body struct {
				Data map[string]any `json:"data"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			m.data = body.Data
			m.writes++
			_, _ = w.Write([]byte(`{}`))
		}
	}))
}

func useServer(t *testing.T, addr string) {
	t.Helper()
	orig := getVaultClient
	t.Cleanup(func() { getVaultClient = orig })
	getVaultClient = func(ctx context.Context, a string) (*vault.Client, error) {
		cfg := vault.DefaultConfig()
		cfg.Address = a
		c, err := vault.NewClient(cfg)
		if err == nil {
			c.SetToken("t")
		}
		return c, err
	}
}

func env(addr string) func(string) string {
	vals := map[string]string{"EXCHANGE_ID": "exchange-a.local", "VAULT_ADDR": addr}
	return func(k string) string { return vals[k] }
}

func TestRunCreatesThenKeeps(t *testing.T) {
	mem := &memVault{}
	srv := mem.server(t, "secret/data/keys/exchange-a.local")
	defer srv.Close()
	useServer(t, srv.URL)

	first, err := run(context.Background(), env(srv.URL))
	if err != nil {
		t.Fatalf("first run: %v", err)
	}
	if !first.Created || first.KeyID == "" || first.SigningPublicKey == "" {
		t.Fatalf("first run = %+v, want a created keyset", first)
	}
	if !regexp.MustCompile(`^1-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`).MatchString(first.KeyID) {
		t.Fatalf("key id %q is not a registry record id (1-<uuid>)", first.KeyID)
	}

	second, err := run(context.Background(), env(srv.URL))
	if err != nil {
		t.Fatalf("second run: %v", err)
	}
	if second.Created || second.KeyID != first.KeyID || second.SigningPublicKey != first.SigningPublicKey {
		t.Fatalf("second run = %+v, want the first keyset unchanged", second)
	}
	if mem.writes != 1 {
		t.Fatalf("Vault written %d times, want 1", mem.writes)
	}
}

func TestRunRequiresIDAndAddr(t *testing.T) {
	if _, err := run(context.Background(), func(string) string { return "" }); err == nil {
		t.Fatal("run() succeeded with no EXCHANGE_ID or VAULT_ADDR")
	}
}

func TestOutputHasNoPrivateKey(t *testing.T) {
	b, _ := json.Marshal(publicKeys{})
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	for k := range m {
		if k == "signingPrivateKey" || k == "encrPrivateKey" {
			t.Fatalf("output carries %s", k)
		}
	}
}
