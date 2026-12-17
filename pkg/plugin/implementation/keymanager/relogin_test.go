package keymanager

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	vault "github.com/hashicorp/vault/api"
)

// fakeVault serves an AppRole login that issues token "fresh" and a KV v2
// keyset at /v1/<path>, readable only with that token.
func fakeVault(t *testing.T, path string, logins *int32) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/auth/approle/login":
			atomic.AddInt32(logins, 1)
			_ = json.NewEncoder(w).Encode(map[string]any{"auth": map[string]any{"client_token": "fresh"}})
		case "/v1/" + path:
			if r.Header.Get("X-Vault-Token") != "fresh" {
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"errors":["permission denied"]}`))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"data": map[string]any{
				"uniqueKeyID": "uk-1", "signingPublicKey": "pub", "signingPrivateKey": "priv",
				"encrPublicKey": "epub", "encrPrivateKey": "epriv",
			}}})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
}

func clientWithToken(t *testing.T, addr, token string) *vault.Client {
	t.Helper()
	cfg := vault.DefaultConfig()
	cfg.Address = addr
	c, err := vault.NewClient(cfg)
	if err != nil {
		t.Fatalf("vault client: %v", err)
	}
	c.SetToken(token)
	return c
}

func TestKeysetLogsInAgainWhenTokenRejected(t *testing.T) {
	t.Setenv("VAULT_ROLE_ID", "role")
	t.Setenv("VAULT_SECRET_ID", "secret")
	var logins int32
	srv := fakeVault(t, "secret/data/keys/exchange-a.local", &logins)
	defer srv.Close()

	km := &KeyMgr{VaultClient: clientWithToken(t, srv.URL, "expired"), KvVersion: "v2"}
	ks, err := km.Keyset(context.Background(), "exchange-a.local")
	if err != nil {
		t.Fatalf("Keyset() error: %v", err)
	}
	if ks.UniqueKeyID != "uk-1" || logins != 1 {
		t.Fatalf("keyset %+v after %d logins, want uk-1 after 1", ks, logins)
	}
}

func TestKeysetFailsWhenLoginAgainFails(t *testing.T) {
	t.Setenv("VAULT_ROLE_ID", "")
	t.Setenv("VAULT_SECRET_ID", "")
	var logins int32
	srv := fakeVault(t, "secret/data/keys/exchange-a.local", &logins)
	defer srv.Close()

	km := &KeyMgr{VaultClient: clientWithToken(t, srv.URL, "expired"), KvVersion: "v2"}
	if _, err := km.Keyset(context.Background(), "exchange-a.local"); err == nil {
		t.Fatal("Keyset() succeeded with a rejected token and no AppRole credentials")
	}
}

func TestKeysetReadsFromVaultPath(t *testing.T) {
	var logins int32
	srv := fakeVault(t, "kv/data/exchange/keys/exchange-a.local", &logins)
	defer srv.Close()

	km := &KeyMgr{VaultClient: clientWithToken(t, srv.URL, "fresh"), KvVersion: "v2", SecretPath: "kv/data/exchange/keys"}
	if got := km.SecretPathFor("exchange-a.local"); got != "kv/data/exchange/keys/exchange-a.local" {
		t.Fatalf("SecretPathFor() = %q", got)
	}
	if _, err := km.Keyset(context.Background(), "exchange-a.local"); err != nil {
		t.Fatalf("Keyset() error: %v", err)
	}
	km.SecretPath = ""
	if got := km.SecretPathFor("x"); got != "secret/data/keys/x" {
		t.Fatalf("default path = %q", got)
	}
}

func TestIsPermissionDenied(t *testing.T) {
	if isPermissionDenied(nil) {
		t.Error("nil error reported as permission denied")
	}
	if !isPermissionDenied(&vault.ResponseError{StatusCode: http.StatusForbidden}) {
		t.Error("403 not reported as permission denied")
	}
	if isPermissionDenied(&vault.ResponseError{StatusCode: http.StatusInternalServerError}) {
		t.Error("500 reported as permission denied")
	}
}
