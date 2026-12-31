package handshake

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/beckn-one/beckn-onix/core/module/handler"
	"github.com/beckn-one/beckn-onix/pkg/model"
	"github.com/beckn-one/beckn-onix/pkg/plugin"
	"github.com/beckn-one/beckn-onix/pkg/plugin/definition"
)

// fakeManager serves the three plugins the handshake modules load; any other
// call would panic on the nil embedded interface.
type fakeManager struct {
	handler.PluginManager
	kmErr error
}

type fakeLookup struct{ definition.RegistryLookup }

type fakeKM struct{ definition.KeyManager }

func (fakeKM) Keyset(context.Context, string) (*model.Keyset, error) { return &model.Keyset{}, nil }

func (fakeManager) Cache(context.Context, *plugin.Config) (definition.Cache, error) { return nil, nil }

func (fakeManager) Registry(context.Context, definition.Cache, *plugin.Config) (definition.RegistryLookup, error) {
	return fakeLookup{}, nil
}

func (m fakeManager) KeyManager(context.Context, definition.RegistryLookup, *plugin.Config) (definition.KeyManager, error) {
	if m.kmErr != nil {
		return nil, m.kmErr
	}
	return fakeKM{}, nil
}

func moduleConfig() *handler.Config {
	return &handler.Config{
		SubscriberID: "a.test",
		RegistryURL:  "http://registry",
		BasePath:     "/exchange/v1/operator/",
		Plugins: handler.PluginCfg{
			Registry:   &plugin.Config{ID: "sunbirdRegistry"},
			KeyManager: &plugin.Config{ID: "keymanager"},
		},
		Settings: map[string]string{
			"signalsApiUrl": "http://signals", "signalsSearchUrl": "http://search", "requestTtl": "48h",
			"issuer": testIssuer, "jwksUrl": "http://keycloak/certs",
		},
	}
}

func TestNewOperatorHandler(t *testing.T) {
	h, err := NewOperatorHandler(context.Background(), fakeManager{}, moduleConfig(), "operatorApi")
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/exchange/v1/operator/exchanges", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("operator API without a token: %d", rec.Code)
	}
}

func TestNewHandshakeHandler(t *testing.T) {
	cfg := moduleConfig()
	cfg.BasePath = "/exchange/v1/handshake/"
	h, err := NewHandshakeHandler(context.Background(), fakeManager{}, cfg, "handshake")
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/exchange/v1/handshake/request", strings.NewReader("not json")))
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "INVALID_REQUEST") {
		t.Fatalf("bad body: %d %s", rec.Code, rec.Body)
	}
}

func TestModuleConfigErrors(t *testing.T) {
	cases := map[string]func(c *handler.Config){
		"no exchange id": func(c *handler.Config) { c.SubscriberID = "" },
		"no registry":    func(c *handler.Config) { c.RegistryURL = "" },
		"no signals":     func(c *handler.Config) { delete(c.Settings, "signalsApiUrl") },
		"bad ttl":        func(c *handler.Config) { c.Settings["requestTtl"] = "soon" },
		"no key manager": func(c *handler.Config) { c.Plugins.KeyManager = nil },
		"no issuer":      func(c *handler.Config) { delete(c.Settings, "issuer") },
		"no jwks":        func(c *handler.Config) { delete(c.Settings, "jwksUrl") },
	}
	for name, mutate := range cases {
		c := moduleConfig()
		mutate(c)
		if _, err := NewOperatorHandler(context.Background(), fakeManager{}, c, "operatorApi"); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := NewHandshakeHandler(context.Background(), fakeManager{kmErr: errors.New("vault down")}, moduleConfig(), "handshake"); err == nil {
		t.Error("key manager failure accepted")
	}
}

func TestNewServiceSettings(t *testing.T) {
	svc, err := newService(context.Background(), fakeManager{}, moduleConfig())
	if err != nil {
		t.Fatal(err)
	}
	if svc.ExchangeID != "a.test" || svc.RequestTTL.Hours() != 48 || svc.Registry.URL != "http://registry" {
		t.Fatalf("service: %+v", svc)
	}
	auth, err := newOperatorAuth(moduleConfig().Settings)
	if err != nil || len(auth.ClientIDs) != 1 || auth.ClientIDs[0] != "aggregator-dpg" {
		t.Fatalf("default clients: %+v %v", auth, err)
	}
	auth, err = newOperatorAuth(map[string]string{"issuer": "i", "jwksUrl": "j", "clientIds": " a , b ,"})
	if err != nil || len(auth.ClientIDs) != 2 || auth.ClientIDs[1] != "b" {
		t.Fatalf("client list: %+v %v", auth, err)
	}
	if _, err := newOperatorAuth(map[string]string{"issuer": "i", "jwksUrl": "j", "clientIds": " , "}); err == nil {
		t.Fatal("an empty client list was accepted")
	}
}

func TestWriteErrorHidesNothingUnexpected(t *testing.T) {
	rec := httptest.NewRecorder()
	writeError(rec, errors.New("boom"))
	if rec.Code != http.StatusInternalServerError || !strings.Contains(rec.Body.String(), `"INTERNAL"`) {
		t.Fatalf("unexpected error: %d %s", rec.Code, rec.Body)
	}
}

func TestSignAndSignatureErrors(t *testing.T) {
	if _, err := Sign(map[string]any{}, "not base64!", "k"); err == nil {
		t.Error("bad seed accepted")
	}
	if _, err := Sign(map[string]any{}, "AAAA", "k"); err == nil {
		t.Error("short seed accepted")
	}
	for name, doc := range map[string]map[string]any{
		"no signature": {},
		"wrong alg":    {"signature": map[string]any{"keyId": "k", "algorithm": "RS256", "value": "x"}},
		"no key id":    {"signature": map[string]any{"algorithm": Algorithm, "value": "x"}},
	} {
		if _, err := SignatureOf(doc); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := unb64url("a+b/"); err == nil {
		t.Error("standard base64 accepted as base64url")
	}
	if _, err := Decode([]byte("[]")); err == nil {
		t.Error("a JSON array accepted as a document")
	}
}
