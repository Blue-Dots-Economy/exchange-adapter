package main

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/beckn-one/beckn-onix/pkg/plugin"
	"gopkg.in/yaml.v2"
)

func decodeConfig(t *testing.T, path string) Config {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var cfg Config
	// The file's own anchors and merge keys must decode as the adapter decodes it.
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		t.Fatalf("%s does not decode: %v", path, err)
	}
	return cfg
}

// renderExchangeConfig fills in deploy/exchange/config/exchange.yaml as the
// exchange-config step of deploy/exchange/docker-compose.yml does (only the
// EXCHANGE_* names it lists), with the local defaults for exchange <name>, and
// returns the path of the result.
func renderExchangeConfig(t *testing.T, name string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "deploy", "exchange", "config", "exchange.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	values := map[string]string{
		"EXCHANGE_ID":                 "exchange-" + name + ".local",
		"EXCHANGE_NAME":               "Exchange " + strings.ToUpper(name),
		"EXCHANGE_REDIS_ADDR":         "redis:6379",
		"EXCHANGE_OPERATOR_ISSUER":    "http://localhost:8080/realms/bluedots",
		"EXCHANGE_OPERATOR_JWKS_URL":  "http://keycloak:8080/realms/bluedots/protocol/openid-connect/certs",
		"EXCHANGE_KEYCLOAK_TOKEN_URL": "http://keycloak:8080/realms/bluedots/protocol/openid-connect/token",
		"EXCHANGE_SIGNALS_SEARCH_URL": "http://signals-search-api:3100",
		"EXCHANGE_PEER_URL":           "https://peer.invalid",
	}
	rendered := os.Expand(string(raw), func(key string) string {
		if v, ok := values[key]; ok {
			return v
		}
		return "${" + key + "}"
	})
	if strings.Contains(rendered, "${EXCHANGE_") {
		t.Fatalf("exchange.yaml names a value the exchange-config step does not fill in")
	}
	path := filepath.Join(t.TempDir(), "exchange-"+name+".yaml")
	if err := os.WriteFile(path, []byte(rendered), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func moduleNamed(t *testing.T, cfg Config, name string) int {
	t.Helper()
	for i, m := range cfg.Modules {
		if m.Name == name {
			return i
		}
	}
	t.Fatalf("no module %q", name)
	return -1
}

func stepConfig(t *testing.T, steps []plugin.Config, id string) plugin.ConfigBlock {
	t.Helper()
	for _, s := range steps {
		if s.ID == id {
			return s.Config
		}
	}
	t.Fatalf("no step plugin %q", id)
	return nil
}

func wantToken(t *testing.T, where string, settings map[string]string, clientIDKey string) {
	t.Helper()
	want := map[string]string{
		"tokenUrl":        "http://keycloak:8080/realms/bluedots/protocol/openid-connect/token",
		clientIDKey:       "exchange-adapter",
		"clientSecretEnv": "EXCHANGE_ADAPTER_CLIENT_SECRET",
	}
	for k, v := range want {
		if settings[k] != v {
			t.Errorf("%s: %s = %q, want %q", where, k, settings[k], v)
		}
	}
	for k := range settings {
		if strings.EqualFold(k, "signalsSearchApiKeyEnv") || strings.EqualFold(k, "x-api-key") {
			t.Errorf("%s still sets %s: the Adapter authenticates with its token", where, k)
		}
	}
}

// The exchange config template, filled in for exchanges A and B, decodes,
// carries the receiver chain and the action entry, and gives every call to a
// signals service the token settings (R2.1-R2.3 W3, W9, K4; R2.6 S4).
func TestExchangeConfigsCarryTheActionModules(t *testing.T) {
	for _, name := range []string{"a", "b"} {
		cfg := decodeConfig(t, renderExchangeConfig(t, name))
		own := "exchange-" + name + ".local"

		recv := cfg.Modules[moduleNamed(t, cfg, "exchangeReceiver")].Handler
		want := []string{"validateSign", "openAction", "checkCrossNetworkRequester", "exchangeSync", "exchangeAction", "sealAction", "signAck"}
		if !reflect.DeepEqual(recv.Steps, want) {
			t.Errorf("%s: receiver steps = %v, want %v", name, recv.Steps, want)
		}
		wantToken(t, name+" exchangeSync", stepConfig(t, recv.Plugins.Steps, "exchangeSync"), "clientId")
		action := stepConfig(t, recv.Plugins.Steps, "exchangeAction")
		wantToken(t, name+" exchangeAction", action, "clientId")
		if action["signalsDpgUrl"] != "http://signals-api:2742" || action["redisAddr"] != "redis:6379" || action["adapterUrl"] != "http://127.0.0.1:8081" {
			t.Errorf("%s: exchangeAction settings = %v", name, action)
		}

		wantToken(t, name+" crawler", cfg.Plugins.Crawler.Config, "clientId")

		for module, path := range map[string]string{
			"actionEntry":         "/api/v1/action/perform",
			"actionEntryBulk":     "/api/v1/action/perform/bulk",
			"actionEntryStatus":   "/api/v1/action/update-status",
			"actionEntryInternal": "/exchange/v1/internal/update",
		} {
			m := cfg.Modules[moduleNamed(t, cfg, module)]
			h := m.Handler
			if m.Path != path || h.Type != "actionEntry" || h.SubscriberID != own {
				t.Errorf("%s %s: path %q type %q subscriber %q", name, module, m.Path, h.Type, h.SubscriberID)
			}
			if h.Settings["signalsDpgUrl"] != "http://signals-api:2742" || h.Settings["confirmTimeout"] != "10s" || h.Settings["redisAddr"] != "redis:6379" {
				t.Errorf("%s %s: settings = %v", name, module, h.Settings)
			}
			wantToken(t, name+" "+module, h.Settings, "clientId")
			p := h.Plugins
			if p.Registry == nil || p.KeyManager == nil || p.Cache == nil || p.SignValidator == nil {
				t.Errorf("%s %s: plugins = %+v, want registry, keyManager, cache and signValidator", name, module, p)
			}
		}

		for _, module := range []string{"operatorApi", "handshake"} {
			h := cfg.Modules[moduleNamed(t, cfg, module)].Handler
			wantToken(t, name+" "+module, h.Settings, "tokenClientId")
		}
	}
}

// The default config of the exchange itself, and the upstream ones, enable none
// of the Blue Dots action modules.
func TestTheDefaultConfigsEnableNoActionModule(t *testing.T) {
	paths, err := filepath.Glob(filepath.Join("..", "..", "config", "*.yaml"))
	if err != nil || len(paths) == 0 {
		t.Fatalf("no default configs found: %v", err)
	}
	for _, path := range paths {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, banned := range []string{"actionEntry", "exchangeAction", "EXCHANGE_ADAPTER_CLIENT_SECRET"} {
			if strings.Contains(string(raw), banned) {
				t.Errorf("%s mentions %s: a default config must not enable the Blue Dots action modules", path, banned)
			}
		}
	}
}
