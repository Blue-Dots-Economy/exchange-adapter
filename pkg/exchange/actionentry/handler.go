package actionentry

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/beckn-one/beckn-onix/core/module/handler"
	"github.com/beckn-one/beckn-onix/pkg/exchange/servicetoken"
	"github.com/beckn-one/beckn-onix/pkg/plugin"
	"github.com/beckn-one/beckn-onix/pkg/plugin/definition"
	"github.com/beckn-one/beckn-onix/pkg/plugin/implementation/signer"
)

// HandlerType is the module handler type of the action entry. It is a Blue Dots
// module: the upstream default config names none.
const HandlerType handler.Type = "actionEntry"

// NewHandler builds the action entry from module config. One module serves one
// path, so a config lists a module for /api/v1/action/perform and another for
// /api/v1/action/perform/bulk. Settings:
//
//	signalsDpgUrl                          this exchange's signals-dpg
//	tokenUrl, clientId, clientSecretEnv    the Adapter's Keycloak token (A-6)
//	confirmTimeout                         one message to another exchange, default 10s
//	redisAddr                              the retry queue (R25-7)
//
// subscriberId is this exchange's id. Plugins: registry (with its cache),
// keyManager and signValidator, which sign confirms and check the answers.
func NewHandler(ctx context.Context, mgr handler.PluginManager, cfg *handler.Config, _ string) (http.Handler, error) {
	s := cfg.Settings
	if cfg.SubscriberID == "" {
		return nil, errors.New("actionEntry: subscriberId is required")
	}
	upstream := strings.TrimRight(strings.TrimSpace(s["signalsDpgUrl"]), "/")
	if parsed, err := url.Parse(upstream); err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return nil, fmt.Errorf("actionEntry: settings.signalsDpgUrl %q is not an address", upstream)
	}
	confirmTimeout := defaultConfirmTO
	if v := strings.TrimSpace(s["confirmTimeout"]); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d <= 0 {
			return nil, fmt.Errorf("actionEntry: settings.confirmTimeout %q is not a positive duration", v)
		}
		confirmTimeout = d
	}
	tokenCfg, err := servicetoken.ConfigFrom(s)
	if err != nil {
		return nil, fmt.Errorf("actionEntry: settings: %w", err)
	}

	p := &cfg.Plugins
	if p.KeyManager == nil || p.Registry == nil || p.SignValidator == nil {
		return nil, errors.New("actionEntry: the keyManager, registry and signValidator plugins are required")
	}
	cache, err := handler.LoadPlugin(ctx, "Cache", p.Cache, mgr.Cache)
	if err != nil {
		return nil, err
	}
	registry, err := handler.LoadPlugin(ctx, "Registry", p.Registry, func(ctx context.Context, c *plugin.Config) (definition.RegistryLookup, error) {
		return mgr.Registry(ctx, cache, c)
	})
	if err != nil {
		return nil, err
	}
	networks, ok := registry.(Registry)
	if !ok {
		return nil, errors.New("actionEntry: the registry plugin cannot list admitted networks")
	}
	keys, err := handler.LoadKeyManager(ctx, mgr, registry, p.KeyManager)
	if err != nil {
		return nil, err
	}
	validator, err := handler.LoadPlugin(ctx, "SignValidator", p.SignValidator, mgr.SignValidator)
	if err != nil {
		return nil, err
	}
	sgn, _, err := signer.New(ctx, &signer.Config{})
	if err != nil {
		return nil, fmt.Errorf("actionEntry: building the signer: %w", err)
	}

	encryptionKeys, ok := registry.(EncryptionKeys)
	if !ok {
		return nil, errors.New("actionEntry: the registry plugin cannot name an exchange's encryption key")
	}
	redisAddr := strings.TrimSpace(s["redisAddr"])
	if redisAddr == "" {
		return nil, errors.New("actionEntry: settings.redisAddr is required (the retry queue)")
	}
	ring := &keyring{ownID: cfg.SubscriberID, registry: encryptionKeys, keys: keys}

	h := New(Deps{
		OwnID:          cfg.SubscriberID,
		SignalsDpgURL:  upstream,
		Token:          servicetoken.New(tokenCfg),
		Registry:       networks,
		Signer:         &keySigner{ownID: cfg.SubscriberID, keys: keys, signer: sgn, now: time.Now},
		Verifier:       &ackVerifier{keys: keys, validator: validator},
		Keys:           ring,
		Queue:          NewQueue(NewRedisStore(redisAddr), ring, cfg.SubscriberID, time.Now),
		ConfirmTimeout: confirmTimeout,
	})
	// One worker per Adapter process, whichever module is built first; the
	// modules share the queue, and a job is claimed by one worker only.
	workerOnce.Do(func() { go h.RunRetries(ctx, RetryEvery) })
	return h, nil
}

var workerOnce sync.Once
