package catalogcrawler

// federationconfig.go — what a deployment must say before it may crawl networks.
//
// Signing: docs/adr/0002-the-crawl-signs-with-its-own-key.md

import (
	"fmt"
	"strings"
	"time"

	"github.com/beckn-one/beckn-onix/pkg/exchange/servicetoken"
	"github.com/beckn-one/beckn-onix/pkg/plugin/implementation/catalogcrawler/internal/sink"
)

const (
	cfgFederationEnabled = "federationEnabled" // "true" to crawl admitted networks

	// The same key the sign step uses, under the same names: a background pass
	// cannot reach that step, so it signs for itself rather than with a second.
	cfgSigningPrivateKey = "signingPrivateKey" // base64 ed25519 seed
	cfgKeyID             = "keyId"             // the key's osid, as the registry holds it
	// "keyManager" signs with the keyset the key manager holds for participantId
	// (plugins.keyManager, Vault); "config" (default) with the two keys above.
	cfgSigningKeyFrom = "signingKeyFrom"

	cfgFederationIntent     = "federationIntent" // the Beckn intent sent to a network, as JSON
	cfgFederationRefreshSec = "federationRefreshSeconds"
	cfgFederationPageSize   = "federationPageSize" // catalogs asked for per call
	// cfgFederationRefreshFor + "<exchangeId>": seconds between syncs of that exchange.
	cfgFederationRefreshFor = "federationRefresh."

	// Where a sync's pages go: Beckn catalog/publish (upstream), or this
	// exchange's signals-search /v1/publish (Blue Dots).
	// The Adapter calls signals-search with its Keycloak token (R2.1-R2.3, A-1):
	// settings tokenUrl, clientId and clientSecretEnv, read by servicetoken.
	cfgFederationSink   = "federationSink"
	cfgSignalsSearchURL = "signalsSearchUrl"
)

// Values of signingKeyFrom.
const (
	signingKeyFromConfig     = "config"
	signingKeyFromKeyManager = "keyManager"
)

// Values of federationSink.
const (
	federationSinkBeckn         = "beckn"
	federationSinkSignalsSearch = "signalsSearch"
)

// DefaultFederationRefresh is how often networks are asked when nothing says
// otherwise.
const DefaultFederationRefresh = 15 * time.Minute

// DefaultFederationPageSize is how many catalogs one call asks for. Discovery's
// own default is smaller, so unset would quietly collect a fraction of them.
const DefaultFederationPageSize = 100

type federationConfig struct {
	enabled    bool
	networkID  string
	signingKey string
	keyID      string
	// keysFromKeyManager: sign with the key manager's keyset, not the keys above.
	keysFromKeyManager bool
	intent             string
	timeout            time.Duration
	refresh            time.Duration
	refreshBy          map[string]time.Duration
	pageSize           int

	sink             string // federationSinkBeckn or federationSinkSignalsSearch
	signalsSearchURL string
	// signalsSearchToken is the Adapter's token for signals-search.
	signalsSearchToken sink.TokenSource
}

// toSignalsSearch reports whether pages go to signals-search.
func (cfg federationConfig) toSignalsSearch() bool {
	return cfg.enabled && cfg.sink == federationSinkSignalsSearch
}

// federationConfigFrom reads the federation half of the crawler's config.
// Everything is refused at startup: a crawl that cannot sign fails silently.
func federationConfigFrom(config map[string]string) (federationConfig, error) {
	if config[cfgFederationEnabled] != "true" {
		return federationConfig{}, nil
	}

	cfg := federationConfig{
		enabled:    true,
		networkID:  strings.TrimSpace(config[cfgParticipantID]),
		signingKey: strings.TrimSpace(config[cfgSigningPrivateKey]),
		keyID:      strings.TrimSpace(config[cfgKeyID]),
		intent:     strings.TrimSpace(config[cfgFederationIntent]),
		timeout:    durationSecondsOr(config[cfgFetchTimeoutSec], defaultFetchTimeout),
		refresh:    durationSecondsOr(config[cfgFederationRefreshSec], DefaultFederationRefresh),
		pageSize:   intOr(config[cfgFederationPageSize], DefaultFederationPageSize),
		sink:       strings.TrimSpace(config[cfgFederationSink]),
	}
	if cfg.sink == "" {
		cfg.sink = federationSinkBeckn
	}
	switch from := strings.TrimSpace(config[cfgSigningKeyFrom]); from {
	case "", signingKeyFromConfig:
	case signingKeyFromKeyManager:
		cfg.keysFromKeyManager = true
	default:
		return federationConfig{}, fmt.Errorf("catalogcrawler: config %q is %q; want %q or %q",
			cfgSigningKeyFrom, from, signingKeyFromConfig, signingKeyFromKeyManager)
	}
	refreshBy, err := refreshByExchange(config)
	if err != nil {
		return federationConfig{}, err
	}
	cfg.refreshBy = refreshBy
	if cfg.sink == federationSinkSignalsSearch {
		cfg.signalsSearchURL = strings.TrimSpace(config[cfgSignalsSearchURL])
		tokenCfg, err := servicetoken.ConfigFrom(config)
		if err != nil {
			return federationConfig{}, fmt.Errorf("catalogcrawler: %w when %q is %q",
				err, cfgFederationSink, federationSinkSignalsSearch)
		}
		cfg.signalsSearchToken = servicetoken.New(tokenCfg)
	}

	if err := cfg.usable(); err != nil {
		return federationConfig{}, err
	}
	return cfg, nil
}

// usable refuses at startup what would otherwise fail on every pass: a crawl
// that cannot sign is rejected by the far end, and silence there is harder to read.
func (cfg federationConfig) usable() error {
	required := map[string]string{cfgParticipantID: cfg.networkID}
	if cfg.keysFromKeyManager {
		// One source of keys: a key left in config beside the key manager would
		// be a second, silently unused, copy of a secret.
		if cfg.signingKey != "" || cfg.keyID != "" {
			return fmt.Errorf("catalogcrawler: %q and %q are refused when %q is %q",
				cfgSigningPrivateKey, cfgKeyID, cfgSigningKeyFrom, signingKeyFromKeyManager)
		}
	} else {
		required[cfgSigningPrivateKey] = cfg.signingKey
		required[cfgKeyID] = cfg.keyID
	}
	for key, value := range required {
		if value == "" {
			return fmt.Errorf(
				"catalogcrawler: config %q is required when %q is true", key, cfgFederationEnabled)
		}
	}
	switch cfg.sink {
	case federationSinkBeckn:
	case federationSinkSignalsSearch:
		if cfg.signalsSearchURL == "" {
			return fmt.Errorf("catalogcrawler: config %q is required when %q is %q",
				cfgSignalsSearchURL, cfgFederationSink, federationSinkSignalsSearch)
		}
		if cfg.signalsSearchToken == nil {
			return fmt.Errorf("catalogcrawler: the token settings (%q, %q, %q) are required when %q is %q",
				servicetoken.SettingTokenURL, servicetoken.SettingClientID, servicetoken.SettingClientSecret,
				cfgFederationSink, federationSinkSignalsSearch)
		}
	default:
		return fmt.Errorf("catalogcrawler: config %q is %q; want %q or %q",
			cfgFederationSink, cfg.sink, federationSinkBeckn, federationSinkSignalsSearch)
	}
	_, err := parseIntent(cfg.intent)
	return err
}

// dueEvery decides whether enough time has passed to act. The crawl rides the
// catalog-sync ticker, which fires far more often than a network should be asked.
type dueEvery struct {
	interval time.Duration
	clock    func() time.Time
	last     time.Time
}

func newDueEvery(interval time.Duration, now func() time.Time) *dueEvery {
	return &dueEvery{interval: interval, clock: now}
}

func (d *dueEvery) due() bool {
	// Wall time, not Go's monotonic reading: the monotonic clock stops while
	// the host sleeps or the VM is paused, which would hold the sync back for
	// as long as the pause lasted, while copies expire on wall time.
	at := d.clock().Round(0)
	if !d.last.IsZero() && at.Sub(d.last) < d.interval {
		return false
	}
	d.last = at
	return true
}

// refreshByExchange reads every federationRefresh.<exchangeId> setting.
func refreshByExchange(config map[string]string) (map[string]time.Duration, error) {
	out := map[string]time.Duration{}
	for key, raw := range config {
		id, ok := strings.CutPrefix(key, cfgFederationRefreshFor)
		if !ok {
			continue
		}
		var seconds int
		if _, err := fmt.Sscan(strings.TrimSpace(raw), &seconds); err != nil || seconds <= 0 || strings.TrimSpace(id) == "" {
			return nil, fmt.Errorf("catalogcrawler: config %q = %q; want a positive number of seconds", key, raw)
		}
		out[strings.TrimSpace(id)] = time.Duration(seconds) * time.Second
	}
	return out, nil
}
