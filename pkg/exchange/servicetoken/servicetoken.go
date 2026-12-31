// Package servicetoken is the Adapter's Keycloak token for its calls to
// signals-dpg and signals-search (R2.1-R2.3, A-1, A-6): one OAuth2
// client-credentials grant for client "exchange-adapter", held until shortly
// before it expires.
//
// It follows the rules of the OAN client-credentials helper
// (pkg/plugin/implementation/internal/common/token.go): the lifetime is read
// from expires_in and never configured, a skew is taken off it so a request
// that passed the check cannot arrive after expiry, one request to the issuer
// serves every concurrent caller, and nothing is cached on failure. The OAN
// helper is internal to its provider step and reads the client id from an
// environment variable, so it cannot serve a plugin or a handler outside that
// tree; this is the same grant, shared by all of them.
package servicetoken

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

// Setting names, the same in every module that calls a signals service.
const (
	SettingTokenURL     = "tokenUrl"
	SettingClientID     = "clientId"
	SettingClientSecret = "clientSecretEnv"
)

const (
	// RefreshSkew is how long before expiry a token is replaced. The same as
	// the OAN helper's.
	RefreshSkew      = 60 * time.Second
	defaultTimeout   = 10 * time.Second
	maxResponseBytes = 1 << 20
)

// Config is one client-credentials grant.
type Config struct {
	TokenURL     string
	ClientID     string
	ClientSecret string
	// Client is used for the grant. Nil means a client with a 10 s timeout.
	Client *http.Client
}

// ConfigFrom reads tokenUrl, clientId and clientSecretEnv from a settings map.
// The secret is read from the environment variable named, so it never sits in
// a config file.
func ConfigFrom(settings map[string]string) (Config, error) {
	cfg := Config{
		TokenURL: strings.TrimSpace(settings[SettingTokenURL]),
		ClientID: strings.TrimSpace(settings[SettingClientID]),
	}
	if cfg.TokenURL == "" {
		return Config{}, fmt.Errorf("%q is required", SettingTokenURL)
	}
	if parsed, err := url.Parse(cfg.TokenURL); err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return Config{}, fmt.Errorf("%s %q is not an address", SettingTokenURL, cfg.TokenURL)
	}
	if cfg.ClientID == "" {
		return Config{}, fmt.Errorf("%q is required", SettingClientID)
	}
	env := strings.TrimSpace(settings[SettingClientSecret])
	if env == "" {
		return Config{}, fmt.Errorf("%q is required", SettingClientSecret)
	}
	cfg.ClientSecret = strings.TrimSpace(os.Getenv(env))
	if cfg.ClientSecret == "" {
		return Config{}, fmt.Errorf("environment variable %s is empty", env)
	}
	return cfg, nil
}

type held struct {
	value  string
	expiry time.Time
}

// Source hands out the token. Safe for concurrent use.
type Source struct {
	cfg    Config
	client *http.Client
	now    func() time.Time

	grantMu sync.Mutex // spans the grant, so a cold start asks the issuer once
	heldMu  sync.RWMutex
	token   *held
}

// New builds a Source. It does not call the issuer until a token is wanted.
func New(cfg Config) *Source {
	client := cfg.Client
	if client == nil {
		client = &http.Client{Timeout: defaultTimeout}
	}
	return &Source{cfg: cfg, client: client, now: time.Now}
}

// Token returns a token that is not about to expire, granting one when none is
// held. The value is never logged by this package.
func (s *Source) Token(ctx context.Context) (string, error) {
	if v, ok := s.current(); ok {
		return v, nil
	}
	s.grantMu.Lock()
	defer s.grantMu.Unlock()
	// Whoever held the lock may already have granted one.
	if v, ok := s.current(); ok {
		return v, nil
	}
	value, lifetime, err := s.grant(ctx)
	if err != nil {
		return "", err
	}
	s.heldMu.Lock()
	s.token = &held{value: value, expiry: s.now().Add(lifetime)}
	s.heldMu.Unlock()
	return value, nil
}

// Bearer is Token as an "Authorization" value.
func (s *Source) Bearer(ctx context.Context) (string, error) {
	t, err := s.Token(ctx)
	if err != nil {
		return "", err
	}
	return "Bearer " + t, nil
}

// Forget drops the held token. Call it when a service rejects the token: the
// service, not the clock, is the authority on whether it is still good.
func (s *Source) Forget() {
	s.heldMu.Lock()
	s.token = nil
	s.heldMu.Unlock()
}

func (s *Source) current() (string, bool) {
	s.heldMu.RLock()
	defer s.heldMu.RUnlock()
	if s.token != nil && s.now().Before(s.token.expiry) {
		return s.token.value, true
	}
	return "", false
}

type grantResponse struct {
	AccessToken string `json:"access_token"`
	ExpiresIn   int    `json:"expires_in"`
}

func (s *Source) grant(ctx context.Context) (string, time.Duration, error) {
	form := url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {s.cfg.ClientID},
		"client_secret": {s.cfg.ClientSecret},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.cfg.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", 0, fmt.Errorf("token request could not be built: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	res, err := s.client.Do(req)
	if err != nil {
		return "", 0, fmt.Errorf("token endpoint could not be reached: %w", err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, maxResponseBytes+1))
	if err != nil {
		return "", 0, fmt.Errorf("token response could not be read: %w", err)
	}
	// The status, never the body: a failure body routinely quotes the request.
	if res.StatusCode < 200 || res.StatusCode > 299 {
		return "", 0, fmt.Errorf("token endpoint returned %s", res.Status)
	}
	if len(body) > maxResponseBytes {
		return "", 0, errors.New("token response is too large")
	}
	var parsed grantResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return "", 0, errors.New("token response is not JSON")
	}
	if parsed.AccessToken == "" {
		return "", 0, errors.New("token response carries no access_token")
	}
	lifetime, ok := lifetimeOf(parsed.ExpiresIn)
	if !ok {
		return "", 0, errors.New("token response carries no usable expires_in, so its lifetime is unknown")
	}
	return parsed.AccessToken, lifetime, nil
}

// lifetimeOf turns expires_in into how long the token may be held. A lifetime
// at or under the skew would be expired on arrival, so half of it is used.
func lifetimeOf(expiresIn int) (time.Duration, bool) {
	if expiresIn <= 0 {
		return 0, false
	}
	lifetime := time.Duration(expiresIn) * time.Second
	if lifetime <= RefreshSkew {
		return lifetime / 2, true
	}
	return lifetime - RefreshSkew, true
}
