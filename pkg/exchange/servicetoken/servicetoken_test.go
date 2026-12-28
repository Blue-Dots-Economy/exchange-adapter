package servicetoken

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// issuer is a stub Keycloak token endpoint.
type issuer struct {
	srv       *httptest.Server
	calls     atomic.Int32
	expiresIn int
	status    int
	form      url.Values
	mu        sync.Mutex
}

func newIssuer(t *testing.T) *issuer {
	t.Helper()
	i := &issuer{expiresIn: 300, status: http.StatusOK}
	i.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := i.calls.Add(1)
		_ = r.ParseForm()
		i.mu.Lock()
		i.form = r.PostForm
		i.mu.Unlock()
		if i.status != http.StatusOK {
			w.WriteHeader(i.status)
			_, _ = w.Write([]byte(`{"error":"secret quoted back"}`))
			return
		}
		_, _ = w.Write([]byte(`{"access_token":"tok-` + strconv.Itoa(int(n)) + `","expires_in":` + strconv.Itoa(i.expiresIn) + `}`))
	}))
	t.Cleanup(i.srv.Close)
	return i
}

func sourceFor(i *issuer) *Source {
	return New(Config{TokenURL: i.srv.URL, ClientID: "exchange-adapter", ClientSecret: "s3cret"})
}

func TestTokenIsGrantedForTheClientAndCached(t *testing.T) {
	i := newIssuer(t)
	s := sourceFor(i)
	first, err := s.Token(context.Background())
	if err != nil || first != "tok-1" {
		t.Fatalf("Token() = %q, %v", first, err)
	}
	again, _ := s.Token(context.Background())
	if again != first || i.calls.Load() != 1 {
		t.Errorf("a held token was not reused: %q after %d calls", again, i.calls.Load())
	}
	if i.form.Get("grant_type") != "client_credentials" || i.form.Get("client_id") != "exchange-adapter" || i.form.Get("client_secret") != "s3cret" {
		t.Errorf("grant form = %v", i.form)
	}
	if b, _ := s.Bearer(context.Background()); b != "Bearer tok-1" {
		t.Errorf("Bearer() = %q", b)
	}
}

func TestTokenIsRefreshedBeforeItExpires(t *testing.T) {
	i := newIssuer(t)
	s := sourceFor(i)
	clock := time.Now()
	s.now = func() time.Time { return clock }

	if tok, _ := s.Token(context.Background()); tok != "tok-1" {
		t.Fatalf("first token = %q", tok)
	}
	// 300 s lifetime, 60 s skew: still held at 239 s, replaced at 241 s.
	clock = clock.Add(239 * time.Second)
	if tok, _ := s.Token(context.Background()); tok != "tok-1" {
		t.Errorf("token replaced too early: %q", tok)
	}
	clock = clock.Add(2 * time.Second)
	if tok, _ := s.Token(context.Background()); tok != "tok-2" {
		t.Errorf("token not refreshed before expiry: %q", tok)
	}
}

func TestForgetMakesTheNextCallGrantAgain(t *testing.T) {
	i := newIssuer(t)
	s := sourceFor(i)
	_, _ = s.Token(context.Background())
	s.Forget()
	if tok, _ := s.Token(context.Background()); tok != "tok-2" {
		t.Errorf("token after Forget = %q", tok)
	}
}

func TestConcurrentCallersShareOneGrant(t *testing.T) {
	i := newIssuer(t)
	s := sourceFor(i)
	var wg sync.WaitGroup
	for n := 0; n < 20; n++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := s.Token(context.Background()); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if got := i.calls.Load(); got != 1 {
		t.Errorf("issuer called %d times for a cold start, want 1", got)
	}
}

func TestFailureIsNotCachedAndNeverQuotesTheBody(t *testing.T) {
	i := newIssuer(t)
	i.status = http.StatusUnauthorized
	s := sourceFor(i)
	_, err := s.Token(context.Background())
	if err == nil {
		t.Fatal("a 401 from the issuer gave a token")
	}
	if got := err.Error(); containsAny(got, "secret quoted back", "s3cret") {
		t.Errorf("error repeats the issuer's body or the secret: %q", got)
	}
	i.status = http.StatusOK
	if tok, err := s.Token(context.Background()); err != nil || tok == "" {
		t.Errorf("failure was cached: %q, %v", tok, err)
	}
}

func containsAny(s string, parts ...string) bool {
	for _, p := range parts {
		if strings.Contains(s, p) {
			return true
		}
	}
	return false
}

func TestAnswerWithoutLifetimeIsRefused(t *testing.T) {
	i := newIssuer(t)
	i.expiresIn = 0
	if _, err := sourceFor(i).Token(context.Background()); err == nil {
		t.Error("a token with no expires_in was accepted")
	}
}

func TestShortLifetimeIsHalved(t *testing.T) {
	if d, ok := lifetimeOf(30); !ok || d != 15*time.Second {
		t.Errorf("lifetimeOf(30) = %v, %v", d, ok)
	}
	if d, ok := lifetimeOf(300); !ok || d != 240*time.Second {
		t.Errorf("lifetimeOf(300) = %v, %v", d, ok)
	}
}

func TestConfigFrom(t *testing.T) {
	t.Setenv("SVC_TOKEN_SECRET", "abc")
	good := map[string]string{"tokenUrl": "http://kc:8080/realms/r/protocol/openid-connect/token", "clientId": "exchange-adapter", "clientSecretEnv": "SVC_TOKEN_SECRET"}
	cfg, err := ConfigFrom(good)
	if err != nil || cfg.ClientSecret != "abc" || cfg.ClientID != "exchange-adapter" {
		t.Fatalf("ConfigFrom = %+v, %v", cfg, err)
	}
	for _, drop := range []string{"tokenUrl", "clientId", "clientSecretEnv"} {
		bad := map[string]string{}
		for k, v := range good {
			if k != drop {
				bad[k] = v
			}
		}
		if _, err := ConfigFrom(bad); err == nil {
			t.Errorf("missing %s accepted", drop)
		}
	}
	bad := map[string]string{"tokenUrl": "not-an-address", "clientId": "x", "clientSecretEnv": "SVC_TOKEN_SECRET"}
	if _, err := ConfigFrom(bad); err == nil {
		t.Error("tokenUrl that is not an address accepted")
	}
	bad = map[string]string{"tokenUrl": good["tokenUrl"], "clientId": "x", "clientSecretEnv": "SVC_TOKEN_UNSET"}
	if _, err := ConfigFrom(bad); err == nil {
		t.Error("empty secret variable accepted")
	}
}
