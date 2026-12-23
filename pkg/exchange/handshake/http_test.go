package handshake

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jwt"
)

const testIssuer = "http://keycloak.test/realms/bluedots"

type tokenMaker struct {
	key  jwk.Key
	auth *OperatorAuth
}

func newTokenMaker(t *testing.T) *tokenMaker {
	t.Helper()
	raw, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	priv, err := jwk.Import(raw)
	if err != nil {
		t.Fatal(err)
	}
	_ = priv.Set(jwk.KeyIDKey, "k1")
	_ = priv.Set(jwk.AlgorithmKey, jwa.RS256())
	pub, err := priv.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	set := jwk.NewSet()
	_ = set.AddKey(pub)
	return &tokenMaker{key: priv, auth: &OperatorAuth{
		Issuer: testIssuer, JWKSURL: "http://keycloak/certs", ClientIDs: []string{"aggregator-dpg"},
		Fetch: func(context.Context, string) (jwk.Set, error) { return set, nil },
	}}
}

func (m *tokenMaker) token(t *testing.T, mutate func(jwt.Token)) string {
	t.Helper()
	tok := jwt.New()
	_ = tok.Set(jwt.IssuerKey, testIssuer)
	_ = tok.Set(jwt.SubjectKey, "user-1")
	_ = tok.Set(jwt.ExpirationKey, time.Now().Add(5*time.Minute))
	_ = tok.Set("azp", "aggregator-dpg")
	_ = tok.Set("preferred_username", "service-account-aggregator-dpg")
	if mutate != nil {
		mutate(tok)
	}
	signed, err := jwt.Sign(tok, jwt.WithKey(jwa.RS256(), m.key))
	if err != nil {
		t.Fatal(err)
	}
	return string(signed)
}

func TestOperatorAuth(t *testing.T) {
	m := newTokenMaker(t)
	var seen string
	h := m.auth.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { seen = Actor(r.Context()) }))
	call := func(bearer, actor string) int {
		r := httptest.NewRequest(http.MethodGet, "/exchange/v1/operator/exchanges", nil)
		if bearer != "" {
			r.Header.Set("Authorization", "Bearer "+bearer)
		}
		if actor != "" {
			r.Header.Set(ActorHeader, actor)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec.Code
	}
	noAzp := func(tok jwt.Token) {
		_ = tok.Remove("azp")
		_ = tok.Set("client_id", "aggregator-dpg")
	}
	cases := map[string]struct {
		bearer string
		want   int
	}{
		"no token":          {"", http.StatusUnauthorized},
		"garbage":           {"abc.def.ghi", http.StatusUnauthorized},
		"other issuer":      {m.token(t, func(tok jwt.Token) { _ = tok.Set(jwt.IssuerKey, "http://evil/realms/x") }), http.StatusUnauthorized},
		"expired":           {m.token(t, func(tok jwt.Token) { _ = tok.Set(jwt.ExpirationKey, time.Now().Add(-time.Hour)) }), http.StatusUnauthorized},
		"other client":      {m.token(t, func(tok jwt.Token) { _ = tok.Set("azp", "signals-ui") }), http.StatusForbidden},
		"user token":        {m.token(t, func(tok jwt.Token) { _ = tok.Set("azp", "aggregator-portal") }), http.StatusForbidden},
		"allowed client":    {m.token(t, nil), http.StatusOK},
		"client_id, no azp": {m.token(t, noAzp), http.StatusOK},
	}
	for name, c := range cases {
		if got := call(c.bearer, ""); got != c.want {
			t.Errorf("%s: got %d, want %d", name, got, c.want)
		}
	}
	// A token signed by another key.
	other := newTokenMaker(t)
	if got := call(other.token(t, nil), ""); got != http.StatusUnauthorized {
		t.Errorf("foreign key: got %d", got)
	}
	// The actor: the header, else the client.
	for actor, want := range map[string]string{
		"admin@a.test":           "admin@a.test",
		"":                       "aggregator-dpg",
		"a\r\nb":                 "aggregator-dpg",
		strings.Repeat("x", 300): "aggregator-dpg",
	} {
		seen = ""
		if got := call(m.token(t, nil), actor); got != http.StatusOK || seen != want {
			t.Errorf("actor %q: got %d, recorded %q, want %q", actor, got, seen, want)
		}
	}
}

func TestOperatorRoutesEndToEnd(t *testing.T) {
	w := newWorld(t)
	m := newTokenMaker(t)
	api := m.auth.Middleware(OperatorRoutes(w.a.svc, "/exchange/v1/operator/"))
	apiB := m.auth.Middleware(OperatorRoutes(w.b.svc, "/exchange/v1/operator/"))
	tok := m.token(t, nil)
	call := func(h http.Handler, method, path, body string) (int, map[string]any, []any) {
		r := httptest.NewRequest(method, "/exchange/v1/operator"+path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+tok)
		r.Header.Set(ActorHeader, "admin@exchange.test")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		var obj map[string]any
		var list []any
		raw := rec.Body.Bytes()
		if json.Unmarshal(raw, &obj) != nil {
			_ = json.Unmarshal(raw, &list)
		}
		return rec.Code, obj, list
	}
	code, obj, _ := call(api, "POST", "/exchanges/preview", `{"domain":"b.test"}`)
	if code != 200 || obj["id"] != "b.test" {
		t.Fatalf("preview: %d %v", code, obj)
	}
	code, obj, _ = call(api, "POST", "/exchanges", `{"domain":"b.test","schemaPacks":["`+pack("b.test", "job_posting_2.0")+`"]}`)
	if code != 201 || obj["state"] != statePending {
		t.Fatalf("connect: %d %v", code, obj)
	}
	id := obj["requestId"].(string)
	code, _, list := call(apiB, "GET", "/requests?direction=incoming&state=pending", "")
	if code != 200 || len(list) != 1 {
		t.Fatalf("B's pending requests: %d %v", code, list)
	}
	code, obj, _ = call(apiB, "POST", "/requests/"+id+"/approve", `{}`)
	if code != 200 || obj["state"] != stateGranted {
		t.Fatalf("approve: %d %v", code, obj)
	}
	code, _, list = call(api, "GET", "/exchanges", "")
	if code != 200 || len(list) != 1 || list[0].(map[string]any)["status"] != statusActive {
		t.Fatalf("A's exchanges: %d %v", code, list)
	}
	if code, obj, _ = call(api, "POST", "/exchanges/b.test/suspend", ""); code != 200 || obj["status"] != statusSuspended {
		t.Fatalf("suspend: %d %v", code, obj)
	}
	if code, obj, _ = call(api, "POST", "/exchanges/b.test/suspend", ""); code != 409 || obj["error"] != "CONFLICT" {
		t.Fatalf("suspend again: %d %v", code, obj)
	}
	if code, _, _ = call(api, "POST", "/exchanges/b.test/resume", ""); code != 200 {
		t.Fatalf("resume: %d", code)
	}
	if code, _, list = call(api, "GET", "/events?exchangeId=b.test", ""); code != 200 || len(list) != 4 {
		t.Fatalf("events: %d %v", code, list)
	}
	if actor := list[0].(map[string]any)["actor"]; actor != "admin@exchange.test" {
		t.Fatalf("event actor %v, want the x-exchange-actor value", actor)
	}
	if code, _, _ = call(api, "DELETE", "/exchanges/b.test", ""); code != 200 {
		t.Fatalf("remove: %d", code)
	}
	if code, obj, _ = call(api, "GET", "/exchanges/b.test", ""); code != 404 {
		t.Fatalf("removed exchange: %d %v", code, obj)
	}
	if code, _, _ = call(api, "POST", "/exchanges", `{"bogus":1}`); code != 400 {
		t.Fatalf("unknown field: %d", code)
	}
	if code, _, _ = call(api, "GET", "/nothing", ""); code != 404 {
		t.Fatalf("unknown path: %d", code)
	}
}

func TestHandshakeRoutesRefuseGet(t *testing.T) {
	w := newWorld(t)
	h := HandshakeRoutes(w.a.svc, "/exchange/v1/handshake/")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/exchange/v1/handshake/request", nil))
	if rec.Code == http.StatusAccepted || rec.Code == http.StatusOK {
		t.Fatalf("GET accepted: %d", rec.Code)
	}
}

// A caller that disconnects must not leave a change half made or unrecorded:
// mutating calls run to the end, and the change is recorded.
func TestOperatorChangeOutlivesTheCaller(t *testing.T) {
	w := handshaken(t)
	m := newTokenMaker(t)
	api := m.auth.Middleware(OperatorRoutes(w.a.svc, "/exchange/v1/operator/"))
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // the caller has gone before the Adapter starts
	r := httptest.NewRequest(http.MethodDelete, "/exchange/v1/operator/exchanges/b.test", nil).WithContext(ctx)
	r.Header.Set("Authorization", "Bearer "+m.token(t, nil))
	r.Header.Set(ActorHeader, "admin@exchange.test")
	api.ServeHTTP(httptest.NewRecorder(), r)
	if w.a.registry.participant("b.test") != nil {
		t.Fatal("remove did not complete after the caller left")
	}
	ev, err := w.a.svc.Events(context.Background(), "b.test")
	if err != nil || len(ev) == 0 || ev[0].Action != "remove" || ev[0].Actor != "admin@exchange.test" {
		t.Fatalf("remove not recorded: %+v %v", ev, err)
	}
}
