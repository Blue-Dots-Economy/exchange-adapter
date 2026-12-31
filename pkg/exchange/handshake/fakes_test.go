package handshake

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/beckn-one/beckn-onix/pkg/model"
	"github.com/beckn-one/beckn-onix/pkg/plugin/implementation/exchangeenvelope"
)

// fakeRegistry is an in-memory Sunbird RC: search by eq on top-level fields,
// create assigning osids (prefixing a supplied nested osid with "1-", as
// Sunbird does), update merging top-level fields, delete.
type fakeRegistry struct {
	mu      sync.Mutex
	entries map[string][]Record
	failOn  string // "<METHOD> <entity>" to answer UNSUCCESSFUL
}

func newFakeRegistry() *fakeRegistry { return &fakeRegistry{entries: map[string][]Record{}} }

func clone(v any) Record {
	raw, _ := json.Marshal(v)
	var out Record
	_ = json.Unmarshal(raw, &out)
	return out
}

func (f *fakeRegistry) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	path := strings.TrimPrefix(r.URL.Path, "/api/v1/")
	parts := strings.Split(path, "/")
	entity := parts[0]
	ok := func() {
		_ = json.NewEncoder(w).Encode(map[string]any{"params": map[string]any{"status": "SUCCESSFUL"}})
	}
	if f.failOn == r.Method+" "+entity {
		_ = json.NewEncoder(w).Encode(map[string]any{"params": map[string]any{"status": "UNSUCCESSFUL", "errmsg": "forced"}})
		return
	}
	var body Record
	_ = json.NewDecoder(r.Body).Decode(&body)
	switch {
	case r.Method == http.MethodPost && len(parts) == 2 && parts[1] == "search":
		filters := asRecord(body["filters"])
		out := []Record{}
		for _, e := range f.entries[entity] {
			match := true
			for k, v := range filters {
				if e[k] != asRecord(v)["eq"] {
					match = false
				}
			}
			if match {
				out = append(out, clone(e))
			}
		}
		_ = json.NewEncoder(w).Encode(out)
	case r.Method == http.MethodPost && len(parts) == 1:
		e := clone(body)
		e["osid"] = "1-" + uuid.NewString()
		if keys, ok := e["keys"].([]any); ok {
			for _, k := range keys {
				m := asRecord(k)
				if id, ok := m["osid"].(string); ok {
					m["osid"] = "1-" + id
				} else {
					m["osid"] = "1-" + uuid.NewString()
				}
			}
		}
		f.entries[entity] = append(f.entries[entity], e)
		ok()
	case r.Method == http.MethodPut && len(parts) == 2:
		for _, e := range f.entries[entity] {
			if e["osid"] == parts[1] {
				for k, v := range clone(body) {
					e[k] = v
				}
				ok()
				return
			}
		}
		http.Error(w, "not found", http.StatusNotFound)
	case r.Method == http.MethodDelete && len(parts) == 2:
		list := f.entries[entity]
		for i, e := range list {
			if e["osid"] == parts[1] {
				f.entries[entity] = append(list[:i], list[i+1:]...)
				ok()
				return
			}
		}
		http.Error(w, "not found", http.StatusNotFound)
	default:
		http.Error(w, "unexpected", http.StatusBadRequest)
	}
}

func (f *fakeRegistry) all(entity string) []Record {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := []Record{}
	for _, e := range f.entries[entity] {
		out = append(out, clone(e))
	}
	return out
}

func (f *fakeRegistry) participant(id string) Record {
	for _, e := range f.all(entityParticipant) {
		if e["participantId"] == id {
			return e
		}
	}
	return nil
}

// fakeSignals answers the item schemas and the purge of one exchange.
type fakeSignals struct {
	mu       sync.Mutex
	purged   []string
	gated    bool
	schemas  []string                  // item types in network bluedots, domain jobs
	unserved map[string]bool           // item types signals does not serve
	body     map[string]map[string]any // the schema document of an item type; default {"title": <type>}
}

func (f *fakeSignals) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Method == http.MethodGet && r.URL.Path == "/api/v1/network/schemas" {
		body := []any{map[string]any{"kind": "network_config", "network": "bluedots",
			"schema": map[string]any{"domains": []any{map[string]any{"id": "jobs", "guardian_consent_required": f.gated}}}}}
		for _, t := range f.schemas {
			doc := map[string]any{"title": t}
			if b, ok := f.body[t]; ok {
				doc = b
			}
			body = append(body, map[string]any{"kind": "domain_item_schema", "network": "bluedots", "domain": "jobs",
				"item_type": t, "schema": doc, "served": !f.unserved[t]})
		}
		_ = json.NewEncoder(w).Encode(body)
		return
	}
	if r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/v1/exchanges/") {
		f.purged = append(f.purged, strings.Split(r.URL.Path, "/")[3])
		_ = json.NewEncoder(w).Encode(map[string]any{"deleted": 2})
		return
	}
	http.Error(w, "unexpected", http.StatusBadRequest)
}

type fakeKeys struct{ seed, kid, pub, encr string }

func (k fakeKeys) Keyset(context.Context, string) (*model.Keyset, error) {
	return &model.Keyset{SigningPrivate: k.seed, UniqueKeyID: k.kid, SigningPublic: k.pub, EncrPublic: k.encr}, nil
}

// router sends each request to the handler for its host, without a network.
type router struct {
	mu    sync.Mutex
	hosts map[string]http.Handler
	down  map[string]bool
}

func (rt *router) RoundTrip(req *http.Request) (*http.Response, error) {
	// As a real transport: a cancelled request is not sent.
	if err := req.Context().Err(); err != nil {
		return nil, err
	}
	rt.mu.Lock()
	h, ok := rt.hosts[req.URL.Host]
	down := rt.down[req.URL.Host]
	rt.mu.Unlock()
	if !ok || down {
		return nil, fmt.Errorf("dial %s: connection refused", req.URL.Host)
	}
	rec := httptest.NewRecorder()
	if req.Body == nil {
		req.Body = io.NopCloser(strings.NewReader(""))
	}
	h.ServeHTTP(rec, req)
	return rec.Result(), nil
}

// exchange is one fake exchange: its published documents, its registry, its
// signals and a Service, reachable through the shared router.
type exchange struct {
	id       string
	seed     string
	kid      string
	pub      ed25519.PublicKey
	registry *fakeRegistry
	signals  *fakeSignals
	svc      *Service
	gated    []string
	packs    []string
	status   string
	encr     string // base64 X25519 public key it publishes (C121), "" for none
	// files are the schema files it serves, by pack URL; default {"title": <type>}.
	files map[string][]byte
	// served replaces a file's bytes after its hash is listed: a file that is
	// not the one signed.
	served map[string][]byte
}

// schemaFile is the bytes of a pack's schema file.
func (x *exchange) schemaFile(p string) []byte {
	if b, ok := x.files[p]; ok {
		return b
	}
	scope, _ := packScope(p)
	return []byte(`{"title":"` + scope[2] + `"}` + "\n")
}

func (x *exchange) descriptor(t *testing.T) []byte {
	d := map[string]any{
		"version": "1.0", "networkId": x.id, "name": "Exchange " + x.id, "operator": map[string]any{"name": "Operator"},
		"revision": json.Number("1"), "status": x.status, "issuedAt": "2026-12-01T00:00:00Z",
		"operatingProfile": []any{"BlueDots/v0.1"},
		"schemas":          x.schemaList(),
		"services":         map[string]any{"discovery": "https://" + x.id + "/discover"},
	}
	if x.gated != nil {
		d["ageGatedDomains"] = anyList(x.gated)
	}
	signed, err := Sign(d, x.seed, x.kid)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(signed)
	return raw
}

func (x *exchange) handler(t *testing.T) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/exchange", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(x.descriptor(t)) })
	mux.HandleFunc("GET /.well-known/jwks.json", func(w http.ResponseWriter, r *http.Request) {
		keys := []any{map[string]any{
			"kty": "OKP", "crv": "Ed25519", "kid": x.kid, "x": base64.RawURLEncoding.EncodeToString(x.pub)}}
		if raw, err := base64.StdEncoding.DecodeString(x.encr); err == nil && len(raw) == 32 {
			keys = append(keys, map[string]any{"kty": "OKP", "crv": "X25519", "use": "enc",
				"kid": exchangeenvelope.KeyID(raw), "x": base64.RawURLEncoding.EncodeToString(raw)})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": keys})
	})
	mux.HandleFunc("GET /schemas/", func(w http.ResponseWriter, r *http.Request) {
		u := "https://" + x.id + r.URL.Path
		if b, ok := x.served[u]; ok {
			_, _ = w.Write(b)
			return
		}
		_, _ = w.Write(x.schemaFile(u))
	})
	mux.Handle("/exchange/v1/handshake/", HandshakeRoutes(x.svc, "/exchange/v1/handshake/"))
	return mux
}

// schemaList is the descriptor's schemas[] for x.packs, each with its file's hash.
func (x *exchange) schemaList() []any {
	out := []any{}
	for _, p := range x.packs {
		scope, _ := packScope(p)
		sum := sha256.Sum256(x.schemaFile(p))
		out = append(out, map[string]any{"itemType": scope[2], "url": p, "sha256": hex.EncodeToString(sum[:])})
	}
	return out
}

func pack(id, itemType string) string {
	return "https://" + id + "/schemas/bluedots/jobs/" + itemType + "/attributes.yaml"
}

// world is two exchanges, a.test and b.test, able to reach each other.
type world struct {
	rt   *router
	a, b *exchange
	now  time.Time
}

// clock is the time the services see: it moves on a millisecond per reading,
// so the events it stamps keep their order.
func (w *world) clock() time.Time {
	w.now = w.now.Add(time.Millisecond)
	return w.now
}

func newExchange(t *testing.T, rt *router, w *world, id string, n byte) *exchange {
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = n
	}
	priv := ed25519.NewKeyFromSeed(seed)
	x := &exchange{
		id: id, seed: base64.StdEncoding.EncodeToString(seed), kid: fmt.Sprintf("1-%08d-0000-4000-8000-000000000000", n),
		pub: priv.Public().(ed25519.PublicKey), registry: newFakeRegistry(),
		signals: &fakeSignals{schemas: []string{"job_posting_2.0", "profile_1.0"}},
		packs:   []string{pack(id, "job_posting_2.0"), pack(id, "profile_1.0")}, status: "Active",
	}
	client := &http.Client{Transport: rt}
	x.svc = &Service{
		ExchangeID: id,
		Registry:   &Registry{URL: "http://registry-" + id, Client: client},
		Fetcher:    &Fetcher{Client: client, Now: func() time.Time { return w.now }},
		Signals:    &Signals{APIURL: "http://signals-" + id, SearchURL: "http://search-" + id, Client: client},
		Keys:       fakeKeys{seed: x.seed, kid: x.kid, pub: base64.StdEncoding.EncodeToString(x.pub), encr: x.encr},
		Sender:     client,
		Now:        w.clock,
	}
	rt.hosts[id] = x.handler(t)
	rt.hosts["registry-"+id] = x.registry
	rt.hosts["signals-"+id] = x.signals
	rt.hosts["search-"+id] = x.signals
	return x
}

func newWorld(t *testing.T) *world {
	w := &world{rt: &router{hosts: map[string]http.Handler{}, down: map[string]bool{}},
		now: time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)}
	w.a = newExchange(t, w.rt, w, "a.test", 1)
	w.b = newExchange(t, w.rt, w, "b.test", 2)
	return w
}

func jsonText(v any) ([]byte, error) { return json.Marshal(v) }
