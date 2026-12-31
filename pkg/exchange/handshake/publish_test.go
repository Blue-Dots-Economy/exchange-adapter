package handshake

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// publisherOf gives exchange x a Publisher writing to a temporary directory.
func publisherOf(t *testing.T, x *exchange) string {
	t.Helper()
	dir := t.TempDir()
	x.svc.Publisher = &Publisher{Name: "Exchange " + x.id, Dir: dir}
	return dir
}

func TestPublishRegistersAndSigns(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	dir := publisherOf(t, w.a)
	w.a.registry.entries = map[string][]Record{} // nothing registered yet

	before, err := w.a.svc.Self(ctx)
	if err != nil || before.Registered || before.Published {
		t.Fatalf("self before publish: %+v %v", before, err)
	}
	got, err := w.a.svc.Publish(ctx, "admin@a.test", 3600)
	if err != nil {
		t.Fatalf("publish: %v", err)
	}
	if !got.Registered || !got.Published || got.Revision != 1 || got.ProjectionTTL != 3600 || got.Fingerprint == "" {
		t.Fatalf("self after publish: %+v", got)
	}
	if len(got.SchemaPacks) != 2 {
		t.Fatalf("advertised packs: %v", got.SchemaPacks)
	}

	// Registered as register does: the key under the kid, schema rows active.
	e := w.a.registry.participant("a.test")
	if e == nil || asRecord(e["keys"].([]any)[0])["osid"] != w.a.kid || e["name"] != "Exchange a.test" {
		t.Fatalf("own entry: %+v", e)
	}
	rows := w.a.registry.all(entitySchemaRegistry)
	if len(rows) != 2 || rows[0]["status"] != statusActive || !strings.HasPrefix(rows[0]["capabilityCode"].(string), capabilityPrefix) {
		t.Fatalf("schema rows: %+v", rows)
	}

	// The documents verify as a peer checks them.
	d, _ := readJSONFile(filepath.Join(dir, ".well-known", "exchange"))
	jwks, _ := readJSONFile(filepath.Join(dir, ".well-known", "jwks.json"))
	keys, err := ValidateKeyset(jwks)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(d, keys); err != nil {
		t.Fatalf("published descriptor does not verify: %v", err)
	}
	if err := ValidateDescriptor(d, time.Now()); err != nil {
		t.Fatalf("published descriptor is not valid: %v", err)
	}
	if !ed25519.PublicKey(keys[w.a.kid]).Equal(w.a.pub) {
		t.Fatal("jwks does not hold the exchange's key")
	}
	for _, f := range []string{"schemas/bluedots/jobs/job_posting_2.0/attributes.yaml", "schemas/bluedots/jobs/profile_1.0/context.jsonld"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			t.Errorf("%s not written: %v", f, err)
		}
	}
	ev, _ := w.a.svc.Events(ctx, "a.test")
	if len(ev) != 1 || ev[0].Action != "publish" || ev[0].Actor != "admin@a.test" || ev[0].Result != "ok" {
		t.Fatalf("publish not recorded: %+v", ev)
	}

	// Again: the next revision; the entry is not created twice.
	got, err = w.a.svc.Publish(ctx, "admin@a.test", 0)
	if err != nil || got.Revision != 2 || got.ProjectionTTL != defaultProjectionTTL {
		t.Fatalf("second publish: %+v %v", got, err)
	}
	if n := len(w.a.registry.all(entityParticipant)); n != 1 {
		t.Fatalf("%d own entries, want 1", n)
	}
}

// The descriptor lists each served schema with the SHA-256 of the exact bytes
// written, and a schema-packs.json left by an earlier publish is removed.
func TestPublishListsSchemasWithTheirHashes(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	dir := publisherOf(t, w.a)
	w.a.registry.entries = map[string][]Record{}
	stale := filepath.Join(dir, ".well-known", "schema-packs.json")
	if err := os.MkdirAll(filepath.Dir(stale), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(stale, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := w.a.svc.Publish(ctx, "admin", 0); err != nil {
		t.Fatal(err)
	}
	d, _ := readJSONFile(filepath.Join(dir, ".well-known", "exchange"))
	if _, ok := d["schemaPacks"]; ok {
		t.Fatal("descriptor still carries schemaPacks")
	}
	listed, err := ValidateSchemas(d["schemas"], "a.test")
	if err != nil || len(listed) != 2 {
		t.Fatalf("schemas: %+v %v", listed, err)
	}
	for _, e := range listed {
		raw, err := os.ReadFile(filepath.Join(dir, strings.TrimPrefix(e.URL, "https://a.test/")))
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(raw)
		if e.SHA256 != hex.EncodeToString(sum[:]) || !strings.Contains(e.URL, "/"+e.ItemType+"/") {
			t.Fatalf("%s listed as %+v, file hash %x", e.URL, e, sum)
		}
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatalf("schema-packs.json not removed: %v", err)
	}
}

// Self says what Publish would change: a schema signals now serves that is
// not listed, one listed it no longer serves, one whose content changed.
func TestSelfListsWhatPublishWouldChange(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	publisherOf(t, w.a)
	w.a.registry.entries = map[string][]Record{}
	if v, err := w.a.svc.Self(ctx); err != nil || v.Published || v.ChangesKnown {
		t.Fatalf("before publish: %+v %v", v, err)
	}
	if _, err := w.a.svc.Publish(ctx, "admin", 0); err != nil {
		t.Fatal(err)
	}
	v, err := w.a.svc.Self(ctx)
	if err != nil || !v.ChangesKnown || len(v.Unpublished) != 0 {
		t.Fatalf("just published: %+v %v", v, err)
	}
	w.a.signals.body = map[string]map[string]any{"job_posting_2.0": {"title": "job_posting_2.0", "x": true}}
	w.a.signals.unserved = map[string]bool{"profile_1.0": true}
	w.a.signals.schemas = append(w.a.signals.schemas, "skill_1.0")
	v, err = w.a.svc.Self(ctx)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, c := range v.Unpublished {
		got[c.ItemType] = c.Change
	}
	want := map[string]string{"job_posting_2.0": "changed", "profile_1.0": "removed", "skill_1.0": "added"}
	if !v.ChangesKnown || len(got) != 3 || got["job_posting_2.0"] != want["job_posting_2.0"] ||
		got["profile_1.0"] != want["profile_1.0"] || got["skill_1.0"] != want["skill_1.0"] {
		t.Fatalf("unpublished: %+v", v.Unpublished)
	}
	if _, err := w.a.svc.Publish(ctx, "admin", 0); err != nil {
		t.Fatal(err)
	}
	if v, _ = w.a.svc.Self(ctx); len(v.Unpublished) != 0 {
		t.Fatalf("after publishing them: %+v", v.Unpublished)
	}
}

func TestPublishFollowsServedSchemas(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	publisherOf(t, w.a)
	w.a.registry.entries = map[string][]Record{}
	if _, err := w.a.svc.Publish(ctx, "admin", 0); err != nil {
		t.Fatal(err)
	}
	w.a.signals.unserved = map[string]bool{"profile_1.0": true}
	got, err := w.a.svc.Publish(ctx, "admin", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.SchemaPacks) != 1 || !strings.Contains(got.SchemaPacks[0], "job_posting_2.0") {
		t.Fatalf("an unserved schema is still advertised: %v", got.SchemaPacks)
	}
	inactive := 0
	for _, r := range w.a.registry.all(entitySchemaRegistry) {
		if r["status"] == statusInactive {
			inactive++
		}
	}
	if inactive != 1 {
		t.Fatalf("%d inactive rows, want 1", inactive)
	}
	w.a.signals.unserved = map[string]bool{"profile_1.0": true, "job_posting_2.0": true}
	if _, err := w.a.svc.Publish(ctx, "admin", 0); err == nil || !strings.Contains(err.Error(), "serves no item schemas") {
		t.Fatalf("published with nothing served: %v", err)
	}
}

func TestPublishRefuses(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	if _, err := w.a.svc.Self(ctx); statusOf(err) != http.StatusNotFound {
		t.Fatalf("self without a publisher: %v", err)
	}
	publisherOf(t, w.a)
	if _, err := w.a.svc.Publish(ctx, "admin", -1); statusOf(err) != http.StatusBadRequest {
		t.Fatalf("negative ttl: %v", err)
	}
	// The registry already holds another key for this exchange.
	w.a.registry.entries = map[string][]Record{}
	other := ed25519.NewKeyFromSeed(make([]byte, 32)).Public().(ed25519.PublicKey)
	_ = w.a.svc.Registry.Create(ctx, entityParticipant, Record{"participantId": "a.test", "name": "A", "type": "node",
		"status": "active", "role": []any{"network"}, "baseUrl": "https://a.test",
		"keys": []any{Record{"osid": strings.TrimPrefix(w.a.kid, "1-"), "alg": "ed25519", "status": "active",
			"key": base64.StdEncoding.EncodeToString(other)}}})
	if _, err := w.a.svc.Publish(ctx, "admin", 0); err == nil {
		t.Fatal("published with a key the registry does not hold")
	}
	ev, _ := w.a.svc.Events(ctx, "a.test")
	if len(ev) == 0 || ev[0].Action != "publish" || ev[0].Result != "error" {
		t.Fatalf("failed publish not recorded: %+v", ev)
	}
}

func TestPublishRoutes(t *testing.T) {
	w := newWorld(t)
	publisherOf(t, w.a)
	w.a.registry.entries = map[string][]Record{}
	m := newTokenMaker(t)
	api := m.auth.Middleware(OperatorRoutes(w.a.svc, "/exchange/v1/operator/"))
	call := func(method, path, body string) int {
		r := httptest.NewRequest(method, "/exchange/v1/operator"+path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+m.token(t, nil))
		rec := httptest.NewRecorder()
		api.ServeHTTP(rec, r)
		return rec.Code
	}
	if c := call(http.MethodPost, "/self/publish", `{"projectionTtl":3600}`); c != http.StatusOK {
		t.Fatalf("publish route: %d", c)
	}
	if c := call(http.MethodGet, "/self", ""); c != http.StatusOK {
		t.Fatalf("self route: %d", c)
	}
	if c := call(http.MethodPost, "/self/publish", `{"projectionTtl":"x"}`); c != http.StatusBadRequest {
		t.Fatalf("bad body: %d", c)
	}
}

func TestNewPublisher(t *testing.T) {
	if newPublisher(map[string]string{}) != nil {
		t.Fatal("a publisher without publishDir")
	}
	p := newPublisher(map[string]string{"publishDir": "/srv/pub", "operatingProfile": " BlueDots/v0.1 , X ", "name": "A"})
	if p == nil || len(p.OperatingProfile) != 2 || p.OperatingProfile[1] != "X" || p.Name != "A" {
		t.Fatalf("publisher: %+v", p)
	}
}
