package handshake

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestParseMessageRefuses(t *testing.T) {
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	good := func() map[string]any {
		return map[string]any{
			"version": "1.0", "type": "grant", "requestId": "00000000-0000-4000-8000-000000000000",
			"from": "b.test", "to": "a.test", "schemaPacks": []any{pack("b.test", "job_posting_2.0")},
			"decision": "granted", "issuedAt": "2026-12-22T10:00:00Z", "expiresAt": "2026-12-23T10:00:00Z",
		}
	}
	if _, err := parseMessage(good(), typeGrant, now); err != nil {
		t.Fatalf("good grant refused: %v", err)
	}
	cases := map[string]func(m map[string]any){
		"version":          func(m map[string]any) { m["version"] = "2.0" },
		"type":             func(m map[string]any) { m["type"] = "request" },
		"request id":       func(m map[string]any) { m["requestId"] = "x" },
		"from":             func(m map[string]any) { m["from"] = "Not A Domain" },
		"packs":            func(m map[string]any) { m["schemaPacks"] = []any{"http://x"} },
		"issued":           func(m map[string]any) { m["issuedAt"] = "yesterday" },
		"expires":          func(m map[string]any) { m["expiresAt"] = 5 },
		"future":           func(m map[string]any) { m["issuedAt"] = "2026-12-22T11:00:00Z" },
		"decision":         func(m map[string]any) { m["decision"] = "maybe" },
		"grant no packs":   func(m map[string]any) { m["schemaPacks"] = []any{} },
		"denial with pack": func(m map[string]any) { m["decision"] = "denied" },
	}
	for name, mutate := range cases {
		m := good()
		mutate(m)
		if _, err := parseMessage(m, typeGrant, now); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	req := good()
	req["type"], req["schemaPacks"] = "request", []any{}
	if _, err := parseMessage(req, typeRequest, now); err == nil {
		t.Error("request without packs accepted")
	}
}

func TestRegistryErrors(t *testing.T) {
	status, body := http.StatusOK, `{"params":{"status":"UNSUCCESSFUL","errmsg":"duplicate"}}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()
	r := &Registry{URL: srv.URL}
	ctx := context.Background()
	if err := r.Create(ctx, "X", Record{}); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Errorf("unsuccessful write: %v", err)
	}
	if err := r.Update(ctx, "X", Record{"a": 1}); err == nil || !strings.Contains(err.Error(), "no osid") {
		t.Errorf("update without osid: %v", err)
	}
	status, body = http.StatusInternalServerError, "down"
	if err := r.Delete(ctx, "X", "1-x"); err == nil || !strings.Contains(err.Error(), "500") {
		t.Errorf("server error: %v", err)
	}
	status, body = http.StatusOK, `[{"id":"1"}]`
	if rows, err := r.Search(ctx, "X", nil); err != nil || len(rows) != 1 {
		t.Errorf("bare list answer: %v %v", rows, err)
	}
	body = `{"data":[{"id":"1"},{"id":"2"}]}`
	if rows, err := r.Search(ctx, "X", nil); err != nil || len(rows) != 2 {
		t.Errorf("wrapped answer: %v %v", rows, err)
	}
	body = `"nonsense"`
	if _, err := r.Search(ctx, "X", nil); err == nil {
		t.Error("unreadable answer accepted")
	}
	if _, err := (&Registry{URL: "http://127.0.0.1:1"}).Search(ctx, "X", nil); err == nil {
		t.Error("unreachable registry accepted")
	}
}

// staticToken is a token source that holds one value.
type staticToken string

func (t staticToken) Bearer(context.Context) (string, error) { return "Bearer " + string(t), nil }
func (t staticToken) Forget()                                {}

func TestSignalsErrors(t *testing.T) {
	status, body := http.StatusOK, `{}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete && r.Header.Get("Authorization") != "Bearer tok" {
			http.Error(w, "no key", http.StatusUnauthorized)
			return
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()
	s := &Signals{APIURL: srv.URL, SearchURL: srv.URL, SearchToken: staticToken("tok")}
	ctx := context.Background()
	if _, err := s.Purge(ctx, "b.test"); err == nil || !strings.Contains(err.Error(), "did not answer as signals-search") {
		t.Errorf("purge answer without deleted: %v", err)
	}
	if _, err := (&Signals{SearchURL: srv.URL}).Purge(ctx, "b.test"); err == nil {
		t.Error("purge refused for a missing key passed")
	}
	if _, err := s.ItemSchemas(ctx); err == nil {
		t.Error("schemas answer that is not a list accepted")
	}
	body = `[{"kind":"domain_item_schema","network":"bad name","domain":"d","item_type":"t","schema":{}}]`
	if _, err := s.ItemSchemas(ctx); err == nil {
		t.Error("item schema that cannot be a path accepted")
	}
	body = `[{"kind":"domain_item_schema","network":"n","domain":"d","item_type":"t_1.0","schema":{}}]`
	got, err := s.ItemSchemas(ctx)
	if err != nil || len(got) != 1 || !got[0].AgeGated {
		t.Errorf("domain without config should be age-gated: %+v %v", got, err)
	}
	status = http.StatusInternalServerError
	if _, err := s.ItemSchemas(ctx); err == nil {
		t.Error("signals 500 accepted")
	}
	raw, _ := json.Marshal(map[string]int{"deleted": 3})
	status, body = http.StatusOK, string(raw)
	if n, err := s.Purge(ctx, "b.test"); err != nil || n != 3 {
		t.Errorf("purge: %d %v", n, err)
	}
}

func TestPackScope(t *testing.T) {
	if s, ok := packScope(pack("b.test", "job_posting_2.0")); !ok || s != [3]string{"bluedots", "jobs", "job_posting_2.0"} {
		t.Errorf("scope: %v %v", s, ok)
	}
	for _, bad := range []string{"https://b.test/other/x", "https://b.test/schemas/a/b", "https://b.test/schemas/a/b/ c/"} {
		if _, ok := packScope(bad); ok {
			t.Errorf("%s: scoped", bad)
		}
	}
}

func TestFilePeerRefusesReplay(t *testing.T) {
	w := handshaken(t)
	p, err := w.a.svc.Fetcher.Fetch(context.Background(), "b.test")
	if err != nil {
		t.Fatal(err)
	}
	// The registry holds a later revision than B now publishes.
	e := w.a.registry.participant("b.test")
	e["revision"] = 5
	if err := w.a.svc.Registry.Update(context.Background(), entityParticipant, e); err != nil {
		t.Fatal(err)
	}
	if _, err := w.a.svc.filePeer(context.Background(), p); err == nil || !strings.Contains(err.Error(), "replay") {
		t.Fatalf("older revision filed: %v", err)
	}
}

func TestCheckSourcePacksBadTarget(t *testing.T) {
	w := newWorld(t)
	p, _ := w.a.svc.Fetcher.Fetch(context.Background(), "b.test")
	err := checkSourcePacks(p, []string{pack("b.test", "job_posting_2.0")},
		[]Mapping{{SchemaPack: pack("b.test", "job_posting_2.0"), MapTo: "https://a.test/no-schema"}}, nil)
	if err == nil || !strings.Contains(err.Error(), "not a schema pack URL") {
		t.Fatalf("bad mapping target: %v", err)
	}
}
