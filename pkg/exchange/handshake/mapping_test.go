package handshake

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/lestrrat-go/jwx/v3/jwt"

	"github.com/beckn-one/beckn-onix/pkg/model"
)

const goodYAML = `
required:
  - check: "$exists(record.item_state.title)"
    message: "a job posting needs a title"
response: |
  {
    "item_state": { "title": record.item_state.title, "salary": record.item_state.pay },
    "item_locations": record.item_locations
  }
`

const goodJSON = `{
  "required": [{"check": "$exists(record.item_state.title)", "message": "a job posting needs a title"}],
  "response": "{\"item_state\": {\"title\": record.item_state.title, \"salary\": record.item_state.pay}}"
}`

// jobSchema is A's job_posting_2.0: a required title, a numeric salary, an
// enum, a private phone, in two sections.
func jobSchema() map[string]any {
	return map[string]any{
		"title":    "Job posting",
		"type":     "object",
		"required": []any{"title", "contact"},
		"properties": map[string]any{
			"title":   map[string]any{"type": "string", "title": "Title", "description": "What the job is called"},
			"salary":  map[string]any{"type": "number", "title": "Salary"},
			"kind":    map[string]any{"type": "string", "enum": []any{"full", "part"}},
			"contact": map[string]any{"type": "string", "private": true},
			"email":   map[string]any{"type": []any{"string", "null"}, "format": "email", "pattern": "^.+@.+$"},
			"extra":   map[string]any{"type": "string"},
		},
		"x-form-layout": map[string]any{"sections": []any{
			map[string]any{"title": "Job", "fields": []any{"title", "kind", "nothere"}},
			map[string]any{"title": "Pay", "fields": []any{"salary", "contact"}},
		}},
	}
}

func withSchema(w *world) {
	w.a.signals.body = map[string]map[string]any{"job_posting_2.0": jobSchema()}
}

func record(title any, pay any) map[string]any {
	state := map[string]any{"pay": pay}
	if title != nil {
		state["title"] = title
	}
	return map[string]any{"item_id": "1", "item_state": state, "item_locations": []any{}}
}

func TestCheckMapping(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	cases := map[string]struct {
		content    string
		valid      bool
		format     string
		wantInMsg  string
		wantLineGT int
	}{
		"yaml":              {goodYAML, true, "yaml", "", 0},
		"json":              {goodJSON, true, "json", "", 0},
		"broken jsonata":    {"response: '( record.x'\n", false, "yaml", "response:", 0},
		"broken required":   {"required:\n  - check: \"( 1\"\n    message: m\nresponse: '{}'\n", false, "yaml", "required[0]:", 0},
		"required, no text": {"required:\n  - check: \"true\"\nresponse: '{}'\n", false, "yaml", "no message", 0},
		"bad yaml":          {"response: |\n  {}\n bad: [\n", false, "yaml", "could not be parsed", 1},
		"bad json":          {"{\n  \"response\": \n}", false, "json", "not valid JSON", 1},
		"empty":             {"  \n", false, "yaml", "empty", 0},
		"no halves":         {"required: []\n", false, "yaml", "neither", 0},
		"request only":      {"request: '{}'\n", false, "yaml", "response: empty", 0},
	}
	for name, c := range cases {
		got, err := w.a.svc.CheckMapping(ctx, c.content)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got.Valid != c.valid || got.Format != c.format {
			t.Errorf("%s: valid=%v format=%s errors=%+v", name, got.Valid, got.Format, got.Errors)
			continue
		}
		if c.valid {
			if len(got.Errors) != 0 {
				t.Errorf("%s: errors %+v", name, got.Errors)
			}
			continue
		}
		if len(got.Errors) == 0 || !strings.Contains(got.Errors[0].Message, c.wantInMsg) {
			t.Errorf("%s: errors %+v, want %q", name, got.Errors, c.wantInMsg)
		}
		if c.wantLineGT > 0 && got.Errors[0].Line < c.wantLineGT {
			t.Errorf("%s: line %d, want a line", name, got.Errors[0].Line)
		}
	}
	// The JSONata compiler's own words reach the caller.
	got, _ := w.a.svc.CheckMapping(ctx, "response: '( record.x'\n")
	if msg := got.Errors[0].Message; len(msg) < len("response: ")+5 || strings.Contains(msg, "(editor)") {
		t.Errorf("compiler message: %q", msg)
	}
	t.Logf("broken jsonata reports: %q", got.Errors[0].Message)
}

func TestCheckRefusesOversize(t *testing.T) {
	w := newWorld(t)
	got, _ := w.a.svc.CheckMapping(context.Background(), "response: '"+strings.Repeat("a", 300<<10)+"'")
	if got.Valid || !strings.Contains(got.Errors[0].Message, "at most") {
		t.Fatalf("oversize: %+v", got)
	}
}

func TestMappingTest(t *testing.T) {
	w := handshaken(t)
	withSchema(w)
	ctx := context.Background()
	bPack, aPack := pack("b.test", "job_posting_2.0"), pack("a.test", "job_posting_2.0")
	in := TestInput{ExchangeID: "b.test", SchemaPack: bPack, MapTo: aPack, Content: goodYAML}

	// No live access and no sample.
	w.a.svc.Sample = nil
	if _, err := w.a.svc.TestMapping(ctx, in); statusOf(err) != http.StatusConflict || !strings.Contains(err.Error(), "paste a sample") {
		t.Fatalf("no sample: %v", err)
	}
	var e *Error
	if _, err := w.a.svc.TestMapping(ctx, in); !errors.As(err, &e) || e.Code != "NO_SAMPLE" {
		t.Fatalf("code: %v", err)
	}

	// A sample, tried while live is not available.
	in.Sample = record("Welder", 20000)
	got, err := w.a.svc.TestMapping(ctx, in)
	if err != nil || got.Source != sourceSample || len(got.Errors) != 0 {
		t.Fatalf("sample: %+v %v", got, err)
	}
	state := got.Output["item_state"].(map[string]any)
	if state["title"] != "Welder" || state["salary"] != float64(20000) {
		t.Fatalf("output state: %v", state)
	}
	if got.Output["item_schema_url"] != aPack || got.Output["item_type"] != "job_posting_2.0" {
		t.Fatalf("output scope: %v", got.Output)
	}
	if got.Input["item_state"].(map[string]any)["pay"] == nil {
		t.Fatalf("input changed: %v", got.Input)
	}

	// No record pasted: a live one, as this exchange copies the pack from b.test.
	pasted := in.Sample
	in.Sample = nil
	var asked model.AdmittedNetwork
	w.a.svc.Sample = func(_ context.Context, n model.AdmittedNetwork, p string) (json.RawMessage, error) {
		asked = n
		return json.Marshal(record("Fitter", 30000))
	}
	got, err = w.a.svc.TestMapping(ctx, in)
	if err != nil || got.Source != sourceLive || got.Output["item_state"].(map[string]any)["title"] != "Fitter" {
		t.Fatalf("live: %+v %v", got, err)
	}
	if asked.ID != "b.test" || asked.DiscoveryURL != "https://b.test/discover" || !reflect.DeepEqual(asked.SourcePacks(), []string{bPack}) {
		t.Fatalf("asked %+v", asked)
	}

	// A pasted record wins over a live one.
	in.Sample = pasted
	got, err = w.a.svc.TestMapping(ctx, in)
	if err != nil || got.Source != sourceSample || got.Output["item_state"].(map[string]any)["title"] == "Fitter" {
		t.Fatalf("pasted with live available: %+v %v", got, err)
	}

	// Live is down: the pasted record is used; without one, NO_SAMPLE.
	w.a.svc.Sample = func(context.Context, model.AdmittedNetwork, string) (json.RawMessage, error) {
		return nil, errors.New("connection refused")
	}
	if got, err = w.a.svc.TestMapping(ctx, in); err != nil || got.Source != sourceSample {
		t.Fatalf("live down with a sample: %+v %v", got, err)
	}
	in.Sample = nil
	if _, err = w.a.svc.TestMapping(ctx, in); !errors.As(err, &e) || e.Code != "NO_SAMPLE" || !strings.Contains(e.Message, "connection refused") {
		t.Fatalf("live down, no sample: %v", err)
	}
	// A peer that shares nothing.
	w.a.svc.Sample = func(context.Context, model.AdmittedNetwork, string) (json.RawMessage, error) { return nil, nil }
	if _, err = w.a.svc.TestMapping(ctx, in); !errors.As(err, &e) || e.Code != "NO_SAMPLE" {
		t.Fatalf("empty peer: %v", err)
	}

	// Not copied from that peer: a pack it does not hold is a sample case, and is never asked live.
	w.a.svc.Sample = func(context.Context, model.AdmittedNetwork, string) (json.RawMessage, error) {
		t.Fatal("asked a peer this exchange does not copy the pack from")
		return nil, nil
	}
	in.SchemaPack = pack("b.test", "profile_1.0")
	in.Sample = record("Welder", 1)
	if got, err = w.a.svc.TestMapping(ctx, in); err != nil || got.Source != sourceSample {
		t.Fatalf("unagreed pack: %+v %v", got, err)
	}
	in.ExchangeID = "c.test"
	if got, err = w.a.svc.TestMapping(ctx, in); err != nil || got.Source != sourceSample {
		t.Fatalf("unknown exchange: %+v %v", got, err)
	}
}

func TestMappingTestErrors(t *testing.T) {
	w := handshaken(t)
	withSchema(w)
	ctx := context.Background()
	in := TestInput{ExchangeID: "b.test", SchemaPack: pack("b.test", "job_posting_2.0"),
		MapTo: pack("a.test", "job_posting_2.0"), Content: goodYAML}

	// Our schema's findings: wrong type, bad enum, missing required public field.
	bad := "response: |\n  { \"item_state\": { \"salary\": \"lots\", \"kind\": \"never\", \"unknown\": 1, \"contact\": \"07***\" } }\n"
	in.Content, in.Sample = bad, record("x", 1)
	got, err := w.a.svc.TestMapping(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"salary": "not number", "kind": "not an allowed value", "title": "required"}
	if len(got.Errors) != len(want) {
		t.Fatalf("errors: %+v", got.Errors)
	}
	for _, fe := range got.Errors {
		if want[fe.Field] != fe.Message {
			t.Errorf("error %+v", fe)
		}
	}

	// A required check refusing the record, in the mapping's words.
	in.Content, in.Sample = goodYAML, record(nil, 5)
	got, err = w.a.svc.TestMapping(ctx, in)
	if err != nil || got.Output != nil || len(got.Errors) != 1 || got.Errors[0].Message != "a job posting needs a title" {
		t.Fatalf("refused: %+v %v", got, err)
	}

	// A response without item_state.
	in.Content, in.Sample = "response: '{ \"x\": 1 }'\n", record("a", 1)
	if got, err = w.a.svc.TestMapping(ctx, in); err != nil || !strings.Contains(got.Errors[0].Message, "no item_state") {
		t.Fatalf("no item_state: %+v %v", got, err)
	}

	// A mapping that does not check, a target that is not ours, a record that is not one.
	in.Content = "response: '( record.x'\n"
	var e *Error
	if _, err = w.a.svc.TestMapping(ctx, in); !errors.As(err, &e) || e.Code != "MAPPING_INVALID" || len(e.Problems) == 0 {
		t.Fatalf("invalid mapping: %v", err)
	}
	in.Content, in.MapTo = goodYAML, pack("zzz.test", "nothing_1.0")
	if _, err = w.a.svc.TestMapping(ctx, in); statusOf(err) != http.StatusBadRequest {
		t.Fatalf("foreign target: %v", err)
	}
	in.MapTo, in.Sample = pack("a.test", "job_posting_2.0"), map[string]any{"item_id": "1"}
	if _, err = w.a.svc.TestMapping(ctx, in); statusOf(err) != http.StatusBadRequest {
		t.Fatalf("record without item_state: %v", err)
	}
}

func TestSaveMappingContent(t *testing.T) {
	w := newWorld(t)
	dir := publisherOf(t, w.a)
	ctx := context.Background()
	bPack, aPack := pack("b.test", "job_posting_2.0"), pack("a.test", "job_posting_2.0")

	// Connect with content: nothing is written when it does not check.
	bad := []Mapping{{SchemaPack: bPack, MapTo: aPack, Content: "response: '( record.x'\n"}}
	_, err := w.a.svc.Connect(ctx, "alice", "b.test", []string{bPack}, bad)
	var e *Error
	if !errors.As(err, &e) || e.Code != "MAPPING_INVALID" || e.Status != 400 || len(e.Problems) == 0 || !strings.Contains(e.Problems[0].Message, bPack) {
		t.Fatalf("invalid content: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "mappings")); !os.IsNotExist(err) {
		t.Fatalf("a file was written for invalid content: %v", err)
	}
	// Both a URL and content.
	both := []Mapping{{SchemaPack: bPack, MapTo: aPack, Mapping: "https://x.test/m.yaml", Content: goodYAML}}
	if _, err = w.a.svc.Connect(ctx, "alice", "b.test", []string{bPack}, both); statusOf(err) != http.StatusBadRequest {
		t.Fatalf("both: %v", err)
	}

	good := []Mapping{{SchemaPack: bPack, MapTo: aPack, Content: goodYAML}}
	v, err := w.a.svc.Connect(ctx, "alice", "b.test", []string{bPack}, good)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	if len(v.Mappings) != 1 || v.Mappings[0].Content != "" ||
		!strings.HasPrefix(v.Mappings[0].Mapping, "https://a.test/mappings/b.test/job_posting_2.0-") ||
		!strings.HasSuffix(v.Mappings[0].Mapping, ".yaml") {
		t.Fatalf("connect answer: %+v", v.Mappings)
	}
	first := v.Mappings[0].Mapping
	file := filepath.Join(dir, "mappings", "b.test", filepath.Base(first))
	if body, err := os.ReadFile(file); err != nil || string(body) != goodYAML {
		t.Fatalf("saved file: %v", err)
	}
	if info, _ := os.Stat(file); info.Mode().Perm() != 0o644 {
		t.Fatalf("file mode %v", info.Mode())
	}
	// The request is filed with the URL, never the content.
	rec := w.a.registry.all(entityRequest)[0]
	raw, _ := json.Marshal(rec["mappings"])
	if !strings.Contains(string(raw), first) || strings.Contains(string(raw), "required") {
		t.Fatalf("filed mappings: %s", raw)
	}

	// B approves; A changes the mapping with JSON content: a new file, earlier one kept.
	if _, err := w.b.svc.Approve(ctx, "bob", v.RequestID, nil); err != nil {
		t.Fatal(err)
	}
	got, err := w.a.svc.SetMappings(ctx, "alice", "b.test", []Mapping{{SchemaPack: bPack, MapTo: aPack, Content: goodJSON}})
	if err != nil {
		t.Fatalf("set mappings: %v", err)
	}
	second := got.Mappings[0].Mapping
	if second == first || !strings.HasSuffix(second, ".json") || !strings.HasPrefix(second, "https://a.test/mappings/b.test/") {
		t.Fatalf("second save: %s (first %s)", second, first)
	}
	files, _ := os.ReadDir(filepath.Join(dir, "mappings", "b.test"))
	if len(files) != 2 {
		t.Fatalf("%d files, want both versions", len(files))
	}
	if held := mappingsOf(asRecord(asRecord(w.a.registry.participant("b.test")["federationRole"])["source"])["schemaMappings"]); len(held) != 1 || held[0].Mapping != second {
		t.Fatalf("registry mappings: %+v", held)
	}
	// The change is recorded, with its actor.
	ev, _ := w.a.svc.Events(ctx, "b.test")
	if ev[0].Action != "mappings" || ev[0].Actor != "alice" || ev[0].Result != "ok" {
		t.Fatalf("event: %+v", ev[0])
	}
	// An invalid change is refused and changes nothing.
	n := len(ev)
	if _, err := w.a.svc.SetMappings(ctx, "alice", "b.test", []Mapping{{SchemaPack: bPack, MapTo: aPack, Content: "nonsense: ["}}); statusOf(err) != http.StatusBadRequest {
		t.Fatalf("invalid set: %v", err)
	}
	if ev2, _ := w.a.svc.Events(ctx, "b.test"); len(ev2) != n {
		t.Fatal("an invalid change was recorded as made")
	}
	if files, _ = os.ReadDir(filepath.Join(dir, "mappings", "b.test")); len(files) != 2 {
		t.Fatal("an invalid change wrote a file")
	}

	// Read back: from the volume, content and format.
	mv, err := w.a.svc.Mapping(ctx, "b.test", bPack)
	if err != nil || mv.URL != second || mv.Format != "json" || mv.Content != goodJSON || mv.MapTo != aPack {
		t.Fatalf("mapping view: %+v %v", mv, err)
	}
}

func TestSaveWithoutPublisher(t *testing.T) {
	w := newWorld(t)
	bPack, aPack := pack("b.test", "job_posting_2.0"), pack("a.test", "job_posting_2.0")
	_, err := w.a.svc.Connect(context.Background(), "alice", "b.test", []string{bPack},
		[]Mapping{{SchemaPack: bPack, MapTo: aPack, Content: goodYAML}})
	if statusOf(err) != http.StatusConflict {
		t.Fatalf("no publisher: %v", err)
	}
}

func TestGetMapping(t *testing.T) {
	w := handshaken(t)
	publisherOf(t, w.a)
	ctx := context.Background()
	bPack, aPack := pack("b.test", "job_posting_2.0"), pack("a.test", "job_posting_2.0")
	if _, err := w.a.svc.Mapping(ctx, "b.test", ""); statusOf(err) != http.StatusBadRequest {
		t.Fatalf("no pack: %v", err)
	}
	if _, err := w.a.svc.Mapping(ctx, "b.test", pack("b.test", "profile_1.0")); statusOf(err) != http.StatusNotFound {
		t.Fatalf("no such pack: %v", err)
	}
	if _, err := w.a.svc.Mapping(ctx, "c.test", bPack); statusOf(err) != http.StatusNotFound {
		t.Fatalf("no such exchange: %v", err)
	}
	// A hand-placed mapping at a URL, fetched.
	served := goodYAML
	w.rt.hosts["a.test"] = http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/mappings/b.test/job_posting_2.0.yaml" {
			http.NotFound(rw, r)
			return
		}
		_, _ = rw.Write([]byte(served))
	})
	mv, err := w.a.svc.Mapping(ctx, "b.test", bPack)
	if err != nil || mv.Content != goodYAML || mv.Format != "yaml" || mv.URL != "https://a.test/mappings/b.test/job_posting_2.0.yaml" {
		t.Fatalf("fetched: %+v %v", mv, err)
	}
	// The URL cannot be fetched.
	w.rt.down["a.test"] = true
	if _, err := w.a.svc.Mapping(ctx, "b.test", bPack); statusOf(err) != http.StatusBadGateway {
		t.Fatalf("unreachable: %v", err)
	}
	// A pack agreed without a mapping.
	if _, err := w.a.svc.SetMappings(ctx, "alice", "b.test", []Mapping{{SchemaPack: bPack, MapTo: aPack}}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.a.svc.Mapping(ctx, "b.test", bPack); statusOf(err) != http.StatusNotFound {
		t.Fatalf("no mapping URL: %v", err)
	}
}

func TestOwnMappingPathIsContained(t *testing.T) {
	w := newWorld(t)
	dir := publisherOf(t, w.a)
	secret := filepath.Join(filepath.Dir(dir), "secret.yaml")
	_ = os.WriteFile(secret, []byte("x"), 0o644)
	for _, ref := range []string{
		"https://a.test/mappings/../../secret.yaml",
		"https://a.test/mappings/..%2F..%2Fsecret.yaml",
		"https://a.test/mappings/b.test/../../../secret.yaml",
	} {
		body, err := w.a.svc.readOwnMapping(ref)
		if body != nil || err != nil {
			t.Errorf("%s read %q, %v", ref, body, err)
		}
	}
}

func TestSchemaView(t *testing.T) {
	w := newWorld(t)
	withSchema(w)
	ctx := context.Background()
	got, err := w.a.svc.Schema(ctx, pack("a.test", "job_posting_2.0"))
	if err != nil {
		t.Fatal(err)
	}
	if got.Title != "Job posting" || len(got.Sections) != 2 ||
		!reflect.DeepEqual(got.Sections[0], SchemaSection{Title: "Job", Fields: []string{"title", "kind"}}) ||
		!reflect.DeepEqual(got.Sections[1].Fields, []string{"salary", "contact"}) {
		t.Fatalf("sections: %+v", got.Sections)
	}
	var names []string
	by := map[string]SchemaField{}
	for _, f := range got.Fields {
		names = append(names, f.Name)
		by[f.Name] = f
	}
	if !reflect.DeepEqual(names, []string{"title", "kind", "salary", "contact", "email", "extra"}) {
		t.Fatalf("field order: %v", names)
	}
	if f := by["title"]; !f.Required || f.Private || f.Type != "string" || f.Title != "Title" || f.Description != "What the job is called" {
		t.Fatalf("title: %+v", f)
	}
	if f := by["contact"]; !f.Required || !f.Private {
		t.Fatalf("contact: %+v", f)
	}
	if f := by["kind"]; f.Required || !reflect.DeepEqual(f.Enum, []any{"full", "part"}) {
		t.Fatalf("kind: %+v", f)
	}
	if f := by["email"]; f.Type != "string | null" || f.Format != "email" || f.Pattern != "^.+@.+$" {
		t.Fatalf("email: %+v", f)
	}
	// The wire shape.
	raw, _ := json.Marshal(by["salary"])
	if string(raw) != `{"name":"salary","title":"Salary","type":"number","required":false,"private":false}` {
		t.Fatalf("field JSON: %s", raw)
	}
	// A schema with no layout, and refusals.
	plain, err := w.a.svc.Schema(ctx, pack("a.test", "profile_1.0"))
	if err != nil || len(plain.Sections) != 0 || len(plain.Fields) != 0 || plain.Title != "profile_1.0" {
		t.Fatalf("plain: %+v %v", plain, err)
	}
	if _, err := w.a.svc.Schema(ctx, pack("b.test", "job_posting_2.0")); statusOf(err) != http.StatusNotFound {
		t.Fatalf("another exchange's pack: %v", err)
	}
	if _, err := w.a.svc.Schema(ctx, ""); statusOf(err) != http.StatusBadRequest {
		t.Fatalf("no pack: %v", err)
	}
}

// The new routes sit behind the same token check and take the actor header.
func TestMappingRoutes(t *testing.T) {
	w := handshaken(t)
	withSchema(w)
	dir := publisherOf(t, w.a)
	m := newTokenMaker(t)
	api := m.auth.Middleware(OperatorRoutes(w.a.svc, "/exchange/v1/operator/"))
	call := func(bearer, method, path, body string) (int, map[string]any) {
		r := httptest.NewRequest(method, "/exchange/v1/operator"+path, strings.NewReader(body))
		if bearer != "" {
			r.Header.Set("Authorization", "Bearer "+bearer)
		}
		r.Header.Set(ActorHeader, "admin@exchange.test")
		rec := httptest.NewRecorder()
		api.ServeHTTP(rec, r)
		var obj map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &obj)
		return rec.Code, obj
	}
	bPack, aPack := pack("b.test", "job_posting_2.0"), pack("a.test", "job_posting_2.0")
	quote := func(s string) string { raw, _ := json.Marshal(s); return string(raw) }

	routes := [][3]string{
		{"POST", "/mappings/check", `{"content":"response: '{}'"}`},
		{"POST", "/mappings/test", `{}`},
		{"GET", "/schemas?pack=" + aPack, ""},
		{"GET", "/exchanges/b.test/mapping?schemaPack=" + bPack, ""},
		{"PUT", "/exchanges/b.test/mappings", `{"mappings":[]}`},
		{"GET", "/requests/11111111-1111-4111-8111-111111111111/mapping?schemaPack=" + bPack, ""},
	}
	otherClient := m.token(t, func(tok jwt.Token) { _ = tok.Set("azp", "signals-ui") })
	userToken := m.token(t, func(tok jwt.Token) { _ = tok.Set("azp", "aggregator-portal") })
	for _, r := range routes {
		if code, _ := call("", r[0], r[1], r[2]); code != http.StatusUnauthorized {
			t.Errorf("%s %s without a token: %d", r[0], r[1], code)
		}
		if code, _ := call(otherClient, r[0], r[1], r[2]); code != http.StatusForbidden {
			t.Errorf("%s %s with another client: %d", r[0], r[1], code)
		}
		if code, _ := call(userToken, r[0], r[1], r[2]); code != http.StatusForbidden {
			t.Errorf("%s %s with a user token: %d", r[0], r[1], code)
		}
	}
	tok := m.token(t, nil)

	code, obj := call(tok, "POST", "/mappings/check", `{"content":`+quote("response: '( record.x'")+`}`)
	errs, _ := obj["errors"].([]any)
	if code != 200 || obj["valid"] != false || obj["format"] != "yaml" || len(errs) != 1 {
		t.Fatalf("check invalid: %d %v", code, obj)
	}
	if code, obj = call(tok, "POST", "/mappings/check", `{"content":`+quote(goodYAML)+`}`); code != 200 || obj["valid"] != true || len(obj["errors"].([]any)) != 0 {
		t.Fatalf("check valid: %d %v", code, obj)
	}
	if code, _ = call(tok, "POST", "/mappings/check", `{"content":1}`); code != 400 {
		t.Fatalf("check bad body: %d", code)
	}

	w.a.svc.Sample = func(context.Context, model.AdmittedNetwork, string) (json.RawMessage, error) {
		return json.Marshal(record("Welder", 20000))
	}
	body := `{"exchangeId":"b.test","schemaPack":` + quote(bPack) + `,"mapTo":` + quote(aPack) + `,"content":` + quote(goodYAML) + `}`
	code, obj = call(tok, "POST", "/mappings/test", body)
	if code != 200 || obj["source"] != "live" || obj["output"] == nil || obj["input"] == nil || len(obj["errors"].([]any)) != 0 {
		t.Fatalf("test live: %d %v", code, obj)
	}
	w.a.svc.Sample = nil
	if code, obj = call(tok, "POST", "/mappings/test", body); code != 409 || obj["error"] != "NO_SAMPLE" {
		t.Fatalf("test no sample: %d %v", code, obj)
	}
	bad := strings.Replace(body, quote(goodYAML), quote("response: '( record.x'"), 1)
	code, obj = call(tok, "POST", "/mappings/test", bad)
	if errs, _ = obj["errors"].([]any); code != 400 || obj["error"] != "MAPPING_INVALID" || len(errs) != 1 {
		t.Fatalf("test invalid: %d %v", code, obj)
	}

	if code, obj = call(tok, "GET", "/schemas?pack="+aPack, ""); code != 200 || obj["pack"] != aPack || len(obj["fields"].([]any)) != 6 {
		t.Fatalf("schemas: %d %v", code, obj)
	}

	// Saving through the mappings route answers with the URL.
	put := `{"mappings":[{"schemaPack":` + quote(bPack) + `,"mapTo":` + quote(aPack) + `,"content":` + quote(goodYAML) + `}]}`
	code, obj = call(tok, "PUT", "/exchanges/b.test/mappings", put)
	maps, _ := obj["schemaMappings"].([]any)
	if code != 200 || len(maps) != 1 {
		t.Fatalf("put: %d %v", code, obj)
	}
	url, _ := maps[0].(map[string]any)["mapping"].(string)
	if !strings.HasPrefix(url, "https://a.test/mappings/b.test/job_posting_2.0-") {
		t.Fatalf("put answered %q", url)
	}
	if _, err := os.Stat(filepath.Join(dir, "mappings", "b.test", filepath.Base(url))); err != nil {
		t.Fatalf("file: %v", err)
	}
	code, obj = call(tok, "GET", "/exchanges/b.test/mapping?schemaPack="+bPack, "")
	if code != 200 || obj["url"] != url || obj["content"] != goodYAML || obj["format"] != "yaml" || obj["mapTo"] != aPack || obj["schemaPack"] != bPack {
		t.Fatalf("get mapping: %d %v", code, obj)
	}
	put = strings.Replace(put, quote(goodYAML), quote("response: '( record.x'"), 1)
	code, obj = call(tok, "PUT", "/exchanges/b.test/mappings", put)
	if errs, _ = obj["errors"].([]any); code != 400 || obj["error"] != "MAPPING_INVALID" || len(errs) != 1 {
		t.Fatalf("put invalid: %d %v", code, obj)
	}
	ev, _ := w.a.svc.Events(context.Background(), "b.test")
	if ev[0].Action != "mappings" || ev[0].Actor != "admin@exchange.test" {
		t.Fatalf("event: %+v", ev[0])
	}
}
